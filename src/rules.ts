import { ALB_ONLY_POLICIES, CDK_FLAG_POLICY, HYBRID_GROUPS } from './policies';
import type { CfnResourceJson, Problem, Rule, RuleContext } from './types';

const FIPS203 = 'FIPS 203';
const FIPS204 = 'FIPS 204';
const TLS = 'SP 800-52 Rev. 2';
const KEM = 'SP 800-227';
const TRANSITION = 'IR 8547';

const p = (path: string, message: string): Problem => ({ path: `Properties/${path}`, message });
const isLiteral = (v: unknown) => ['string', 'number', 'boolean'].includes(typeof v);
const isTrue = (v: unknown) => String(v).toLowerCase() === 'true';
const show = (v: unknown) =>
  v === undefined ? 'not set' : isLiteral(v) ? `'${v}'` : 'not known at synth time, so it cannot be verified';

const isNoValue = (v: any) => v === undefined || v === null || v?.Ref === 'AWS::NoValue';

/** Every value a property can take: both branches of each Fn::If, with AWS::NoValue as undefined. */
function possible(value: any): any[] {
  const branches = value?.['Fn::If'];
  if (Array.isArray(branches) && branches.length === 3) return [...possible(branches[1]), ...possible(branches[2])];
  return [isNoValue(value) ? undefined : value];
}

/** True unless the template proves that the value is outside the list. */
const mayBe = (value: unknown, list: string[]) =>
  possible(value).some((v) => !isLiteral(v) || list.includes(String(v)));

/** Flattens a list that may contain Fn::If. `unknown` is set when part of it cannot be read. */
function listItems(value: unknown): { items: any[]; unknown: boolean } {
  const items: any[] = [];
  let unknown = false;
  for (const list of possible(value)) {
    if (list === undefined) continue;
    if (!Array.isArray(list)) { unknown = true; continue; }
    for (const item of list.flatMap(possible)) {
      if (item === undefined) continue;
      if (typeof item !== 'object' || Object.keys(item).some((k) => k === 'Ref' || k.startsWith('Fn::'))) unknown = true;
      else items.push(item);
    }
  }
  return { items, unknown };
}

/** Gateway Load Balancer listeners carry no TLS, and are the only ones that take neither a protocol nor a port. */
function isGatewayListener(props: Record<string, any>, ctx: RuleContext): boolean {
  if (props.Protocol !== undefined) return false;
  const lb = ctx.resolve(props.LoadBalancerArn);
  return lb ? lb.Properties?.Type === 'gateway' : props.LoadBalancerArn !== undefined && props.Port === undefined;
}

/** Fails closed: a missing value or an unresolved token is a problem, not a pass. */
function oneOf(path: string, value: unknown, allowed: string[]): Problem[] {
  const bad = possible(value).filter((v) => !isLiteral(v) || !allowed.includes(String(v)));
  return bad.length ? [p(path, `${path} is ${show(bad[0])}. Expected ${allowed.join(' or ')}.`)] : [];
}

function versionAtLeast(version: string, min: number[]): boolean {
  const parts = version.split('.').map(Number);
  for (let i = 0; i < min.length; i++) {
    // A partial version such as "8.4" does not prove that 8.4.11 or later will be deployed.
    if (parts[i] === undefined || Number.isNaN(parts[i])) return false;
    if (parts[i] !== min[i]) return parts[i] > min[i];
  }
  return true;
}

function engineProblem(engine: string, version: string): string | undefined {
  const v = version.replace(/^.*mysql_aurora\./, '');
  switch (engine) {
    case 'postgres':
    case 'aurora-postgresql':
      return versionAtLeast(v, [18]) ? undefined : 'needs PostgreSQL 18 or later';
    case 'mysql':
      return versionAtLeast(v, [8, 4, 11]) ? undefined : 'needs MySQL 8.4.11 or later';
    case 'mariadb':
      return versionAtLeast(v, [12, 3, 3]) ? undefined : 'needs MariaDB 12.3.3 or later';
    case 'aurora-mysql':
      return versionAtLeast(v, [8, 4, 8]) || (v.startsWith('3.') && versionAtLeast(v, [3, 14, 0]))
        ? undefined
        : 'needs Aurora MySQL 3.14.0 or 8.4.8 or later';
    default:
      return 'has no documented post-quantum TLS support that this rule recognises';
  }
}

/** Only if it belongs to a cluster on every branch. Otherwise the instance's own settings matter. */
const isClusterMember = (props: Record<string, any>) => possible(props.DBClusterIdentifier).every((v) => v !== undefined);

/** Finds the resource behind a Ref, a Fn::GetAtt, or an ARN that ends in one, as CDK writes for replicas. */
function resolveDatabase(value: any, ctx: RuleContext): CfnResourceJson | undefined {
  const parts = value?.['Fn::Join']?.[1];
  const target = ctx.resolve(Array.isArray(parts) ? parts[parts.length - 1] : value);
  return target && /^AWS::RDS::DB(Instance|Cluster)$/.test(target.Type) ? target : undefined;
}

/**
 * Read replicas and point-in-time restores take engine, version and encryption from their source. A
 * same-Region replica of an instance also takes its parameter group, but a restore gets the default one.
 * A source in the same template is always in the same Region.
 */
function withSource(props: Record<string, any>, ctx: RuleContext, depth = 0): { props: Record<string, any>; note: string } {
  const own = (key: string) => possible(props[key]).some((v) => v !== undefined);
  // The last three name a source by resource ID or backup ARN, which a template cannot resolve.
  const key = ['SourceDBInstanceIdentifier', 'SourceDBClusterIdentifier', 'SourceDbiResourceId',
    'SourceDbClusterResourceId', 'SourceDBInstanceAutomatedBackupsArn'].find(own);
  if (!key) return { props, note: '' };
  const source = depth < 10 && possible(props[key]).length === 1 ? resolveDatabase(props[key], ctx) : undefined;
  if (!source) return { props, note: ' This database is created from a source that is not in this template, so inherited settings cannot be verified.' };
  const from = withSource(source.Properties ?? {}, ctx, depth + 1);
  // Encryption always comes from the source, whatever the replica says.
  const merged: Record<string, any> = { ...props, StorageEncrypted: from.props.StorageEncrypted };
  const inherited = ['Engine', 'EngineVersion'];
  const restore = own('RestoreTime') || possible(props.UseLatestRestorableTime).some((v) => v !== undefined && String(v).toLowerCase() !== 'false');
  if (source.Type.endsWith('DBInstance') && !restore) inherited.push('DBParameterGroupName');
  for (const k of inherited) if (!own(k)) merged[k] = from.props[k];
  return { props: merged, note: from.note };
}

const withNote = (problems: Problem[], note: string) => problems.map((x) => ({ ...x, message: x.message + note }));
const sslMode = (v: unknown) => ['1', 'on', 'true'].includes(String(v).toLowerCase());

function databaseParameters(props: Record<string, any>, ctx: RuleContext): Problem[] {
  const key = props.DBClusterParameterGroupName !== undefined ? 'DBClusterParameterGroupName' : 'DBParameterGroupName';
  const group = ctx.resolve(props[key]);
  if (!group) {
    return [p(key, 'No parameter group from this template is attached, so TLS settings cannot be verified.')];
  }
  const params: Record<string, unknown> = group.Properties?.Parameters ?? {};
  const strict = ctx.mode === 'strict';
  const out: Problem[] = [];
  if (!isLiteral(props.Engine)) return [p('Engine', `Engine is ${show(props.Engine)}, so its TLS settings cannot be verified.`)];
  const engine = String(props.Engine);

  if (engine.includes('postgres')) {
    const raw = params.ssl_groups;
    const groups = isLiteral(raw) ? String(raw).split(/[:,]/).map((g) => g.trim()).filter(Boolean) : [];
    const hybrid = (g: string) => HYBRID_GROUPS.includes(g);
    if (!groups.length || !hybrid(groups[0])) {
      out.push(p(key, `ssl_groups is ${show(raw)}. A hybrid ML-KEM group must be listed first; the PostgreSQL 18 default is classical only.`));
    } else if (strict && !groups.every(hybrid)) {
      out.push(p(key, 'ssl_groups still allows classical groups. Strict mode accepts only hybrid ML-KEM groups.'));
    }
    if (!sslMode(params['rds.force_ssl'])) {
      out.push(p(key, `rds.force_ssl is ${show(params['rds.force_ssl'])}. Set it to 1 so plaintext connections are refused.`));
    }
    const allowed = strict ? ['TLSv1.3'] : ['TLSv1.2', 'TLSv1.3'];
    if (!allowed.includes(String(params.ssl_min_protocol_version))) {
      out.push(p(key, `ssl_min_protocol_version is ${show(params.ssl_min_protocol_version)}. Expected ${allowed.join(' or ')}.`));
    }
  } else {
    if (!sslMode(params.require_secure_transport)) {
      out.push(p(key, `require_secure_transport is ${show(params.require_secure_transport)}. Set it to ON.`));
    }
    const raw = params.tls_version;
    const versions = isLiteral(raw) ? String(raw).split(',').map((v) => v.trim()) : [];
    const allowed = strict ? ['TLSv1.3'] : ['TLSv1.2', 'TLSv1.3'];
    if (!versions.includes('TLSv1.3') || !versions.every((v) => allowed.includes(v))) {
      out.push(p(key, `tls_version is ${show(raw)}. It must include TLSv1.3 and nothing outside ${allowed.join(', ')}.`));
    }
  }
  return out;
}

function onlySafeHttpActions(actions: any): boolean {
  return Array.isArray(actions) && actions.length > 0 && actions.every((a) =>
    (a?.Type === 'redirect' && a.RedirectConfig?.Protocol === 'HTTPS') || a?.Type === 'fixed-response');
}

function attribute(props: Record<string, any>, key: string): unknown {
  const list = props.LoadBalancerAttributes;
  return Array.isArray(list) ? list.find((a: any) => a?.Key === key)?.Value : undefined;
}

/** True if both values can be missing at once. Two Fn::If on the same condition are compared branch by branch. */
function bothMissing(a: any, b: any): boolean {
  const [x, y] = [a?.['Fn::If'], b?.['Fn::If']];
  if (Array.isArray(x) && Array.isArray(y) && x.length === 3 && y.length === 3 && x[0] === y[0]) {
    return bothMissing(x[1], y[1]) || bothMissing(x[2], y[2]);
  }
  return possible(a).includes(undefined) && possible(b).includes(undefined);
}

/** Protocols that hand the TLS handshake to the target. */
const PASS_THROUGH = ['TCP', 'TCP_UDP', 'QUIC', 'TCP_QUIC'];

function forwardTargets(actions: unknown): unknown[] {
  return listItems(actions).items.flatMap((a) => [
    ...possible(a.TargetGroupArn),
    ...possible(a.ForwardConfig).flatMap((c) => listItems(c?.TargetGroups).items).flatMap((t) => possible(t.TargetGroupArn)),
  ]).filter((arn) => arn !== undefined);
}

function originProblems(path: string, protocol: unknown, tls: unknown): Problem[] {
  const out = oneOf(`${path}/OriginProtocolPolicy`, protocol, ['https-only']);
  if (!Array.isArray(tls) || !tls.length || !tls.every((v) => v === 'TLSv1.2' || v === 'TLSv1.3')) {
    out.push(p(`${path}/OriginSSLProtocols`, 'Origin TLS must be limited to TLSv1.2 or later.'));
  }
  return out;
}

export const RULES: Rule[] = [
  {
    id: 'QS-ELB-01',
    title: 'TLS listeners use an approved post-quantum policy',
    resourceTypes: ['AWS::ElasticLoadBalancingV2::Listener'],
    severity: 'error',
    fix: 'Set sslPolicy to SslPolicy.TLS13_12_RES_PQ, or SslPolicy.TLS13_13_PQ for TLS 1.3 only.',
    nist: {
      sp80053: ['SC-8', 'SC-8(1)', 'SC-12', 'SC-13', 'CM-6'],
      csf: ['PR.DS-02', 'PR.PS-01'],
      publications: [FIPS203, KEM, TLS, TRANSITION],
      rationale: 'Key establishment is what an attacker who records traffic today would break later. The policy must be explicit because the default depends on the tool. CloudFormation, and CDK apps without the usePostQuantumTlsPolicy feature flag, get ELBSecurityPolicy-2016-08. With the flag, which new CDK projects enable, CDK sets ELBSecurityPolicy-TLS13-1-2-PQ-2025-09, which offers ML-KEM but still accepts CBC cipher suites on TLS 1.2.',
    },
    check: (props, ctx) => {
      if (isGatewayListener(props, ctx) || !mayBe(props.Protocol, ['HTTPS', 'TLS'])) return [];
      const allowed = mayBe(props.Protocol, ['TLS']) ? ctx.elbPolicies.filter((n) => !ALB_ONLY_POLICIES.includes(n)) : ctx.elbPolicies;
      const why = [
        isLiteral(props.Protocol) ? '' : ` Protocol is ${show(props.Protocol)}, so this listener is treated as a TLS listener.`,
        props.SslPolicy === CDK_FLAG_POLICY ? ' This policy offers ML-KEM but still accepts CBC on TLS 1.2. CDK sets it when the usePostQuantumTlsPolicy feature flag is on and sslPolicy is omitted.' : '',
      ].join('');
      return oneOf('SslPolicy', props.SslPolicy, allowed).map((x) => ({ ...x, message: x.message + why }));
    },
  },
  {
    id: 'QS-ELB-02',
    title: 'HTTP listeners only redirect to HTTPS',
    resourceTypes: ['AWS::ElasticLoadBalancingV2::Listener', 'AWS::ElasticLoadBalancingV2::ListenerRule'],
    severity: 'error',
    fix: 'Use ListenerAction.redirect({ protocol: "HTTPS", port: "443", permanent: true }).',
    nist: {
      sp80053: ['SC-8', 'SC-8(1)', 'CM-7'],
      csf: ['PR.DS-02'],
      publications: [TLS],
      rationale: 'Plaintext needs no quantum computer. A PQ listener on 443 protects nothing if port 80 serves the same content.',
    },
    check: (props, ctx, resource) => {
      const isRule = resource.Type.endsWith('ListenerRule');
      const listener = isRule ? ctx.resolve(props.ListenerArn)?.Properties : props;
      // A rule on a listener from another template cannot be looked up; see the README.
      if (!listener || isGatewayListener(listener, ctx) || !mayBe(listener.Protocol, ['HTTP'])) return [];
      const path = isRule ? 'Actions' : 'DefaultActions';
      return onlySafeHttpActions(props[path])
        ? []
        : [p(path, `${listener.Protocol === 'HTTP' ? 'An HTTP listener' : `Listener protocol is ${show(listener.Protocol)}. It may be HTTP, and it`} forwards traffic. HTTP may only redirect to HTTPS or return a fixed response.`)];
    },
  },
  {
    id: 'QS-ELB-03',
    title: 'Load balancers re-encrypt to targets',
    resourceTypes: ['AWS::ElasticLoadBalancingV2::TargetGroup', 'AWS::ElasticLoadBalancingV2::Listener'],
    severity: 'error',
    fix: 'Set the target group protocol to HTTPS (ALB) or TLS (NLB), and run a TLS stack with ML-KEM support on the target.',
    nist: {
      sp80053: ['SC-8', 'SC-8(1)'],
      csf: ['PR.DS-02'],
      publications: [FIPS203, TLS],
      rationale: 'A PQ listener policy selects a PQ policy for the target connection too, but only if that connection uses TLS. A Network Load Balancer that decrypts TLS and forwards to a TCP target group sends plaintext.',
    },
    check: (props, ctx, resource) => {
      if (resource.Type.endsWith('::Listener')) {
        if (isGatewayListener(props, ctx) || !mayBe(props.Protocol, ['TLS'])) return [];
        const plain = forwardTargets(props.DefaultActions).some((arn) =>
          possible(ctx.resolve(arn)?.Properties?.Protocol).some((v) => PASS_THROUGH.includes(v)));
        return plain
          ? [p('DefaultActions', 'A TLS listener decrypts traffic and forwards it to a TCP target group, so it reaches the target unencrypted. Use a TLS target group.')]
          : [];
      }
      if (props.TargetType === 'lambda' || possible(props.Protocol).every((v) => ['HTTPS', 'TLS'].includes(v))) return [];
      // Pass-through groups are fine behind a pass-through listener. The listener checks cover them.
      if (['TCP', 'UDP', 'TCP_UDP', 'QUIC', 'TCP_QUIC', 'GENEVE'].includes(props.Protocol)) return [];
      return [p('Protocol', `Target group protocol is ${show(props.Protocol)}. Traffic to targets must use HTTPS or TLS.`)];
    },
  },
  {
    id: 'QS-ELB-04',
    title: 'TLS handshake details are logged',
    resourceTypes: ['AWS::ElasticLoadBalancingV2::LoadBalancer'],
    severity: 'warning',
    fix: 'Call logConnectionLogs(bucket) on an ALB, or logAccessLogs(bucket) on an NLB.',
    nist: {
      sp80053: ['AU-2', 'AU-12', 'CM-8'],
      csf: ['PR.PS-04', 'ID.AM-02'],
      publications: [TRANSITION],
      rationale: 'A PQ policy only offers ML-KEM. The logs show which clients actually negotiate it, which is the evidence needed before removing the fallback.',
    },
    check: (props) => {
      const type = props.Type ?? 'application';
      if (!isLiteral(type)) return [p('Type', `Load balancer type is ${show(type)}, so its logging cannot be checked.`)];
      if (type !== 'application' && type !== 'network') return [];
      const key = type === 'application' ? 'connection_logs.s3.enabled' : 'access_logs.s3.enabled';
      return isTrue(attribute(props, key)) ? [] : [p('LoadBalancerAttributes', `${key} is not true.`)];
    },
  },
  {
    id: 'QS-ELB-05',
    title: 'TLS pass-through is reviewed',
    resourceTypes: ['AWS::ElasticLoadBalancingV2::Listener'],
    severity: 'warning',
    fix: 'Terminate TLS on the NLB with an approved policy, or record an exception naming the ML-KEM capable stack on the target.',
    nist: {
      sp80053: ['SC-8(1)', 'AC-4', 'CM-8'],
      csf: ['PR.DS-02', 'ID.AM-02'],
      publications: [FIPS203],
      rationale: 'With a TCP or QUIC listener the target owns the handshake, so nothing in the template shows which key exchange is used.',
    },
    check: (props) =>
      // An unknown protocol is already reported by QS-ELB-01.
      possible(props.Protocol).some((v) => PASS_THROUGH.includes(v)) && mayBe(props.Port, ['443', '8443'])
        ? [p('Protocol', `${possible(props.Protocol).find((v) => PASS_THROUGH.includes(v))} on port ${isLiteral(props.Port) ? props.Port : '(unknown)'} passes TLS through, so its key exchange cannot be verified here.`)]
        : [],
  },
  {
    id: 'QS-ELB-06',
    title: 'Classic Load Balancers are not used',
    resourceTypes: ['AWS::ElasticLoadBalancing::LoadBalancer'],
    severity: 'error',
    fix: 'Migrate to an Application or Network Load Balancer.',
    nist: {
      sp80053: ['SC-8(1)', 'SC-13', 'CM-7'],
      csf: ['PR.DS-02', 'PR.PS-01'],
      publications: [TRANSITION],
      rationale: 'AWS lists no post-quantum plan for Classic Load Balancers, so they can only ever use classical key exchange.',
    },
    check: () => [{ path: 'Type', message: 'Classic Load Balancers cannot negotiate post-quantum key exchange.' }],
  },
  {
    id: 'QS-CF-01',
    title: 'CloudFront viewers must use a current TLS policy',
    resourceTypes: ['AWS::CloudFront::Distribution'],
    severity: 'error',
    fix: 'Use a custom certificate with minimumProtocolVersion TLS_V1_2_2025 or TLS_V1_3_2025.',
    nist: {
      sp80053: ['SC-8', 'SC-8(1)', 'SC-13', 'CM-6'],
      csf: ['PR.DS-02', 'PR.PS-01'],
      publications: [FIPS203, TLS, TRANSITION],
      rationale: 'CloudFront offers hybrid ML-KEM by default, but only on TLS 1.3. The minimum version decides how weak the fallback can be. The default *.cloudfront.net certificate does not let you set it.',
    },
    check: (props, ctx) => {
      const path = 'DistributionConfig/ViewerCertificate';
      const allowed = ctx.mode === 'strict' ? ['TLSv1.3_2025'] : ['TLSv1.2_2025', 'TLSv1.3_2025'];
      for (const cert of possible(props.DistributionConfig?.ViewerCertificate)) {
        const usesDefault = possible(cert?.CloudFrontDefaultCertificate).some((v) => v !== undefined && String(v).toLowerCase() !== 'false');
        if (usesDefault || bothMissing(cert?.AcmCertificateArn, cert?.IamCertificateId)) {
          return [p(path, `The default CloudFront certificate is or may be in use. CloudFront then applies TLSv1 and ignores MinimumProtocolVersion. Use a custom certificate with ${allowed.join(' or ')}.`)];
        }
        const out = oneOf(`${path}/MinimumProtocolVersion`, cert.MinimumProtocolVersion, allowed);
        if (out.length) return out;
      }
      return [];
    },
  },
  {
    id: 'QS-CF-02',
    title: 'CloudFront never serves or fetches over plaintext',
    resourceTypes: ['AWS::CloudFront::Distribution', 'AWS::CloudFront::VpcOrigin'],
    severity: 'error',
    fix: 'Use ViewerProtocolPolicy.REDIRECT_TO_HTTPS and OriginProtocolPolicy.HTTPS_ONLY with TLS 1.2 or later.',
    nist: {
      sp80053: ['SC-7', 'SC-8', 'SC-8(1)'],
      csf: ['PR.DS-02'],
      publications: [TLS],
      rationale: 'AWS lists post-quantum support for CloudFront-to-origin connections as coming soon. Until then strong classical TLS is the floor, and a VPC origin limits who can record the traffic.',
    },
    check: (props, _ctx, resource) => {
      if (resource.Type === 'AWS::CloudFront::VpcOrigin') {
        const c = props.VpcOriginEndpointConfig ?? {};
        return originProblems('VpcOriginEndpointConfig', c.OriginProtocolPolicy, c.OriginSSLProtocols);
      }
      const config = props.DistributionConfig ?? {};
      const viewer = ['redirect-to-https', 'https-only'];
      const out = oneOf('DistributionConfig/DefaultCacheBehavior/ViewerProtocolPolicy',
        config.DefaultCacheBehavior?.ViewerProtocolPolicy, viewer);
      const unreadable = (path: string) => p(`DistributionConfig/${path}`, `Part of ${path} is not known at synth time, so it cannot be verified.`);
      const behaviors = listItems(config.CacheBehaviors);
      if (behaviors.unknown) out.push(unreadable('CacheBehaviors'));
      behaviors.items.forEach((b, i) =>
        out.push(...oneOf(`DistributionConfig/CacheBehaviors/${i}/ViewerProtocolPolicy`, b.ViewerProtocolPolicy, viewer)));
      for (const c of possible(config.CustomOrigin)) {
        if (c) out.push(...originProblems('DistributionConfig/CustomOrigin', c.OriginProtocolPolicy, c.OriginSSLProtocols));
      }
      const origins = listItems(config.Origins);
      if (origins.unknown) out.push(unreadable('Origins'));
      origins.items.forEach((o, i) => {
        for (const c of possible(o.CustomOriginConfig)) {
          if (c) out.push(...originProblems(`DistributionConfig/Origins/${i}/CustomOriginConfig`, c.OriginProtocolPolicy, c.OriginSSLProtocols));
        }
      });
      return out;
    },
  },
  {
    id: 'QS-APIGW-01',
    title: 'REST API endpoints use an approved post-quantum policy',
    resourceTypes: ['AWS::ApiGateway::DomainName', 'AWS::ApiGateway::RestApi'],
    severity: 'error',
    fix: 'Use a REGIONAL or PRIVATE endpoint with securityPolicy SecurityPolicy_TLS13_1_2_PFS_PQ_2025_09 and endpointAccessMode set. On a RestApi you can disable the execute-api endpoint instead.',
    nist: {
      sp80053: ['SC-8', 'SC-8(1)', 'SC-12', 'SC-13', 'CM-6'],
      csf: ['PR.DS-02', 'PR.PS-01'],
      publications: [FIPS203, KEM, TLS, TRANSITION],
      rationale: 'Regional REST APIs default to TLS_1_0. Securing only the custom domain leaves the execute-api hostname as a weaker way in. Edge-optimized endpoints have no PQ policy.',
    },
    check: (props, ctx, resource) => {
      if (resource.Type.endsWith('RestApi') && isTrue(props.DisableExecuteApiEndpoint)) return [];
      const types = props.EndpointConfiguration?.Types;
      const out = oneOf('SecurityPolicy', props.SecurityPolicy, ctx.apiPolicies);
      if (!Array.isArray(types) || !types.length || !types.every((t) => t === 'REGIONAL' || t === 'PRIVATE')) {
        out.push(p('EndpointConfiguration/Types', 'Endpoint type must be explicitly REGIONAL or PRIVATE. Edge-optimized endpoints have no post-quantum policy.'));
      }
      if (!['BASIC', 'STRICT'].includes(props.EndpointAccessMode)) {
        out.push(p('EndpointAccessMode', 'EndpointAccessMode (BASIC or STRICT) is required with SecurityPolicy_* policies.'));
      }
      return out;
    },
  },
  {
    id: 'QS-APIGW-02',
    title: 'HTTP and WebSocket APIs need an exception',
    resourceTypes: ['AWS::ApiGatewayV2::Api', 'AWS::ApiGatewayV2::DomainName'],
    severity: 'error',
    fix: 'Use a REST API or an ALB. If CloudFront fronts this API, record an exception: the viewer side is then post-quantum but the CloudFront-to-API hop is not.',
    nist: {
      sp80053: ['SC-8(1)', 'SC-13', 'RA-3'],
      csf: ['PR.DS-02', 'ID.RA-01'],
      publications: [TRANSITION],
      rationale: 'CloudFormation offers only TLS_1_0 and TLS_1_2 for these APIs. The gap should be a recorded risk decision, not a surprise.',
    },
    check: (props, _ctx, resource) =>
      resource.Type.endsWith('::Api') && isTrue(props.DisableExecuteApiEndpoint)
        ? []
        : [{ path: 'Type', message: 'HTTP and WebSocket APIs have no post-quantum security policy.' }],
  },
  {
    id: 'QS-RDS-01',
    title: 'Database engine supports post-quantum TLS',
    resourceTypes: ['AWS::RDS::DBInstance', 'AWS::RDS::DBCluster'],
    severity: 'error',
    fix: 'Upgrade to PostgreSQL 18, MySQL 8.4.11, MariaDB 12.3.3, Aurora MySQL 3.14.0 or 8.4.8, or later.',
    nist: {
      sp80053: ['SC-8(1)', 'SC-13', 'CM-2'],
      csf: ['PR.DS-02', 'PR.PS-01'],
      publications: [FIPS203, TRANSITION],
      rationale: 'Older engines cannot negotiate ML-KEM whatever their parameters say. Pinning a full version keeps the baseline provable.',
    },
    check: (own, ctx) => {
      if (isClusterMember(own)) return [];
      const { props, note } = withSource(own, ctx);
      if (!isLiteral(props.Engine) || !isLiteral(props.EngineVersion)) {
        return [p('EngineVersion', `Engine is ${show(props.Engine)} and EngineVersion is ${show(props.EngineVersion)}. Pin both.${note}`)];
      }
      const problem = engineProblem(String(props.Engine), String(props.EngineVersion));
      return problem ? [p('EngineVersion', `${props.Engine} ${props.EngineVersion} ${problem}.`)] : [];
    },
  },
  {
    id: 'QS-RDS-02',
    title: 'Databases require TLS and prefer ML-KEM',
    resourceTypes: ['AWS::RDS::DBInstance', 'AWS::RDS::DBCluster'],
    severity: 'error',
    fix: 'PostgreSQL: rds.force_ssl=1, ssl_min_protocol_version=TLSv1.3, ssl_groups=X25519MLKEM768:X25519. MySQL family: require_secure_transport=ON, tls_version=TLSv1.3.',
    nist: {
      sp80053: ['SC-8', 'SC-8(1)', 'SC-12', 'CM-6'],
      csf: ['PR.DS-02', 'PR.PS-01'],
      publications: [FIPS203, KEM, TLS],
      rationale: 'PostgreSQL 18 on RDS supports ML-KEM but its default ssl_groups is classical only. MySQL engines pick from what the client offers, so there the server can require TLS 1.3 but not ML-KEM.',
    },
    check: (own, ctx) => {
      if (isClusterMember(own)) return [];
      const { props, note } = withSource(own, ctx);
      return withNote(databaseParameters(props, ctx), note);
    },
  },
  {
    id: 'QS-RDS-03',
    title: 'Databases are encrypted at rest and private',
    resourceTypes: ['AWS::RDS::DBInstance', 'AWS::RDS::DBCluster'],
    severity: 'error',
    fix: 'Set storageEncrypted: true and publiclyAccessible: false.',
    nist: {
      sp80053: ['SC-7', 'SC-28', 'AC-4'],
      csf: ['PR.DS-01', 'PR.DS-02'],
      publications: [TRANSITION],
      rationale: 'RDS encrypts storage with AES-256, which is not broken by known quantum attacks. Keeping the endpoint private reduces who can record sessions for later decryption.',
    },
    check: (props, ctx, resource) => {
      const out: Problem[] = [];
      const source = withSource(props, ctx);
      const encrypted = source.props.StorageEncrypted;
      if (!isClusterMember(props) && (source.note || !isTrue(encrypted))) {
        out.push(p('StorageEncrypted', source.note ? `Encryption is inherited.${source.note}` : `StorageEncrypted is ${show(encrypted)}.`));
      }
      const publicValue = props.PubliclyAccessible;
      const isInstance = resource.Type.endsWith('DBInstance');
      if (isInstance ? String(publicValue) !== 'false' : publicValue !== undefined && String(publicValue) !== 'false') {
        out.push(p('PubliclyAccessible', `PubliclyAccessible is ${show(publicValue)}. Set it to false.`));
      }
      return out;
    },
  },
  {
    id: 'QS-KMS-01',
    title: 'Asymmetric KMS keys are quantum-resistant',
    resourceTypes: ['AWS::KMS::Key'],
    severity: 'warning',
    fix: 'Use ML_DSA_65 for signing and ML-KEM for key establishment. Symmetric keys need no change.',
    nist: {
      sp80053: ['SC-12', 'SC-12(3)', 'SC-13', 'SI-7(15)'],
      csf: ['PR.DS-01', 'PR.DS-02'],
      publications: [FIPS203, FIPS204, TRANSITION],
      rationale: 'RSA and elliptic-curve keys are quantum-vulnerable. Long-lived signing keys, such as firmware or code-signing roots, take longest to replace.',
    },
    check: (props) => {
      const spec = props.KeySpec ?? 'SYMMETRIC_DEFAULT';
      return isLiteral(spec) && /^(SYMMETRIC_DEFAULT|HMAC_|ML_DSA_|ML_KEM_)/.test(String(spec))
        ? []
        : [p('KeySpec', `KeySpec is ${show(spec)}, which is not a quantum-resistant choice.`)];
    },
  },
  {
    id: 'QS-PCA-01',
    title: 'Private CAs use ML-DSA',
    resourceTypes: ['AWS::ACMPCA::CertificateAuthority'],
    severity: 'warning',
    fix: 'Set keyAlgorithm to ML_DSA_65 once every relying party can verify it.',
    nist: {
      sp80053: ['SC-12(3)', 'SC-13', 'SC-17'],
      csf: ['PR.DS-02'],
      publications: [FIPS204, TRANSITION],
      rationale: 'A CA created today may outlive RSA and ECDSA. Forgery needs a working quantum computer, so this follows key exchange in priority.',
    },
    check: (props) =>
      /^ML_DSA_/.test(String(props.KeyAlgorithm)) ? [] : [p('KeyAlgorithm', `KeyAlgorithm is ${show(props.KeyAlgorithm)}. Expected ML_DSA_44, ML_DSA_65 or ML_DSA_87.`)],
  },
];

export const RULE_IDS = RULES.map((r) => r.id);

/** Endpoint or key-holding types with no rule. Listed so that silence is never mistaken for a pass. */
export const KNOWN_UNCOVERED = new Set([
  'AWS::ApiGateway::DomainNameV2', 'AWS::AppSync::GraphQLApi', 'AWS::DocDB::DBCluster', 'AWS::EC2::VPNConnection', 'AWS::EKS::Cluster',
  'AWS::ElastiCache::ReplicationGroup', 'AWS::ElastiCache::ServerlessCache', 'AWS::GlobalAccelerator::Accelerator',
  'AWS::IoT::DomainConfiguration', 'AWS::Lambda::Url', 'AWS::MSK::Cluster', 'AWS::Neptune::DBCluster',
  'AWS::OpenSearchService::Domain', 'AWS::RDS::DBProxy', 'AWS::Redshift::Cluster',
  'AWS::Serverless::Api', 'AWS::Serverless::HttpApi', 'AWS::Transfer::Server',
]);

export type { CfnResourceJson };
