import assert from 'node:assert/strict';
import { test } from 'node:test';
import { evaluateTemplate, listenerScp, RULES, type GuardrailOptions } from '../src';

const NOW = new Date('2026-12-25T12:00:00Z');
const RES_PQ = 'ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09';
const TLS13_PQ = 'ELBSecurityPolicy-TLS13-1-3-PQ-2025-09';

function run(resources: Record<string, any>, o: GuardrailOptions = {}) {
  return evaluateTemplate({ Resources: resources }, 't.json', { now: NOW, ...o }).findings;
}
const ids = (resources: Record<string, any>, o?: GuardrailOptions) =>
  [...new Set(run(resources, o).filter((f) => f.status === 'violation').map((f) => f.ruleId))].sort();

const listener = (Properties: object, Metadata?: object) =>
  ({ R: { Type: 'AWS::ElasticLoadBalancingV2::Listener', Properties, Metadata } });
const https = (SslPolicy?: unknown) => listener({ Protocol: 'HTTPS', Port: 443, SslPolicy });

test('QS-ELB-01 accepts only approved policies and fails closed', () => {
  assert.deepEqual(ids(https(RES_PQ)), []);
  for (const bad of [undefined, 'ELBSecurityPolicy-2016-08', 'ELBSecurityPolicy-TLS13-1-2-Res-2021-06',
    'ELBSecurityPolicy-TLS13-1-2-Ext2-PQ-2025-09', 'ELBSecurityPolicy-TLS13-1-0-PQ-2025-09', { Ref: 'Param' }]) {
    assert.deepEqual(ids(https(bad)), ['QS-ELB-01'], JSON.stringify(bad));
  }
  assert.deepEqual(ids(https(RES_PQ), { mode: 'strict' }), ['QS-ELB-01']);
  assert.deepEqual(ids(https(TLS13_PQ), { mode: 'strict' }), []);
  assert.deepEqual(ids(https(RES_PQ), { fips: true }), ['QS-ELB-01']);
  assert.deepEqual(ids(https('Custom'), { additionalElbPolicies: ['Custom'] }), []);
  assert.deepEqual(ids(listener({ Protocol: 'TLS', Port: 443 })), ['QS-ELB-01']);
});

test('QS-ELB-02 blocks HTTP forwarding, including through listener rules', () => {
  const redirect = [{ Type: 'redirect', RedirectConfig: { Protocol: 'HTTPS', StatusCode: 'HTTP_301' } }];
  const http = { Protocol: 'HTTP', Port: 80 };
  assert.deepEqual(ids(listener({ ...http, DefaultActions: redirect })), []);
  assert.deepEqual(ids(listener({ ...http, DefaultActions: [{ Type: 'forward' }] })), ['QS-ELB-02']);
  assert.deepEqual(ids(listener({ ...http, DefaultActions: [{ Type: 'redirect', RedirectConfig: { Protocol: 'HTTP' } }] })), ['QS-ELB-02']);
  const hidden = {
    ...listener({ ...http, DefaultActions: redirect }),
    Rule: { Type: 'AWS::ElasticLoadBalancingV2::ListenerRule', Properties: { ListenerArn: { Ref: 'R' }, Actions: [{ Type: 'forward' }] } },
  };
  assert.deepEqual(ids(hidden), ['QS-ELB-02']);
});

const CFN_IF = (yes: unknown, no: unknown = { Ref: 'AWS::NoValue' }) => ({ 'Fn::If': ['Cond', yes, no] });

test('Listeners with a missing or computed protocol fail closed', () => {
  const forward = [{ Type: 'forward' }];
  const redirect = [{ Type: 'redirect', RedirectConfig: { Protocol: 'HTTPS' } }];
  for (const Protocol of [undefined, { Ref: 'Param' }, CFN_IF('HTTPS', 'HTTP')]) {
    const l = (o: object) => ids(listener({ LoadBalancerArn: 'arn', Port: 443, Protocol, ...o }));
    assert.deepEqual(l({ DefaultActions: forward }), ['QS-ELB-01', 'QS-ELB-02'], JSON.stringify(Protocol));
    assert.deepEqual(l({ DefaultActions: forward, SslPolicy: RES_PQ }), ['QS-ELB-02']);
    assert.deepEqual(l({ DefaultActions: redirect, SslPolicy: RES_PQ }), []);
  }
  assert.match(run(listener({ Port: 443 }))[0].message, /Protocol is not set/);
  // Both branches are known, so only the rule that applies to them reports.
  assert.deepEqual(ids(listener({ Port: 443, Protocol: CFN_IF('HTTPS', 'TLS'), DefaultActions: forward })), ['QS-ELB-01']);
  assert.deepEqual(ids(listener({ Port: 5432, Protocol: CFN_IF('TCP', 'UDP'), DefaultActions: forward })), []);
  const rule = {
    ...listener({ Port: 443, Protocol: { Ref: 'Param' }, SslPolicy: RES_PQ, DefaultActions: redirect }),
    Rule: { Type: 'AWS::ElasticLoadBalancingV2::ListenerRule', Properties: { ListenerArn: { Ref: 'R' }, Actions: forward } },
  };
  assert.deepEqual(run(rule).map((f) => f.logicalId), ['Rule']);
  assert.deepEqual(ids(listener({ Protocol: 'TCP', Port: { Ref: 'Param' } })), ['QS-ELB-05']);
  assert.deepEqual(ids({ R: { Type: 'AWS::ElasticLoadBalancingV2::LoadBalancer', Properties: { Type: { Ref: 'Param' } } } }), ['QS-ELB-04']);
});

test('Gateway Load Balancer listeners need no protocol', () => {
  const on = (Type: string, o: object = {}) => ids({
    LB: { Type: 'AWS::ElasticLoadBalancingV2::LoadBalancer', Properties: { Type } },
    ...listener({ LoadBalancerArn: { Ref: 'LB' }, DefaultActions: [{ Type: 'forward' }], ...o }),
  }).filter((id) => id !== 'QS-ELB-04');
  assert.deepEqual(on('gateway'), []);
  assert.deepEqual(on('application'), ['QS-ELB-01', 'QS-ELB-02']);
  assert.deepEqual(ids(listener({ LoadBalancerArn: 'arn', DefaultActions: [{ Type: 'forward' }] })), []);
  assert.deepEqual(ids(listener({})), ['QS-ELB-01', 'QS-ELB-02']);
});

test('CNSA 2.0 interop policies are approved for ALB listeners only', () => {
  const tls12 = 'ELBSecurityPolicy-TLS13-1-2-CNSA2-INTEROP2-FIPS-PQ-2026-07';
  const tls13 = 'ELBSecurityPolicy-TLS13-1-3-CNSA2-INTEROP1-FIPS-PQ-2026-07';
  for (const policy of [tls12, tls13]) {
    assert.deepEqual(ids(https(policy)), []);
    assert.deepEqual(ids(https(policy), { fips: true }), []);
    assert.deepEqual(ids(listener({ Protocol: 'TLS', Port: 443, SslPolicy: policy })), ['QS-ELB-01']);
    assert.ok(JSON.stringify(listenerScp()).includes(policy));
  }
  assert.deepEqual(ids(https(tls12), { mode: 'strict' }), ['QS-ELB-01']);
  assert.deepEqual(ids(https(tls13), { mode: 'strict' }), []);
  // Backend-only policy: AWS does not allow it on a listener.
  assert.deepEqual(ids(https('ELBSecurityPolicy-TLS13-1-2-CNSA2-INTEROP3-FIPS-PQ-2026-07')), ['QS-ELB-01']);
});

test('QS-ELB-03 to 06', () => {
  const tg = (Properties: object) => ids({ R: { Type: 'AWS::ElasticLoadBalancingV2::TargetGroup', Properties } });
  assert.deepEqual(tg({ Protocol: 'HTTPS' }), []);
  assert.deepEqual(tg({ TargetType: 'lambda' }), []);
  assert.deepEqual(tg({ Protocol: 'HTTP' }), ['QS-ELB-03']);
  const lb = (Properties: object) => ids({ R: { Type: 'AWS::ElasticLoadBalancingV2::LoadBalancer', Properties } });
  assert.deepEqual(lb({}), ['QS-ELB-04']);
  assert.deepEqual(lb({ LoadBalancerAttributes: [{ Key: 'connection_logs.s3.enabled', Value: 'true' }] }), []);
  assert.deepEqual(lb({ Type: 'network', LoadBalancerAttributes: [{ Key: 'connection_logs.s3.enabled', Value: 'true' }] }), ['QS-ELB-04']);
  assert.deepEqual(ids(listener({ Protocol: 'TCP', Port: 443 })), ['QS-ELB-05']);
  assert.deepEqual(ids(listener({ Protocol: 'TCP', Port: 5432 })), []);
  assert.deepEqual(ids({ R: { Type: 'AWS::ElasticLoadBalancing::LoadBalancer' } }), ['QS-ELB-06']);
});

test('QS-ELB-03 follows a TLS listener to a plaintext target group', () => {
  const G = (Protocol: unknown) => ({ G: { Type: 'AWS::ElasticLoadBalancingV2::TargetGroup', Properties: { Protocol } } });
  const nlb = (Protocol: unknown, group: unknown, DefaultActions: unknown = [{ Type: 'forward', TargetGroupArn: { Ref: 'G' } }]) =>
    ids({ ...listener({ Protocol, Port: 443, SslPolicy: Protocol === 'TCP' ? undefined : RES_PQ, DefaultActions }), ...G(group) });
  assert.deepEqual(nlb('TLS', 'TLS'), []);
  assert.deepEqual(nlb('TCP', 'TCP'), ['QS-ELB-05']);
  for (const g of ['TCP', 'TCP_UDP', CFN_IF('TLS', 'TCP')]) assert.deepEqual(nlb('TLS', g), ['QS-ELB-03'], JSON.stringify(g));
  const weighted = { TargetGroups: [{ TargetGroupArn: { Ref: 'G' } }] };
  for (const ForwardConfig of [weighted, CFN_IF(weighted)]) assert.deepEqual(nlb('TLS', 'TCP', [{ Type: 'forward', ForwardConfig }]), ['QS-ELB-03']);
  assert.deepEqual(ids(G(CFN_IF('HTTPS', 'TLS'))), []);
});

test('QS-ELB-05 covers QUIC and conditional protocols', () => {
  for (const Protocol of ['QUIC', 'TCP_QUIC', CFN_IF('TCP', 'UDP')]) assert.deepEqual(ids(listener({ Protocol, Port: 443 })), ['QS-ELB-05'], JSON.stringify(Protocol));
  assert.deepEqual(ids(https(CFN_IF(RES_PQ, TLS13_PQ))), []);
  assert.deepEqual(ids(https(CFN_IF(RES_PQ))), ['QS-ELB-01']);
  assert.deepEqual(ids({ R: { Type: 'AWS::ElasticLoadBalancingV2::LoadBalancer', Properties: { LoadBalancerAttributes: [null] } } }), ['QS-ELB-04']);
});

test('CloudFront', () => {
  const dist = (o: { min?: string; viewer?: string; origin?: string; tls?: string[] } = {}) => ({
    R: { Type: 'AWS::CloudFront::Distribution', Properties: { DistributionConfig: {
      ViewerCertificate: { AcmCertificateArn: 'arn', MinimumProtocolVersion: o.min ?? 'TLSv1.2_2025' },
      DefaultCacheBehavior: { ViewerProtocolPolicy: o.viewer ?? 'https-only' },
      Origins: [{ CustomOriginConfig: { OriginProtocolPolicy: o.origin ?? 'https-only', OriginSSLProtocols: o.tls ?? ['TLSv1.2'] } }, { S3OriginConfig: {} }],
    } } },
  });
  assert.deepEqual(ids(dist()), []);
  assert.deepEqual(ids(dist(), { mode: 'strict' }), ['QS-CF-01']);
  assert.deepEqual(ids(dist({ min: 'TLSv1.2_2018' })), ['QS-CF-01']);
  assert.deepEqual(ids(dist({ viewer: 'allow-all' })), ['QS-CF-02']);
  assert.deepEqual(ids(dist({ origin: 'http-only' })), ['QS-CF-02']);
  assert.deepEqual(ids(dist({ tls: ['TLSv1', 'TLSv1.2'] })), ['QS-CF-02']);
  const noCert = dist();
  delete (noCert.R.Properties.DistributionConfig as any).ViewerCertificate;
  assert.deepEqual(ids(noCert), ['QS-CF-01']);
});

test('CloudFront conditions are checked on both branches', () => {
  const good = { ViewerProtocolPolicy: 'https-only' };
  const bad = { ViewerProtocolPolicy: 'allow-all' };
  const custom = (OriginProtocolPolicy: string) => ({ OriginProtocolPolicy, OriginSSLProtocols: ['TLSv1.2'] });
  const dist = (o: object) => ids({ R: { Type: 'AWS::CloudFront::Distribution', Properties: { DistributionConfig: {
    ViewerCertificate: { AcmCertificateArn: 'arn', MinimumProtocolVersion: 'TLSv1.2_2025' }, DefaultCacheBehavior: good, ...o } } } });
  for (const CacheBehaviors of [CFN_IF([good]), [CFN_IF(good)], CFN_IF([good], CFN_IF([], [good])), { Ref: 'AWS::NoValue' }]) {
    assert.deepEqual(dist({ CacheBehaviors }), [], JSON.stringify(CacheBehaviors));
  }
  for (const CacheBehaviors of [CFN_IF([bad]), CFN_IF([good], [bad]), [good, CFN_IF(bad)], { Ref: 'Param' }, [{ 'Fn::FindInMap': ['a', 'b', 'c'] }], [CFN_IF(good, { Ref: 'Param' })]]) {
    assert.deepEqual(dist({ CacheBehaviors }), ['QS-CF-02'], JSON.stringify(CacheBehaviors));
  }
  for (const Origins of [CFN_IF([{ S3OriginConfig: {} }]), [{ CustomOriginConfig: CFN_IF(custom('https-only')) }]]) {
    assert.deepEqual(dist({ Origins }), [], JSON.stringify(Origins));
  }
  for (const Origins of [CFN_IF([{ CustomOriginConfig: custom('http-only') }]), [{ CustomOriginConfig: CFN_IF(custom('https-only'), custom('http-only')) }], { Ref: 'Param' }]) {
    assert.deepEqual(dist({ Origins }), ['QS-CF-02'], JSON.stringify(Origins));
  }
});

test('QS-CF-01 rejects the default certificate, whose minimum version is ignored', () => {
  const NO = { Ref: 'AWS::NoValue' };
  const cert = (ViewerCertificate: unknown) => ids({ R: { Type: 'AWS::CloudFront::Distribution', Properties: { DistributionConfig: {
    ViewerCertificate, DefaultCacheBehavior: { ViewerProtocolPolicy: 'https-only' } } } } }, { mode: 'strict' });
  const min = { MinimumProtocolVersion: 'TLSv1.3_2025' };
  const custom = { AcmCertificateArn: { Ref: 'Cert' }, ...min };
  for (const ok of [custom, { IamCertificateId: 'x', ...min }, { ...custom, CloudFrontDefaultCertificate: false }, CFN_IF(custom, custom),
    { ...min, AcmCertificateArn: CFN_IF('a'), IamCertificateId: CFN_IF(NO, 'i') }]) {
    assert.deepEqual(cert(ok), [], JSON.stringify(ok));
  }
  for (const bad of [min, { ...min, AcmCertificateArn: CFN_IF('arn') }, { ...min, AcmCertificateArn: CFN_IF('a'), IamCertificateId: CFN_IF('i') }, { CloudFrontDefaultCertificate: true, ...min }, { CloudFrontDefaultCertificate: 'true', ...min }, CFN_IF(custom),
    { ...min, AcmCertificateArn: CFN_IF('arn'), CloudFrontDefaultCertificate: CFN_IF(NO, true) }, { ...custom, CloudFrontDefaultCertificate: { Ref: 'P' } }]) {
    assert.deepEqual(cert(bad), ['QS-CF-01'], JSON.stringify(bad));
  }
  const legacy = { R: { Type: 'AWS::CloudFront::Distribution', Properties: { DistributionConfig: { ViewerCertificate: custom,
    DefaultCacheBehavior: { ViewerProtocolPolicy: 'https-only' }, CustomOrigin: { OriginProtocolPolicy: 'http-only' } } } } };
  assert.deepEqual(ids(legacy), ['QS-CF-02']);
});

test('API Gateway', () => {
  const good = { SecurityPolicy: 'SecurityPolicy_TLS13_1_2_PFS_PQ_2025_09', EndpointAccessMode: 'BASIC', EndpointConfiguration: { Types: ['REGIONAL'] } };
  const domain = (o: object) => ids({ R: { Type: 'AWS::ApiGateway::DomainName', Properties: { ...good, ...o } } });
  assert.deepEqual(domain({}), []);
  assert.deepEqual(domain({ SecurityPolicy: 'TLS_1_2' }), ['QS-APIGW-01']);
  assert.deepEqual(domain({ EndpointConfiguration: { Types: ['EDGE'] } }), ['QS-APIGW-01']);
  assert.deepEqual(domain({ EndpointAccessMode: undefined }), ['QS-APIGW-01']);
  assert.deepEqual(ids({ R: { Type: 'AWS::ApiGateway::RestApi' } }), ['QS-APIGW-01']);
  assert.deepEqual(ids({ R: { Type: 'AWS::ApiGateway::RestApi', Properties: { DisableExecuteApiEndpoint: true } } }), []);
  assert.deepEqual(ids({ R: { Type: 'AWS::ApiGatewayV2::Api' } }), ['QS-APIGW-02']);
});

const PG = { ssl_groups: 'X25519MLKEM768:X25519', 'rds.force_ssl': '1', ssl_min_protocol_version: 'TLSv1.3' };
const db = (props: object, params: object | null = PG) => ({
  ...(params ? { G: { Type: 'AWS::RDS::DBParameterGroup', Properties: { Parameters: params } } } : {}),
  R: { Type: 'AWS::RDS::DBInstance', Properties: {
    Engine: 'postgres', EngineVersion: '18.3', StorageEncrypted: true, PubliclyAccessible: false,
    DBParameterGroupName: { Ref: 'G' }, ...props } },
});

test('QS-RDS-01 engine versions', () => {
  const v = (Engine: string, EngineVersion: unknown) =>
    ids(db({ Engine, EngineVersion }, { ...PG, require_secure_transport: 'ON', tls_version: 'TLSv1.3' })).includes('QS-RDS-01');
  for (const [e, good] of [['postgres', '18'], ['mysql', '8.4.11'], ['mysql', '9.7.0'], ['mariadb', '12.3.3'],
    ['aurora-postgresql', '18.3'], ['aurora-mysql', '8.0.mysql_aurora.3.14.0'], ['aurora-mysql', '8.4.mysql_aurora.8.4.8']]) {
    assert.equal(v(e, good), false, `${e} ${good}`);
  }
  for (const [e, bad] of [['postgres', '17.9'], ['mysql', '8.4.10'], ['mysql', '8.4'], ['mariadb', '11.8.9'],
    ['aurora-mysql', '8.0.mysql_aurora.3.13.9'], ['aurora-mysql', '8.4.mysql_aurora.8.4.7'], ['oracle-ee', '19'], ['postgres', undefined]] as const) {
    assert.equal(v(e, bad), true, `${e} ${bad}`);
  }
});

test('QS-RDS-02 parameters', () => {
  assert.deepEqual(ids(db({})), []);
  assert.deepEqual(ids(db({}, { ...PG, ssl_groups: 'X25519MLKEM768,X25519' })), []);
  assert.deepEqual(ids(db({}, null)), ['QS-RDS-02']);
  for (const o of [{ ssl_groups: undefined }, { ssl_groups: 'X25519:X25519MLKEM768' }, { 'rds.force_ssl': '0' }, { ssl_min_protocol_version: 'TLSv1' }]) {
    assert.deepEqual(ids(db({}, { ...PG, ...o })), ['QS-RDS-02'], JSON.stringify(o));
  }
  assert.deepEqual(ids(db({}), { mode: 'strict' }), ['QS-RDS-02']);
  assert.deepEqual(ids(db({}, { ...PG, ssl_groups: 'X25519MLKEM768:SecP256r1MLKEM768' }), { mode: 'strict' }), []);
  const my = (params: object, o?: GuardrailOptions) => ids(db({ Engine: 'mysql', EngineVersion: '8.4.11' }, params), o);
  assert.deepEqual(my({ require_secure_transport: 'ON', tls_version: 'TLSv1.2,TLSv1.3' }), []);
  assert.deepEqual(my({ require_secure_transport: 'ON', tls_version: 'TLSv1.2,TLSv1.3' }, { mode: 'strict' }), ['QS-RDS-02']);
  assert.deepEqual(my({ require_secure_transport: 'ON', tls_version: 'TLSv1.2' }), ['QS-RDS-02']);
  assert.deepEqual(my({ tls_version: 'TLSv1.3' }), ['QS-RDS-02']);
});

test('QS-RDS-03 exposure, and cluster members inherit cluster settings', () => {
  assert.deepEqual(ids(db({ PubliclyAccessible: true })), ['QS-RDS-03']);
  assert.deepEqual(ids(db({ PubliclyAccessible: undefined })), ['QS-RDS-03']);
  assert.deepEqual(ids(db({ StorageEncrypted: undefined })), ['QS-RDS-03']);
  assert.deepEqual(ids({ R: { Type: 'AWS::RDS::DBInstance', Properties: { DBClusterIdentifier: { Ref: 'C' }, PubliclyAccessible: false } } }), []);
});

test('An empty or conditional cluster identifier does not skip the database checks', () => {
  const weak = (DBClusterIdentifier: unknown) => ids(db({ EngineVersion: '13.1', StorageEncrypted: false, DBClusterIdentifier }, null));
  for (const v of [undefined, null, { Ref: 'AWS::NoValue' }, CFN_IF({ Ref: 'C' })]) {
    assert.deepEqual(weak(v), ['QS-RDS-01', 'QS-RDS-02', 'QS-RDS-03'], JSON.stringify(v));
  }
  assert.deepEqual(weak(CFN_IF({ Ref: 'C' }, 'other')), []);
});

test('Read replicas inherit from a source in the same template', () => {
  const replica = (source: object, o: object = {}) => ({ Type: 'AWS::RDS::DBInstance', Properties: { SourceDBInstanceIdentifier: source, PubliclyAccessible: false, ...o } });
  const arn = (id: string) => ({ 'Fn::Join': ['', ['arn:aws:rds:', { Ref: 'AWS::Region' }, ':db:', { Ref: id }]] });
  const good = db({});
  assert.deepEqual(ids({ ...good, Rep: replica({ Ref: 'R' }) }), []);
  assert.deepEqual(ids({ ...good, Rep: replica(arn('R')), Second: replica({ 'Fn::GetAtt': ['Rep', 'DBInstanceArn'] }) }), []);
  const only = (resources: Record<string, any>) => run(resources).filter((f) => f.logicalId === 'Rep');
  const failed = (resources: Record<string, any>) => [...new Set(only(resources).map((f) => f.ruleId))].sort();
  assert.deepEqual(failed({ ...good, Rep: replica({ Ref: 'R' }, { PubliclyAccessible: true }) }), ['QS-RDS-03']);
  assert.deepEqual(failed({ ...good, Rep: replica({ Ref: 'R' }, { EngineVersion: '17.1' }) }), ['QS-RDS-01']);
  assert.deepEqual(failed({ ...db({ EngineVersion: '13.1', StorageEncrypted: false }, null), Rep: replica({ Ref: 'R' }) }), ['QS-RDS-01', 'QS-RDS-02', 'QS-RDS-03']);
  const outside = only({ Rep: replica({ Ref: 'Param' }) });
  assert.equal(outside.length, 3);
  assert.ok(outside.every((f) => /source that is not in this template/.test(f.message)));
  assert.equal(failed({ Rep: replica({ Ref: 'Rep' }) }).length, 3); // a loop must end
  // Encryption comes from the source, so the replica's own value proves nothing.
  const pinned = { Engine: 'postgres', EngineVersion: '18.3', StorageEncrypted: true, DBParameterGroupName: { Ref: 'G' } };
  assert.deepEqual(failed({ ...good, Rep: replica({ Ref: 'Param' }, pinned) }), ['QS-RDS-03']);
  assert.deepEqual(failed({ ...good, Rep: replica(CFN_IF('other'), pinned) }), ['QS-RDS-03']);
  assert.deepEqual(failed({ ...db({ StorageEncrypted: false }), Rep: replica({ Ref: 'R' }, pinned) }), ['QS-RDS-03']);
  for (const key of ['SourceDbiResourceId', 'SourceDbClusterResourceId', 'SourceDBInstanceAutomatedBackupsArn']) {
    assert.deepEqual(ids(db({ [key]: 'x' })), ['QS-RDS-03'], key);
  }
  // A point-in-time restore gets the default parameter group.
  for (const o of [{ UseLatestRestorableTime: true }, { UseLatestRestorableTime: CFN_IF(true) }, { RestoreTime: '2026-12-01T00:00:00Z' }]) {
    assert.deepEqual(failed({ ...good, Rep: replica({ Ref: 'R' }, o) }), ['QS-RDS-02'], JSON.stringify(o));
    assert.deepEqual(failed({ ...good, Rep: replica({ Ref: 'R' }, { ...o, DBParameterGroupName: { Ref: 'G' } }) }), []);
  }
  assert.deepEqual(failed({ ...good, Rep: replica({ Ref: 'R' }, { UseLatestRestorableTime: false }) }), []);
  // A replica of a cluster gets the default parameter group, not the one of the cluster.
  const cluster = { ...good, R: { Type: 'AWS::RDS::DBCluster', Properties: { ...good.R.Properties, PubliclyAccessible: undefined } } };
  const fromCluster = (o: object) => failed({ ...cluster, Rep: { Type: 'AWS::RDS::DBInstance', Properties: { SourceDBClusterIdentifier: { Ref: 'R' }, PubliclyAccessible: false, ...o } } });
  assert.deepEqual(fromCluster({}), ['QS-RDS-02']);
  assert.deepEqual(fromCluster({ DBParameterGroupName: { Ref: 'G' } }), []);
});

test('Resources inside Fn::ForEach are checked, and unreadable ones are reported', () => {
  const loop = (SslPolicy: unknown) => ['Name', ['A', 'B'], { 'Listener${Name}': { Type: 'AWS::ElasticLoadBalancingV2::Listener', Properties: { Protocol: 'HTTPS', Port: 443, SslPolicy } } }];
  assert.deepEqual(ids({ 'Fn::ForEach::L': loop(RES_PQ) }), []);
  for (const bad of [undefined, { Ref: 'Name' }]) assert.deepEqual(ids({ 'Fn::ForEach::L': loop(bad) }), ['QS-ELB-01']);
  assert.deepEqual(ids({ 'Fn::ForEach::Outer': ['X', ['1'], { 'Fn::ForEach::L': loop(undefined) }] }), ['QS-ELB-01']);
  // The same name in two loops must not hide the first one.
  assert.deepEqual(ids({ 'Fn::ForEach::L': loop(undefined), 'Fn::ForEach::M': loop(RES_PQ) }), ['QS-ELB-01']);
  // The loop variable is replaced in plain strings, &{}, Ref and Fn::Sub.
  const each = (list: unknown, Properties: object, extra: object = {}) => ids({ 'Fn::ForEach::L': ['P', list, { 'L&{P}': { Type: 'AWS::ElasticLoadBalancingV2::Listener', Properties }, ...extra }] });
  const old = 'ELBSecurityPolicy-2016-08';
  assert.deepEqual(each(['HTTPS'], { Protocol: '${P}', Port: 443, SslPolicy: old }), ['QS-ELB-01']);
  assert.deepEqual(each({ Ref: 'List' }, { Protocol: '${P}', Port: 443, SslPolicy: old }), ['QS-ELB-01', 'QS-ELB-02']);
  assert.deepEqual(each([RES_PQ, TLS13_PQ], { Protocol: 'HTTPS', Port: 443, SslPolicy: { Ref: 'P' } }), []);
  assert.deepEqual(each([RES_PQ, old], { Protocol: 'HTTPS', Port: 443, SslPolicy: { Ref: 'P' } }), ['QS-ELB-01']);
  for (const list of [['443'], [443], { Ref: 'List' }]) assert.deepEqual(each(list, { Protocol: 'TCP', Port: '${P}' }), ['QS-ELB-05']);
  const forward = (Ref: unknown) => ({ Protocol: 'TLS', Port: 443, SslPolicy: RES_PQ, DefaultActions: [{ Type: 'forward', TargetGroupArn: { Ref } }] });
  for (const ref of ['Tg${P}', { 'Fn::Sub': 'Tg${P}' }]) assert.deepEqual(each({ Ref: 'List' }, forward(ref), { 'Tg${P}': { Type: 'AWS::ElasticLoadBalancingV2::TargetGroup', Properties: { Protocol: 'TCP' } } }), ['QS-ELB-03']);
  const group = { 'Tg${P}': { Type: 'AWS::ElasticLoadBalancingV2::TargetGroup', Properties: { Protocol: 'TCP' } } };
  for (const ref of ['Tg${P}', { 'Fn::Sub': 'Tg${P}' }]) assert.deepEqual(each(['A', 'B'], forward(ref), group), ['QS-ELB-03']);
  const odd = { 'Fn::ForEach::Bad': 'x', 'Fn::Transform': { Name: 'AWS::Include' }, N: null, D: { Type: 'AWS::ApiGateway::DomainNameV2' } };
  assert.equal(evaluateTemplate({ Resources: odd as any }, 't.json').notEvaluated.length, 4);
});

test('Keys and CAs warn in transition and block in strict', () => {
  const key = (KeySpec?: string) => ({ R: { Type: 'AWS::KMS::Key', Properties: { KeySpec } } });
  for (const ok of [undefined, 'SYMMETRIC_DEFAULT', 'HMAC_256', 'ML_DSA_65', 'ML_KEM_768']) assert.deepEqual(run(key(ok)), []);
  assert.equal(run(key('ECC_NIST_P256'))[0].severity, 'warning');
  assert.equal(run(key('RSA_4096'), { mode: 'strict' })[0].severity, 'error');
  const ca = (KeyAlgorithm: string) => ids({ R: { Type: 'AWS::ACMPCA::CertificateAuthority', Properties: { KeyAlgorithm } } });
  assert.deepEqual(ca('ML_DSA_65'), []);
  assert.deepEqual(ca('RSA_2048'), ['QS-PCA-01']);
});

test('Exceptions must be complete, short-lived, current and for the right rule', () => {
  const valid = { ruleId: 'QS-ELB-01', reason: 'Partner cannot support ML-KEM until Q1', owner: 'payments', approvedOn: '2026-12-01', expiresOn: '2027-02-01' };
  const status = (o: object, max?: number) =>
    run(listener({ Protocol: 'HTTPS' }, { QuantumSafeExceptions: [{ ...valid, ...o }] }), { maxExceptionDays: max })[0].status;
  assert.equal(status({}), 'excepted');
  assert.equal(status({ expiresOn: '2026-12-25' }), 'excepted');
  for (const o of [{ expiresOn: '2026-12-24' }, { expiresOn: '2028-01-01' }, { expiresOn: '2027-02-31' }, { approvedOn: '2027-01-01' },
    { reason: 'because' }, { owner: '' }, { ruleId: 'QS-ELB-02' }]) {
    assert.equal(status(o), 'violation', JSON.stringify(o));
  }
  assert.equal(status({}, 30), 'violation');
});

test('Uncovered endpoint types are reported, not passed', () => {
  const r = evaluateTemplate({ Resources: { U: { Type: 'AWS::Lambda::Url' } } }, 't.json');
  assert.deepEqual([r.checks, r.notEvaluated.length], [0, 1]);
});

test('Every rule is mapped, and SCPs fit the 5,120 character limit', () => {
  assert.equal(new Set(RULES.map((r) => r.id)).size, RULES.length);
  for (const r of RULES) assert.ok(r.nist.sp80053.length && r.nist.csf.length && r.nist.publications.length && r.nist.rationale, r.id);
  const scp = listenerScp({ exemptPrincipalArns: ['arn:aws:iam::*:role/BreakGlass'] });
  assert.ok(JSON.stringify(scp).length < 5120);
  assert.ok(scp.Statement.every((s) => s.Effect === 'Deny' && 'ArnNotLike' in s.Condition));
});
