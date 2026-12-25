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

test('CloudFront', () => {
  const dist = (o: { min?: string; viewer?: string; origin?: string; tls?: string[] } = {}) => ({
    R: { Type: 'AWS::CloudFront::Distribution', Properties: { DistributionConfig: {
      ViewerCertificate: { MinimumProtocolVersion: o.min ?? 'TLSv1.2_2025' },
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
    ViewerCertificate: { MinimumProtocolVersion: 'TLSv1.2_2025' }, DefaultCacheBehavior: good, ...o } } } });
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
