import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { App, NestedStack, Stack, Validations, aws_elasticloadbalancingv2 as elbv2, aws_kms as kms } from 'aws-cdk-lib';
import { acceptRisk, QuantumSafeGuardrails, QuantumSafeListenerScp } from '../src';

const node = (...args: string[]) => spawnSync(process.execPath, args, { encoding: 'utf8' });

/** Synthesizes in-process and returns the evidence file. */
function synth(build: (stack: Stack) => void) {
  const dir = mkdtempSync(join(tmpdir(), 'quantum-safe-'));
  const evidenceFile = join(dir, 'evidence', 'quantum-safe.json');
  const app = new App({ outdir: join(dir, 'out') });
  Validations.of(app).addPlugins(new QuantumSafeGuardrails({ evidenceFile }));
  build(new Stack(app, 'S'));
  const before = process.exitCode;
  try { app.synth(); } catch { /* a failed validation may throw; the evidence records the result */ }
  process.exitCode = before;
  return JSON.parse(readFileSync(evidenceFile, 'utf8'));
}
const listener = (scope: any) => new elbv2.CfnListener(scope, 'L', {
  loadBalancerArn: 'arn', protocol: 'HTTPS', port: 443, sslPolicy: elbv2.SslPolicy.TLS13_12_RES_PQ, defaultActions: [{ type: 'fixed-response' }],
});

test('compliant example synthesizes', () => {
  const r = node('dist/examples/compliant.js');
  assert.equal(r.status, 0, r.stdout + r.stderr);
  const e = JSON.parse(readFileSync('cdk.out.compliant/quantum-safe-evidence.json', 'utf8'));
  assert.equal(e.passed, true);
  assert.deepEqual(e.findings, []);
  assert.ok(e.checks >= 10);
});

test('non-compliant example is blocked with a non-zero exit code', () => {
  const r = node('dist/examples/noncompliant.js');
  assert.notEqual(r.status, 0);
  for (const id of ['QS-ELB-01', 'QS-ELB-03', 'QS-RDS-01', 'QS-RDS-02', 'QS-RDS-03', 'QS-APIGW-02']) {
    assert.match(r.stdout + r.stderr, new RegExp(id));
  }
});

test('property overrides cannot bypass the check', () => {
  assert.equal(synth((s) => listener(s)).passed, true);
  const e = synth((s) => listener(s).addPropertyOverride('SslPolicy', 'ELBSecurityPolicy-2016-08'));
  assert.equal(e.passed, false);
});

test('nested stacks are checked', () => {
  const e = synth((s) => listener(new NestedStack(s, 'N')).addPropertyDeletionOverride('SslPolicy'));
  assert.equal(e.passed, false);
});

test('acceptRisk records an exception and rejects targets it does not apply to', () => {
  const day = (n: number) => new Date(Date.now() + n * 86_400_000).toISOString().slice(0, 10);
  const risk = { ruleId: 'QS-ELB-01', reason: 'Legacy partner is migrating next quarter', owner: 'team', approvedOn: day(-1), expiresOn: day(30) };
  const e = synth((s) => { const l = listener(s); l.sslPolicy = 'ELBSecurityPolicy-2016-08'; acceptRisk(l, risk); });
  assert.equal(e.passed, true);
  assert.equal(e.findings[0].status, 'excepted');
  const stack = new Stack(new App(), 'T');
  assert.throws(() => acceptRisk(new kms.Key(stack, 'K'), risk), /no resource/);
});

test('native CDK acknowledgement cannot silence a guardrail', () => {
  const script = (extra: string) => `
    const { App, Stack, Validations, aws_elasticloadbalancingv2: e } = require('aws-cdk-lib');
    const { QuantumSafeGuardrails } = require('./dist/src');
    const app = new App({ outdir: '${mkdtempSync(join(tmpdir(), 'quantum-safe-ack-')).replaceAll('\\', '/')}' });
    Validations.of(app).addPlugins(new QuantumSafeGuardrails());
    const l = new e.CfnListener(new Stack(app, 'S'), 'L', { loadBalancerArn: 'arn', protocol: 'HTTPS', port: 443, defaultActions: [{ type: 'fixed-response' }] });
    ${extra}
    app.synth();`;
  const ack = (id: string) => `.acknowledge({ id: '${id}', reason: 'x' });`;
  const rule = 'cdk-quantum-safe-guardrails::QS-ELB-01';
  for (const extra of ['', `Validations.of(l)${ack(rule)}`, `Validations.of(app)${ack(rule)}`]) {
    const r = node('-e', script(extra));
    assert.notEqual(r.status, 0, extra || 'baseline');
    assert.match(r.stdout + r.stderr, /TLS listeners use an approved post-quantum policy/);
  }
});

test('SCP construct synthesizes', () => {
  const app = new App();
  const stack = new Stack(app, 'Org');
  new QuantumSafeListenerScp(stack, 'Scp', { targetIds: ['ou-abcd-11111111'] });
  const t = app.synth().getStackByName('Org').template;
  const [policy] = Object.values<any>(t.Resources);
  assert.equal(policy.Properties.Type, 'SERVICE_CONTROL_POLICY');
  assert.equal(policy.Properties.Content.Statement.length, 2);
});

test('CLI exit codes: 0 pass, 1 blocked, 2 bad input', () => {
  assert.equal(node('dist/src/cli.js', 'cdk.out.compliant/Compliant.template.json').status, 0);
  assert.equal(node('dist/src/cli.js', '--strict', 'cdk.out.compliant/Compliant.template.json').status, 1);
  assert.equal(node('dist/src/cli.js').status, 2);
  assert.equal(node('dist/src/cli.js', 'package.json').status, 2);
});
