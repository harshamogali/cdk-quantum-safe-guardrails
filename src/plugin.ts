import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { basename, dirname } from 'node:path';
import type { IPolicyValidationContext, IPolicyValidationPlugin, PolicyValidationPluginReport } from 'aws-cdk-lib';
import { evaluateTemplate, isBlocking, merge } from './engine';
import { RULE_IDS, RULES } from './rules';
import type { Evaluation, Finding, GuardrailOptions } from './types';

export interface QuantumSafeGuardrailsProps extends GuardrailOptions {
  /** Write a JSON record of every check, finding and exception to this path, for auditors. */
  readonly evidenceFile?: string;
}

export const VERSION = '0.2.0';

/** CDK validation plugin. Reads the final templates, so property overrides and CfnInclude are covered. */
export class QuantumSafeGuardrails implements IPolicyValidationPlugin {
  public readonly name = 'cdk-quantum-safe-guardrails';
  public readonly version = VERSION;
  public readonly ruleIds = RULE_IDS;

  constructor(private readonly props: QuantumSafeGuardrailsProps = {}) {}

  public validate(context: IPolicyValidationContext): PolicyValidationPluginReport {
    const result = merge(context.templatePaths.map((path) =>
      evaluateTemplate(JSON.parse(readFileSync(path, 'utf8')), path, this.props)));

    if (this.props.evidenceFile) {
      mkdirSync(dirname(this.props.evidenceFile), { recursive: true });
      writeFileSync(this.props.evidenceFile, JSON.stringify(evidence(result, this.props), null, 2) + '\n');
    }
    for (const f of result.findings.filter((x) => !isBlocking(x))) process.stderr.write(formatFinding(f) + '\n');
    for (const n of result.notEvaluated) {
      process.stderr.write(`[quantum-safe] NOT EVALUATED ${n.logicalId} (${n.resourceType}): no guardrail exists, review it by hand\n`);
    }

    const blocking = result.findings.filter(isBlocking);
    return {
      success: blocking.length === 0,
      pluginVersion: VERSION,
      violations: blocking.map((f) => {
        const rule = RULES.find((r) => r.id === f.ruleId)!;
        return {
          ruleName: rule.id,
          description: `${rule.title}. ${f.message}`,
          // CDK does not let Validations.acknowledge() suppress 'fatal' violations. Without this, a one-line
          // acknowledgement with no owner or expiry would bypass acceptRisk().
          severity: 'fatal',
          fix: rule.fix,
          ruleMetadata: { 'NIST SP 800-53': rule.nist.sp80053.join(', '), 'NIST CSF 2.0': rule.nist.csf.join(', ') },
          violatingResources: [{ resourceLogicalId: f.logicalId, templatePath: f.templatePath, locations: [f.path] }],
        };
      }),
    };
  }
}

export function formatFinding(f: Finding): string {
  const label = f.status === 'excepted'
    ? `EXCEPTED until ${f.exception!.expiresOn} (${f.exception!.owner})`
    : f.severity.toUpperCase();
  return `[quantum-safe] ${label} ${f.ruleId} ${f.logicalId}: ${f.message}`;
}

export function evidence(result: Evaluation, o: GuardrailOptions) {
  return {
    tool: 'cdk-quantum-safe-guardrails',
    version: VERSION,
    generatedAt: (o.now ?? new Date()).toISOString(),
    mode: o.mode ?? 'transition',
    fips: o.fips ?? false,
    passed: !result.findings.some(isBlocking),
    checks: result.checks,
    findings: result.findings.map((f) => ({
      ...f,
      templatePath: basename(f.templatePath),
      nist: { sp80053: RULES.find((r) => r.id === f.ruleId)!.nist.sp80053, csf: RULES.find((r) => r.id === f.ruleId)!.nist.csf },
    })),
    notEvaluated: result.notEvaluated.map((n) => ({ ...n, templatePath: basename(n.templatePath) })),
  };
}
