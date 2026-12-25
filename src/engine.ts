import { approvedApiPolicies, approvedElbPolicies } from './policies';
import { KNOWN_UNCOVERED, RULE_IDS, RULES } from './rules';
import type {
  CfnTemplate, Evaluation, Finding, GuardrailOptions, RiskException, RuleContext,
} from './types';

export const EXCEPTION_METADATA_KEY = 'QuantumSafeExceptions';
const DAY = 86_400_000;

/** Parses YYYY-MM-DD strictly, rejecting dates such as 2026-02-31. */
function parseDate(value: unknown): number {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return NaN;
  const time = Date.parse(`${value}T00:00:00Z`);
  return !Number.isNaN(time) && new Date(time).toISOString().startsWith(value) ? time : NaN;
}

/** Returns why an exception is not valid, or undefined if it is. */
export function exceptionProblem(e: RiskException, o: GuardrailOptions = {}): string | undefined {
  if (!RULE_IDS.includes(e?.ruleId)) return `unknown rule ${e?.ruleId}`;
  if (typeof e.reason !== 'string' || e.reason.trim().length < 20) return 'reason must be at least 20 characters';
  if (typeof e.owner !== 'string' || !e.owner.trim()) return 'owner is required';
  const from = parseDate(e.approvedOn);
  const to = parseDate(e.expiresOn);
  if (Number.isNaN(from) || Number.isNaN(to)) return 'approvedOn and expiresOn must be valid YYYY-MM-DD dates';
  const now = (o.now ?? new Date()).getTime();
  const max = o.maxExceptionDays ?? 180;
  if (from > now) return 'approvedOn is in the future';
  if (to < from) return 'expiresOn is before approvedOn';
  if ((to - from) / DAY > max) return `lasts longer than ${max} days`;
  if (now >= to + DAY) return `expired on ${e.expiresOn}`;
  return undefined;
}

export function evaluateTemplate(template: CfnTemplate, templatePath: string, o: GuardrailOptions = {}): Evaluation {
  const resources = template.Resources ?? {};
  const mode = o.mode ?? 'transition';
  const ctx: RuleContext = {
    mode,
    fips: o.fips ?? false,
    elbPolicies: approvedElbPolicies(o),
    apiPolicies: approvedApiPolicies(o),
    resolve(value: any) {
      const getAtt = value?.['Fn::GetAtt'];
      const id = value?.Ref ?? (Array.isArray(getAtt) ? getAtt[0] : typeof getAtt === 'string' ? getAtt.split('.')[0] : undefined);
      return typeof id === 'string' && Object.hasOwn(resources, id) ? resources[id] : undefined;
    },
  };
  const findings: Finding[] = [];
  const notEvaluated: Evaluation['notEvaluated'] = [];
  let checks = 0;

  for (const [logicalId, resource] of Object.entries(resources)) {
    if (KNOWN_UNCOVERED.has(resource.Type)) {
      notEvaluated.push({ logicalId, resourceType: resource.Type, templatePath });
    }
    const listed = resource.Metadata?.[EXCEPTION_METADATA_KEY];
    const exceptions: RiskException[] = Array.isArray(listed) ? listed : [];

    for (const rule of RULES) {
      if (!rule.resourceTypes.includes(resource.Type)) continue;
      checks++;
      const candidates = exceptions.filter((e) => e?.ruleId === rule.id);
      const valid = candidates.find((e) => !exceptionProblem(e, o));
      const rejected = !valid && candidates.length ? ` Exception ignored: ${exceptionProblem(candidates[0], o)}.` : '';
      for (const problem of rule.check(resource.Properties ?? {}, ctx, resource)) {
        findings.push({
          ruleId: rule.id,
          severity: mode === 'strict' ? 'error' : rule.severity,
          status: valid ? 'excepted' : 'violation',
          logicalId,
          resourceType: resource.Type,
          templatePath,
          path: problem.path,
          message: problem.message + rejected,
          exception: valid,
        });
      }
    }
  }
  return { findings, checks, notEvaluated };
}

export function merge(parts: Evaluation[]): Evaluation {
  return {
    findings: parts.flatMap((x) => x.findings),
    checks: parts.reduce((n, x) => n + x.checks, 0),
    notEvaluated: parts.flatMap((x) => x.notEvaluated),
  };
}

export const isBlocking = (f: Finding) => f.status === 'violation' && f.severity === 'error';
