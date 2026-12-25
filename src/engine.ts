import { approvedApiPolicies, approvedElbPolicies } from './policies';
import { KNOWN_UNCOVERED, RULE_IDS, RULES } from './rules';
import type {
  CfnResourceJson, CfnTemplate, Evaluation, Finding, GuardrailOptions, RiskException, RuleContext,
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

/** Replaces a loop variable. Without a literal value, every string that uses it becomes an unknown. */
function substitute(node: any, id: string, value?: string): any {
  if (typeof node === 'string') {
    if (!node.includes(`\${${id}}`) && !node.includes(`&{${id}}`)) return node;
    if (value === undefined) return { 'Fn::Sub': node };
    return node.replaceAll(`\${${id}}`, () => value).replaceAll(`&{${id}}`, () => value.replace(/[^A-Za-z0-9]/g, ''));
  }
  if (Array.isArray(node)) return node.map((n) => substitute(n, id, value));
  if (!node || typeof node !== 'object') return node;
  if (value !== undefined && node.Ref === id) return value;
  if (value === undefined) {
    // Keep references to other resources of the same loop, which are stored under their unexpanded name.
    const name = (ref: any) => (typeof ref === 'string' ? ref : ref?.['Fn::Sub']);
    const uses = (ref: any) => typeof name(ref) === 'string' && substitute(name(ref), id) !== name(ref);
    if (uses(node.Ref)) return { Ref: name(node.Ref) };
    const att = node['Fn::GetAtt'];
    if (Array.isArray(att) && uses(att[0])) return { 'Fn::GetAtt': [name(att[0]), ...att.slice(1)] };
  }
  const out = Object.fromEntries(Object.entries(node).map(([k, v]) =>
    [value === undefined ? k : substitute(k, id, value), substitute(v, id, value)]));
  const text = out['Fn::Sub'];
  return value !== undefined && typeof text === 'string' && !text.includes('${') ? text : out;
}

/**
 * Expands each Fn::ForEach. If its list is not written out in the template, the body is read once and
 * values that use the loop variable are unknown, so the rules fail closed. Anything that is not a
 * readable resource, such as an AWS::Include transform, is returned in `unreadable`.
 */
function readResources(source: Record<string, any>) {
  const resources: Record<string, CfnResourceJson> = {};
  const unreadable: { logicalId: string; resourceType: string }[] = [];
  // Two unexpanded loops may use the same name, and neither may hide the other.
  const add = (id: string, value: CfnResourceJson) => {
    let name = id;
    for (let n = 2; Object.hasOwn(resources, name); n++) name = `${id}#${n}`;
    resources[name] = value;
  };
  for (const [id, value] of Object.entries(source)) {
    const isLoop = id.startsWith('Fn::ForEach');
    const [variable, list, body] = isLoop && Array.isArray(value) ? value : [];
    if (typeof variable === 'string' && body && typeof body === 'object') {
      const values: unknown[] = Array.isArray(list) ? list : [undefined];
      for (const v of values) {
        const inner = readResources(substitute(body, variable, typeof v === 'string' || typeof v === 'number' ? String(v) : undefined));
        Object.entries(inner.resources).forEach(([k, r]) => add(k, r));
        unreadable.push(...inner.unreadable);
      }
    } else if (!isLoop && value && typeof value === 'object' && typeof value.Type === 'string') {
      add(id, value);
    } else {
      unreadable.push({ logicalId: id, resourceType: id.startsWith('Fn::') ? id.split('::').slice(0, 2).join('::') : 'unknown type' });
    }
  }
  return { resources, unreadable };
}

export function evaluateTemplate(template: CfnTemplate, templatePath: string, o: GuardrailOptions = {}): Evaluation {
  const { resources, unreadable } = readResources(template.Resources ?? {});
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
  const notEvaluated: Evaluation['notEvaluated'] = unreadable.map((u) => ({ ...u, templatePath }));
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
