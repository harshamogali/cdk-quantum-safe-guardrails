export type Mode = 'transition' | 'strict';
export type Severity = 'error' | 'warning';

export interface GuardrailOptions {
  /**
   * transition: ML-KEM key exchange must be offered and preferred; restricted TLS 1.2 fallback is allowed.
   * strict: TLS 1.3 only wherever the service has such a policy, and every warning becomes an error.
   * Neither mode can require ML-KEM on a load balancer: every AWS policy also lists a classical group.
   * @default 'transition'
   */
  readonly mode?: Mode;
  /** Accept only FIPS policy variants on load balancers and API Gateway. @default false */
  readonly fips?: boolean;
  /** Extra ELB security policy names your organisation has reviewed and approved. */
  readonly additionalElbPolicies?: string[];
  /** Longest allowed gap between an exception's approval and expiry. @default 180 */
  readonly maxExceptionDays?: number;
  /** Clock used to expire exceptions. @default now */
  readonly now?: Date;
}

export interface CfnResourceJson {
  readonly Type: string;
  readonly Properties?: Record<string, any>;
  readonly Metadata?: Record<string, any>;
}
export interface CfnTemplate {
  readonly Resources?: Record<string, CfnResourceJson>;
}

/** What a rule reports about one resource: where, and what is wrong. */
export interface Problem {
  readonly path: string;
  readonly message: string;
}

export interface RuleContext {
  readonly mode: Mode;
  readonly fips: boolean;
  readonly elbPolicies: string[];
  readonly apiPolicies: string[];
  /** Look up the target of a Ref / Fn::GetAtt inside the same template. */
  resolve(value: unknown): CfnResourceJson | undefined;
}

export interface NistMapping {
  /** SP 800-53 Rev. 5 control identifiers. */
  readonly sp80053: string[];
  /** Cybersecurity Framework 2.0 subcategories. */
  readonly csf: string[];
  /** Algorithm and protocol publications behind the check. */
  readonly publications: string[];
  /** Why the check supports those controls. */
  readonly rationale: string;
}

export interface Rule {
  readonly id: string;
  readonly title: string;
  readonly resourceTypes: string[];
  /** Severity in transition mode. In strict mode everything is an error. */
  readonly severity: Severity;
  readonly fix: string;
  readonly nist: NistMapping;
  check(props: Record<string, any>, ctx: RuleContext, resource: CfnResourceJson): Problem[];
}

export interface Finding {
  readonly ruleId: string;
  readonly severity: Severity;
  readonly status: 'violation' | 'excepted';
  readonly logicalId: string;
  readonly resourceType: string;
  readonly templatePath: string;
  readonly path: string;
  readonly message: string;
  readonly exception?: RiskException;
}

export interface RiskException {
  /** Rule being excepted, for example QS-APIGW-02. */
  readonly ruleId: string;
  /** Why the risk is accepted and what compensates for it. */
  readonly reason: string;
  /** Person or team accountable for the risk. */
  readonly owner: string;
  /** ISO date, YYYY-MM-DD. */
  readonly approvedOn: string;
  /** ISO date, YYYY-MM-DD. The guardrail fails again after this day. */
  readonly expiresOn: string;
}

export interface Evaluation {
  readonly findings: Finding[];
  /** Number of resource/rule pairs checked. */
  readonly checks: number;
  /** Resources that expose TLS or hold keys but have no rule here. Never report these as passing. */
  readonly notEvaluated: { logicalId: string; resourceType: string; templatePath: string }[];
}
