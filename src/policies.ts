import type { GuardrailOptions } from './types';

/**
 * Approved TLS policies. Only TLS 1.3, plus TLS 1.2 limited to ECDHE with AES-GCM.
 * Policies such as Ext2-PQ and TLS13-1-0-PQ also offer ML-KEM, but still accept CBC, SHA-1,
 * static RSA or old TLS versions, so "has PQ in its name" is not the test.
 */
const ELB: { name: string; tls13Only: boolean; fips: boolean; albOnly?: boolean }[] = [
  { name: 'ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09', tls13Only: false, fips: false },
  { name: 'ELBSecurityPolicy-TLS13-1-3-PQ-2025-09', tls13Only: true, fips: false },
  { name: 'ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09', tls13Only: false, fips: true },
  { name: 'ELBSecurityPolicy-TLS13-1-3-FIPS-PQ-2025-09', tls13Only: true, fips: true },
  // CNSA 2.0 interop: ML-KEM-1024 with RFC 9151 groups as fallback. Documented for ALB only.
  { name: 'ELBSecurityPolicy-TLS13-1-2-CNSA2-INTEROP2-FIPS-PQ-2026-07', tls13Only: false, fips: true, albOnly: true },
  { name: 'ELBSecurityPolicy-TLS13-1-3-CNSA2-INTEROP1-FIPS-PQ-2026-07', tls13Only: true, fips: true, albOnly: true },
];

export const ALB_ONLY_POLICIES = ELB.filter((p) => p.albOnly).map((p) => p.name);

/** Set by CDK when its usePostQuantumTlsPolicy feature flag is on. Not approved: it accepts CBC on TLS 1.2. */
export const CDK_FLAG_POLICY = 'ELBSecurityPolicy-TLS13-1-2-PQ-2025-09';

export function approvedElbPolicies(o: GuardrailOptions = {}): string[] {
  return ELB
    .filter((p) => (!o.fips || p.fips) && (o.mode !== 'strict' || p.tls13Only))
    .map((p) => p.name)
    .concat(o.additionalElbPolicies ?? []);
}

/** API Gateway has no policy that is both TLS 1.3-only and post-quantum, so both modes share a list. */
export function approvedApiPolicies(o: GuardrailOptions = {}): string[] {
  const fips = ['SecurityPolicy_TLS13_1_2_FIPS_PFS_PQ_2025_09'];
  return o.fips ? fips : ['SecurityPolicy_TLS13_1_2_PFS_PQ_2025_09', ...fips];
}

export const HYBRID_GROUPS = ['X25519MLKEM768', 'SecP256r1MLKEM768'];
