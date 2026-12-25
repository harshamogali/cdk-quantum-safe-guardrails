# cdk-quantum-safe-guardrails

**Fail the build when AWS CDK code leaves a quantum-vulnerable path.** Guardrails for load balancers, databases, public endpoints and keys, each mapped to NIST SP 800-53 and CSF 2.0.

An attacker can record TLS traffic today and decrypt it once a capable quantum computer exists. AWS offers hybrid ML-KEM key exchange on many services, but on load balancers, API Gateway and databases you have to choose it, and the infrastructure-as-code defaults are often classical. These guardrails turn that choice into a check nobody has to remember.

```mermaid
flowchart LR
    A[CDK code] --> B{1. Prevent at synth<br/>QuantumSafeGuardrails plugin}
    B -- violation --> X[Synth fails]
    B -- pass --> C[Deploy]
    M[Console, CLI,<br/>other IaC] --> D
    C --> D{2. Prevent in AWS<br/>service control policy}
    D -- unapproved listener --> Y[API call denied]
    D -- pass --> E[Running listeners]
    E --> F{3. Detect<br/>AWS Config rule}
    F --> Z[Non-compliant listeners flagged]
```

| Layer | Covers | Limits |
|---|---|---|
| `QuantumSafeGuardrails` (CDK validation plugin) | All 15 guardrails, on the final templates, including nested stacks and property overrides | Only CDK apps that load it |
| `QuantumSafeListenerScp` (service control policy) | ALB and NLB listeners, whichever tool creates them | Does not apply to the management account; load balancers only |
| `QuantumSafeListenerConfigRule` (AWS Config) | ALB and NLB listeners that already exist | Reports, does not block; needs a Config recorder |

## Quick start

Not on npm yet, so install from GitHub:

```bash
npm install --save-dev github:harshamogali/cdk-quantum-safe-guardrails
```

```ts
import { App, Validations } from 'aws-cdk-lib';
import { QuantumSafeGuardrails } from 'cdk-quantum-safe-guardrails';

const app = new App();
Validations.of(app).addPlugins(new QuantumSafeGuardrails({
  mode: 'transition',
  evidenceFile: 'quantum-safe-evidence.json', // optional record for auditors
}));
```

To see it work without an AWS account:

```bash
git clone https://github.com/harshamogali/cdk-quantum-safe-guardrails && cd cdk-quantum-safe-guardrails
npm ci
npm run example:compliant      # passes
npm run example:noncompliant   # fails, on purpose
```

To check templates that did not come from CDK, run `npx quantum-safe-check [--strict] [--fips] [--json] template.json`. It exits 0 on pass, 1 when blocked and 2 on bad input.

## The guardrails

| ID | Requires | Main SP 800-53 controls |
|---|---|---|
| **Load balancers** | | |
| QS-ELB-01 | An explicit, approved post-quantum policy on HTTPS and TLS listeners | SC-8(1), SC-12, SC-13 |
| QS-ELB-02 | HTTP listeners and their rules only redirect to HTTPS | SC-8, CM-7 |
| QS-ELB-03 | HTTPS or TLS to targets | SC-8, SC-8(1) |
| QS-ELB-04 ⚠ | Handshake logging, to see who negotiates ML-KEM | AU-2, AU-12 |
| QS-ELB-05 ⚠ | Review of TCP and QUIC pass-through on 443 and 8443 | AC-4, CM-8 |
| QS-ELB-06 | No Classic Load Balancers | SC-13, CM-7 |
| **Public endpoints** | | |
| QS-CF-01 | A custom CloudFront certificate with a minimum of `TLSv1.2_2025` or `TLSv1.3_2025` | SC-8(1), SC-13 |
| QS-CF-02 | No plaintext from viewers or to origins | SC-7, SC-8 |
| QS-APIGW-01 | Post-quantum policy on REST APIs and their domains | SC-8(1), SC-12, SC-13 |
| QS-APIGW-02 | A recorded exception for HTTP and WebSocket APIs | SC-13, RA-3 |
| **Databases** | | |
| QS-RDS-01 | An RDS or Aurora engine version with ML-KEM support | SC-13, CM-2 |
| QS-RDS-02 | TLS required, with ML-KEM preferred where the server can choose | SC-8(1), CM-6 |
| QS-RDS-03 | Encrypted storage and no public access | SC-7, SC-28 |
| **Keys and certificates** | | |
| QS-KMS-01 ⚠ | ML-DSA or ML-KEM for asymmetric KMS keys | SC-12(3), SI-7(15) |
| QS-PCA-01 ⚠ | ML-DSA for private CAs | SC-12(3), SC-17 |

⚠ warns in `transition` mode and blocks in `strict` mode. The full mapping, with CSF 2.0, publications, reasons and fixes, is in [docs/NIST-MAPPING.md](docs/NIST-MAPPING.md). It is generated from the rules, and CI fails if the two differ.

**"PQ" in a policy name is not enough.** `ELBSecurityPolicy-TLS13-1-2-Ext2-PQ-2025-09`, for example, offers ML-KEM but still accepts CBC, SHA-1 and static RSA. Only policies limited to TLS 1.3, plus TLS 1.2 with ECDHE and AES-GCM, are approved.

**New CDK projects still need an explicit policy.** `cdk init` turns on the feature flag `@aws-cdk/aws-elasticloadbalancingv2:usePostQuantumTlsPolicy`, so a listener without `sslPolicy` gets `ELBSecurityPolicy-TLS13-1-2-PQ-2025-09`. It offers ML-KEM, but QS-ELB-01 rejects it because it keeps CBC cipher suites for TLS 1.2 clients. Set `sslPolicy: SslPolicy.TLS13_12_RES_PQ`. If you need those clients, record an exception or list the policy in `additionalElbPolicies`. Without the flag, the listener gets `ELBSecurityPolicy-2016-08`, which has no ML-KEM at all.

**CNSA 2.0.** The two ALB listener policies `ELBSecurityPolicy-TLS13-1-2-CNSA2-INTEROP2-FIPS-PQ-2026-07` and `ELBSecurityPolicy-TLS13-1-3-CNSA2-INTEROP1-FIPS-PQ-2026-07` are approved on HTTPS listeners. AWS does not document them for Network Load Balancers, so the CDK check rejects them on TLS listeners. The service control policy and the AWS Config rule use one list for both load balancer types, so they allow them on either.

**Unknown means fail.** If a value is missing or is a deploy-time token, the check fails instead of assuming the best. A listener whose protocol is missing or computed is checked as if it could be either HTTPS or HTTP. For CloudFront cache behaviors and origins, both branches of an `Fn::If` are checked. `Fn::ForEach` is expanded when its list is written out in the template. Otherwise its resources are checked once, with values that depend on the loop treated as unknown.

### Modes

| | `transition` (default) | `strict` |
|---|---|---|
| TLS 1.2 fallback | Allowed, restricted ciphers | Not allowed on ALB, NLB, CloudFront or databases |
| PostgreSQL classical groups | Allowed after an ML-KEM group | Not allowed |
| Warnings | Reported | Block |

API Gateway has no policy that is both TLS 1.3-only and post-quantum, so its REST policy is the same in both modes. Set `fips: true` to accept only FIPS policy variants on load balancers and API Gateway.

Strict mode does not force ML-KEM on load balancers. Every post-quantum policy AWS offers there also lists a classical group, so older clients still get a classical connection.

## Exceptions

```ts
import { acceptRisk } from 'cdk-quantum-safe-guardrails';

acceptRisk(httpApi, {
  ruleId: 'QS-APIGW-02',
  reason: 'Fronted by CloudFront; moving to a REST API in Q1',
  owner: 'platform-security',
  approvedOn: '2027-01-04',
  expiresOn: '2027-03-31',
});
```

An exception needs a reason, an owner and an expiry date at most 180 days out (configurable). After that date the build fails again. Exceptions are stored in the resource's CloudFormation metadata, so keep confidential details out of them.

CDK's own `Validations.acknowledge()` does not silence these guardrails, because it has no owner or expiry.

These controls assume the pipeline is trusted. A developer who can edit the app can remove the plugin or write an exception, so protect the app entry point with code review (for example CODEOWNERS), and use the SCP as the backstop.

## Service control policy and AWS Config

```ts
new QuantumSafeListenerScp(orgStack, 'Scp', {
  targetIds: ['ou-xxxx-sandbox'],
  exemptPrincipalArns: ['arn:aws:iam::*:role/BreakGlass'],
});
new QuantumSafeListenerConfigRule(workloadStack, 'Detect');
```

Ready-made SCP JSON is in [policies/](policies). The SCP has two statements: one denies unapproved policies, the other denies TLS listeners created without naming a policy.

> **Test the SCP in a sandbox OU first.** It follows the condition keys in the [ELB documentation](https://docs.aws.amazon.com/elasticloadbalancing/latest/userguide/security_iam_service-with-iam.html), but it has not been run against a live organization. That page does not say how `SecurityPolicy` behaves when a request omits it.

## How this relates to NIST

| Publication | Role here |
|---|---|
| [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) | ML-KEM, the key establishment algorithm the TLS checks look for |
| [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) | ML-DSA, used for the KMS and private CA checks |
| [SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final) | Recommendations for key-encapsulation mechanisms |
| [SP 800-52 Rev. 2](https://csrc.nist.gov/pubs/sp/800/52/r2/final) | TLS configuration. NIST has announced a revision that will add post-quantum algorithms |
| [IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) | Transition timeline: quantum-vulnerable public-key algorithms are deprecated after 2030 and disallowed after 2035 |
| [SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final) and [CSF 2.0](https://www.nist.gov/cyberframework) | The controls and outcomes each guardrail supports |

IR 8547 (final, October 2026) also notes earlier US federal deadlines under OMB M-26-15: high value assets and high impact systems must use post-quantum key establishment by December 31, 2030, and post-quantum signatures by December 31, 2031.

> **Expect earlier dates.** On December 3, 2026, NIST said it [remains confident in its post-quantum standards](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security), urged organizations to "aggressively accelerate" their transition, and said it will soon release a "more aggressive deprecation timeline" for quantum-vulnerable encryption. Treat 2030 and 2035 as the latest dates, not as targets.

The mapping is the author's interpretation, not a NIST publication, and it is not a compliance claim. For FIPS 140 purposes, a FIPS-named TLS policy is only part of the picture.

## Check your certificate chains before March 15, 2027

From that date, [Chrome plans to block](https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o) public TLS certificates if any CA certificate in the chain, root or intermediate, has an ECDSA P-256 key. This applies to certificates that were already issued.

- **Not affected:** P-256 keys in your own (leaf) certificate, and [private CAs that are trusted locally](https://blog.google/security/keeping-https-connections-safe-in-chrome/).
- **What to do:** if a CA in your chain uses P-256, ask your CA or hosting provider for a replacement. Chrome recommends that CAs use P-384, or RSA of at least 3072 bits. Neither is post-quantum.

**These guardrails do not check this.** A template refers to a certificate by ARN and does not show its chain. To look at the chain an endpoint serves:

```bash
openssl s_client -connect www.example.com:443 -servername www.example.com -showcerts </dev/null
```

In the `Certificate chain` section, check the `PKEY` line of every certificate after number 0. P-256 appears as `prime256v1`, or as `id-ecPublicKey, 256 (bit)` in older OpenSSL versions. Servers usually leave out the root, so check that separately.

## What this does not do

- **It does not prove that ML-KEM was negotiated.** Clients must support it too. Check the load balancer logs, or `SHOW STATUS` and driver logs for databases.
- **It cannot force ML-KEM on MySQL-family engines.** The server can require TLS 1.3, but the client's offer decides the group.
- **It does not make CloudFront-to-origin or API Gateway-to-backend traffic post-quantum.** AWS lists the first as coming soon, and API Gateway uses TLS 1.2 for outbound calls.
- **It does not follow references to other templates.** A listener rule attached to a listener defined elsewhere is not checked by QS-ELB-02, and a TLS listener that forwards to a target group defined elsewhere is not checked by QS-ELB-03. A read replica or point-in-time restore is checked against its source only if both are in the same template. Otherwise QS-RDS-03 fails, because encryption comes from the source, and you need an exception. For a database restored from a snapshot, `StorageEncrypted` is taken at face value.
- **It does not cover every service.** Lambda function URLs, AppSync, ElastiCache, RDS Proxy, Redshift, MSK, Transfer Family, VPN and several others are reported as `NOT EVALUATED`, never as passing. Types not on that list are ignored silently.
- **It has not been deployed.** Tests run against synthesized templates. AWS policy names and minimum versions were checked against AWS documentation in December 2026 and will change.

## Development

```bash
npm test           # build, unit tests, and both example apps
npm run generate   # rebuild docs/NIST-MAPPING.md and policies/
```

To add a guardrail, add an entry to `src/rules.ts` with its NIST mapping, add a passing and a failing test, and run `npm run generate`.

Licensed under Apache-2.0. Not affiliated with AWS or NIST.
