# Guardrails and NIST mapping

<!-- Generated from src/rules.ts by `npm run generate`. Do not edit by hand. -->

The mapping is the author's reading of which controls each check **supports**. It is not published or endorsed by NIST, and passing the checks does not by itself satisfy a control. Your assessor decides that.

## By guardrail

| ID | Guardrail | Transition mode | SP 800-53 Rev. 5 | CSF 2.0 | Publications |
|---|---|---|---|---|---|
| QS-ELB-01 | TLS listeners use an approved post-quantum policy | error | SC-8, SC-8(1), SC-12, SC-13, CM-6 | PR.DS-02, PR.PS-01 | FIPS 203, SP 800-227, SP 800-52 Rev. 2, IR 8547 |
| QS-ELB-02 | HTTP listeners only redirect to HTTPS | error | SC-8, SC-8(1), CM-7 | PR.DS-02 | SP 800-52 Rev. 2 |
| QS-ELB-03 | Load balancers re-encrypt to targets | error | SC-8, SC-8(1) | PR.DS-02 | FIPS 203, SP 800-52 Rev. 2 |
| QS-ELB-04 | TLS handshake details are logged | warning | AU-2, AU-12, CM-8 | PR.PS-04, ID.AM-02 | IR 8547 |
| QS-ELB-05 | TLS pass-through is reviewed | warning | SC-8(1), AC-4, CM-8 | PR.DS-02, ID.AM-02 | FIPS 203 |
| QS-ELB-06 | Classic Load Balancers are not used | error | SC-8(1), SC-13, CM-7 | PR.DS-02, PR.PS-01 | IR 8547 |
| QS-CF-01 | CloudFront viewers must use a current TLS policy | error | SC-8, SC-8(1), SC-13, CM-6 | PR.DS-02, PR.PS-01 | FIPS 203, SP 800-52 Rev. 2, IR 8547 |
| QS-CF-02 | CloudFront never serves or fetches over plaintext | error | SC-7, SC-8, SC-8(1) | PR.DS-02 | SP 800-52 Rev. 2 |
| QS-APIGW-01 | REST API endpoints use an approved post-quantum policy | error | SC-8, SC-8(1), SC-12, SC-13, CM-6 | PR.DS-02, PR.PS-01 | FIPS 203, SP 800-227, SP 800-52 Rev. 2, IR 8547 |
| QS-APIGW-02 | HTTP and WebSocket APIs need an exception | error | SC-8(1), SC-13, RA-3 | PR.DS-02, ID.RA-01 | IR 8547 |
| QS-RDS-01 | Database engine supports post-quantum TLS | error | SC-8(1), SC-13, CM-2 | PR.DS-02, PR.PS-01 | FIPS 203, IR 8547 |
| QS-RDS-02 | Databases require TLS and prefer ML-KEM | error | SC-8, SC-8(1), SC-12, CM-6 | PR.DS-02, PR.PS-01 | FIPS 203, SP 800-227, SP 800-52 Rev. 2 |
| QS-RDS-03 | Databases are encrypted at rest and private | error | SC-7, SC-28, AC-4 | PR.DS-01, PR.DS-02 | IR 8547 |
| QS-KMS-01 | Asymmetric KMS keys are quantum-resistant | warning | SC-12, SC-12(3), SC-13, SI-7(15) | PR.DS-01, PR.DS-02 | FIPS 203, FIPS 204, IR 8547 |
| QS-PCA-01 | Private CAs use ML-DSA | warning | SC-12(3), SC-13, SC-17 | PR.DS-02 | FIPS 204, IR 8547 |

## By SP 800-53 control

| Control | Title | Guardrails |
|---|---|---|
| AC-4 | Information Flow Enforcement | QS-ELB-05, QS-RDS-03 |
| AU-2 | Event Logging | QS-ELB-04 |
| AU-12 | Audit Record Generation | QS-ELB-04 |
| CM-2 | Baseline Configuration | QS-RDS-01 |
| CM-6 | Configuration Settings | QS-ELB-01, QS-CF-01, QS-APIGW-01, QS-RDS-02 |
| CM-7 | Least Functionality | QS-ELB-02, QS-ELB-06 |
| CM-8 | System Component Inventory | QS-ELB-04, QS-ELB-05 |
| RA-3 | Risk Assessment | QS-APIGW-02 |
| SC-7 | Boundary Protection | QS-CF-02, QS-RDS-03 |
| SC-8 | Transmission Confidentiality and Integrity | QS-ELB-01, QS-ELB-02, QS-ELB-03, QS-CF-01, QS-CF-02, QS-APIGW-01, QS-RDS-02 |
| SC-8(1) | Cryptographic Protection (in transit) | QS-ELB-01, QS-ELB-02, QS-ELB-03, QS-ELB-05, QS-ELB-06, QS-CF-01, QS-CF-02, QS-APIGW-01, QS-APIGW-02, QS-RDS-01, QS-RDS-02 |
| SC-12 | Cryptographic Key Establishment and Management | QS-ELB-01, QS-APIGW-01, QS-RDS-02, QS-KMS-01 |
| SC-12(3) | Asymmetric Keys | QS-KMS-01, QS-PCA-01 |
| SC-13 | Cryptographic Protection | QS-ELB-01, QS-ELB-06, QS-CF-01, QS-APIGW-01, QS-APIGW-02, QS-RDS-01, QS-KMS-01, QS-PCA-01 |
| SC-17 | Public Key Infrastructure Certificates | QS-PCA-01 |
| SC-28 | Protection of Information at Rest | QS-RDS-03 |
| SI-7(15) | Code Authentication | QS-KMS-01 |

## By CSF 2.0 subcategory

| Subcategory | Outcome (short form) | Guardrails |
|---|---|---|
| ID.AM-02 | Software, service and system inventories | QS-ELB-04, QS-ELB-05 |
| ID.RA-01 | Vulnerabilities identified and recorded | QS-APIGW-02 |
| PR.DS-01 | Data at rest protected | QS-RDS-03, QS-KMS-01 |
| PR.DS-02 | Data in transit protected | QS-ELB-01, QS-ELB-02, QS-ELB-03, QS-ELB-05, QS-ELB-06, QS-CF-01, QS-CF-02, QS-APIGW-01, QS-APIGW-02, QS-RDS-01, QS-RDS-02, QS-RDS-03, QS-KMS-01, QS-PCA-01 |
| PR.PS-01 | Configuration management | QS-ELB-01, QS-ELB-06, QS-CF-01, QS-APIGW-01, QS-RDS-01, QS-RDS-02 |
| PR.PS-04 | Log records generated | QS-ELB-04 |

## Why each guardrail exists

### QS-ELB-01: TLS listeners use an approved post-quantum policy

Key establishment is what an attacker who records traffic today would break later. The policy must be explicit because the default depends on the tool. CloudFormation, and CDK apps without the usePostQuantumTlsPolicy feature flag, get ELBSecurityPolicy-2016-08. With the flag, which new CDK projects enable, CDK sets ELBSecurityPolicy-TLS13-1-2-PQ-2025-09, which offers ML-KEM but still accepts CBC cipher suites on TLS 1.2.

- **Applies to:** `AWS::ElasticLoadBalancingV2::Listener`
- **Fix:** Set sslPolicy to SslPolicy.TLS13_12_RES_PQ, or SslPolicy.TLS13_13_PQ for TLS 1.3 only.

### QS-ELB-02: HTTP listeners only redirect to HTTPS

Plaintext needs no quantum computer. A PQ listener on 443 protects nothing if port 80 serves the same content.

- **Applies to:** `AWS::ElasticLoadBalancingV2::Listener`, `AWS::ElasticLoadBalancingV2::ListenerRule`
- **Fix:** Use ListenerAction.redirect({ protocol: "HTTPS", port: "443", permanent: true }).

### QS-ELB-03: Load balancers re-encrypt to targets

A PQ listener policy selects a PQ policy for the target connection too, but only if that connection uses TLS. A Network Load Balancer that decrypts TLS and forwards to a TCP target group sends plaintext.

- **Applies to:** `AWS::ElasticLoadBalancingV2::TargetGroup`, `AWS::ElasticLoadBalancingV2::Listener`
- **Fix:** Set the target group protocol to HTTPS (ALB) or TLS (NLB), and run a TLS stack with ML-KEM support on the target.

### QS-ELB-04: TLS handshake details are logged

A PQ policy only offers ML-KEM. The logs show which clients actually negotiate it, which is the evidence needed before removing the fallback.

- **Applies to:** `AWS::ElasticLoadBalancingV2::LoadBalancer`
- **Fix:** Call logConnectionLogs(bucket) on an ALB, or logAccessLogs(bucket) on an NLB.

### QS-ELB-05: TLS pass-through is reviewed

With a TCP or QUIC listener the target owns the handshake, so nothing in the template shows which key exchange is used.

- **Applies to:** `AWS::ElasticLoadBalancingV2::Listener`
- **Fix:** Terminate TLS on the NLB with an approved policy, or record an exception naming the ML-KEM capable stack on the target.

### QS-ELB-06: Classic Load Balancers are not used

AWS lists no post-quantum plan for Classic Load Balancers, so they can only ever use classical key exchange.

- **Applies to:** `AWS::ElasticLoadBalancing::LoadBalancer`
- **Fix:** Migrate to an Application or Network Load Balancer.

### QS-CF-01: CloudFront viewers must use a current TLS policy

CloudFront offers hybrid ML-KEM by default, but only on TLS 1.3. The minimum version decides how weak the fallback can be. The default *.cloudfront.net certificate does not let you set it.

- **Applies to:** `AWS::CloudFront::Distribution`
- **Fix:** Use a custom certificate with minimumProtocolVersion TLS_V1_2_2025 or TLS_V1_3_2025.

### QS-CF-02: CloudFront never serves or fetches over plaintext

AWS lists post-quantum support for CloudFront-to-origin connections as coming soon. Until then strong classical TLS is the floor, and a VPC origin limits who can record the traffic.

- **Applies to:** `AWS::CloudFront::Distribution`, `AWS::CloudFront::VpcOrigin`
- **Fix:** Use ViewerProtocolPolicy.REDIRECT_TO_HTTPS and OriginProtocolPolicy.HTTPS_ONLY with TLS 1.2 or later.

### QS-APIGW-01: REST API endpoints use an approved post-quantum policy

Regional REST APIs default to TLS_1_0. Securing only the custom domain leaves the execute-api hostname as a weaker way in. Edge-optimized endpoints have no PQ policy.

- **Applies to:** `AWS::ApiGateway::DomainName`, `AWS::ApiGateway::RestApi`
- **Fix:** Use a REGIONAL or PRIVATE endpoint with securityPolicy SecurityPolicy_TLS13_1_2_PFS_PQ_2025_09 and endpointAccessMode set. On a RestApi you can disable the execute-api endpoint instead.

### QS-APIGW-02: HTTP and WebSocket APIs need an exception

CloudFormation offers only TLS_1_0 and TLS_1_2 for these APIs. The gap should be a recorded risk decision, not a surprise.

- **Applies to:** `AWS::ApiGatewayV2::Api`, `AWS::ApiGatewayV2::DomainName`
- **Fix:** Use a REST API or an ALB. If CloudFront fronts this API, record an exception: the viewer side is then post-quantum but the CloudFront-to-API hop is not.

### QS-RDS-01: Database engine supports post-quantum TLS

Older engines cannot negotiate ML-KEM whatever their parameters say. Pinning a full version keeps the baseline provable.

- **Applies to:** `AWS::RDS::DBInstance`, `AWS::RDS::DBCluster`
- **Fix:** Upgrade to PostgreSQL 18, MySQL 8.4.11, MariaDB 12.3.3, Aurora MySQL 3.14.0 or 8.4.8, or later.

### QS-RDS-02: Databases require TLS and prefer ML-KEM

PostgreSQL 18 on RDS supports ML-KEM but its default ssl_groups is classical only. MySQL engines pick from what the client offers, so there the server can require TLS 1.3 but not ML-KEM.

- **Applies to:** `AWS::RDS::DBInstance`, `AWS::RDS::DBCluster`
- **Fix:** PostgreSQL: rds.force_ssl=1, ssl_min_protocol_version=TLSv1.3, ssl_groups=X25519MLKEM768:X25519. MySQL family: require_secure_transport=ON, tls_version=TLSv1.3.

### QS-RDS-03: Databases are encrypted at rest and private

RDS encrypts storage with AES-256, which is not broken by known quantum attacks. Keeping the endpoint private reduces who can record sessions for later decryption.

- **Applies to:** `AWS::RDS::DBInstance`, `AWS::RDS::DBCluster`
- **Fix:** Set storageEncrypted: true and publiclyAccessible: false.

### QS-KMS-01: Asymmetric KMS keys are quantum-resistant

RSA and elliptic-curve keys are quantum-vulnerable. Long-lived signing keys, such as firmware or code-signing roots, take longest to replace.

- **Applies to:** `AWS::KMS::Key`
- **Fix:** Use ML_DSA_65 for signing and ML-KEM for key establishment. Symmetric keys need no change.

### QS-PCA-01: Private CAs use ML-DSA

A CA created today may outlive RSA and ECDSA. Forgery needs a working quantum computer, so this follows key exchange in priority.

- **Applies to:** `AWS::ACMPCA::CertificateAuthority`
- **Fix:** Set keyAlgorithm to ML_DSA_65 once every relying party can verify it.
