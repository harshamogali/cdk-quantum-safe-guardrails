import { aws_config as config } from 'aws-cdk-lib';
import { Construct } from 'constructs';
import { approvedElbPolicies } from './policies';
import type { GuardrailOptions } from './types';

/**
 * AWS Config managed rule that flags deployed listeners on other policies, including ones that
 * existed before the guardrails. Needs an AWS Config recorder in the account and Region.
 */
export class QuantumSafeListenerConfigRule extends Construct {
  constructor(scope: Construct, id: string, props: GuardrailOptions = {}) {
    super(scope, id);
    new config.CfnConfigRule(this, 'Rule', {
      configRuleName: 'quantum-safe-elbv2-listener-policy',
      description: 'ALB HTTPS and NLB TLS listeners must use an approved post-quantum policy',
      source: { owner: 'AWS', sourceIdentifier: 'ELBV2_PREDEFINED_SECURITY_POLICY_SSL_CHECK' },
      scope: { complianceResourceTypes: ['AWS::ElasticLoadBalancingV2::Listener'] },
      inputParameters: { sslPoliciesType: approvedElbPolicies(props).join(',') },
    });
  }
}
