import { aws_organizations as organizations } from 'aws-cdk-lib';
import { Construct } from 'constructs';
import { approvedElbPolicies } from './policies';
import type { GuardrailOptions } from './types';

export interface ListenerScpOptions extends GuardrailOptions {
  /** Break-glass role ARNs that the policy does not apply to. Wildcards are allowed. */
  readonly exemptPrincipalArns?: string[];
}

/** Service control policy that refuses non-approved TLS policies, whichever tool makes the call. */
export function listenerScp(o: ListenerScpOptions = {}) {
  const exempt = o.exemptPrincipalArns?.length ? { ArnNotLike: { 'aws:PrincipalArn': o.exemptPrincipalArns } } : {};
  const Action = ['elasticloadbalancing:CreateListener', 'elasticloadbalancing:ModifyListener'];
  return {
    Version: '2012-10-17',
    Statement: [
      {
        Sid: 'DenyUnapprovedTlsPolicy',
        Effect: 'Deny',
        Action,
        Resource: '*',
        Condition: {
          'ForAnyValue:StringNotEquals': { 'elasticloadbalancing:SecurityPolicy': approvedElbPolicies(o) },
          ...exempt,
        },
      },
      {
        // Omitting the policy would silently select the legacy default.
        Sid: 'DenyTlsListenerWithoutPolicy',
        Effect: 'Deny',
        Action,
        Resource: '*',
        Condition: {
          'ForAnyValue:StringEquals': { 'elasticloadbalancing:ListenerProtocol': ['HTTPS', 'TLS'] },
          Null: { 'elasticloadbalancing:SecurityPolicy': 'true' },
          ...exempt,
        },
      },
    ],
  };
}

export interface QuantumSafeListenerScpProps extends ListenerScpOptions {
  /** Organization root, OU or account IDs. Start with a sandbox OU. */
  readonly targetIds: string[];
}

/** Deploy from the management account or a delegated administrator for Organizations policies. */
export class QuantumSafeListenerScp extends Construct {
  constructor(scope: Construct, id: string, props: QuantumSafeListenerScpProps) {
    super(scope, id);
    new organizations.CfnPolicy(this, 'Policy', {
      name: 'quantum-safe-tls-listeners',
      description: 'Load balancer TLS listeners must use an approved post-quantum policy',
      type: 'SERVICE_CONTROL_POLICY',
      content: listenerScp(props),
      targetIds: props.targetIds,
    });
  }
}
