import { CfnResource } from 'aws-cdk-lib';
import type { IConstruct } from 'constructs';
import { EXCEPTION_METADATA_KEY } from './engine';
import { RULES } from './rules';
import type { RiskException } from './types';

/**
 * Records a time-limited risk acceptance on a construct. It is written to the resource's
 * CloudFormation metadata, so it is reviewed in the pull request and visible in the template.
 * Do not put confidential details in `reason`.
 */
export function acceptRisk(scope: IConstruct, exception: RiskException): void {
  const rule = RULES.find((r) => r.id === exception.ruleId);
  if (!rule) throw new Error(`Unknown guardrail ${exception.ruleId}`);
  const targets = scope.node.findAll().filter((c): c is CfnResource =>
    CfnResource.isCfnResource(c) && rule.resourceTypes.includes(c.cfnResourceType));
  if (!targets.length) {
    throw new Error(`${scope.node.path} contains no resource that ${rule.id} applies to`);
  }
  for (const t of targets) {
    t.addMetadata(EXCEPTION_METADATA_KEY, [...(t.getMetadata(EXCEPTION_METADATA_KEY) ?? []), exception]);
  }
}
