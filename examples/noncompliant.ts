import { App, Stack, Validations, aws_apigatewayv2 as apigwv2, aws_ec2 as ec2, aws_elasticloadbalancingv2 as elbv2, aws_elasticloadbalancingv2_targets as targets,
  aws_kms as kms, aws_rds as rds } from 'aws-cdk-lib';
import { QuantumSafeGuardrails } from '../src';

// Ordinary-looking CDK code that leaves quantum-vulnerable or plaintext paths. Synth is expected to fail.
const app = new App({ outdir: 'cdk.out.noncompliant' });
Validations.of(app).addPlugins(new QuantumSafeGuardrails());
const stack = new Stack(app, 'NonCompliant', { env: { account: '111111111111', region: 'us-east-1' } });

const vpc = new ec2.Vpc(stack, 'Vpc', { availabilityZones: ['us-east-1a', 'us-east-1b'] });
const alb = new elbv2.ApplicationLoadBalancer(stack, 'Alb', { vpc, internetFacing: true });
alb.addListener('Https', {
  port: 443,
  certificates: [elbv2.ListenerCertificate.fromArn('arn:aws:acm:us-east-1:111111111111:certificate/example')],
}).addTargets('App', { port: 80, targets: [new targets.IpTarget('10.0.0.10')] });
new rds.DatabaseInstance(stack, 'Db', {
  engine: rds.DatabaseInstanceEngine.postgres({ version: rds.PostgresEngineVersion.VER_16 }), vpc,
});
new apigwv2.HttpApi(stack, 'HttpApi');
new kms.Key(stack, 'Signing', { keySpec: kms.KeySpec.RSA_2048, keyUsage: kms.KeyUsage.SIGN_VERIFY });

app.synth();
