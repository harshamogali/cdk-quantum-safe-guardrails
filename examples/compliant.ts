import { App, Stack, Validations, aws_apigateway as apigw, aws_certificatemanager as acm, aws_cloudfront as cloudfront,
  aws_cloudfront_origins as origins, aws_ec2 as ec2, aws_elasticloadbalancingv2 as elbv2, aws_elasticloadbalancingv2_targets as targets, aws_kms as kms,
  aws_rds as rds, aws_s3 as s3 } from 'aws-cdk-lib';
import { QuantumSafeGuardrails, QuantumSafeListenerConfigRule } from '../src';

// Placeholder account and certificate. Synthesizes offline and is not meant to be deployed as is.
const env = { account: '111111111111', region: 'us-east-1' };
const certArn = `arn:aws:acm:us-east-1:${env.account}:certificate/00000000-0000-0000-0000-000000000000`;

const app = new App({ outdir: 'cdk.out.compliant' });
Validations.of(app).addPlugins(new QuantumSafeGuardrails({ evidenceFile: 'cdk.out.compliant/quantum-safe-evidence.json' }));
const stack = new Stack(app, 'Compliant', { env });

const cert = acm.Certificate.fromCertificateArn(stack, 'Cert', certArn);
const vpc = new ec2.Vpc(stack, 'Vpc', { availabilityZones: ['us-east-1a', 'us-east-1b'] });
const logs = new s3.Bucket(stack, 'Logs', { enforceSSL: true, blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL });

// Load balancer: private, PQ listener, TLS to targets, handshake logs.
const alb = new elbv2.ApplicationLoadBalancer(stack, 'Alb', { vpc, internetFacing: false });
alb.logConnectionLogs(logs, 'alb');
alb.addListener('Http', {
  port: 80, protocol: elbv2.ApplicationProtocol.HTTP,
  defaultAction: elbv2.ListenerAction.redirect({ protocol: 'HTTPS', port: '443', permanent: true }),
});
alb.addListener('Https', {
  port: 443, protocol: elbv2.ApplicationProtocol.HTTPS, certificates: [cert],
  sslPolicy: elbv2.SslPolicy.TLS13_12_RES_PQ,
}).addTargets('App', { port: 8443, protocol: elbv2.ApplicationProtocol.HTTPS, targets: [new targets.IpTarget('10.0.0.10')] });

// Public edge: CloudFront in front of the private load balancer.
new cloudfront.Distribution(stack, 'Cdn', {
  domainNames: ['www.example.com'], certificate: cert,
  minimumProtocolVersion: cloudfront.SecurityPolicyProtocol.TLS_V1_2_2025,
  defaultBehavior: {
    origin: origins.VpcOrigin.withApplicationLoadBalancer(alb, {
      protocolPolicy: cloudfront.OriginProtocolPolicy.HTTPS_ONLY,
      originSslProtocols: [cloudfront.OriginSslPolicy.TLS_V1_2],
    }),
    viewerProtocolPolicy: cloudfront.ViewerProtocolPolicy.REDIRECT_TO_HTTPS,
  },
});

// Public API: execute-api is disabled so the PQ custom domain is the only way in.
const api = new apigw.RestApi(stack, 'Api', {
  disableExecuteApiEndpoint: true, endpointTypes: [apigw.EndpointType.REGIONAL],
});
api.root.addMethod('GET', new apigw.MockIntegration());
new apigw.CfnDomainName(stack, 'ApiDomain', {
  domainName: 'api.example.com', regionalCertificateArn: certArn,
  endpointConfiguration: { types: ['REGIONAL'] },
  securityPolicy: 'SecurityPolicy_TLS13_1_2_PFS_PQ_2025_09', endpointAccessMode: 'BASIC',
});

// Database: ML-KEM preferred, X25519 kept as a fallback.
const engine = rds.DatabaseInstanceEngine.postgres({ version: rds.PostgresEngineVersion.VER_18_3 });
new rds.DatabaseInstance(stack, 'Db', {
  engine, vpc, storageEncrypted: true, publiclyAccessible: false,
  parameterGroup: new rds.ParameterGroup(stack, 'DbParams', {
    engine,
    parameters: { 'rds.force_ssl': '1', ssl_min_protocol_version: 'TLSv1.3', ssl_groups: 'X25519MLKEM768:X25519' },
  }),
});

new kms.Key(stack, 'Signing', { keySpec: kms.KeySpec.ML_DSA_65, keyUsage: kms.KeyUsage.SIGN_VERIFY });
new QuantumSafeListenerConfigRule(stack, 'Detect');

app.synth();
