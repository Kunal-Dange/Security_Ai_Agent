"""CloudFormation resource types used by whole-account discovery.

When AWS Resource Explorer has an index in a region, the types actually present are
taken from it, so any service the account uses is described. Without an index, the
scanner falls back to this list of commonly used, security-relevant types.
"""

FALLBACK_REGIONAL_TYPES = [
    "AWS::EKS::Cluster",
    "AWS::ECS::Cluster",
    "AWS::ECS::Service",
    "AWS::Lambda::Function",
    "AWS::ApiGateway::RestApi",
    "AWS::ApiGatewayV2::Api",
    "AWS::ElasticLoadBalancingV2::LoadBalancer",
    "AWS::SQS::Queue",
    "AWS::SNS::Topic",
    "AWS::Kinesis::Stream",
    "AWS::Events::EventBus",
    "AWS::StepFunctions::StateMachine",
    "AWS::ElastiCache::ReplicationGroup",
    "AWS::OpenSearchService::Domain",
    "AWS::Redshift::Cluster",
    "AWS::EFS::FileSystem",
    "AWS::DynamoDB::Table",
    "AWS::RDS::DBInstance",
    "AWS::RDS::DBCluster",
    "AWS::DocDB::DBCluster",
    "AWS::SecretsManager::Secret",
    "AWS::KMS::Key",
    "AWS::Cognito::UserPool",
    "AWS::Glue::Database",
    "AWS::SageMaker::NotebookInstance",
    "AWS::Backup::BackupVault",
    "AWS::GuardDuty::Detector",
    "AWS::EC2::VPC",
    "AWS::EC2::NatGateway",
    "AWS::EC2::TransitGateway",
    "AWS::EC2::VPCEndpoint",
    "AWS::Logs::LogGroup",
    "AWS::ECR::Repository",
    "AWS::CodeBuild::Project",
    "AWS::MSK::Cluster",
    "AWS::AmazonMQ::Broker",
    "AWS::Transfer::Server",
    "AWS::AppRunner::Service",
]

# Global types are read once, from us-east-1.
GLOBAL_TYPES = [
    "AWS::CloudFront::Distribution",
    "AWS::Route53::HostedZone",
]

# Types never sent to Cloud Control for full configuration (very high volume or low value).
SKIP_DETAIL_TYPES = {
    "AWS::EC2::NetworkInterface",
    "AWS::EC2::Snapshot",
    "AWS::EC2::Volume",          # covered by the EC2 collector
    "AWS::EC2::SecurityGroup",   # covered by the EC2 collector
    "AWS::IAM::Policy",
    "AWS::IAM::ManagedPolicy",
    "AWS::Logs::LogStream",
    "AWS::CloudFormation::Stack",
    "AWS::SSM::Parameter",
}
