from app.plugins.base import RegionalAuditPlugin
from app.models import Evidence
from app.aws import client
from botocore.exceptions import ClientError

class CloudTrailPlugin(RegionalAuditPlugin):
    name = "cloudtrail"
    def collect_region(self, context, region):
        out = []
        ct = client(context.session, "cloudtrail", region)
        trails = ct.describe_trails(includeShadowTrails=False).get("trailList", [])
        for trail in trails:
            status = ct.get_trail_status(Name=trail["TrailARN"])
            try:
                selectors = ct.get_event_selectors(TrailName=trail["TrailARN"])
                event_selectors = {
                    "event_selectors": selectors.get("EventSelectors", []),
                    "advanced_event_selectors": selectors.get("AdvancedEventSelectors", []),
                }
            except ClientError as exc:
                event_selectors = {"event_selectors_error": exc.response.get("Error", {}).get("Code", "Unknown")}
            out.append(Evidence(
                evidence_id=f"cloudtrail:{region}:{trail['TrailARN']}", service="cloudtrail",
                resource_type="trail", resource_id=trail["TrailARN"], region=region,
                source="CloudTrail.DescribeTrails/GetTrailStatus",
                data={"is_multi_region": trail.get("IsMultiRegionTrail", False),
                      "is_logging": status.get("IsLogging", False),
                      "log_file_validation": trail.get("LogFileValidationEnabled", False),
                      "kms_key_id": trail.get("KmsKeyId"),
                      "s3_bucket_name": trail.get("S3BucketName"),
                      "cloudwatch_logs_log_group_arn": trail.get("CloudWatchLogsLogGroupArn"),
                      "home_region": trail.get("HomeRegion"),
                      **event_selectors}
            ))
        return out
