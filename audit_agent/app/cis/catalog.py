"""CIS AWS Foundations Benchmark v5.0.0 control catalog used by the Claude evaluator.

Titles and checks are short paraphrases written for this tool, not CIS text. Numbers
and Security Hub mappings follow AWS's published mapping for CIS v5.0.0:
https://docs.aws.amazon.com/securityhub/latest/userguide/cis-aws-foundations-benchmark.html

Recommendations not listed here (for example 1.1, 1.6, 1.10, 1.12, 1.15, 1.17, 1.20,
1.22, 2.1.3, 5.6 and the section 4 monitoring numbers) must be added from the licensed
CIS document. `scripts/refresh_cis_catalog.py` drafts updates with Claude and web
search for a human to review; it never edits this file on its own.
"""

BENCHMARK = "CIS AWS Foundations Benchmark"
BENCHMARK_VERSION = "5.0.0"
CATALOG_REVIEWED = "2026-12-05"
SOURCE_URL = "https://docs.aws.amazon.com/securityhub/latest/userguide/cis-aws-foundations-benchmark.html"


def _c(cid, title, check, services, sh=(), rules=(), severity="MEDIUM", automated=True):
    return {
        "id": cid, "title": title, "check": check, "services": list(services),
        "securityhub_controls": list(sh), "rule_controls": list(rules),
        "severity": severity, "automated_in_securityhub": automated, "source": SOURCE_URL,
    }


CIS_CONTROLS = [
    # 1 Identity and Access Management
    _c("1.2", "Security contact information is registered",
       "account/security-contact: security_contact_present must be true.", ["account"], ["Account.1"]),
    _c("1.3", "No root user access keys exist",
       "iam/account summary: AccountAccessKeysPresent must be 0.", ["iam"], ["IAM.4"], ["IAM-001"], "CRITICAL"),
    _c("1.4", "MFA is enabled for the root user",
       "iam/account summary: AccountMFAEnabled must be 1.", ["iam"], ["IAM.9"], ["IAM-002"], "CRITICAL"),
    _c("1.5", "Hardware MFA is enabled for the root user",
       "Needs evidence of a hardware (not virtual) root MFA device; UNKNOWN unless that evidence exists.", ["iam"], ["IAM.6"], severity="HIGH"),
    _c("1.7", "Password policy requires a minimum length of 14 or more",
       "iam password policy: MinimumPasswordLength >= 14. No policy is FAIL.", ["iam"], ["IAM.15"], ["IAM-003"]),
    _c("1.8", "Password policy prevents password reuse",
       "iam password policy: PasswordReusePrevention >= 24. No policy is FAIL.", ["iam"], ["IAM.16"], ["IAM-003"]),
    _c("1.9", "MFA is enabled for every IAM user with a console password",
       "account/credential-report: each user with password_enabled=true must have mfa_active=true.", ["account"], ["IAM.5"], severity="HIGH"),
    _c("1.11", "Credentials unused for 45 days or more are disabled",
       "account/credential-report: passwords and active access keys not used for 45+ days should be disabled.", ["account"], ["IAM.22"]),
    _c("1.13", "Access keys are rotated every 90 days or less",
       "account/credential-report: active access keys last rotated more than 90 days before the scan FAIL.", ["account"], ["IAM.3"]),
    _c("1.14", "IAM users receive permissions only through groups",
       "account/iam-user-policies: users should have no attached or inline policies.", ["account"], ["IAM.2"], severity="LOW"),
    _c("1.16", "A support role exists to manage incidents with AWS Support",
       "account/managed-policy-attachments: AWSSupportAccess must be attached to at least one role, user or group.", ["account"], ["IAM.18"], severity="LOW"),
    _c("1.18", "Expired SSL/TLS certificates stored in IAM are removed",
       "account/server-certificates: no certificate with an expiration date before the scan.", ["account"], ["IAM.26"]),
    _c("1.19", "IAM Access Analyzer is enabled",
       "region-posture: each scanned region should have an ACTIVE analyzer.", ["region-posture"], ["IAM.28"]),
    _c("1.21", "AWSCloudShellFullAccess is not attached to identities",
       "account/managed-policy-attachments: AWSCloudShellFullAccess must have no roles, users or groups.", ["account"], ["IAM.27"]),
    # 2 Storage
    _c("2.1.1", "S3 bucket policies deny HTTP (non-TLS) requests",
       "s3 bucket: policy_denies_insecure_transport must be true.", ["s3"], ["S3.5"]),
    _c("2.1.2", "MFA delete is enabled on S3 buckets",
       "s3 bucket: mfa_delete must be Enabled. Typically only expected on buckets holding critical data.", ["s3"], ["S3.20"], severity="LOW"),
    _c("2.1.4", "S3 Block Public Access is enabled (account and bucket)",
       "s3 account block and each bucket public_access_block: all four settings true.", ["s3"], ["S3.1", "S3.8"], ["S3-001", "S3-002"], "HIGH"),
    _c("2.2.1", "RDS storage is encrypted at rest",
       "rds instance/cluster: storage_encrypted must be true.", ["rds"], ["RDS.3"], ["RDS-002"], "HIGH"),
    _c("2.2.2", "RDS automatic minor version upgrade is enabled",
       "rds instance: auto_minor_version_upgrade must be true.", ["rds"], ["RDS.13"]),
    _c("2.2.3", "RDS instances are not publicly accessible",
       "rds instance: publicly_accessible must be false.", ["rds"], ["RDS.2"], ["RDS-001"], "CRITICAL"),
    _c("2.2.4", "RDS uses Multi-AZ deployments",
       "rds instance/cluster: multi_az must be true.", ["rds"], ["RDS.5", "RDS.15"], severity="LOW"),
    _c("2.3.1", "EFS file systems are encrypted at rest",
       "inventory AWS::EFS::FileSystem: Encrypted must be true.", ["inventory:efs"], ["EFS.1", "EFS.8"], severity="HIGH"),
    # 3 Logging
    _c("3.1", "CloudTrail is enabled in all regions",
       "cloudtrail: at least one trail with is_multi_region and is_logging true.", ["cloudtrail"], ["CloudTrail.1"], ["CT-001"], "CRITICAL"),
    _c("3.2", "CloudTrail log file validation is enabled",
       "cloudtrail trail: log_file_validation must be true.", ["cloudtrail"], ["CloudTrail.4"]),
    _c("3.3", "AWS Config is enabled in all regions",
       "config: each region has a recorder that is recording.", ["config"], ["Config.1"], ["CFG-001"], "HIGH"),
    _c("3.4", "S3 access logging is enabled on the CloudTrail bucket",
       "cloudtrail s3_bucket_name, then that s3 bucket: logging_enabled must be true. UNKNOWN if the bucket is in another account.", ["cloudtrail", "s3"], ["CloudTrail.7"]),
    _c("3.5", "CloudTrail logs are encrypted with KMS",
       "cloudtrail trail: kms_key_id must be set.", ["cloudtrail"], ["CloudTrail.2"]),
    _c("3.6", "Rotation is enabled for customer-managed symmetric KMS keys",
       "kms customer-managed-key: rotation_enabled must be true where it is not null.", ["kms"], ["KMS.4"], ["KMS-001"]),
    _c("3.7", "VPC flow logging is enabled in all VPCs",
       "networking: each vpc has an ACTIVE flow log.", ["networking"], ["EC2.6"], ["NET-001"]),
    _c("3.8", "Object-level logging for S3 write events is enabled",
       "cloudtrail event selectors: S3 data events for WriteOnly or All on all buckets.", ["cloudtrail"], ["S3.22"], severity="LOW"),
    _c("3.9", "Object-level logging for S3 read events is enabled",
       "cloudtrail event selectors: S3 data events for ReadOnly or All on all buckets.", ["cloudtrail"], ["S3.23"], severity="LOW"),
    # 4 Monitoring (manual in Security Hub for v5.0.0; numbers to be confirmed from the CIS document)
    _c("4.x", "CloudWatch metric filters and alarms exist for security events",
       "cloudtrail cloudwatch_logs_log_group_arn must be set; metric filter evidence is not collected, so report UNKNOWN with a manual-check recommendation.", ["cloudtrail"], [f"CloudWatch.{i}" for i in range(1, 15)], automated=False),
    # 5 Networking
    _c("5.1.1", "EBS default encryption is enabled",
       "region-posture: ebs_encryption_by_default must be true in each region.", ["region-posture", "ec2"], ["EC2.7"], ["EC2-003"]),
    _c("5.2", "Network ACLs do not allow ingress from 0.0.0.0/0 to ports 22 or 3389",
       "networking network-acl entries: no ingress allow rule from 0.0.0.0/0 or ::/0 covering 22 or 3389 (protocol -1 covers all).", ["networking"], ["EC2.21"]),
    _c("5.3", "Security groups do not allow IPv4 ingress from 0.0.0.0/0 to admin ports",
       "ec2 security-group ingress: no 0.0.0.0/0 rule covering 22 or 3389.", ["ec2"], ["EC2.53"], ["EC2-001", "EC2-002"], "HIGH"),
    _c("5.4", "Security groups do not allow IPv6 ingress from ::/0 to admin ports",
       "ec2 security-group ingress: no ::/0 rule covering 22 or 3389.", ["ec2"], ["EC2.54"], ["EC2-001", "EC2-002"], "HIGH"),
    _c("5.5", "Default security groups restrict all traffic",
       "ec2 security-group with group_name 'default': no ingress rules (egress is not collected).", ["ec2"], ["EC2.2"]),
    _c("5.7", "EC2 instances require IMDSv2",
       "ec2 instance: http_tokens must be 'required'.", ["ec2"], ["EC2.8"], ["EC2-004"], "HIGH"),
]

CONTROLS_BY_ID = {c["id"]: c for c in CIS_CONTROLS}


def controls_for_services(services: set[str]) -> list[dict]:
    """CIS controls whose evidence comes from any of the given evidence services."""
    out = []
    for control in CIS_CONTROLS:
        names = {s.split(":")[0] for s in control["services"]}
        if names & services:
            out.append(control)
    return out
