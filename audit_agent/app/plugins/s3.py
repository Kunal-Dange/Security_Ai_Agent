from app.plugins.base import AuditPlugin
from app.models import Evidence
from app.aws import client
from botocore.exceptions import ClientError

class S3Plugin(AuditPlugin):
    name = "s3"
    is_global = True
    def collect(self, context):
        s3 = client(context.session, "s3", "us-east-1")
        out = []
        s3control = client(context.session, "s3control", "us-east-1")
        try:
            account_pab = s3control.get_public_access_block(AccountId=context.account_id).get("PublicAccessBlockConfiguration", {})
            account_pab_error = None
        except ClientError as e:
            account_pab, account_pab_error = {}, e.response.get("Error", {}).get("Code", "Unknown")
        out.append(Evidence(evidence_id="s3:account-pab", service="s3", resource_type="account",
            resource_id=context.account_id, source="S3Control.GetPublicAccessBlock",
            data={"block": account_pab, "error": account_pab_error}))
        for bucket in s3.list_buckets().get("Buckets", []):
            name = bucket["Name"]
            data = {"name": name}
            try:
                data["public_access_block"] = s3.get_public_access_block(Bucket=name).get("PublicAccessBlockConfiguration", {})
            except ClientError as e:
                data["public_access_block_error"] = e.response.get("Error", {}).get("Code", "Unknown")
            try:
                loc = s3.get_bucket_location(Bucket=name).get("LocationConstraint")
                region = loc or "us-east-1"
                regional = client(context.session, "s3", region)
                data["encryption"] = regional.get_bucket_encryption(Bucket=name).get("ServerSideEncryptionConfiguration", {})
            except ClientError as e:
                data["encryption_error"] = e.response.get("Error", {}).get("Code", "Unknown")
                regional = s3
            try:
                data["logging_enabled"] = bool(regional.get_bucket_logging(Bucket=name).get("LoggingEnabled"))
            except ClientError as e:
                data["logging_error"] = e.response.get("Error", {}).get("Code", "Unknown")
            try:
                versioning = regional.get_bucket_versioning(Bucket=name)
                data["versioning"] = versioning.get("Status", "Disabled")
                data["mfa_delete"] = versioning.get("MFADelete", "Disabled")
            except ClientError as e:
                data["versioning_error"] = e.response.get("Error", {}).get("Code", "Unknown")
            try:
                policy = regional.get_bucket_policy(Bucket=name).get("Policy", "")
                data["policy_denies_insecure_transport"] = _denies_insecure_transport(policy)
            except ClientError as e:
                code = e.response.get("Error", {}).get("Code", "Unknown")
                if code == "NoSuchBucketPolicy":
                    data["policy_denies_insecure_transport"] = False
                else:
                    data["policy_error"] = code
            out.append(Evidence(evidence_id=f"s3:bucket:{name}", service="s3",
                resource_type="bucket", resource_id=name, source="S3.GetBucket*",
                data=data))
        return out


def _denies_insecure_transport(policy_text: str) -> bool:
    """True when the bucket policy has a Deny statement on aws:SecureTransport = false."""
    import json
    try:
        policy = json.loads(policy_text or "{}")
    except ValueError:
        return False
    statements = policy.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    for st in statements:
        if st.get("Effect") != "Deny":
            continue
        for cond in (st.get("Condition") or {}).values():
            value = {k.lower(): v for k, v in cond.items()}.get("aws:securetransport")
            if str(value).lower() in ("false", "['false']"):
                return True
    return False
