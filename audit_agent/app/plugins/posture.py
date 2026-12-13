"""Extra read-only evidence that CIS AWS Foundations checks need."""
import csv
import io
import time

from botocore.exceptions import ClientError

from app.aws import client, describe_error
from app.models import Evidence
from app.plugins.base import AuditPlugin, RegionalAuditPlugin

CREDENTIAL_REPORT_FIELDS = [
    "user", "arn", "user_creation_time", "password_enabled", "password_last_used",
    "password_last_changed", "mfa_active", "access_key_1_active", "access_key_1_last_rotated",
    "access_key_1_last_used_date", "access_key_2_active", "access_key_2_last_rotated",
    "access_key_2_last_used_date",
]
MAX_USERS = 500


def _code(exc):
    return describe_error(exc)


class AccountPosturePlugin(AuditPlugin):
    """Account-wide IAM and contact posture (CIS section 1)."""
    name = "account"
    is_global = True

    def collect(self, context):
        out = []
        iam = client(context.session, "iam", "us-east-1")
        out.append(self._credential_report(iam, context))
        out.append(self._users(iam, context))
        out.append(self._policy_entities(iam, context))
        out.append(self._server_certificates(iam, context))
        out.append(self._security_contact(context))
        return out

    def _ev(self, context, key, data, source):
        return Evidence(evidence_id=f"account:{key}", service="account", resource_type=key,
                        resource_id=context.account_id, source=source, data=data)

    def _credential_report(self, iam, context):
        try:
            for _ in range(10):
                if iam.generate_credential_report().get("State") == "COMPLETE":
                    break
                time.sleep(2)
            content = iam.get_credential_report()["Content"]
            if isinstance(content, bytes):
                content = content.decode("utf-8")
            rows = list(csv.DictReader(io.StringIO(content)))[:MAX_USERS]
            users = [{k: row.get(k) for k in CREDENTIAL_REPORT_FIELDS} for row in rows]
            return self._ev(context, "credential-report", {"users": users}, "IAM.GetCredentialReport")
        except ClientError as exc:
            return self._ev(context, "credential-report", {"error": _code(exc)}, "IAM.GetCredentialReport")

    def _users(self, iam, context):
        users = []
        try:
            for page in iam.get_paginator("list_users").paginate():
                for user in page.get("Users", []):
                    if len(users) >= MAX_USERS:
                        break
                    name = user["UserName"]
                    attached = [p["PolicyName"] for p in iam.list_attached_user_policies(UserName=name).get("AttachedPolicies", [])]
                    inline = iam.list_user_policies(UserName=name).get("PolicyNames", [])
                    users.append({"user": name, "attached_policies": attached, "inline_policies": inline})
            return self._ev(context, "iam-user-policies", {"users": users}, "IAM.ListUsers/ListAttachedUserPolicies")
        except ClientError as exc:
            return self._ev(context, "iam-user-policies", {"error": _code(exc), "users": users}, "IAM.ListUsers")

    def _policy_entities(self, iam, context):
        data = {}
        for policy in ("AWSSupportAccess", "AWSCloudShellFullAccess"):
            arn = f"arn:aws:iam::aws:policy/{policy}"
            try:
                resp = iam.list_entities_for_policy(PolicyArn=arn)
                data[policy] = {
                    "roles": [r["RoleName"] for r in resp.get("PolicyRoles", [])],
                    "users": [u["UserName"] for u in resp.get("PolicyUsers", [])],
                    "groups": [g["GroupName"] for g in resp.get("PolicyGroups", [])],
                }
            except ClientError as exc:
                data[policy] = {"error": _code(exc)}
        return self._ev(context, "managed-policy-attachments", data, "IAM.ListEntitiesForPolicy")

    def _server_certificates(self, iam, context):
        try:
            certs = iam.list_server_certificates().get("ServerCertificateMetadataList", [])
            data = {"certificates": [{"name": c.get("ServerCertificateName"),
                                      "expiration": str(c.get("Expiration"))} for c in certs]}
        except ClientError as exc:
            data = {"error": _code(exc)}
        return self._ev(context, "server-certificates", data, "IAM.ListServerCertificates")

    def _security_contact(self, context):
        try:
            account = client(context.session, "account", "us-east-1")
            contact = account.get_alternate_contact(AlternateContactType="SECURITY").get("AlternateContact", {})
            data = {"security_contact_present": bool(contact.get("EmailAddress"))}
        except ClientError as exc:
            code = _code(exc)
            data = {"security_contact_present": False} if code == "ResourceNotFoundException" else {"error": code}
        return self._ev(context, "security-contact", data, "Account.GetAlternateContact")


class RegionPosturePlugin(RegionalAuditPlugin):
    """Per-region defaults: EBS default encryption and IAM Access Analyzer."""
    name = "region-posture"

    def collect_region(self, context, region):
        data = {}
        try:
            data["ebs_encryption_by_default"] = client(context.session, "ec2", region).get_ebs_encryption_by_default().get("EbsEncryptionByDefault")
        except ClientError as exc:
            data["ebs_encryption_error"] = _code(exc)
        try:
            analyzers = client(context.session, "accessanalyzer", region).list_analyzers().get("analyzers", [])
            data["access_analyzers"] = [{"name": a.get("name"), "type": a.get("type"), "status": a.get("status")} for a in analyzers]
        except ClientError as exc:
            data["access_analyzer_error"] = _code(exc)
        return [Evidence(evidence_id=f"region-posture:{region}", service="region-posture",
                         resource_type="region-defaults", resource_id=f"defaults:{region}", region=region,
                         source="EC2.GetEbsEncryptionByDefault/AccessAnalyzer.ListAnalyzers", data=data)]
