from types import SimpleNamespace

from botocore.exceptions import ClientError
from fastapi.testclient import TestClient

from app import config, engine
from app.ai.schema import AIFinding, AIGroupResult
from app.controls.evaluator import evaluate
from app.models import AuditContext, Evidence
from app.plugins import get_plugins
from app.plugins.base import AuditPlugin
from app.plugins.securityhub import SecurityHubPlugin


def test_securityhub_not_subscribed_counts_as_disabled():
    class Hub:
        def describe_hub(self):
            raise ClientError({"Error": {"Code": "InvalidAccessException", "Message": "not subscribed"}}, "DescribeHub")
        def describe_standards(self):
            return {"Standards": []}
        def get_enabled_standards(self, **kw):
            return {"StandardsSubscriptions": []}

    class Session:
        def client(self, *a, **k):
            return Hub()
    evidence = SecurityHubPlugin().collect(AuditContext(Session(), "1", "arn", ["ap-south-1"]))
    findings = [f for f in evaluate(evidence) if f.control_id == "SH-001"]
    assert findings[0].status == "FAIL"


def test_no_cloudtrail_is_fail_and_ineligible_kms_is_not_applicable():
    kms = Evidence(evidence_id="k", service="kms", resource_type="customer-managed-key", resource_id="k",
                   region="r", source="t", data={"rotation_enabled": None})
    findings = {f.control_id: f.status for f in evaluate([kms])}
    assert findings["CT-001"] == "FAIL"
    assert findings["KMS-001"] == "NOT_APPLICABLE"


def test_include_global_false_skips_account_wide_collectors():
    names = {p.name for p in get_plugins(include_global=False)}
    assert "iam" not in names and "s3" not in names and "inventory-global" not in names
    assert "ec2" in names and "inventory" in names


def test_unknown_host_header_is_rejected():
    from app.main import app
    assert TestClient(app, base_url="http://evil.example").get("/api/health").status_code == 400
    assert TestClient(app).get("/api/health").status_code == 200


class StaticPlugin(AuditPlugin):
    def __init__(self, name, items):
        self.name, self.items = name, items
    def collect(self, context):
        return self.items


def test_full_audit_with_claude_renders_report(monkeypatch):
    from app import main
    monkeypatch.setattr(config, "AI_EVALUATION", "on")
    monkeypatch.setattr(config, "AI_PROVIDER", "anthropic")
    iam = Evidence(evidence_id="iam:account-summary", service="iam", resource_type="account", resource_id="123456789012",
                   source="t", data={"AccountMFAEnabled": 0, "AccountAccessKeysPresent": 0})
    secret = Evidence(evidence_id="cc:r:AWS::Lambda::Function:f", service="inventory", resource_type="configuration",
                      resource_id="f", region="ap-south-1", source="t",
                      data={"cfn_type": "AWS::Lambda::Function", "aws_service": "lambda",
                            "properties": {"Environment": {"Variables": {"DB_PASSWORD": "hunter2"}}}})
    res = Evidence(evidence_id="inv:arn:aws:eks:r:1:cluster/prod", service="inventory", resource_type="resource",
                   resource_id="arn:aws:eks:r:1:cluster/prod", region="ap-south-1", source="t",
                   data={"cfn_type": "AWS::EKS::Cluster", "aws_service": "eks"})
    monkeypatch.setattr(engine, "get_plugins", lambda include_global=True: [StaticPlugin("iam", [iam]), StaticPlugin("inventory", [secret, res])])
    monkeypatch.setattr(engine, "get_identity", lambda s: {"Account": "123456789012", "Arn": "arn:aws:sts::1:assumed-role/Audit/x"})

    prompts = []
    def parse(**kw):
        prompts.append(kw["messages"][0]["content"])
        findings = [AIFinding(control_id="1.4", framework="CIS AWS Foundations v5.0.0", title="Root MFA <b>",
                              resource_id="account", status="FAIL", severity="CRITICAL",
                              evidence_ids=["iam:account-summary"], reasoning="AccountMFAEnabled is 0.",
                              recommendation="Enable MFA on the root user.", confidence="high")]
        return SimpleNamespace(stop_reason="end_turn", parsed_output=AIGroupResult(findings=findings if "Identity" in prompts[-1] else [], notes=""),
                               usage=SimpleNamespace(input_tokens=1, output_tokens=1, cache_read_input_tokens=0), model=kw["model"])
    client = SimpleNamespace(beta=SimpleNamespace(messages=SimpleNamespace(parse=parse)))

    result = engine.run_audit(object(), ["ap-south-1"], audit_id="test-audit", ai_client=client)
    assert not any("hunter2" in p for p in prompts)  # secrets never reach Claude
    assert result["ai"]["cis_score"]["failed"] == 1
    assert result["inventory"]["services"][0]["service"] in ("eks", "lambda")

    main.save_audit("test-audit", result)
    page = TestClient(main.app).get("/reports/test-audit")
    assert page.status_code == 200
    assert "CIS benchmark assessment" in page.text and "Enable MFA on the root user." in page.text
    assert "Root MFA &lt;b&gt;" in page.text  # Claude output is escaped
    assert "Services found in the account" in page.text and "hunter2" not in page.text


def test_running_and_failed_audits_show_status(monkeypatch):
    from app import main
    main.save_audit("run-1", {"audit_id": "run-1", "started_at": "2026-12-05T10:00:00"}, status="RUNNING")
    main.save_audit("fail-1", {"audit_id": "fail-1", "started_at": "2026-12-05T09:00:00", "error": "AccessDenied: <x>"}, status="FAILED")
    client = TestClient(main.app)
    home = client.get("/").text
    assert "Running…" in home and "Failed: see details" in home
    failed = client.get("/reports/fail-1").text
    assert "Audit failed" in failed and "&lt;x&gt;" in failed
