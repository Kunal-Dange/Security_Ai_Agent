from types import SimpleNamespace

import pytest

from app import config
from app.ai import evaluator
from app.ai.schema import AIFinding, AIGroupResult
from app.models import Evidence, Finding


def ev(eid, service, rtype, rid, data, region=None):
    return Evidence(evidence_id=eid, service=service, resource_type=rtype, resource_id=rid,
                    region=region, source="test", data=data)


EVIDENCE = [
    ev("iam:account-summary", "iam", "account", "123456789012", {"AccountMFAEnabled": 0, "AccountAccessKeysPresent": 0}),
    ev("ec2:sg:ap-south-1:sg-1", "ec2", "security-group", "sg-1", {"group_name": "web", "ingress": []}, "ap-south-1"),
    ev("cc:ap-south-1:AWS::SQS::Queue:q", "inventory", "configuration", "q",
       {"cfn_type": "AWS::SQS::Queue", "aws_service": "sqs", "properties": {"SqsManagedSseEnabled": False}}, "ap-south-1"),
]
RULES = [
    Finding(control_id="IAM-002", title="t", service="iam", severity="CRITICAL", status="FAIL", description="", resource_id="account"),
    Finding(control_id="EC2-001", title="t", service="ec2", severity="HIGH", status="PASS", description="", resource_id="sg-1", region="ap-south-1"),
]


def finding(**kw):
    base = dict(control_id="1.4", framework="CIS AWS Foundations v5.0.0", title="Root MFA", resource_id="account",
                region=None, status="FAIL", severity="CRITICAL", evidence_ids=["iam:account-summary"],
                reasoning="r", recommendation="Enable MFA.", confidence="high")
    base.update(kw)
    return AIFinding(**base)


class FakeClient:
    """Answers each request according to the area named in the prompt."""

    def __init__(self, answers, stop_reason="end_turn"):
        self.answers, self.stop_reason, self.requests = answers, stop_reason, []
        self.beta = SimpleNamespace(messages=SimpleNamespace(parse=self.parse))

    def parse(self, **kwargs):
        self.requests.append(kwargs)
        prompt = kwargs["messages"][0]["content"]
        result = next((r for key, r in self.answers.items() if key in prompt), AIGroupResult(findings=[], notes=""))
        usage = SimpleNamespace(input_tokens=100, output_tokens=10, cache_read_input_tokens=50)
        return SimpleNamespace(stop_reason=self.stop_reason, parsed_output=result, usage=usage, model=kwargs["model"])


@pytest.fixture
def ai_on(monkeypatch):
    monkeypatch.setattr(config, "AI_EVALUATION", "on")
    monkeypatch.setattr(config, "AI_PROVIDER", "anthropic")


def test_anthropic_skipped_without_credentials(monkeypatch):
    monkeypatch.setattr(config, "AI_EVALUATION", "auto")
    monkeypatch.setattr(config, "AI_PROVIDER", "anthropic")
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_AUTH_TOKEN", raising=False)
    result = evaluator.run_ai_evaluation(EVIDENCE, RULES)
    assert result["enabled"] is False and "ANTHROPIC_API_KEY" in result["message"]


def test_jobs_cover_cis_sections_and_extra_services():
    jobs = evaluator.build_jobs(EVIDENCE, RULES)
    groups = [j["group"] for j in jobs]
    assert "Identity and access (CIS 1)" in groups
    assert "Service review: sqs" in groups
    identity = next(j for j in jobs if j["group"].startswith("Identity"))
    assert "1.4" in identity["controls"] and "iam:account-summary" in identity["prompt"]
    assert "IAM-002" in identity["prompt"]  # rule results are shared for cross-checking


def test_large_evidence_is_split_into_parts(monkeypatch):
    monkeypatch.setattr(config, "AI_MAX_EVIDENCE_CHARS", 300)
    many = [ev(f"ec2:sg:r:sg-{i}", "ec2", "security-group", f"sg-{i}", {"ingress": [], "group_name": "x" * 100}, "r") for i in range(6)]
    jobs = [j for j in evaluator.build_jobs(many, []) if j["group"].startswith("Networking")]
    assert len(jobs) > 1 and all(j["parts"] == len(jobs) for j in jobs)
    assert "part 1 of" in jobs[0]["prompt"]


def test_results_are_validated_and_cross_checked(ai_on):
    answers = {
        "Identity and access": AIGroupResult(findings=[
            finding(),                                                     # agrees with IAM-002 FAIL
            finding(control_id="1.99", title="Invented"),                  # not in catalog
            finding(control_id="1.3", status="PASS", evidence_ids=["made-up-id"]),  # no valid evidence
        ], notes="n"),
        "Networking": AIGroupResult(findings=[
            finding(control_id="5.3", title="SSH", resource_id="sg-1", region="ap-south-1", severity="HIGH",
                    evidence_ids=["ec2:sg:ap-south-1:sg-1"]),              # disagrees with EC2-001 PASS
        ], notes=""),
        "sqs": AIGroupResult(findings=[
            finding(control_id="BP", framework="Best practice", title="SQS encryption", resource_id="q",
                    severity="MEDIUM", evidence_ids=["cc:ap-south-1:AWS::SQS::Queue:q"]),
        ], notes=""),
    }
    client = FakeClient(answers)
    result = evaluator.run_ai_evaluation(EVIDENCE, RULES, client=client)
    by = {(f["control_id"], f["title"]): f for f in result["findings"]}

    assert by[("1.4", "Root MFA")]["rule_agreement"] == "agrees with IAM-002"
    invented = by[("BP", "Invented")]
    assert invented["framework"] == "Best practice" and invented["needs_review"]
    no_evidence = by[("1.3", "Root MFA")]
    assert no_evidence["status"] == "UNKNOWN" and no_evidence["evidence_ids"] == []
    ssh = by[("5.3", "SSH")]
    assert ssh["needs_review"] and ssh["rule_agreement"].startswith("disagrees with EC2-001")
    assert by[("BP", "SQS encryption")]["status"] == "FAIL"

    assert result["status"] == "COMPLETED"
    assert result["cis_score"]["failed"] == 2
    coverage = {row["id"]: row["status"] for row in result["coverage"]}
    assert coverage["1.4"] == "FAIL" and coverage["2.2.1"] == "NOT_ASSESSED"
    assert result["usage"]["cache_read_input_tokens"] > 0
    request = client.requests[0]
    assert request["model"] == config.CLAUDE_MODEL
    assert request["system"][0]["cache_control"] == {"type": "ephemeral"}
    assert request["output_format"] is AIGroupResult
    assert "<evidence>" in request["messages"][0]["content"]


def test_refusals_and_errors_are_reported_not_raised(ai_on):
    result = evaluator.run_ai_evaluation(EVIDENCE, RULES, client=FakeClient({}, stop_reason="refusal"))
    assert result["status"] == "ERROR"
    assert all(g["error"] == "Claude declined this request." for g in result["groups"])

    class Broken(FakeClient):
        def parse(self, **kwargs):
            raise RuntimeError("network down")
    result = evaluator.run_ai_evaluation(EVIDENCE, RULES, client=Broken({}))
    assert result["status"] == "ERROR" and "network down" in result["groups"][0]["error"]


def test_split_account_level_results_are_merged(ai_on):
    findings = [
        {"control_id": "3.1", "framework": "CIS AWS Foundations v5.0.0", "resource_id": "account", "region": None, "status": "PASS", "evidence_ids": ["a"]},
        {"control_id": "3.1", "framework": "CIS AWS Foundations v5.0.0", "resource_id": "account", "region": None, "status": "FAIL", "evidence_ids": ["b"]},
    ]
    merged = evaluator._merge_account_level(findings)
    assert len(merged) == 1 and merged[0]["status"] == "FAIL" and merged[0]["evidence_ids"] == ["a", "b"]


def test_control_mapped_to_several_rules_agrees_when_any_rule_fails():
    rules = [
        Finding(control_id="EC2-001", title="t", service="ec2", severity="HIGH", status="FAIL", description="", resource_id="sg-1"),
        Finding(control_id="EC2-002", title="t", service="ec2", severity="HIGH", status="PASS", description="", resource_id="sg-1"),
    ]
    f = {"control_id": "5.3", "framework": "CIS AWS Foundations v5.0.0", "resource_id": "sg-1",
         "status": "FAIL", "confidence": "high", "validation": []}
    evaluator.cross_check([f], rules)
    assert f["rule_agreement"] == "agrees with EC2-001, EC2-002" and not f["needs_review"]
    f2 = dict(f, status="PASS")
    evaluator.cross_check([f2], rules)
    assert f2["needs_review"] and "disagrees" in f2["rule_agreement"]
