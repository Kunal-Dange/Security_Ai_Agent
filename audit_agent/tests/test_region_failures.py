from botocore.exceptions import ClientError

from app import engine
from app.models import AuditContext, Evidence
from app.plugins.base import RegionalAuditPlugin
from app.plugins.ec2 import EC2Plugin


def denied(op="Describe"):
    return ClientError({"Error": {"Code": "AccessDenied", "Message": "SCP"}}, op)


class FlakyPlugin(RegionalAuditPlugin):
    def __init__(self, name, bad_regions, resource_type="regional-service"):
        self.name = name
        self.bad_regions = set(bad_regions)
        self.resource_type = resource_type

    def collect_region(self, context, region):
        if region in self.bad_regions:
            raise denied()
        if self.resource_type is None:
            return []  # healthy region with no resources of this kind
        data = {"enabled": True} if self.name == "securityhub" else {"statuses": [{"recording": True}]}
        return [Evidence(evidence_id=f"{self.name}:{region}", service=self.name,
                         resource_type=self.resource_type, resource_id=self.name,
                         region=region, source="test", data=data)]


def context(regions):
    return AuditContext(session=None, account_id="123456789012", caller_arn="arn", regions=regions)


def test_one_failed_region_keeps_other_regions():
    ctx = context(["ap-south-1", "eu-west-1", "us-east-1"])
    evidence = FlakyPlugin("config", {"eu-west-1"}).collect(ctx)
    assert [e.region for e in evidence] == ["ap-south-1", "us-east-1"]
    assert ctx.region_errors["config"] == [{"region": "eu-west-1", "error": "AccessDenied"}]


def test_real_ec2_plugin_survives_a_denied_region():
    class Paginator:
        def __init__(self, key, region):
            self.key, self.region = key, region
        def paginate(self):
            if self.region == "eu-west-1":
                raise denied()
            if self.key == "describe_security_groups":
                return [{"SecurityGroups": [{"GroupId": f"sg-{self.region}", "IpPermissions": []}]}]
            return [{}]

    class Ec2:
        def __init__(self, region):
            self.region = region
        def get_paginator(self, key):
            return Paginator(key, self.region)

    class Session:
        def client(self, service, region_name=None, config=None):
            return Ec2(region_name)

    ctx = AuditContext(Session(), "123456789012", "arn", ["ap-south-1", "eu-west-1"])
    evidence = EC2Plugin().collect(ctx)
    assert [e.resource_id for e in evidence] == ["sg-ap-south-1"]
    assert ctx.region_errors["ec2"][0]["region"] == "eu-west-1"


def test_run_plugin_marks_partial_and_all_failed_as_error():
    ctx = context(["a", "b"])
    evidence = []
    partial = engine._run_plugin(FlakyPlugin("config", {"b"}), ctx, evidence)
    assert partial.status == "PARTIAL"
    assert partial.failed_regions == [{"region": "b", "error": "AccessDenied"}]
    assert partial.evidence_count == 1
    failed = engine._run_plugin(FlakyPlugin("securityhub", {"a", "b"}), ctx, evidence)
    assert failed.status == "ERROR"


def test_audit_reports_unknown_for_failed_region_not_pass_or_na(monkeypatch):
    plugins = [FlakyPlugin("securityhub", {"eu-west-1"}), FlakyPlugin("config", {"eu-west-1"}),
               FlakyPlugin("rds", {"eu-west-1"}, resource_type=None)]
    monkeypatch.setattr(engine, "get_plugins", lambda include_global=True: plugins)
    monkeypatch.setattr(engine, "get_identity", lambda s: {"Account": "123456789012", "Arn": "arn"})
    result = engine.run_audit(object(), ["ap-south-1", "eu-west-1"])

    by_control_region = {(f["control_id"], f["region"]): f["status"] for f in result["findings"]}
    assert by_control_region[("SH-001", "ap-south-1")] == "PASS"
    assert by_control_region[("SH-001", "eu-west-1")] == "UNKNOWN"
    assert by_control_region[("CFG-001", "ap-south-1")] == "PASS"
    assert by_control_region[("CFG-001", "eu-west-1")] == "UNKNOWN"
    # RDS found nothing in the healthy region but could not look in eu-west-1: unknown, not N/A.
    rds = [f for f in result["findings"] if f["service"] == "rds"]
    assert rds and all(f["status"] == "UNKNOWN" for f in rds)
    statuses = {p["plugin"]: p["status"] for p in result["plugin_results"]}
    assert statuses == {"securityhub": "PARTIAL", "config": "PARTIAL", "rds": "PARTIAL"}
    assert any("could not be scanned" in r for r in result["recommendations"])
