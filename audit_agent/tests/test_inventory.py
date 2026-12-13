import json

from botocore.exceptions import ClientError

from app import config
from app.models import AuditContext
from app.plugins.inventory import GlobalInventoryPlugin, InventoryPlugin, aws_service_of


def err(code):
    return ClientError({"Error": {"Code": code, "Message": "x"}}, "Op")


class Pager:
    def __init__(self, pages):
        self.pages = pages

    def paginate(self, **kwargs):
        pages = self.pages(kwargs) if callable(self.pages) else self.pages
        if isinstance(pages, Exception):
            raise pages
        return pages


class FakeSession:
    def __init__(self, rex=None, tagging=None, cc=None):
        self.rex, self.tagging, self.cc = rex, tagging, cc or {}
        self.get_calls = []

    def client(self, service, region_name=None, config=None):
        session = self

        class C:
            def get_paginator(self, op):
                if service == "resource-explorer-2":
                    return Pager(session.rex)
                if service == "resourcegroupstaggingapi":
                    return Pager(session.tagging)
                if service == "cloudcontrol":
                    def pages(kw):
                        value = session.cc.get(kw["TypeName"], err("UnsupportedActionException"))
                        return value
                    return Pager(pages)
                raise AssertionError(service)

            def get_resource(self, TypeName, Identifier):
                session.get_calls.append(Identifier)
                return {"ResourceDescription": {"Properties": json.dumps({"Name": Identifier, "Encrypted": False, "Arn": "a"})}}
        return C()


def ctx(session, regions=("ap-south-1",)):
    return AuditContext(session, "123456789012", "arn", list(regions))


def test_resource_explorer_lists_everything_and_cloud_control_reads_present_types():
    session = FakeSession(
        rex=[{"Resources": [
            {"Arn": "arn:aws:eks:ap-south-1:1:cluster/prod", "CfnResourceType": "AWS::EKS::Cluster", "ResourceType": "eks:cluster", "Region": "ap-south-1"},
            {"Arn": "arn:aws:sqs:ap-south-1:1:jobs", "CfnResourceType": "AWS::SQS::Queue", "ResourceType": "sqs:queue", "Region": "ap-south-1"},
            {"Arn": "arn:aws:ec2:ap-south-1:1:network-interface/eni-1", "CfnResourceType": "AWS::EC2::NetworkInterface", "ResourceType": "ec2:network-interface", "Region": "ap-south-1"},
        ]}],
        cc={
            "AWS::EKS::Cluster": [{"ResourceDescriptions": [{"Identifier": "prod", "Properties": json.dumps({"Name": "prod", "ResourcesVpcConfig": {"EndpointPublicAccess": True}, "Version": "1.29"})}]}],
            "AWS::SQS::Queue": [{"ResourceDescriptions": [{"Identifier": "https://sqs/jobs", "Properties": json.dumps({"QueueUrl": "u"})}]}],
        },
    )
    evidence = InventoryPlugin().collect(ctx(session))
    resources = [e for e in evidence if e.resource_type == "resource"]
    configs = {e.data["cfn_type"]: e for e in evidence if e.resource_type == "configuration"}
    summary = next(e for e in evidence if e.resource_type == "region-summary")
    assert len(resources) == 3
    assert set(configs) == {"AWS::EKS::Cluster", "AWS::SQS::Queue"}  # NetworkInterface is skipped
    assert configs["AWS::EKS::Cluster"].data["properties"]["ResourcesVpcConfig"]["EndpointPublicAccess"] is True
    assert session.get_calls == ["https://sqs/jobs"]  # identifier-only listing triggers a full read
    assert summary.data["discovery_source"].startswith("ResourceExplorer")


def test_falls_back_to_tagging_api_and_curated_types_without_an_index():
    session = FakeSession(
        rex=err("UnauthorizedException"),
        tagging=[{"ResourceTagMappingList": [{"ResourceARN": "arn:aws:sns:ap-south-1:1:alerts"}]}],
        cc={"AWS::SNS::Topic": [{"ResourceDescriptions": [{"Identifier": "alerts", "Properties": json.dumps({"TopicName": "alerts", "KmsMasterKeyId": "", "x": 1})}]}]},
    )
    evidence = InventoryPlugin().collect(ctx(session))
    summary = next(e for e in evidence if e.resource_type == "region-summary")
    assert "Tagging API" in summary.data["note"]
    assert any(e.data.get("cfn_type") == "AWS::SNS::Topic" for e in evidence if e.resource_type == "configuration")
    assert next(e for e in evidence if e.resource_type == "resource").data["aws_service"] == "sns"


def test_per_type_errors_do_not_fail_the_region_and_caps_apply(monkeypatch):
    monkeypatch.setattr(config, "DISCOVERY_MAX_RESOURCES_PER_TYPE", 2)
    many = [{"ResourceDescriptions": [{"Identifier": f"q{i}", "Properties": json.dumps({"a": 1, "b": 2, "c": 3})} for i in range(5)]}]
    session = FakeSession(
        rex=[{"Resources": [{"Arn": "arn:aws:sqs:r:1:q", "CfnResourceType": "AWS::SQS::Queue", "Region": "ap-south-1"},
                            {"Arn": "arn:aws:kinesis:r:1:stream/s", "CfnResourceType": "AWS::Kinesis::Stream", "Region": "ap-south-1"}]}],
        cc={"AWS::SQS::Queue": many, "AWS::Kinesis::Stream": err("AccessDeniedException")},
    )
    c = ctx(session)
    evidence = InventoryPlugin().collect(c)
    summary = next(e for e in evidence if e.resource_type == "region-summary")
    assert sum(1 for e in evidence if e.resource_type == "configuration") == 2
    assert summary.data["truncated_types"] == ["AWS::SQS::Queue"]
    assert summary.data["detail_errors"] == {"AWS::Kinesis::Stream": "AccessDeniedException"}
    assert c.region_errors == {}


def test_global_types_are_read_once():
    session = FakeSession(cc={"AWS::CloudFront::Distribution": [{"ResourceDescriptions": [{"Identifier": "E1", "Properties": json.dumps({"a": 1, "b": 2, "c": 3})}]}]})
    evidence = GlobalInventoryPlugin().collect(ctx(session, ["ap-south-1", "eu-west-1"]))
    configs = [e for e in evidence if e.resource_type == "configuration"]
    assert len(configs) == 1 and configs[0].region is None


def test_service_name_from_type_or_arn():
    assert aws_service_of("AWS::OpenSearchService::Domain") == "opensearchservice"
    assert aws_service_of(None, "arn:aws:sqs:ap-south-1:1:q") == "sqs"
