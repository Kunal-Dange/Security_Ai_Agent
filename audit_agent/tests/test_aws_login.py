from datetime import datetime, timedelta, timezone

import pytest
from botocore.exceptions import ClientError, NoCredentialsError
from fastapi.testclient import TestClient

from app import aws, config


class FakeSts:
    def __init__(self, fail_code=None):
        self.calls = []
        self.fail_code = fail_code

    def assume_role(self, **kwargs):
        self.calls.append(kwargs)
        if self.fail_code:
            raise ClientError({"Error": {"Code": self.fail_code, "Message": "no"}}, "AssumeRole")
        return {"Credentials": {
            "AccessKeyId": "ASIAEXAMPLE", "SecretAccessKey": "secret", "SessionToken": "token",
            "Expiration": datetime.now(timezone.utc) + timedelta(hours=1),
        }}


class FakeBaseSession:
    def __init__(self, sts):
        self.sts = sts

    def client(self, service, **kwargs):
        assert service == "sts"
        return self.sts


@pytest.fixture
def login_env(monkeypatch):
    for name in ("AWS_PROFILE", "AWS_REGION", "AUDIT_ROLE_ARN", "AUDIT_EXTERNAL_ID"):
        monkeypatch.setattr(config, name, "")
    monkeypatch.setattr(aws, "available_profiles", lambda: ["audit-sso", "dev"])
    return monkeypatch


def test_unknown_profile_is_rejected_with_clear_message(login_env):
    with pytest.raises(aws.AwsLoginError, match="not configured"):
        aws.make_session("does-not-exist")


def test_known_profile_is_used(login_env):
    captured = {}
    login_env.setattr(aws.boto3, "Session", lambda **kw: captured.update(kw) or "session")
    assert aws.make_session("audit-sso") == "session"
    assert captured["profile_name"] == "audit-sso"


def test_env_profile_is_default(login_env):
    captured = {}
    login_env.setattr(config, "AWS_PROFILE", "dev")
    login_env.setattr(aws.boto3, "Session", lambda **kw: captured.update(kw) or "session")
    aws.make_session()
    assert captured["profile_name"] == "dev"


def test_assume_role_passes_external_id_and_returns_credentials(login_env):
    sts = FakeSts()
    login_env.setattr(config, "AUDIT_ROLE_ARN", "arn:aws:iam::123456789012:role/SecurityAuditReadOnly")
    login_env.setattr(config, "AUDIT_EXTERNAL_ID", "ext-123")
    login_env.setattr(aws, "_base_session", lambda profile, region: FakeBaseSession(sts))
    session = aws.make_session()
    creds = session.get_credentials().get_frozen_credentials()
    assert creds.access_key == "ASIAEXAMPLE"
    assert sts.calls[0]["RoleArn"].endswith("role/SecurityAuditReadOnly")
    assert sts.calls[0]["ExternalId"] == "ext-123"


def test_invalid_role_arn_is_rejected(login_env):
    login_env.setattr(config, "AUDIT_ROLE_ARN", "not-an-arn")
    login_env.setattr(aws, "_base_session", lambda profile, region: FakeBaseSession(FakeSts()))
    with pytest.raises(aws.AwsLoginError, match="not a valid IAM role ARN"):
        aws.make_session()


def test_denied_assume_role_gives_safe_message(login_env):
    login_env.setattr(config, "AUDIT_ROLE_ARN", "arn:aws:iam::123456789012:role/Audit")
    login_env.setattr(aws, "_base_session", lambda profile, region: FakeBaseSession(FakeSts("AccessDenied")))
    with pytest.raises(aws.AwsLoginError, match="AccessDenied"):
        aws.make_session()


def test_missing_credentials_message_explains_how_to_log_in():
    class NoCredsSession:
        def client(self, *args, **kwargs):
            class Sts:
                def get_caller_identity(self):
                    raise NoCredentialsError()
            return Sts()
    with pytest.raises(aws.AwsLoginError, match="aws sso login"):
        aws.get_identity(NoCredsSession())


def test_start_audit_reports_login_failure_immediately(monkeypatch):
    from app import main
    def fail(profile=None):
        raise aws.AwsLoginError("The AWS SSO session has expired.")
    monkeypatch.setattr(main, "make_session", fail)
    response = TestClient(main.app).post("/api/audits", json={"profile": "audit-sso"})
    assert response.status_code == 401
    assert "expired" in response.json()["detail"]


def test_start_audit_returns_account_when_login_works(monkeypatch):
    from app import main
    monkeypatch.setattr(main, "make_session", lambda profile=None: object())
    monkeypatch.setattr(main, "get_identity", lambda s: {"Account": "123456789012", "Arn": "arn:aws:sts::123456789012:assumed-role/Audit/x"})
    monkeypatch.setattr(main, "do_scan", lambda *a, **k: None)
    response = TestClient(main.app).post("/api/audits", json={"regions": ["ap-south-1"]})
    assert response.status_code == 202
    assert response.json()["account_id"] == "123456789012"
