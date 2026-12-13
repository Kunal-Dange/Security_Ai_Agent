from app.models import Evidence
from app.redaction import REDACTED, redact, redact_evidence


def test_secret_keys_and_values_are_redacted():
    data = {
        "Environment": {"Variables": {"DB_PASSWORD": "hunter2"}},
        "MasterUserPassword": "p@ss",
        "UserData": "IyEvYmluL2Jhc2g=",
        "ConnectionString": "Server=x;Password=y",
        "Description": "deploy key AKIAABCDEFGHIJKLMNOP here",
        "Tags": [{"Key": "note", "Value": "password=letmein"}],
    }
    out = redact(data)
    assert out["Environment"] == REDACTED
    assert out["MasterUserPassword"] == REDACTED
    assert out["UserData"] == REDACTED
    assert out["ConnectionString"] == REDACTED
    assert "AKIA" not in out["Description"]
    assert "letmein" not in out["Tags"][0]["Value"]


def test_fields_the_checks_need_are_kept():
    data = {"http_tokens": "required", "AccountAccessKeysPresent": 0, "AccountMFAEnabled": 1,
            "password_enabled": "true", "mfa_active": "false", "KmsKeyId": "arn:aws:kms:k",
            "access_key_1_active": "true", "policy_present": True, "Encrypted": True}
    assert redact(data) == data


def test_long_values_and_lists_are_truncated():
    out = redact({"blob": "x" * 5000, "items": list(range(500))})
    assert len(out["blob"]) < 2100
    assert len(out["items"]) == 201


def test_redact_evidence_in_place():
    e = Evidence(evidence_id="x", service="inventory", resource_type="configuration", resource_id="f",
                 source="t", data={"properties": {"Environment": {"Variables": {"TOKEN": "abc"}}}})
    redact_evidence([e])
    assert e.data["properties"]["Environment"] == REDACTED
