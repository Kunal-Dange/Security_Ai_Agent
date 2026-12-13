"""Ask AI assistant: context building, providers' chat calls and the /api/chat route (no network)."""
import json

import anthropic
import httpx2 as httpx
from fastapi.testclient import TestClient

from app import config, main
from app.ai import chat
from app.ai.providers import AnthropicProvider, OllamaProvider
from app.store import save_audit

AUDIT = {
    "audit_id": "a1", "account_id": "123456789012", "started_at": "2026-12-01T00:00:00", "regions": ["ap-south-1"],
    "summary": {"PASS": 1, "FAIL": 1, "UNKNOWN": 1}, "score": {"value": 50},
    "findings": [
        {"control_id": "IAM-002", "title": "Root MFA is enabled", "status": "FAIL", "severity": "CRITICAL",
         "resource_id": "account", "remediation": "Enable MFA", "evidence": [{"data": {"secret": "do-not-send"}}]},
        {"control_id": "S3-003", "title": "S3 default encryption", "status": "UNKNOWN", "severity": "HIGH",
         "resource_id": "b1"},
        {"control_id": "EC2-001", "title": "No open SSH", "status": "PASS", "severity": "HIGH", "resource_id": "sg-1"},
    ],
    "ai": {"findings": [{"control_id": "1.4", "framework": "CIS AWS Foundations v5.0.0", "title": "Root MFA",
                         "status": "FAIL", "severity": "CRITICAL", "resource_id": "account",
                         "reasoning": "r", "recommendation": "x", "needs_review": False}]},
    "securityhub": {"findings": [{"title": "Hub issue", "severity": "LOW", "compliance_status": "FAILED",
                                  "is_open": True, "resources": [{"id": "arn:x"}]}] * 50},
}


def test_context_has_failures_but_no_raw_evidence():
    text = chat.build_audit_context(AUDIT, 100_000)
    data = json.loads(text)
    assert [f["control_id"] for f in data["built_in_findings_failed_or_unknown"]] == ["IAM-002", "S3-003"]
    assert data["passed_built_in_controls"] == ["EC2-001"]
    assert data["ai_findings_failed_or_unknown"][0]["control_id"] == "1.4"
    assert "do-not-send" not in text


def test_context_trims_to_limit_dropping_securityhub_first():
    full = len(chat.build_audit_context(AUDIT, 1_000_000))
    data = json.loads(chat.build_audit_context(AUDIT, full - 2000))
    assert data["omitted"].get("securityhub_active_findings")
    assert len(data["built_in_findings_failed_or_unknown"]) == 2


def test_anthropic_chat_request_shape(monkeypatch):
    monkeypatch.setattr(config, "CLAUDE_FALLBACKS", "default")
    monkeypatch.setattr(config, "CHAT_EFFORT", "medium")
    seen = {}

    def handler(request):
        seen["body"] = json.loads(request.content)
        seen["beta"] = request.headers.get("anthropic-beta")
        return httpx.Response(200, json={
            "id": "msg_1", "type": "message", "role": "assistant", "model": config.CLAUDE_MODEL,
            "content": [{"type": "text", "text": "Fix root MFA first."}], "stop_reason": "end_turn",
            "stop_sequence": None, "usage": {"input_tokens": 10, "output_tokens": 5}})

    client = anthropic.Anthropic(api_key="test", http_client=httpx.Client(transport=httpx.MockTransport(handler)))
    text, meta = AnthropicProvider(client).chat("SYS", [{"role": "user", "content": "What first?"}])
    assert text == "Fix root MFA first."
    body = seen["body"]
    assert body["model"] == "claude-opus-5-5"
    assert body["system"][0] == {"type": "text", "text": "SYS", "cache_control": {"type": "ephemeral"}}
    assert body["messages"] == [{"role": "user", "content": "What first?"}]
    assert body["output_config"] == {"effort": "medium"}
    assert body["fallbacks"] == "default" and "server-side-fallback-2026-07-01" in seen["beta"]
    assert meta["output_tokens"] == 5


def test_ollama_chat_plain_text():
    calls = []

    def transport(method, path, body, timeout):
        calls.append(body)
        return {"message": {"content": "<think>x</think>Enable MFA."}, "done_reason": "stop", "eval_count": 3}

    text, meta = OllamaProvider(transport=transport).chat("SYS", [{"role": "user", "content": "hi"}])
    assert text == "Enable MFA."
    assert calls[0]["messages"][0] == {"role": "system", "content": "SYS"}
    assert "format" not in calls[0]


def test_route_answers_about_audit(monkeypatch):
    save_audit("a1", AUDIT)
    seen = {}

    def fake_answer(audit, messages, client=None):
        seen["audit"], seen["messages"] = audit, messages
        return {"answer": "ok", "model": "m", "provider": "p", "usage": {}}

    monkeypatch.setattr(main, "chat_answer", fake_answer)
    r = TestClient(main.app).post("/api/chat", json={"audit_id": "a1", "messages": [{"role": "user", "content": "q"}]})
    assert r.status_code == 200 and r.json()["answer"] == "ok"
    assert seen["audit"]["account_id"] == "123456789012"


def test_route_errors():
    client = TestClient(main.app)
    msg = [{"role": "user", "content": "q"}]
    # AI is off in tests (conftest), so the assistant reports how to turn it on.
    r = client.post("/api/chat", json={"messages": msg})
    assert r.status_code == 503 and "AI_PROVIDER" in r.json()["detail"]
    assert client.post("/api/chat", json={"audit_id": "missing", "messages": msg}).status_code == 404
    save_audit("running", {"audit_id": "running", "started_at": "x"}, status="RUNNING")
    assert client.post("/api/chat", json={"audit_id": "running", "messages": msg}).status_code == 409
    bad = [{"role": "user", "content": "q"}, {"role": "assistant", "content": "a"}]
    assert client.post("/api/chat", json={"messages": bad}).status_code == 400
