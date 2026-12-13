"""Checks the real Anthropic SDK builds the request we expect (no network)."""
import json

import anthropic
import httpx2 as httpx

from app import config
from app.ai.providers import AnthropicProvider
from app.ai.schema import AIGroupResult


def test_real_sdk_request_shape_and_parsing(monkeypatch):
    monkeypatch.setattr(config, "CLAUDE_FALLBACKS", "default")
    seen = {}
    answer = {"findings": [{"control_id": "1.4", "framework": "CIS AWS Foundations v5.0.0", "title": "Root MFA",
                            "resource_id": "account", "region": None, "status": "FAIL", "severity": "CRITICAL",
                            "evidence_ids": ["iam:account-summary"], "reasoning": "r", "recommendation": "x",
                            "confidence": "high"}], "notes": ""}

    def handler(request: httpx.Request):
        seen["body"] = json.loads(request.content)
        seen["beta"] = request.headers.get("anthropic-beta")
        return httpx.Response(200, json={
            "id": "msg_1", "type": "message", "role": "assistant", "model": config.CLAUDE_MODEL,
            "content": [{"type": "text", "text": json.dumps(answer)}], "stop_reason": "end_turn",
            "stop_sequence": None, "usage": {"input_tokens": 10, "output_tokens": 5}})

    client = anthropic.Anthropic(api_key="test", http_client=httpx.Client(transport=httpx.MockTransport(handler)))
    result, meta = AnthropicProvider(client).evaluate("prompt")

    assert isinstance(result, AIGroupResult) and result.findings[0].control_id == "1.4"
    body = seen["body"]
    assert body["model"] == "claude-opus-5-5"
    assert body["output_config"]["effort"] == config.CLAUDE_EFFORT
    assert body["output_config"]["format"]["type"] == "json_schema"
    assert body["fallbacks"] == "default"
    assert "server-side-fallback-2026-07-01" in seen["beta"]
    assert body["system"][0]["cache_control"] == {"type": "ephemeral"}
    assert meta["input_tokens"] == 10
