import json

import pytest

from app import config
from app.ai import evaluator
from app.ai.providers import OllamaProvider, ProviderUnavailable, RESULT_SCHEMA
from app.models import Evidence

GOOD = {"findings": [{"control_id": "1.4", "framework": "CIS AWS Foundations v5.0.0", "title": "Root MFA",
                      "resource_id": "account", "region": None, "status": "FAIL", "severity": "CRITICAL",
                      "evidence_ids": ["iam:account-summary"], "reasoning": "AccountMFAEnabled is 0.",
                      "recommendation": "Enable MFA.", "confidence": "high"}], "notes": ""}
EVIDENCE = [Evidence(evidence_id="iam:account-summary", service="iam", resource_type="account", resource_id="1",
                     source="t", data={"AccountMFAEnabled": 0})]


class FakeOllama:
    def __init__(self, answers=None, models=("qwen3.6:27b",), reachable=True, reject_think=False, done_reason="stop"):
        self.answers = list(answers or [json.dumps(GOOD)])
        self.models, self.reachable, self.reject_think, self.done_reason = models, reachable, reject_think, done_reason
        self.chats = []

    def __call__(self, method, path, body, timeout):
        if not self.reachable:
            raise ConnectionRefusedError()
        if path == "/api/tags":
            return {"models": [{"name": m, "model": m} for m in self.models]}
        assert path == "/api/chat"
        self.chats.append(body)
        if self.reject_think and "think" in body:
            raise RuntimeError('Ollama returned HTTP 400: {"error":"model does not support thinking"}')
        content = self.answers.pop(0) if self.answers else json.dumps({"findings": [], "notes": ""})
        return {"message": {"role": "assistant", "content": content}, "done_reason": self.done_reason,
                "prompt_eval_count": 1000, "eval_count": 100}


@pytest.fixture
def ollama(monkeypatch):
    monkeypatch.setattr(config, "AI_EVALUATION", "auto")
    monkeypatch.setattr(config, "AI_PROVIDER", "ollama")
    monkeypatch.setattr(config, "OLLAMA_MODEL", "qwen3.6:27b")
    monkeypatch.setattr(config, "OLLAMA_THINK", "false")


def test_ollama_is_the_default_provider(monkeypatch):
    import importlib
    from app import config as cfg
    monkeypatch.delenv("AI_PROVIDER", raising=False)
    try:
        assert importlib.reload(cfg).AI_PROVIDER == "ollama"
    finally:
        importlib.reload(cfg)


def test_request_uses_schema_context_and_no_thinking(ollama):
    fake = FakeOllama()
    result, meta = OllamaProvider(fake).evaluate("prompt")
    body = fake.chats[0]
    assert result.findings[0].control_id == "1.4"
    assert body["model"] == "qwen3.6:27b" and body["stream"] is False
    assert body["format"] == RESULT_SCHEMA and "$ref" not in json.dumps(RESULT_SCHEMA)
    assert body["options"]["num_ctx"] == config.OLLAMA_NUM_CTX and body["options"]["temperature"] == 0
    assert body["think"] is False
    assert body["messages"][0]["role"] == "system" and "JSON schema" in body["messages"][0]["content"]
    assert meta["input_tokens"] == 1000 and meta["output_tokens"] == 100


def test_invalid_json_gets_one_retry(ollama):
    fake = FakeOllama(answers=["not json", json.dumps(GOOD)])
    result, meta = OllamaProvider(fake).evaluate("prompt")
    assert result is not None and len(fake.chats) == 2
    assert "not valid" in fake.chats[1]["messages"][-1]["content"]
    fake = FakeOllama(answers=["bad", "still bad"])
    result, meta = OllamaProvider(fake).evaluate("prompt")
    assert result is None and "expected format" in meta["error"]


def test_cut_off_answer_and_models_without_thinking(ollama):
    result, meta = OllamaProvider(FakeOllama(done_reason="length")).evaluate("p")
    assert result is None and "OLLAMA_NUM_CTX" in meta["error"]
    fake = FakeOllama(reject_think=True)
    result, _ = OllamaProvider(fake).evaluate("p")
    assert result is not None and "think" not in fake.chats[-1]


def test_unreachable_or_missing_model_falls_back_to_rules_only(ollama):
    result = evaluator.run_ai_evaluation(EVIDENCE, [], client=FakeOllama(reachable=False))
    assert result["enabled"] is False and "ollama pull qwen3.6:27b" in result["message"]
    result = evaluator.run_ai_evaluation(EVIDENCE, [], client=FakeOllama(models=("llama3:8b",)))
    assert result["enabled"] is False and "not downloaded" in result["message"]
    with pytest.raises(ProviderUnavailable):
        OllamaProvider(FakeOllama(models=())).check()


def test_full_evaluation_with_ollama_validates_like_claude(ollama):
    fake = FakeOllama(answers=[json.dumps(GOOD)])
    result = evaluator.run_ai_evaluation(EVIDENCE, [], client=fake)
    assert result["enabled"] and result["provider"] == "ollama"
    assert "Ollama" in result["label"]
    fail = [f for f in result["findings"] if f["control_id"] == "1.4"]
    assert fail and fail[0]["status"] == "FAIL" and fail[0]["evidence_ids"] == ["iam:account-summary"]
    # one request at a time and small evidence parts by default for local models
    assert all(len(json.dumps(c)) < 120_000 for c in fake.chats)


def test_off_switch(monkeypatch):
    monkeypatch.setattr(config, "AI_PROVIDER", "off")
    monkeypatch.setattr(config, "AI_EVALUATION", "auto")
    result = evaluator.run_ai_evaluation(EVIDENCE, [])
    assert result["enabled"] is False and "built-in rules only" in result["message"]
