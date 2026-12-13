"""AI providers for the evaluation layer.

Each provider turns one prompt into (AIGroupResult or None, metadata). Validation,
cross-checking and reporting are shared, so results look the same whichever model ran.
"""
import json
import os
import re
import urllib.error
import urllib.request

from pydantic import ValidationError

from app import config
from app.ai.prompts import SYSTEM_PROMPT
from app.ai.schema import AIGroupResult


class ProviderUnavailable(Exception):
    """The provider cannot run; the message tells the operator how to fix it."""


def _inline_refs(schema: dict) -> dict:
    """Replace $ref with the referenced definition (some local runtimes do not resolve $ref)."""
    defs = schema.get("$defs", {})

    def walk(node):
        if isinstance(node, dict):
            if "$ref" in node:
                return walk(defs[node["$ref"].split("/")[-1]])
            return {k: walk(v) for k, v in node.items() if k != "$defs"}
        if isinstance(node, list):
            return [walk(v) for v in node]
        return node
    return walk(schema)


RESULT_SCHEMA = _inline_refs(AIGroupResult.model_json_schema())


class AnthropicProvider:
    name = "anthropic"
    max_concurrency = 4
    max_evidence_chars = 200_000

    def __init__(self, client=None):
        self.client = client
        self.model = config.CLAUDE_MODEL
        self.label = f"Claude ({config.CLAUDE_MODEL}, effort {config.CLAUDE_EFFORT})"

    def check(self):
        if self.client is not None:
            return
        if config.AI_EVALUATION != "on" and not (os.getenv("ANTHROPIC_API_KEY") or os.getenv("ANTHROPIC_AUTH_TOKEN")):
            raise ProviderUnavailable("AI_PROVIDER is anthropic but no ANTHROPIC_API_KEY is set.")
        try:
            import anthropic
        except ImportError as exc:
            raise ProviderUnavailable("The anthropic package is not installed (pip install anthropic).") from exc
        self.client = anthropic.Anthropic()

    def evaluate(self, prompt: str):
        kwargs = dict(
            model=config.CLAUDE_MODEL,
            max_tokens=20000,
            system=[{"type": "text", "text": SYSTEM_PROMPT, "cache_control": {"type": "ephemeral"}}],
            messages=[{"role": "user", "content": prompt}],
            output_format=AIGroupResult,
            output_config={"effort": config.CLAUDE_EFFORT},
        )
        if config.CLAUDE_FALLBACKS != "off":
            response = self.client.beta.messages.parse(betas=["server-side-fallback-2026-07-01"],
                                                       fallbacks="default", **kwargs)
        else:
            response = self.client.beta.messages.parse(**kwargs)
        usage = getattr(response, "usage", None)
        meta = {
            "model": getattr(response, "model", config.CLAUDE_MODEL),
            "stop_reason": response.stop_reason,
            "input_tokens": getattr(usage, "input_tokens", 0) or 0,
            "output_tokens": getattr(usage, "output_tokens", 0) or 0,
            "cache_read_input_tokens": getattr(usage, "cache_read_input_tokens", 0) or 0,
            "request_id": getattr(response, "_request_id", None),
        }
        if response.stop_reason == "refusal":
            meta["error"] = "Claude declined this request."
            return None, meta
        if response.stop_reason == "max_tokens":
            meta["error"] = "The answer was cut off. Lower AI_MAX_EVIDENCE_CHARS to split the evidence into smaller parts."
            return None, meta
        parsed = getattr(response, "parsed_output", None)
        if parsed is None:
            meta["error"] = "The answer did not match the expected format."
        return parsed, meta

    def chat(self, system: str, messages: list[dict]):
        """Free-text answer for the Ask AI assistant. Returns (text, metadata)."""
        kwargs = dict(
            model=config.CLAUDE_MODEL,
            max_tokens=16000,
            # The audit summary is the same on every turn of a conversation, so cache it.
            system=[{"type": "text", "text": system, "cache_control": {"type": "ephemeral"}}],
            messages=messages,
            output_config={"effort": config.CHAT_EFFORT},
        )
        if config.CLAUDE_FALLBACKS != "off":
            response = self.client.beta.messages.create(betas=["server-side-fallback-2026-07-01"],
                                                        fallbacks="default", **kwargs)
        else:
            response = self.client.messages.create(**kwargs)
        usage = getattr(response, "usage", None)
        meta = {
            "model": getattr(response, "model", config.CLAUDE_MODEL),
            "stop_reason": response.stop_reason,
            "input_tokens": getattr(usage, "input_tokens", 0) or 0,
            "output_tokens": getattr(usage, "output_tokens", 0) or 0,
            "cache_read_input_tokens": getattr(usage, "cache_read_input_tokens", 0) or 0,
        }
        if response.stop_reason == "refusal":
            return "Claude declined to answer this request. Try rephrasing the question.", meta
        text = "\n\n".join(b.text for b in response.content if getattr(b, "type", None) == "text").strip()
        if response.stop_reason == "max_tokens":
            text += "\n\n[The answer was cut off. Ask a narrower question.]"
        return text or "The model returned an empty answer.", meta


class OllamaProvider:
    """A local open model served by Ollama (free, nothing leaves the machine)."""
    name = "ollama"
    max_concurrency = 1
    max_evidence_chars = 30_000  # with the ~7k-token system prompt and 8k output, fits a 32k context

    def __init__(self, transport=None):
        # transport(method, path, body_dict_or_None, timeout) -> dict; injectable for tests.
        self.transport = transport or self._http
        self.model = config.OLLAMA_MODEL
        self.label = f"Ollama ({config.OLLAMA_MODEL}, local)"
        self.system = (SYSTEM_PROMPT + "\nAnswer with a single JSON object that matches this JSON schema, and nothing else:\n"
                       + json.dumps(RESULT_SCHEMA, sort_keys=True))

    @staticmethod
    def _http(method, path, body, timeout):
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(config.OLLAMA_HOST + path, data=data, method=method,
                                         headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                return json.loads(response.read().decode() or "{}")
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode(errors="replace")[:300]
            raise RuntimeError(f"Ollama returned HTTP {exc.code}: {detail}") from None

    def check(self):
        try:
            tags = self.transport("GET", "/api/tags", None, 10)
        except Exception:
            raise ProviderUnavailable(
                f"Ollama is not reachable at {config.OLLAMA_HOST}. Install it from https://ollama.com, "
                f"start it, and run 'ollama pull {config.OLLAMA_MODEL}'.") from None
        names = {m.get("name") for m in tags.get("models", [])} | {m.get("model") for m in tags.get("models", [])}
        wanted = {config.OLLAMA_MODEL, f"{config.OLLAMA_MODEL}:latest"}
        if not names & wanted:
            raise ProviderUnavailable(f"The model {config.OLLAMA_MODEL} is not downloaded. Run 'ollama pull {config.OLLAMA_MODEL}'.")

    def _chat(self, messages, think):
        body = {"model": config.OLLAMA_MODEL, "messages": messages, "stream": False, "format": RESULT_SCHEMA,
                "options": {"temperature": 0, "num_ctx": config.OLLAMA_NUM_CTX, "num_predict": 8000}}
        if think in ("true", "false"):
            body["think"] = think == "true"
        try:
            return self.transport("POST", "/api/chat", body, config.OLLAMA_TIMEOUT_SECONDS)
        except RuntimeError as exc:
            if "think" in str(exc).lower() and "think" in body:
                body.pop("think")  # model without a thinking switch
                return self.transport("POST", "/api/chat", body, config.OLLAMA_TIMEOUT_SECONDS)
            raise

    def evaluate(self, prompt: str):
        messages = [{"role": "system", "content": self.system}, {"role": "user", "content": prompt}]
        meta = {"model": config.OLLAMA_MODEL, "input_tokens": 0, "output_tokens": 0, "cache_read_input_tokens": 0}
        for attempt in range(2):
            response = self._chat(messages, config.OLLAMA_THINK)
            meta["input_tokens"] += response.get("prompt_eval_count", 0) or 0
            meta["output_tokens"] += response.get("eval_count", 0) or 0
            meta["stop_reason"] = response.get("done_reason")
            content = (response.get("message") or {}).get("content", "")
            if response.get("done_reason") == "length":
                meta["error"] = ("The answer was cut off. Lower AI_MAX_EVIDENCE_CHARS or raise OLLAMA_NUM_CTX.")
                return None, meta
            try:
                return AIGroupResult.model_validate(json.loads(content)), meta
            except (ValueError, ValidationError) as exc:
                if attempt == 1:
                    meta["error"] = f"The local model's answer did not match the expected format ({type(exc).__name__})."
                    return None, meta
                messages += [{"role": "assistant", "content": content[:4000]},
                             {"role": "user", "content": f"That answer was not valid ({str(exc)[:500]}). "
                                                         "Answer again with only the JSON object."}]
        return None, meta

    def chat(self, system: str, messages: list[dict]):
        """Free-text answer for the Ask AI assistant. Returns (text, metadata)."""
        body = {"model": config.OLLAMA_MODEL, "stream": False,
                "messages": [{"role": "system", "content": system}] + messages,
                "options": {"temperature": 0.2, "num_ctx": config.OLLAMA_NUM_CTX, "num_predict": 4000}}
        if config.OLLAMA_THINK in ("true", "false"):
            body["think"] = config.OLLAMA_THINK == "true"
        try:
            response = self.transport("POST", "/api/chat", body, config.OLLAMA_TIMEOUT_SECONDS)
        except RuntimeError as exc:
            if "think" not in str(exc).lower() or "think" not in body:
                raise
            body.pop("think")  # model without a thinking switch
            response = self.transport("POST", "/api/chat", body, config.OLLAMA_TIMEOUT_SECONDS)
        text = (response.get("message") or {}).get("content", "")
        text = re.sub(r"<think>.*?</think>", "", text, flags=re.S).strip()
        if response.get("done_reason") == "length":
            text += "\n\n[The answer was cut off. Ask a narrower question or raise OLLAMA_NUM_CTX.]"
        meta = {"model": config.OLLAMA_MODEL, "stop_reason": response.get("done_reason"),
                "input_tokens": response.get("prompt_eval_count", 0) or 0,
                "output_tokens": response.get("eval_count", 0) or 0, "cache_read_input_tokens": 0}
        return text or "The model returned an empty answer.", meta


def get_provider(client=None):
    """The configured provider, or None when AI evaluation is switched off."""
    if config.AI_EVALUATION == "off" or config.AI_PROVIDER in ("off", "none", ""):
        return None
    if config.AI_PROVIDER == "anthropic":
        return AnthropicProvider(client)
    if config.AI_PROVIDER == "ollama":
        return OllamaProvider(transport=client)
    raise ProviderUnavailable(f"Unknown AI_PROVIDER '{config.AI_PROVIDER}'. Use ollama, anthropic or off.")
