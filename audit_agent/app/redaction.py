"""Remove secrets from collected evidence before it is stored or sent to Claude.

Configuration read from AWS (for example through Cloud Control) can contain
environment variables, connection strings, passwords or user data. Those values are
replaced with a marker that keeps the key visible, so a reviewer (or Claude) can see
that a value was present without seeing it.
"""
import re

REDACTED = "[REDACTED]"
MAX_STRING = 2000
MAX_LIST = 200
MAX_DEPTH = 12

# Matched against the key name converted to snake_case.
SENSITIVE_KEY = re.compile(
    r"(^|_)("
    r"password|passwd|passphrase|secret|secret_string|secret_binary|private_key|"
    r"credentials?|connection_string|conn_str|auth_token|session_token|bearer|api_key|"
    r"access_key_id|secret_access_key|client_secret|user_data|environment|variables|"
    r"master_user_password|master_password|admin_password|token_value|signing_key"
    r")($|_)"
)
# Keys whose names contain a sensitive word but hold no secret (needed by the checks).
SAFE_KEYS = {"http_tokens", "mfa_active", "password_enabled", "password_last_used",
             "password_last_changed", "policy_present", "kms_key_id", "secret_arn",
             "master_user_secret", "password_policy"}

SECRET_VALUE = [
    re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b"),                       # AWS access key id
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),                 # PEM private key
    re.compile(r"(?i)\b(password|pwd|secret|token)\s*[=:]\s*[^\s;,&]+"),  # key=value secrets
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),                   # Slack tokens
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),                     # GitHub tokens
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),                          # common API key prefix
]


def _snake(key: str) -> str:
    key = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", str(key))
    return re.sub(r"[^a-zA-Z0-9]+", "_", key).lower().strip("_")


def is_sensitive_key(key) -> bool:
    name = _snake(key)
    return name not in SAFE_KEYS and bool(SENSITIVE_KEY.search(name))


def redact_string(value: str) -> str:
    for pattern in SECRET_VALUE:
        value = pattern.sub(REDACTED, value)
    if len(value) > MAX_STRING:
        value = value[:MAX_STRING] + "…[truncated]"
    return value


def redact(value, depth: int = 0):
    """Return a redacted copy of any JSON-like value."""
    if depth > MAX_DEPTH:
        return "[truncated: nested too deeply]"
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if is_sensitive_key(key) and item not in (None, "", [], {}):
                # Keep booleans (e.g. "password_enabled": true) but hide values and structures.
                out[key] = item if isinstance(item, bool) else REDACTED
            else:
                out[key] = redact(item, depth + 1)
        return out
    if isinstance(value, list):
        items = [redact(item, depth + 1) for item in value[:MAX_LIST]]
        if len(value) > MAX_LIST:
            items.append(f"[{len(value) - MAX_LIST} more items truncated]")
        return items
    if isinstance(value, str):
        return redact_string(value)
    return value


def redact_evidence(evidence):
    """Redact each Evidence item's data in place and return the list."""
    for item in evidence:
        item.data = redact(item.data)
    return evidence
