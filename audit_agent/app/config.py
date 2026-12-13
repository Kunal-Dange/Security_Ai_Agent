import os
from dotenv import load_dotenv
load_dotenv()

APP_NAME = os.getenv("APP_NAME", "AWS Account Audit Agent")
DATABASE_PATH = os.getenv("DATABASE_PATH", "./data/audits.db")
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")
SECURITY_HUB_ADMIN_TOKEN = os.getenv("SECURITY_HUB_ADMIN_TOKEN", "")

# AWS login. All optional: with none set, the default boto3 credential chain is used.
AWS_PROFILE = os.getenv("AWS_PROFILE", "")          # named or SSO profile from ~/.aws/config
AWS_REGION = os.getenv("AWS_REGION", "")            # home region for STS and region discovery
AUDIT_ROLE_ARN = os.getenv("AUDIT_ROLE_ARN", "")    # optional read-only audit role to assume
AUDIT_EXTERNAL_ID = os.getenv("AUDIT_EXTERNAL_ID", "")
AUDIT_ROLE_SESSION_NAME = os.getenv("AUDIT_ROLE_SESSION_NAME", "aws-account-audit-agent")
AUDIT_ROLE_DURATION_SECONDS = int(os.getenv("AUDIT_ROLE_DURATION_SECONDS", "3600"))

# Whole-account discovery
DISCOVERY_ENABLED = os.getenv("DISCOVERY_ENABLED", "true").lower() != "false"
DISCOVERY_MAX_TYPES_PER_REGION = int(os.getenv("DISCOVERY_MAX_TYPES_PER_REGION", "60"))
DISCOVERY_MAX_RESOURCES_PER_TYPE = int(os.getenv("DISCOVERY_MAX_RESOURCES_PER_TYPE", "50"))
DISCOVERY_MAX_INVENTORY_ITEMS = int(os.getenv("DISCOVERY_MAX_INVENTORY_ITEMS", "5000"))

# Security Hub findings cap per region (keeps reports and the database a sensible size)
SECURITYHUB_MAX_FINDINGS_PER_REGION = int(os.getenv("SECURITYHUB_MAX_FINDINGS_PER_REGION", "1000"))

# Host header allow-list (blocks DNS-rebinding access to the local app)
ALLOWED_HOSTS = [h.strip() for h in os.getenv("ALLOWED_HOSTS", "127.0.0.1,localhost").split(",") if h.strip()]

# AI evaluation (CIS assessment)
AI_PROVIDER = os.getenv("AI_PROVIDER", "ollama").lower()      # ollama (free, local) | anthropic | off
AI_EVALUATION = os.getenv("AI_EVALUATION", "auto").lower()   # auto | on | off  (off disables any provider)
# Per-provider defaults apply when these are not set (Ollama: 1 request at a time, 30,000 chars per request).
AI_MAX_CONCURRENCY = int(os.getenv("AI_MAX_CONCURRENCY", "0")) or None
AI_MAX_EVIDENCE_CHARS = int(os.getenv("AI_MAX_EVIDENCE_CHARS", "0")) or None

# Ollama (local open model)
OLLAMA_HOST = os.getenv("OLLAMA_HOST", "http://127.0.0.1:11434").rstrip("/")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "qwen3.6:27b")
OLLAMA_NUM_CTX = int(os.getenv("OLLAMA_NUM_CTX", "32768"))
OLLAMA_THINK = os.getenv("OLLAMA_THINK", "false").lower()     # false | true | unset (send nothing)
OLLAMA_TIMEOUT_SECONDS = int(os.getenv("OLLAMA_TIMEOUT_SECONDS", "1800"))

# Claude (Anthropic API)
CLAUDE_MODEL = os.getenv("CLAUDE_MODEL", "claude-opus-5-5")
CLAUDE_EFFORT = os.getenv("CLAUDE_EFFORT", "high")
CLAUDE_FALLBACKS = os.getenv("CLAUDE_FALLBACKS", "default").lower()  # default | off
CHAT_EFFORT = os.getenv("CHAT_EFFORT", "medium")              # Ask AI assistant: low | medium | high | xhigh | max
