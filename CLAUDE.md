# CLAUDE.md — Security AI Agent

Project memory for Claude Code. Loaded automatically at the start of every session.
Keep it short and current: update it when a decision is made, a convention changes,
or something non-obvious is learned. Reusable step-by-step workflows live in
[skills.md](skills.md).

## What this is

An AWS account security auditor (FastAPI + Boto3). It collects read-only evidence
from one AWS account, runs deterministic controls, optionally asks an AI model
(Ollama by default, or Claude) to assess the evidence against CIS AWS Foundations
v5.0.0, and writes a self-contained HTML report. Full user docs: [README.md](README.md).

## Repo layout

- `audit_agent/` — the application (a normal folder of this repo).
  - `app/main.py` — FastAPI routes (UI + `/api/*`)
  - `app/engine.py` — audit orchestration (collect → redact → evaluate → AI → report)
  - `app/aws.py` — session/login, `client()`, `describe_error()`
  - `app/models.py` — `AuditContext`, `Evidence`, `Finding`, `PluginResult`
  - `app/plugins/` — evidence collectors; registered in `app/plugins/__init__.py`
  - `app/controls/catalog.py` — control metadata (`CONTROL_CATALOG`, `CATALOG_VERSION`)
  - `app/controls/evaluator.py` — deterministic pass/fail (`evaluate()`)
  - `app/ai/` — providers, prompts, JSON schema, AI result validation; `chat.py` = Ask AI assistant
  - `app/static/chat.js` — Ask AI chat widget (dashboard + report pages) → `POST /api/chat`
  - `app/cis/catalog.py` — reviewed CIS v5.0.0 recommendation list
  - `app/discovery/` — whole-account resource discovery (Resource Explorer / Tagging / Cloud Control)
  - `app/redaction.py` — secret scrubbing before storage or AI
  - `app/reporting.py`, `app/templates/report.html` — HTML report
  - `tests/` — pytest, all AWS/AI calls mocked
- `README.md` — user-facing documentation
- `.github/workflows/` — CI (currently empty)

## Commands

```bash
cd audit_agent
source .venv/bin/activate
pip install -r requirements.txt pytest
pytest -q                                              # run tests (no network, no cost)
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
python -m scripts.refresh_cis_catalog                  # CIS catalog review draft (needs Anthropic key)
```

## Non-negotiable rules

1. **Read-only during audits.** Collectors only call `Describe*/List*/Get*`. Anything that
   changes AWS (Security Hub / standard activation) stays a separate, token-gated endpoint.
2. **The AI never decides alone.** Built-in controls are deterministic. AI results must cite
   real evidence ids; uncited PASS/FAIL becomes `UNKNOWN`; disagreements with built-in rules
   are flagged **Needs review**. The model never receives credentials or AWS tools.
3. **Redact before storing or sending.** New evidence fields that may hold secrets
   (env vars, passwords, connection strings, user data, keys) must be covered by `app/redaction.py`.
4. **`UNKNOWN` is not a pass.** Missing permissions / failed regions → `UNKNOWN` or `PARTIAL`,
   never `PASS` or `NOT_APPLICABLE`.
5. **Regional failures are isolated.** Regional collectors subclass `RegionalAuditPlugin` so one
   region's error doesn't drop the others.
6. **Tests never hit the network.** `tests/conftest.py` forces `AI_PROVIDER=off` and a temp DB;
   mock Boto3 / Ollama / Anthropic clients.
7. **Local only.** Bind to `127.0.0.1`; there is no built-in auth.
8. Never commit `.env`, credentials, `data/audits.db` or real account data/reports.

## Conventions

- Evidence ids: `<service>:<region>:<resource-id>` (or `<service>:<name>` for global).
- Control ids: `<SERVICE>-NNN` (e.g. `KMS-001`); metadata in `CONTROL_CATALOG`, logic in `evaluate()`.
- Statuses: `PASS | FAIL | UNKNOWN | NOT_APPLICABLE`; severities: `CRITICAL | HIGH | MEDIUM | LOW`.
- Default Claude model: `claude-opus-5-5` (`CLAUDE_MODEL`); default local model: `qwen3.6:27b`.
- Python 3.12+, Pydantic v2 models.

## Memory log

Append dated, one-line entries for decisions and lessons that aren't obvious from the code.
Newest first. Remove entries that become wrong.

- 2026-12-13 — `audit_agent/` converted from a local-only nested repo to a normal folder (its code had never reached GitHub); old inner history backed up at `~/audit_agent.git-backup`. `develop` merged into `main` and pushed.
- 2026-12-13 — Added Ask AI chat (`/api/chat`, `app/ai/chat.py`, `static/chat.js`). Model gets a trimmed findings summary only (no raw evidence, no AWS tools); history lives in browser sessionStorage; `CHAT_EFFORT` defaults to `medium`.
- 2026-12-12 — Added `CLAUDE.md` (project memory) and `skills.md` (workflow playbooks) at repo root.
