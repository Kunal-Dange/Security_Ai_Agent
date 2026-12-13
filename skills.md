# skills.md — Security AI Agent playbooks

Reusable, step-by-step workflows for this repo. [CLAUDE.md](CLAUDE.md) holds the rules and
project memory; this file holds the "how". When a task is done a new way that works better,
update the matching skill here. All paths are relative to `audit_agent/`.

---

## Skill: Add a new evidence collector (plugin)

1. Create `app/plugins/<service>.py`.
   - Regional service → subclass `RegionalAuditPlugin`, implement `collect_region(context, region)`.
   - Global service → subclass `AuditPlugin`, implement `collect(context)`, set `is_global = True`.
2. Use `client(context.session, "<service>", region)` from `app/aws.py`; use paginators.
3. Only read-only API calls (`Describe*`, `List*`, `Get*`).
4. Emit `Evidence(evidence_id=f"<service>:{region}:{id}", service=..., resource_type=...,
   resource_id=..., region=region, source="<Service>.<ApiCall>", data={...})`.
5. On a per-resource error, emit evidence with `data={"collection_error": type(exc).__name__}`
   instead of dropping the resource.
6. Register it in `get_plugins()` in `app/plugins/__init__.py`.
7. If `data` can contain secrets, extend `app/redaction.py` and add a redaction test.
8. Note any new IAM read permission in README "Extra read permissions".
9. Add tests with a mocked Boto3 client → run `pytest -q`.

## Skill: Add a deterministic control

1. Add metadata to `CONTROL_CATALOG` in `app/controls/catalog.py`:
   `title, service, severity, description, remediation, frameworks`. Bump `CATALOG_VERSION`.
2. Add logic in `evaluate()` in `app/controls/evaluator.py` using `_finding(cid, status, [evidence], resource, region)`.
3. No evidence → `UNKNOWN` (or `NOT_APPLICABLE` only if collection succeeded and no resources exist).
4. Add PASS, FAIL and UNKNOWN tests in `tests/test_evaluator.py` (pattern: build `Evidence`, call `evaluate`, filter by `control_id`).
5. Add the control to the README coverage table.

## Skill: Change AI evaluation (prompts / providers / schema)

1. Files: `app/ai/prompts.py`, `app/ai/providers.py`, `app/ai/schema.py`, `app/ai/evaluator.py`.
2. Keep the fixed JSON output contract (status, cited evidence ids, reasoning, recommendation, confidence).
3. Keep validation: drop citations to non-existent evidence; uncited PASS/FAIL → `UNKNOWN`;
   CIS ids outside `app/cis/catalog.py` → "best practice"; conflicts with built-in rules → Needs review.
4. Check both providers (Ollama and Anthropic) still work; tests: `test_ai_evaluator.py`,
   `test_ollama_provider.py`, `test_ai_sdk_request.py`.
5. When touching the Anthropic SDK call, read the `claude-api` skill first for current model ids and params.

## Skill: Update the CIS catalog

1. Run `python -m scripts.refresh_cis_catalog` (needs `ANTHROPIC_API_KEY`).
2. Review `data/cis_catalog_review.md`; edit `app/cis/catalog.py` by hand. Nothing is auto-applied.
3. Run `pytest -q`; log the catalog change in CLAUDE.md "Memory log".

## Skill: Run an audit locally

1. `cd audit_agent && source .venv/bin/activate`
2. `aws sts get-caller-identity` (or `aws sso login --profile <name>`) — confirm the right account.
3. `uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload` → open http://127.0.0.1:8000.
4. Or via API: `curl -X POST http://127.0.0.1:8000/api/audits -H 'Content-Type: application/json' -d '{"regions":["ap-south-1"],"include_global":true}'`
5. Report: `GET /reports/{audit_id}`; raw JSON: `GET /api/audits/{audit_id}/json`.

## Skill: Commit changes (nested repo)

1. Commit inside `audit_agent/` first (it is its own git repo).
2. Then in the outer repo: `git add audit_agent <other files>` and commit the updated pointer.
3. Never commit `.env`, `data/`, `.DS_Store`, or reports with real account data.

## Skill: Save something to memory

1. Decision, convention or lesson → one dated line in CLAUDE.md "Memory log" (newest first).
2. A new repeatable workflow → a new `## Skill:` section here.
3. Rule change → edit CLAUDE.md "Non-negotiable rules" directly.
4. Delete entries that turn out to be wrong rather than piling up contradictions.
