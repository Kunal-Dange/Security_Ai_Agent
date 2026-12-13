# AWS Account Audit Agent

A read-only-by-default, extensible AWS account security auditor. It scans one AWS account across enabled regions, collects active Security Hub findings and discovered standards, evaluates built-in deterministic controls, and produces a self-contained HTML report. Standard activation is a separate, explicit, token-gated operation.

## How the agent works

You start an audit the same way as before: open the web page, pick the AWS login, optionally list regions, and press **Run AWS audit** (or `POST /api/audits`). The agent then:

1. **Logs in** with the chosen profile or role and checks the identity before starting.
2. **Collects** read-only evidence: the dedicated collectors (IAM, EC2, S3, CloudTrail, Config, Security Hub, RDS, KMS, ...), extra CIS evidence (credential report, security contact, Access Analyzer, EBS default encryption, CloudTrail event selectors, S3 logging/TLS/MFA delete), and **whole-account discovery** of every other resource (AWS Resource Explorer, or the Tagging API as a fallback, plus the Cloud Control API to read each resource's configuration).
3. **Redacts** secrets (environment variables, passwords, connection strings, user data, access keys) before anything is stored or sent to the AI model.
4. **Runs the built-in rules** (deterministic pass/fail, unchanged).
5. **Asks the AI model** (a free local model through Ollama by default, or Claude) to assess the evidence against the CIS AWS Foundations Benchmark v5.0.0 catalog in `app/cis/catalog.py`, one request per CIS section, plus a best-practice review of every other service it discovered. The model must answer in a fixed JSON format with status, cited evidence ids, reasoning, recommendation and confidence.
6. **Checks the model's answer**: citations to evidence that does not exist are removed; a PASS or FAIL without valid evidence becomes UNKNOWN; CIS numbers outside the catalog become "best practice"; and any result that disagrees with the built-in rules is flagged **Needs review**.
7. **Writes the HTML report** with the existing sections plus a CIS assessment (score, coverage per recommendation, findings) and a "services found in the account" inventory.

The model never gets AWS credentials or any tool that can change AWS. If the AI provider is unavailable, steps 5 and 6 are skipped and the report says so; everything else works as before.

### AI provider: free local model (default) or Claude

The CIS assessment runs on whichever model `AI_PROVIDER` names. Validation, cross-checking and the report are the same for both. If the provider is not available, the audit still runs and the report uses the built-in rules only, with a note saying why.

**Option 1: Ollama (free, default).** The model runs on your own machine, so no account data leaves it and there is no per-scan cost.

1. Install Ollama from https://ollama.com and start it (`ollama serve`, or the desktop app).
2. Download the recommended model: `ollama pull qwen3.6:27b` (about 17 GB).
3. Nothing else is required: `AI_PROVIDER=ollama` is the default. Click **Run AWS audit** as usual.

| Model | Download | Hardware that runs it well | Notes |
|---|---|---|---|
| `qwen3.6:27b` (recommended) | ~17 GB | GPU with 24 GB VRAM (e.g. RTX 3090/4090), or an Apple Silicon Mac with 32 GB+ memory | Best balance of accuracy and reliable JSON output. |
| `qwen3:8b` (small machines) | ~5 GB | GPU with 8-12 GB VRAM, or 16 GB RAM | Works, but misses more issues and needs more review. |

These are estimates. Add a few GB for the 32k-token context window (`OLLAMA_NUM_CTX`). On a CPU-only machine the 27B model works with 32 GB RAM but each request can take 10+ minutes; a full audit makes one request per CIS section plus one per extra service, one at a time.

Ollama settings: `OLLAMA_HOST` (default `http://127.0.0.1:11434`; from Docker use `http://host.docker.internal:11434`), `OLLAMA_MODEL`, `OLLAMA_NUM_CTX` (32768), `OLLAMA_THINK` (`false` keeps answers fast and in JSON; set `true` for more careful reasoning on models that support it), `OLLAMA_TIMEOUT_SECONDS` (1800).

Local models are less accurate than Claude. The app still checks every answer (citations must exist, CIS numbers must be in the catalog, disagreements with the built-in rules are marked **Needs review**), so treat the AI findings as a first pass and confirm failures before acting.

**Option 2: Claude (paid, most accurate).** Set in `.env`:

```
AI_PROVIDER=anthropic
ANTHROPIC_API_KEY=sk-ant-...
CLAUDE_MODEL=claude-opus-5-5     # default
CLAUDE_EFFORT=high               # low | medium | high | xhigh | max
```

Cost: roughly 4 requests for the CIS sections plus one per extra service discovered; the system prompt and catalog are cached between requests. Token totals appear at the bottom of the CIS section of each report. Note that with Claude the redacted evidence is sent to the Anthropic API.

**Option 3: off.** `AI_PROVIDER=off` runs the built-in rules only.

Shared settings: `AI_MAX_CONCURRENCY` (default 1 for Ollama, 4 for Claude), `AI_MAX_EVIDENCE_CHARS` (evidence per request before it is split; default 30,000 for Ollama, 200,000 for Claude), `CLAUDE_FALLBACKS`.

### Ask AI assistant

Every page has an **Ask AI** button (bottom right). It opens a chat where you can ask about an audit: what to fix first, what a finding means, or how to remediate it (with AWS CLI or IaC examples). On a report page it discusses that audit; on the dashboard you pick a completed audit, or none for general AWS security questions.

- It uses the same `AI_PROVIDER` as the CIS assessment (Ollama or Claude). With `AI_PROVIDER=off` the assistant says how to turn it on.
- The model sees a summary of the audit only: failed and unknown checks, AI findings, and active Security Hub findings (already redacted, no raw evidence). It has no AWS credentials or tools and cannot change the account.
- The conversation stays in the browser tab (sessionStorage) and is not saved on the server.
- `CHAT_EFFORT` (default `medium`) sets Claude's effort for chat answers. With Claude, each question is a paid API request; the audit summary is cached between questions.
- API: `POST /api/chat` with `{"audit_id": "<id or null>", "messages": [{"role": "user", "content": "What should I fix first?"}]}` returns `{"answer": "...", "model": "...", "usage": {...}}`.

### Updating the CIS catalog

`app/cis/catalog.py` holds the reviewed list of CIS v5.0.0 recommendations (paraphrased, with Security Hub mappings). To check it against the latest CIS release:

```bash
python -m scripts.refresh_cis_catalog
```

Claude researches the current benchmark with web search (this optional maintenance script needs an Anthropic key; local models cannot search the web) and writes a review draft to `data/cis_catalog_review.md`. Review it and edit the catalog by hand; nothing is applied automatically, so results stay repeatable from one audit to the next.

### Extra read permissions

`SecurityAudit` covers most calls. Whole-account discovery also needs `cloudformation:ListResources`, `cloudformation:GetResource`, `resource-explorer-2:ListResources` and `tag:GetResources`, plus read access to each discovered service (AWS managed `ReadOnlyAccess` covers these). Missing permissions show up as "Could not read" notes, never as passes. Resource Explorer gives complete discovery only when an index exists in the region; otherwise the Tagging API lists tagged resources only.

Discovery settings: `DISCOVERY_ENABLED`, `DISCOVERY_MAX_TYPES_PER_REGION` (60), `DISCOVERY_MAX_RESOURCES_PER_TYPE` (50), `DISCOVERY_MAX_INVENTORY_ITEMS` (5000), `SECURITYHUB_MAX_FINDINGS_PER_REGION` (1000), `ALLOWED_HOSTS` (Host header allow-list, default `127.0.0.1,localhost`).

## Features

- FastAPI web UI and API
- AWS identity and enabled-region discovery
- Plugin registry with initial IAM, EC2, S3, CloudTrail, Security Hub and AWS Config collectors
- Deterministic controls; no LLM decides pass/fail
- Findings include severity, resource, evidence source and remediation
- Security Hub standards discovery and active findings across scanned regions
- Client-oriented HTML reports with a transparent built-in check score, coverage tables and charts
- HTML report and JSON output
- SQLite audit history
- Read-only AWS access during audits; optional explicit Security Hub standard activation
- Docker packaging

## Requirements

- Python 3.12+
- AWS credentials supplied through the standard AWS credential chain
- Read-only IAM permissions for scans (start with AWS managed `SecurityAudit`; validate and add only required read actions)
- Network access to AWS APIs

Do not use root credentials or embed long-lived access keys in the application.

## Run locally

```bash
cd audit_agent
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env
aws sts get-caller-identity      # verify the intended identity
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

Open http://127.0.0.1:8000.

The application uses the default Boto3 credential chain (environment, shared profile, SSO, instance/task role). For a named profile:

```bash
AWS_PROFILE=my-audit-profile uvicorn app.main:app --host 127.0.0.1 --port 8000
```

## AWS login

The app logs in to AWS in this order:

1. The profile picked on the start page (or sent as `"profile"` in `POST /api/audits`). It must exist in this host's `~/.aws/config` or credentials file. SSO profiles work after `aws sso login --profile <name>`.
2. Otherwise `AWS_PROFILE` from `.env`.
3. Otherwise the default credential chain (environment variables, instance profile, ECS task role).

If `AUDIT_ROLE_ARN` is set, that identity then assumes the given read-only audit role (with `AUDIT_EXTERNAL_ID` when set). Role credentials refresh automatically during long scans. This is the recommended way to audit a client account: the client creates a role with the `SecurityAudit` policy that trusts your account and requires an external ID.

`POST /api/audits` checks the login before accepting a scan, so an expired SSO session or a denied role returns a 401 with a clear message right away. Use **Check login** on the start page, or `GET /api/identity?profile=<name>`, to confirm which account you are about to scan.

## Region failures

Collectors run region by region. If one region fails (for example AccessDenied from an SCP, or an unreachable endpoint), results from the other regions are kept. The collector is reported as `PARTIAL` with the failed regions listed, and per-region controls for those regions (SH-001, CFG-001) are reported as `UNKNOWN` rather than missing. Services with no evidence and a failed region are `UNKNOWN`, never `NOT_APPLICABLE`.

## Run with Docker

```bash
docker compose up --build
```

Mount credentials read-only if using a local profile, or preferably run the container on AWS with an ECS task role / EC2 instance profile:

```bash
docker run --rm -p 127.0.0.1:8000:8000 \
  -e AWS_REGION=ap-south-1 \
  -v "$HOME/.aws:/home/app/.aws:ro" \
  aws-account-audit-agent:local
```

Never expose port 8000 publicly without authentication and TLS.

## Audit API

- `GET /api/health`
- `GET /api/identity?profile=<name>` - shows the caller identity (account ID and ARN only)
- `GET /api/aws/login` - shows the configured login method and available profiles (no secrets)
- `POST /api/audits` - starts a scan; optional JSON body `{"regions": ["ap-south-1"], "profile": "my-sso-profile", "include_global": true}`. Returns the `audit_id`; the audit shows as RUNNING, then COMPLETED or FAILED
- `GET /api/securityhub/standards?region=ap-south-1` - lists standards available and enabled in a region
- `POST /api/securityhub/enable` - explicitly enables Security Hub in a region
- `POST /api/securityhub/standards/enable` - explicitly enables selected standards in one or more regions
- `GET /api/audits` - list recent scans
- `GET /api/audits/{audit_id}` - audit status and summary
- `GET /reports/{audit_id}` - rendered HTML report
- `GET /api/audits/{audit_id}/json` - raw JSON result
- `POST /api/chat` - ask the AI about an audit's findings (see Ask AI assistant)

Example:

```bash
curl -X POST http://127.0.0.1:8000/api/audits \
  -H 'Content-Type: application/json' \
  -d '{"regions":["ap-south-1"],"include_global":true}'
```

The scan runs as a FastAPI background task. For production workloads, move long-running jobs to SQS/Celery/Step Functions and use a durable job store.

Audits do not change AWS configuration. Security Hub and standard activation are separate operations and are disabled unless a strong `SECURITY_HUB_ADMIN_TOKEN` is configured. The activation endpoints require the `X-Admin-Token` header and an authorized AWS identity with appropriate Security Hub write permissions. Review current AWS pricing before activation. The app has no general user authentication; protect every route behind an authenticated, authorized proxy before team or client use.

## Current control coverage

This is a starter implementation, not exhaustive AWS coverage. The implemented controls include:

| ID | Service | Check |
|---|---|---|
| IAM-001 | IAM | Root account access key present |
| IAM-002 | IAM | Root MFA enabled |
| IAM-003 | IAM | Account password policy configured |
| EC2-001 | EC2 | Security group permits unrestricted SSH |
| EC2-002 | EC2 | Security group permits unrestricted RDP |
| EC2-003 | EC2 | EBS volume encryption |
| EC2-004 | EC2 | Instance metadata options require IMDSv2 |
| S3-001 | S3 | Account-level Block Public Access |
| S3-002 | S3 | Bucket-level Block Public Access |
| S3-003 | S3 | Default bucket encryption |
| CT-001 | CloudTrail | Multi-region trail enabled |
| SH-001 | Security Hub | Security Hub enabled in region |
| CFG-001 | AWS Config | Configuration recorder present and recording |

Controls are deliberately conservative. `UNKNOWN` means evidence could not be collected; it is not a pass. `NOT_APPLICABLE` means the control did not apply to discovered resources. A service not found is not proof that the service is unused or compliant.

## Extending the auditor

1. Add a collector under `app/plugins/`.
2. Implement `collect(context) -> list[Evidence]`.
3. Register the plugin in `app/plugins/__init__.py`.
4. Add deterministic evaluators under `app/controls/`.
5. Add control metadata and framework mappings in `app/controls/catalog.py`.
6. Add unit tests with mocked Boto3 clients.

The shared `AuditContext` carries account ID, regions and a Boto3 session. Later, a multi-account runner can create one context per account using `sts:AssumeRole`; the plugins and control engine need not be rewritten.

## Team deployment recommendation

For a team, deploy one private instance (for example, ECS Fargate behind an internal Application Load Balancer). Use:
- ECS task role with read-only audit permissions
- Internal ALB with HTTPS
- ALB OIDC authentication integrated with your company identity provider / IAM Identity Center-compatible federation
- Network access restricted to VPN or corporate network
- Centralized logs, encrypted report storage, backups and retention
- Per-user audit attribution at the authenticated proxy / identity layer

The starter app intentionally does not implement its own user/password database. Do not make it internet-facing until authentication, authorization, CSRF protections, rate limits and secure report access are configured. SQLite is for local MVP only; use RDS/Aurora or DynamoDB and private S3 report storage for shared production use.

## Standards and interpretation

The control metadata references AWS Foundational Security Best Practices (FSBP), CIS AWS Foundations Benchmark and AWS Well-Architected Security Pillar where appropriate. Framework mappings are pointers, not a claim of certification. Some framework requirements need manual evidence and are not automated here.

Useful official references:
- AWS SecurityAudit managed policy: https://docs.aws.amazon.com/aws-managed-policy/latest/reference/SecurityAudit.html
- AWS Security Hub FSBP: https://docs.aws.amazon.com/securityhub/latest/userguide/fsbp-standard.html
- CIS AWS Foundations in Security Hub: https://docs.aws.amazon.com/securityhub/latest/userguide/cis-aws-foundations-benchmark.html
- AWS Well-Architected Security Pillar: https://docs.aws.amazon.com/wellarchitected/latest/security-pillar/welcome.html
- Boto3: https://boto3.amazonaws.com/v1/documentation/api/latest/index.html

## Limitations

- Scans only implemented controls and configured regions.
- Some account-global services and opt-in regions have special behavior.
- AWS API permission gaps are reported as collection errors / unknowns.
- No operating-system-level inspection, penetration testing, policy enforcement or auto-remediation.
- Findings and score are posture indicators, not legal compliance certification.
- AWS Security Hub findings and standards depend on regional enablement, permissions, and the standards configured in the account; this app does not discover or evaluate every AWS service or every benchmark control.


### Expanded development phase

The current code additionally discovers and evaluates selected controls for:
- Networking: VPC inventory and VPC Flow Logs
- RDS/Aurora: public accessibility, storage encryption, deletion protection and backup retention
- Lambda: X-Ray tracing posture (operational recommendation)
- KMS: automatic rotation for eligible customer-managed symmetric keys
- ECR: scan-on-push and immutable tags
- DynamoDB: point-in-time recovery
- Organizations: organization membership metadata

The framework mappings in `app/controls/catalog.py` are broad references to FSBP, CIS AWS Foundations and the Well-Architected Security Pillar. They are not an assertion that all requirements in those standards are covered. Exact benchmark IDs and versions should be verified against the version adopted by your organization.

The report's built-in score is `PASS / (PASS + FAIL)` across this application's deterministic checks. `UNKNOWN` and `NOT_APPLICABLE` are excluded. It is not AWS Security Hub's score or a complete benchmark score. Security Hub findings are reported separately from this score. The report lists discovered standards, their enabled regions, and collector errors so that scope gaps are visible.

### Local access mode

The application is intended to bind to `127.0.0.1` for this phase. It has no built-in user authentication. Do not bind to `0.0.0.0`, expose it on a LAN, or share the URL beyond the local machine until an authentication layer and authorization model are implemented.


## Tests

Install test tooling and run the evaluator unit tests:

```bash
pip install pytest
pytest -q
```

The suite uses mocked AWS, Ollama and Claude responses (no network, no cost): login, region failures, discovery, redaction, both AI providers, validation and cross-checking, the real Anthropic SDK request shape, and report rendering.


##Testing
