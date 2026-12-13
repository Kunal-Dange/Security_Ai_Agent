from fastapi import FastAPI, BackgroundTasks, HTTPException, Header
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.templating import Jinja2Templates
from fastapi.staticfiles import StaticFiles
from fastapi import Request
from pydantic import BaseModel, Field
from typing import Literal
from pathlib import Path
import hmac, html, logging
from datetime import datetime, timezone
from botocore.exceptions import ClientError
from app.config import APP_NAME, LOG_LEVEL, SECURITY_HUB_ADMIN_TOKEN, ALLOWED_HOSTS
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from app.engine import run_audit, new_audit_id
from app.aws import AwsLoginError, get_identity, login_settings, make_session
from app.store import save_audit, list_audits, get_audit
from app.reporting import prepare_report
from app.ai.chat import ChatUnavailable, answer as chat_answer
from app.securityhub import (
    enable_securityhub_region,
    enable_securityhub_standards,
    list_securityhub_standards,
)

logging.basicConfig(level=getattr(logging, LOG_LEVEL.upper(), logging.INFO))
app = FastAPI(title=APP_NAME, version="0.3.0")
# Reject requests whose Host header is not local; blocks DNS-rebinding access from web pages.
app.add_middleware(TrustedHostMiddleware, allowed_hosts=ALLOWED_HOSTS)
BASE = Path(__file__).parent
templates = Jinja2Templates(directory=str(BASE / "templates"))
app.mount("/static", StaticFiles(directory=str(BASE / "static")), name="static")

class AuditRequest(BaseModel):
    regions: list[str] | None = Field(default=None, description="Optional explicit region allow-list")
    include_global: bool = True
    profile: str | None = Field(default=None, max_length=128, description="Optional AWS profile on this host (named or SSO)")

class EnableStandardsRequest(BaseModel):
    regions: list[str] = Field(min_length=1, max_length=50)
    standards_arns: list[str] = Field(min_length=1, max_length=100)

class EnableSecurityHubRequest(BaseModel):
    region: str

class ChatMessage(BaseModel):
    role: Literal["user", "assistant"]
    content: str = Field(min_length=1, max_length=8000)

class ChatRequest(BaseModel):
    audit_id: str | None = Field(default=None, max_length=100, description="Audit to discuss; omit for general questions")
    messages: list[ChatMessage] = Field(min_length=1, max_length=40)

def _require_securityhub_admin(admin_token):
    if not SECURITY_HUB_ADMIN_TOKEN or not admin_token or not hmac.compare_digest(
        admin_token, SECURITY_HUB_ADMIN_TOKEN
    ):
        raise HTTPException(403, "Security Hub changes are disabled or the admin token is invalid.")

def _session(profile=None):
    try:
        return make_session(profile)
    except AwsLoginError as exc:
        raise HTTPException(401, str(exc))

def do_scan(session, regions, include_global=True, audit_id=None, started_at=None):
    audit_id = audit_id or new_audit_id()
    try:
        result = run_audit(session, regions, include_global=include_global, audit_id=audit_id)
        save_audit(audit_id, result)
    except Exception as exc:
        logging.exception("Audit scan failed")
        save_audit(audit_id, {"audit_id": audit_id, "started_at": started_at,
                              "error": f"{type(exc).__name__}: {str(exc)[:300]}"}, status="FAILED")

@app.get("/")
def home(request: Request):
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={
            "audits": list_audits(),
            "login": login_settings(),
            "app_name": APP_NAME
        }
    )

@app.get("/api/health")
def health():
    return {"status":"ok","application":APP_NAME}

@app.get("/api/identity")
def identity(profile: str | None = None):
    try:
        ident = get_identity(make_session(profile))
        return {"account_id":ident["Account"],"arn":ident["Arn"]}
    except AwsLoginError as exc:
        raise HTTPException(401, str(exc))

@app.get("/api/aws/login")
def aws_login():
    """How the app logs in to AWS (profile, role) and which profiles exist. No secrets."""
    return login_settings()

@app.get("/api/securityhub/standards")
def securityhub_standards(region: str):
    try:
        return {"region": region, "standards": list_securityhub_standards(_session(), region)}
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "Unknown")
        raise HTTPException(502, f"Security Hub standards unavailable: {code}")

@app.post("/api/securityhub/enable")
def enable_securityhub(
    body: EnableSecurityHubRequest,
    admin_token: str | None = Header(default=None, alias="X-Admin-Token"),
):
    _require_securityhub_admin(admin_token)
    try:
        return enable_securityhub_region(_session(), body.region)
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "Unknown")
        raise HTTPException(502, f"Security Hub activation failed: {code}")

@app.post("/api/securityhub/standards/enable")
def enable_standards(
    body: EnableStandardsRequest,
    admin_token: str | None = Header(default=None, alias="X-Admin-Token"),
):
    _require_securityhub_admin(admin_token)

    session = _session()
    for region in body.regions:
        try:
            available_arns = {
                item["standards_arn"] for item in list_securityhub_standards(session, region)
            }
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "Unknown")
            raise HTTPException(502, f"Security Hub standards unavailable in {region}: {code}")
        if set(body.standards_arns) - available_arns:
            raise HTTPException(400, f"One or more standard ARNs are not available in {region}.")

    outcomes = []
    for region in body.regions:
        try:
            result = enable_securityhub_standards(session, region, body.standards_arns)
            has_errors = any(
                response.get("UnprocessedStandards") or response.get("Errors")
                for response in result.get("responses", [])
            )
            outcomes.append({
                **result,
                "status": "PARTIAL" if has_errors else "REQUESTED",
            })
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "Unknown")
            outcomes.append({"region": region, "status": "ERROR", "error": code})
    has_errors = any(item["status"] in ("ERROR", "PARTIAL") for item in outcomes)
    return JSONResponse(
        status_code=207 if has_errors else 200,
        content={"regions": outcomes},
    )

@app.post("/api/audits", status_code=202)
def start_audit(body: AuditRequest, background: BackgroundTasks):
    # Log in and verify the identity before accepting, so login problems are shown immediately.
    session = _session(body.profile)
    try:
        ident = get_identity(session)
    except AwsLoginError as exc:
        raise HTTPException(401, str(exc))
    audit_id = new_audit_id()
    started_at = datetime.now(timezone.utc).isoformat()
    save_audit(audit_id, {"audit_id": audit_id, "started_at": started_at, "account_id": ident["Account"],
                          "caller_arn": ident["Arn"]}, status="RUNNING")
    background.add_task(do_scan, session, body.regions, body.include_global, audit_id, started_at)
    return {"status":"accepted","audit_id":audit_id,"account_id":ident["Account"],"arn":ident["Arn"],
            "message":"Audit started. Refresh audit history to see the report when complete."}

@app.post("/api/chat")
def chat(body: ChatRequest):
    """Ask the AI about an audit's findings and how to fix them. Read-only; nothing is sent to AWS."""
    if body.messages[-1].role != "user":
        raise HTTPException(400, "The last message must be from the user.")
    audit = None
    if body.audit_id:
        audit = get_audit(body.audit_id)
        if not audit:
            raise HTTPException(404, "Audit not found")
        if audit.get("error") or "findings" not in audit:
            raise HTTPException(409, "This audit has not completed, so there are no findings to discuss yet.")
    try:
        return chat_answer(audit, [m.model_dump() for m in body.messages])
    except ChatUnavailable as exc:
        raise HTTPException(503, str(exc))
    except Exception as exc:
        logging.exception("AI chat request failed")
        raise HTTPException(502, f"The AI request failed ({type(exc).__name__}). Check the server log.")

@app.get("/api/audits")
def audits():
    return list_audits()

@app.get("/api/audits/{audit_id}")
def audit_detail(audit_id: str):
    result = get_audit(audit_id)
    if not result: raise HTTPException(404,"Audit not found")
    return result

@app.get("/api/audits/{audit_id}/json")
def audit_json(audit_id: str):
    result = get_audit(audit_id)
    if not result: raise HTTPException(404,"Audit not found")
    return JSONResponse(result)

@app.get("/reports/{audit_id}", response_class=HTMLResponse)
def report(audit_id: str, request: Request):
    result = get_audit(audit_id)
    if not result: raise HTTPException(404,"Audit not found")
    if result.get("error") or "findings" not in result:
        state = "failed" if result.get("error") else "still running"
        detail = result.get("error") or "Refresh this page in a minute."
        return HTMLResponse(f"<!doctype html><title>Audit {state}</title><link rel='stylesheet' href='/static/style.css'>"
                            f"<main class='container'><section class='panel'><h1>Audit {state}</h1>"
                            f"<p class='muted'>{html.escape(detail)}</p><p><a href='/'>Back</a></p></section></main>",
                            status_code=200)
    result = prepare_report(result)
    return templates.TemplateResponse(
    request=request,
    name="report.html",
    context={
        "audit": result
    }
)
