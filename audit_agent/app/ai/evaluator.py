"""AI evaluation layer (Ollama local model or Claude).

Code collects and redacts the evidence; the model judges it against the CIS catalog and
best practice; code then checks the answer (cited evidence must exist, CIS numbers
must be in the catalog) and compares it with the deterministic rule engine.
"""
import json
import logging
from concurrent.futures import ThreadPoolExecutor

from app import config
from app.ai.prompts import best_practice_task, chunk_note, cis_task, evidence_block
from app.ai.providers import ProviderUnavailable, get_provider
from app.ai.schema import BEST_PRACTICE, CIS_FRAMEWORK, AIGroupResult
from app.cis.catalog import CONTROLS_BY_ID, controls_for_services

log = logging.getLogger(__name__)

# Evidence services that feed each CIS section.
CIS_GROUPS = {
    "Identity and access (CIS 1)": {"iam", "account", "region-posture"},
    "Storage (CIS 2)": {"s3", "rds"},
    "Logging and monitoring (CIS 3-4)": {"cloudtrail", "config", "kms", "networking"},
    "Networking (CIS 5)": {"ec2", "networking", "region-posture"},
}
SECTION_PREFIX = {"Identity and access (CIS 1)": ("1.",), "Storage (CIS 2)": ("2.",),
                  "Logging and monitoring (CIS 3-4)": ("3.", "4."), "Networking (CIS 5)": ("5.",)}
# Services already reviewed through dedicated collectors; inventory for them adds little.
COVERED_BY_COLLECTORS = {"ec2", "s3", "iam", "cloudtrail", "config", "kms", "rds",
                         "lambda", "ecr", "dynamodb", "securityhub", "organizations"}


def _compact(e) -> dict:
    return {"evidence_id": e.evidence_id, "service": e.service, "resource_type": e.resource_type,
            "resource_id": e.resource_id, "region": e.region, "data": e.data}


def _chunks(items: list[dict], limit: int) -> list[list[dict]]:
    chunks, current, size = [], [], 0
    for item in items:
        item_size = len(json.dumps(item, default=str))
        if current and size + item_size > limit:
            chunks.append(current)
            current, size = [], 0
        current.append(item)
        size += item_size
    if current:
        chunks.append(current)
    return chunks or [[]]


def build_jobs(evidence, rule_findings, limit=None) -> list[dict]:
    """Split evidence into AI requests: one area per CIS section, then one per extra service."""
    jobs = []
    limit = limit or config.AI_MAX_EVIDENCE_CHARS or 200_000
    for group, services in CIS_GROUPS.items():
        items = [_compact(e) for e in evidence if e.service in services]
        if group.startswith("Storage"):
            items += [_compact(e) for e in evidence if e.service == "inventory"
                      and e.resource_type == "configuration" and e.data.get("aws_service") == "efs"]
        controls = [c["id"] for c in controls_for_services(services | {"inventory"})
                    if c["id"].startswith(SECTION_PREFIX[group])]
        rule_ids = {r for cid in controls for r in CONTROLS_BY_ID[cid]["rule_controls"]}
        rules = [{"control_id": f.control_id, "status": f.status, "resource_id": f.resource_id,
                  "region": f.region} for f in rule_findings if f.control_id in rule_ids]
        parts = _chunks(items, limit)
        for i, part in enumerate(parts, 1):
            jobs.append({"group": group, "kind": "cis", "controls": controls, "part": i, "parts": len(parts),
                         "evidence_ids": {x["evidence_id"] for x in part},
                         "prompt": cis_task(group, controls, rules, chunk_note(i, len(parts))) + evidence_block(part)})
    by_service = {}
    for e in evidence:
        if e.service == "inventory" and e.resource_type == "configuration":
            svc = e.data.get("aws_service", "unknown")
            if svc not in COVERED_BY_COLLECTORS and svc != "efs":
                by_service.setdefault(svc, []).append(_compact(e))
    for svc, items in sorted(by_service.items()):
        parts = _chunks(items, limit)
        for i, part in enumerate(parts, 1):
            jobs.append({"group": f"Service review: {svc}", "kind": "best_practice", "controls": [], "part": i,
                         "parts": len(parts), "evidence_ids": {x["evidence_id"] for x in part},
                         "prompt": best_practice_task(svc, chunk_note(i, len(parts))) + evidence_block(part)})
    return jobs


def validate(job: dict, result: AIGroupResult, all_ids: set[str]) -> list[dict]:
    """Check the model's findings against the evidence and the catalog."""
    out = []
    for f in result.findings:
        item = f.model_dump()
        item["group"] = job["group"]
        checks = []
        valid_ids = [i for i in item["evidence_ids"] if i in all_ids]
        if len(valid_ids) != len(item["evidence_ids"]):
            checks.append(f"Removed {len(item['evidence_ids']) - len(valid_ids)} evidence id(s) that do not exist.")
        item["evidence_ids"] = valid_ids
        if item["framework"] == CIS_FRAMEWORK and item["control_id"] not in CONTROLS_BY_ID:
            checks.append(f"'{item['control_id']}' is not in the CIS catalog; shown as best practice.")
            item["framework"], item["control_id"] = BEST_PRACTICE, "BP"
        if item["framework"] == BEST_PRACTICE:
            item["control_id"] = "BP"
        if item["status"] in ("PASS", "FAIL") and not valid_ids:
            checks.append(f"The model said {item['status']} without citing valid evidence; changed to UNKNOWN.")
            item["status"], item["confidence"] = "UNKNOWN", "low"
        item["validation"] = checks
        out.append(item)
    return out


def _merge_account_level(findings: list[dict]) -> list[dict]:
    """When evidence was split into parts, merge duplicate account-level results."""
    rank = {"FAIL": 3, "PASS": 2, "UNKNOWN": 1, "NOT_APPLICABLE": 0}
    merged, out = {}, []
    for f in findings:
        if f["resource_id"] in ("account", "multiple") and f["framework"] == CIS_FRAMEWORK:
            key = (f["control_id"], f["resource_id"], f["region"])
            prev = merged.get(key)
            if prev is None or rank[f["status"]] > rank[prev["status"]]:
                if prev is not None:
                    f["evidence_ids"] = sorted(set(f["evidence_ids"]) | set(prev["evidence_ids"]))
                merged[key] = f
            else:
                prev["evidence_ids"] = sorted(set(prev["evidence_ids"]) | set(f["evidence_ids"]))
        else:
            out.append(f)
    return out + list(merged.values())


def cross_check(findings: list[dict], rule_findings) -> None:
    """Flag disagreements between the model and the deterministic rules for review."""
    rules = {}
    for r in rule_findings:
        rules.setdefault((r.control_id, r.resource_id), []).append(r.status)
    for f in findings:
        f["rule_agreement"] = "no rule"
        f["needs_review"] = f["confidence"] == "low" or bool(f.get("validation"))
        if f["framework"] != CIS_FRAMEWORK or f["status"] not in ("PASS", "FAIL"):
            continue
        rule_ids = CONTROLS_BY_ID[f["control_id"]]["rule_controls"]
        observed = {rid: [s for s in rules.get((rid, f["resource_id"]), []) if s in ("PASS", "FAIL")] for rid in rule_ids}
        observed = {rid: st for rid, st in observed.items() if st}
        if not observed:
            continue
        statuses = [s for st in observed.values() for s in st]
        # One CIS control can map to several rules (e.g. 5.3 covers SSH and RDP): it fails if any
        # mapped rule fails, and passes only if all of them pass.
        rule_status = "FAIL" if "FAIL" in statuses else "PASS"
        names = ", ".join(sorted(observed))
        if f["status"] == rule_status:
            f["rule_agreement"] = f"agrees with {names}"
        else:
            f["rule_agreement"] = f"disagrees with {names} ({rule_status})"
            f["needs_review"] = True


def _coverage(findings: list[dict]) -> list[dict]:
    from app.cis.catalog import CIS_CONTROLS
    rows = []
    for c in CIS_CONTROLS:
        mine = [f for f in findings if f["control_id"] == c["id"]]
        counts = {}
        for f in mine:
            counts[f["status"]] = counts.get(f["status"], 0) + 1
        overall = ("FAIL" if counts.get("FAIL") else "UNKNOWN" if counts.get("UNKNOWN") else
                   "PASS" if counts.get("PASS") else "NOT_APPLICABLE" if mine else "NOT_ASSESSED")
        rows.append({"id": c["id"], "title": c["title"], "severity": c["severity"], "status": overall,
                     "counts": counts, "securityhub_controls": c["securityhub_controls"]})
    return rows


def run_ai_evaluation(evidence, rule_findings, client=None) -> dict:
    """Run every AI job and return the report section. Never raises.

    `client` is injectable for tests: an Anthropic client, or an Ollama transport function.
    """
    try:
        provider = get_provider(client)
        if provider is None:
            return {"enabled": False, "status": "DISABLED",
                    "message": "AI evaluation is off (AI_PROVIDER=off). The report uses the built-in rules only."}
        provider.check()
    except ProviderUnavailable as exc:
        return {"enabled": False, "status": "UNAVAILABLE",
                "message": f"AI evaluation was skipped: {exc} The report uses the built-in rules only."}
    except Exception as exc:
        return {"enabled": False, "status": "UNAVAILABLE",
                "message": f"AI evaluation was skipped ({type(exc).__name__}). The report uses the built-in rules only."}

    limit = config.AI_MAX_EVIDENCE_CHARS or provider.max_evidence_chars
    workers = config.AI_MAX_CONCURRENCY or provider.max_concurrency
    jobs = build_jobs(evidence, rule_findings, limit)
    all_ids = {e.evidence_id for e in evidence}

    def run(job):
        try:
            result, meta = provider.evaluate(job["prompt"])
        except Exception as exc:
            log.exception("AI request failed for %s", job["group"])
            return job, None, {"error": f"{type(exc).__name__}: {str(exc)[:300]}"}
        return job, result, meta

    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        outcomes = list(pool.map(run, jobs))

    findings, groups, usage = [], [], {"input_tokens": 0, "output_tokens": 0, "cache_read_input_tokens": 0}
    for job, result, meta in outcomes:
        for key in usage:
            usage[key] += meta.get(key, 0) or 0
        status = "COMPLETED" if result is not None else "ERROR"
        groups.append({"group": job["group"], "part": job["part"], "parts": job["parts"], "status": status,
                       "error": meta.get("error"), "notes": result.notes if result else "",
                       "findings": len(result.findings) if result else 0, "request_id": meta.get("request_id")})
        if result is not None:
            findings.extend(validate(job, result, all_ids))
    findings = _merge_account_level(findings)
    cross_check(findings, rule_findings)

    cis = [f for f in findings if f["framework"] == CIS_FRAMEWORK]
    passed = sum(1 for f in cis if f["status"] == "PASS")
    failed = sum(1 for f in cis if f["status"] == "FAIL")
    order = {"FAIL": 0, "UNKNOWN": 1, "PASS": 2, "NOT_APPLICABLE": 3}
    sev = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFORMATIONAL": 4}
    findings.sort(key=lambda f: (order[f["status"]], sev[f["severity"]], f["control_id"], f["resource_id"]))
    errors = [g for g in groups if g["status"] == "ERROR"]
    return {
        "enabled": True,
        "status": "COMPLETED" if not errors else ("PARTIAL" if len(errors) < len(groups) else "ERROR"),
        "provider": provider.name,
        "model": provider.model,
        "label": provider.label,
        "benchmark": CIS_FRAMEWORK,
        "findings": findings,
        "groups": groups,
        "coverage": _coverage(findings),
        "usage": usage,
        "cis_score": {"value": round(passed * 100 / (passed + failed)) if passed + failed else None,
                      "passed": passed, "failed": failed,
                      "needs_review": sum(1 for f in findings if f["needs_review"])},
        "message": None if not errors else f"{len(errors)} of {len(groups)} AI requests failed; see the table below.",
    }
