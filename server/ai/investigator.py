"""PII/secret redaction and Gemini structured root-cause investigator."""

from __future__ import annotations

import asyncio
import json
import re
import time
from typing import Any

from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from server.config import settings
from server.models import (
    AIRun,
    Incident,
    LogEntry,
    MetricWindow,
    StructuredInvestigationSchema,
    Target,
    TimelineEvent,
)

# Regex rules for scrubbing secrets, tokens, emails, and IPv4 addresses
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b")
_BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE)
_KEY_VALUE_SECRET_RE = re.compile(
    r"\b(api[_-]?key|token|secret|password|passwd|auth[_-]?ctx|x-sentinel-key|x-operator-token)"
    r"(\s*[=:]\s*)([^\s,;\"']+)",
    re.IGNORECASE,
)
_KNOWN_TOKEN_RE = re.compile(
    r"\b(?:sk_live_[A-Za-z0-9]+|sk_test_[A-Za-z0-9]+|ghp_[A-Za-z0-9]{12,}|AIza[0-9A-Za-z_-]{20,}|eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)\b"
)


def redact_secrets(text: str) -> tuple[str, int]:
    """Scrub emails, IPv4 addresses, JWTs, API keys, and credential pairs."""
    count = 0

    def _sub_email(_match: re.Match[str]) -> str:
        nonlocal count
        count += 1
        return "[REDACTED_EMAIL]"

    def _sub_ip(_match: re.Match[str]) -> str:
        nonlocal count
        count += 1
        return "[REDACTED_IP]"

    def _sub_bearer(match: re.Match[str]) -> str:
        nonlocal count
        count += 1
        return f"{match.group(1)}[REDACTED_SECRET]"

    def _sub_kv(match: re.Match[str]) -> str:
        nonlocal count
        count += 1
        return f"{match.group(1)}{match.group(2)}[REDACTED_SECRET]"

    def _sub_token(_match: re.Match[str]) -> str:
        nonlocal count
        count += 1
        return "[REDACTED_SECRET]"

    scrubbed = _BEARER_RE.sub(_sub_bearer, text)
    scrubbed = _KNOWN_TOKEN_RE.sub(_sub_token, scrubbed)
    scrubbed = _KEY_VALUE_SECRET_RE.sub(_sub_kv, scrubbed)
    scrubbed = _EMAIL_RE.sub(_sub_email, scrubbed)
    scrubbed = _IPV4_RE.sub(_sub_ip, scrubbed)
    return scrubbed, count


def build_evidence_bundle(db: Session, incident: Incident) -> dict[str, Any]:
    """Assemble real M-<n> metric windows and L-<n> redacted logs for an incident."""
    target = db.scalar(select(Target).where(Target.name == incident.target_name))

    metrics_rows = list(
        db.scalars(
            select(MetricWindow)
            .where(MetricWindow.target_name == incident.target_name)
            .order_by(desc(MetricWindow.id))
            .limit(12)
        )
    )
    metrics_rows.reverse()

    log_rows = list(
        db.scalars(
            select(LogEntry)
            .where(LogEntry.target_name == incident.target_name)
            .order_by(desc(LogEntry.id))
            .limit(15)
        )
    )
    log_rows.reverse()

    metrics_evidence = []
    valid_metric_ids: list[str] = []
    anomalous_metric_ids: list[str] = []
    for row in metrics_rows:
        valid_metric_ids.append(row.metric_id)
        if row.is_anomalous:
            anomalous_metric_ids.append(row.metric_id)
        top_proc = {}
        if row.top_process_json:
            try:
                top_proc = json.loads(row.top_process_json)
            except json.JSONDecodeError:
                top_proc = {}
        metrics_evidence.append(
            {
                "id": row.metric_id,
                "timestamp": row.timestamp.isoformat(),
                "p50_ms": round(row.p50_ms, 1),
                "p95_ms": round(row.p95_ms, 1),
                "error_rate": round(row.error_rate, 4),
                "cpu_pct": round(row.cpu_pct, 1),
                "health_ok": row.health_ok,
                "http_status": row.http_status,
                "is_anomalous": row.is_anomalous,
                "top_process": top_proc,
            }
        )

    logs_evidence = []
    valid_log_ids: list[str] = []
    error_log_ids: list[str] = []
    for row in log_rows:
        valid_log_ids.append(row.log_id)
        if row.level in ("ERR", "WRN", "ERROR", "WARN"):
            error_log_ids.append(row.log_id)
        safe_msg, _ = redact_secrets(row.redacted_message)
        logs_evidence.append(
            {
                "id": row.log_id,
                "timestamp": row.timestamp.isoformat(),
                "level": row.level,
                "message": safe_msg,
            }
        )

    return {
        "incident_key": incident.incident_key,
        "target_name": incident.target_name,
        "service": incident.service,
        "mode": incident.mode,
        "url": target.url if target else None,
        "baseline_median_ms": target.baseline_median_ms if target else None,
        "trigger_reason": incident.trigger_reason,
        "metrics": metrics_evidence,
        "logs": logs_evidence,
        "valid_metric_ids": valid_metric_ids,
        "anomalous_metric_ids": anomalous_metric_ids,
        "valid_log_ids": valid_log_ids,
        "error_log_ids": error_log_ids,
    }


def _normalize_allowed_action(mode: str, raw_action: str, confidence_hint: int = 80) -> str:
    cleaned = raw_action.strip().lower().replace("-", "_")
    if mode == "sdk":
        if cleaned in settings.SDK_ALLOWED_ACTIONS:
            return cleaned
        if "db" in cleaned or "pool" in cleaned:
            return "recycle_db_pool"
        if "cache" in cleaned:
            return "clear_cache"
        if "scale" in cleaned:
            return "scale_workers"
        if "drain" in cleaned:
            return "drain_connections"
        return "restart_worker"

    # External URL probe mode allow-list
    if cleaned in settings.URL_ALLOWED_ACTIONS:
        return cleaned
    if "escalat" in cleaned or confidence_hint < 65:
        return "escalate_to_human"
    return "verify_and_monitor"


def _build_fallback_diagnosis(
    bundle: dict[str, Any],
    reason_note: str,
) -> dict[str, Any]:
    """Deterministic grounded fallback when Gemini is offline, unconfigured, or rate-limited."""
    mode = bundle["mode"]
    cited_m = bundle["anomalous_metric_ids"][-3:] or bundle["valid_metric_ids"][-2:]
    cited_l = bundle["error_log_ids"][-3:] or bundle["valid_log_ids"][-2:]
    latest_m = bundle["metrics"][-1] if bundle["metrics"] else {}

    if mode == "sdk":
        top_proc = latest_m.get("top_process") or {}
        proc_name = top_proc.get("name", "worker")
        proc_pid = top_proc.get("pid", "?")
        action = "restart_worker"
        root_cause = (
            f"Service '{bundle['service']}' breached anomaly thresholds ({bundle['trigger_reason']}) "
            f"with top process {proc_name} (PID {proc_pid}) and elevated latency/error metrics "
            f"across windows {', '.join(cited_m) or 'recent'}."
        )
        summary = (
            f"Fallback analysis ({reason_note}): recommend '{action}' on {bundle['service']} "
            f"based on metrics {', '.join(cited_m)} and logs {', '.join(cited_l) or 'none'}."
        )
    else:
        http_status = latest_m.get("http_status")
        action = "escalate_to_human" if (http_status and http_status >= 500) or not latest_m.get("health_ok", True) else "verify_and_monitor"
        root_cause = (
            f"External target '{bundle['target_name']}' ({bundle.get('url')}) failed probe checks "
            f"({bundle['trigger_reason']}; last HTTP status={http_status}) across {', '.join(cited_m) or 'recent'}."
        )
        summary = (
            f"Fallback probe analysis ({reason_note}): recommend '{action}' and active HTTP re-probing "
            f"citing {', '.join(cited_m)} and {', '.join(cited_l) or 'probe logs'}."
        )

    return {
        "root_cause": root_cause,
        "summary": summary,
        "cited_metric_ids": cited_m,
        "cited_log_ids": cited_l,
        "recommended_action": action,
        "confidence_score": 78,
        "is_fallback": True,
        "schema_valid": True,
    }


def _call_gemini_sync(bundle: dict[str, Any]) -> dict[str, Any]:
    """Call google-genai synchronously inside worker thread."""
    from google import genai
    from google.genai import types

    allowed = (
        settings.SDK_ALLOWED_ACTIONS
        if bundle["mode"] == "sdk"
        else settings.URL_ALLOWED_ACTIONS
    )
    system_instruction = (
        "You are SentinelAI, an autonomous SRE root-cause investigator. "
        "Analyze ONLY the PII-redacted metric windows (M-<n>) and log lines (L-<n>) provided. "
        "Never invent metric or log IDs: every item in cited_metric_ids MUST appear verbatim in valid_metric_ids, "
        "and every item in cited_log_ids MUST appear verbatim in valid_log_ids. "
        f"recommended_action MUST be strictly one of: {', '.join(allowed)}. "
        "Return strict JSON matching the schema."
    )

    prompt_payload = {
        "incident_key": bundle["incident_key"],
        "target_name": bundle["target_name"],
        "service": bundle["service"],
        "mode": bundle["mode"],
        "url": bundle["url"],
        "baseline_median_ms": bundle["baseline_median_ms"],
        "trigger_reason": bundle["trigger_reason"],
        "allowed_actions": list(allowed),
        "valid_metric_ids": bundle["valid_metric_ids"],
        "valid_log_ids": bundle["valid_log_ids"],
        "metrics": bundle["metrics"],
        "logs": bundle["logs"],
    }

    client = genai.Client(
        api_key=settings.GEMINI_API_KEY,
        http_options=types.HttpOptions(headers={"User-Agent": "aistudio-build"}),
    )
    response = client.models.generate_content(
        model=settings.LLM_MODEL,
        contents=json.dumps(prompt_payload, indent=2),
        config=types.GenerateContentConfig(
            system_instruction=system_instruction,
            response_mime_type="application/json",
            response_schema=StructuredInvestigationSchema,
        ),
    )

    raw_text = (response.text or "").strip()
    if not raw_text:
        raise ValueError("Gemini returned empty response text.")
    parsed = StructuredInvestigationSchema.model_validate_json(raw_text)
    return parsed.model_dump()


async def investigate_incident(db: Session, incident_id: int) -> AIRun:
    """Run PII-scrubbed evidence gathering + Gemini RCA with strict citation validation & fallback."""
    incident = db.get(Incident, incident_id)
    if not incident:
        raise ValueError(f"Incident {incident_id} not found")

    incident.status = "investigating"
    db.flush()

    bundle = build_evidence_bundle(db, incident)
    valid_m_set = set(bundle["valid_metric_ids"])
    valid_l_set = set(bundle["valid_log_ids"])

    started = time.perf_counter()
    is_fallback = False
    schema_valid = True
    raw_response_payload: dict[str, Any] = {}

    if not settings.GEMINI_API_KEY:
        is_fallback = True
        result = _build_fallback_diagnosis(bundle, "GEMINI_API_KEY not configured")
        raw_response_payload = result
    else:
        try:
            raw_ai = await asyncio.to_thread(_call_gemini_sync, bundle)
            raw_response_payload = raw_ai

            # Validate every cited ID strictly exists in our real evidence bundle
            cited_m = [mid for mid in raw_ai.get("cited_metric_ids", []) if mid in valid_m_set]
            cited_l = [lid for lid in raw_ai.get("cited_log_ids", []) if lid in valid_l_set]
            if not cited_m:
                cited_m = bundle["anomalous_metric_ids"][-3:] or bundle["valid_metric_ids"][-2:]
            if not cited_l and bundle["error_log_ids"]:
                cited_l = bundle["error_log_ids"][-3:]

            confidence = max(0, min(100, int(raw_ai.get("confidence_score", 75))))
            action = _normalize_allowed_action(
                bundle["mode"],
                str(raw_ai.get("recommended_action", "")),
                confidence_hint=confidence,
            )

            result = {
                "root_cause": str(raw_ai.get("root_cause", "")).strip(),
                "summary": str(raw_ai.get("summary", "")).strip(),
                "cited_metric_ids": cited_m,
                "cited_log_ids": cited_l,
                "recommended_action": action,
                "confidence_score": confidence,
            }
        except Exception as exc:  # noqa: BLE001 - safe offline/rate-limit fallback
            is_fallback = True
            result = _build_fallback_diagnosis(bundle, f"Gemini fallback: {type(exc).__name__}")
            raw_response_payload = {"fallback": True, "error": str(exc), **result}

    latency_ms = max(1, int((time.perf_counter() - started) * 1000))

    ai_run = AIRun(
        incident_id=incident.id,
        model=f"{settings.LLM_MODEL}{' (fallback)' if is_fallback else ''}",
        root_cause=result["root_cause"],
        summary=result["summary"],
        cited_metric_ids_json=json.dumps(result["cited_metric_ids"]),
        cited_log_ids_json=json.dumps(result["cited_log_ids"]),
        recommended_action=result["recommended_action"],
        confidence_score=result["confidence_score"],
        is_fallback=is_fallback,
        schema_valid=schema_valid,
        latency_ms=latency_ms,
        raw_response_json=json.dumps(raw_response_payload),
    )
    db.add(ai_run)

    incident.status = "awaiting_approval"
    db.add(
        TimelineEvent(
            incident_id=incident.id,
            stage="investigation",
            title="AI Root-Cause Diagnosis Ready",
            detail=(
                f"Action '{result['recommended_action']}' ({result['confidence_score']}% confidence) "
                f"citing {', '.join(result['cited_metric_ids'] + result['cited_log_ids']) or 'window metrics'}."
            ),
            status="completed",
        )
    )
    db.commit()
    db.refresh(ai_run)
    return ai_run
