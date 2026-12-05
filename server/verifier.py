"""Human approval gate and closed-loop post-remediation verifier."""

from __future__ import annotations

import asyncio
import json
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

import httpx
from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session

from server.config import settings
from server.db import SessionLocal
from server.models import (
    Incident,
    LogEntry,
    MetricWindow,
    RemediationAction,
    Target,
    TimelineEvent,
)


def _next_command_id(db: Session) -> str:
    max_id = db.scalar(select(func.max(RemediationAction.id))) or 0
    return f"cmd-{100 + int(max_id) + 1}"


def _next_metric_id(db: Session) -> str:
    max_id = db.scalar(select(func.max(MetricWindow.id))) or 0
    return f"M-{int(max_id) + 1}"


def _next_log_id(db: Session) -> str:
    max_id = db.scalar(select(func.max(LogEntry.id))) or 0
    return f"L-{int(max_id) + 1}"


def _validate_action_for_mode(mode: str, requested_action: str | None, fallback_action: str) -> str:
    candidate = (requested_action or fallback_action or "").strip().lower().replace("-", "_")
    allowed = (
        settings.SDK_ALLOWED_ACTIONS if mode == "sdk" else settings.URL_ALLOWED_ACTIONS
    )
    if candidate in allowed:
        return candidate
    if fallback_action in allowed:
        return fallback_action
    return allowed[0]


def approve_incident(
    db: Session,
    incident: Incident,
    operator_id: str,
    requested_action: str | None = None,
    params: dict | None = None,
) -> RemediationAction:
    """Record human approval, queue SDK command or trigger active URL verification."""
    latest_ai = incident.ai_runs[-1] if incident.ai_runs else None
    default_action = (
        latest_ai.recommended_action
        if latest_ai
        else ("restart_worker" if incident.mode == "sdk" else "verify_and_monitor")
    )
    chosen_action = _validate_action_for_mode(incident.mode, requested_action, default_action)

    now = datetime.now(timezone.utc)
    cmd_id = _next_command_id(db)
    action_row = RemediationAction(
        command_id=cmd_id,
        incident_id=incident.id,
        target_name=incident.target_name,
        service=incident.service,
        component=incident.component,
        mode=incident.mode,
        action=chosen_action,
        params_json=json.dumps(params or {}),
        status="queued" if incident.mode == "sdk" else "succeeded",
        approved_by=operator_id,
        approved_at=now,
        dispatched_at=None if incident.mode == "sdk" else now,
        completed_at=None if incident.mode == "sdk" else now,
        output=(
            None
            if incident.mode == "sdk"
            else f"Operator approved '{chosen_action}'; starting active external URL re-probing."
        ),
    )
    db.add(action_row)

    incident.approved_by = operator_id
    incident.approved_at = now
    incident.verification_healthy_streak = 0

    if incident.mode == "sdk":
        incident.status = "approved"
        detail = f"Queued {cmd_id} ({chosen_action}) for SDK poll GET /api/agent/commands?service={incident.service}."
    else:
        incident.status = "verifying"
        detail = f"Approved {cmd_id} ({chosen_action}); running active external URL verification ({incident.verification_target_streak} healthy windows required)."

    db.add(
        TimelineEvent(
            incident_id=incident.id,
            stage="approval",
            title=f"Operator Approved ({chosen_action})",
            detail=detail,
            status="completed",
        )
    )
    db.commit()
    db.refresh(action_row)
    return action_row


def reject_incident(
    db: Session,
    incident: Incident,
    operator_id: str,
    reason: str | None = None,
) -> Incident:
    """Reject automated remediation and escalate to human on-call."""
    now = datetime.now(timezone.utc)
    cmd_id = _next_command_id(db)
    db.add(
        RemediationAction(
            command_id=cmd_id,
            incident_id=incident.id,
            target_name=incident.target_name,
            service=incident.service,
            component=incident.component,
            mode=incident.mode,
            action="escalate_to_human",
            params_json=json.dumps({"reason": reason or "Rejected by operator"}),
            status="rejected",
            approved_by=operator_id,
            approved_at=now,
            completed_at=now,
            output=reason or "Operator rejected automated action; escalated to human on-call.",
        )
    )

    incident.status = "rejected"
    incident.resolved_at = now
    incident.cooldown_until = now + timedelta(seconds=settings.INCIDENT_COOLDOWN_SEC)
    db.add(
        TimelineEvent(
            incident_id=incident.id,
            stage="rejected",
            title="Remediation Rejected / Escalated",
            detail=reason or f"Rejected by {operator_id}; escalated to human on-call.",
            status="failed",
        )
    )
    db.commit()
    db.refresh(incident)
    return incident


def record_command_result(
    db: Session,
    command: RemediationAction,
    status_str: str,
    output: str,
    error: str | None,
) -> Incident:
    """Handle SDK POST /api/agent/commands/{id}/result and enter 3-window verification."""
    now = datetime.now(timezone.utc)
    succeeded = not error and status_str.strip().lower() in ("ok", "success", "succeeded")
    command.status = "succeeded" if succeeded else "failed"
    command.completed_at = now
    command.output = output or ("Command executed cleanly" if succeeded else None)
    command.error = error

    incident = db.get(Incident, command.incident_id)
    assert incident is not None

    if succeeded:
        incident.status = "verifying"
        incident.verification_healthy_streak = 0
        db.add(
            TimelineEvent(
                incident_id=incident.id,
                stage="verification",
                title=f"SDK Executed {command.action}",
                detail=(
                    f"{command.command_id} output: {command.output}. "
                    f"Verifying recovery across {incident.verification_target_streak} consecutive healthy windows."
                ),
                status="active",
            )
        )
    else:
        incident.status = "awaiting_approval"
        db.add(
            TimelineEvent(
                incident_id=incident.id,
                stage="execution_failed",
                title=f"SDK Execution Failed ({command.action})",
                detail=error or "Unknown SDK execution failure.",
                status="failed",
            )
        )

    db.commit()
    db.refresh(incident)
    return incident


def evaluate_verification_window(
    db: Session,
    incident: Incident,
    metric: MetricWindow,
) -> bool:
    """Check if an incident in 'verifying' reaches 3 consecutive healthy windows."""
    if incident.status != "verifying":
        return False

    if not metric.is_anomalous:
        incident.verification_healthy_streak += 1
        streak = incident.verification_healthy_streak
        target_streak = incident.verification_target_streak

        if streak >= target_streak:
            now = datetime.now(timezone.utc)
            incident.status = "resolved"
            incident.resolved_at = now
            incident.cooldown_until = now + timedelta(seconds=settings.INCIDENT_COOLDOWN_SEC)
            incident.after_p95_ms = metric.p95_ms
            incident.after_error_rate = metric.error_rate
            incident.after_cpu_pct = metric.cpu_pct

            target = db.scalar(select(Target).where(Target.name == incident.target_name))
            if target:
                target.status = "healthy"
                target.consecutive_anomalies = 0

            db.add(
                TimelineEvent(
                    incident_id=incident.id,
                    stage="resolved",
                    title="Incident Verified & Resolved",
                    detail=(
                        f"Passed {streak}/{target_streak} consecutive healthy windows "
                        f"(p95={metric.p95_ms:.1f}ms, err_rate={metric.error_rate * 100:.1f}%, "
                        f"cpu={metric.cpu_pct:.1f}%)."
                    ),
                    status="completed",
                )
            )
            db.commit()
            return True

        db.add(
            TimelineEvent(
                incident_id=incident.id,
                stage="verification_progress",
                title=f"Healthy Window {streak}/{target_streak}",
                detail=f"{metric.metric_id}: p95={metric.p95_ms:.1f}ms, health_ok={metric.health_ok}",
                status="active",
            )
        )
        db.commit()
        return False

    # Unhealthy window resets streak
    if incident.verification_healthy_streak > 0:
        incident.verification_healthy_streak = 0
        db.add(
            TimelineEvent(
                incident_id=incident.id,
                stage="verification_reset",
                title="Verification Streak Reset",
                detail=f"{metric.metric_id} remained anomalous (p95={metric.p95_ms:.1f}ms, health_ok={metric.health_ok}).",
                status="active",
            )
        )
        db.commit()
    return False


async def run_active_url_reprobe(target_name: str, incident_id: int) -> None:
    """Run immediate active HTTP re-probes for an approved external URL incident."""
    from server.detector import process_metric_window
    from server.ai.investigator import redact_secrets

    for attempt in range(3):
        await asyncio.sleep(1.5 if attempt == 0 else 2.0)
        with SessionLocal() as db:
            incident = db.get(Incident, incident_id)
            target = db.scalar(select(Target).where(Target.name == target_name))
            if not incident or not target or not target.url or incident.status != "verifying":
                return

            parsed = urlparse(target.url)
            if parsed.scheme not in ("http", "https"):
                return

            started = time.perf_counter()
            http_status: int | None = None
            err_msg: str | None = None
            health_ok = False
            try:
                async with httpx.AsyncClient(
                    timeout=settings.PROBE_TIMEOUT_SEC,
                    follow_redirects=False,
                ) as client:
                    resp = await client.get(target.url)
                    http_status = resp.status_code
                    health_ok = 200 <= resp.status_code < 400
                    if not health_ok:
                        err_msg = f"HTTP {resp.status_code}"
            except httpx.TimeoutException:
                err_msg = f"Timeout after {settings.PROBE_TIMEOUT_SEC}s"
            except httpx.HTTPError as exc:
                err_msg = f"Connection/SSL error: {type(exc).__name__}"

            elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
            recent_latencies = list(
                db.scalars(
                    select(MetricWindow.p95_ms)
                    .where(MetricWindow.target_name == target.name)
                    .order_by(desc(MetricWindow.id))
                    .limit(10)
                )
            )
            samples = sorted([*recent_latencies, elapsed_ms])
            p50 = samples[len(samples) // 2]
            p95 = samples[min(len(samples) - 1, int(len(samples) * 0.95))]

            metric = MetricWindow(
                metric_id=_next_metric_id(db),
                target_name=target.name,
                service=target.service_name,
                component="http-probe",
                mode="url",
                window_sec=2,
                req_count=1,
                error_count=0 if health_ok else 1,
                error_rate=0.0 if health_ok else 1.0,
                p50_ms=p50,
                p95_ms=p95,
                cpu_pct=0.0,
                mem_pct=0.0,
                health_ok=health_ok,
                http_status=http_status,
            )
            db.add(metric)
            db.flush()

            msg = (
                f"Active re-probe {target.url} -> HTTP {http_status} in {elapsed_ms:.1f}ms"
                if http_status is not None
                else f"Active re-probe {target.url} failed: {err_msg} ({elapsed_ms:.1f}ms)"
            )
            scrubbed, rcount = redact_secrets(msg)
            db.add(
                LogEntry(
                    log_id=_next_log_id(db),
                    target_name=target.name,
                    service=target.service_name,
                    component="http-probe",
                    level="INF" if health_ok else "ERR",
                    raw_message=msg,
                    redacted_message=scrubbed,
                    redacted_count=rcount,
                    incident_id=incident.id,
                )
            )
            db.commit()
            db.refresh(metric)

            await process_metric_window(db, target, metric)
