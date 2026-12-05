"""Adaptive baseline learner and statistical anomaly detector."""

from __future__ import annotations

import asyncio
import json
import statistics
from datetime import datetime, timezone

from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session

from server.ai.investigator import investigate_incident
from server.config import settings
from server.db import SessionLocal
from server.models import (
    Alert,
    Incident,
    LogEntry,
    MetricWindow,
    Target,
    TimelineEvent,
)
from server.verifier import evaluate_verification_window


def _next_incident_key(db: Session) -> str:
    max_id = db.scalar(select(func.max(Incident.id))) or 0
    return f"INC-{4091 + int(max_id) + 1}"


def evaluate_metric_anomalies(metric: MetricWindow, baseline_median_ms: float | None) -> list[str]:
    """Check a single metric window against baseline latency and hard health thresholds."""
    reasons: list[str] = []
    baseline = baseline_median_ms or 0.0
    latency_threshold = max(2.5 * baseline, 350.0)

    if metric.p95_ms > latency_threshold:
        reasons.append(
            f"p95_ms {metric.p95_ms:.1f}ms > {latency_threshold:.1f}ms (baseline={baseline:.1f}ms)"
        )
    if metric.error_rate > 0.05:
        reasons.append(f"error_rate {metric.error_rate * 100:.1f}% > 5.0%")
    if metric.cpu_pct > 85.0:
        reasons.append(f"cpu_pct {metric.cpu_pct:.1f}% > 85.0%")
    if not metric.health_ok:
        status_note = f" (HTTP {metric.http_status})" if metric.http_status else ""
        reasons.append(f"health_ok == False{status_note}")
    return reasons


def update_baseline_if_healthy(target: Target, metric: MetricWindow, is_anomalous: bool) -> None:
    """Learn baseline median latency over the first 12 healthy windows per service/URL."""
    if is_anomalous:
        return

    try:
        samples: list[float] = json.loads(target.baseline_samples_json or "[]")
    except json.JSONDecodeError:
        samples = []

    if len(samples) < settings.BASELINE_WINDOW_COUNT:
        samples.append(round(float(metric.p95_ms), 2))
        target.baseline_samples_json = json.dumps(samples)
        target.baseline_median_ms = round(float(statistics.median(samples)), 2)


async def _run_investigation_bg(incident_id: int) -> None:
    with SessionLocal() as db:
        await investigate_incident(db, incident_id)


async def process_metric_window(
    db: Session,
    target: Target,
    metric: MetricWindow,
    run_inline_investigation: bool = False,
) -> dict:
    """Run unified detection, baseline learning, incident opening, and verification."""
    reasons = evaluate_metric_anomalies(metric, target.baseline_median_ms)
    is_anomalous = len(reasons) > 0
    metric.is_anomalous = is_anomalous
    metric.anomaly_reasons_json = json.dumps(reasons)

    update_baseline_if_healthy(target, metric, is_anomalous)

    now = datetime.now(timezone.utc)
    target.last_checked_at = now
    if metric.http_status is not None:
        target.last_http_status = metric.http_status

    if is_anomalous:
        target.consecutive_anomalies += 1
        target.last_error = "; ".join(reasons)
        target.status = "critical" if target.consecutive_anomalies >= settings.CONSECUTIVE_ANOMALY_THRESHOLD else "degraded"
    else:
        target.consecutive_anomalies = 0
        target.last_error = None
        target.status = "healthy"

    # Find active incident for this target
    active_incident = db.scalar(
        select(Incident)
        .where(
            Incident.target_name == target.name,
            Incident.status.notin_(["resolved", "rejected"]),
        )
        .order_by(desc(Incident.id))
        .limit(1)
    )

    # 1. If an active incident is in 'verifying', advance or reset its 3-window streak
    if active_incident and active_incident.status == "verifying":
        db.commit()
        resolved = evaluate_verification_window(db, active_incident, metric)
        return {
            "is_anomalous": is_anomalous,
            "reasons": reasons,
            "incident_id": active_incident.incident_key,
            "resolved": resolved,
        }

    # 2. If another active incident is open (e.g. awaiting_approval / approved), group alert
    if active_incident:
        if is_anomalous:
            active_incident.grouped_alerts += 1
            db.add(
                Alert(
                    incident_id=active_incident.id,
                    target_name=target.name,
                    service=target.service_name,
                    metric_id=metric.metric_id,
                    reason="; ".join(reasons),
                )
            )
        db.commit()
        return {
            "is_anomalous": is_anomalous,
            "reasons": reasons,
            "incident_id": active_incident.incident_key,
            "incident_opened": False,
        }

    # 3. No active incident: check 3-consecutive-window trigger + 120s cooldown
    incident_opened = False
    opened_key: str | None = None

    if is_anomalous and target.consecutive_anomalies >= settings.CONSECUTIVE_ANOMALY_THRESHOLD:
        last_closed = db.scalar(
            select(Incident)
            .where(Incident.target_name == target.name)
            .order_by(desc(Incident.id))
            .limit(1)
        )
        in_cooldown = False
        if last_closed and last_closed.cooldown_until:
            cooldown_dt = (
                last_closed.cooldown_until.replace(tzinfo=timezone.utc)
                if last_closed.cooldown_until.tzinfo is None
                else last_closed.cooldown_until
            )
            if cooldown_dt > now:
                in_cooldown = True

        if not in_cooldown:
            incident_key = _next_incident_key(db)
            new_incident = Incident(
                incident_key=incident_key,
                target_name=target.name,
                service=target.service_name,
                component=metric.component,
                mode=target.mode,
                status="open",
                severity="critical",
                trigger_reason="; ".join(reasons),
                opened_at=now,
                before_p95_ms=metric.p95_ms,
                before_error_rate=metric.error_rate,
                before_cpu_pct=metric.cpu_pct,
                verification_target_streak=settings.VERIFICATION_HEALTHY_STREAK,
            )
            db.add(new_incident)
            db.flush()

            db.add(
                Alert(
                    incident_id=new_incident.id,
                    target_name=target.name,
                    service=target.service_name,
                    metric_id=metric.metric_id,
                    reason="; ".join(reasons),
                )
            )
            db.add(
                TimelineEvent(
                    incident_id=new_incident.id,
                    stage="detected",
                    title=f"Incident Opened ({settings.CONSECUTIVE_ANOMALY_THRESHOLD} Consecutive Anomalies)",
                    detail=f"{metric.metric_id}: {'; '.join(reasons)}",
                    status="completed",
                )
            )

            # Attach recent unlinked logs from this target
            recent_logs = list(
                db.scalars(
                    select(LogEntry)
                    .where(
                        LogEntry.target_name == target.name,
                        LogEntry.incident_id.is_(None),
                    )
                    .order_by(desc(LogEntry.id))
                    .limit(10)
                )
            )
            for log_row in recent_logs:
                log_row.incident_id = new_incident.id

            db.commit()
            db.refresh(new_incident)
            incident_opened = True
            opened_key = incident_key

            if run_inline_investigation:
                await investigate_incident(db, new_incident.id)
            else:
                asyncio.create_task(_run_investigation_bg(new_incident.id))
            return {
                "is_anomalous": True,
                "reasons": reasons,
                "incident_opened": True,
                "incident_id": opened_key,
            }
        else:
            db.add(
                Alert(
                    incident_id=None,
                    target_name=target.name,
                    service=target.service_name,
                    metric_id=metric.metric_id,
                    reason=f"[Cooldown Active] {'; '.join(reasons)}",
                )
            )
    elif is_anomalous:
        db.add(
            Alert(
                incident_id=None,
                target_name=target.name,
                service=target.service_name,
                metric_id=metric.metric_id,
                reason=f"[Streak {target.consecutive_anomalies}/{settings.CONSECUTIVE_ANOMALY_THRESHOLD}] {'; '.join(reasons)}",
            )
        )

    db.commit()
    return {
        "is_anomalous": is_anomalous,
        "reasons": reasons,
        "incident_opened": incident_opened,
        "incident_id": opened_key,
    }
