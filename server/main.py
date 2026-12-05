"""FastAPI control plane for SentinelAI (SDK Mode + External URL Probe Mode)."""

from __future__ import annotations

import asyncio
import hmac
import ipaddress
import json
import socket
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Query, status
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session

from server.ai.investigator import investigate_incident, redact_secrets
from server.config import settings
from server.db import SessionLocal, get_db, init_db
from server.detector import process_metric_window
from server.models import (
    AIRun,
    CommandResultRequest,
    Incident,
    IncidentDecisionRequest,
    IngestLogsRequest,
    IngestMetricsRequest,
    LogEntry,
    MetricWindow,
    RemediationAction,
    Target,
    TargetCreateRequest,
)
from server.verifier import (
    approve_incident,
    record_command_result,
    reject_incident,
    run_active_url_reprobe,
)

STATIC_DIR = Path(__file__).resolve().parent / "static"
_PROBE_TASK: asyncio.Task | None = None


def _next_metric_id(db: Session) -> str:
    max_id = db.scalar(select(func.max(MetricWindow.id))) or 0
    return f"M-{int(max_id) + 1}"


def _next_log_id(db: Session) -> str:
    max_id = db.scalar(select(func.max(LogEntry.id))) or 0
    return f"L-{int(max_id) + 1}"


def _parse_iso_dt(raw: str | None) -> datetime:
    if not raw:
        return datetime.now(timezone.utc)
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return datetime.now(timezone.utc)


def _is_disallowed_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def _validate_public_http_url(raw_url: str) -> str:
    """Validate external probe URLs and block loopback, private, and metadata addresses."""
    parsed = urlparse(raw_url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="URL must be a valid http:// or https:// address.",
        )

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise HTTPException(status_code=400, detail="URL hostname is missing.")

    if (
        hostname == "localhost"
        or hostname == "metadata.google.internal"
        or hostname.endswith(".local")
        or hostname.endswith(".internal")
    ):
        raise HTTPException(
            status_code=400,
            detail="Loopback, local, and internal metadata hostnames are not permitted.",
        )

    try:
        ip_literal = ipaddress.ip_address(hostname)
        if _is_disallowed_ip(ip_literal):
            raise HTTPException(
                status_code=400,
                detail="Private, loopback, and link-local IP addresses are not permitted.",
            )
        return parsed.geturl()
    except ValueError:
        pass

    # Resolve DNS where available and reject private/loopback resolutions
    try:
        addr_info = socket.getaddrinfo(hostname, parsed.port or (443 if parsed.scheme == "https" else 80))
        for _fam, _type, _proto, _canon, sockaddr in addr_info:
            resolved_ip = ipaddress.ip_address(sockaddr[0])
            if _is_disallowed_ip(resolved_ip):
                raise HTTPException(
                    status_code=400,
                    detail="Target hostname resolves to a restricted private or loopback IP.",
                )
    except socket.gaierror:
        # Allow registration if running offline or DNS temporarily unreachable; probe will record DNS failure
        pass

    return parsed.geturl()


def _verify_sentinel_key(
    x_sentinel_key: str | None = Header(default=None, alias="X-Sentinel-Key"),
) -> str:
    configured = settings.SENTINEL_SDK_KEY.strip()
    provided = (x_sentinel_key or "").strip()
    if not provided:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing X-Sentinel-Key header.",
        )
    if configured and not hmac.compare_digest(provided, configured):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid X-Sentinel-Key header.",
        )
    return provided


def _verify_optional_agent_key(
    x_sentinel_key: str | None = Header(default=None, alias="X-Sentinel-Key"),
) -> None:
    configured = settings.SENTINEL_SDK_KEY.strip()
    if configured:
        provided = (x_sentinel_key or "").strip()
        if not provided or not hmac.compare_digest(provided, configured):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing or invalid X-Sentinel-Key header.",
            )


def _verify_operator_token(
    x_operator_token: str | None = Header(default=None, alias="X-Operator-Token"),
) -> str:
    provided = (x_operator_token or "").strip()
    if not provided:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing X-Operator-Token header.",
        )
    configured = settings.OPERATOR_TOKEN.strip()
    if configured and not hmac.compare_digest(provided, configured):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid X-Operator-Token header.",
        )
    return "operator" if configured else provided[:64]


def _resolve_incident(db: Session, incident_id_or_key: str) -> Incident | None:
    if incident_id_or_key.isdigit():
        inc = db.get(Incident, int(incident_id_or_key))
        if inc:
            return inc
    return db.scalar(select(Incident).where(Incident.incident_key == incident_id_or_key))


async def _probe_single_url_target(target_name: str, target_url: str) -> None:
    """Execute one 5s-timeout HTTP probe against a registered external URL target."""
    started = time.perf_counter()
    http_status: int | None = None
    error_detail: str | None = None
    health_ok = False

    try:
        async with httpx.AsyncClient(
            timeout=settings.PROBE_TIMEOUT_SEC,
            follow_redirects=False,
        ) as client:
            resp = await client.get(target_url)
            http_status = resp.status_code
            health_ok = 200 <= resp.status_code < 400
            if not health_ok:
                error_detail = f"HTTP {resp.status_code}"
    except httpx.TimeoutException:
        error_detail = f"Request timed out after {settings.PROBE_TIMEOUT_SEC:.0f}s"
    except httpx.HTTPError as exc:
        error_detail = f"{type(exc).__name__}: {str(exc)[:180]}"

    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)

    with SessionLocal() as db:
        target = db.scalar(select(Target).where(Target.name == target_name))
        if not target or target.mode != "url":
            return

        recent_latencies = list(
            db.scalars(
                select(MetricWindow.p95_ms)
                .where(MetricWindow.target_name == target.name)
                .order_by(desc(MetricWindow.id))
                .limit(11)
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
            timestamp=datetime.now(timezone.utc),
            window_sec=settings.PROBE_INTERVAL_SEC,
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

        active_inc = db.scalar(
            select(Incident)
            .where(
                Incident.target_name == target.name,
                Incident.status.notin_(["resolved", "rejected"]),
            )
            .order_by(desc(Incident.id))
            .limit(1)
        )

        if http_status is not None:
            raw_msg = f"GET {target_url} -> HTTP {http_status} in {elapsed_ms:.1f}ms"
            level = "INF" if health_ok else ("ERR" if http_status >= 500 else "WRN")
        else:
            raw_msg = f"GET {target_url} -> {error_detail} ({elapsed_ms:.1f}ms)"
            level = "ERR"

        scrubbed, rcount = redact_secrets(raw_msg)
        db.add(
            LogEntry(
                log_id=_next_log_id(db),
                target_name=target.name,
                service=target.service_name,
                component="http-probe",
                timestamp=datetime.now(timezone.utc),
                level=level,
                raw_message=raw_msg,
                redacted_message=scrubbed,
                redacted_count=rcount,
                incident_id=active_inc.id if active_inc else None,
            )
        )
        db.commit()
        db.refresh(metric)

        await process_metric_window(db, target, metric)


async def url_probe_loop() -> None:
    """Background asyncio loop polling all registered external URLs every 5 seconds."""
    while True:
        try:
            with SessionLocal() as db:
                url_targets = [
                    (t.name, t.url)
                    for t in db.scalars(select(Target).where(Target.mode == "url"))
                    if t.url
                ]
            if url_targets:
                await asyncio.gather(
                    *(_probe_single_url_target(name, url) for name, url in url_targets),
                    return_exceptions=True,
                )
        except Exception:
            pass
        await asyncio.sleep(settings.PROBE_INTERVAL_SEC)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    global _PROBE_TASK
    init_db()
    _PROBE_TASK = asyncio.create_task(url_probe_loop())
    try:
        yield
    finally:
        if _PROBE_TASK and not _PROBE_TASK.done():
            _PROBE_TASK.cancel()
            try:
                await _PROBE_TASK
            except asyncio.CancelledError:
                pass


app = FastAPI(
    title="SentinelAI Control Plane",
    description="Unified Autonomous Operations & Self-Healing Control Plane (SDK + External URL Probe Modes)",
    version="1.0.0",
    lifespan=lifespan,
)

if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


def _serialize_incident(inc: Incident) -> dict[str, Any]:
    latest_ai = inc.ai_runs[-1] if inc.ai_runs else None
    return {
        "id": inc.id,
        "incident_key": inc.incident_key,
        "target_name": inc.target_name,
        "service": inc.service,
        "component": inc.component,
        "mode": inc.mode,
        "status": inc.status,
        "severity": inc.severity,
        "trigger_reason": inc.trigger_reason,
        "opened_at": inc.opened_at.isoformat(),
        "resolved_at": inc.resolved_at.isoformat() if inc.resolved_at else None,
        "grouped_alerts": inc.grouped_alerts,
        "before_p95_ms": inc.before_p95_ms,
        "before_error_rate": inc.before_error_rate,
        "before_cpu_pct": inc.before_cpu_pct,
        "after_p95_ms": inc.after_p95_ms,
        "after_error_rate": inc.after_error_rate,
        "after_cpu_pct": inc.after_cpu_pct,
        "verification_healthy_streak": inc.verification_healthy_streak,
        "verification_target_streak": inc.verification_target_streak,
        "approved_by": inc.approved_by,
        "approved_at": inc.approved_at.isoformat() if inc.approved_at else None,
        "ai_diagnosis": (
            {
                "id": latest_ai.id,
                "model": latest_ai.model,
                "root_cause": latest_ai.root_cause,
                "summary": latest_ai.summary,
                "cited_metric_ids": json.loads(latest_ai.cited_metric_ids_json or "[]"),
                "cited_log_ids": json.loads(latest_ai.cited_log_ids_json or "[]"),
                "recommended_action": latest_ai.recommended_action,
                "confidence_score": latest_ai.confidence_score,
                "is_fallback": latest_ai.is_fallback,
                "latency_ms": latest_ai.latency_ms,
                "created_at": latest_ai.created_at.isoformat(),
            }
            if latest_ai
            else None
        ),
        "timeline": [
            {
                "id": ev.id,
                "stage": ev.stage,
                "title": ev.title,
                "detail": ev.detail,
                "status": ev.status,
                "created_at": ev.created_at.isoformat(),
            }
            for ev in sorted(inc.timeline_events, key=lambda x: x.id)
        ],
        "actions": [
            {
                "command_id": act.command_id,
                "action": act.action,
                "status": act.status,
                "approved_by": act.approved_by,
                "approved_at": act.approved_at.isoformat(),
                "completed_at": act.completed_at.isoformat() if act.completed_at else None,
                "output": act.output,
                "error": act.error,
            }
            for act in sorted(inc.actions, key=lambda x: x.id, reverse=True)
        ],
    }


def _serialize_target(db: Session, target: Target) -> dict[str, Any]:
    latest_metric = db.scalar(
        select(MetricWindow)
        .where(MetricWindow.target_name == target.name)
        .order_by(desc(MetricWindow.id))
        .limit(1)
    )
    active_inc = db.scalar(
        select(Incident)
        .where(
            Incident.target_name == target.name,
            Incident.status.notin_(["resolved", "rejected"]),
        )
        .order_by(desc(Incident.id))
        .limit(1)
    )
    try:
        baseline_samples = json.loads(target.baseline_samples_json or "[]")
    except json.JSONDecodeError:
        baseline_samples = []

    return {
        "id": target.id,
        "name": target.name,
        "url": target.url,
        "mode": target.mode,
        "service_name": target.service_name,
        "component": target.component,
        "status": target.status,
        "baseline_median_ms": target.baseline_median_ms,
        "baseline_samples_count": len(baseline_samples),
        "consecutive_anomalies": target.consecutive_anomalies,
        "last_checked_at": target.last_checked_at.isoformat() if target.last_checked_at else None,
        "last_http_status": target.last_http_status,
        "last_error": target.last_error,
        "active_incident_key": active_inc.incident_key if active_inc else None,
        "latest_metric": (
            {
                "metric_id": latest_metric.metric_id,
                "p50_ms": latest_metric.p50_ms,
                "p95_ms": latest_metric.p95_ms,
                "error_rate": latest_metric.error_rate,
                "cpu_pct": latest_metric.cpu_pct,
                "mem_pct": latest_metric.mem_pct,
                "health_ok": latest_metric.health_ok,
                "http_status": latest_metric.http_status,
                "top_process": json.loads(latest_metric.top_process_json)
                if latest_metric.top_process_json
                else None,
                "timestamp": latest_metric.timestamp.isoformat(),
            }
            if latest_metric
            else None
        ),
    }


# ============================================================================
# Static Dashboard & Health
# ============================================================================


@app.get("/", include_in_schema=False)
def serve_dashboard() -> FileResponse:
    index_path = STATIC_DIR / "index.html"
    if not index_path.exists():
        raise HTTPException(status_code=404, detail="Dashboard static files not found.")
    return FileResponse(str(index_path))


@app.get("/api/health")
def health_check() -> dict[str, Any]:
    return {
        "status": "ok",
        "service": "sentinelai",
        "llm_model": settings.LLM_MODEL,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


# ============================================================================
# Mode 1: SDK Ingestion & Agent Commands (CONTRACT.md)
# ============================================================================


@app.post("/api/ingest/metrics")
async def ingest_metrics(
    payload: IngestMetricsRequest,
    _key: str = Depends(_verify_sentinel_key),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    target_name = f"sdk:{payload.service}"
    target = db.scalar(select(Target).where(Target.name == target_name))
    if not target:
        target = Target(
            name=target_name,
            url=None,
            mode="sdk",
            service_name=payload.service,
            component=payload.component,
            status="healthy",
        )
        db.add(target)
        db.commit()
        db.refresh(target)

    inner = payload.metrics
    req_count = inner.req_count if inner else (payload.req_count if payload.req_count is not None else 1)
    error_count = inner.error_count if inner else (payload.error_count if payload.error_count is not None else 0)
    raw_err_rate = inner.error_rate if inner else payload.error_rate
    err_rate = (
        float(raw_err_rate)
        if raw_err_rate is not None
        else (float(error_count) / float(req_count) if req_count > 0 else 0.0)
    )
    p50_ms = float(inner.p50_ms if inner else (payload.p50_ms or 0.0))
    p95_ms = float(inner.p95_ms if inner else (payload.p95_ms or 0.0))
    cpu_pct = float(inner.cpu_pct if inner else (payload.cpu_pct or 0.0))
    mem_pct = float(inner.mem_pct if inner else (payload.mem_pct or 0.0))
    health_ok = bool(inner.health_ok if inner else (True if payload.health_ok is None else payload.health_ok))
    top_proc = inner.top_process if inner else payload.top_process
    processes = inner.processes if inner else payload.processes

    metric = MetricWindow(
        metric_id=_next_metric_id(db),
        target_name=target.name,
        service=payload.service,
        component=payload.component,
        mode="sdk",
        timestamp=_parse_iso_dt(payload.timestamp),
        window_sec=payload.window_sec,
        req_count=req_count,
        error_count=error_count,
        error_rate=err_rate,
        p50_ms=p50_ms,
        p95_ms=p95_ms,
        cpu_pct=cpu_pct,
        mem_pct=mem_pct,
        health_ok=health_ok,
        top_process_json=json.dumps(top_proc.model_dump()) if top_proc else None,
        processes_json=json.dumps(processes) if processes else None,
    )
    db.add(metric)
    db.flush()

    if payload.logs:
        active_inc = db.scalar(
            select(Incident)
            .where(
                Incident.target_name == target.name,
                Incident.status.notin_(["resolved", "rejected"]),
            )
            .order_by(desc(Incident.id))
            .limit(1)
        )
        for item in payload.logs:
            scrubbed, rcount = redact_secrets(item.message)
            db.add(
                LogEntry(
                    log_id=_next_log_id(db),
                    target_name=target.name,
                    service=payload.service,
                    component=payload.component,
                    timestamp=_parse_iso_dt(item.ts),
                    level=item.level.upper()[:16],
                    raw_message=item.message,
                    redacted_message=scrubbed,
                    redacted_count=rcount,
                    incident_id=active_inc.id if active_inc else None,
                )
            )

    db.commit()
    db.refresh(metric)

    outcome = await process_metric_window(db, target, metric)
    return {
        "ok": True,
        "metric_id": metric.metric_id,
        "target_name": target.name,
        **outcome,
    }


@app.post("/api/ingest/logs")
def ingest_logs(
    payload: IngestLogsRequest,
    _key: str = Depends(_verify_sentinel_key),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    target_name = f"sdk:{payload.service}"
    target = db.scalar(select(Target).where(Target.name == target_name))
    if not target:
        target = Target(
            name=target_name,
            url=None,
            mode="sdk",
            service_name=payload.service,
            component=payload.component,
            status="healthy",
        )
        db.add(target)
        db.commit()
        db.refresh(target)

    items = list(payload.logs or [])
    if payload.message:
        from server.models import RawLogItemPayload

        items.append(
            RawLogItemPayload(
                ts=payload.ts,
                level=payload.level or "INF",
                message=payload.message,
            )
        )

    active_inc = db.scalar(
        select(Incident)
        .where(
            Incident.target_name == target.name,
            Incident.status.notin_(["resolved", "rejected"]),
        )
        .order_by(desc(Incident.id))
        .limit(1)
    )

    created_ids: list[str] = []
    for item in items:
        log_id = _next_log_id(db)
        scrubbed, rcount = redact_secrets(item.message)
        db.add(
            LogEntry(
                log_id=log_id,
                target_name=target.name,
                service=payload.service,
                component=payload.component,
                timestamp=_parse_iso_dt(item.ts),
                level=item.level.upper()[:16],
                raw_message=item.message,
                redacted_message=scrubbed,
                redacted_count=rcount,
                incident_id=active_inc.id if active_inc else None,
            )
        )
        db.flush()
        created_ids.append(log_id)

    db.commit()
    return {"ok": True, "ingested": len(created_ids), "log_ids": created_ids}


@app.get("/api/agent/commands")
def poll_agent_commands(
    service: str = Query(..., min_length=1),
    component: str | None = Query(default=None),
    _auth: None = Depends(_verify_optional_agent_key),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    stmt = select(RemediationAction).where(
        RemediationAction.status == "queued",
        RemediationAction.service == service,
        RemediationAction.mode == "sdk",
    )
    if component:
        stmt = stmt.where(RemediationAction.component == component)

    queued = list(db.scalars(stmt.order_by(RemediationAction.id)))
    now = datetime.now(timezone.utc)
    commands_out: list[dict[str, Any]] = []
    for cmd in queued:
        cmd.status = "dispatched"
        cmd.dispatched_at = now
        try:
            params = json.loads(cmd.params_json or "{}")
        except json.JSONDecodeError:
            params = {}
        commands_out.append(
            {
                "id": cmd.command_id,
                "action": cmd.action,
                "params": params,
            }
        )
    if queued:
        db.commit()
    return {"commands": commands_out}


@app.post("/api/agent/commands/{cmd_id}/result")
def post_agent_command_result(
    cmd_id: str,
    payload: CommandResultRequest,
    _auth: None = Depends(_verify_optional_agent_key),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    command = db.scalar(
        select(RemediationAction).where(RemediationAction.command_id == cmd_id)
    )
    if not command:
        raise HTTPException(status_code=404, detail=f"Command {cmd_id} not found.")

    incident = record_command_result(
        db=db,
        command=command,
        status_str=payload.status,
        output=payload.output,
        error=payload.error,
    )
    return {
        "ok": True,
        "command_id": command.command_id,
        "command_status": command.status,
        "incident_key": incident.incident_key,
        "incident_status": incident.status,
    }


# ============================================================================
# Mode 2: External URL Probe Targets
# ============================================================================


@app.post("/api/targets", status_code=status.HTTP_201_CREATED)
async def register_target(
    payload: TargetCreateRequest,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    validated_url = _validate_public_http_url(payload.url)
    existing = db.scalar(select(Target).where(Target.name == payload.name))
    if existing:
        raise HTTPException(
            status_code=409,
            detail=f"Target '{payload.name}' already exists.",
        )

    target = Target(
        name=payload.name,
        url=validated_url,
        mode="url",
        service_name=payload.name,
        component="http-probe",
        status="unknown",
    )
    db.add(target)
    db.commit()
    db.refresh(target)

    # Kick off immediate probe so user sees real metrics without waiting 5s
    asyncio.create_task(_probe_single_url_target(target.name, validated_url))
    return _serialize_target(db, target)


@app.get("/api/targets")
def list_targets(db: Session = Depends(get_db)) -> dict[str, Any]:
    targets = list(db.scalars(select(Target).order_by(Target.id)))
    return {"targets": [_serialize_target(db, t) for t in targets]}


@app.delete("/api/targets/{name}")
def delete_target(name: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    target = db.scalar(select(Target).where(Target.name == name))
    if not target:
        raise HTTPException(status_code=404, detail=f"Target '{name}' not found.")
    db.delete(target)
    db.commit()
    return {"ok": True, "deleted": name}


# ============================================================================
# Incidents, Evidence & Dashboard APIs
# ============================================================================


@app.get("/api/incidents")
def list_incidents(db: Session = Depends(get_db)) -> dict[str, Any]:
    incidents = list(
        db.scalars(select(Incident).order_by(desc(Incident.id)).limit(30))
    )
    return {"incidents": [_serialize_incident(inc) for inc in incidents]}


@app.get("/api/incidents/{incident_id}")
def get_incident_detail(incident_id: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    inc = _resolve_incident(db, incident_id)
    if not inc:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found.")
    return _serialize_incident(inc)


@app.post("/api/incidents/{incident_id}/approve")
async def approve_incident_endpoint(
    incident_id: str,
    payload: IncidentDecisionRequest | None = None,
    operator_id: str = Depends(_verify_operator_token),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    inc = _resolve_incident(db, incident_id)
    if not inc:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found.")
    if inc.status in ("resolved", "rejected"):
        raise HTTPException(status_code=400, detail=f"Incident {inc.incident_key} is already {inc.status}.")

    action_row = approve_incident(
        db=db,
        incident=inc,
        operator_id=operator_id,
        requested_action=payload.action if payload else None,
        params=payload.params if payload else None,
    )

    if inc.mode == "url":
        asyncio.create_task(run_active_url_reprobe(inc.target_name, inc.id))

    db.refresh(inc)
    return {
        "ok": True,
        "command_id": action_row.command_id,
        "action": action_row.action,
        "incident": _serialize_incident(inc),
    }


@app.post("/api/incidents/{incident_id}/reject")
def reject_incident_endpoint(
    incident_id: str,
    payload: IncidentDecisionRequest | None = None,
    operator_id: str = Depends(_verify_operator_token),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    inc = _resolve_incident(db, incident_id)
    if not inc:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found.")
    updated = reject_incident(
        db=db,
        incident=inc,
        operator_id=operator_id,
        reason=payload.reason if payload else None,
    )
    return {"ok": True, "incident": _serialize_incident(updated)}


@app.post("/api/incidents/{incident_id}/investigate")
async def rerun_investigation(
    incident_id: str,
    _operator_id: str = Depends(_verify_operator_token),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    inc = _resolve_incident(db, incident_id)
    if not inc:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found.")
    await investigate_incident(db, inc.id)
    db.refresh(inc)
    return {"ok": True, "incident": _serialize_incident(inc)}


@app.get("/api/evidence/metric/{metric_id}")
def get_metric_evidence(metric_id: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    row = db.scalar(select(MetricWindow).where(MetricWindow.metric_id == metric_id))
    if not row:
        raise HTTPException(status_code=404, detail=f"Metric {metric_id} not found.")
    return {
        "type": "metric",
        "id": row.metric_id,
        "target_name": row.target_name,
        "service": row.service,
        "mode": row.mode,
        "timestamp": row.timestamp.isoformat(),
        "p50_ms": row.p50_ms,
        "p95_ms": row.p95_ms,
        "error_rate": row.error_rate,
        "cpu_pct": row.cpu_pct,
        "mem_pct": row.mem_pct,
        "health_ok": row.health_ok,
        "http_status": row.http_status,
        "is_anomalous": row.is_anomalous,
        "anomaly_reasons": json.loads(row.anomaly_reasons_json or "[]"),
        "top_process": json.loads(row.top_process_json) if row.top_process_json else None,
    }


@app.get("/api/evidence/log/{log_id}")
def get_log_evidence(log_id: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    row = db.scalar(select(LogEntry).where(LogEntry.log_id == log_id))
    if not row:
        raise HTTPException(status_code=404, detail=f"Log {log_id} not found.")
    return {
        "type": "log",
        "id": row.log_id,
        "target_name": row.target_name,
        "service": row.service,
        "component": row.component,
        "timestamp": row.timestamp.isoformat(),
        "level": row.level,
        "message": row.redacted_message,
        "redacted_count": row.redacted_count,
    }


@app.get("/api/metrics")
def get_metrics_series(
    target: str | None = Query(default=None),
    limit: int = Query(default=40, ge=1, le=200),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    stmt = select(MetricWindow)
    if target:
        stmt = stmt.where(MetricWindow.target_name == target)
    rows = list(db.scalars(stmt.order_by(desc(MetricWindow.id)).limit(limit)))
    rows.reverse()
    return {
        "metrics": [
            {
                "metric_id": r.metric_id,
                "target_name": r.target_name,
                "timestamp": r.timestamp.isoformat(),
                "p50_ms": r.p50_ms,
                "p95_ms": r.p95_ms,
                "error_rate": r.error_rate,
                "cpu_pct": r.cpu_pct,
                "health_ok": r.health_ok,
                "http_status": r.http_status,
                "is_anomalous": r.is_anomalous,
            }
            for r in rows
        ]
    }


@app.get("/api/dashboard")
def get_dashboard_snapshot(
    target: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    targets = list(db.scalars(select(Target).order_by(Target.id)))
    serialized_targets = [_serialize_target(db, t) for t in targets]

    selected_name = target or (targets[0].name if targets else None)
    series_rows: list[MetricWindow] = []
    if selected_name:
        series_rows = list(
            db.scalars(
                select(MetricWindow)
                .where(MetricWindow.target_name == selected_name)
                .order_by(desc(MetricWindow.id))
                .limit(40)
            )
        )
        series_rows.reverse()

    incidents = list(db.scalars(select(Incident).order_by(desc(Incident.id)).limit(20)))
    logs = list(db.scalars(select(LogEntry).order_by(desc(LogEntry.id)).limit(25)))

    return {
        "server_time": datetime.now(timezone.utc).isoformat(),
        "llm_model": settings.LLM_MODEL,
        "selected_target": selected_name,
        "targets": serialized_targets,
        "series": [
            {
                "metric_id": r.metric_id,
                "timestamp": r.timestamp.isoformat(),
                "p50_ms": r.p50_ms,
                "p95_ms": r.p95_ms,
                "error_rate": r.error_rate,
                "cpu_pct": r.cpu_pct,
                "health_ok": r.health_ok,
                "http_status": r.http_status,
                "is_anomalous": r.is_anomalous,
            }
            for r in series_rows
        ],
        "incidents": [_serialize_incident(inc) for inc in incidents],
        "recent_logs": [
            {
                "log_id": lg.log_id,
                "target_name": lg.target_name,
                "level": lg.level,
                "message": lg.redacted_message,
                "redacted_count": lg.redacted_count,
                "timestamp": lg.timestamp.isoformat(),
            }
            for lg in logs
        ],
    }
