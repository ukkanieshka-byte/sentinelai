"""SQLAlchemy ORM models and Pydantic request/response schemas."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator
from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from server.db import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


# ============================================================================
# SQLAlchemy ORM Tables
# ============================================================================


class Target(Base):
    __tablename__ = "targets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(128), unique=True, index=True, nullable=False)
    url: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    mode: Mapped[str] = mapped_column(String(16), nullable=False, default="url")  # "sdk" | "url"
    service_name: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    component: Mapped[str] = mapped_column(String(128), nullable=False, default="default")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="unknown")
    baseline_median_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    baseline_samples_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    consecutive_anomalies: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class MetricWindow(Base):
    __tablename__ = "metrics"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    metric_id: Mapped[str] = mapped_column(String(32), unique=True, index=True, nullable=False)
    target_name: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    service: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    component: Mapped[str] = mapped_column(String(128), nullable=False, default="default")
    mode: Mapped[str] = mapped_column(String(16), nullable=False, default="sdk")
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True, nullable=False)
    window_sec: Mapped[int] = mapped_column(Integer, nullable=False, default=5)
    req_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    error_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    error_rate: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    p50_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    p95_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    cpu_pct: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    mem_pct: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    health_ok: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    top_process_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    processes_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_anomalous: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    anomaly_reasons_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")


class LogEntry(Base):
    __tablename__ = "logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    log_id: Mapped[str] = mapped_column(String(32), unique=True, index=True, nullable=False)
    target_name: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    service: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    component: Mapped[str] = mapped_column(String(128), nullable=False, default="default")
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True, nullable=False)
    level: Mapped[str] = mapped_column(String(16), nullable=False, default="INF")
    raw_message: Mapped[str] = mapped_column(Text, nullable=False)
    redacted_message: Mapped[str] = mapped_column(Text, nullable=False)
    redacted_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    incident_id: Mapped[int | None] = mapped_column(ForeignKey("incidents.id"), nullable=True, index=True)


class Incident(Base):
    __tablename__ = "incidents"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_key: Mapped[str] = mapped_column(String(32), unique=True, index=True, nullable=False)
    target_name: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    service: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    component: Mapped[str] = mapped_column(String(128), nullable=False, default="default")
    mode: Mapped[str] = mapped_column(String(16), nullable=False, default="sdk")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="open", index=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="critical")
    trigger_reason: Mapped[str] = mapped_column(Text, nullable=False)
    opened_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    cooldown_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    grouped_alerts: Mapped[int] = mapped_column(Integer, nullable=False, default=1)

    before_p95_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    before_error_rate: Mapped[float | None] = mapped_column(Float, nullable=True)
    before_cpu_pct: Mapped[float | None] = mapped_column(Float, nullable=True)
    after_p95_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    after_error_rate: Mapped[float | None] = mapped_column(Float, nullable=True)
    after_cpu_pct: Mapped[float | None] = mapped_column(Float, nullable=True)

    verification_healthy_streak: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    verification_target_streak: Mapped[int] = mapped_column(Integer, nullable=False, default=3)
    approved_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    alerts: Mapped[list[Alert]] = relationship("Alert", back_populates="incident", cascade="all, delete-orphan")
    actions: Mapped[list[RemediationAction]] = relationship("RemediationAction", back_populates="incident", cascade="all, delete-orphan")
    ai_runs: Mapped[list[AIRun]] = relationship("AIRun", back_populates="incident", cascade="all, delete-orphan")
    timeline_events: Mapped[list[TimelineEvent]] = relationship("TimelineEvent", back_populates="incident", cascade="all, delete-orphan")


class Alert(Base):
    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[int | None] = mapped_column(ForeignKey("incidents.id"), nullable=True, index=True)
    target_name: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    service: Mapped[str] = mapped_column(String(128), nullable=False)
    metric_id: Mapped[str] = mapped_column(String(32), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    incident: Mapped[Incident | None] = relationship("Incident", back_populates="alerts")


class RemediationAction(Base):
    __tablename__ = "actions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    command_id: Mapped[str] = mapped_column(String(32), unique=True, index=True, nullable=False)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id"), nullable=False, index=True)
    target_name: Mapped[str] = mapped_column(String(128), nullable=False)
    service: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    component: Mapped[str] = mapped_column(String(128), nullable=False, default="default")
    mode: Mapped[str] = mapped_column(String(16), nullable=False, default="sdk")
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    params_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="queued", index=True)
    approved_by: Mapped[str] = mapped_column(String(128), nullable=False, default="operator")
    approved_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    dispatched_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    output: Mapped[str | None] = mapped_column(Text, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)

    incident: Mapped[Incident] = relationship("Incident", back_populates="actions")


class AIRun(Base):
    __tablename__ = "ai_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id"), nullable=False, index=True)
    model: Mapped[str] = mapped_column(String(128), nullable=False)
    root_cause: Mapped[str] = mapped_column(Text, nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    cited_metric_ids_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    cited_log_ids_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    recommended_action: Mapped[str] = mapped_column(String(64), nullable=False)
    confidence_score: Mapped[int] = mapped_column(Integer, nullable=False, default=75)
    is_fallback: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    schema_valid: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    latency_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    raw_response_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    incident: Mapped[Incident] = relationship("Incident", back_populates="ai_runs")


class TimelineEvent(Base):
    __tablename__ = "timeline"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id"), nullable=False, index=True)
    stage: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(256), nullable=False)
    detail: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="completed")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    incident: Mapped[Incident] = relationship("Incident", back_populates="timeline_events")


# ============================================================================
# Pydantic Schemas
# ============================================================================


class TopProcessPayload(BaseModel):
    name: str = "worker"
    pid: int = 0
    cpu_pct: float = 0.0


class MetricInnerPayload(BaseModel):
    req_count: int = Field(default=1, ge=0)
    error_count: int = Field(default=0, ge=0)
    error_rate: float | None = Field(default=None, ge=0.0, le=1.0)
    p50_ms: float = Field(default=0.0, ge=0.0)
    p95_ms: float = Field(default=0.0, ge=0.0)
    cpu_pct: float = Field(default=0.0, ge=0.0)
    mem_pct: float = Field(default=0.0, ge=0.0)
    health_ok: bool = True
    top_process: TopProcessPayload | None = None
    processes: list[dict[str, Any]] | None = None


class RawLogItemPayload(BaseModel):
    ts: str | None = None
    level: str = "INF"
    message: str


class IngestMetricsRequest(BaseModel):
    service: str = Field(..., min_length=1, max_length=128)
    component: str = Field(default="default", max_length=128)
    timestamp: str | None = None
    window_sec: int = Field(default=5, ge=1, le=3600)
    metrics: MetricInnerPayload | None = None
    # Also support flat CONTRACT.md payloads if metrics fields are top-level
    req_count: int | None = Field(default=None, ge=0)
    error_count: int | None = Field(default=None, ge=0)
    error_rate: float | None = Field(default=None, ge=0.0, le=1.0)
    p50_ms: float | None = Field(default=None, ge=0.0)
    p95_ms: float | None = Field(default=None, ge=0.0)
    cpu_pct: float | None = Field(default=None, ge=0.0)
    mem_pct: float | None = Field(default=None, ge=0.0)
    health_ok: bool | None = None
    top_process: TopProcessPayload | None = None
    processes: list[dict[str, Any]] | None = None
    logs: list[RawLogItemPayload] | None = None


class IngestLogsRequest(BaseModel):
    service: str = Field(..., min_length=1, max_length=128)
    component: str = Field(default="default", max_length=128)
    logs: list[RawLogItemPayload] | None = None
    # Single log convenience fallback
    ts: str | None = None
    level: str | None = None
    message: str | None = None


class TargetCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    url: str = Field(..., min_length=8, max_length=1024)

    @field_validator("name")
    @classmethod
    def clean_name(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned:
            raise ValueError("Target name cannot be empty.")
        return cleaned

    @field_validator("url")
    @classmethod
    def clean_url(cls, v: str) -> str:
        cleaned = v.strip()
        if not (cleaned.startswith("http://") or cleaned.startswith("https://")):
            raise ValueError("URL must start with http:// or https://")
        return cleaned


class CommandResultRequest(BaseModel):
    id: str | None = None
    status: str = "ok"
    output: str = ""
    error: str | None = None


class IncidentDecisionRequest(BaseModel):
    action: str | None = None
    reason: str | None = None
    params: dict[str, Any] = Field(default_factory=dict)


class StructuredInvestigationSchema(BaseModel):
    root_cause: str
    summary: str
    cited_metric_ids: list[str]
    cited_log_ids: list[str]
    recommended_action: Literal[
        "restart_worker",
        "recycle_db_pool",
        "clear_cache",
        "scale_workers",
        "drain_connections",
        "verify_and_monitor",
        "escalate_to_human",
    ]
    confidence_score: int = Field(ge=0, le=100)
