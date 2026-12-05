"""Configuration helpers for SentinelAI Python Control Plane."""

from __future__ import annotations

import os
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
ROOT_DIR = BASE_DIR.parent

load_dotenv(ROOT_DIR / ".env")
load_dotenv(BASE_DIR / ".env")


class Settings:
    """Server configuration sourced strictly from environment variables."""

    DATABASE_URL: str = os.getenv("DATABASE_URL") or "sqlite:///./sentinelai.db"
    GEMINI_API_KEY: str = os.getenv("GEMINI_API_KEY", "")
    LLM_MODEL: str = os.getenv("LLM_MODEL") or "gemini-4-hydrogen"
    SENTINEL_SDK_KEY: str = os.getenv("SENTINEL_SDK_KEY", "")
    OPERATOR_TOKEN: str = os.getenv("OPERATOR_TOKEN", "")

    PROBE_INTERVAL_SEC: int = int(os.getenv("PROBE_INTERVAL_SEC", "5"))
    PROBE_TIMEOUT_SEC: float = float(os.getenv("PROBE_TIMEOUT_SEC", "5.0"))
    BASELINE_WINDOW_COUNT: int = 12
    CONSECUTIVE_ANOMALY_THRESHOLD: int = 3
    INCIDENT_COOLDOWN_SEC: int = 120
    VERIFICATION_HEALTHY_STREAK: int = 3

    SDK_ALLOWED_ACTIONS: tuple[str, ...] = (
        "restart_worker",
        "recycle_db_pool",
        "clear_cache",
        "scale_workers",
        "drain_connections",
    )
    URL_ALLOWED_ACTIONS: tuple[str, ...] = (
        "verify_and_monitor",
        "escalate_to_human",
    )


settings = Settings()
