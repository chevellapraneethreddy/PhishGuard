"""Application configuration for PhishGuard."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DATASETS_DIR = PROJECT_ROOT / "datasets"
RAW_DATASETS_DIR = DATASETS_DIR / "raw"
PROCESSED_DATASETS_DIR = DATASETS_DIR / "processed"
MODELS_DIR = PROJECT_ROOT / "models"


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    """Immutable runtime settings loaded from environment with safe defaults."""

    app_name: str = "PhishGuard API"
    app_version: str = "0.4.0"
    database_url: str = os.getenv(
        "PHISHGUARD_DATABASE_URL",
        f"sqlite:///{(PROJECT_ROOT / 'phishguard.db').as_posix()}",
    )
    model_path: Path = Path(
        os.getenv("PHISHGUARD_MODEL_PATH", str(MODELS_DIR / "phishing_rf_v1.joblib"))
    )
    model_config_path: Path = Path(
        os.getenv("PHISHGUARD_MODEL_CONFIG_PATH", str(MODELS_DIR / "model_config.json"))
    )
    phishing_threshold: float = float(os.getenv("PHISHGUARD_PHISHING_THRESHOLD", "0.70"))
    suspicious_threshold: float = float(os.getenv("PHISHGUARD_SUSPICIOUS_THRESHOLD", "0.40"))
    cache_ttl_seconds: int = int(os.getenv("PHISHGUARD_CACHE_TTL_SECONDS", "300"))
    cache_max_size: int = int(os.getenv("PHISHGUARD_CACHE_MAX_SIZE", "2048"))
    api_key: str | None = os.getenv("PHISHGUARD_API_KEY") or None
    admin_api_key: str | None = os.getenv("PHISHGUARD_ADMIN_API_KEY") or None
    auth_enabled: bool = _env_bool(
        "PHISHGUARD_AUTH_ENABLED",
        bool(os.getenv("PHISHGUARD_API_KEY") or os.getenv("PHISHGUARD_ADMIN_API_KEY")),
    )
    rate_limit_enabled: bool = _env_bool("PHISHGUARD_RATE_LIMIT_ENABLED", True)
    rate_limit_requests: int = int(os.getenv("PHISHGUARD_RATE_LIMIT_REQUESTS", "60"))
    rate_limit_window_seconds: int = int(os.getenv("PHISHGUARD_RATE_LIMIT_WINDOW_SECONDS", "60"))
    cors_origins: tuple[str, ...] = tuple(
        origin.strip()
        for origin in os.getenv(
            "PHISHGUARD_CORS_ORIGINS",
            "http://localhost:8081,http://127.0.0.1:8081,http://localhost:5173,http://127.0.0.1:5173,http://localhost:4173,http://127.0.0.1:4173,http://localhost:3000,http://127.0.0.1:3000",
        ).split(",")
        if origin.strip()
    )
    trusted_proxies: tuple[str, ...] = tuple(
        proxy.strip()
        for proxy in os.getenv("PHISHGUARD_TRUSTED_PROXIES", "").split(",")
        if proxy.strip()
    )
    log_level: str = os.getenv("PHISHGUARD_LOG_LEVEL", "INFO")


def get_settings() -> Settings:
    """Return current runtime settings."""
    return Settings()
