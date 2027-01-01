"""Application configuration for PhishGuard."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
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


def _env_optional_float(name: str) -> float | None:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return None
    return float(raw.strip())


def _is_render_runtime() -> bool:
    return _env_bool("RENDER", False) or bool(os.getenv("RENDER_SERVICE_ID", "").strip())


def _default_database_url() -> str:
    explicit = os.getenv("PHISHGUARD_DATABASE_URL")
    if explicit and explicit.strip():
        return explicit.strip()
    if _is_render_runtime():
        return "sqlite:////tmp/phishguard.db"
    return f"sqlite:///{(PROJECT_ROOT / 'phishguard.db').as_posix()}"


def _default_model_path() -> Path:
    return Path(os.getenv("PHISHGUARD_MODEL_PATH", str(MODELS_DIR / "phishing_rf_v1.joblib")))


def _default_model_config_path() -> Path:
    return Path(os.getenv("PHISHGUARD_MODEL_CONFIG_PATH", str(MODELS_DIR / "model_config.json")))


def _default_auth_enabled() -> bool:
    return _env_bool(
        "PHISHGUARD_AUTH_ENABLED",
        bool(os.getenv("PHISHGUARD_API_KEY") or os.getenv("PHISHGUARD_ADMIN_API_KEY")),
    )


def _default_cors_origins() -> tuple[str, ...]:
    raw = os.getenv("PHISHGUARD_CORS_ORIGINS")
    if raw is not None:
        return tuple(origin.strip() for origin in raw.split(",") if origin.strip())
    if _is_render_runtime():
        # Fail closed on Render until PHISHGUARD_CORS_ORIGINS is explicitly set to the dashboard URL.
        return ()
    default_local = (
        "http://localhost:8081,http://127.0.0.1:8081,"
        "http://localhost:5173,http://127.0.0.1:5173,"
        "http://localhost:4173,http://127.0.0.1:4173,"
        "http://localhost:3000,http://127.0.0.1:3000"
    )
    return tuple(origin.strip() for origin in default_local.split(",") if origin.strip())


def _default_trusted_proxies() -> tuple[str, ...]:
    return tuple(
        proxy.strip()
        for proxy in os.getenv("PHISHGUARD_TRUSTED_PROXIES", "").split(",")
        if proxy.strip()
    )


def _default_extension_origin_regex() -> str:
    ext_id = os.getenv("PHISHGUARD_EXTENSION_ID", "").strip()
    if ext_id:
        return rf"^chrome-extension://{re.escape(ext_id)}$"
    return r"^chrome-extension://[a-z0-9-]+$"


@dataclass(frozen=True)
class Settings:
    """Immutable runtime settings loaded from environment with safe defaults."""

    app_name: str = "PhishGuard API"
    app_version: str = "0.4.0"
    database_url: str = field(default_factory=_default_database_url)
    model_path: Path = field(default_factory=_default_model_path)
    model_config_path: Path = field(default_factory=_default_model_config_path)
    phishing_threshold: float | None = field(
        default_factory=lambda: _env_optional_float("PHISHGUARD_PHISHING_THRESHOLD")
    )
    suspicious_threshold: float | None = field(
        default_factory=lambda: _env_optional_float("PHISHGUARD_SUSPICIOUS_THRESHOLD")
    )
    cache_ttl_seconds: int = field(
        default_factory=lambda: int(os.getenv("PHISHGUARD_CACHE_TTL_SECONDS", "300"))
    )
    cache_max_size: int = field(
        default_factory=lambda: int(os.getenv("PHISHGUARD_CACHE_MAX_SIZE", "2048"))
    )
    api_key: str | None = field(
        default_factory=lambda: os.getenv("PHISHGUARD_API_KEY") or None
    )
    admin_api_key: str | None = field(
        default_factory=lambda: os.getenv("PHISHGUARD_ADMIN_API_KEY") or None
    )
    auth_enabled: bool = field(default_factory=_default_auth_enabled)
    rate_limit_enabled: bool = field(
        default_factory=lambda: _env_bool("PHISHGUARD_RATE_LIMIT_ENABLED", True)
    )
    rate_limit_requests: int = field(
        default_factory=lambda: int(os.getenv("PHISHGUARD_RATE_LIMIT_REQUESTS", "60"))
    )
    rate_limit_window_seconds: int = field(
        default_factory=lambda: int(os.getenv("PHISHGUARD_RATE_LIMIT_WINDOW_SECONDS", "60"))
    )
    cors_origins: tuple[str, ...] = field(default_factory=_default_cors_origins)
    trusted_proxies: tuple[str, ...] = field(default_factory=_default_trusted_proxies)
    extension_origin_regex: str = field(default_factory=_default_extension_origin_regex)
    log_level: str = field(default_factory=lambda: os.getenv("PHISHGUARD_LOG_LEVEL", "INFO"))


def get_settings() -> Settings:
    """Return current runtime settings."""
    return Settings()
