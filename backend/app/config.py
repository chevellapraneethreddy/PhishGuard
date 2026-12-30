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


@dataclass(frozen=True)
class Settings:
    """Immutable runtime settings loaded from environment with safe defaults."""

    app_name: str = "PhishGuard API"
    app_version: str = "0.3.0"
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
    cors_origins: tuple[str, ...] = tuple(
        origin.strip()
        for origin in os.getenv(
            "PHISHGUARD_CORS_ORIGINS",
            "http://localhost:5173,http://127.0.0.1:5173,http://localhost:4173,http://127.0.0.1:4173",
        ).split(",")
        if origin.strip()
    )
    log_level: str = os.getenv("PHISHGUARD_LOG_LEVEL", "INFO")


def get_settings() -> Settings:
    """Return current runtime settings."""
    return Settings()
