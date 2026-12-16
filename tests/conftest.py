"""Shared pytest fixtures for PhishGuard Day 1 tests."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.app.config import MODELS_DIR, Settings
from backend.app.main import create_app


@pytest.fixture()
def temp_db_url(tmp_path: Path) -> str:
    """Provide an isolated SQLite database URL for each test."""
    db_file = tmp_path / "test_phishguard.db"
    return f"sqlite:///{db_file.as_posix()}"


@pytest.fixture()
def api_client(temp_db_url: str) -> TestClient:
    """Create a FastAPI TestClient backed by an isolated SQLite DB and trained model."""
    settings = Settings(
        database_url=temp_db_url,
        model_path=MODELS_DIR / "phishing_rf_v1.joblib",
        model_config_path=MODELS_DIR / "model_config.json",
    )
    app = create_app(settings=settings)
    with TestClient(app) as client:
        yield client
