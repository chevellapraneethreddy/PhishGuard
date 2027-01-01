"""Tests for SQLite database schema initialization and persistence."""

from __future__ import annotations

import json

from sqlalchemy import select

from backend.app.database.db import (
    check_db_health,
    create_db_engine,
    create_session_factory,
    init_db,
)
from backend.app.database.models import ScanRecord


def test_sqlite_persistence_roundtrip(temp_db_url: str) -> None:
    """ScanRecord rows can be inserted, committed, and queried back accurately."""
    engine = create_db_engine(temp_db_url)
    init_db(engine)
    assert check_db_health(engine) is True

    session_factory = create_session_factory(engine)
    with session_factory() as db:
        record = ScanRecord(
            input_url="http://verify-paypal-login.xyz/signin",
            normalized_url="http://verify-paypal-login.xyz/signin",
            hostname="verify-paypal-login.xyz",
            verdict="phishing",
            risk_score=0.94,
            model_version="rf-baseline-v1.0.0",
            reasons_json=json.dumps(["Uses unencrypted HTTP rather than HTTPS."]),
            features_json=json.dumps({"url_length": 39.0}),
        )
        db.add(record)
        db.commit()
        db.refresh(record)
        saved_id = record.id

    with session_factory() as db:
        fetched = db.scalar(select(ScanRecord).where(ScanRecord.id == saved_id))
        assert fetched is not None
        assert fetched.hostname == "verify-paypal-login.xyz"
        assert fetched.verdict == "phishing"
        assert fetched.risk_score == 0.94
        assert json.loads(fetched.reasons_json) == ["Uses unencrypted HTTP rather than HTTPS."]

    engine.dispose()


def test_sqlite_engine_creates_missing_parent_directory(tmp_path) -> None:
    """File-backed SQLite URLs create missing parent directories automatically."""
    nested_db = tmp_path / "nested" / "dir" / "phishguard.db"
    assert not nested_db.parent.exists()
    engine = create_db_engine(f"sqlite:///{nested_db.as_posix()}")
    init_db(engine)
    assert nested_db.exists()
    assert check_db_health(engine) is True
    engine.dispose()
