"""Day 2 tests for database-backed allow/block lists, precedence, and scan caching."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select, text

from backend.app.cache import URLScanCache
from backend.app.config import MODELS_DIR, Settings
from backend.app.database.db import create_db_engine, create_session_factory, init_db
from backend.app.database.models import ScanRecord
from backend.app.main import create_app


class _FakeClock:
    """Deterministic monotonic clock helper for testing TTL cache expiration."""

    def __init__(self, initial: float = 1000.0) -> None:
        self.now = initial

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def test_list_crud_validation_and_duplicates(api_client: TestClient) -> None:
    """Allow/block list endpoints support add, filter, duplicate 409, 422, and delete."""
    # Invalid domain -> 422
    bad = api_client.post(
        "/api/v1/lists",
        json={"list_type": "block", "entry_type": "domain", "value": "notadomain"},
    )
    assert bad.status_code == 422

    # Add domain block entry (normalized to lowercase)
    created = api_client.post(
        "/api/v1/lists",
        json={
            "list_type": "block",
            "entry_type": "domain",
            "value": "Bad-Phish.Example.COM",
            "reason": "Reported campaign",
        },
    )
    assert created.status_code == 201
    entry = created.json()
    assert entry["pattern"] == "bad-phish.example.com"
    entry_id = entry["id"]

    # Duplicate -> 409
    dup = api_client.post(
        "/api/v1/lists",
        json={
            "list_type": "block",
            "entry_type": "domain",
            "value": "bad-phish.example.com",
        },
    )
    assert dup.status_code == 409

    # View filtered entries
    listed = api_client.get("/api/v1/lists", params={"list_type": "block"})
    assert listed.status_code == 200
    assert listed.json()["total"] == 1

    # Delete entry
    deleted = api_client.delete(f"/api/v1/lists/{entry_id}")
    assert deleted.status_code == 200
    assert deleted.json()["deleted"] is True

    # Delete non-existent -> 404
    missing = api_client.delete(f"/api/v1/lists/{entry_id}")
    assert missing.status_code == 404


def test_allow_and_block_list_decisions_and_conflict_precedence(
    api_client: TestClient,
    temp_db_url: str,
) -> None:
    """Blocked URLs/domains return phishing; allow-listed entries are never blocked."""
    # Block a domain
    r_blk = api_client.post(
        "/api/v1/lists",
        json={
            "list_type": "block",
            "entry_type": "domain",
            "value": "evil-campaign.example.com",
            "reason": "Known phishing domain",
        },
    )
    assert r_blk.status_code == 201

    # Subdomain under blocked domain receives phishing verdict
    sub_check = api_client.post(
        "/api/v1/check",
        json={"url": "https://login.evil-campaign.example.com/"},
    )
    assert sub_check.status_code == 200
    sub_body = sub_check.json()
    assert sub_body["verdict"] == "phishing"
    assert sub_body["risk_score"] == 1.0
    assert sub_body["decision_source"] == "block_list"
    assert any("[Block List]" in r for r in sub_body["reasons"])

    # Allow-list an exact URL under the blocked domain (conflict!)
    r_allow_url = api_client.post(
        "/api/v1/lists",
        json={
            "list_type": "allow",
            "entry_type": "url",
            "value": "https://login.evil-campaign.example.com/status",
            "reason": "Verified status endpoint",
        },
    )
    assert r_allow_url.status_code == 201

    # Conflicting allow URL must NEVER be blocked
    conflict_check = api_client.post(
        "/api/v1/check",
        json={"url": "https://login.evil-campaign.example.com/status"},
    )
    assert conflict_check.status_code == 200
    c_body = conflict_check.json()
    assert c_body["verdict"] == "legitimate"
    assert c_body["risk_score"] == 0.0
    assert c_body["decision_source"] == "allow_list"
    assert any("overrode conflicting block rule" in r for r in c_body["reasons"])

    # Other URLs on the blocked domain remain blocked
    still_blocked = api_client.post(
        "/api/v1/check",
        json={"url": "https://login.evil-campaign.example.com/steal"},
    )
    assert still_blocked.status_code == 200
    assert still_blocked.json()["verdict"] == "phishing"

    # Also test domain-level allow vs domain-level block conflict (e.g. paypal.com)
    api_client.post(
        "/api/v1/lists",
        json={"list_type": "block", "entry_type": "domain", "value": "paypal.com"},
    )
    api_client.post(
        "/api/v1/lists",
        json={
            "list_type": "allow",
            "entry_type": "domain",
            "value": "paypal.com",
            "reason": "Trusted official payment provider",
        },
    )
    paypal_check = api_client.post(
        "/api/v1/check",
        json={"url": "https://www.paypal.com/signin"},
    )
    assert paypal_check.status_code == 200
    assert paypal_check.json()["verdict"] == "legitimate"
    assert paypal_check.json()["risk_score"] == 0.0
    assert paypal_check.json()["decision_source"] == "allow_list"

    # Verify list-based decisions were recorded in scan_history
    engine = create_db_engine(temp_db_url)
    sf = create_session_factory(engine)
    with sf() as db:
        sources = list(db.scalars(select(ScanRecord.decision_source).order_by(ScanRecord.id)).all())
    engine.dispose()
    assert sources == ["block_list", "allow_list", "block_list", "allow_list"]


def test_caching_ttl_expiration_and_list_invalidation(tmp_path: Path) -> None:
    """Repeated scans hit cache, respect TTL expiration, and invalidate on list updates."""
    clock = _FakeClock(initial=100.0)
    cache = URLScanCache(ttl_seconds=60, max_size=100, clock=clock)
    settings = Settings(
        database_url=f"sqlite:///{(tmp_path / 'cache_test.db').as_posix()}",
        model_path=MODELS_DIR / "phishing_rf_v1.joblib",
        model_config_path=MODELS_DIR / "model_config.json",
    )
    app = create_app(settings=settings, cache=cache)

    with TestClient(app) as client:
        # Spy on predict_normalized calls to prove cache avoids repeated ML inference.
        original_predict = app.state.predictor.predict_normalized
        call_count = 0

        def _counting_predict(norm, raw_url=None):
            nonlocal call_count
            call_count += 1
            return original_predict(norm, raw_url=raw_url)

        app.state.predictor.predict_normalized = _counting_predict

        # 1st check -> cache miss
        r1 = client.post(
            "/api/v1/check",
            json={"url": "https://docs.python.org/3/library/urllib.parse.html"},
        )
        assert r1.status_code == 200
        b1 = r1.json()
        assert b1["cached"] is False
        assert call_count == 1

        # 2nd check with uppercase host/default port -> same normalized URL -> cache hit!
        r2 = client.post(
            "/api/v1/check",
            json={"url": "HTTPS://DOCS.PYTHON.ORG:443/3/library/urllib.parse.html"},
        )
        assert r2.status_code == 200
        b2 = r2.json()
        assert b2["cached"] is True
        assert b2["verdict"] == b1["verdict"]
        assert b2["risk_score"] == b1["risk_score"]
        assert b2["model_version"] == b1["model_version"]
        assert b2["reasons"] == b1["reasons"]
        assert call_count == 1

        # Advance fake clock past 60s TTL -> cache expires -> ML runs again
        clock.advance(61.0)
        r3 = client.post(
            "/api/v1/check",
            json={"url": "https://docs.python.org/3/library/urllib.parse.html"},
        )
        assert r3.status_code == 200
        assert r3.json()["cached"] is False
        assert call_count == 2

        # Populate cache again, plus an unrelated URL
        client.post("/api/v1/check", json={"url": "https://github.com/"})
        assert call_count == 3
        assert cache.stats()["size"] == 2

        # Adding a domain block rule for python.org invalidates docs.python.org but not github.com
        blk = client.post(
            "/api/v1/lists",
            json={"list_type": "block", "entry_type": "domain", "value": "python.org"},
        )
        assert blk.status_code == 201
        entry_id = blk.json()["id"]
        assert cache.stats()["size"] == 1

        # Unrelated github.com remains cached
        gh = client.post("/api/v1/check", json={"url": "https://github.com/"})
        assert gh.json()["cached"] is True
        assert call_count == 3

        # docs.python.org now returns block_list phishing verdict
        blocked_docs = client.post(
            "/api/v1/check",
            json={"url": "https://docs.python.org/3/library/urllib.parse.html"},
        )
        assert blocked_docs.json()["verdict"] == "phishing"
        assert blocked_docs.json()["decision_source"] == "block_list"

        # Removing the block entry invalidates cache and restores ML verdict
        deleted = client.delete(f"/api/v1/lists/{entry_id}")
        assert deleted.status_code == 200
        restored = client.post(
            "/api/v1/check",
            json={"url": "https://docs.python.org/3/library/urllib.parse.html"},
        )
        assert restored.json()["verdict"] == "legitimate"
        assert restored.json()["cached"] is False
        assert call_count == 4


def test_day1_sqlite_schema_migration_compatibility(tmp_path: Path) -> None:
    """init_db safely migrates an existing Day 1 scan_history table without Day 2 columns."""
    db_file = tmp_path / "legacy_day1.db"
    legacy_url = f"sqlite:///{db_file.as_posix()}"
    raw_engine = create_engine(legacy_url)
    with raw_engine.begin() as conn:
        conn.execute(
            text(
                """
                CREATE TABLE scan_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    input_url VARCHAR(2048) NOT NULL,
                    normalized_url VARCHAR(2048) NOT NULL,
                    hostname VARCHAR(255) NOT NULL,
                    verdict VARCHAR(32) NOT NULL,
                    risk_score FLOAT NOT NULL,
                    model_version VARCHAR(64) NOT NULL,
                    reasons_json TEXT NOT NULL,
                    features_json TEXT NOT NULL,
                    created_at DATETIME NOT NULL
                )
                """
            )
        )
    raw_engine.dispose()

    engine = create_db_engine(legacy_url)
    init_db(engine)
    with engine.connect() as conn:
        cols = {row[1] for row in conn.execute(text("PRAGMA table_info(scan_history)")).fetchall()}
        tables = {
            row[0]
            for row in conn.execute(
                text("SELECT name FROM sqlite_master WHERE type='table'")
            ).fetchall()
        }
    engine.dispose()

    assert {"decision_source", "cached"}.issubset(cols)
    assert "url_list_entries" in tables
