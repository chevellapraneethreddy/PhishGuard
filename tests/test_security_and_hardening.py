"""Day 4 tests for API-key authentication, rate limiting, readiness, and persistence."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from backend.app.config import MODELS_DIR, Settings
from backend.app.main import create_app

SCAN_KEY = "test-scan-key-unit"
ADMIN_KEY = "test-admin-key-unit"


def _auth_client(
    db_url: str,
    *,
    auth_enabled: bool = True,
    api_key: str | None = SCAN_KEY,
    admin_api_key: str | None = ADMIN_KEY,
    rate_limit_enabled: bool = False,
    rate_limit_requests: int = 60,
    model_path: Path | None = None,
) -> TestClient:
    settings = Settings(
        database_url=db_url,
        model_path=model_path or (MODELS_DIR / "phishing_rf_v1.joblib"),
        model_config_path=MODELS_DIR / "model_config.json",
        auth_enabled=auth_enabled,
        api_key=api_key,
        admin_api_key=admin_api_key,
        rate_limit_enabled=rate_limit_enabled,
        rate_limit_requests=rate_limit_requests,
        rate_limit_window_seconds=60,
    )
    app = create_app(settings=settings)
    return TestClient(app)


def test_health_and_readiness_public_and_degraded_modes(
    temp_db_url: str, tmp_path: Path
) -> None:
    """/health and /ready remain public; /ready returns 503 when model is missing."""
    with _auth_client(temp_db_url) as client:
        h = client.get("/health")
        assert h.status_code == 200
        assert h.json()["status"] == "ok"
        assert h.json()["auth_enabled"] is True

        r = client.get("/ready")
        assert r.status_code == 200
        assert r.json()["status"] == "ok"
        assert "x-request-id" in r.headers

    missing_model = tmp_path / "does_not_exist.joblib"
    with _auth_client(temp_db_url, model_path=missing_model) as degraded_client:
        h_deg = degraded_client.get("/health")
        assert h_deg.status_code == 200
        assert h_deg.json()["status"] == "degraded"

        r_deg = degraded_client.get("/ready")
        assert r_deg.status_code == 503
        assert r_deg.json()["status"] == "not_ready"


def test_api_key_authentication_and_admin_authorization(temp_db_url: str) -> None:
    """Scan endpoints require scan/admin key; admin endpoints reject scan-only key with 403."""
    with _auth_client(temp_db_url) as client:
        # Missing key -> 401
        assert (
            client.post("/api/v1/check", json={"url": "https://github.com/"}).status_code
            == 401
        )
        assert client.get("/api/v1/stats/overview").status_code == 401

        # Invalid key -> 401
        assert (
            client.post(
                "/api/v1/check",
                json={"url": "https://github.com/"},
                headers={"X-API-Key": "wrong-key"},
            ).status_code
            == 401
        )

        # Scan key works on /api/v1/check and /api/v1/reports (POST)
        scan_ok = client.post(
            "/api/v1/check",
            json={"url": "https://github.com/"},
            headers={"X-API-Key": SCAN_KEY},
        )
        assert scan_ok.status_code == 200

        bearer_ok = client.post(
            "/api/v1/reports",
            json={"url": "https://github.com/", "reason": "Confirmed official site"},
            headers={"Authorization": f"Bearer {SCAN_KEY}"},
        )
        assert bearer_ok.status_code == 201
        report_id = bearer_ok.json()["id"]

        # Scan key rejected on all admin endpoints -> 403 Forbidden
        admin_requests = [
            ("GET", "/api/v1/stats/overview", None),
            ("GET", "/api/v1/scans", None),
            ("GET", "/api/v1/stats/top-flagged-domains", None),
            ("GET", "/api/v1/lists", None),
            (
                "POST",
                "/api/v1/lists",
                {"list_type": "allow", "entry_type": "domain", "value": "github.com"},
            ),
            ("GET", "/api/v1/reports", None),
            ("PATCH", f"/api/v1/reports/{report_id}", {"status": "reviewed"}),
            ("GET", "/api/v1/model/info", None),
        ]
        for method, path, body in admin_requests:
            resp = client.request(
                method, path, json=body, headers={"X-API-Key": SCAN_KEY}
            )
            assert resp.status_code == 403, f"Expected 403 on {method} {path}, got {resp.status_code}"

        # Admin key succeeds on both admin and scan endpoints
        assert (
            client.get(
                "/api/v1/stats/overview", headers={"X-API-Key": ADMIN_KEY}
            ).status_code
            == 200
        )
        assert (
            client.get(
                "/api/v1/model/info", headers={"X-API-Key": ADMIN_KEY}
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/api/v1/lists",
                json={"list_type": "allow", "entry_type": "domain", "value": "github.com"},
                headers={"X-API-Key": ADMIN_KEY},
            ).status_code
            == 201
        )


def test_fail_closed_when_auth_enabled_without_keys(temp_db_url: str) -> None:
    """If auth_enabled=True and keys are absent, protected endpoints fail closed with 503."""
    with _auth_client(temp_db_url, api_key=None, admin_api_key=None) as client:
        assert (
            client.post(
                "/api/v1/check",
                json={"url": "https://github.com/"},
                headers={"X-API-Key": "anything"},
            ).status_code
            == 503
        )
        assert (
            client.get(
                "/api/v1/stats/overview", headers={"X-API-Key": "anything"}
            ).status_code
            == 503
        )


def test_rate_limiting_returns_429_and_exempts_health(temp_db_url: str) -> None:
    """Configured rate limit blocks excess API requests with 429 + Retry-After."""
    with _auth_client(
        temp_db_url, rate_limit_enabled=True, rate_limit_requests=3
    ) as client:
        headers = {"X-API-Key": SCAN_KEY}
        for _ in range(3):
            ok = client.post(
                "/api/v1/check", json={"url": "https://github.com/"}, headers=headers
            )
            assert ok.status_code == 200

        blocked = client.post(
            "/api/v1/check", json={"url": "https://github.com/"}, headers=headers
        )
        assert blocked.status_code == 429
        assert int(blocked.headers["Retry-After"]) >= 1

        # Public health/ready endpoints remain accessible under rate limit
        assert client.get("/health").status_code == 200
        assert client.get("/ready").status_code == 200


def test_database_persistence_across_app_restarts(temp_db_url: str) -> None:
    """Scans, list rules, and FP reports persist across app shutdown and restart."""
    headers = {"X-API-Key": ADMIN_KEY}
    with _auth_client(temp_db_url) as client_one:
        client_one.post(
            "/api/v1/check",
            json={"url": "http://paypa1-secure.example.com/login"},
            headers=headers,
        )
        client_one.post(
            "/api/v1/lists",
            json={"list_type": "allow", "entry_type": "domain", "value": "python.org"},
            headers=headers,
        )
        client_one.post(
            "/api/v1/reports",
            json={"url": "https://www.python.org/", "reason": "Official site"},
            headers=headers,
        )

    # New FastAPI instance pointing at the same SQLite database
    with _auth_client(temp_db_url) as client_two:
        ov = client_two.get("/api/v1/stats/overview", headers=headers).json()
        assert ov["total_scans"] == 1
        assert ov["phishing_count"] == 1
        assert ov["allow_list_count"] == 1
        assert ov["pending_reports_count"] == 1

        scans = client_two.get("/api/v1/scans", headers=headers).json()
        assert scans["items"][0]["hostname"] == "paypa1-secure.example.com"


def test_spoofed_x_forwarded_for_ignored_from_untrusted_client(temp_db_url: str) -> None:
    """Direct clients cannot bypass rate limits by forging X-Forwarded-For."""
    from types import SimpleNamespace
    from backend.app.security import get_client_ip

    fake_req = SimpleNamespace(
        client=SimpleNamespace(host="198.51.100.77"),
        headers={"X-Forwarded-For": "203.0.113.1"},
        app=SimpleNamespace(state=SimpleNamespace(settings=Settings(trusted_proxies=()))),
    )
    assert get_client_ip(fake_req) == "198.51.100.77"  # type: ignore[arg-type]

    with _auth_client(
        temp_db_url, rate_limit_enabled=True, rate_limit_requests=2
    ) as client:
        for i in range(2):
            resp = client.post(
                "/api/v1/check",
                json={"url": "https://github.com/"},
                headers={"X-API-Key": SCAN_KEY, "X-Forwarded-For": f"198.51.100.{i + 10}"},
            )
            assert resp.status_code == 200

        blocked = client.post(
            "/api/v1/check",
            json={"url": "https://github.com/"},
            headers={"X-API-Key": SCAN_KEY, "X-Forwarded-For": "198.51.100.99"},
        )
        assert blocked.status_code == 429


def test_trusted_proxy_resolves_rightmost_untrusted_client_ip() -> None:
    """Trusted proxies resolve rightmost non-proxy X-Forwarded-For IP, ignoring caller left spoofs."""
    from types import SimpleNamespace
    from backend.app.security import get_client_ip

    proxy_settings = Settings(trusted_proxies=("172.19.0.0/16", "10.0.0.2"))

    # Attacker forged leftmost 1.2.3.4; proxy 172.19.0.3 saw real peer 203.0.113.9 behind 10.0.0.2
    req = SimpleNamespace(
        client=SimpleNamespace(host="172.19.0.3"),
        headers={"X-Forwarded-For": "1.2.3.4, 203.0.113.9, 10.0.0.2"},
        app=SimpleNamespace(state=SimpleNamespace(settings=proxy_settings)),
    )
    assert get_client_ip(req) == "203.0.113.9"  # type: ignore[arg-type]

    # Docker host gateway (e.g. 172.18.0.1) outside configured proxy CIDR is NOT trusted
    untrusted_req = SimpleNamespace(
        client=SimpleNamespace(host="172.18.0.1"),
        headers={"X-Forwarded-For": "203.0.113.9"},
        app=SimpleNamespace(state=SimpleNamespace(settings=proxy_settings)),
    )
    assert get_client_ip(untrusted_req) == "172.18.0.1"  # type: ignore[arg-type]

    # Invalid header values fall back cleanly to peer host
    bad_header_req = SimpleNamespace(
        client=SimpleNamespace(host="172.19.0.3"),
        headers={"X-Forwarded-For": "not-an-ip, 10.0.0.2"},
        app=SimpleNamespace(state=SimpleNamespace(settings=proxy_settings)),
    )
    assert get_client_ip(bad_header_req) == "172.19.0.3"  # type: ignore[arg-type]


def test_rate_limiter_expired_bucket_cleanup_and_thread_safety() -> None:
    """Expired IP buckets are cleaned automatically and concurrent checks remain thread-safe."""
    import threading
    from backend.app.security import SlidingWindowRateLimiter

    now = [100.0]
    limiter = SlidingWindowRateLimiter(
        max_requests=2,
        window_seconds=10,
        enabled=True,
        clock=lambda: now[0],
        cleanup_interval_seconds=10,
    )

    assert limiter.check("198.51.100.1")[0] is True
    assert limiter.check("198.51.100.2")[0] is True
    assert limiter.active_bucket_count() == 2

    # Advance past window -> next check triggers cleanup of expired buckets
    now[0] = 115.0
    assert limiter.check("198.51.100.3")[0] is True
    assert limiter.active_bucket_count() == 1

    # Thread-safe burst across multiple threads for a single key (limit=20)
    concurrent_limiter = SlidingWindowRateLimiter(
        max_requests=20,
        window_seconds=60,
        enabled=True,
        cleanup_interval_seconds=0.0,
    )
    results: list[bool] = []
    results_lock = threading.Lock()

    def _worker() -> None:
        allowed, _ = concurrent_limiter.check("shared-ip")
        with results_lock:
            results.append(allowed)

    threads = [threading.Thread(target=_worker) for _ in range(30)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert results.count(True) == 20
    assert results.count(False) == 10
    concurrent_limiter.prune_expired()


def test_placeholder_api_keys_rejected_and_fail_closed(temp_db_url: str) -> None:
    """Template placeholder keys from .env.example cannot authenticate protected endpoints."""
    with _auth_client(
        temp_db_url,
        api_key="replace-with-strong-scan-api-key",
        admin_api_key="replace-with-strong-admin-api-key",
    ) as client:
        scan_resp = client.post(
            "/api/v1/check",
            json={"url": "https://github.com/"},
            headers={"X-API-Key": "replace-with-strong-scan-api-key"},
        )
        assert scan_resp.status_code == 503

        admin_resp = client.get(
            "/api/v1/stats/overview",
            headers={"X-API-Key": "replace-with-strong-admin-api-key"},
        )
        assert admin_resp.status_code == 503


def test_ready_and_get_client_ip_skip_dns_when_forwarded_header_absent(
    temp_db_url: str, monkeypatch
) -> None:
    """Health/readiness probes without X-Forwarded-For never trigger proxy DNS lookups."""
    import socket

    def _fail_dns(*_args, **_kwargs):
        raise AssertionError("socket.getaddrinfo must not run when X-Forwarded-For is absent")

    monkeypatch.setattr(socket, "getaddrinfo", _fail_dns)

    settings = Settings(
        database_url=temp_db_url,
        model_path=MODELS_DIR / "phishing_rf_v1.joblib",
        model_config_path=MODELS_DIR / "model_config.json",
        auth_enabled=True,
        api_key=SCAN_KEY,
        admin_api_key=ADMIN_KEY,
        trusted_proxies=("frontend",),
    )
    app = create_app(settings=settings)
    with TestClient(app) as client:
        r = client.get("/ready")
        assert r.status_code == 200
        assert r.json()["status"] == "ok"

        h = client.get("/health")
        assert h.status_code == 200
        assert h.json()["status"] == "ok"


def test_render_runtime_defaults_and_extension_origin_pinning(
    temp_db_url: str, monkeypatch
) -> None:
    """Render runtime defaults to /tmp SQLite, fail-closed CORS, and supports extension ID pinning."""
    from backend.app.config import get_settings

    monkeypatch.setenv("RENDER", "true")
    monkeypatch.delenv("PHISHGUARD_DATABASE_URL", raising=False)
    monkeypatch.delenv("PHISHGUARD_CORS_ORIGINS", raising=False)
    monkeypatch.delenv("PHISHGUARD_TRUSTED_PROXIES", raising=False)
    monkeypatch.setenv("PHISHGUARD_EXTENSION_ID", "abcdefghijklmnopabcdefghijklmnop")

    render_settings = get_settings()
    assert render_settings.database_url == "sqlite:////tmp/phishguard.db"
    assert render_settings.cors_origins == ()
    assert render_settings.trusted_proxies == ()
    assert (
        render_settings.extension_origin_regex
        == r"^chrome-extension://abcdefghijklmnopabcdefghijklmnop$"
    )

    monkeypatch.setenv("PHISHGUARD_CORS_ORIGINS", "https://phishguard-dashboard.onrender.com")
    configured_settings = Settings(
        database_url=temp_db_url,
        model_path=MODELS_DIR / "phishing_rf_v1.joblib",
        model_config_path=MODELS_DIR / "model_config.json",
        auth_enabled=False,
        cors_origins=("https://phishguard-dashboard.onrender.com",),
        extension_origin_regex=r"^chrome-extension://abcdefghijklmnopabcdefghijklmnop$",
    )
    app = create_app(settings=configured_settings)
    with TestClient(app) as client:
        ok_cors = client.options(
            "/api/v1/check",
            headers={
                "Origin": "chrome-extension://abcdefghijklmnopabcdefghijklmnop",
                "Access-Control-Request-Method": "POST",
            },
        )
        assert (
            ok_cors.headers.get("access-control-allow-origin")
            == "chrome-extension://abcdefghijklmnopabcdefghijklmnop"
        )

        other_ext = client.options(
            "/api/v1/check",
            headers={
                "Origin": "chrome-extension://zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
                "Access-Control-Request-Method": "POST",
            },
        )
        assert other_ext.headers.get("access-control-allow-origin") is None
