"""Tests for FastAPI endpoints (/health and /api/v1/check)."""

from __future__ import annotations

from fastapi.testclient import TestClient


def test_health_endpoint(api_client: TestClient) -> None:
    """GET /health reports status ok, loaded model version, and database readiness."""
    resp = api_client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["model_loaded"] is True
    assert body["database_ok"] is True
    assert isinstance(body["model_version"], str) and body["model_version"]


def test_check_legitimate_and_phishing_urls_and_persistence(api_client: TestClient) -> None:
    """POST /api/v1/check returns explainable verdicts and increments scan_id in SQLite."""
    r1 = api_client.post("/api/v1/check", json={"url": "https://www.python.org/"})
    assert r1.status_code == 200
    b1 = r1.json()
    assert b1["scan_id"] == 1
    assert b1["normalized_url"] == "https://www.python.org/"
    assert b1["verdict"] in {"legitimate", "suspicious", "phishing"}
    assert 0.0 <= b1["risk_score"] <= 1.0
    assert isinstance(b1["reasons"], list) and len(b1["reasons"]) > 0
    assert isinstance(b1["features"], dict)

    r2 = api_client.post(
        "/api/v1/check",
        json={"url": "http://secure-verify-paypal.xyz/login/update-account?id=827361"},
    )
    assert r2.status_code == 200
    b2 = r2.json()
    assert b2["scan_id"] == 2
    assert b2["risk_score"] > b1["risk_score"]
    assert b2["verdict"] in {"suspicious", "phishing"}
    assert len(b2["reasons"]) > 0


def test_check_invalid_url_returns_422(api_client: TestClient) -> None:
    """Invalid or unsafe URL schemes must be rejected with HTTP 422."""
    for bad_url in ["", "not-a-url", "javascript:alert(1)", "ftp://example.com/file"]:
        resp = api_client.post("/api/v1/check", json={"url": bad_url})
        assert resp.status_code == 422


def test_check_deep_legitimate_and_ip_urls_via_api(api_client: TestClient) -> None:
    """API classifies deep documentation URLs safely and flags IP-literal URLs."""
    docs_resp = api_client.post(
        "/api/v1/check",
        json={"url": "https://docs.python.org/3/library/urllib.parse.html"},
    )
    assert docs_resp.status_code == 200
    assert docs_resp.json()["verdict"] == "legitimate"

    mdn_resp = api_client.post(
        "/api/v1/check",
        json={"url": "https://developer.mozilla.org/en-US/docs/Web/JavaScript"},
    )
    assert mdn_resp.status_code == 200
    assert mdn_resp.json()["verdict"] == "legitimate"

    ip_resp = api_client.post(
        "/api/v1/check",
        json={"url": "https://198.51.100.10/"},
    )
    assert ip_resp.status_code == 200
    ip_body = ip_resp.json()
    assert ip_body["verdict"] in {"suspicious", "phishing"}
    assert any(r.startswith("[Heuristic]") for r in ip_body["reasons"])

