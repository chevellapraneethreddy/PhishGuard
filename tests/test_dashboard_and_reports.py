"""Day 3 tests for admin dashboard endpoints, false-positive reports, and CORS."""

from __future__ import annotations

from fastapi.testclient import TestClient


def test_overview_stats_and_scan_history_match_database(api_client: TestClient) -> None:
    """Overview stats, pagination, search, and top flagged domains reflect actual DB rows."""
    # Empty state initially
    empty_ov = api_client.get("/api/v1/stats/overview")
    assert empty_ov.status_code == 200
    assert empty_ov.json()["total_scans"] == 0
    assert empty_ov.json()["recent_scans"] == []

    # Perform real scans: 1 legitimate, 1 suspicious, 2 phishing (same hostname twice)
    r_legit = api_client.post(
        "/api/v1/check",
        json={"url": "https://www.wikipedia.org/"},
    )
    assert r_legit.status_code == 200
    assert r_legit.json()["verdict"] == "legitimate"
    assert r_legit.json()["decision_source"] == "ml_model"

    r_susp = api_client.post("/api/v1/check", json={"url": "https://198.51.100.10/"})
    assert r_susp.status_code == 200
    assert r_susp.json()["verdict"] == "suspicious"
    assert "ip_policy" in r_susp.json()["decision_source"]

    phish_url = "http://paypa1-secure.example.com/login"
    r_phish1 = api_client.post("/api/v1/check", json={"url": phish_url})
    r_phish2 = api_client.post("/api/v1/check", json={"url": phish_url})
    assert r_phish1.json()["verdict"] == "phishing"
    assert r_phish2.json()["verdict"] == "phishing"
    assert r_phish2.json()["cached"] is True

    # Add 1 allow and 1 block list rule
    api_client.post(
        "/api/v1/lists",
        json={"list_type": "allow", "entry_type": "domain", "value": "trusted.example.org"},
    )
    api_client.post(
        "/api/v1/lists",
        json={"list_type": "block", "entry_type": "domain", "value": "bad.example.org"},
    )

    # Check overview metrics match DB exactly
    ov = api_client.get("/api/v1/stats/overview").json()
    assert ov["total_scans"] == 4
    assert ov["legitimate_count"] == 1
    assert ov["suspicious_count"] == 1
    assert ov["phishing_count"] == 2
    assert ov["allow_list_count"] == 1
    assert ov["block_list_count"] == 1
    assert len(ov["recent_scans"]) == 4
    assert ov["recent_scans"][0]["normalized_url"] == phish_url

    # Check paginated & filtered scan history
    page1 = api_client.get("/api/v1/scans", params={"page": 1, "page_size": 2}).json()
    assert page1["total"] == 4
    assert page1["total_pages"] == 2
    assert len(page1["items"]) == 2

    filtered = api_client.get(
        "/api/v1/scans",
        params={"verdict": "phishing", "search": "paypa1-secure"},
    ).json()
    assert filtered["total"] == 2
    assert all(item["verdict"] == "phishing" for item in filtered["items"])

    # Top flagged domains reflects 2 phishing detections for paypa1-secure.example.com
    top = api_client.get("/api/v1/stats/top-flagged-domains").json()
    assert top["total"] == 1
    assert top["items"][0]["hostname"] == "paypa1-secure.example.com"
    assert top["items"][0]["phishing_count"] == 2
    assert top["items"][0]["total_scans"] == 2


def test_false_positive_report_lifecycle_and_allow_listing(api_client: TestClient) -> None:
    """Users can submit FP reports and admins can review and allow-list the URL."""
    scan = api_client.post(
        "/api/v1/check",
        json={"url": "https://www.paypal.com/signin"},
    ).json()

    created = api_client.post(
        "/api/v1/reports",
        json={
            "url": "https://www.paypal.com/signin",
            "reason": "Official PayPal authentication portal.",
            "scan_id": scan["scan_id"],
        },
    )
    assert created.status_code == 201
    rep = created.json()
    assert rep["status"] == "pending"
    assert rep["hostname"] == "www.paypal.com"
    assert rep["reported_verdict"] == scan["verdict"]

    # Overview reflects pending report
    ov = api_client.get("/api/v1/stats/overview").json()
    assert ov["pending_reports_count"] == 1

    # List filtered by pending
    listed = api_client.get("/api/v1/reports", params={"status": "pending"}).json()
    assert listed["total"] == 1

    # Admin reviews and resolves + allow-lists the URL
    updated = api_client.patch(
        f"/api/v1/reports/{rep['id']}",
        json={
            "status": "resolved_allowlisted",
            "admin_notes": "Verified legitimate PayPal endpoint.",
            "add_to_allow_list": True,
        },
    )
    assert updated.status_code == 200
    assert updated.json()["status"] == "resolved_allowlisted"
    assert updated.json()["admin_notes"] == "Verified legitimate PayPal endpoint."

    # Subsequent check on that URL is now legitimate via allow_list
    recheck = api_client.post(
        "/api/v1/check",
        json={"url": "https://www.paypal.com/signin"},
    ).json()
    assert recheck["verdict"] == "legitimate"
    assert recheck["decision_source"] == "allow_list"


def test_report_validation_and_404_errors(api_client: TestClient) -> None:
    """Invalid report URLs return 422 and unknown IDs return 404."""
    bad_url = api_client.post(
        "/api/v1/reports",
        json={"url": "javascript:alert(1)", "reason": "Invalid scheme"},
    )
    assert bad_url.status_code == 422

    missing_scan = api_client.post(
        "/api/v1/reports",
        json={"url": "https://example.com/", "reason": "Valid reason", "scan_id": 9999},
    )
    assert missing_scan.status_code == 404

    missing_patch = api_client.patch(
        "/api/v1/reports/9999",
        json={"status": "dismissed"},
    )
    assert missing_patch.status_code == 404


def test_model_info_endpoint_and_cors_headers(api_client: TestClient) -> None:
    """GET /api/v1/model/info exposes active metrics and CORS allows dashboard/extension."""
    info_resp = api_client.get("/api/v1/model/info")
    assert info_resp.status_code == 200
    info = info_resp.json()
    assert info["model_loaded"] is True
    assert info["model_version"]
    assert info["evaluation_metrics"]["f1_score"] > 0.0
    assert len(info["feature_names"]) == 25

    cors_resp = api_client.options(
        "/api/v1/check",
        headers={
            "Origin": "http://127.0.0.1:5173",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert cors_resp.status_code == 200
    assert cors_resp.headers.get("access-control-allow-origin") == "http://127.0.0.1:5173"

    ext_cors = api_client.options(
        "/api/v1/check",
        headers={
            "Origin": "chrome-extension://abcdefghijklmnop",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert ext_cors.status_code == 200
    assert (
        ext_cors.headers.get("access-control-allow-origin")
        == "chrome-extension://abcdefghijklmnop"
    )

    untrusted_cors = api_client.options(
        "/api/v1/check",
        headers={
            "Origin": "https://untrusted.example.com",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert untrusted_cors.headers.get("access-control-allow-origin") is None


def test_false_positive_duplicate_and_whitespace_validation(api_client: TestClient) -> None:
    """Duplicate pending reports return 409, blank reasons/verdicts return 422, and dismissed allows re-report."""
    blank_reason = api_client.post(
        "/api/v1/reports",
        json={"url": "https://example.com/login", "reason": "    "},
    )
    assert blank_reason.status_code == 422

    bad_verdict = api_client.post(
        "/api/v1/reports",
        json={
            "url": "https://example.com/login",
            "reason": "Legitimate login portal",
            "reported_verdict": "arbitrary_value",
        },
    )
    assert bad_verdict.status_code == 422

    first = api_client.post(
        "/api/v1/reports",
        json={"url": "https://example.com/login", "reason": "Official domain"},
    )
    assert first.status_code == 201
    report_id = first.json()["id"]

    duplicate = api_client.post(
        "/api/v1/reports",
        json={"url": "https://example.com/login", "reason": "Submitted again"},
    )
    assert duplicate.status_code == 409

    # After dismissing the pending report, a new report for the same URL is allowed.
    dismissed = api_client.patch(
        f"/api/v1/reports/{report_id}",
        json={"status": "dismissed"},
    )
    assert dismissed.status_code == 200

    re_report = api_client.post(
        "/api/v1/reports",
        json={"url": "https://example.com/login", "reason": "Additional evidence"},
    )
    assert re_report.status_code == 201


def test_scan_history_sql_like_wildcard_escape(api_client: TestClient) -> None:
    """Percent wildcard in search query must not match unrelated scan records."""
    api_client.post("/api/v1/check", json={"url": "https://github.com/"})
    res = api_client.get("/api/v1/scans", params={"search": "%"}).json()
    assert res["total"] == 0
