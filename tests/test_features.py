"""Tests for deterministic URL feature extraction."""

from __future__ import annotations

from backend.app.ml.features import FEATURE_NAMES, extract_features


def test_all_expected_features_present() -> None:
    """Feature extraction returns all 12 documented features."""
    res = extract_features("https://www.wikipedia.org/")
    assert tuple(res.features.keys()) == FEATURE_NAMES
    assert res.features["is_https"] == 1.0
    assert res.features["has_ip_hostname"] == 0.0
    assert res.features["has_punycode"] == 0.0
    assert res.features["subdomain_count"] == 1.0
    assert res.features["suspicious_keyword_count"] == 0.0


def test_phishing_lexical_indicators_detected() -> None:
    """IP hosts, suspicious keywords, hyphens, digits, and risky TLDs are captured."""
    url = "http://secure-login.verify-account123.xyz/paypal/update?id=9988"
    res = extract_features(url)
    f = res.features

    assert f["is_https"] == 0.0
    assert f["has_ip_hostname"] == 0.0
    assert f["has_suspicious_tld"] == 1.0
    assert f["suspicious_keyword_count"] >= 4.0
    assert "login" in res.matched_keywords
    assert "verify" in res.matched_keywords
    assert "paypal" in res.matched_keywords
    assert f["hyphen_count"] == 2.0
    assert f["digit_count"] == 7.0
    assert f["subdomain_count"] == 1.0
    assert f["url_entropy"] > 3.5


def test_ip_and_punycode_and_cc_tld_subdomains() -> None:
    """IP hostnames, Punycode labels, and multi-part ccTLDs compute expected counts."""
    ip_res = extract_features("http://203.0.113.42/auth")
    assert ip_res.features["has_ip_hostname"] == 1.0
    assert ip_res.features["subdomain_count"] == 0.0
    assert ip_res.features["has_suspicious_tld"] == 0.0

    puny_res = extract_features("https://xn--pple-43d.com/signin")
    assert puny_res.features["has_punycode"] == 1.0

    uk_root = extract_features("https://bbc.co.uk/")
    assert uk_root.features["subdomain_count"] == 0.0

    uk_sub = extract_features("https://news.login.bbc.co.uk/")
    assert uk_sub.features["subdomain_count"] == 2.0
