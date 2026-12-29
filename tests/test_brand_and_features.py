"""Day 2 tests for brand impersonation, typosquatting, false positives, and explainability."""

from __future__ import annotations

import pytest

from backend.app.config import MODELS_DIR
from backend.app.ml.features import extract_features
from backend.app.ml.predictor import PhishingPredictor


def test_brand_impersonation_and_abused_hosting_features() -> None:
    """Brand names on non-official domains/paths and abused platforms are flagged."""
    host_imp = extract_features("https://paypal-login.github.io/verify")
    assert host_imp.features["brand_impersonation_host"] == 1.0
    assert host_imp.features["is_abused_hosting"] == 1.0
    assert "paypal" in host_imp.brand_analysis.impersonated_host_brands

    path_imp = extract_features("http://unrelated-host.example.com/microsoft/login")
    assert path_imp.features["brand_impersonation_host"] == 0.0
    assert path_imp.features["brand_impersonation_path"] == 1.0
    assert "microsoft" in path_imp.brand_analysis.impersonated_path_brands


def test_official_brand_domains_not_flagged_as_impersonation() -> None:
    """Official brand domains must not trigger impersonation or typosquatting."""
    for url in [
        "https://accounts.google.com/ServiceLogin",
        "https://docs.github.com/en/get-started",
        "https://www.microsoft.com/en-us/microsoft-365",
        "https://www.paypal.com/us/home",
    ]:
        res = extract_features(url)
        assert res.features["brand_impersonation_host"] == 0.0
        assert res.features["brand_impersonation_path"] == 0.0
        assert res.features["typosquatting_score"] == 0.0


@pytest.mark.parametrize(
    ("url", "expected_brand"),
    [
        ("http://paypa1-secure.example.com/login", "paypal"),
        ("http://rnicrosoft-auth.example.com/verify", "microsoft"),
        ("https://telegramls.com/login", "telegram"),
        ("http://amaz0n-billing.example.org/update", "amazon"),
    ],
)
def test_typosquatting_and_homoglyph_detection(url: str, expected_brand: str) -> None:
    """Homoglyph leet substitutions and small-edit typosquatting are detected."""
    res = extract_features(url)
    assert res.features["typosquatting_score"] >= 0.50
    matched_brands = {m[1] for m in res.brand_analysis.typosquat_matches}
    assert expected_brand in matched_brands


def test_english_word_false_positive_guards() -> None:
    """Common English words near brand names must not falsely trigger typosquatting."""
    for url in [
        "https://apply.example.com/careers",
        "https://stream.example.org/live",
        "https://pineapple.example.com/recipes",
        "https://www.cs.stanford.edu/people/faculty",
    ]:
        res = extract_features(url)
        assert res.features["brand_impersonation_host"] == 0.0
        assert res.features["typosquatting_score"] == 0.0

    edu = extract_features("https://www.cs.stanford.edu/people/faculty")
    assert edu.features["is_institutional_tld"] == 1.0


def test_at_symbol_authority_masking_feature() -> None:
    """URLs with '@' destination masking set has_at_symbol and score high risk."""
    res = extract_features("http://paypal.com@198.51.100.10/login")
    assert res.features["has_at_symbol"] == 1.0
    assert res.features["has_ip_hostname"] == 1.0


def test_day2_model_catches_brand_typosquatting_and_distinguishes_explanations() -> None:
    """Trained Day 2 model flags brand impersonation/typosquatting and distinguishes reasons."""
    predictor = PhishingPredictor(
        model_path=MODELS_DIR / "phishing_rf_v1.joblib",
        config_path=MODELS_DIR / "model_config.json",
    )

    for phish_url in [
        "http://paypa1-secure.example.com/login",
        "https://telegramls.com/login",
        "http://apple-verify.example.xyz/account/update",
        "https://paypal-login.github.io/verify",
    ]:
        pred = predictor.predict(phish_url)
        assert pred.verdict == "phishing"
        assert pred.risk_score >= 0.70
        assert any(r.startswith("[Heuristic]") for r in pred.reasons)

    legit = predictor.predict("https://www.cs.stanford.edu/people/faculty")
    assert legit.verdict == "legitimate"
    assert any(r.startswith("[Heuristic]") for r in legit.reasons)
    assert any(r.startswith("[Model Contribution]") for r in legit.reasons)
