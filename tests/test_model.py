"""Tests for trained baseline ML model loading, false-positive control, and IP detection."""

from __future__ import annotations

import json

import numpy as np
import pytest

from backend.app.config import MODELS_DIR
from backend.app.ml.predictor import PhishingPredictor


class _HighRiskCleanStubModel:
    """Test double simulating high probability from isolated weak features."""

    def predict_proba(self, rows):
        return np.tile(np.array([[0.15, 0.85]]), (len(rows), 1))


def test_model_artifacts_exist_and_load() -> None:
    """Saved model and config load cleanly with real measured evaluation metrics."""
    model_path = MODELS_DIR / "phishing_rf_v1.joblib"
    config_path = MODELS_DIR / "model_config.json"
    assert model_path.exists()
    assert config_path.exists()

    config = json.loads(config_path.read_text(encoding="utf-8"))
    metrics = config["evaluation_metrics"]
    assert 0.0 <= metrics["precision"] <= 1.0
    assert 0.0 <= metrics["recall"] <= 1.0
    assert 0.0 <= metrics["f1_score"] <= 1.0
    assert metrics["test_samples"] > 0

    predictor = PhishingPredictor(model_path=model_path, config_path=config_path)
    assert predictor.model_version == config["model_version"]


def test_model_distinguishes_legitimate_and_phishing_samples() -> None:
    """Trained model assigns higher risk to phishing patterns than clean domains."""
    predictor = PhishingPredictor(
        model_path=MODELS_DIR / "phishing_rf_v1.joblib",
        config_path=MODELS_DIR / "model_config.json",
    )

    benign = predictor.predict("https://github.com/")
    phish = predictor.predict(
        "http://198.51.100.77/secure-login/paypal/verify-account/update-billing.php?session=948271"
    )

    assert 0.0 <= benign.risk_score <= 1.0
    assert 0.0 <= phish.risk_score <= 1.0
    assert phish.risk_score > benign.risk_score
    assert phish.verdict == "phishing"
    assert len(phish.reasons) >= 1
    assert len(benign.reasons) >= 1


class _LowRiskStubModel:
    """Test double that always predicts 1% phishing risk to verify independent IP policy."""

    def predict_proba(self, rows):
        return np.tile(np.array([[0.99, 0.01]]), (len(rows), 1))


@pytest.mark.parametrize(
    "url",
    [
        "https://www.wikipedia.org/",
        "https://en.wikipedia.org/",
        "https://docs.python.org/",
        "https://www.python.org/",
        "https://docs.python.org/3/library/urllib.parse.html",
        "https://github.com/",
        "https://docs.github.com/",
        "https://developer.mozilla.org/",
        "https://developer.mozilla.org/en-US/docs/Web/JavaScript",
        "https://www.postgresql.org/",
        "https://www.cloudflare.com/",
        "https://docs.docker.com/",
    ],
)
def test_legitimate_target_urls_classified_legitimate(url: str) -> None:
    """Out-of-sample legitimate domains, homepages, and documentation URLs classify as legitimate."""
    predictor = PhishingPredictor(
        model_path=MODELS_DIR / "phishing_rf_v1.joblib",
        config_path=MODELS_DIR / "model_config.json",
    )
    result = predictor.predict(url)
    assert result.verdict == "legitimate", f"Got {result.verdict} ({result.risk_score}) for {url}: {result.reasons}"
    assert any(
        r.startswith("[Model Contribution]") or r.startswith("[Heuristic]")
        for r in result.reasons
    )


def test_weak_signal_guard_blocks_isolated_weak_phishing_verdict() -> None:
    """Clean HTTPS homepages cannot be auto-classified phishing from isolated weak signals alone."""
    predictor = PhishingPredictor(
        model_path=MODELS_DIR / "phishing_rf_v1.joblib",
        config_path=MODELS_DIR / "model_config.json",
    )
    predictor.model = _HighRiskCleanStubModel()

    clean_root = predictor.predict("https://www.northwind.example/")
    assert clean_root.verdict == "suspicious"
    assert clean_root.decision_source == "ml_model+weak_signal_guard"
    assert clean_root.risk_score < predictor.phishing_threshold
    assert any("Policy Guard" in r for r in clean_root.reasons)

    # Strong phishing indicators must NOT be downgraded by the weak-signal guard
    phish = predictor.predict("http://paypa1-secure.example.com/login")
    assert phish.verdict == "phishing"
    assert phish.decision_source == "ml_model"


@pytest.mark.parametrize(
    ("url", "expected_verdict"),
    [
        ("http://paypa1-secure.example.com/login", "phishing"),
        ("http://rnicrosoft-auth.example.com/verify", "phishing"),
        ("https://telegramls.com/login", "phishing"),
        ("http://amaz0n-billing.example.org/update", "phishing"),
        ("https://login-paypal-verify.xyz/auth", "phishing"),
        ("https://198.51.100.10/", "suspicious"),
    ],
)
def test_controlled_phishing_and_suspicious_urls_preserved(
    url: str, expected_verdict: str
) -> None:
    """Controlled brand impersonation, typosquatting, suspicious TLD, and IP URLs stay flagged."""
    predictor = PhishingPredictor(
        model_path=MODELS_DIR / "phishing_rf_v1.joblib",
        config_path=MODELS_DIR / "model_config.json",
    )
    result = predictor.predict(url)
    assert result.verdict == expected_verdict
    assert len(result.reasons) >= 1


@pytest.mark.parametrize(
    ("url", "expected_min_verdict"),
    [
        ("https://198.51.100.10/", {"suspicious", "phishing"}),
        ("https://[2001:db8::1]/", {"suspicious", "phishing"}),
        ("http://198.51.100.10/login", {"phishing"}),
        ("http://3325256714/verify", {"phishing"}),
        ("http://0xc6.0x33.0x64.0x0a/signin", {"phishing"}),
        ("http://0306.0063.0144.0012/account", {"phishing"}),
    ],
)
def test_ip_literal_hostnames_detected(url: str, expected_min_verdict: set[str]) -> None:
    """Standard and obfuscated IP-literal hostnames must never be marked legitimate."""
    predictor = PhishingPredictor(
        model_path=MODELS_DIR / "phishing_rf_v1.joblib",
        config_path=MODELS_DIR / "model_config.json",
    )
    result = predictor.predict(url)
    assert result.features["has_ip_hostname"] == 1.0
    assert result.verdict in expected_min_verdict
    assert result.verdict != "legitimate"
    assert any(r.startswith("[Heuristic]") and "raw IP address" in r for r in result.reasons)


def test_ip_detection_works_independently_of_ml_weights() -> None:
    """Even if the ML model outputs near-zero probability, IP hosts stay flagged."""
    predictor = PhishingPredictor(
        model_path=MODELS_DIR / "phishing_rf_v1.joblib",
        config_path=MODELS_DIR / "model_config.json",
    )
    predictor.model = _LowRiskStubModel()

    bare_ip = predictor.predict("https://198.51.100.10/")
    assert bare_ip.verdict == "suspicious"
    assert bare_ip.risk_score >= 0.55
    assert any("security policy elevated risk" in r for r in bare_ip.reasons)

    phish_ip = predictor.predict("http://198.51.100.10/login")
    assert phish_ip.verdict == "phishing"
    assert phish_ip.risk_score >= 0.75
