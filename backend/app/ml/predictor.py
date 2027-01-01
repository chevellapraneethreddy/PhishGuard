"""Model loading, inference, local contribution attribution, and IP safeguards."""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib
import pandas as pd

from backend.app.ml.explainer import generate_reasons
from backend.app.ml.features import (
    FEATURE_NAMES,
    FeatureExtractionResult,
    extract_features_from_normalized,
)
from backend.app.ml.url_validator import NormalizedURL, validate_and_normalize_url

logger = logging.getLogger(__name__)

# Security policy risk floors for raw IP-literal hostnames, applied independently
# of the ML model's learned tree feature importance for `has_ip_hostname`.
IP_HOST_SUSPICIOUS_FLOOR = 0.55
IP_HOST_PHISHING_FLOOR = 0.75


@dataclass(frozen=True)
class PredictionResult:
    """Structured prediction returned by PhishingPredictor."""

    input_url: str
    normalized_url: str
    hostname: str
    verdict: str
    risk_score: float
    model_version: str
    reasons: list[str]
    features: dict[str, float]
    decision_source: str = "ml_model"


def _has_isolated_weak_signals_only(extraction: FeatureExtractionResult) -> bool:
    """Return True when only weak statistical signals (short path/entropy/vowel ratio) exist."""
    f = extraction.features
    if (
        f["is_https"] < 1.0
        or f["has_ip_hostname"] >= 1.0
        or f["has_punycode"] >= 1.0
        or f["has_at_symbol"] >= 1.0
        or f["is_abused_hosting"] >= 1.0
        or f["brand_impersonation_host"] >= 1.0
        or f["brand_impersonation_path"] >= 1.0
        or f["typosquatting_score"] > 0.0
        or f["suspicious_keyword_count"] > 0.0
        or f["has_suspicious_tld"] >= 1.0
        or f["hostname_digit_count"] > 0.0
        or f["hostname_hyphen_count"] > 0.0
    ):
        return False

    return (
        f["subdomain_count"] <= 1.0
        and f["hostname_length"] <= 24.0
        and f["hostname_vowel_ratio"] >= 0.22
        and f["path_length"] <= 1.0
        and f["query_length"] == 0.0
        and f["url_length"] <= 40.0
    )


class PhishingPredictor:
    """Loads the trained scikit-learn artifact and scores URLs without network calls."""

    def __init__(
        self,
        model_path: Path,
        config_path: Path,
        phishing_threshold: float | None = None,
        suspicious_threshold: float | None = None,
    ) -> None:
        if not model_path.exists():
            raise FileNotFoundError(f"Trained model artifact not found at: {model_path}")
        if not config_path.exists():
            raise FileNotFoundError(f"Model configuration file not found at: {config_path}")

        self.model: Any = joblib.load(model_path)
        self.config: dict[str, Any] = json.loads(config_path.read_text(encoding="utf-8"))

        self.model_version: str = str(self.config["model_version"])
        self.feature_names: tuple[str, ...] = tuple(
            self.config.get("feature_names", FEATURE_NAMES)
        )
        thresholds = self.config.get("thresholds", {})
        self.phishing_threshold: float = (
            phishing_threshold
            if phishing_threshold is not None
            else float(thresholds.get("phishing", 0.70))
        )
        self.suspicious_threshold: float = (
            suspicious_threshold
            if suspicious_threshold is not None
            else float(thresholds.get("suspicious", 0.40))
        )
        self.feature_importances: dict[str, float] = {
            str(k): float(v) for k, v in self.config.get("feature_importances", {}).items()
        }
        self.benign_stats: dict[str, dict[str, float]] = self.config.get(
            "benign_training_stats", {}
        )
        logger.info("Loaded model %s from %s", self.model_version, model_path)

    def _classify_score(self, risk_score: float) -> str:
        """Map phishing risk score in [0, 1] to a discrete verdict."""
        if risk_score >= self.phishing_threshold:
            return "phishing"
        if risk_score >= self.suspicious_threshold:
            return "suspicious"
        return "legitimate"

    def _compute_local_contributions(
        self,
        extraction: FeatureExtractionResult,
        ml_risk_score: float,
    ) -> dict[str, float]:
        """Measure each feature's local probability impact relative to its benign median."""
        base_values = [extraction.features[name] for name in self.feature_names]
        perturbed_rows: list[list[float]] = []
        perturbed_names: list[str] = []

        for idx, name in enumerate(self.feature_names):
            median_val = float(self.benign_stats.get(name, {}).get("median", base_values[idx]))
            if abs(base_values[idx] - median_val) < 1e-9:
                continue
            modified = list(base_values)
            modified[idx] = median_val
            perturbed_rows.append(modified)
            perturbed_names.append(name)

        if not perturbed_rows:
            return {}

        df_perturbed = pd.DataFrame(perturbed_rows, columns=list(self.feature_names))
        probs = self.model.predict_proba(df_perturbed)[:, 1]
        return {
            name: round(float(ml_risk_score - prob), 4)
            for name, prob in zip(perturbed_names, probs, strict=True)
        }

    def predict_normalized(
        self,
        norm: NormalizedURL,
        raw_url: str | None = None,
    ) -> PredictionResult:
        """Extract features, score with ML model + IP policy, and explain a NormalizedURL."""
        extraction = extract_features_from_normalized(norm)
        row = pd.DataFrame(
            [[extraction.features[name] for name in self.feature_names]],
            columns=list(self.feature_names),
        )
        probabilities = self.model.predict_proba(row)[0]
        ml_risk_score = round(float(probabilities[1]), 4)

        local_contributions = self._compute_local_contributions(extraction, ml_risk_score)

        final_risk_score = ml_risk_score
        ip_policy_applied = False
        weak_signal_capped = False
        decision_source = "ml_model"
        if extraction.features["has_ip_hostname"] >= 1.0:
            has_extra_risk = (
                extraction.features["suspicious_keyword_count"] >= 1.0
                or (
                    extraction.features["is_https"] < 1.0
                    and len(extraction.normalized.path) > 1
                )
            )
            ip_floor = max(
                self.suspicious_threshold,
                IP_HOST_PHISHING_FLOOR if has_extra_risk else IP_HOST_SUSPICIOUS_FLOOR,
            )
            if ml_risk_score < ip_floor:
                final_risk_score = round(float(ip_floor), 4)
                ip_policy_applied = True
                decision_source = "ml_model+ip_policy"
        elif (
            ml_risk_score >= self.phishing_threshold
            and _has_isolated_weak_signals_only(extraction)
        ):
            final_risk_score = min(
                ml_risk_score, round(max(0.0, self.phishing_threshold - 0.01), 4)
            )
            weak_signal_capped = True
            decision_source = "ml_model+weak_signal_guard"

        verdict = self._classify_score(final_risk_score)
        reasons = generate_reasons(
            extraction=extraction,
            risk_score=final_risk_score,
            ml_risk_score=ml_risk_score,
            ip_policy_applied=ip_policy_applied,
            weak_signal_capped=weak_signal_capped,
            local_contributions=local_contributions,
            feature_importances=self.feature_importances,
            benign_stats=self.benign_stats,
        )

        return PredictionResult(
            input_url=raw_url if raw_url is not None else norm.original_url,
            normalized_url=extraction.normalized.normalized_url,
            hostname=extraction.normalized.hostname,
            verdict=verdict,
            risk_score=final_risk_score,
            model_version=self.model_version,
            reasons=reasons,
            features=extraction.features,
            decision_source=decision_source,
        )

    def predict(self, raw_url: str) -> PredictionResult:
        """Validate URL, extract features, score with ML model + IP policy, and explain."""
        norm = validate_and_normalize_url(raw_url)
        return self.predict_normalized(norm, raw_url=raw_url)
