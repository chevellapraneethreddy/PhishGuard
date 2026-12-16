"""Model loading, inference, independent IP-host safeguards, and explainability."""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib
import pandas as pd

from backend.app.ml.explainer import generate_reasons
from backend.app.ml.features import FEATURE_NAMES, extract_features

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

    def predict(self, raw_url: str) -> PredictionResult:
        """Validate URL, extract features, score with ML model + IP policy, and explain."""
        extraction = extract_features(raw_url)
        row = pd.DataFrame(
            [[extraction.features[name] for name in self.feature_names]],
            columns=list(self.feature_names),
        )
        probabilities = self.model.predict_proba(row)[0]
        ml_risk_score = round(float(probabilities[1]), 4)

        final_risk_score = ml_risk_score
        ip_policy_applied = False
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

        verdict = self._classify_score(final_risk_score)
        reasons = generate_reasons(
            extraction=extraction,
            risk_score=final_risk_score,
            ml_risk_score=ml_risk_score,
            ip_policy_applied=ip_policy_applied,
            feature_importances=self.feature_importances,
            benign_stats=self.benign_stats,
        )

        return PredictionResult(
            input_url=raw_url,
            normalized_url=extraction.normalized.normalized_url,
            hostname=extraction.normalized.hostname,
            verdict=verdict,
            risk_score=final_risk_score,
            model_version=self.model_version,
            reasons=reasons,
            features=extraction.features,
        )
