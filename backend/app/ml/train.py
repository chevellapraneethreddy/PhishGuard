"""Train and evaluate the Day 1 baseline phishing URL classifier."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from pathlib import Path

import joblib
import pandas as pd
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)

from backend.app.config import MODELS_DIR, PROCESSED_DATASETS_DIR
from backend.app.ml.features import FEATURE_NAMES

logger = logging.getLogger(__name__)

MODEL_VERSION = "gb-baseline-v1.1.0"
RANDOM_SEED = 42
DEFAULT_PHISHING_THRESHOLD = 0.70
DEFAULT_SUSPICIOUS_THRESHOLD = 0.40


def _compute_benign_stats(train_df: pd.DataFrame) -> dict[str, dict[str, float]]:
    """Compute summary statistics on benign training samples for explainability."""
    benign_df = train_df[train_df["label"] == 0]
    stats: dict[str, dict[str, float]] = {}
    for col in FEATURE_NAMES:
        series = benign_df[col].astype(float)
        stats[col] = {
            "mean": round(float(series.mean()), 4),
            "median": round(float(series.median()), 4),
            "p95": round(float(series.quantile(0.95)), 4),
        }
    return stats


def train_and_evaluate(
    processed_dir: Path = PROCESSED_DATASETS_DIR,
    models_dir: Path = MODELS_DIR,
    seed: int = RANDOM_SEED,
) -> dict[str, object]:
    """Train RandomForest baseline on train.csv, evaluate on held-out test.csv, and save artifacts."""
    train_path = processed_dir / "train.csv"
    test_path = processed_dir / "test.csv"
    if not train_path.exists() or not test_path.exists():
        raise FileNotFoundError(
            f"Processed dataset splits not found in {processed_dir}. Run dataset preparation first."
        )

    train_df = pd.read_csv(train_path)
    test_df = pd.read_csv(test_path)

    feature_cols = list(FEATURE_NAMES)
    x_train = train_df[feature_cols].astype(float)
    y_train = train_df["label"].astype(int)
    x_test = test_df[feature_cols].astype(float)
    y_test = test_df["label"].astype(int)

    model = GradientBoostingClassifier(
        n_estimators=100,
        learning_rate=0.1,
        max_depth=3,
        random_state=seed,
    )
    model.fit(x_train, y_train)

    y_pred = model.predict(x_test)
    y_prob = model.predict_proba(x_test)[:, 1]

    cm = confusion_matrix(y_test, y_pred, labels=[0, 1])
    tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))

    metrics = {
        "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
        "precision": round(float(precision_score(y_test, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_test, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_test, y_pred, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_test, y_prob)), 4),
        "confusion_matrix": {
            "labels": ["benign (0)", "phishing (1)"],
            "matrix": [[tn, fp], [fn, tp]],
            "tn": tn,
            "fp": fp,
            "fn": fn,
            "tp": tp,
        },
        "test_samples": int(len(y_test)),
        "train_samples": int(len(y_train)),
    }

    importances = {
        name: round(float(imp), 6)
        for name, imp in zip(feature_cols, model.feature_importances_, strict=True)
    }
    benign_stats = _compute_benign_stats(train_df)

    models_dir.mkdir(parents=True, exist_ok=True)
    model_path = models_dir / "phishing_rf_v1.joblib"
    config_path = models_dir / "model_config.json"

    joblib.dump(model, model_path)

    config_payload: dict[str, object] = {
        "model_version": MODEL_VERSION,
        "algorithm": "GradientBoostingClassifier",
        "trained_at_utc": datetime.now(timezone.utc).isoformat(),
        "random_seed": seed,
        "feature_names": feature_cols,
        "hyperparameters": {
            "n_estimators": 100,
            "learning_rate": 0.1,
            "max_depth": 3,
        },
        "thresholds": {
            "phishing": DEFAULT_PHISHING_THRESHOLD,
            "suspicious": DEFAULT_SUSPICIOUS_THRESHOLD,
        },
        "feature_importances": importances,
        "benign_training_stats": benign_stats,
        "evaluation_metrics": metrics,
    }
    config_path.write_text(json.dumps(config_payload, indent=2), encoding="utf-8")

    logger.info("Saved model to %s and config to %s", model_path, config_path)
    logger.info(
        "Held-out test metrics -> Precision: %.4f | Recall: %.4f | F1: %.4f | ROC-AUC: %.4f",
        metrics["precision"],
        metrics["recall"],
        metrics["f1_score"],
        metrics["roc_auc"],
    )
    logger.info("Confusion matrix [[TN, FP], [FN, TP]]: [[%d, %d], [%d, %d]]", tn, fp, fn, tp)
    return config_payload


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    result = train_and_evaluate()
    print(json.dumps(result["evaluation_metrics"], indent=2))
