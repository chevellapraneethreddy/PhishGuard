"""Train, cross-validate, and evaluate the Day 2 phishing URL classifier."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import (
    ExtraTreesClassifier,
    GradientBoostingClassifier,
    HistGradientBoostingClassifier,
    VotingClassifier,
)
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedGroupKFold, cross_val_predict, cross_validate

from backend.app.config import MODELS_DIR, PROCESSED_DATASETS_DIR
from backend.app.ml.features import FEATURE_NAMES

logger = logging.getLogger(__name__)

MODEL_VERSION = "gb-ensemble-v2.2.0"
RANDOM_SEED = 42
DEFAULT_PHISHING_THRESHOLD = 0.62
DEFAULT_SUSPICIOUS_THRESHOLD = 0.42


def _build_classifier(seed: int = RANDOM_SEED) -> VotingClassifier:
    """Construct the CV-selected soft-voting ensemble classifier."""
    return VotingClassifier(
        estimators=[
            (
                "gb",
                GradientBoostingClassifier(
                    n_estimators=500,
                    learning_rate=0.05,
                    max_depth=5,
                    min_samples_leaf=5,
                    subsample=0.85,
                    random_state=seed,
                ),
            ),
            (
                "hgb",
                HistGradientBoostingClassifier(
                    max_iter=550,
                    learning_rate=0.045,
                    max_leaf_nodes=63,
                    min_samples_leaf=15,
                    l2_regularization=2.0,
                    random_state=seed,
                ),
            ),
            (
                "et",
                ExtraTreesClassifier(
                    n_estimators=250,
                    max_depth=24,
                    min_samples_leaf=1,
                    max_features="sqrt",
                    random_state=seed,
                ),
            ),
        ],
        voting="soft",
        weights=[3, 2, 2],
    )


def _describe_classifier() -> tuple[str, dict[str, object]]:
    """Return human-readable algorithm name and hyperparameter summary for config metadata."""
    return (
        "VotingClassifier (GradientBoosting + HistGradientBoosting + ExtraTrees)",
        {
            "voting": "soft",
            "weights": [3, 2, 2],
            "gb": {
                "n_estimators": 500,
                "learning_rate": 0.05,
                "max_depth": 5,
                "min_samples_leaf": 5,
                "subsample": 0.85,
            },
            "hgb": {
                "max_iter": 550,
                "learning_rate": 0.045,
                "max_leaf_nodes": 63,
                "min_samples_leaf": 15,
                "l2_regularization": 2.0,
            },
            "et": {
                "n_estimators": 250,
                "max_depth": 24,
                "min_samples_leaf": 1,
                "max_features": "sqrt",
            },
        },
    )


def _extract_feature_importances(model: object, feature_cols: list[str]) -> dict[str, float]:
    """Extract normalized feature importances from single estimators or soft-voting ensembles."""
    if hasattr(model, "feature_importances_"):
        raw = np.asarray(model.feature_importances_, dtype=float)
    elif hasattr(model, "estimators_"):
        weights = list(getattr(model, "weights", None) or [1.0] * len(model.estimators_))
        weighted_sum = np.zeros(len(feature_cols), dtype=float)
        total_weight = 0.0
        for est, w in zip(model.estimators_, weights, strict=True):
            if hasattr(est, "feature_importances_"):
                imp = np.asarray(est.feature_importances_, dtype=float)
                imp_sum = float(imp.sum())
                if imp_sum > 0.0:
                    imp = imp / imp_sum
                weighted_sum += float(w) * imp
                total_weight += float(w)
        raw = weighted_sum / total_weight if total_weight > 0.0 else weighted_sum
    else:
        raw = np.zeros(len(feature_cols), dtype=float)

    total = float(raw.sum())
    if total > 0.0:
        raw = raw / total
    return {
        name: round(float(imp), 6)
        for name, imp in zip(feature_cols, raw, strict=True)
    }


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


def _run_group_cv(train_df: pd.DataFrame, feature_cols: list[str], seed: int) -> dict[str, object]:
    """Run 5-fold StratifiedGroupKFold CV on train_df without touching test.csv."""
    cv = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=seed)
    res = cross_validate(
        _build_classifier(seed),
        train_df[feature_cols].astype(float),
        train_df["label"].astype(int),
        groups=train_df["group"],
        cv=cv,
        scoring=["accuracy", "precision", "recall", "f1", "roc_auc"],
        n_jobs=-1,
    )
    return {
        "cv_folds": 5,
        "accuracy_mean": round(float(np.mean(res["test_accuracy"])), 4),
        "precision_mean": round(float(np.mean(res["test_precision"])), 4),
        "recall_mean": round(float(np.mean(res["test_recall"])), 4),
        "f1_mean": round(float(np.mean(res["test_f1"])), 4),
        "f1_std": round(float(np.std(res["test_f1"])), 4),
        "roc_auc_mean": round(float(np.mean(res["test_roc_auc"])), 4),
    }


def _tune_thresholds_on_cv(
    train_df: pd.DataFrame,
    feature_cols: list[str],
    seed: int,
) -> tuple[float, float, dict[str, object]]:
    """Select phishing and suspicious thresholds strictly via train-only 5-fold group CV."""
    cv = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=seed)
    x_tr = train_df[feature_cols].astype(float)
    y_tr = train_df["label"].astype(int)
    oof_probs = cross_val_predict(
        _build_classifier(seed),
        x_tr,
        y_tr,
        groups=train_df["group"],
        cv=cv,
        method="predict_proba",
        n_jobs=-1,
    )[:, 1]

    best_thr = DEFAULT_PHISHING_THRESHOLD
    best_f1 = -1.0
    sweep: list[dict[str, float]] = []
    for thr in (0.50, 0.55, 0.58, 0.60, 0.62, 0.65, 0.70):
        y_hat = (oof_probs >= thr).astype(int)
        tn, fp, fn, tp = confusion_matrix(y_tr, y_hat, labels=[0, 1]).ravel()
        f1 = float(f1_score(y_tr, y_hat, zero_division=0))
        prec = float(precision_score(y_tr, y_hat, zero_division=0))
        rec = float(recall_score(y_tr, y_hat, zero_division=0))
        fpr = float(fp / (fp + tn)) if (fp + tn) else 0.0
        sweep.append(
            {
                "threshold": thr,
                "precision": round(prec, 4),
                "recall": round(rec, 4),
                "f1_score": round(f1, 4),
                "false_positive_rate": round(fpr, 4),
            }
        )
        # Maximize CV F1 while keeping CV FPR <= 0.10 to protect legitimate sites.
        if fpr <= 0.10 and f1 > best_f1:
            best_f1 = f1
            best_thr = thr

    if best_f1 < 0.0:
        best_entry = max(sweep, key=lambda item: item["f1_score"])
        best_thr = float(best_entry["threshold"])

    suspicious_thr = round(max(0.40, best_thr - 0.20), 2)
    return best_thr, suspicious_thr, {"cv_threshold_sweep": sweep}


def train_and_evaluate(
    processed_dir: Path = PROCESSED_DATASETS_DIR,
    models_dir: Path = MODELS_DIR,
    seed: int = RANDOM_SEED,
) -> dict[str, object]:
    """Validate via group CV on train.csv, evaluate once on held-out test.csv, and save."""
    train_path = processed_dir / "train.csv"
    test_path = processed_dir / "test.csv"
    if not train_path.exists() or not test_path.exists():
        raise FileNotFoundError(
            f"Processed dataset splits not found in {processed_dir}. Run dataset preparation first."
        )

    train_df = pd.read_csv(train_path)
    test_df = pd.read_csv(test_path)

    feature_cols = list(FEATURE_NAMES)
    cv_metrics = _run_group_cv(train_df, feature_cols, seed)
    phishing_thr, suspicious_thr, cv_tuning = _tune_thresholds_on_cv(train_df, feature_cols, seed)
    logger.info(
        "5-fold train group CV -> Precision: %.4f | Recall: %.4f | F1: %.4f (+/- %.4f) | ROC-AUC: %.4f | Tuned thresholds: susp=%.2f phish=%.2f",
        cv_metrics["precision_mean"],
        cv_metrics["recall_mean"],
        cv_metrics["f1_mean"],
        cv_metrics["f1_std"],
        cv_metrics["roc_auc_mean"],
        suspicious_thr,
        phishing_thr,
    )

    x_train = train_df[feature_cols].astype(float)
    y_train = train_df["label"].astype(int)
    x_test = test_df[feature_cols].astype(float)
    y_test = test_df["label"].astype(int)

    model = _build_classifier(seed)
    model.fit(x_train, y_train)

    y_prob = model.predict_proba(x_test)[:, 1]
    y_pred = (y_prob >= phishing_thr).astype(int)

    cm = confusion_matrix(y_test, y_pred, labels=[0, 1])
    tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))
    fpr = round(float(fp / (fp + tn)), 4) if (fp + tn) else 0.0

    metrics = {
        "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
        "precision": round(float(precision_score(y_test, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_test, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_test, y_pred, zero_division=0)), 4),
        "false_positive_rate": fpr,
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

    importances = _extract_feature_importances(model, feature_cols)
    algorithm_name, hyperparameters = _describe_classifier()
    benign_stats = _compute_benign_stats(train_df)

    models_dir.mkdir(parents=True, exist_ok=True)
    model_path = models_dir / "phishing_rf_v1.joblib"
    config_path = models_dir / "model_config.json"

    joblib.dump(model, model_path, compress=3)

    config_payload: dict[str, object] = {
        "model_version": MODEL_VERSION,
        "algorithm": algorithm_name,
        "trained_at_utc": datetime.now(timezone.utc).isoformat(),
        "random_seed": seed,
        "feature_names": feature_cols,
        "hyperparameters": hyperparameters,
        "thresholds": {
            "phishing": phishing_thr,
            "suspicious": suspicious_thr,
        },
        "cv_tuning": cv_tuning,
        "feature_importances": importances,
        "benign_training_stats": benign_stats,
        "cv_metrics": cv_metrics,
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
