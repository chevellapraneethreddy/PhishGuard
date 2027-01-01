"""Safe model retraining, candidate comparison, and gated promotion workflow.

Rules enforced:
- Only admin-confirmed false-positive reports (`status == 'resolved_allowlisted'`)
  are eligible as benign training feedback; pending/reviewed/dismissed reports are ignored.
- Held-out `test.csv` remains untouched and domain-separated (`0` group overlap).
- Candidate models are saved separately under `models/candidates/<version>/`.
- Production promotion requires explicit approval AND non-regressing test F1/ROC-AUC.
"""

from __future__ import annotations

import argparse
import json
import logging
import re
import shutil
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

import joblib
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sqlalchemy import select

from backend.app.config import MODELS_DIR, PROCESSED_DATASETS_DIR, get_settings
from backend.app.database.db import create_db_engine, create_session_factory
from backend.app.database.models import FalsePositiveReport
from backend.app.ml.features import (
    FEATURE_NAMES,
    compute_registrable_domain,
    extract_features_from_normalized,
)
from backend.app.ml.train import (
    DEFAULT_PHISHING_THRESHOLD,
    DEFAULT_SUSPICIOUS_THRESHOLD,
    RANDOM_SEED,
    _build_classifier,
    _compute_benign_stats,
    _describe_classifier,
    _extract_feature_importances,
    _run_group_cv,
    _tune_thresholds_on_cv,
)
from backend.app.ml.url_validator import URLValidationError, validate_and_normalize_url

logger = logging.getLogger(__name__)


class RetrainingError(RuntimeError):
    """Raised when retraining or promotion violates safety gates."""


_CANDIDATE_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def validate_candidate_version(version: str) -> str:
    """Validate candidate model version names to block path traversal and invalid characters."""
    if not isinstance(version, str):
        raise RetrainingError("Candidate version must be a string.")
    cleaned = version.strip()
    if (
        not cleaned
        or cleaned in {".", ".."}
        or ".." in cleaned
        or "/" in cleaned
        or "\\" in cleaned
        or not _CANDIDATE_VERSION_RE.fullmatch(cleaned)
    ):
        raise RetrainingError(
            f"Invalid candidate version '{version}'. Use 1-64 characters matching [A-Za-z0-9._-] without path separators or '..'."
        )
    return cleaned


def _resolve_candidate_dir(models_dir: Path, version_name: str) -> Path:
    """Resolve candidate directory safely beneath models/candidates."""
    validated = validate_candidate_version(version_name)
    candidates_root = (models_dir / "candidates").resolve()
    target = (candidates_root / validated).resolve()
    if target.parent != candidates_root:
        raise RetrainingError(f"Invalid candidate path for version '{version_name}'.")
    return target


@dataclass(frozen=True)
class RetrainReport:
    """Summary of a candidate retraining run and comparison against active model."""

    candidate_version: str
    candidate_dir: str
    active_version: str | None
    approved_feedback_total: int
    approved_feedback_added: int
    feedback_skipped_test_leakage: int
    feedback_skipped_duplicates: int
    feedback_skipped_invalid: int
    cv_metrics: dict[str, object]
    candidate_metrics: dict[str, object]
    active_metrics: dict[str, object] | None
    f1_delta: float | None
    eligible_for_promotion: bool
    rejection_reason: str | None


def _evaluate_model_on_split(
    model,
    x_df: pd.DataFrame,
    y_series: pd.Series,
    train_len: int,
    threshold: float = 0.5,
) -> dict[str, object]:
    """Compute held-out test metrics and confusion matrix at a given decision threshold."""
    y_prob = model.predict_proba(x_df)[:, 1]
    y_pred = (y_prob >= threshold).astype(int)
    cm = confusion_matrix(y_series, y_pred, labels=[0, 1])
    tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))
    fpr = round(float(fp / (fp + tn)), 4) if (fp + tn) else 0.0
    return {
        "accuracy": round(float(accuracy_score(y_series, y_pred)), 4),
        "precision": round(float(precision_score(y_series, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_series, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_series, y_pred, zero_division=0)), 4),
        "false_positive_rate": fpr,
        "roc_auc": round(float(roc_auc_score(y_series, y_prob)), 4),
        "confusion_matrix": {
            "labels": ["benign (0)", "phishing (1)"],
            "matrix": [[tn, fp], [fn, tp]],
            "tn": tn,
            "fp": fp,
            "fn": fn,
            "tp": tp,
        },
        "test_samples": int(len(y_series)),
        "train_samples": int(train_len),
    }


def _load_approved_feedback_rows(
    database_url: str | None,
    existing_urls: set[str],
    test_groups: set[str],
) -> tuple[list[dict[str, object]], int, int, int, int]:
    """Extract confirmed allowlisted FP reports from SQLite without leaking test domains."""
    if not database_url:
        return [], 0, 0, 0, 0

    engine = create_db_engine(database_url)
    try:
        sf = create_session_factory(engine)
        with sf() as db:
            # Check table existence safely for fresh DBs.
            try:
                approved_reports = list(
                    db.scalars(
                        select(FalsePositiveReport).where(
                            FalsePositiveReport.status == "resolved_allowlisted"
                        )
                    ).all()
                )
            except Exception:
                return [], 0, 0, 0, 0
    finally:
        engine.dispose()

    added_rows: list[dict[str, object]] = []
    skipped_leakage = 0
    skipped_dups = 0
    skipped_invalid = 0
    seen = set(existing_urls)

    for rep in approved_reports:
        try:
            norm = validate_and_normalize_url(rep.normalized_url or rep.url)
        except URLValidationError:
            skipped_invalid += 1
            continue

        group = compute_registrable_domain(norm.hostname, norm.is_ip_hostname)
        if group in test_groups:
            skipped_leakage += 1
            continue

        if norm.normalized_url in seen:
            skipped_dups += 1
            continue

        seen.add(norm.normalized_url)
        feat_res = extract_features_from_normalized(norm)
        row: dict[str, object] = {
            "url": norm.normalized_url,
            "hostname": norm.hostname,
            "group": group,
            "label": 0,
            "source": "approved_fp_feedback",
        }
        row.update(feat_res.features)
        added_rows.append(row)

    return added_rows, len(approved_reports), skipped_leakage, skipped_dups, skipped_invalid


def retrain_candidate(
    *,
    candidate_version: str | None = None,
    processed_dir: Path = PROCESSED_DATASETS_DIR,
    models_dir: Path = MODELS_DIR,
    database_url: str | None = None,
    seed: int = RANDOM_SEED,
) -> RetrainReport:
    """Train a candidate model on train.csv + confirmed FP feedback and compare against active."""
    version_name = (
        validate_candidate_version(candidate_version)
        if candidate_version is not None
        else f"gb-candidate-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
    )
    candidate_dir = _resolve_candidate_dir(models_dir, version_name)

    train_path = processed_dir / "train.csv"
    test_path = processed_dir / "test.csv"
    if not train_path.exists() or not test_path.exists():
        raise FileNotFoundError(
            f"Processed dataset splits not found in {processed_dir}. Run dataset preparation first."
        )

    train_df = pd.read_csv(train_path)
    test_df = pd.read_csv(test_path)
    feature_cols = list(FEATURE_NAMES)

    existing_urls = set(train_df["url"].astype(str))
    test_groups = set(test_df["group"].astype(str))

    feedback_rows, fb_total, fb_leak, fb_dups, fb_invalid = _load_approved_feedback_rows(
        database_url=database_url,
        existing_urls=existing_urls,
        test_groups=test_groups,
    )
    if feedback_rows:
        fb_df = pd.DataFrame(feedback_rows)
        augmented_train_df = pd.concat([train_df, fb_df], ignore_index=True)
    else:
        augmented_train_df = train_df

    assert (
        len(set(augmented_train_df["group"].astype(str)) & test_groups) == 0
    ), "Train/test domain leakage detected in retraining!"

    cv_metrics = _run_group_cv(augmented_train_df, feature_cols, seed)
    cand_phish_thr, cand_susp_thr, cv_tuning = _tune_thresholds_on_cv(
        augmented_train_df, feature_cols, seed
    )

    x_train = augmented_train_df[feature_cols].astype(float)
    y_train = augmented_train_df["label"].astype(int)
    x_test = test_df[feature_cols].astype(float)
    y_test = test_df["label"].astype(int)

    candidate_model = _build_classifier(seed)
    candidate_model.fit(x_train, y_train)
    candidate_metrics = _evaluate_model_on_split(
        candidate_model, x_test, y_test, len(augmented_train_df), threshold=cand_phish_thr
    )

    # Compare against active production model on the exact same held-out test set.
    active_model_path = models_dir / "phishing_rf_v1.joblib"
    active_config_path = models_dir / "model_config.json"
    active_version: str | None = None
    active_metrics: dict[str, object] | None = None
    f1_delta: float | None = None
    eligible = True
    rejection_reason: str | None = None

    if active_model_path.exists() and active_config_path.exists():
        active_cfg = json.loads(active_config_path.read_text(encoding="utf-8"))
        active_version = str(active_cfg.get("model_version"))
        active_model = joblib.load(active_model_path)
        active_cols = list(active_cfg.get("feature_names", feature_cols))
        active_thr = float(
            active_cfg.get("thresholds", {}).get("phishing", DEFAULT_PHISHING_THRESHOLD)
        )
        active_metrics = _evaluate_model_on_split(
            active_model,
            test_df[active_cols].astype(float),
            y_test,
            int(active_cfg.get("evaluation_metrics", {}).get("train_samples", len(train_df))),
            threshold=active_thr,
        )
        cand_f1 = float(candidate_metrics["f1_score"])
        act_f1 = float(active_metrics["f1_score"])
        cand_auc = float(candidate_metrics["roc_auc"])
        act_auc = float(active_metrics["roc_auc"])
        f1_delta = round(cand_f1 - act_f1, 4)

        if cand_f1 < act_f1:
            eligible = False
            rejection_reason = (
                f"Candidate F1 ({cand_f1:.4f}) is lower than active model F1 ({act_f1:.4f})."
            )
        elif cand_auc < act_auc - 0.005:
            eligible = False
            rejection_reason = (
                f"Candidate ROC-AUC ({cand_auc:.4f}) regressed beyond tolerance vs active ({act_auc:.4f})."
            )

    candidate_dir.mkdir(parents=True, exist_ok=True)

    importances = _extract_feature_importances(candidate_model, feature_cols)
    algorithm_name, hyperparameters = _describe_classifier()
    benign_stats = _compute_benign_stats(augmented_train_df)

    joblib.dump(candidate_model, candidate_dir / "model.joblib", compress=3)
    candidate_config = {
        "model_version": version_name,
        "algorithm": algorithm_name,
        "trained_at_utc": datetime.now(timezone.utc).isoformat(),
        "random_seed": seed,
        "feature_names": feature_cols,
        "hyperparameters": hyperparameters,
        "thresholds": {
            "phishing": cand_phish_thr,
            "suspicious": cand_susp_thr,
        },
        "cv_tuning": cv_tuning,
        "feature_importances": importances,
        "benign_training_stats": benign_stats,
        "cv_metrics": cv_metrics,
        "evaluation_metrics": candidate_metrics,
        "retraining_audit": {
            "approved_feedback_total": fb_total,
            "approved_feedback_added": len(feedback_rows),
            "feedback_skipped_test_leakage": fb_leak,
            "feedback_skipped_duplicates": fb_dups,
            "feedback_skipped_invalid": fb_invalid,
            "compared_against_active_version": active_version,
            "active_metrics": active_metrics,
            "f1_delta": f1_delta,
            "eligible_for_promotion": eligible,
            "rejection_reason": rejection_reason,
        },
    }
    (candidate_dir / "model_config.json").write_text(
        json.dumps(candidate_config, indent=2), encoding="utf-8"
    )

    return RetrainReport(
        candidate_version=version_name,
        candidate_dir=str(candidate_dir),
        active_version=active_version,
        approved_feedback_total=fb_total,
        approved_feedback_added=len(feedback_rows),
        feedback_skipped_test_leakage=fb_leak,
        feedback_skipped_duplicates=fb_dups,
        feedback_skipped_invalid=fb_invalid,
        cv_metrics=cv_metrics,
        candidate_metrics=candidate_metrics,
        active_metrics=active_metrics,
        f1_delta=f1_delta,
        eligible_for_promotion=eligible,
        rejection_reason=rejection_reason,
    )


def promote_candidate(
    *,
    candidate_version: str,
    approved: bool,
    models_dir: Path = MODELS_DIR,
) -> dict[str, str]:
    """Promote an eligible candidate model to production only with explicit approval."""
    if not approved:
        raise RetrainingError(
            "Model promotion requires explicit approval (--approve)."
        )

    candidate_version = validate_candidate_version(candidate_version)
    candidate_dir = _resolve_candidate_dir(models_dir, candidate_version)
    cand_model = candidate_dir / "model.joblib"
    cand_config_path = candidate_dir / "model_config.json"
    if not cand_model.exists() or not cand_config_path.exists():
        raise FileNotFoundError(f"Candidate artifacts not found in {candidate_dir}")

    cand_cfg = json.loads(cand_config_path.read_text(encoding="utf-8"))
    audit = cand_cfg.get("retraining_audit", {})
    if not audit.get("eligible_for_promotion", False):
        reason = audit.get("rejection_reason") or "Candidate did not pass performance gate."
        raise RetrainingError(f"Promotion blocked: {reason}")

    active_model = models_dir / "phishing_rf_v1.joblib"
    active_config = models_dir / "model_config.json"
    archived_version: str | None = None

    if active_model.exists() and active_config.exists():
        active_cfg = json.loads(active_config.read_text(encoding="utf-8"))
        archived_version = str(active_cfg.get("model_version", "previous"))
        archive_dir = models_dir / "archive" / archived_version
        archive_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(active_model, archive_dir / "model.joblib")
        shutil.copy2(active_config, archive_dir / "model_config.json")

    shutil.copy2(cand_model, active_model)
    shutil.copy2(cand_config_path, active_config)
    logger.info("Promoted candidate %s to active model (archived %s)", candidate_version, archived_version)
    return {
        "promoted_version": candidate_version,
        "archived_previous_version": archived_version or "none",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="PhishGuard safe retraining & promotion CLI")
    parser.add_argument("--candidate-version", default=None, help="Explicit version name for candidate")
    parser.add_argument(
        "--database-url",
        default=None,
        help="SQLite URL for reading approved false-positive feedback (defaults to app settings)",
    )
    parser.add_argument("--promote", default=None, help="Candidate version to promote to production")
    parser.add_argument(
        "--approve",
        action="store_true",
        help="Explicit human approval required when promoting a candidate model",
    )
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    if args.promote:
        res = promote_candidate(candidate_version=args.promote, approved=args.approve)
        print(json.dumps(res, indent=2))
        return

    db_url = args.database_url or get_settings().database_url
    report = retrain_candidate(
        candidate_version=args.candidate_version,
        database_url=db_url,
    )
    print(json.dumps(asdict(report), indent=2))


if __name__ == "__main__":
    main()
