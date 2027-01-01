"""Day 4 tests for safe model retraining, feedback filtering, and gated promotion."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pandas as pd
import pytest

from backend.app.config import MODELS_DIR, PROCESSED_DATASETS_DIR
from backend.app.database.db import create_db_engine, create_session_factory, init_db
from backend.app.database.models import FalsePositiveReport
from backend.app.ml.retrain import (
    RetrainingError,
    promote_candidate,
    retrain_candidate,
    validate_candidate_version,
)


def _copy_small_splits(dest_processed: Path) -> tuple[str, str]:
    """Create small deterministic train/test CSV slices for fast retraining tests."""
    dest_processed.mkdir(parents=True, exist_ok=True)
    full_train = pd.read_csv(PROCESSED_DATASETS_DIR / "train.csv")
    full_test = pd.read_csv(PROCESSED_DATASETS_DIR / "test.csv")

    train_sub = pd.concat(
        [full_train[full_train["label"] == 0].head(120), full_train[full_train["label"] == 1].head(120)],
        ignore_index=True,
    )
    test_sub = pd.concat(
        [full_test[full_test["label"] == 0].head(40), full_test[full_test["label"] == 1].head(40)],
        ignore_index=True,
    )
    train_sub.to_csv(dest_processed / "train.csv", index=False)
    test_sub.to_csv(dest_processed / "test.csv", index=False)

    # Return a test-set URL/domain so we can verify leakage filtering.
    test_url = str(test_sub.iloc[0]["url"])
    return test_url, str(train_sub.iloc[0]["url"])


def test_retraining_filters_unapproved_feedback_and_prevents_test_leakage(
    tmp_path: Path,
) -> None:
    """Only resolved_allowlisted non-test-domain reports enter candidate training."""
    proc_dir = tmp_path / "processed"
    models_dir = tmp_path / "models"
    models_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(MODELS_DIR / "phishing_rf_v1.joblib", models_dir / "phishing_rf_v1.joblib")
    shutil.copy2(MODELS_DIR / "model_config.json", models_dir / "model_config.json")

    test_url, _ = _copy_small_splits(proc_dir)

    db_url = f"sqlite:///{(tmp_path / 'retrain.db').as_posix()}"
    engine = create_db_engine(db_url)
    init_db(engine)
    sf = create_session_factory(engine)
    with sf() as db:
        db.add_all(
            [
                # Should be INCLUDED (resolved_allowlisted & non-test domain)
                FalsePositiveReport(
                    url="https://docs.approved-feedback.example.org/guide",
                    normalized_url="https://docs.approved-feedback.example.org/guide",
                    hostname="docs.approved-feedback.example.org",
                    reported_verdict="phishing",
                    reason="Approved documentation portal",
                    status="resolved_allowlisted",
                ),
                # Should be SKIPPED due to test-domain leakage guard
                FalsePositiveReport(
                    url=test_url,
                    normalized_url=test_url,
                    hostname=test_url.split("/")[2],
                    reported_verdict="phishing",
                    reason="Overlaps held-out test set",
                    status="resolved_allowlisted",
                ),
                # Should be IGNORED (pending / reviewed / dismissed are not confirmed benign)
                FalsePositiveReport(
                    url="https://unverified-pending.example.com/",
                    normalized_url="https://unverified-pending.example.com/",
                    hostname="unverified-pending.example.com",
                    reported_verdict="phishing",
                    reason="Unverified user claim",
                    status="pending",
                ),
                FalsePositiveReport(
                    url="https://dismissed-phish.example.com/",
                    normalized_url="https://dismissed-phish.example.com/",
                    hostname="dismissed-phish.example.com",
                    reported_verdict="phishing",
                    reason="Actually phishing",
                    status="dismissed",
                ),
            ]
        )
        db.commit()
    engine.dispose()

    report = retrain_candidate(
        candidate_version="gb-cand-test-1",
        processed_dir=proc_dir,
        models_dir=models_dir,
        database_url=db_url,
    )

    assert report.approved_feedback_total == 2
    assert report.approved_feedback_added == 1
    assert report.feedback_skipped_test_leakage == 1
    cand_dir = models_dir / "candidates" / "gb-cand-test-1"
    assert (cand_dir / "model.joblib").exists()
    assert (cand_dir / "model_config.json").exists()

    # Active production config must remain untouched until explicit promotion
    expected_active = json.loads((MODELS_DIR / "model_config.json").read_text(encoding="utf-8"))["model_version"]
    active_cfg = json.loads((models_dir / "model_config.json").read_text(encoding="utf-8"))
    assert active_cfg["model_version"] == expected_active


def test_promotion_requires_approval_and_blocks_regressing_candidate(
    tmp_path: Path,
) -> None:
    """Promotion refuses unapproved runs and refuses candidates worse than active model."""
    proc_dir = tmp_path / "processed"
    models_dir = tmp_path / "models"
    models_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(MODELS_DIR / "phishing_rf_v1.joblib", models_dir / "phishing_rf_v1.joblib")
    shutil.copy2(MODELS_DIR / "model_config.json", models_dir / "model_config.json")
    _copy_small_splits(proc_dir)

    report = retrain_candidate(
        candidate_version="gb-cand-gate",
        processed_dir=proc_dir,
        models_dir=models_dir,
        database_url=None,
    )

    # 1. Refuses without --approve
    with pytest.raises(RetrainingError, match="explicit approval"):
        promote_candidate(
            candidate_version="gb-cand-gate",
            approved=False,
            models_dir=models_dir,
        )

    # 2. Force candidate config to look worse than active and verify gate blocks it
    cand_cfg_path = models_dir / "candidates" / "gb-cand-gate" / "model_config.json"
    cand_cfg = json.loads(cand_cfg_path.read_text(encoding="utf-8"))
    cand_cfg["retraining_audit"]["eligible_for_promotion"] = False
    cand_cfg["retraining_audit"]["rejection_reason"] = "Candidate F1 lower than active."
    cand_cfg_path.write_text(json.dumps(cand_cfg, indent=2), encoding="utf-8")

    with pytest.raises(RetrainingError, match="Promotion blocked"):
        promote_candidate(
            candidate_version="gb-cand-gate",
            approved=True,
            models_dir=models_dir,
        )

    # 3. Mark eligible and promote -> archives active and updates production artifacts
    cand_cfg["retraining_audit"]["eligible_for_promotion"] = True
    cand_cfg["retraining_audit"]["rejection_reason"] = None
    cand_cfg_path.write_text(json.dumps(cand_cfg, indent=2), encoding="utf-8")

    expected_active = json.loads((MODELS_DIR / "model_config.json").read_text(encoding="utf-8"))["model_version"]
    promoted = promote_candidate(
        candidate_version="gb-cand-gate",
        approved=True,
        models_dir=models_dir,
    )
    assert promoted["promoted_version"] == "gb-cand-gate"
    assert promoted["archived_previous_version"] == expected_active
    assert (models_dir / "archive" / expected_active / "model.joblib").exists()

    new_active_cfg = json.loads((models_dir / "model_config.json").read_text(encoding="utf-8"))
    assert new_active_cfg["model_version"] == "gb-cand-gate"
    assert report.candidate_metrics["test_samples"] == 80


@pytest.mark.parametrize(
    "bad_version",
    [
        "",
        "   ",
        ".",
        "..",
        "../escape",
        "..\\escape",
        "dir/sub",
        "dir\\sub",
        "v1..2",
        "invalid name",
        "bad@version",
        "-leading-dash",
    ],
)
def test_candidate_version_rejects_path_traversal_and_invalid_chars(
    tmp_path: Path, bad_version: str
) -> None:
    """Candidate version validation blocks path traversal, separators, and unsafe characters."""
    with pytest.raises(RetrainingError):
        validate_candidate_version(bad_version)

    with pytest.raises(RetrainingError):
        retrain_candidate(
            candidate_version=bad_version,
            processed_dir=tmp_path / "processed",
            models_dir=tmp_path / "models",
        )

    with pytest.raises(RetrainingError):
        promote_candidate(
            candidate_version=bad_version,
            approved=True,
            models_dir=tmp_path / "models",
        )
