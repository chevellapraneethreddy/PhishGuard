"""FastAPI route definitions for PhishGuard Day 1."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from backend.app.database.db import check_db_health
from backend.app.database.models import ScanRecord
from backend.app.ml.predictor import PhishingPredictor
from backend.app.ml.url_validator import URLValidationError
from backend.app.schemas import HealthResponse, URLCheckRequest, URLCheckResponse

logger = logging.getLogger(__name__)

router = APIRouter()


def _get_db(request: Request):
    """Yield a SQLAlchemy session from app state."""
    session_factory = request.app.state.session_factory
    db = session_factory()
    try:
        yield db
    finally:
        db.close()


def _get_predictor(request: Request) -> PhishingPredictor:
    """Return the loaded PhishingPredictor or raise 503 if unavailable."""
    predictor: PhishingPredictor | None = getattr(request.app.state, "predictor", None)
    if predictor is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Prediction model is not loaded.",
        )
    return predictor


@router.get("/health", response_model=HealthResponse, tags=["system"])
def health_check(request: Request) -> HealthResponse:
    """Report API, ML model, and SQLite database readiness."""
    predictor: PhishingPredictor | None = getattr(request.app.state, "predictor", None)
    db_ok = check_db_health(request.app.state.engine)
    model_loaded = predictor is not None
    overall_status = "ok" if (model_loaded and db_ok) else "degraded"
    return HealthResponse(
        status=overall_status,
        model_loaded=model_loaded,
        model_version=predictor.model_version if predictor is not None else None,
        database_ok=db_ok,
    )


@router.post(
    "/api/v1/check",
    response_model=URLCheckResponse,
    status_code=status.HTTP_200_OK,
    tags=["prediction"],
)
def check_url(
    payload: URLCheckRequest,
    db: Session = Depends(_get_db),
    predictor: PhishingPredictor = Depends(_get_predictor),
) -> URLCheckResponse:
    """Validate a URL, predict phishing risk, explain reasons, and persist to SQLite."""
    try:
        prediction = predictor.predict(payload.url)
    except URLValidationError as exc:
        logger.info("Rejected invalid URL submission: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc
    except Exception as exc:
        logger.exception("Unexpected error during URL prediction.")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal error while evaluating URL.",
        ) from exc

    checked_at = datetime.now(timezone.utc)
    record = ScanRecord(
        input_url=prediction.input_url,
        normalized_url=prediction.normalized_url,
        hostname=prediction.hostname,
        verdict=prediction.verdict,
        risk_score=prediction.risk_score,
        model_version=prediction.model_version,
        reasons_json=json.dumps(prediction.reasons),
        features_json=json.dumps(prediction.features),
        created_at=checked_at,
    )
    try:
        db.add(record)
        db.commit()
        db.refresh(record)
    except Exception as exc:
        db.rollback()
        logger.exception("Failed to persist scan record to SQLite.")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to persist scan verdict.",
        ) from exc

    return URLCheckResponse(
        scan_id=record.id,
        url=record.input_url,
        normalized_url=record.normalized_url,
        hostname=record.hostname,
        verdict=record.verdict,
        risk_score=record.risk_score,
        model_version=record.model_version,
        reasons=prediction.reasons,
        features=prediction.features,
        checked_at=checked_at,
    )
