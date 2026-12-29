"""FastAPI route definitions for PhishGuard (Day 1 + Day 2)."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.app.cache import URLScanCache
from backend.app.database.db import check_db_health
from backend.app.database.lists import normalize_list_pattern, resolve_list_decision
from backend.app.database.models import ListEntry, ScanRecord
from backend.app.ml.features import extract_features_from_normalized
from backend.app.ml.predictor import PhishingPredictor
from backend.app.ml.url_validator import URLValidationError, validate_and_normalize_url
from backend.app.schemas import (
    HealthResponse,
    ListDeleteResponse,
    ListEntriesResponse,
    ListEntryCreate,
    ListEntryResponse,
    URLCheckRequest,
    URLCheckResponse,
)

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


def _get_cache(request: Request) -> URLScanCache:
    """Return the application URLScanCache instance."""
    return request.app.state.cache


def _invalidate_cache_for_entry(cache: URLScanCache, entry_type: str, pattern: str) -> int:
    """Invalidate cached predictions affected by a URL or domain list mutation."""
    if entry_type == "url":
        return cache.invalidate_url(pattern)
    if entry_type == "domain":
        return cache.invalidate_domain(pattern)
    return 0


def _persist_scan(
    db: Session,
    *,
    input_url: str,
    normalized_url: str,
    hostname: str,
    verdict: str,
    risk_score: float,
    model_version: str,
    reasons: list[str],
    features: dict[str, float],
    decision_source: str,
    cached: bool,
    checked_at: datetime,
) -> ScanRecord:
    """Persist a scan outcome into SQLite scan_history."""
    record = ScanRecord(
        input_url=input_url,
        normalized_url=normalized_url,
        hostname=hostname,
        verdict=verdict,
        risk_score=risk_score,
        model_version=model_version,
        reasons_json=json.dumps(reasons),
        features_json=json.dumps(features),
        decision_source=decision_source,
        cached=cached,
        created_at=checked_at,
    )
    try:
        db.add(record)
        db.commit()
        db.refresh(record)
        return record
    except Exception as exc:
        db.rollback()
        logger.exception("Failed to persist scan record to SQLite.")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to persist scan verdict.",
        ) from exc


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
    cache: URLScanCache = Depends(_get_cache),
) -> URLCheckResponse:
    """Validate a URL, apply allow/block lists, check cache, score with ML, and log."""
    try:
        norm = validate_and_normalize_url(payload.url)
    except URLValidationError as exc:
        logger.info("Rejected invalid URL submission: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc

    checked_at = datetime.now(timezone.utc)

    # 1. Database-backed allow/block list precedence (allow overrides block).
    list_decision = resolve_list_decision(
        db=db,
        normalized_url=norm.normalized_url,
        hostname=norm.hostname,
    )
    if list_decision is not None:
        features = extract_features_from_normalized(norm).features
        record = _persist_scan(
            db,
            input_url=payload.url,
            normalized_url=norm.normalized_url,
            hostname=norm.hostname,
            verdict=list_decision.verdict,
            risk_score=list_decision.risk_score,
            model_version=predictor.model_version,
            reasons=list_decision.reasons,
            features=features,
            decision_source=list_decision.decision_source,
            cached=False,
            checked_at=checked_at,
        )
        return URLCheckResponse(
            scan_id=record.id,
            url=record.input_url,
            normalized_url=record.normalized_url,
            hostname=record.hostname,
            verdict=record.verdict,
            risk_score=record.risk_score,
            model_version=record.model_version,
            reasons=list_decision.reasons,
            features=features,
            checked_at=checked_at,
            decision_source=list_decision.decision_source,
            cached=False,
        )

    # 2. Check TTL cache for repeated model predictions.
    cached_hit = cache.get(norm.normalized_url, predictor.model_version)
    if cached_hit is not None:
        record = _persist_scan(
            db,
            input_url=payload.url,
            normalized_url=cached_hit.normalized_url,
            hostname=cached_hit.hostname,
            verdict=cached_hit.verdict,
            risk_score=cached_hit.risk_score,
            model_version=cached_hit.model_version,
            reasons=cached_hit.reasons,
            features=cached_hit.features,
            decision_source=cached_hit.decision_source,
            cached=True,
            checked_at=checked_at,
        )
        return URLCheckResponse(
            scan_id=record.id,
            url=record.input_url,
            normalized_url=record.normalized_url,
            hostname=record.hostname,
            verdict=record.verdict,
            risk_score=record.risk_score,
            model_version=record.model_version,
            reasons=cached_hit.reasons,
            features=cached_hit.features,
            checked_at=checked_at,
            decision_source=cached_hit.decision_source,
            cached=True,
        )

    # 3. ML prediction + independent heuristic safeguards.
    try:
        prediction = predictor.predict_normalized(norm, raw_url=payload.url)
    except Exception as exc:
        logger.exception("Unexpected error during URL prediction.")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal error while evaluating URL.",
        ) from exc

    cache.set(
        normalized_url=prediction.normalized_url,
        hostname=prediction.hostname,
        verdict=prediction.verdict,
        risk_score=prediction.risk_score,
        model_version=prediction.model_version,
        reasons=prediction.reasons,
        features=prediction.features,
        decision_source=prediction.decision_source,
    )

    record = _persist_scan(
        db,
        input_url=prediction.input_url,
        normalized_url=prediction.normalized_url,
        hostname=prediction.hostname,
        verdict=prediction.verdict,
        risk_score=prediction.risk_score,
        model_version=prediction.model_version,
        reasons=prediction.reasons,
        features=prediction.features,
        decision_source=prediction.decision_source,
        cached=False,
        checked_at=checked_at,
    )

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
        decision_source=prediction.decision_source,
        cached=False,
    )


@router.get(
    "/api/v1/lists",
    response_model=ListEntriesResponse,
    tags=["lists"],
)
def get_list_entries(
    list_type: Literal["allow", "block"] | None = Query(default=None),
    entry_type: Literal["url", "domain"] | None = Query(default=None),
    db: Session = Depends(_get_db),
) -> ListEntriesResponse:
    """View database-backed allow and block list entries."""
    stmt = select(ListEntry).order_by(ListEntry.id.asc())
    if list_type is not None:
        stmt = stmt.where(ListEntry.list_type == list_type)
    if entry_type is not None:
        stmt = stmt.where(ListEntry.entry_type == entry_type)

    rows = list(db.scalars(stmt).all())
    items = [ListEntryResponse.model_validate(row) for row in rows]
    return ListEntriesResponse(items=items, total=len(items))


@router.post(
    "/api/v1/lists",
    response_model=ListEntryResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["lists"],
)
def add_list_entry(
    payload: ListEntryCreate,
    db: Session = Depends(_get_db),
    cache: URLScanCache = Depends(_get_cache),
) -> ListEntryResponse:
    """Add a normalized URL or domain entry to the allow or block list."""
    try:
        pattern = normalize_list_pattern(payload.entry_type, payload.value)
    except URLValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc

    entry = ListEntry(
        list_type=payload.list_type,
        entry_type=payload.entry_type,
        pattern=pattern,
        reason=payload.reason.strip() if payload.reason else None,
        created_at=datetime.now(timezone.utc),
    )
    try:
        db.add(entry)
        db.commit()
        db.refresh(entry)
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"{payload.list_type} {payload.entry_type} entry '{pattern}' already exists.",
        ) from exc

    _invalidate_cache_for_entry(cache, entry.entry_type, entry.pattern)
    return ListEntryResponse.model_validate(entry)


@router.delete(
    "/api/v1/lists/{entry_id}",
    response_model=ListDeleteResponse,
    tags=["lists"],
)
def delete_list_entry(
    entry_id: int,
    db: Session = Depends(_get_db),
    cache: URLScanCache = Depends(_get_cache),
) -> ListDeleteResponse:
    """Remove an allow or block list entry by ID and invalidate matching cache entries."""
    entry = db.get(ListEntry, entry_id)
    if entry is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"List entry {entry_id} not found.",
        )

    entry_type = entry.entry_type
    pattern = entry.pattern
    db.delete(entry)
    db.commit()

    invalidated = _invalidate_cache_for_entry(cache, entry_type, pattern)
    return ListDeleteResponse(
        deleted=True,
        id=entry_id,
        invalidated_cache_entries=invalidated,
    )
