"""FastAPI route definitions for PhishGuard (Day 1 + Day 2 + Day 3)."""

from __future__ import annotations

import json
import logging
import math
from datetime import datetime, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import case, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.app.cache import URLScanCache
from backend.app.database.db import check_db_health
from backend.app.database.lists import normalize_list_pattern, resolve_list_decision
from backend.app.database.models import FalsePositiveReport, ListEntry, ScanRecord
from backend.app.ml.features import extract_features_from_normalized
from backend.app.ml.predictor import PhishingPredictor
from backend.app.ml.url_validator import URLValidationError, validate_and_normalize_url
from backend.app.security import enforce_rate_limit, require_admin_auth, require_scan_auth
from backend.app.schemas import (
    FalsePositiveReportCreate,
    FalsePositiveReportResponse,
    FalsePositiveReportsResponse,
    FalsePositiveReportUpdate,
    HealthResponse,
    ListDeleteResponse,
    ListEntriesResponse,
    ListEntryCreate,
    ListEntryResponse,
    ModelInfoResponse,
    OverviewStatsResponse,
    ReportStatus,
    ScanHistoryItem,
    ScanHistoryResponse,
    TopFlaggedDomainItem,
    TopFlaggedDomainsResponse,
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


def _serialize_scan_record(record: ScanRecord) -> ScanHistoryItem:
    """Convert a ScanRecord ORM row into a sanitized ScanHistoryItem schema."""
    try:
        reasons = json.loads(record.reasons_json)
        if not isinstance(reasons, list):
            reasons = [str(reasons)]
    except Exception:
        reasons = []

    raw_verdict = (record.verdict or "").strip().lower()
    verdict = raw_verdict if raw_verdict in {"legitimate", "suspicious", "phishing"} else "unknown"

    try:
        score = float(record.risk_score)
        if not math.isfinite(score):
            score = 0.0
        score = min(1.0, max(0.0, score))
    except (TypeError, ValueError):
        score = 0.0

    normalized_url = (record.normalized_url or record.input_url or "").strip() or "unknown"
    input_url = (record.input_url or normalized_url).strip()
    hostname = (record.hostname or "").strip() or "unknown"
    model_version = (record.model_version or "").strip() or "unknown"
    decision_source = (record.decision_source or "").strip() or "ml_model"

    return ScanHistoryItem(
        id=record.id,
        url=input_url,
        normalized_url=normalized_url,
        hostname=hostname,
        verdict=verdict,
        risk_score=score,
        model_version=model_version,
        reasons=[str(r) for r in reasons],
        decision_source=decision_source,
        cached=bool(record.cached),
        created_at=record.created_at,
    )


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
    """Report API, ML model, and SQLite database liveness."""
    predictor: PhishingPredictor | None = getattr(request.app.state, "predictor", None)
    db_ok = check_db_health(request.app.state.engine)
    model_loaded = predictor is not None
    overall_status = "ok" if (model_loaded and db_ok) else "degraded"
    return HealthResponse(
        status=overall_status,
        model_loaded=model_loaded,
        model_version=predictor.model_version if predictor is not None else None,
        database_ok=db_ok,
        auth_enabled=bool(request.app.state.settings.auth_enabled),
    )


@router.get("/ready", response_model=HealthResponse, tags=["system"])
def readiness_check(request: Request, response: Response) -> HealthResponse:
    """Readiness probe returning 503 if database or ML model is unavailable."""
    predictor: PhishingPredictor | None = getattr(request.app.state, "predictor", None)
    db_ok = check_db_health(request.app.state.engine)
    model_loaded = predictor is not None
    ready = model_loaded and db_ok
    if not ready:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    return HealthResponse(
        status="ok" if ready else "not_ready",
        model_loaded=model_loaded,
        model_version=predictor.model_version if predictor is not None else None,
        database_ok=db_ok,
        auth_enabled=bool(request.app.state.settings.auth_enabled),
    )


@router.post(
    "/api/v1/check",
    response_model=URLCheckResponse,
    status_code=status.HTTP_200_OK,
    dependencies=[Depends(enforce_rate_limit), Depends(require_scan_auth)],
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
    "/api/v1/stats/overview",
    response_model=OverviewStatsResponse,
    dependencies=[Depends(enforce_rate_limit), Depends(require_admin_auth)],
    tags=["dashboard"],
)
def get_overview_stats(db: Session = Depends(_get_db)) -> OverviewStatsResponse:
    """Compute overview counts and recent activity directly from SQLite records."""
    counts_row = db.execute(
        select(
            func.count(ScanRecord.id),
            func.coalesce(func.sum(case((ScanRecord.verdict == "legitimate", 1), else_=0)), 0),
            func.coalesce(func.sum(case((ScanRecord.verdict == "suspicious", 1), else_=0)), 0),
            func.coalesce(func.sum(case((ScanRecord.verdict == "phishing", 1), else_=0)), 0),
        )
    ).one()

    pending_reports = db.scalar(
        select(func.count(FalsePositiveReport.id)).where(FalsePositiveReport.status == "pending")
    ) or 0
    allow_count = db.scalar(
        select(func.count(ListEntry.id)).where(ListEntry.list_type == "allow")
    ) or 0
    block_count = db.scalar(
        select(func.count(ListEntry.id)).where(ListEntry.list_type == "block")
    ) or 0

    recent_rows = list(
        db.scalars(select(ScanRecord).order_by(ScanRecord.id.desc()).limit(10)).all()
    )

    return OverviewStatsResponse(
        total_scans=int(counts_row[0] or 0),
        legitimate_count=int(counts_row[1] or 0),
        suspicious_count=int(counts_row[2] or 0),
        phishing_count=int(counts_row[3] or 0),
        pending_reports_count=int(pending_reports),
        allow_list_count=int(allow_count),
        block_list_count=int(block_count),
        recent_scans=[_serialize_scan_record(r) for r in recent_rows],
    )


@router.get(
    "/api/v1/scans",
    response_model=ScanHistoryResponse,
    dependencies=[Depends(enforce_rate_limit), Depends(require_admin_auth)],
    tags=["dashboard"],
)
def get_scan_history(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    verdict: Literal["legitimate", "suspicious", "phishing"] | None = Query(default=None),
    decision_source: str | None = Query(default=None, max_length=32),
    search: str | None = Query(default=None, max_length=255),
    db: Session = Depends(_get_db),
) -> ScanHistoryResponse:
    """Return paginated, searchable, filterable scan history from SQLite."""
    filters = []
    if verdict is not None:
        filters.append(ScanRecord.verdict == verdict)
    if decision_source is not None and decision_source.strip():
        filters.append(ScanRecord.decision_source == decision_source.strip())
    if search is not None and search.strip():
        escaped = (
            search.strip()
            .lower()
            .replace("\\", "\\\\")
            .replace("%", "\\%")
            .replace("_", "\\_")
        )
        like_pattern = f"%{escaped}%"
        filters.append(
            or_(
                func.lower(ScanRecord.normalized_url).like(like_pattern, escape="\\"),
                func.lower(ScanRecord.hostname).like(like_pattern, escape="\\"),
            )
        )

    count_stmt = select(func.count(ScanRecord.id))
    data_stmt = select(ScanRecord).order_by(ScanRecord.id.desc())
    for cond in filters:
        count_stmt = count_stmt.where(cond)
        data_stmt = data_stmt.where(cond)

    total = int(db.scalar(count_stmt) or 0)
    total_pages = max(1, math.ceil(total / page_size)) if total > 0 else 1
    offset = (page - 1) * page_size
    rows = list(db.scalars(data_stmt.offset(offset).limit(page_size)).all())

    return ScanHistoryResponse(
        items=[_serialize_scan_record(r) for r in rows],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


@router.get(
    "/api/v1/stats/top-flagged-domains",
    response_model=TopFlaggedDomainsResponse,
    dependencies=[Depends(enforce_rate_limit), Depends(require_admin_auth)],
    tags=["dashboard"],
)
def get_top_flagged_domains(
    limit: int = Query(default=10, ge=1, le=50),
    db: Session = Depends(_get_db),
) -> TopFlaggedDomainsResponse:
    """Return frequently flagged phishing domains aggregated from actual scan records."""
    phishing_sum = func.sum(case((ScanRecord.verdict == "phishing", 1), else_=0))
    suspicious_sum = func.sum(case((ScanRecord.verdict == "suspicious", 1), else_=0))

    stmt = (
        select(
            ScanRecord.hostname,
            phishing_sum.label("phishing_count"),
            suspicious_sum.label("suspicious_count"),
            func.count(ScanRecord.id).label("total_scans"),
            func.avg(ScanRecord.risk_score).label("avg_risk_score"),
            func.max(ScanRecord.created_at).label("last_seen_at"),
        )
        .group_by(ScanRecord.hostname)
        .having(phishing_sum > 0)
        .order_by(phishing_sum.desc(), func.avg(ScanRecord.risk_score).desc())
        .limit(limit)
    )

    rows = db.execute(stmt).all()
    items = [
        TopFlaggedDomainItem(
            hostname=row.hostname,
            phishing_count=int(row.phishing_count or 0),
            suspicious_count=int(row.suspicious_count or 0),
            total_scans=int(row.total_scans or 0),
            avg_risk_score=round(float(row.avg_risk_score or 0.0), 4),
            last_seen_at=row.last_seen_at,
        )
        for row in rows
    ]
    return TopFlaggedDomainsResponse(items=items, total=len(items))


@router.post(
    "/api/v1/reports",
    response_model=FalsePositiveReportResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(enforce_rate_limit), Depends(require_scan_auth)],
    tags=["reports"],
)
def create_false_positive_report(
    payload: FalsePositiveReportCreate,
    db: Session = Depends(_get_db),
) -> FalsePositiveReportResponse:
    """Record a user-submitted false-positive verdict report in SQLite."""
    try:
        norm = validate_and_normalize_url(payload.url)
    except URLValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc

    reported_verdict = payload.reported_verdict
    if payload.scan_id is not None:
        scan = db.get(ScanRecord, payload.scan_id)
        if scan is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Referenced scan_id {payload.scan_id} not found.",
            )
        reported_verdict = scan.verdict

    existing_pending = db.scalar(
        select(FalsePositiveReport).where(
            FalsePositiveReport.normalized_url == norm.normalized_url,
            FalsePositiveReport.status == "pending",
        )
    )
    if existing_pending is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"A pending false-positive report (#{existing_pending.id}) already exists for this URL.",
        )

    now = datetime.now(timezone.utc)
    report = FalsePositiveReport(
        url=payload.url.strip(),
        normalized_url=norm.normalized_url,
        hostname=norm.hostname,
        reported_verdict=reported_verdict,
        scan_id=payload.scan_id,
        reason=payload.reason.strip(),
        status="pending",
        admin_notes=None,
        created_at=now,
        updated_at=now,
    )
    db.add(report)
    db.commit()
    db.refresh(report)
    return FalsePositiveReportResponse.model_validate(report)


@router.get(
    "/api/v1/reports",
    response_model=FalsePositiveReportsResponse,
    dependencies=[Depends(enforce_rate_limit), Depends(require_admin_auth)],
    tags=["reports"],
)
def get_false_positive_reports(
    status_filter: ReportStatus | None = Query(default=None, alias="status"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(_get_db),
) -> FalsePositiveReportsResponse:
    """List submitted false-positive reports with pagination and status filter."""
    count_stmt = select(func.count(FalsePositiveReport.id))
    data_stmt = select(FalsePositiveReport).order_by(FalsePositiveReport.id.desc())
    if status_filter is not None:
        count_stmt = count_stmt.where(FalsePositiveReport.status == status_filter)
        data_stmt = data_stmt.where(FalsePositiveReport.status == status_filter)

    total = int(db.scalar(count_stmt) or 0)
    total_pages = max(1, math.ceil(total / page_size)) if total > 0 else 1
    offset = (page - 1) * page_size
    rows = list(db.scalars(data_stmt.offset(offset).limit(page_size)).all())

    return FalsePositiveReportsResponse(
        items=[FalsePositiveReportResponse.model_validate(r) for r in rows],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


@router.patch(
    "/api/v1/reports/{report_id}",
    response_model=FalsePositiveReportResponse,
    dependencies=[Depends(enforce_rate_limit), Depends(require_admin_auth)],
    tags=["reports"],
)
def update_false_positive_report(
    report_id: int,
    payload: FalsePositiveReportUpdate,
    db: Session = Depends(_get_db),
    cache: URLScanCache = Depends(_get_cache),
) -> FalsePositiveReportResponse:
    """Review and update a false-positive report status, optionally allow-listing the URL."""
    report = db.get(FalsePositiveReport, report_id)
    if report is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"False-positive report {report_id} not found.",
        )

    now = datetime.now(timezone.utc)
    report.status = payload.status
    if payload.admin_notes is not None:
        report.admin_notes = payload.admin_notes.strip() or None
    report.updated_at = now

    if payload.add_to_allow_list:
        existing_allow = db.scalar(
            select(ListEntry).where(
                ListEntry.list_type == "allow",
                ListEntry.entry_type == "url",
                ListEntry.pattern == report.normalized_url,
            )
        )
        if existing_allow is None:
            db.add(
                ListEntry(
                    list_type="allow",
                    entry_type="url",
                    pattern=report.normalized_url,
                    reason=f"Allow-listed from FP report #{report.id}",
                    created_at=now,
                )
            )
        cache.invalidate_url(report.normalized_url)

    db.commit()
    db.refresh(report)
    return FalsePositiveReportResponse.model_validate(report)


@router.get(
    "/api/v1/model/info",
    response_model=ModelInfoResponse,
    dependencies=[Depends(enforce_rate_limit), Depends(require_admin_auth)],
    tags=["dashboard"],
)
def get_model_info(
    request: Request,
    cache: URLScanCache = Depends(_get_cache),
) -> ModelInfoResponse:
    """Return active ML model metadata, evaluation metrics, and cache stats."""
    predictor: PhishingPredictor | None = getattr(request.app.state, "predictor", None)
    if predictor is None:
        return ModelInfoResponse(
            model_loaded=False,
            model_version=None,
            algorithm=None,
            trained_at_utc=None,
            thresholds={},
            feature_names=[],
            evaluation_metrics={},
            cv_metrics={},
            cache_stats=cache.stats(),
        )

    cfg = predictor.config
    return ModelInfoResponse(
        model_loaded=True,
        model_version=predictor.model_version,
        algorithm=str(cfg.get("algorithm")) if cfg.get("algorithm") else None,
        trained_at_utc=str(cfg.get("trained_at_utc")) if cfg.get("trained_at_utc") else None,
        thresholds={
            "phishing": predictor.phishing_threshold,
            "suspicious": predictor.suspicious_threshold,
        },
        feature_names=list(predictor.feature_names),
        evaluation_metrics=dict(cfg.get("evaluation_metrics", {})),
        cv_metrics=dict(cfg.get("cv_metrics", {})),
        cache_stats=cache.stats(),
    )


@router.get(
    "/api/v1/lists",
    response_model=ListEntriesResponse,
    dependencies=[Depends(enforce_rate_limit), Depends(require_admin_auth)],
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
    dependencies=[Depends(enforce_rate_limit), Depends(require_admin_auth)],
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
    dependencies=[Depends(enforce_rate_limit), Depends(require_admin_auth)],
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
