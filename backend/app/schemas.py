"""Pydantic request and response schemas for the PhishGuard API."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class HealthResponse(BaseModel):
    """Response payload for GET /health and GET /ready."""

    status: str
    model_loaded: bool
    model_version: str | None
    database_ok: bool
    auth_enabled: bool = False


class URLCheckRequest(BaseModel):
    """Request payload for POST /api/v1/check."""

    url: str = Field(..., min_length=1, max_length=2048, description="HTTP/HTTPS URL to inspect")


class URLCheckResponse(BaseModel):
    """Explainable prediction response payload for POST /api/v1/check."""

    scan_id: int
    url: str
    normalized_url: str
    hostname: str
    verdict: str
    risk_score: float = Field(..., ge=0.0, le=1.0)
    model_version: str
    reasons: list[str]
    features: dict[str, float]
    checked_at: datetime
    decision_source: str = "ml_model"
    cached: bool = False


class ListEntryCreate(BaseModel):
    """Request payload to add a URL or domain to the allow or block list."""

    list_type: Literal["allow", "block"]
    entry_type: Literal["url", "domain"]
    value: str = Field(..., min_length=1, max_length=2048)
    reason: str | None = Field(default=None, max_length=512)


class ListEntryResponse(BaseModel):
    """Serialized allow/block list entry."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    list_type: str
    entry_type: str
    pattern: str
    reason: str | None
    created_at: datetime


class ListEntriesResponse(BaseModel):
    """Filtered list of allow/block list entries."""

    items: list[ListEntryResponse]
    total: int


class ListDeleteResponse(BaseModel):
    """Response after deleting an allow/block list entry."""

    deleted: bool
    id: int
    invalidated_cache_entries: int


class ScanHistoryItem(BaseModel):
    """Serialized scan_history item for dashboard views."""

    id: int
    url: str
    normalized_url: str
    hostname: str
    verdict: str
    risk_score: float
    model_version: str
    reasons: list[str]
    decision_source: str
    cached: bool
    created_at: datetime


class ScanHistoryResponse(BaseModel):
    """Paginated scan history response."""

    items: list[ScanHistoryItem]
    total: int
    page: int
    page_size: int
    total_pages: int


class OverviewStatsResponse(BaseModel):
    """Database-computed overview statistics for the admin dashboard."""

    total_scans: int
    legitimate_count: int
    suspicious_count: int
    phishing_count: int
    pending_reports_count: int
    allow_list_count: int
    block_list_count: int
    recent_scans: list[ScanHistoryItem]


class TopFlaggedDomainItem(BaseModel):
    """Aggregated phishing statistics per flagged hostname."""

    hostname: str
    phishing_count: int
    suspicious_count: int
    total_scans: int
    avg_risk_score: float
    last_seen_at: datetime


class TopFlaggedDomainsResponse(BaseModel):
    """Response payload for top flagged domains endpoint."""

    items: list[TopFlaggedDomainItem]
    total: int


ReportStatus = Literal["pending", "reviewed", "resolved_allowlisted", "dismissed"]


class FalsePositiveReportCreate(BaseModel):
    """Request payload for submitting a false-positive report."""

    url: str = Field(..., min_length=1, max_length=2048)
    reason: str = Field(..., min_length=3, max_length=1024)
    reported_verdict: Literal["legitimate", "suspicious", "phishing"] = "phishing"
    scan_id: int | None = None

    @field_validator("reason")
    @classmethod
    def validate_non_blank_reason(cls, value: str) -> str:
        """Ensure reason contains at least 3 non-whitespace characters."""
        trimmed = value.strip()
        if len(trimmed) < 3:
            raise ValueError("Reason must contain at least 3 non-whitespace characters.")
        return trimmed


class FalsePositiveReportUpdate(BaseModel):
    """Admin review update for an existing false-positive report."""

    status: ReportStatus
    admin_notes: str | None = Field(default=None, max_length=1024)
    add_to_allow_list: bool = False


class FalsePositiveReportResponse(BaseModel):
    """Serialized false-positive report."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    url: str
    normalized_url: str
    hostname: str
    reported_verdict: str
    scan_id: int | None
    reason: str
    status: str
    admin_notes: str | None
    created_at: datetime
    updated_at: datetime


class FalsePositiveReportsResponse(BaseModel):
    """Paginated false-positive reports response."""

    items: list[FalsePositiveReportResponse]
    total: int
    page: int
    page_size: int
    total_pages: int


class ModelInfoResponse(BaseModel):
    """Active ML model metadata, metrics, and cache stats."""

    model_loaded: bool
    model_version: str | None
    algorithm: str | None
    trained_at_utc: str | None
    thresholds: dict[str, float]
    feature_names: list[str]
    evaluation_metrics: dict[str, Any]
    cv_metrics: dict[str, Any]
    cache_stats: dict[str, int]
