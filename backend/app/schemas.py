"""Pydantic request and response schemas for the PhishGuard API."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class HealthResponse(BaseModel):
    """Response payload for GET /health."""

    status: str
    model_loaded: bool
    model_version: str | None
    database_ok: bool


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
    """Paginated/filtered list of allow/block list entries."""

    items: list[ListEntryResponse]
    total: int


class ListDeleteResponse(BaseModel):
    """Response after deleting an allow/block list entry."""

    deleted: bool
    id: int
    invalidated_cache_entries: int
