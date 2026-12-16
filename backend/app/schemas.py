"""Pydantic request and response schemas for the PhishGuard API."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field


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
