"""API-key authentication and sliding-window rate limiting utilities."""

from __future__ import annotations

import hmac
import threading
import time
from collections import defaultdict, deque
from collections.abc import Callable

from fastapi import HTTPException, Request, status

from backend.app.config import Settings


def _extract_api_key(request: Request) -> str | None:
    """Extract API key from X-API-Key header or Authorization: Bearer token."""
    direct = request.headers.get("X-API-Key")
    if direct and direct.strip():
        return direct.strip()
    auth = request.headers.get("Authorization")
    if auth and auth.lower().startswith("bearer "):
        token = auth[7:].strip()
        if token:
            return token
    return None


def _matches_key(provided: str | None, expected: str | None) -> bool:
    """Constant-time API key comparison."""
    if not provided or not expected:
        return False
    return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))


def get_client_ip(request: Request) -> str:
    """Resolve client IP address safely without trusting arbitrary extra headers."""
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        first = forwarded.split(",")[0].strip()
        if first:
            return first
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def require_scan_auth(request: Request) -> None:
    """Enforce API-key authentication on scan/report endpoints when enabled."""
    settings: Settings = request.app.state.settings
    if not settings.auth_enabled:
        return

    if not settings.api_key and not settings.admin_api_key:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication is enabled but no API keys are configured.",
        )

    provided = _extract_api_key(request)
    if not provided:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing API key. Supply X-API-Key header.",
        )

    if _matches_key(provided, settings.api_key) or _matches_key(provided, settings.admin_api_key):
        return

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid API key.",
    )


def require_admin_auth(request: Request) -> None:
    """Enforce admin API-key authentication on administrative dashboard/list/report endpoints."""
    settings: Settings = request.app.state.settings
    if not settings.auth_enabled:
        return

    if not settings.admin_api_key:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Admin authentication is enabled but PHISHGUARD_ADMIN_API_KEY is not configured.",
        )

    provided = _extract_api_key(request)
    if not provided:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing admin API key. Supply X-API-Key header.",
        )

    if _matches_key(provided, settings.admin_api_key):
        return

    if _matches_key(provided, settings.api_key):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin privileges are required for this endpoint.",
        )

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid admin API key.",
    )


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter keyed by client IP and bucket."""

    def __init__(
        self,
        max_requests: int = 60,
        window_seconds: int = 60,
        enabled: bool = True,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.max_requests = max(1, max_requests)
        self.window_seconds = max(1, window_seconds)
        self.enabled = enabled
        self._clock = clock
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def check(self, key: str) -> tuple[bool, int]:
        """Record an attempt and return (allowed, retry_after_seconds)."""
        if not self.enabled:
            return True, 0
        now = self._clock()
        cutoff = now - self.window_seconds
        with self._lock:
            bucket = self._hits[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= self.max_requests:
                retry_after = max(1, int(self.window_seconds - (now - bucket[0])) + 1)
                return False, retry_after
            bucket.append(now)
            return True, 0


def enforce_rate_limit(request: Request) -> None:
    """FastAPI dependency enforcing configurable rate limiting per client IP."""
    limiter: SlidingWindowRateLimiter | None = getattr(request.app.state, "rate_limiter", None)
    if limiter is None or not limiter.enabled:
        return

    client_ip = get_client_ip(request)
    allowed, retry_after = limiter.check(client_ip)
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded. Please retry later.",
            headers={"Retry-After": str(retry_after)},
        )
