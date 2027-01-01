"""API-key authentication and sliding-window rate limiting utilities."""

from __future__ import annotations

import hmac
import ipaddress
import socket
import threading
import time
from collections import deque
from collections.abc import Callable

from fastapi import HTTPException, Request, status

from backend.app.config import Settings


_PLACEHOLDER_KEYS = frozenset(
    {
        "replace-with-strong-scan-api-key",
        "replace-with-strong-admin-api-key",
        "changeme",
        "change-me",
        "secret",
        "default",
    }
)
_PLACEHOLDER_PREFIXES = (
    "replace-with-",
    "changeme",
    "change-me",
    "your-api-key",
    "your-admin-api-key",
    "placeholder",
    "example-",
)

_DNS_CACHE_LOCK = threading.Lock()
_DNS_CACHE: dict[str, tuple[float, set[str]]] = {}
_DNS_POSITIVE_TTL_SECONDS = 30.0
_DNS_NEGATIVE_TTL_SECONDS = 5.0


def is_placeholder_api_key(value: str | None) -> bool:
    """Return True if an API key is an unreplaced template placeholder."""
    if not value:
        return False
    lowered = value.strip().lower()
    if not lowered:
        return False
    return lowered in _PLACEHOLDER_KEYS or any(
        lowered.startswith(prefix) for prefix in _PLACEHOLDER_PREFIXES
    )


def _usable_api_key(expected: str | None) -> str | None:
    """Return configured API key only when non-empty and not a template placeholder."""
    if not expected or not expected.strip() or is_placeholder_api_key(expected):
        return None
    return expected.strip()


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
    """Constant-time API key comparison rejecting template placeholder values."""
    usable = _usable_api_key(expected)
    if not provided or not usable:
        return False
    return hmac.compare_digest(provided.encode("utf-8"), usable.encode("utf-8"))


def _resolve_proxy_hostname(hostname: str) -> set[str]:
    """Resolve a trusted proxy hostname with a short TTL cache to prevent DNS stalls."""
    key = hostname.lower()
    now = time.monotonic()
    with _DNS_CACHE_LOCK:
        cached = _DNS_CACHE.get(key)
        if cached is not None and now < cached[0]:
            return cached[1]

    resolved: set[str] = set()
    ttl = _DNS_NEGATIVE_TTL_SECONDS
    try:
        for family, _type, _proto, _canon, sockaddr in socket.getaddrinfo(hostname, None):
            if family in (socket.AF_INET, socket.AF_INET6) and sockaddr:
                resolved.add(str(ipaddress.ip_address(sockaddr[0])))
        if resolved:
            ttl = _DNS_POSITIVE_TTL_SECONDS
    except OSError:
        resolved = set()

    with _DNS_CACHE_LOCK:
        _DNS_CACHE[key] = (now + ttl, resolved)
    return resolved


def _resolve_trusted_ips(
    trusted_proxies: tuple[str, ...],
) -> tuple[set[str], list[ipaddress._BaseNetwork], list[str]]:
    """Parse configured trusted proxy IPs, CIDRs, and hostnames without eager DNS."""
    exact_hosts: set[str] = set()
    networks: list[ipaddress._BaseNetwork] = []
    hostnames: list[str] = []
    for entry in trusted_proxies:
        cleaned = entry.strip()
        if not cleaned:
            continue
        if "/" in cleaned:
            try:
                networks.append(ipaddress.ip_network(cleaned, strict=False))
                continue
            except ValueError:
                pass
        try:
            exact_hosts.add(str(ipaddress.ip_address(cleaned)))
            continue
        except ValueError:
            pass
        hostnames.append(cleaned.lower())
    return exact_hosts, networks, hostnames


def _is_trusted_proxy(peer_host: str, trusted_proxies: tuple[str, ...]) -> bool:
    """Return True only when the immediate TCP peer belongs to trusted_proxies."""
    if not trusted_proxies or not peer_host:
        return False
    exact_hosts, networks, hostnames = _resolve_trusted_ips(trusted_proxies)
    try:
        peer_addr = ipaddress.ip_address(peer_host)
    except ValueError:
        return peer_host.lower() in exact_hosts

    peer_canonical = str(peer_addr)
    if peer_canonical in exact_hosts or any(peer_addr in net for net in networks):
        return True

    for hostname in hostnames:
        if peer_canonical in _resolve_proxy_hostname(hostname):
            return True
    return False


def get_client_ip(
    request: Request,
    trusted_proxies: tuple[str, ...] | None = None,
) -> str:
    """Resolve client IP safely, trusting X-Forwarded-For only from configured proxies.

    Short-circuits immediately when X-Forwarded-For is absent so health/readiness
    probes and direct requests never incur proxy DNS resolution overhead.
    """
    peer_host = request.client.host if (request.client and request.client.host) else ""
    forwarded = request.headers.get("X-Forwarded-For")
    if not forwarded or not peer_host:
        return peer_host or "unknown"

    if trusted_proxies is None:
        settings = getattr(request.app.state, "settings", None)
        configured = getattr(settings, "trusted_proxies", ())
    else:
        configured = trusted_proxies

    if configured and _is_trusted_proxy(peer_host, configured):
        candidates = [part.strip() for part in forwarded.split(",") if part.strip()]
        for candidate in reversed(candidates):
            try:
                canonical = str(ipaddress.ip_address(candidate))
            except ValueError:
                continue
            if not _is_trusted_proxy(canonical, configured):
                return canonical

    return peer_host


def require_scan_auth(request: Request) -> None:
    """Enforce API-key authentication on scan/report endpoints when enabled."""
    settings: Settings = request.app.state.settings
    if not settings.auth_enabled:
        return

    scan_key = _usable_api_key(settings.api_key)
    admin_key = _usable_api_key(settings.admin_api_key)
    if not scan_key and not admin_key:
        if is_placeholder_api_key(settings.api_key) or is_placeholder_api_key(settings.admin_api_key):
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Authentication is enabled but placeholder API keys must be replaced with strong secrets.",
            )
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

    if _matches_key(provided, scan_key) or _matches_key(provided, admin_key):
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

    admin_key = _usable_api_key(settings.admin_api_key)
    scan_key = _usable_api_key(settings.api_key)
    if not admin_key:
        if is_placeholder_api_key(settings.admin_api_key):
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Admin authentication is enabled but PHISHGUARD_ADMIN_API_KEY still uses a placeholder value.",
            )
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

    if _matches_key(provided, admin_key):
        return

    if _matches_key(provided, scan_key):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin privileges are required for this endpoint.",
        )

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid admin API key.",
    )


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter with automatic bucket cleanup."""

    def __init__(
        self,
        max_requests: int = 60,
        window_seconds: int = 60,
        enabled: bool = True,
        clock: Callable[[], float] = time.monotonic,
        cleanup_interval_seconds: float | None = None,
    ) -> None:
        self.max_requests = max(1, max_requests)
        self.window_seconds = max(1, window_seconds)
        self.enabled = enabled
        self._clock = clock
        self._cleanup_interval = (
            float(self.window_seconds)
            if cleanup_interval_seconds is None
            else max(0.0, float(cleanup_interval_seconds))
        )
        self._last_cleanup = self._clock()
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = {}

    def _prune_locked(self, now: float) -> int:
        """Evict expired timestamps and remove empty IP buckets (caller holds _lock)."""
        cutoff = now - self.window_seconds
        empty_keys: list[str] = []
        for bucket_key, bucket in self._hits.items():
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if not bucket:
                empty_keys.append(bucket_key)
        for bucket_key in empty_keys:
            del self._hits[bucket_key]
        self._last_cleanup = now
        return len(empty_keys)

    def prune_expired(self) -> int:
        """Thread-safely remove all expired IP buckets and return count removed."""
        now = self._clock()
        with self._lock:
            return self._prune_locked(now)

    def active_bucket_count(self) -> int:
        """Return current number of tracked IP buckets under lock."""
        with self._lock:
            return len(self._hits)

    def check(self, key: str) -> tuple[bool, int]:
        """Record an attempt, prune expired buckets periodically, and return (allowed, retry_after)."""
        if not self.enabled:
            return True, 0
        now = self._clock()
        cutoff = now - self.window_seconds
        with self._lock:
            if (now - self._last_cleanup) >= self._cleanup_interval:
                self._prune_locked(now)

            bucket = self._hits.get(key)
            if bucket is None:
                bucket = deque()
                self._hits[key] = bucket
            else:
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
