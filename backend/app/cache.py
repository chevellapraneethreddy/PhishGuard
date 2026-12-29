"""Thread-safe TTL cache for repeated URL scan results with pattern invalidation."""

from __future__ import annotations

import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass


@dataclass(frozen=True)
class CachedScanResult:
    """Immutable cached prediction snapshot for a normalized URL and model version."""

    normalized_url: str
    hostname: str
    verdict: str
    risk_score: float
    model_version: str
    reasons: list[str]
    features: dict[str, float]
    decision_source: str
    expires_at: float


class URLScanCache:
    """In-memory LRU + TTL cache with URL and domain-level invalidation."""

    def __init__(
        self,
        ttl_seconds: int = 300,
        max_size: int = 2048,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.ttl_seconds = max(0, ttl_seconds)
        self.max_size = max(1, max_size)
        self._clock = clock
        self._lock = threading.Lock()
        self._entries: OrderedDict[tuple[str, str], CachedScanResult] = OrderedDict()
        self._hits = 0
        self._misses = 0
        self._invalidations = 0

    def get(self, normalized_url: str, model_version: str) -> CachedScanResult | None:
        """Fetch a non-expired cached result, or return None on miss/expiration."""
        if self.ttl_seconds <= 0:
            return None
        key = (normalized_url, model_version)
        now = self._clock()
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                self._misses += 1
                return None
            if now >= entry.expires_at:
                del self._entries[key]
                self._misses += 1
                return None
            self._entries.move_to_end(key)
            self._hits += 1
            return entry

    def set(
        self,
        *,
        normalized_url: str,
        hostname: str,
        verdict: str,
        risk_score: float,
        model_version: str,
        reasons: list[str],
        features: dict[str, float],
        decision_source: str,
    ) -> None:
        """Store a scan result in the cache with TTL expiration."""
        if self.ttl_seconds <= 0:
            return
        key = (normalized_url, model_version)
        entry = CachedScanResult(
            normalized_url=normalized_url,
            hostname=hostname,
            verdict=verdict,
            risk_score=risk_score,
            model_version=model_version,
            reasons=list(reasons),
            features=dict(features),
            decision_source=decision_source,
            expires_at=self._clock() + self.ttl_seconds,
        )
        with self._lock:
            if key in self._entries:
                self._entries.move_to_end(key)
            self._entries[key] = entry
            while len(self._entries) > self.max_size:
                self._entries.popitem(last=False)

    def invalidate_url(self, normalized_url: str) -> int:
        """Remove all cached entries matching an exact normalized URL."""
        with self._lock:
            keys_to_remove = [k for k in self._entries if k[0] == normalized_url]
            for k in keys_to_remove:
                del self._entries[k]
            self._invalidations += len(keys_to_remove)
            return len(keys_to_remove)

    def invalidate_domain(self, domain: str) -> int:
        """Remove all cached entries whose hostname equals or is a subdomain of domain."""
        target = domain.lower().rstrip(".")
        suffix = f".{target}"
        with self._lock:
            keys_to_remove = [
                k
                for k, v in self._entries.items()
                if v.hostname == target or v.hostname.endswith(suffix)
            ]
            for k in keys_to_remove:
                del self._entries[k]
            self._invalidations += len(keys_to_remove)
            return len(keys_to_remove)

    def clear(self) -> None:
        """Flush all entries from the cache."""
        with self._lock:
            self._invalidations += len(self._entries)
            self._entries.clear()

    def stats(self) -> dict[str, int]:
        """Return cache operational counters."""
        with self._lock:
            return {
                "size": len(self._entries),
                "hits": self._hits,
                "misses": self._misses,
                "invalidations": self._invalidations,
            }
