"""Deterministic lexical and structural feature extraction for URLs."""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass

from backend.app.ml.url_validator import NormalizedURL, validate_and_normalize_url

FEATURE_NAMES: tuple[str, ...] = (
    "url_length",
    "hostname_length",
    "dot_count",
    "hyphen_count",
    "digit_count",
    "is_https",
    "has_ip_hostname",
    "has_punycode",
    "suspicious_keyword_count",
    "url_entropy",
    "has_suspicious_tld",
    "subdomain_count",
)

SUSPICIOUS_KEYWORDS: tuple[str, ...] = (
    "login",
    "signin",
    "sign-in",
    "verify",
    "verification",
    "secure",
    "security",
    "account",
    "update",
    "confirm",
    "banking",
    "password",
    "passwd",
    "credential",
    "wallet",
    "billing",
    "invoice",
    "suspend",
    "locked",
    "unlock",
    "recover",
    "webscr",
    "auth",
    "authenticate",
    "paypal",
    "appleid",
    "microsoft",
    "office365",
    "amazon",
    "netflix",
    "support",
)

# Commonly abused generic/free/low-cost TLDs frequently observed in public phishing feeds.
SUSPICIOUS_TLDS: frozenset[str] = frozenset(
    {
        "tk",
        "ml",
        "ga",
        "cf",
        "gq",
        "xyz",
        "top",
        "buzz",
        "click",
        "link",
        "work",
        "icu",
        "cfd",
        "sbs",
        "rest",
        "vip",
        "monster",
        "loan",
        "win",
        "bid",
        "pw",
        "cc",
        "su",
        "cam",
        "shop",
        "live",
        "support",
        "zip",
        "mov",
    }
)

# Common two-level public suffixes so subdomain_count avoids counting ccTLD second-level labels.
TWO_PART_PUBLIC_SUFFIXES: frozenset[str] = frozenset(
    {
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "com.au",
        "net.au",
        "org.au",
        "co.jp",
        "ne.jp",
        "or.jp",
        "com.br",
        "org.br",
        "co.in",
        "firm.in",
        "net.in",
        "org.in",
        "co.za",
        "co.nz",
        "com.mx",
        "com.sg",
        "com.hk",
        "com.tr",
        "com.cn",
        "edu.cn",
        "gov.cn",
    }
)

_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")
_TOKEN_ONLY_KEYWORDS = frozenset({"auth", "support"})


@dataclass(frozen=True)
class FeatureExtractionResult:
    """Extracted feature dictionary alongside non-numeric explainability context."""

    normalized: NormalizedURL
    features: dict[str, float]
    matched_keywords: tuple[str, ...]
    tld: str


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy (bits per character) of a string."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    entropy = 0.0
    for count in counts.values():
        prob = count / length
        entropy -= prob * math.log2(prob)
    return round(entropy, 6)


def compute_subdomain_count(hostname: str, is_ip_hostname: bool) -> int:
    """Estimate number of subdomain labels before the registrable domain."""
    if is_ip_hostname:
        return 0
    labels = hostname.split(".")
    if len(labels) <= 2:
        return 0
    last_two = ".".join(labels[-2:])
    if last_two in TWO_PART_PUBLIC_SUFFIXES:
        return max(0, len(labels) - 3)
    return max(0, len(labels) - 2)


def extract_tld(hostname: str, is_ip_hostname: bool) -> str:
    """Return the top-level domain label, or empty string for IP hostnames."""
    if is_ip_hostname:
        return ""
    labels = hostname.split(".")
    return labels[-1].lower() if labels else ""


def find_suspicious_keywords(normalized_url: str) -> tuple[str, ...]:
    """Return unique suspicious keywords matched in the normalized URL."""
    lower_url = normalized_url.lower()
    tokens = {tok for tok in _TOKEN_SPLIT_RE.split(lower_url) if tok}
    matched: list[str] = []
    for kw in SUSPICIOUS_KEYWORDS:
        if kw in _TOKEN_ONLY_KEYWORDS:
            if kw in tokens:
                matched.append(kw)
        elif kw in tokens or kw in lower_url:
            matched.append(kw)
    return tuple(matched)


def extract_features_from_normalized(norm: NormalizedURL) -> FeatureExtractionResult:
    """Extract deterministic URL features from an already validated NormalizedURL."""
    url = norm.normalized_url
    hostname = norm.hostname
    matched_keywords = find_suspicious_keywords(url)
    tld = extract_tld(hostname, norm.is_ip_hostname)
    has_punycode = 1 if any(label.startswith("xn--") for label in hostname.split(".")) else 0

    features: dict[str, float] = {
        "url_length": float(len(url)),
        "hostname_length": float(len(hostname)),
        "dot_count": float(url.count(".")),
        "hyphen_count": float(url.count("-")),
        "digit_count": float(sum(1 for ch in url if ch.isdigit())),
        "is_https": 1.0 if norm.scheme == "https" else 0.0,
        "has_ip_hostname": 1.0 if norm.is_ip_hostname else 0.0,
        "has_punycode": float(has_punycode),
        "suspicious_keyword_count": float(len(matched_keywords)),
        "url_entropy": shannon_entropy(url),
        "has_suspicious_tld": 1.0 if (tld and tld in SUSPICIOUS_TLDS) else 0.0,
        "subdomain_count": float(compute_subdomain_count(hostname, norm.is_ip_hostname)),
    }

    return FeatureExtractionResult(
        normalized=norm,
        features=features,
        matched_keywords=matched_keywords,
        tld=tld,
    )


def extract_features(raw_url: str) -> FeatureExtractionResult:
    """Validate, normalize, and extract features for a raw URL string."""
    norm = validate_and_normalize_url(raw_url)
    return extract_features_from_normalized(norm)


def features_to_vector(features: dict[str, float]) -> list[float]:
    """Convert feature dictionary into an ordered list matching FEATURE_NAMES."""
    return [float(features[name]) for name in FEATURE_NAMES]
