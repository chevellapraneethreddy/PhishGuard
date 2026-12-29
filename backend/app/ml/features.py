"""Deterministic lexical, structural, and brand-impersonation feature extraction."""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass

from backend.app.ml.brand_analysis import BrandAnalysisResult, analyze_brand_impersonation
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
    # Day 2 features
    "hostname_digit_count",
    "hostname_hyphen_count",
    "hostname_entropy",
    "path_length",
    "query_length",
    "query_param_count",
    "has_at_symbol",
    "is_abused_hosting",
    "is_institutional_tld",
    "brand_impersonation_host",
    "brand_impersonation_path",
    "typosquatting_score",
    "hostname_vowel_ratio",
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

# Free/shared hosting & dynamic DNS platforms commonly abused via user-controlled subdomains.
ABUSED_HOSTING_DOMAINS: frozenset[str] = frozenset(
    {
        "appspot.com",
        "xsph.ru",
        "fleek.co",
        "workers.dev",
        "pages.dev",
        "vercel.app",
        "netlify.app",
        "firebaseapp.com",
        "web.app",
        "000webhostapp.com",
        "blogspot.com",
        "weebly.com",
        "duckdns.org",
        "ngrok.io",
        "trycloudflare.com",
        "herokuapp.com",
        "glitch.me",
        "replit.app",
        "github.io",
        "gitlab.io",
        "s3.amazonaws.com",
        "storage.googleapis.com",
        "r2.dev",
        "webflow.io",
        "wixsite.com",
        "godaddysites.com",
    }
)

INSTITUTIONAL_SUFFIXES: frozenset[str] = frozenset(
    {
        "edu",
        "gov",
        "mil",
        "ac.uk",
        "gov.uk",
        "edu.au",
        "gov.au",
        "edu.cn",
        "gov.cn",
        "gob.mx",
        "gov.in",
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
_VOWELS = frozenset("aeiouy")
_BRAND_KEYWORD_MAP: dict[str, str] = {
    "paypal": "paypal",
    "appleid": "apple",
    "microsoft": "microsoft",
    "office365": "microsoft",
    "amazon": "amazon",
    "netflix": "netflix",
}


@dataclass(frozen=True)
class FeatureExtractionResult:
    """Extracted feature dictionary alongside non-numeric explainability context."""

    normalized: NormalizedURL
    features: dict[str, float]
    matched_keywords: tuple[str, ...]
    tld: str
    registrable_domain: str
    brand_analysis: BrandAnalysisResult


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


def compute_registrable_domain(hostname: str, is_ip_hostname: bool) -> str:
    """Extract approximate registrable domain (eTLD+1) without network lookups."""
    if is_ip_hostname:
        return hostname
    labels = hostname.split(".")
    if len(labels) <= 2:
        return hostname
    last_two = ".".join(labels[-2:])
    if last_two in TWO_PART_PUBLIC_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last_two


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


def find_suspicious_keywords(
    normalized_url: str,
    registrable_domain: str = "",
) -> tuple[str, ...]:
    """Return unique suspicious keywords matched in the normalized URL."""
    from backend.app.ml.brand_analysis import BRAND_OFFICIAL_DOMAINS

    lower_url = normalized_url.lower()
    tokens = {tok for tok in _TOKEN_SPLIT_RE.split(lower_url) if tok}
    matched: list[str] = []
    for kw in SUSPICIOUS_KEYWORDS:
        brand_key = _BRAND_KEYWORD_MAP.get(kw)
        if brand_key and registrable_domain in BRAND_OFFICIAL_DOMAINS.get(brand_key, ()):
            continue
        if kw in _TOKEN_ONLY_KEYWORDS:
            if kw in tokens:
                matched.append(kw)
        elif kw in tokens or kw in lower_url:
            matched.append(kw)
    return tuple(matched)


def _compute_vowel_ratio(hostname: str, is_ip_hostname: bool = False) -> float:
    """Compute ratio of vowel letters (aeiouy) in non-www, non-TLD host labels."""
    if is_ip_hostname:
        return 0.0
    labels = [lbl for lbl in hostname.lower().split(".") if lbl]
    core_labels = labels[:-1] if len(labels) >= 2 else labels
    if len(core_labels) >= 2 and core_labels[0] == "www":
        core_labels = core_labels[1:]
    core_text = "".join(core_labels)
    letters = [ch for ch in core_text if ch.isalpha()]
    if not letters:
        return 0.0
    vowels = sum(1 for ch in letters if ch in _VOWELS)
    return round(vowels / len(letters), 6)


def _is_institutional(hostname: str, tld: str, is_ip_hostname: bool) -> bool:
    """Return True when the domain uses an institutional suffix (.edu, .gov, .ac.uk, etc.)."""
    if is_ip_hostname:
        return False
    if tld in INSTITUTIONAL_SUFFIXES:
        return True
    labels = hostname.split(".")
    if len(labels) >= 2 and ".".join(labels[-2:]) in INSTITUTIONAL_SUFFIXES:
        return True
    return False


def extract_features_from_normalized(norm: NormalizedURL) -> FeatureExtractionResult:
    """Extract deterministic URL features from an already validated NormalizedURL."""
    url = norm.normalized_url
    hostname = norm.hostname
    tld = extract_tld(hostname, norm.is_ip_hostname)
    registrable_domain = compute_registrable_domain(hostname, norm.is_ip_hostname)
    matched_keywords = find_suspicious_keywords(url, registrable_domain=registrable_domain)
    subdomains = compute_subdomain_count(hostname, norm.is_ip_hostname)
    has_punycode = 1 if any(label.startswith("xn--") for label in hostname.split(".")) else 0

    path_and_query = norm.path + (f"?{norm.query}" if norm.query else "")
    brand_res = analyze_brand_impersonation(
        hostname=hostname,
        registrable_domain=registrable_domain,
        path_and_query=path_and_query,
        is_ip_hostname=norm.is_ip_hostname,
    )

    is_abused_hosting = (
        1.0
        if (not norm.is_ip_hostname and subdomains >= 1 and registrable_domain in ABUSED_HOSTING_DOMAINS)
        else 0.0
    )
    query_param_count = float(len([p for p in norm.query.split("&") if p])) if norm.query else 0.0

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
        "subdomain_count": float(subdomains),
        "hostname_digit_count": float(sum(1 for ch in hostname if ch.isdigit())),
        "hostname_hyphen_count": float(hostname.count("-")),
        "hostname_entropy": shannon_entropy(hostname),
        "path_length": float(len(norm.path)),
        "query_length": float(len(norm.query)),
        "query_param_count": query_param_count,
        "has_at_symbol": 1.0 if "@" in url else 0.0,
        "is_abused_hosting": is_abused_hosting,
        "is_institutional_tld": 1.0 if _is_institutional(hostname, tld, norm.is_ip_hostname) else 0.0,
        "brand_impersonation_host": 1.0 if brand_res.impersonated_host_brands else 0.0,
        "brand_impersonation_path": 1.0 if brand_res.impersonated_path_brands else 0.0,
        "typosquatting_score": float(brand_res.typosquatting_score),
        "hostname_vowel_ratio": _compute_vowel_ratio(hostname, norm.is_ip_hostname),
    }

    return FeatureExtractionResult(
        normalized=norm,
        features=features,
        matched_keywords=matched_keywords,
        tld=tld,
        registrable_domain=registrable_domain,
        brand_analysis=brand_res,
    )


def extract_features(raw_url: str) -> FeatureExtractionResult:
    """Validate, normalize, and extract features for a raw URL string."""
    norm = validate_and_normalize_url(raw_url)
    return extract_features_from_normalized(norm)


def features_to_vector(features: dict[str, float]) -> list[float]:
    """Convert feature dictionary into an ordered list matching FEATURE_NAMES."""
    return [float(features[name]) for name in FEATURE_NAMES]
