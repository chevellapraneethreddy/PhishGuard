"""Safe, offline brand impersonation, typosquatting, and lookalike domain detection.

All analysis is purely lexical using a curated brand registry. No network requests,
DNS lookups, or live URL fetching are ever performed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# Curated map of canonical brand identifiers -> official registrable domains (eTLD+1).
BRAND_OFFICIAL_DOMAINS: dict[str, tuple[str, ...]] = {
    "paypal": ("paypal.com", "paypal.me"),
    "microsoft": (
        "microsoft.com",
        "microsoftonline.com",
        "live.com",
        "outlook.com",
        "office.com",
        "office365.com",
        "azure.com",
        "onedrive.com",
    ),
    "apple": ("apple.com", "icloud.com", "me.com"),
    "google": (
        "google.com",
        "googleapis.com",
        "googleusercontent.com",
        "youtube.com",
        "gmail.com",
        "g.co",
    ),
    "amazon": ("amazon.com", "amazon.co.uk", "amazon.de", "amazon.in", "aws.amazon.com", "amzn.to"),
    "netflix": ("netflix.com",),
    "facebook": ("facebook.com", "fb.com", "messenger.com"),
    "instagram": ("instagram.com",),
    "whatsapp": ("whatsapp.com",),
    "telegram": ("telegram.org", "t.me", "telegram.me"),
    "linkedin": ("linkedin.com", "licdn.com"),
    "github": ("github.com", "githubusercontent.com", "github.io"),
    "dropbox": ("dropbox.com", "dropboxusercontent.com"),
    "adobe": ("adobe.com", "adobe.io"),
    "chase": ("chase.com", "jpmorganchase.com"),
    "wellsfargo": ("wellsfargo.com",),
    "bankofamerica": ("bankofamerica.com",),
    "citibank": ("citibank.com", "citi.com"),
    "hsbc": ("hsbc.com", "hsbc.co.uk"),
    "coinbase": ("coinbase.com",),
    "binance": ("binance.com", "binance.us"),
    "metamask": ("metamask.io",),
    "blockchain": ("blockchain.com",),
    "steam": ("steampowered.com", "steamcommunity.com"),
    "discord": ("discord.com", "discordapp.com", "discord.gg"),
    "roblox": ("roblox.com",),
    "spotify": ("spotify.com",),
    "yahoo": ("yahoo.com", "ymail.com"),
    "dhl": ("dhl.com",),
    "fedex": ("fedex.com",),
    "ups": ("ups.com",),
    "usps": ("usps.com",),
    "stripe": ("stripe.com",),
    "shopify": ("shopify.com", "myshopify.com"),
    "zoom": ("zoom.us", "zoom.com"),
    "slack": ("slack.com",),
    "okta": ("okta.com",),
    "walmart": ("walmart.com",),
    "ebay": ("ebay.com", "ebay.co.uk"),
    "tiktok": ("tiktok.com",),
    "americanexpress": ("americanexpress.com", "amex.com"),
    "venmo": ("venmo.com",),
    "revolut": ("revolut.com",),
    "cloudflare": ("cloudflare.com",),
}

# Brands whose names are short or overlap with common English words require exact token boundaries.
_TOKEN_BOUNDARY_BRANDS: frozenset[str] = frozenset(
    {
        "apple",
        "steam",
        "chase",
        "slack",
        "stripe",
        "zoom",
        "ups",
        "dhl",
        "fedex",
        "ebay",
        "okta",
        "adobe",
        "hsbc",
        "yahoo",
        "usps",
        "venmo",
        "tiktok",
        "amazon",
        "github",
    }
)

# Common English words that sit within small edit distance of a brand name (avoid FPs).
_TYPO_BENIGN_EXCLUSIONS: frozenset[str] = frozenset(
    {
        "apply",
        "ample",
        "apples",
        "stream",
        "steams",
        "phase",
        "shape",
        "stack",
        "black",
        "crack",
        "strike",
        "stripes",
        "goggle",
        "goggles",
        "google",
        "amazonas",
        "spotify",
        "telegrams",
    }
)

_TOKEN_RE = re.compile(r"[^a-z0-9]+")
_LEET_TABLE_L = str.maketrans(
    {
        "0": "o",
        "1": "l",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "8": "b",
        "9": "g",
    }
)
_LEET_TABLE_I = str.maketrans(
    {
        "0": "o",
        "1": "i",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "8": "b",
        "9": "g",
    }
)


@dataclass(frozen=True)
class BrandAnalysisResult:
    """Structured findings from offline brand impersonation & typosquatting checks."""

    impersonated_host_brands: tuple[str, ...]
    impersonated_path_brands: tuple[str, ...]
    typosquat_matches: tuple[tuple[str, str, int, str], ...]  # (label, brand, dist, kind)
    typosquatting_score: float


def damerau_levenshtein(a: str, b: str) -> int:
    """Compute optimal string alignment (restricted Damerau-Levenshtein) distance."""
    la, lb = len(a), len(b)
    if a == b:
        return 0
    if la == 0:
        return lb
    if lb == 0:
        return la

    dp = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        dp[i][0] = i
    for j in range(lb + 1):
        dp[0][j] = j

    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            best = min(
                dp[i - 1][j] + 1,      # deletion
                dp[i][j - 1] + 1,      # insertion
                dp[i - 1][j - 1] + cost,  # substitution
            )
            if (
                i > 1
                and j > 1
                and a[i - 1] == b[j - 2]
                and a[i - 2] == b[j - 1]
            ):
                best = min(best, dp[i - 2][j - 2] + cost)  # transposition
            dp[i][j] = best
    return dp[la][lb]


def _homoglyph_variants(label: str) -> set[str]:
    """Generate ASCII lookalike normalizations for leet digits and multi-char homoglyphs."""
    variants: set[str] = set()
    for base in (label.translate(_LEET_TABLE_L), label.translate(_LEET_TABLE_I)):
        variants.add(base)
        variants.add(base.replace("rn", "m"))
        variants.add(base.replace("vv", "w"))
        variants.add(base.replace("rn", "m").replace("vv", "w"))
    return variants


def _label_matches_brand_explicit(label: str, tokens: set[str], brand: str) -> bool:
    """Return True if label/tokens explicitly embed brand."""
    if brand in tokens:
        return True
    if brand not in _TOKEN_BOUNDARY_BRANDS and brand in label:
        return True
    return False


def analyze_brand_impersonation(
    hostname: str,
    registrable_domain: str,
    path_and_query: str,
    is_ip_hostname: bool,
) -> BrandAnalysisResult:
    """Detect brand impersonation, typosquatting, and lookalike labels safely offline."""
    lower_host = hostname.lower()
    lower_path = path_and_query.lower()

    host_labels = [] if is_ip_hostname else [lbl for lbl in lower_host.split(".") if lbl]
    # Inspect domain/subdomain labels excluding the TLD itself.
    inspect_labels = host_labels[:-1] if len(host_labels) >= 2 else host_labels

    host_tokens: set[str] = set()
    for lbl in inspect_labels:
        host_tokens.update(tok for tok in _TOKEN_RE.split(lbl) if tok)

    path_tokens = {tok for tok in _TOKEN_RE.split(lower_path) if tok}

    impersonated_host_brands: list[str] = []
    impersonated_path_brands: list[str] = []
    typo_matches: list[tuple[str, str, int, str]] = []
    max_typo_score = 0.0

    for brand, official_domains in BRAND_OFFICIAL_DOMAINS.items():
        if registrable_domain in official_domains:
            continue

        # 1. Explicit brand impersonation in host labels or non-official path.
        if any(_label_matches_brand_explicit(lbl, host_tokens, brand) for lbl in inspect_labels):
            impersonated_host_brands.append(brand)

        if brand in path_tokens or (brand not in _TOKEN_BOUNDARY_BRANDS and brand in lower_path):
            impersonated_path_brands.append(brand)

        # 2. Homoglyph / leet-speak & typosquatting check on host tokens >= 5 chars.
        if len(brand) < 5:
            continue

        candidate_tokens = set(inspect_labels) | {t for t in host_tokens if len(t) >= 5}
        for cand in candidate_tokens:
            if cand == brand or cand in _TYPO_BENIGN_EXCLUSIONS:
                continue
            if abs(len(cand) - len(brand)) > 2:
                continue

            variants = _homoglyph_variants(cand)
            if brand in variants:
                typo_matches.append((cand, brand, 0, "homoglyph"))
                max_typo_score = max(max_typo_score, 1.0)
                continue

            # Only compare edit distance for sufficiently long brands (>= 6 chars) to keep FPs low.
            if len(brand) >= 6:
                best_dist = min(damerau_levenshtein(v, brand) for v in variants)
                max_allowed = 2 if len(brand) >= 8 else 1
                if 1 <= best_dist <= max_allowed:
                    score = 0.75 if best_dist == 1 else 0.50
                    typo_matches.append((cand, brand, best_dist, "typo"))
                    max_typo_score = max(max_typo_score, score)

    return BrandAnalysisResult(
        impersonated_host_brands=tuple(dict.fromkeys(impersonated_host_brands)),
        impersonated_path_brands=tuple(dict.fromkeys(impersonated_path_brands)),
        typosquat_matches=tuple(typo_matches),
        typosquatting_score=max_typo_score,
    )
