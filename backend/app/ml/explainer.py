"""Explainable risk reason generation distinguishing heuristics from model contributions."""

from __future__ import annotations

from backend.app.ml.features import FeatureExtractionResult

# Simple-English descriptions for model features when explaining local probability shifts.
_FEATURE_DESCRIPTIONS: dict[str, str] = {
    "url_length": "total URL length",
    "hostname_length": "domain/hostname length",
    "dot_count": "number of dots in the URL",
    "hyphen_count": "number of hyphens in the URL",
    "digit_count": "number of digits in the URL",
    "is_https": "HTTPS vs. HTTP scheme",
    "has_ip_hostname": "raw IP-literal host indicator",
    "has_punycode": "Punycode lookalike encoding",
    "suspicious_keyword_count": "phishing-associated keywords",
    "url_entropy": "overall URL character randomness (entropy)",
    "has_suspicious_tld": "high-risk top-level domain",
    "subdomain_count": "subdomain depth",
    "hostname_digit_count": "digits inside the hostname",
    "hostname_hyphen_count": "hyphens inside the hostname",
    "hostname_entropy": "hostname character randomness (entropy)",
    "path_length": "URL path length",
    "query_length": "query string length",
    "query_param_count": "number of query parameters",
    "has_at_symbol": "'@' destination-masking symbol",
    "is_abused_hosting": "shared/free hosting subdomain",
    "is_institutional_tld": "institutional domain suffix (.edu/.gov)",
    "brand_impersonation_host": "brand name inside a non-official hostname",
    "brand_impersonation_path": "brand name inside the URL path/query",
    "typosquatting_score": "typosquatting/homoglyph similarity to a known brand",
    "hostname_vowel_ratio": "hostname vowel ratio",
}


def _format_feature_value(name: str, value: float) -> str:
    """Format numeric feature values cleanly for human readers."""
    if name in {"url_entropy", "hostname_entropy", "hostname_vowel_ratio", "typosquatting_score"}:
        return f"{value:.2f}"
    return str(int(round(value)))


def generate_reasons(
    extraction: FeatureExtractionResult,
    risk_score: float,
    ml_risk_score: float | None = None,
    ip_policy_applied: bool = False,
    weak_signal_capped: bool = False,
    local_contributions: dict[str, float] | None = None,
    feature_importances: dict[str, float] | None = None,
    benign_stats: dict[str, dict[str, float]] | None = None,
    max_reasons: int = 6,
) -> list[str]:
    """Produce simple-English reasons distinguishing heuristic warnings from model contributions."""
    f = extraction.features
    stats = benign_stats or {}
    contribs = local_contributions or {}
    brand_res = extraction.brand_analysis

    def _median(name: str, default: float) -> float:
        return stats.get(name, {}).get("median", default)

    heuristic_reasons: list[tuple[float, str]] = []

    # --- 1. Heuristic security warnings (explicit rules, independent of ML tree weights) ---
    if f["has_ip_hostname"] >= 1.0:
        note = (
            f"[Heuristic] Uses a raw IP address ({extraction.normalized.hostname}) instead of a registered domain name"
        )
        if ip_policy_applied and ml_risk_score is not None:
            note += (
                f"; security policy elevated risk from model score {ml_risk_score:.4f} to {risk_score:.4f}."
            )
        else:
            note += "."
        heuristic_reasons.append((1.0, note))

    if brand_res.typosquat_matches:
        cand, brand, dist, kind = brand_res.typosquat_matches[0]
        if kind == "homoglyph":
            msg = (
                f"[Heuristic] Hostname label '{cand}' visually mimics the known brand '{brand}' "
                f"(character/digit substitution) on a non-official domain ({extraction.registrable_domain})."
            )
        else:
            msg = (
                f"[Heuristic] Hostname label '{cand}' closely resembles the known brand '{brand}' "
                f"(possible typosquatting, edit distance {dist}) on '{extraction.registrable_domain}'."
            )
        heuristic_reasons.append((0.96, msg))

    if brand_res.impersonated_host_brands:
        brands = ", ".join(brand_res.impersonated_host_brands[:3])
        heuristic_reasons.append(
            (
                0.94,
                f"[Heuristic] Hostname embeds known brand name(s) ({brands}) while using an unrelated domain '{extraction.registrable_domain}'.",
            )
        )

    if brand_res.impersonated_path_brands:
        brands = ", ".join(brand_res.impersonated_path_brands[:3])
        heuristic_reasons.append(
            (
                0.80,
                f"[Heuristic] URL path/query references known brand(s) ({brands}) on an unrelated domain '{extraction.registrable_domain}'.",
            )
        )

    if f["has_punycode"] >= 1.0:
        heuristic_reasons.append(
            (
                0.92,
                "[Heuristic] Hostname contains Punycode ('xn--') encoding, which can disguise lookalike international characters.",
            )
        )

    if f.get("has_at_symbol", 0.0) >= 1.0:
        heuristic_reasons.append(
            (
                0.88,
                "[Heuristic] URL contains an '@' symbol, a technique used to mask the true destination host.",
            )
        )

    if f.get("is_abused_hosting", 0.0) >= 1.0:
        heuristic_reasons.append(
            (
                0.76,
                f"[Heuristic] Hosted on a shared/free subdomain platform ({extraction.registrable_domain}), frequently abused for phishing pages.",
            )
        )

    kw_count = int(f["suspicious_keyword_count"])
    if kw_count > 0:
        shown = ", ".join(extraction.matched_keywords[:5])
        suffix = ", ..." if len(extraction.matched_keywords) > 5 else ""
        heuristic_reasons.append(
            (
                0.72 + 0.03 * min(kw_count, 4),
                f"[Heuristic] Contains {kw_count} phishing-related keyword(s): {shown}{suffix}.",
            )
        )

    if f["has_suspicious_tld"] >= 1.0 and extraction.tld:
        heuristic_reasons.append(
            (
                0.68,
                f"[Heuristic] Uses a high-abuse top-level domain (.{extraction.tld}).",
            )
        )

    if f["is_https"] < 1.0:
        heuristic_reasons.append(
            (
                0.55,
                "[Heuristic] Uses unencrypted HTTP instead of HTTPS.",
            )
        )

    if weak_signal_capped and ml_risk_score is not None:
        heuristic_reasons.append(
            (
                0.90,
                f"[Policy Guard] Held below phishing threshold ({ml_risk_score:.4f} -> {risk_score:.4f}) because only isolated weak signals (short path/entropy/vowel ratio) appeared without domain, brand, keyword, IP, or TLD risks.",
            )
        )

    # --- 2. Actual local ML model contributions (ablation vs benign training median) ---
    model_reasons: list[tuple[float, str]] = []
    if contribs:
        if risk_score >= 0.40:
            # Show the strongest risk-increasing model features for this specific URL.
            positive = [(k, v) for k, v in contribs.items() if v >= 0.02]
            positive.sort(key=lambda item: item[1], reverse=True)
            for name, delta in positive[:3]:
                desc = _FEATURE_DESCRIPTIONS.get(name, name)
                val_str = _format_feature_value(name, f[name])
                med_str = _format_feature_value(name, _median(name, 0.0))
                model_reasons.append(
                    (
                        0.50 + delta,
                        f"[Model Contribution] {desc.capitalize()} ({val_str} vs. benign median {med_str}) increased predicted phishing risk by +{delta:.3f}.",
                    )
                )
        else:
            # Show the strongest benign (risk-reducing) model features for this URL.
            negative = [(k, v) for k, v in contribs.items() if v <= -0.02]
            negative.sort(key=lambda item: item[1])
            for name, delta in negative[:2]:
                desc = _FEATURE_DESCRIPTIONS.get(name, name)
                val_str = _format_feature_value(name, f[name])
                model_reasons.append(
                    (
                        0.40 + abs(delta),
                        f"[Model Contribution] {desc.capitalize()} ({val_str}) reduced predicted phishing risk by {delta:.3f}.",
                    )
                )

    heuristic_reasons.sort(key=lambda item: item[0], reverse=True)

    combined: list[str] = []
    # Reserve space for both heuristic warnings and actual model contributions.
    if heuristic_reasons and model_reasons:
        for _, msg in heuristic_reasons[: max_reasons - len(model_reasons[:2])]:
            combined.append(msg)
        for _, msg in model_reasons[:2]:
            if len(combined) < max_reasons:
                combined.append(msg)
    else:
        for _, msg in (heuristic_reasons + model_reasons)[:max_reasons]:
            combined.append(msg)

    if not heuristic_reasons:
        if f["is_https"] >= 1.0 and len(combined) < max_reasons:
            combined.append(
                "[Heuristic] Uses HTTPS with no brand impersonation, typosquatting, IP hostnames, Punycode, or high-risk TLDs."
            )
        if risk_score >= 0.40 and len(combined) < max_reasons:
            combined.append(
                f"[Model Contribution] Combined model probability ({risk_score:.4f}) falls in the elevated risk range."
            )

    if not combined:
        url_len = int(f["url_length"])
        entropy = float(f["url_entropy"])
        combined = [
            f"[Model Contribution] URL lexical profile (length {url_len}, entropy {entropy:.2f} bits, score {risk_score:.4f}) aligns with benign training examples.",
            "[Heuristic] Uses HTTPS with no brand impersonation, typosquatting, IP hostnames, Punycode, or high-risk TLDs.",
        ]

    return combined[:max_reasons]
