"""Explainable risk reason generation distinguishing heuristics from model evidence."""

from __future__ import annotations

from backend.app.ml.features import FeatureExtractionResult


def generate_reasons(
    extraction: FeatureExtractionResult,
    risk_score: float,
    ml_risk_score: float | None = None,
    ip_policy_applied: bool = False,
    feature_importances: dict[str, float] | None = None,
    benign_stats: dict[str, dict[str, float]] | None = None,
    max_reasons: int = 6,
) -> list[str]:
    """Produce transparent explanations distinguishing heuristic indicators from model evidence."""
    f = extraction.features
    importances = feature_importances or {}
    stats = benign_stats or {}

    def _median(name: str, default: float) -> float:
        return stats.get(name, {}).get("median", default)

    def _p95(name: str, default: float) -> float:
        return stats.get(name, {}).get("p95", default)

    def _imp(name: str, default: float = 0.0) -> float:
        return importances.get(name, default)

    candidates: list[tuple[float, str]] = []

    # --- Heuristic security indicators (rule-based, independent of ML tree weights) ---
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
        candidates.append((1.0, note))

    if f["has_punycode"] >= 1.0:
        candidates.append(
            (
                0.90,
                "[Heuristic] Hostname contains Punycode ('xn--') encoding, which can disguise homograph lookalike domains.",
            )
        )

    kw_count = int(f["suspicious_keyword_count"])
    if kw_count > 0:
        shown = ", ".join(extraction.matched_keywords[:5])
        suffix = ", ..." if len(extraction.matched_keywords) > 5 else ""
        candidates.append(
            (
                0.70 + 0.05 * min(kw_count, 4),
                f"[Heuristic] Contains {kw_count} phishing-associated keyword(s): {shown}{suffix}.",
            )
        )

    if f["has_suspicious_tld"] >= 1.0 and extraction.tld:
        candidates.append(
            (
                0.65,
                f"[Heuristic] Uses a frequently abused top-level domain (.{extraction.tld}).",
            )
        )

    if f["is_https"] < 1.0:
        candidates.append(
            (
                0.55,
                "[Heuristic] Uses unencrypted HTTP rather than HTTPS.",
            )
        )

    # --- Model-derived statistical indicators (weighted by trained RF importances & benign baselines) ---
    subdomains = int(f["subdomain_count"])
    if subdomains >= 2:
        imp = _imp("subdomain_count", 0.05)
        candidates.append(
            (
                0.40 + imp * subdomains,
                f"[Model Feature] Contains {subdomains} subdomain levels (benign p95: {int(_p95('subdomain_count', 1.0))}, model importance {imp:.3f}).",
            )
        )

    url_len = int(f["url_length"])
    url_len_median = int(_median("url_length", 35.0))
    url_len_p95 = int(_p95("url_length", 85.0))
    if url_len > max(url_len_p95, url_len_median * 2):
        imp = _imp("url_length", 0.15)
        candidates.append(
            (
                0.35 + imp,
                f"[Model Feature] Long URL ({url_len} chars vs. benign training median {url_len_median} / p95 {url_len_p95}, model importance {imp:.3f}).",
            )
        )

    host_len = int(f["hostname_length"])
    host_len_median = int(_median("hostname_length", 15.0))
    host_len_p95 = int(_p95("hostname_length", 25.0))
    if host_len > max(host_len_p95, 28):
        imp = _imp("hostname_length", 0.08)
        candidates.append(
            (
                0.30 + imp,
                f"[Model Feature] Long hostname ({host_len} chars vs. benign median {host_len_median} / p95 {host_len_p95}, model importance {imp:.3f}).",
            )
        )

    hyphens = int(f["hyphen_count"])
    hyphen_p95 = int(_p95("hyphen_count", 3.0))
    if hyphens >= max(4, hyphen_p95 + 1):
        imp = _imp("hyphen_count", 0.06)
        candidates.append(
            (
                0.25 + imp,
                f"[Model Feature] High hyphen count ({hyphens} hyphens vs. benign p95 {hyphen_p95}, model importance {imp:.3f}).",
            )
        )

    digits = int(f["digit_count"])
    digit_p95 = int(_p95("digit_count", 6.0))
    if digits >= max(6, digit_p95 + 1):
        imp = _imp("digit_count", 0.06)
        candidates.append(
            (
                0.25 + imp,
                f"[Model Feature] High digit count ({digits} digits vs. benign p95 {digit_p95}, model importance {imp:.3f}).",
            )
        )

    dots = int(f["dot_count"])
    dot_p95 = int(_p95("dot_count", 3.0))
    if dots >= max(4, dot_p95 + 1):
        imp = _imp("dot_count", 0.06)
        candidates.append(
            (
                0.22 + imp,
                f"[Model Feature] Elevated dot count ({dots} dots vs. benign p95 {dot_p95}, model importance {imp:.3f}).",
            )
        )

    entropy = float(f["url_entropy"])
    entropy_p95 = float(_p95("url_entropy", 4.45))
    if entropy > max(4.45, entropy_p95):
        imp = _imp("url_entropy", 0.08)
        candidates.append(
            (
                0.28 + imp,
                f"[Model Feature] Elevated URL character entropy ({entropy:.2f} bits vs. benign p95 {entropy_p95:.2f}, model importance {imp:.3f}).",
            )
        )

    candidates.sort(key=lambda item: item[0], reverse=True)
    reasons = [msg for _, msg in candidates[:max_reasons]]

    if not reasons:
        clean_reasons = [
            f"[Model Feature] URL lexical profile (length {url_len}, entropy {entropy:.2f} bits, {dots} dots) aligns with benign training baselines.",
            "[Heuristic] Uses HTTPS with no suspicious keywords, IP hostnames, Punycode, or high-risk TLDs.",
        ]
        if risk_score >= 0.40:
            clean_reasons.append(
                f"[Model Feature] Combined model probability ({risk_score:.4f}) falls in the elevated risk range."
            )
        return clean_reasons

    if risk_score < 0.40:
        reasons.append(
            f"[Model Feature] Overall model score ({risk_score:.4f}) remains within the benign range."
        )

    return reasons[:max_reasons]
