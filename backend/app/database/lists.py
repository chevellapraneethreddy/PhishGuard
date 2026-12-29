"""Allow/block list normalization, CRUD operations, and precedence resolution."""

from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import and_, or_, select
from sqlalchemy.orm import Session

from backend.app.database.models import ListEntry
from backend.app.ml.url_validator import normalize_hostname, validate_and_normalize_url


@dataclass(frozen=True)
class ListDecision:
    """Resolved allow/block list decision when a URL matches stored rules."""

    verdict: str
    risk_score: float
    decision_source: str
    reasons: list[str]
    matched_entry: ListEntry
    overrode_block: bool


def normalize_list_pattern(entry_type: str, raw_value: str) -> str:
    """Validate and normalize a URL or domain pattern for allow/block storage."""
    if entry_type == "url":
        return validate_and_normalize_url(raw_value).normalized_url
    if entry_type == "domain":
        hostname, _ = normalize_hostname(raw_value)
        return hostname
    raise ValueError(f"Unsupported entry_type: {entry_type}")


def domain_suffix_candidates(hostname: str) -> list[str]:
    """Return exact hostname and parent domain suffixes for hierarchical matching."""
    cleaned = hostname.lower().rstrip(".")
    labels = cleaned.split(".")
    if len(labels) <= 1:
        return [cleaned]
    return [".".join(labels[i:]) for i in range(len(labels) - 1)]


def resolve_list_decision(
    db: Session,
    normalized_url: str,
    hostname: str,
) -> ListDecision | None:
    """Evaluate allow/block list matches with strict allow-precedence.

    Precedence rules:
    1. Any matching ALLOW rule (exact URL match preferred over domain match) ensures
       verdict == 'legitimate' (risk_score = 0.0) and is NEVER blocked even if a
       conflicting BLOCK rule exists.
    2. Otherwise, any matching BLOCK rule (exact URL match preferred over domain match)
       yields verdict == 'phishing' (risk_score = 1.0).
    3. Otherwise returns None so scanning continues via cache / ML model.
    """
    domain_candidates = domain_suffix_candidates(hostname)
    stmt = select(ListEntry).where(
        or_(
            and_(ListEntry.entry_type == "url", ListEntry.pattern == normalized_url),
            and_(ListEntry.entry_type == "domain", ListEntry.pattern.in_(domain_candidates)),
        )
    )
    matches = list(db.scalars(stmt).all())
    if not matches:
        return None

    allow_matches = [m for m in matches if m.list_type == "allow"]
    block_matches = [m for m in matches if m.list_type == "block"]

    # Prefer exact URL match over domain match, and longest domain pattern over parent domain.
    def _specificity_key(entry: ListEntry) -> tuple[int, int]:
        return (1 if entry.entry_type == "url" else 0, len(entry.pattern))

    if allow_matches:
        allow_matches.sort(key=_specificity_key, reverse=True)
        winner = allow_matches[0]
        overrode_block = len(block_matches) > 0
        reason_text = (
            f"[Allow List] Explicitly allow-listed by {winner.entry_type} rule '{winner.pattern}'"
        )
        if winner.reason:
            reason_text += f" ({winner.reason})"
        if overrode_block:
            block_matches.sort(key=_specificity_key, reverse=True)
            reason_text += (
                f"; allow-list precedence overrode conflicting block rule '{block_matches[0].pattern}'."
            )
        else:
            reason_text += "."
        return ListDecision(
            verdict="legitimate",
            risk_score=0.0,
            decision_source="allow_list",
            reasons=[reason_text],
            matched_entry=winner,
            overrode_block=overrode_block,
        )

    block_matches.sort(key=_specificity_key, reverse=True)
    winner = block_matches[0]
    reason_text = f"[Block List] Matched {winner.entry_type} block rule '{winner.pattern}'"
    if winner.reason:
        reason_text += f" ({winner.reason})"
    reason_text += "."
    return ListDecision(
        verdict="phishing",
        risk_score=1.0,
        decision_source="block_list",
        reasons=[reason_text],
        matched_entry=winner,
        overrode_block=False,
    )
