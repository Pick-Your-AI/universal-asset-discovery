"""Ingest matching conflict resolution (`UAD-E12-WP11-T01` / `#903`).

Store conflicting source claims and choose a deterministic policy outcome per
field. Confidence and freshness are ranked per field (reusing the #282
``arbitrate`` policy); ties stay explicit; revoked sources are excluded from
the ranking but their claims are never deleted; adjudication is reversible.
Original evidence is append-only and never overwritten.
Standard library only (Python 3.12+).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from uad_conflict_resolution import ClaimStore
from uad_conflict_resolution.conflict_resolution import arbitrate

CONTRACT_VERSION = (1, 0, 0)
CONTRACT_VERSION_STR = "1.0.0"


@dataclass(frozen=True)
class MatchResolution:
    """Deterministic, reversible choice among conflicting match claims."""

    preferred_claim_id: str | None
    decided_by: str
    tie: bool
    supporting_claim_ids: tuple[str, ...]
    all_claim_ids: tuple[str, ...]  # original evidence, never overwritten
    revoked_claim_ids: tuple[str, ...]
    trace: tuple[dict[str, Any], ...]


def resolve_matching_conflict(
    claims: list[dict],
    *,
    revoked_sources: frozenset[str] = frozenset(),
) -> MatchResolution:
    """Rank confidence/freshness per field; ties explicit; evidence preserved."""
    all_ids = tuple(sorted(c["claim_id"] for c in claims))
    revoked_ids = tuple(
        sorted(c["claim_id"] for c in claims if c.get("source_kind") in revoked_sources)
    )
    active = [c for c in claims if c.get("source_kind") not in revoked_sources]

    if not active:
        return MatchResolution(
            preferred_claim_id=None,
            decided_by="no_active_source",
            tie=False,
            supporting_claim_ids=(),
            all_claim_ids=all_ids,
            revoked_claim_ids=revoked_ids,
            trace=(),
        )

    choice = arbitrate(active)
    preferred = next(c for c in active if c["claim_id"] == choice["claim_id"])
    supporting = tuple(
        sorted(c["claim_id"] for c in active if c["value"] == preferred["value"])
    )
    return MatchResolution(
        preferred_claim_id=choice["claim_id"],
        decided_by=choice["decided_by"],
        tie=choice["tie"],
        supporting_claim_ids=supporting,
        all_claim_ids=all_ids,
        revoked_claim_ids=revoked_ids,
        trace=tuple(choice["trace"]),
    )


class MatchingConflictStore(ClaimStore):
    """Append-only matching conflict store with reversible adjudication (#282)."""


__all__ = [
    "CONTRACT_VERSION",
    "CONTRACT_VERSION_STR",
    "MatchResolution",
    "MatchingConflictStore",
    "resolve_matching_conflict",
]
