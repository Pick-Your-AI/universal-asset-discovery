"""Ingest matching conflict resolution (UAD-E12-WP11-T01, #903)."""

from .matching_conflicts import (
    CONTRACT_VERSION,
    CONTRACT_VERSION_STR,
    MatchResolution,
    MatchingConflictStore,
    resolve_matching_conflict,
)

__all__ = [
    "CONTRACT_VERSION",
    "CONTRACT_VERSION_STR",
    "MatchResolution",
    "MatchingConflictStore",
    "resolve_matching_conflict",
]
