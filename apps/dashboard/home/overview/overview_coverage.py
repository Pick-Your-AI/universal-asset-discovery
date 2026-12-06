"""Coverage and freshness classification for the dashboard home overview.

Stdlib only (Python 3.12+). The classifier separates a true empty tenant from
unknown coverage, stale data and partial sources:

- ``empty``: the query succeeded, every expected source responded, the count is
  zero and the data is fresh;
- ``unknown``: zero records but a source is missing, or the refresh time is
  unknown - never rendered as "nothing exists";
- ``stale``: data exists but is older than the freshness budget;
- ``partial``: some sources failed, so the count is a lower bound.

A count from partial, stale or unknown coverage is a lower bound
(``count_is_lower_bound``), never a full inventory claim.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

STALE_AFTER_SECONDS = 86400
MAX_CLOCK_SKEW_SECONDS = 60

STATUS_READY = "ready"
STATUS_EMPTY = "empty"
STATUS_PARTIAL = "partial"
STATUS_STALE = "stale"
STATUS_UNKNOWN = "unknown"
STATUS_DENIED = "denied"
STATUS_LOADING = "loading"
STATUS_ERROR = "error"
SECTION_STATUSES = frozenset(
    {
        STATUS_READY,
        STATUS_EMPTY,
        STATUS_PARTIAL,
        STATUS_STALE,
        STATUS_UNKNOWN,
        STATUS_DENIED,
        STATUS_LOADING,
        STATUS_ERROR,
    }
)

COVERAGE_COMPLETE = "complete"
COVERAGE_PARTIAL = "partial"
COVERAGE_UNKNOWN = "unknown"
FRESHNESS_FRESH = "fresh"
FRESHNESS_STALE = "stale"
FRESHNESS_UNKNOWN = "unknown"

RAW_STATUSES = frozenset({"ok", "partial", "denied", "error", "loading"})

REASON_LOADING = "loading"
REASON_DENIED = "access_denied"
REASON_ERROR = "source_error"
REASON_SOURCE_MISSING = "source_missing"
REASON_REFRESH_UNKNOWN = "refresh_time_unknown"
REASON_STALE = "stale_data"
REASON_PARTIAL = "partial_sources"
REASON_EMPTY = "empty_tenant"


@dataclass(frozen=True)
class Coverage:
    """The classified coverage of one overview section."""

    status: str
    coverage: str
    freshness: str
    count: int
    count_is_lower_bound: bool
    refresh_age_seconds: int | None
    reason: str | None


def parse_timestamp(value: object) -> int | None:
    """Parse an ISO-8601 UTC timestamp to epoch seconds, or None."""
    if value is None:
        return None
    if not isinstance(value, str) or not value:
        raise ValueError("timestamp must be an ISO-8601 string or null")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"invalid timestamp {value!r}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return int(parsed.timestamp())


def _bounded_int(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{name} must be an integer >= 0")
    return value


def classify(
    *,
    raw_status: str,
    count: int,
    refreshed_at: str | None,
    now: int,
    sources_reported: int,
    sources_expected: int,
    stale_after_seconds: int = STALE_AFTER_SECONDS,
) -> Coverage:
    """Classify one section's coverage, freshness and count semantics."""
    if raw_status not in RAW_STATUSES:
        raise ValueError(f"unsupported raw status {raw_status!r}")
    count = _bounded_int(count, "count")
    reported = _bounded_int(sources_reported, "sources_reported")
    expected = _bounded_int(sources_expected, "sources_expected")
    now = _bounded_int(now, "now")
    if expected == 0:
        raise ValueError("sources_expected must be > 0")
    if reported > expected:
        raise ValueError("sources_reported cannot exceed sources_expected")
    if (
        isinstance(stale_after_seconds, bool)
        or not isinstance(stale_after_seconds, int)
        or stale_after_seconds <= 0
    ):
        raise ValueError("stale_after_seconds must be an integer > 0")

    age: int | None = None
    if refreshed_at is not None:
        stamp = parse_timestamp(refreshed_at)
        age = now - stamp
        if age < -MAX_CLOCK_SKEW_SECONDS:
            raise ValueError("refresh time is in the future")
        age = max(0, age)
    all_sources = reported == expected

    if raw_status == "loading":
        return Coverage(
            STATUS_LOADING,
            COVERAGE_UNKNOWN,
            FRESHNESS_UNKNOWN,
            0,
            False,
            age,
            REASON_LOADING,
        )
    if raw_status == "denied":
        return Coverage(
            STATUS_DENIED,
            COVERAGE_UNKNOWN,
            FRESHNESS_UNKNOWN,
            0,
            False,
            age,
            REASON_DENIED,
        )
    if raw_status == "error":
        return Coverage(
            STATUS_ERROR,
            COVERAGE_UNKNOWN,
            FRESHNESS_UNKNOWN,
            0,
            False,
            age,
            REASON_ERROR,
        )
    if raw_status == "partial":
        freshness = (
            FRESHNESS_UNKNOWN
            if age is None
            else (FRESHNESS_STALE if age > stale_after_seconds else FRESHNESS_FRESH)
        )
        return Coverage(
            STATUS_PARTIAL,
            COVERAGE_PARTIAL,
            freshness,
            count,
            True,
            age,
            REASON_PARTIAL,
        )

    if count == 0 and not all_sources:
        return Coverage(
            STATUS_UNKNOWN,
            COVERAGE_UNKNOWN,
            FRESHNESS_UNKNOWN,
            0,
            False,
            age,
            REASON_SOURCE_MISSING,
        )
    if age is None:
        return Coverage(
            STATUS_UNKNOWN,
            COVERAGE_PARTIAL if count else COVERAGE_UNKNOWN,
            FRESHNESS_UNKNOWN,
            count,
            count > 0,
            None,
            REASON_REFRESH_UNKNOWN,
        )
    if age > stale_after_seconds:
        coverage = COVERAGE_COMPLETE if all_sources else COVERAGE_PARTIAL
        return Coverage(
            STATUS_STALE, coverage, FRESHNESS_STALE, count, True, age, REASON_STALE
        )
    if count == 0:
        return Coverage(
            STATUS_EMPTY,
            COVERAGE_COMPLETE,
            FRESHNESS_FRESH,
            0,
            False,
            age,
            REASON_EMPTY,
        )
    coverage = COVERAGE_COMPLETE if all_sources else COVERAGE_PARTIAL
    return Coverage(
        STATUS_READY,
        coverage,
        FRESHNESS_FRESH,
        count,
        not all_sources,
        age,
        None if all_sources else REASON_PARTIAL,
    )
