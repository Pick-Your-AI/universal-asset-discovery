"""Read models for authorized observation and receipt reads (E13-08).

Stdlib only (Python 3.12+). Records are tenant- and device-scoped; raw payloads
are stored but never served by this API.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

QUALITY_STATES = frozenset({"observed", "partial", "unknown", "conflicting"})
RECEIPT_RECORD_STATUSES = frozenset({"accepted", "duplicate", "conflict", "rejected"})
RECEIPT_COUNT_KEYS = ("accepted", "duplicate", "conflict", "rejected")
OBSERVATION_SCHEMA_VERSION = "1.0.0"


@dataclass(frozen=True)
class ObservationRecord:
    """One normalized observation held in ``user_data``."""

    observation_id: str
    tenant_id: str
    device_id: str
    source_id: str
    source_record_id: str
    source_namespace: str
    collector_version: str
    schema_version: str
    observed_at: str | None
    ingested_at: str
    normalized_value: dict[str, Any]
    raw_value: dict[str, Any] | None
    catalog_id: str | None
    match_confidence: float | None
    quality_state: str
    quality_reasons: tuple[str, ...] = ()


@dataclass(frozen=True)
class ReceiptRecord:
    """One ingest receipt with per-record statuses."""

    receipt_id: str
    tenant_id: str
    device_id: str
    batch_id: str
    batch_version: str
    received_at: str
    counts: dict[str, int]
    records: tuple[dict[str, Any], ...]


@dataclass(frozen=True)
class ReadResponse:
    """One API response: status, headers and a JSON document."""

    http_status: int
    headers: dict[str, str]
    document: dict[str, Any]
