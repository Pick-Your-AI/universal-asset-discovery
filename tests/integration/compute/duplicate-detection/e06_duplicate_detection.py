"""Duplicate detection harness (UAD-E06-WP06-T01, #445).

Idempotent ingestion keyed on (tenant, device UUID, source ID, stable
source record, source event identity). Exact retries emit one observation;
changed readings and independent reports retain their own lineage. Passive
Phase 1 only: synthetic replay, no workload/credentials/live endpoints/
execution. Provenance (observed_at, ingested_at, device_uuid,
source_record_id, adapter_version, schema_version) is preserved verbatim
for every admitted observation. Standard library only (Python 3.12+).
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Mapping

SCHEMA_VERSION = "1.0.0"
CONTRACT_VERSION = (1, 0, 0)
CONTRACT_VERSION_STR = "1.0.0"

REQUIRED_OBSERVATION_FIELDS = (
    "tenant_id",
    "device_uuid",
    "source_id",
    "source_record_id",
    "event_id",
    "observed_at",
    "ingested_at",
    "adapter_version",
    "schema_version",
)


class DuplicateDetectionError(ValueError):
    """Raised on a malformed observation."""


@dataclass(frozen=True)
class Observation:
    tenant_id: str
    device_uuid: str
    source_id: str
    source_record_id: str
    event_id: str
    observed_at: str
    ingested_at: str
    adapter_version: str
    schema_version: str
    payload: dict


def event_key(observation: Observation) -> tuple[str, str, str, str, str]:
    """Stable identity: tenant + device + source + record + event."""
    return (
        observation.tenant_id,
        observation.device_uuid,
        observation.source_id,
        observation.source_record_id,
        observation.event_id,
    )


def validate_observation(observation: Mapping[str, Any]) -> list[str]:
    problems: list[str] = []
    for field in REQUIRED_OBSERVATION_FIELDS:
        if not isinstance(observation.get(field), str) or not observation[field]:
            problems.append(f"observation {field} must be a non-empty string")
    if not isinstance(observation.get("payload"), dict):
        problems.append("observation payload must be an object")
    return problems


@dataclass
class DuplicateDetector:
    """Idempotent ingestion with per-key lineage retention."""

    _lineage: dict[tuple, list[Observation]] = field(default_factory=dict)
    rejected: list[dict] = field(default_factory=list)

    def ingest(self, observation: Observation | Mapping[str, Any]) -> str:
        """Admit one observation; returns the disposition.

        - provenance incomplete -> raises (never stored)
        - exact retry (same key + payload + observed_at) -> "duplicate",
          nothing stored again: exact retries emit one observation
        - same key, different payload -> "variant" (lineage retained)
        - same key, same payload, different observed_at -> "later_reading"
          (lineage retained)
        - first record for its key -> "new" or "corroborated"
        - second source reporting the same event -> "corroborated"
        """
        if isinstance(observation, Mapping):
            problems = validate_observation(observation)
            if problems:
                raise DuplicateDetectionError("; ".join(problems))
            observation = Observation(**{**observation, "payload": dict(observation["payload"])})
        if not isinstance(observation, Observation):
            raise DuplicateDetectionError("observation must be an Observation or an object")
        problems = validate_observation(
            {
                field: getattr(observation, field)
                for field in REQUIRED_OBSERVATION_FIELDS
            }
            | {"payload": observation.payload}
        )
        if problems:
            raise DuplicateDetectionError("; ".join(problems))

        key = event_key(observation)
        entries = self._lineage.setdefault(key, [])
        for existing in entries:
            if existing.payload == observation.payload and existing.observed_at == observation.observed_at:
                return "duplicate"

        first_for_key = not entries
        entries.append(observation)

        corroborated = len(self.sources_for_event(observation.tenant_id, observation.device_uuid, observation.event_id)) > 1
        if first_for_key:
            return "corroborated" if corroborated else "new"
        if corroborated:
            return "corroborated"
        if entries[0].payload != observation.payload:
            return "variant"
        return "later_reading"

    def records(self) -> tuple[Observation, ...]:
        """Every stored record, in ingestion order across keys."""
        return tuple(record for entries in self._lineage.values() for record in entries)

    def lineage(self, key: tuple) -> tuple[Observation, ...]:
        return tuple(self._lineage.get(key, ()))

    def sources_for_event(self, tenant_id: str, device_uuid: str, event_id: str) -> tuple[str, ...]:
        sources = {
            record.source_id
            for records in self._lineage.values()
            for record in records
            if record.tenant_id == tenant_id and record.device_uuid == device_uuid and record.event_id == event_id
        }
        return tuple(sorted(sources))

    def unique_event_count(self, tenant_id: str, device_uuid: str, event_id: str) -> int:
        """Stored records for one event identity (exact retries counted once)."""
        return sum(
            1
            for records in self._lineage.values()
            for record in records
            if record.tenant_id == tenant_id and record.device_uuid == device_uuid and record.event_id == event_id
        )


def check_fixture_metadata(fixture: Mapping[str, Any]) -> None:
    assert fixture.get("synthetic_only") is True, "fixture must be synthetic-only"
    assert fixture.get("contains_real_pii_or_serials") is False, "fixture must be sanitized"
    assert fixture.get("pinned_revisions", {}).get("boinc")
    assert fixture.get("pinned_revisions", {}).get("foldingathome")
