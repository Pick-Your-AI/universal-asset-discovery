"""Collector version management contract (#344, UAD-E03-WP16-T01).

Records collector semver, immutable build, schema range and source contract
version on startup and on every observation. Publishes a compatibility
matrix for upgrade and fallback, quarantines unknown versions explicitly,
and preserves provenance across plugin versions without mixing schemas:
records are bucketed by (collector, schema_version) and upgrades derive a
new record carrying the old provenance chain while the original bucket
stays untouched.

Standard library only (Python 3.12+).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from functools import total_ordering
from typing import Any

CONTRACT_VERSION = (1, 0, 0)
CONTRACT_VERSION_STR = "1.0.0"

VERDICTS = ("compatible", "upgrade", "fallback", "quarantine")
UNKNOWN_VERSION_TOKENS = ("", "unknown", "?", "none", "null")


class VersionError(ValueError):
    """Raised on a malformed semver or record."""


@total_ordering
@dataclass(frozen=True)
class Version:
    major: int
    minor: int
    patch: int

    def __str__(self) -> str:
        return f"{self.major}.{self.minor}.{self.patch}"

    def __lt__(self, other: "Version") -> bool:
        return (self.major, self.minor, self.patch) < (other.major, other.minor, other.patch)

    def __eq__(self, other: object) -> bool:
        return (
            isinstance(other, Version)
            and (self.major, self.minor, self.patch) == (other.major, other.minor, other.patch)
        )

    @classmethod
    def parse(cls, value: str) -> "Version | None":
        """Parse strict x.y.z; None for unknown/unparseable version tokens."""
        if not isinstance(value, str) or value.strip().lower() in UNKNOWN_VERSION_TOKENS:
            return None
        parts = value.strip().split(".")
        if len(parts) != 3:
            return None
        try:
            parsed = [int(part) for part in parts]
        except ValueError:
            return None
        if any(part < 0 for part in parsed):
            return None
        return cls(*parsed)


#: Published compatibility matrix. For each collector: the current version
#: and the payload schema versions it understands, with the collector
#: version window that may produce each schema and, for schemas newer than
#: the current collector, the fallback reader versions.
COMPATIBILITY_MATRIX: dict[str, dict] = {
    "bastet-collector": {
        "current": "2.0.0",
        "schemas": {
            "1.0.0": {"since": "1.0.0", "until": "1.9.9"},
            "2.0.0": {"since": "2.0.0"},
            "3.0.0": {"since": "3.0.0", "fallback_versions": ["2.5.0"]},
        },
    },
    "generic-http-collector": {
        "current": "1.3.0",
        "schemas": {
            "1.0.0": {"since": "1.0.0", "until": "1.2.9"},
            "1.3.0": {"since": "1.3.0"},
        },
    },
}


@dataclass(frozen=True)
class Assessment:
    verdict: str  # compatible | upgrade | fallback | quarantine
    reason: str | None = None
    fallback_version: str | None = None


@dataclass(frozen=True)
class CollectorRecord:
    collector_name: str
    collector_version: str
    schema_version: str
    source_contract_version: str
    payload: dict
    build_id: str | None = None
    provenance: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "provenance", tuple(self.provenance))


@dataclass(frozen=True)
class QuarantineEntry:
    record: CollectorRecord
    reason: str


def native_schema(matrix_entry: dict) -> str | None:
    """The payload schema native to the matrix's current collector version."""
    current = Version.parse(matrix_entry["current"])
    if current is None:
        return None
    for schema, window in matrix_entry["schemas"].items():
        since = Version.parse(window["since"])
        until = Version.parse(window.get("until")) if window.get("until") else None
        if since is not None and since <= current and (until is None or current <= until):
            return schema
    return None


def assess(
    matrix: dict[str, dict],
    collector_name: str,
    collector_version: str,
    schema_version: str,
) -> Assessment:
    """Evaluate a (collector, version, schema) triple against the matrix."""
    matrix_entry = matrix.get(collector_name)
    if matrix_entry is None:
        return Assessment("quarantine", reason="unknown_collector")

    version = Version.parse(collector_version)
    if version is None:
        return Assessment("quarantine", reason="unknown_version")

    schemas = matrix_entry.get("schemas", {})
    if schema_version not in schemas:
        return Assessment("quarantine", reason="unknown_schema")

    window = schemas[schema_version]
    since = Version.parse(window.get("since", ""))
    until = Version.parse(window.get("until")) if window.get("until") else None
    if since is None:
        return Assessment("quarantine", reason="unknown_schema")

    native = native_schema(matrix_entry)
    if native is None:
        return Assessment("quarantine", reason="unknown_version")

    if schema_version == native:
        if version < since or (until is not None and version > until):
            return Assessment("quarantine", reason="version_outside_schema_window")
        return Assessment("compatible")

    payload_schema = Version.parse(schema_version)
    native_version = Version.parse(native)
    if payload_schema < native_version:  # upgrade path
        if version < since or (until is not None and version > until):
            return Assessment("quarantine", reason="version_outside_schema_window")
        return Assessment("upgrade")

    # Payload schema is newer than the current collector: fall back to the
    # newest known reader from the matrix, if one is published.
    if version < since:
        return Assessment("quarantine", reason="version_outside_schema_window")
    fallbacks = [Version.parse(item) for item in window.get("fallback_versions", [])]
    fallbacks = sorted(item for item in fallbacks if item is not None)
    if not fallbacks:
        return Assessment("quarantine", reason="no_fallback_reader")
    return Assessment("fallback", fallback_version=str(fallbacks[-1]))


def assess_record(matrix: dict[str, dict], record: CollectorRecord) -> Assessment:
    return assess(
        matrix,
        record.collector_name,
        record.collector_version,
        record.schema_version,
    )


class CollectorLedger:
    """Provenance-preserving record ledger, bucketed by (collector, schema).

    Records with different payload schemas never merge: every bucket holds
    records of exactly one schema version, and an upgrade derives a new
    record carrying the old provenance chain while the original bucket
    stays untouched.
    """

    def __init__(self, matrix: dict[str, dict] | None = None) -> None:
        self._matrix = matrix if matrix is not None else COMPATIBILITY_MATRIX
        self._buckets: dict[tuple[str, str], list[CollectorRecord]] = {}
        self._quarantine: list[QuarantineEntry] = []

    def ingest(self, record: CollectorRecord) -> Assessment:
        if not isinstance(record, CollectorRecord):
            raise VersionError("record must be a CollectorRecord")
        result = assess_record(self._matrix, record)
        if result.verdict == "quarantine":
            self._quarantine.append(QuarantineEntry(record, result.reason or "quarantined"))
        else:
            self._buckets.setdefault((record.collector_name, record.schema_version), []).append(record)
        return result

    def quarantine(self) -> tuple[QuarantineEntry, ...]:
        return tuple(self._quarantine)

    def records(self, collector_name: str, schema_version: str | None = None) -> tuple[CollectorRecord, ...]:
        if schema_version is not None:
            return tuple(self._buckets.get((collector_name, schema_version), ()))
        return tuple(
            record
            for (name, _schema), records in sorted(self._buckets.items())
            if name == collector_name
            for record in records
        )

    def buckets(self, collector_name: str) -> dict[str, tuple[CollectorRecord, ...]]:
        return {
            schema: tuple(records)
            for (name, schema), records in sorted(self._buckets.items())
            if name == collector_name
        }

    def upgrade_record(self, record: CollectorRecord) -> CollectorRecord:
        """Derive a current-schema record carrying the old provenance chain.

        The original record and its schema bucket are never mutated; the
        derived record lands in the native-schema bucket with an explicit
        provenance marker.
        """
        if not isinstance(record, CollectorRecord):
            raise VersionError("record must be a CollectorRecord")
        result = assess_record(self._matrix, record)
        if result.verdict != "upgrade":
            raise VersionError(f"record is not upgradable: {result.verdict}")
        native = native_schema(self._matrix[record.collector_name])
        assert native is not None
        derived = CollectorRecord(
            collector_name=record.collector_name,
            collector_version=record.collector_version,
            schema_version=native,
            source_contract_version=record.source_contract_version,
            payload=record.payload,
            build_id=record.build_id,
            provenance=record.provenance + (f"upgraded:{record.schema_version}->{native}",),
        )
        self._buckets.setdefault((record.collector_name, native), []).append(derived)
        return derived
