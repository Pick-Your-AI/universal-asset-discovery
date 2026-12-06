"""Ingest provenance and lineage (UAD-E12-WP06-T01, #858).

Carries the immutable source identifier, raw envelope/blob reference and its
SHA-256 digest, schema/collector versions, and the distinct observed_at vs
ingested_at timestamps from a validated envelope through to canonical
projections — without inventing a missing observed_at and without overwriting
prior provenance.

Python 3.12+ standard library only, plus the repo's stdlib-only
``uad_provenance`` package for canonical digests.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT / "packages") not in sys.path:
    sys.path.insert(0, str(ROOT / "packages"))

from uad_provenance.source_provenance import canonical, sha256  # noqa: E402

PROVENANCE_VERSION = "1.0.0"

#: Fields required to build a lineage record; none are invented.
REQUIRED_FIELDS = (
    "source_id",
    "source_record_id",
    "device_id",
    "observed_at",
    "ingested_at",
    "collector_version",
    "schema_version",
    "raw_value",
)

#: Lineage carried into catalog projections: attributable without unit identity.
PROJECTION_LINEAGE_FIELDS = (
    "source_id",
    "source_record_id",
    "raw_sha256",
    "collector_version",
    "schema_version",
    "observed_at",
    "ingested_at",
)


class LineageError(Exception):
    """Base class for lineage contract violations."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


class MissingObservedAt(LineageError):
    """observed_at is absent: it is reported, never invented."""

    def __init__(self) -> None:
        super().__init__("missing_observed_at", "observed_at is required and is never invented")


class DigestMismatch(LineageError):
    """A recorded payload digest differs from the recomputed one."""

    def __init__(self, expected: str, recorded: str) -> None:
        self.expected, self.recorded = expected, recorded
        super().__init__("digest_mismatch", f"recorded {recorded!r} != recomputed {expected!r}")


class ProvenanceConflict(LineageError):
    """Prior provenance differs; the prior record is kept, never overwritten."""

    def __init__(self, fields: list[str], prior: Any = None) -> None:
        self.fields = sorted(set(fields))
        self.prior = prior
        super().__init__(
            "provenance_conflict",
            "prior provenance differs in: " + ", ".join(self.fields),
        )


@dataclass(frozen=True)
class Lineage:
    """Immutable provenance record for one source record."""

    source_id: str
    source_record_id: str
    device_id: str
    observed_at: str
    ingested_at: str
    collector_version: str
    schema_version: str
    raw_reference: str | None
    raw_sha256: str

    def identity_key(self) -> tuple[str, str]:
        return (self.source_id, self.source_record_id)

    def to_dict(self) -> dict:
        return {
            "provenance_version": PROVENANCE_VERSION,
            "source_id": self.source_id,
            "source_record_id": self.source_record_id,
            "device_id": self.device_id,
            "observed_at": self.observed_at,
            "ingested_at": self.ingested_at,
            "collector_version": self.collector_version,
            "schema_version": self.schema_version,
            "raw_reference": self.raw_reference,
            "raw_sha256": self.raw_sha256,
        }

    def projection_lineage(self) -> dict:
        """Lineage for catalog projections: attributable, redacted of unit identity."""
        return {field: getattr(self, field) for field in PROJECTION_LINEAGE_FIELDS}


def _parse_utc(value: str) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset().total_seconds() != 0:
        return None
    return parsed


def _diff_fields(prior: "Lineage", incoming: "Lineage") -> list[str]:
    return [
        field
        for field in ("source_id", "source_record_id", "device_id", "observed_at",
                      "ingested_at", "collector_version", "schema_version",
                      "raw_reference", "raw_sha256")
        if getattr(prior, field) != getattr(incoming, field)
    ]


def build_lineage(observation: dict, *, raw_reference: str | None = None) -> "Lineage":
    """Build a lineage record from a validated envelope.

    Missing observed_at raises MissingObservedAt (never invented); a recorded
    payload digest that disagrees with the recomputed raw digest raises
    DigestMismatch (never overwritten).
    """
    if not isinstance(observation, dict):
        raise LineageError("invalid_type", "observation must be an object")
    missing = [field for field in REQUIRED_FIELDS if field not in observation]
    if missing:
        if "observed_at" in missing:
            raise MissingObservedAt()
        raise LineageError("missing_field", "missing: " + ", ".join(sorted(missing)))

    observed_at = observation["observed_at"]
    ingested_at = observation["ingested_at"]
    if _parse_utc(observed_at) is None:
        raise LineageError("invalid_timestamp", "observed_at must be ISO-8601 UTC")
    if _parse_utc(ingested_at) is None:
        raise LineageError("invalid_timestamp", "ingested_at must be ISO-8601 UTC")
    if _parse_utc(ingested_at) < _parse_utc(observed_at):
        raise LineageError("timestamp_skew", "ingested_at precedes observed_at")

    raw_value = observation["raw_value"]
    if not isinstance(raw_value, dict):
        raise LineageError("invalid_type", "raw_value must be an object")
    digest = sha256(canonical(raw_value))
    recorded = observation.get("payload_sha256")
    if recorded is not None and recorded != digest:
        raise DigestMismatch(expected=digest, recorded=str(recorded))

    return Lineage(
        source_id=observation["source_id"],
        source_record_id=observation["source_record_id"],
        device_id=observation["device_id"],
        observed_at=observed_at,
        ingested_at=ingested_at,
        collector_version=observation["collector_version"],
        schema_version=observation["schema_version"],
        raw_reference=raw_reference,
        raw_sha256=digest,
    )


def merge_lineage(prior: "Lineage | None", incoming: "Lineage") -> tuple["Lineage", str]:
    """Merge incoming lineage against prior; returns (kept_record, action).

    action is "new" or "identical". Prior provenance is never overwritten: a
    same-identity record with different content raises ProvenanceConflict.
    """
    if prior is None:
        return incoming, "new"
    if prior.identity_key() != incoming.identity_key():
        return incoming, "new"
    if prior == incoming:
        return prior, "identical"
    raise ProvenanceConflict(_diff_fields(prior, incoming), prior=prior)


def merge_into_store(store: dict, lineage: "Lineage") -> tuple[dict, str]:
    """Store lineages by identity key; prior entries are never replaced."""
    key = lineage.identity_key()
    if key in store:
        prior = store[key]
        if prior == lineage:
            return store, "identical"
        raise ProvenanceConflict(_diff_fields(prior, lineage), prior=prior)
    store[key] = lineage
    return store, "new"


def attach_to_projection(projection: dict, lineage: "Lineage") -> dict:
    """Attach redacted lineage to a catalog projection.

    An existing, different lineage raises ProvenanceConflict and leaves the
    projection untouched; an identical one is a no-op.
    """
    if not isinstance(projection, dict):
        raise LineageError("invalid_type", "projection must be an object")
    target = lineage.projection_lineage()
    existing = projection.get("lineage")
    if existing is None:
        projection["lineage"] = target
        return projection
    if existing == target:
        return projection
    raise ProvenanceConflict(["lineage"], prior=existing)
