"""Hardware catalog matching harness (UAD-E06-WP06-T01 neighbor, #447).

Links normalized E06 observations to E08 hardware-catalog identity via the
evidence-backed candidate API from packages/uad_hardware_catalog_matching
(#600). Each link retains the match rule, catalog algorithm revision,
contenders and confidence; a missing or tied revision stays null (never
guessed). Candidate links are reproducible: identical inputs yield
identical results, and source values are never mutated. Passive Phase 1
only: synthetic replay, no workload/credentials/live endpoints/execution.
Provenance (observed_at, ingested_at, device_uuid, source_record_id,
adapter_version, schema_version) is preserved verbatim on every result.

Standard library only (Python 3.12+); the #600 package is imported normally
(PYTHONPATH=packages), no sibling path loading.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping

from uad_hardware_catalog_matching import HardwareCatalogMatcher

CONTRACT_VERSION = (1, 0, 0)
CONTRACT_VERSION_STR = "1.0.0"
COLLECTION = "hardware_catalog"

REQUIRED_PROVENANCE_FIELDS = (
    "tenant_id",
    "device_uuid",
    "source_id",
    "source_record_id",
    "observed_at",
    "ingested_at",
    "adapter_version",
    "schema_version",
)

#: normalized observation keys forwarded to the catalog vocabulary.
CATALOG_VOCABULARY_KEYS = ("pci", "usb", "smbios", "name")


class CatalogMatchError(ValueError):
    """Raised on a malformed observation or a refused matcher operation."""


@dataclass(frozen=True)
class CatalogMatchResult:
    tenant_id: str
    device_uuid: str
    source_id: str
    source_record_id: str
    observed_at: str
    ingested_at: str
    adapter_version: str
    schema_version: str
    outcome: str                 # resolved | ambiguous | needs_review | unresolved_unknown | unmatched_placeholder
    subject_id: str | None
    candidates: tuple[str, ...]
    method: str
    confidence: float | None
    algorithm_revision: str
    revision: str | None         # null unless uniquely supported


def compute_revision(subject_id: str | None, revision_map: Mapping[str, tuple[str, ...]]) -> str | None:
    """Revision stays null unless exactly one revision is supported."""
    if subject_id is None:
        return None
    supported = tuple(revision_map.get(subject_id, ()))
    return supported[0] if len(supported) == 1 else None


@dataclass
class CatalogMatchHarness:
    """Provenance-preserving wrapper over the #600 candidate API."""

    matcher: HardwareCatalogMatcher
    revision_map: dict[str, tuple[str, ...]] = field(default_factory=dict)

    def match(self, tenant_id: str, observation: Mapping[str, Any]) -> CatalogMatchResult:
        """Resolve one normalized observation; reproducible and read-only."""
        if not isinstance(tenant_id, str) or not tenant_id:
            raise CatalogMatchError("tenant_id must be a non-empty string")
        if not isinstance(observation, Mapping):
            raise CatalogMatchError("observation must be an object")
        for field in REQUIRED_PROVENANCE_FIELDS:
            if not isinstance(observation.get(field), str) or not observation[field]:
                raise CatalogMatchError(f"observation {field} must be a non-empty string")
        normalized = observation.get("normalized")
        if not isinstance(normalized, dict):
            raise CatalogMatchError("observation normalized must be an object")

        vocabulary = {key: normalized[key] for key in CATALOG_VOCABULARY_KEYS if key in normalized}
        operation = {
            "target_collection": COLLECTION,
            "operation": "resolve_observation",
            "observation": {
                # Provenance stays OUTSIDE the catalog operation: the
                # composite id is catalog vocabulary, never unit telemetry.
                "observation_id": f"{observation['source_id']}:{observation['source_record_id']}",
                **vocabulary,
                "now": observation["ingested_at"],
            },
        }
        result = self.matcher.apply(operation)
        if result.get("disposition") != "accepted":
            raise CatalogMatchError(f"matcher refused: {result.get('reason')}")
        match = result["match"]
        subject_id = match["subject_id"]
        return CatalogMatchResult(
            tenant_id=tenant_id,
            device_uuid=observation["device_uuid"],
            source_id=observation["source_id"],
            source_record_id=observation["source_record_id"],
            observed_at=observation["observed_at"],
            ingested_at=observation["ingested_at"],
            adapter_version=observation["adapter_version"],
            schema_version=observation["schema_version"],
            outcome=match["outcome"],
            subject_id=subject_id,
            candidates=tuple(match["candidates"]),
            method=match["method"],
            confidence=match["confidence"],
            algorithm_revision=match["algorithm_revision"],
            revision=compute_revision(subject_id, self.revision_map),
        )
