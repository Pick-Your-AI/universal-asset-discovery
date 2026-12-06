"""Hardware observations contract (UAD-E07-WP10-T01, #515).

Attaches typed hardware facts and nullable catalog revision pointers to
tenant/device observations inside user_data. Every fact carries its own
provenance (source, record, observed time), an explicit verification
state, an optional match confidence, and optional slot/component lineage.
Observations survive unmatched catalog lookups (pointer stays null, never
guessed). Serial-like data is excluded by default at admission and is
redacted at the catalog boundary — unit facts never enter the product
catalog. Store access is tenant-scoped.

Standard library only (Python 3.12+). Flat imports: this directory is
hyphenated and is imported flat by its test file.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping

VALID_VERIFICATION_STATES = frozenset({"verified", "unverified", "unknown"})
VALID_MATCH_STATUSES = frozenset({"exact", "no_match", "ambiguous"})

#: Serial-like and unit-identifying fields excluded by default.
SERIAL_LIKE_FIELDS = frozenset(
    {
        "serial_number",
        "unit_serial",
        "physical_serial",
        "mac_address",
        "ip_addr",
        "hostname",
        "device_id",
        "device_uuid",
        "tenant_id",
        "user_id",
    }
)

SERIAL_LIKE_SUBSTRINGS = ("serial", "mac_address", "ip_addr")

#: Known typed hardware fact fields: field -> python type name.
TYPED_FIELDS: dict[str, str] = {
    "cpu.vendor": "str",
    "cpu.model": "str",
    "cpu.logical_processors": "int",
    "cpu.fpops": "float",
    "memory.bytes": "int",
    "gpu.vendor": "str",
    "gpu.model": "str",
    "gpu.vram_bytes": "int",
    "disk.total_bytes": "int",
}


@dataclass(frozen=True)
class HardwareFact:
    field: str
    value: Any
    verification_state: str
    source_id: str
    source_record_id: str
    observed_at: str
    unit: str | None = None
    match_confidence: float | None = None
    slot: dict | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "field": self.field,
            "value": self.value,
            "verification_state": self.verification_state,
            "provenance": {
                "source_id": self.source_id,
                "source_record_id": self.source_record_id,
                "observed_at": self.observed_at,
            },
        }
        if self.unit is not None:
            payload["unit"] = self.unit
        if self.match_confidence is not None:
            payload["match_confidence"] = self.match_confidence
        if self.slot is not None:
            payload["slot"] = self.slot
        return payload


@dataclass(frozen=True)
class CatalogPointer:
    field: str
    catalog_revision_id: str | None
    match_status: str
    match_confidence: float | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "field": self.field,
            "catalog_revision_id": self.catalog_revision_id,
            "match_status": self.match_status,
            "match_confidence": self.match_confidence,
        }


@dataclass
class HardwareObservationStore:
    """Tenant-scoped store of per-device hardware facts and pointers."""

    observations: dict[str, dict[str, Any]] = field(default_factory=dict)

    def admit(self, payload: Mapping[str, Any]) -> tuple[str, str]:
        """Admit one hardware observation; serial-like fields are refused."""
        for key in ("observation_id", "tenant_id", "device_uuid", "facts"):
            if key not in payload or payload[key] in (None, ""):
                return "refused", "missing_required_field"
        for fact in payload["facts"]:
            if not isinstance(fact, dict):
                return "refused", "invalid_fact_shape"
            field_name = str(fact.get("field", ""))
            lowered = field_name.lower()
            if field_name in SERIAL_LIKE_FIELDS or any(
                token in lowered for token in SERIAL_LIKE_SUBSTRINGS
            ):
                return "refused", "serial_like_field_excluded"
            for key in ("source_id", "source_record_id", "observed_at"):
                if key not in fact or fact[key] in (None, ""):
                    return "refused", "missing_fact_provenance"
            verification = fact.get("verification_state", "unknown")
            if verification not in VALID_VERIFICATION_STATES:
                return "refused", "invalid_verification_state"
            if "value" not in fact:
                return "refused", "missing_fact_provenance"
            if fact["value"] in (None, ""):
                # A missing model stays explicit: null value allowed only
                # under the explicit unknown verification state.
                if verification != "unknown":
                    return "refused", "missing_fact_provenance"
                continue
            expected_type = TYPED_FIELDS.get(field_name)
            if expected_type == "int" and not isinstance(fact["value"], int):
                return "refused", "fact_type_mismatch"
            if expected_type == "str" and not isinstance(fact["value"], str):
                return "refused", "fact_type_mismatch"
            if expected_type == "float" and not isinstance(fact["value"], (int, float)):
                return "refused", "fact_type_mismatch"
        observation_id = str(payload["observation_id"])
        if observation_id in self.observations:
            return "refused", "duplicate_observation_id"
        self.observations[observation_id] = dict(payload)
        return "accepted", "ok"

    def facts_for(self, tenant_id: str, device_uuid: str) -> list[dict[str, Any]]:
        """Tenant-scoped read: only this tenant's device facts."""
        results: list[dict[str, Any]] = []
        for observation in self.observations.values():
            if observation["tenant_id"] != tenant_id:
                continue
            if observation["device_uuid"] != device_uuid:
                continue
            for fact in observation["facts"]:
                results.append(
                    HardwareFact(
                        field=str(fact["field"]),
                        value=fact["value"],
                        verification_state=fact.get("verification_state", "unknown"),
                        source_id=str(fact["source_id"]),
                        source_record_id=str(fact["source_record_id"]),
                        observed_at=str(fact["observed_at"]),
                        unit=fact.get("unit"),
                        match_confidence=fact.get("match_confidence"),
                        slot=fact.get("slot"),
                    ).to_dict()
                )
        return results

    def resolve_catalog(
        self,
        observation_id: str,
        catalog: Mapping[str, Mapping[str, Any]],
    ) -> list[CatalogPointer]:
        """Resolve nullable catalog revision pointers per fact.

        exact -> pointer with revision id and confidence; no_match ->
        pointer stays null and the observation survives; ambiguous ->
        pointer stays null with match_status ambiguous (never guessed).
        """
        observation = self.observations[observation_id]
        pointers: list[CatalogPointer] = []
        for fact in observation["facts"]:
            field_name = str(fact["field"])
            candidates = [
                revision
                for revision in catalog.values()
                if revision.get("fact_field") == field_name
                and revision.get("value") == fact["value"]
            ]
            if len(candidates) == 1:
                pointers.append(
                    CatalogPointer(
                        field=field_name,
                        catalog_revision_id=str(candidates[0]["revision_id"]),
                        match_status="exact",
                        match_confidence=candidates[0].get("match_confidence", 1.0),
                    )
                )
            elif len(candidates) > 1:
                pointers.append(
                    CatalogPointer(
                        field=field_name,
                        catalog_revision_id=None,
                        match_status="ambiguous",
                        match_confidence=None,
                    )
                )
            else:
                pointers.append(
                    CatalogPointer(
                        field=field_name,
                        catalog_revision_id=None,
                        match_status="no_match",
                        match_confidence=None,
                    )
                )
        return pointers

    def to_catalog_projection(self, observation_id: str) -> list[dict[str, Any]]:
        """Catalog-boundary projection: only product-level facts.

        Unit serials, device/tenant identifiers, and raw observation data
        are redacted (never enter the product catalog); pointers and
        product-level fact fields pass through.
        """
        observation = self.observations[observation_id]
        projection: list[dict[str, Any]] = []
        for fact in observation["facts"]:
            field_name = str(fact["field"])
            if field_name in SERIAL_LIKE_FIELDS or any(
                token in field_name.lower() for token in SERIAL_LIKE_SUBSTRINGS
            ):
                continue
            entry: dict[str, Any] = {"field": field_name}
            for key in ("value", "unit", "verification_state", "match_confidence"):
                if key in fact:
                    entry[key] = fact[key]
            projection.append(entry)
        return projection


def check_fixture_metadata(fixture: Mapping[str, Any]) -> None:
    assert fixture.get("collection") == "user_data", "collection must be user_data"
    assert fixture.get("synthetic_only") is True, "fixture must be synthetic-only"
    assert fixture.get("contains_real_pii_or_serials") is False, "fixture must be sanitized"
