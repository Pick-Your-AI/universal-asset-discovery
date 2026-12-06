"""Reference resolver and validator for UAD Product Family Catalog v1 (#528).

Canonical product families are manufacturer-scoped and identified by a stable
UUID (uuid5 over manufacturer id + family slug). Rules:

* Family IDs are stable across renames: rename events append as-of versioned
  effective names and never change the family id.
* Family IDs are never shared across brands based on text: the same family
  slug under two manufacturers yields two distinct family ids; a rebrand is
  recorded as an explicit relationship between the two families.
* Marketing series, microarchitecture and revision stay separate fields: a
  marketing alias never changes the canonical effective name, the
  microarchitecture is its own optional field, and a missing revision stays
  ``unresolved`` instead of being invented.
* hardware_catalog only: tenant, serial, unit, device and raw observation
  keys are refused at any depth; evidence is mandatory and unproven specs
  stay explicit.

Standard library only; Python 3.12+.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any
import uuid

CONTRACT_VERSION = "1.0.0"
COLLECTION = "hardware_catalog"
FAMILY_NAMESPACE = uuid.UUID("7c2e9f1a-4d6b-4e8c-9a3f-5b1d8c2e7a46")

ISO_DT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")

VALID_ALIAS_TYPES = {"marketing", "oem", "historical"}
VALID_RELATIONSHIPS = {"rebrand", "acquisition", "spin_off"}
VALID_VERIFICATION_STATES = {"verified", "unverified", "unknown"}

FORBIDDEN_KEYS = {
    "serial_number",
    "unit_serial",
    "physical_serial",
    "device_id",
    "device_uuid",
    "tenant_id",
    "user_id",
    "principal_id",
    "enrollment_id",
    "observation_id",
    "installation_id",
    "installed_at",
    "host_id",
    "hostname",
    "mac_address",
    "raw_value",
    "raw_payload",
}

FORBIDDEN_KEY_SUBSTRINGS = ("serial", "install")


def _is_iso_utc(value: Any) -> bool:
    return isinstance(value, str) and bool(ISO_DT_RE.fullmatch(value))


def find_forbidden_keys(payload: Any) -> list[str]:
    """Recursively detect unit serial, device, installation, or tenant keys."""
    found: list[str] = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            lowered = key.lower()
            if (key in FORBIDDEN_KEYS or any(
                token in lowered for token in FORBIDDEN_KEY_SUBSTRINGS
            )) and value is not None:
                found.append(key)
            found.extend(find_forbidden_keys(value))
    elif isinstance(payload, list):
        for item in payload:
            found.extend(find_forbidden_keys(item))
    return sorted(set(found))


def _family_id(manufacturer_id: str, family_slug: str) -> str:
    return str(uuid.uuid5(FAMILY_NAMESPACE, f"{manufacturer_id}\x1f{family_slug}"))


@dataclass
class ProductFamilyCatalogStore:
    """In-memory reference catalog for manufacturer-scoped product families."""

    families: dict[str, dict[str, Any]] = field(default_factory=dict)
    links: list[dict[str, Any]] = field(default_factory=list)

    # -- operations -----------------------------------------------------------

    def register_family(self, operation: dict[str, Any]) -> dict[str, Any]:
        manufacturer_id = str(operation.get("manufacturer_id") or "")
        family_slug = str(operation.get("family_slug") or "").strip().lower()
        effective_name = str(operation.get("effective_name") or "").strip()
        if not manufacturer_id or not family_slug or not effective_name:
            return {"disposition": "refused", "reason": "invalid_family_shape"}

        family_id = _family_id(manufacturer_id, family_slug)
        if family_id in self.families:
            return {"disposition": "refused", "reason": "duplicate_family"}

        evidence = operation.get("evidence", [])
        if not isinstance(evidence, list) or not evidence:
            return {"disposition": "refused", "reason": "missing_evidence"}
        validated_evidence: list[dict[str, Any]] = []
        for item in evidence:
            if not isinstance(item, dict) or not str(item.get("source_id", "")).strip():
                return {"disposition": "refused", "reason": "invalid_evidence_shape"}
            recorded_at = item.get("recorded_at")
            if not _is_iso_utc(recorded_at):
                return {"disposition": "refused", "reason": "invalid_evidence_shape"}
            validated_evidence.append({
                "source_id": str(item["source_id"]),
                "source_type": str(item.get("source_type", "catalog_entry")),
                "recorded_at": recorded_at,
            })

        registered_at = operation.get("registered_at")
        if not _is_iso_utc(registered_at):
            return {"disposition": "refused", "reason": "invalid_family_shape"}

        microarchitecture = operation.get("microarchitecture")
        if microarchitecture is not None and not isinstance(microarchitecture, str):
            return {"disposition": "refused", "reason": "invalid_family_shape"}

        revision_id = operation.get("revision_id")
        spec_claims = operation.get("spec_claims", [])
        if not isinstance(spec_claims, list):
            return {"disposition": "refused", "reason": "invalid_family_shape"}
        validated_claims: list[dict[str, Any]] = []
        for claim in spec_claims:
            if not isinstance(claim, dict) or not str(claim.get("field", "")).strip():
                return {"disposition": "refused", "reason": "invalid_family_shape"}
            state = claim.get("verification_state", "unverified")
            if state not in VALID_VERIFICATION_STATES:
                return {"disposition": "refused", "reason": "invalid_family_shape"}
            validated_claims.append({
                "field": str(claim["field"]),
                "value": claim.get("value"),
                "verification_state": state,
            })

        record = {
            "contract_version": CONTRACT_VERSION,
            "collection": COLLECTION,
            "family": {
                "family_id": family_id,
                "manufacturer_id": manufacturer_id,
                "family_slug": family_slug,
                "effective_names": [
                    {
                        "name": effective_name,
                        "as_of": registered_at,
                        "until": None,
                    }
                ],
                "microarchitecture": microarchitecture,
                "revision_id": revision_id,
                "revision_status": "verified" if revision_id else "unresolved",
                "aliases": [],
                "spec_claims": validated_claims,
                "evidence": validated_evidence,
            },
        }
        self.families[family_id] = record
        return {"disposition": "accepted", "reason": "ok", "record": record}

    def rename_family(self, operation: dict[str, Any]) -> dict[str, Any]:
        family_id = str(operation.get("family_id") or "")
        record = self.families.get(family_id)
        if record is None:
            return {"disposition": "refused", "reason": "unknown_family"}
        new_name = str(operation.get("new_effective_name") or "").strip()
        as_of = operation.get("as_of")
        if not new_name or not _is_iso_utc(as_of):
            return {"disposition": "refused", "reason": "invalid_family_shape"}
        names = record["family"]["effective_names"]
        previous = names[-1]
        if _is_iso_utc(previous.get("as_of")) and previous["as_of"] >= as_of:
            return {"disposition": "refused", "reason": "rename_time_must_advance"}
        previous["until"] = as_of
        names.append({"name": new_name, "as_of": as_of, "until": None})
        return {"disposition": "accepted", "reason": "ok", "record": record}

    def record_alias(self, operation: dict[str, Any]) -> dict[str, Any]:
        family_id = str(operation.get("family_id") or "")
        record = self.families.get(family_id)
        if record is None:
            return {"disposition": "refused", "reason": "unknown_family"}
        alias = str(operation.get("alias") or "").strip()
        alias_type = operation.get("alias_type")
        source_id = str(operation.get("source_id") or "").strip()
        recorded_at = operation.get("recorded_at")
        if not alias or alias_type not in VALID_ALIAS_TYPES or not source_id:
            return {"disposition": "refused", "reason": "invalid_alias_shape"}
        if not _is_iso_utc(recorded_at):
            return {"disposition": "refused", "reason": "invalid_alias_shape"}
        record["family"]["aliases"].append({
            "alias": alias,
            "alias_type": alias_type,
            "source_id": source_id,
            "recorded_at": recorded_at,
        })
        return {"disposition": "accepted", "reason": "ok", "record": record}

    def link_families(self, operation: dict[str, Any]) -> dict[str, Any]:
        family_id = str(operation.get("family_id") or "")
        other_family_id = str(operation.get("other_family_id") or "")
        relationship = operation.get("relationship")
        recorded_at = operation.get("recorded_at")
        if family_id == other_family_id:
            return {"disposition": "refused", "reason": "self_link_refused"}
        if relationship not in VALID_RELATIONSHIPS:
            return {"disposition": "refused", "reason": "invalid_relationship"}
        if not _is_iso_utc(recorded_at):
            return {"disposition": "refused", "reason": "invalid_relationship"}
        if family_id not in self.families or other_family_id not in self.families:
            return {"disposition": "refused", "reason": "unknown_family"}
        link = {
            "family_id": family_id,
            "other_family_id": other_family_id,
            "relationship": relationship,
            "recorded_at": recorded_at,
        }
        self.links.append(link)
        return {"disposition": "accepted", "reason": "ok", "link": link}

    def family_as_of(self, operation: dict[str, Any]) -> dict[str, Any]:
        family_id = str(operation.get("family_id") or "")
        at = operation.get("at")
        record = self.families.get(family_id)
        if record is None:
            return {"disposition": "refused", "reason": "unknown_family"}
        if not _is_iso_utc(at):
            return {"disposition": "refused", "reason": "invalid_family_shape"}
        effective_name = None
        for entry in record["family"]["effective_names"]:
            if entry["as_of"] <= at and (entry["until"] is None or at < entry["until"]):
                effective_name = entry["name"]
        return {
            "disposition": "accepted",
            "reason": "ok",
            "record": {
                "family_id": family_id,
                "at": at,
                "effective_name": effective_name,
                "family_slug": record["family"]["family_slug"],
            },
        }

    def apply(self, operation: dict[str, Any]) -> dict[str, Any]:
        if operation.get("target_collection", COLLECTION) != COLLECTION:
            return {"disposition": "refused", "reason": "forbidden_target_collection"}

        forbidden = find_forbidden_keys(operation)
        if forbidden:
            return {
                "disposition": "refused",
                "reason": "forbidden_unit_or_tenant_identifier",
                "forbidden_fields": forbidden,
            }

        op_type = operation.get("operation", "register_family")
        if op_type == "register_family":
            return self.register_family(operation)
        if op_type == "rename_family":
            return self.rename_family(operation)
        if op_type == "record_alias":
            return self.record_alias(operation)
        if op_type == "link_families":
            return self.link_families(operation)
        if op_type == "family_as_of":
            return self.family_as_of(operation)
        return {"disposition": "refused", "reason": "unknown_operation"}
