"""Software product families contract (UAD-E10-WP03-T01, #669).

Versioned grouping of related products, attributed to a publisher/source.
Standard library only; Python 3.12+.

Rules:

* A family id is uuid5 over (publisher id, family slug) — never the display
  name — so a renamed family keeps a stable identity where the rename is
  evidenced.
* Membership is a versioned, append-only relationship; it is never a
  dependency and never implies interchangeability. Adding or removing a
  member never mutates the product id.
* Current members are the active set; historical members include every member
  that was ever added (removed members stay in history).
* submitted, observed and inferred claim origins stay distinct.
* software_catalog never stores device installations: tenant, device,
  installation and serial keys are refused at any depth.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any
import uuid

CONTRACT_VERSION = "1.0.0"
COLLECTION = "software_catalog"
FAMILY_NAMESPACE = uuid.UUID("4b7c1e5d-6a2f-4e8b-9d3c-0f1a7b5e2c46")

ISO_DT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")

VALID_CLAIM_ORIGINS = {"submitted", "observed", "inferred"}

FORBIDDEN_KEYS = {
    "serial_number", "unit_serial", "physical_serial", "device_id", "device_uuid",
    "tenant_id", "user_id", "principal_id", "enrollment_id", "installation_id",
    "installed_at", "installed_on", "host_id", "hostname", "mac_address",
    "raw_value", "raw_payload",
}
FORBIDDEN_KEY_SUBSTRINGS = ("serial", "install")


def find_forbidden_keys(payload: Any) -> list[str]:
    found: list[str] = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            lowered = key.lower()
            if (key in FORBIDDEN_KEYS or any(token in lowered for token in FORBIDDEN_KEY_SUBSTRINGS)) and value is not None:
                found.append(key)
            found.extend(find_forbidden_keys(value))
    elif isinstance(payload, list):
        for item in payload:
            found.extend(find_forbidden_keys(item))
    return sorted(set(found))


def _is_iso_utc(value: Any) -> bool:
    return isinstance(value, str) and bool(ISO_DT_RE.fullmatch(value))


def _family_id(publisher_id: str, family_slug: str) -> str:
    return str(uuid.uuid5(FAMILY_NAMESPACE, f"{publisher_id}\x1f{family_slug}"))


@dataclass
class SoftwareProductFamiliesStore:
    """In-memory reference store of product families and versioned memberships."""

    families: dict[str, dict[str, Any]] = field(default_factory=dict)
    memberships: list[dict[str, Any]] = field(default_factory=list)
    _counter = 0

    def register_family(self, operation: dict[str, Any]) -> dict[str, Any]:
        publisher_id = str(operation.get("publisher_id") or "")
        family_slug = str(operation.get("family_slug") or "").strip().lower()
        name = str(operation.get("name") or "").strip()
        claim_origin = operation.get("claim_origin")
        if not publisher_id or not family_slug or not name:
            return {"disposition": "refused", "reason": "invalid_family_shape"}
        if claim_origin not in VALID_CLAIM_ORIGINS:
            return {"disposition": "refused", "reason": "invalid_claim_origin"}

        family_id = _family_id(publisher_id, family_slug)
        if family_id in self.families:
            return {"disposition": "refused", "reason": "duplicate_family"}

        registered_at = operation.get("registered_at")
        if not _is_iso_utc(registered_at):
            return {"disposition": "refused", "reason": "invalid_family_shape"}

        evidence = operation.get("evidence", [])
        if not isinstance(evidence, list) or not evidence:
            return {"disposition": "refused", "reason": "missing_evidence"}
        validated_evidence: list[dict[str, Any]] = []
        for item in evidence:
            if not isinstance(item, dict) or not str(item.get("source_id", "")).strip() or not _is_iso_utc(item.get("recorded_at")):
                return {"disposition": "refused", "reason": "invalid_evidence_shape"}
            validated_evidence.append({
                "source_id": str(item["source_id"]),
                "source_type": str(item.get("source_type", "catalog_entry")),
                "recorded_at": item["recorded_at"],
            })

        record = {
            "family_id": family_id,
            "family_slug": family_slug,
            "name": name,
            "publisher_id": publisher_id,
            "claim_origin": claim_origin,
            "evidence": validated_evidence,
            "name_history": [{"name": name, "at": registered_at}],
        }
        self.families[family_id] = record
        return {"disposition": "accepted", "reason": "ok", "record": dict(record)}

    def rename_family(self, operation: dict[str, Any]) -> dict[str, Any]:
        family_id = str(operation.get("family_id") or "")
        new_name = str(operation.get("new_name") or "").strip()
        at = operation.get("at")
        evidence = operation.get("evidence")
        if family_id not in self.families:
            return {"disposition": "refused", "reason": "unknown_family"}
        if not new_name:
            return {"disposition": "refused", "reason": "invalid_family_shape"}
        if not _is_iso_utc(at):
            return {"disposition": "refused", "reason": "invalid_family_shape"}
        if not isinstance(evidence, dict) or not str(evidence.get("source_id", "")).strip() or not _is_iso_utc(evidence.get("recorded_at")):
            return {"disposition": "refused", "reason": "missing_evidence"}

        family = self.families[family_id]
        family["name"] = new_name
        family["name_history"].append({"name": new_name, "at": at, "evidence": dict(evidence)})
        return {"disposition": "accepted", "reason": "ok", "family_id": family_id, "name": new_name}

    def add_member(self, operation: dict[str, Any]) -> dict[str, Any]:
        family_id = str(operation.get("family_id") or "")
        product_id = str(operation.get("product_id") or "")
        claim_origin = operation.get("claim_origin")
        at = operation.get("at")
        if family_id not in self.families:
            return {"disposition": "refused", "reason": "unknown_family"}
        if not product_id:
            return {"disposition": "refused", "reason": "invalid_membership_shape"}
        if claim_origin not in VALID_CLAIM_ORIGINS:
            return {"disposition": "refused", "reason": "invalid_claim_origin"}
        if not _is_iso_utc(at):
            return {"disposition": "refused", "reason": "invalid_membership_shape"}

        active = [
            m for m in self.memberships
            if m["family_id"] == family_id and m["product_id"] == product_id and m["removed_at"] is None
        ]
        if active:
            return {"disposition": "refused", "reason": "duplicate_membership"}

        self._counter += 1
        self.memberships.append({
            "membership_id": f"membership-{self._counter}",
            "family_id": family_id,
            "product_id": product_id,
            "claim_origin": claim_origin,
            "added_at": at,
            "removed_at": None,
        })
        return {"disposition": "accepted", "reason": "ok"}

    def remove_member(self, operation: dict[str, Any]) -> dict[str, Any]:
        family_id = str(operation.get("family_id") or "")
        product_id = str(operation.get("product_id") or "")
        at = operation.get("at")
        if not _is_iso_utc(at):
            return {"disposition": "refused", "reason": "invalid_membership_shape"}
        membership = next(
            (m for m in self.memberships
             if m["family_id"] == family_id and m["product_id"] == product_id and m["removed_at"] is None),
            None,
        )
        if membership is None:
            return {"disposition": "refused", "reason": "unknown_membership"}
        membership["removed_at"] = at
        return {"disposition": "accepted", "reason": "ok"}

    def current_members(self, family_id: str) -> list[str]:
        return sorted(
            m["product_id"] for m in self.memberships
            if m["family_id"] == family_id and m["removed_at"] is None
        )

    def historical_members(self, family_id: str) -> list[str]:
        return sorted(
            m["product_id"] for m in self.memberships if m["family_id"] == family_id
        )

    def apply(self, operation: dict[str, Any]) -> dict[str, Any]:
        if operation.get("target_collection", COLLECTION) != COLLECTION:
            return {"disposition": "refused", "reason": "forbidden_target_collection"}
        forbidden = find_forbidden_keys(operation)
        if forbidden:
            return {"disposition": "refused", "reason": "forbidden_installation_or_tenant_data", "forbidden_fields": forbidden}

        op_type = operation.get("operation")
        if op_type == "register_family":
            return self.register_family(operation)
        if op_type == "rename_family":
            return self.rename_family(operation)
        if op_type == "add_member":
            return self.add_member(operation)
        if op_type == "remove_member":
            return self.remove_member(operation)
        if op_type == "current_members":
            family_id = str(operation.get("family_id") or "")
            if family_id not in self.families:
                return {"disposition": "refused", "reason": "unknown_family"}
            return {"disposition": "accepted", "reason": "ok", "members": self.current_members(family_id)}
        if op_type == "historical_members":
            family_id = str(operation.get("family_id") or "")
            if family_id not in self.families:
                return {"disposition": "refused", "reason": "unknown_family"}
            return {"disposition": "accepted", "reason": "ok", "members": self.historical_members(family_id)}
        return {"disposition": "refused", "reason": "unknown_operation"}
