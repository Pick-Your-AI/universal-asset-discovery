"""Reference resolver and validator for UAD Software Product Catalog v1 (#668).

Software products under stable publisher evidence, with upstream projects,
forks and downstream distributions as distinct durable identities. Rules:

* A product id is uuid5 over publisher id, product slug and product kind:
  the same title under two independent publishers, or the same slug as an
  upstream and a fork of the same publisher, yields distinct product ids.
  Identity is never merged from a plain title — a spoofed display name stays
  a separate record with its own evidence.
* Lineage is explicit: a fork or distribution/repack records ``derived_from``
  with a relationship; self-lineage is refused.
* Claims keep explicit origins (``submitted`` / ``observed`` / ``inferred``)
  and never alter identity.
* software_catalog stores products, releases, packages and licensing claims —
  never device installations: installation, device, tenant and user keys are
  refused at any depth.

Standard library only; Python 3.12+.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any
import uuid

CONTRACT_VERSION = "1.0.0"
COLLECTION = "software_catalog"
PRODUCT_NAMESPACE = uuid.UUID("3d6a8e2c-5f4b-4a9d-8c1e-7b2f6a4e9d53")

ISO_DT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")

VALID_PRODUCT_KINDS = {"upstream_project", "fork", "distribution"}
VALID_RELATIONSHIPS = {"fork", "repack", "distribution"}
VALID_CLAIM_ORIGINS = {"submitted", "observed", "inferred"}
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
    "installed_on",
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
    """Recursively detect device installation, unit serial, or tenant keys."""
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


def _product_id(publisher_id: str, product_slug: str, product_kind: str) -> str:
    return str(uuid.uuid5(
        PRODUCT_NAMESPACE, f"{publisher_id}\x1f{product_slug}\x1f{product_kind}"
    ))


@dataclass
class SoftwareProductCatalogStore:
    """In-memory reference catalog for software products under publisher evidence."""

    products: dict[str, dict[str, Any]] = field(default_factory=dict)

    def register_product(self, operation: dict[str, Any]) -> dict[str, Any]:
        publisher_id = str(operation.get("publisher_id") or "")
        product_slug = str(operation.get("product_slug") or "").strip().lower()
        title = str(operation.get("title") or "").strip()
        product_kind = operation.get("product_kind", "upstream_project")
        if not publisher_id or not product_slug or not title:
            return {"disposition": "refused", "reason": "invalid_product_shape"}
        if product_kind not in VALID_PRODUCT_KINDS:
            return {"disposition": "refused", "reason": "invalid_product_kind"}

        product_id = _product_id(publisher_id, product_slug, product_kind)
        if product_id in self.products:
            return {"disposition": "refused", "reason": "duplicate_product"}

        registered_at = operation.get("registered_at")
        if not _is_iso_utc(registered_at):
            return {"disposition": "refused", "reason": "invalid_product_shape"}

        evidence = operation.get("evidence", [])
        if not isinstance(evidence, list) or not evidence:
            return {"disposition": "refused", "reason": "missing_evidence"}
        validated_evidence: list[dict[str, Any]] = []
        for item in evidence:
            if not isinstance(item, dict) or not str(item.get("source_id", "")).strip():
                return {"disposition": "refused", "reason": "invalid_evidence_shape"}
            if not _is_iso_utc(item.get("recorded_at")):
                return {"disposition": "refused", "reason": "invalid_evidence_shape"}
            validated_evidence.append({
                "source_id": str(item["source_id"]),
                "source_type": str(item.get("source_type", "catalog_entry")),
                "recorded_at": item["recorded_at"],
            })

        license_claims = operation.get("license_claims", [])
        if not isinstance(license_claims, list):
            return {"disposition": "refused", "reason": "invalid_product_shape"}
        validated_licenses: list[dict[str, Any]] = []
        for claim in license_claims:
            if not isinstance(claim, dict) or not str(claim.get("license", "")).strip():
                return {"disposition": "refused", "reason": "invalid_product_shape"}
            state = claim.get("verification_state", "unverified")
            if state not in VALID_VERIFICATION_STATES:
                return {"disposition": "refused", "reason": "invalid_product_shape"}
            validated_licenses.append({
                "license": str(claim["license"]),
                "spdx_id": claim.get("spdx_id"),
                "verification_state": state,
            })

        derived_from = operation.get("derived_from")
        lineage: dict[str, Any] | None = None
        if derived_from is not None:
            relationship = operation.get("relationship")
            if relationship not in VALID_RELATIONSHIPS:
                return {"disposition": "refused", "reason": "invalid_relationship"}
            target_id = str(derived_from or "")
            if target_id == product_id:
                return {"disposition": "refused", "reason": "self_lineage_refused"}
            if target_id not in self.products:
                return {"disposition": "refused", "reason": "unknown_product"}
            lineage = {
                "derived_from": target_id,
                "relationship": relationship,
                "recorded_at": registered_at,
            }

        record = {
            "contract_version": CONTRACT_VERSION,
            "collection": COLLECTION,
            "product": {
                "product_id": product_id,
                "publisher_id": publisher_id,
                "product_slug": product_slug,
                "title": title,
                "product_kind": product_kind,
                "registered_at": registered_at,
                "lineage": lineage,
                "license_claims": validated_licenses,
                "claims": [],
                "evidence": validated_evidence,
            },
        }
        self.products[product_id] = record
        return {"disposition": "accepted", "reason": "ok", "record": record}

    def add_claim(self, operation: dict[str, Any]) -> dict[str, Any]:
        product_id = str(operation.get("product_id") or "")
        record = self.products.get(product_id)
        if record is None:
            return {"disposition": "refused", "reason": "unknown_product"}
        claim = operation.get("claim")
        if not isinstance(claim, dict):
            return {"disposition": "refused", "reason": "invalid_claim_shape"}
        origin = claim.get("claim_origin")
        if origin not in VALID_CLAIM_ORIGINS:
            return {"disposition": "refused", "reason": "invalid_claim_origin"}
        if not str(claim.get("field", "")).strip() or not str(claim.get("source_id", "")).strip():
            return {"disposition": "refused", "reason": "invalid_claim_shape"}
        if not _is_iso_utc(claim.get("recorded_at")):
            return {"disposition": "refused", "reason": "invalid_claim_shape"}
        record["product"]["claims"].append({
            "claim_id": str(claim.get("claim_id") or f"claim-{len(record['product']['claims']) + 1}"),
            "field": str(claim["field"]),
            "value": claim.get("value"),
            "claim_origin": origin,
            "source_id": str(claim["source_id"]),
            "recorded_at": claim["recorded_at"],
        })
        return {"disposition": "accepted", "reason": "ok", "record": record}

    def apply(self, operation: dict[str, Any]) -> dict[str, Any]:
        if operation.get("target_collection", COLLECTION) != COLLECTION:
            return {"disposition": "refused", "reason": "forbidden_target_collection"}

        forbidden = find_forbidden_keys(operation)
        if forbidden:
            return {
                "disposition": "refused",
                "reason": "forbidden_installation_or_tenant_data",
                "forbidden_fields": forbidden,
            }

        op_type = operation.get("operation", "register_product")
        if op_type == "register_product":
            return self.register_product(operation)
        if op_type == "add_claim":
            return self.add_claim(operation)
        return {"disposition": "refused", "reason": "unknown_operation"}
