"""Validator and deterministic classifier for UAD Hardware Taxonomy v1."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
import uuid

CONTRACT_VERSION = "1.0.0"
COLLECTION = "hardware_catalog"
TAXONOMY_PATH = Path(__file__).resolve().parent / "taxonomy.v1.json"
PRODUCT_NAMESPACE = uuid.UUID("7f3d41e2-6f4b-4b2a-9a10-2e1c4a9c1001")

FORBIDDEN_PRIVATE_KEYS = {
    "serial_number",
    "unit_serial",
    "physical_serial",
    "device_id",
    "device_uuid",
    "tenant_id",
    "user_id",
    "principal_id",
    "raw_observation_payload",
}


def load_taxonomy() -> dict[str, Any]:
    """Load the versioned hardware taxonomy vocabulary."""
    return json.loads(TAXONOMY_PATH.read_text())


def find_forbidden_keys(payload: Any) -> list[str]:
    """Recursively detect forbidden private, unit, or tenant keys in a payload."""
    found: list[str] = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            if key in FORBIDDEN_PRIVATE_KEYS and value is not None:
                found.append(key)
            found.extend(find_forbidden_keys(value))
    elif isinstance(payload, list):
        for item in payload:
            found.extend(find_forbidden_keys(item))
    return sorted(set(found))


def _resolve_class_entry(
    raw_class: str, revision_data: dict[str, Any]
) -> dict[str, Any] | None:
    needle = raw_class.strip().lower()
    if not needle:
        return None
    for entry in revision_data["classes"]:
        if entry["canonical_class_id"] == "hw.class.unknown":
            continue
        if needle == entry["canonical_class_id"].lower():
            return entry
        if needle in [alias.lower() for alias in entry.get("aliases", [])]:
            return entry
    return None


def classify_hardware_item(
    request: dict[str, Any], taxonomy: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Validate and classify a hardware catalog entry deterministically.

    Enforces:
    - Zero physical serials, device UUIDs, or tenant IDs in hardware_catalog.
    - Decision 5A rights-cleared licensing and zero unapproved source bytes.
    - Deterministic taxonomy revision selection and stable canonical_class_id.
    - Preservation of unclassified/unknown inputs without inferred class.
    - Explicit unresolved hardware revisions and unverified spec states.
    """
    taxonomy = taxonomy or load_taxonomy()

    if request.get("target_collection", COLLECTION) != COLLECTION:
        return {"disposition": "refused", "reason": "forbidden_target_collection"}

    forbidden = find_forbidden_keys(request)
    if forbidden:
        return {
            "disposition": "refused",
            "reason": "forbidden_unit_or_tenant_identifier",
            "forbidden_fields": forbidden,
        }

    # Decision 5A: reject unapproved source bytes and non-rights-cleared licenses
    if request.get("raw_source_bytes") is not None or request.get("publish_source_bytes") is True:
        return {
            "disposition": "refused",
            "reason": "unapproved_source_bytes_or_license",
        }

    seed_licensing = request.get("seed_licensing")
    if not isinstance(seed_licensing, dict):
        return {
            "disposition": "refused",
            "reason": "missing_seed_licensing",
        }

    approved_licenses = set(taxonomy["decision_5a_seed_rules"]["approved_license_states"])
    license_state = seed_licensing.get("license_state")
    if license_state not in approved_licenses or seed_licensing.get("rights_cleared") is not True:
        return {
            "disposition": "refused",
            "reason": "unapproved_source_bytes_or_license",
        }

    provenance = seed_licensing.get("provenance")
    if not isinstance(provenance, dict) or not all(
        isinstance(provenance.get(k), str) and provenance[k].strip()
        for k in ("source_id", "source_type", "rights_basis", "recorded_at")
    ):
        return {
            "disposition": "refused",
            "reason": "incomplete_licensing_provenance",
        }

    # Deterministic taxonomy revision selection
    revision = request.get("taxonomy_revision")
    if revision not in taxonomy["revisions"]:
        return {
            "disposition": "refused",
            "reason": "unknown_taxonomy_revision",
        }
    revision_data = taxonomy["revisions"][revision]

    manufacturer_ns = str(request.get("manufacturer_ns", "")).strip()
    model_code = str(request.get("model_code", "")).strip()
    if not manufacturer_ns or not model_code:
        return {
            "disposition": "refused",
            "reason": "missing_product_identity_fields",
        }

    raw_class = str(request.get("raw_class_input", ""))
    matched = _resolve_class_entry(raw_class, revision_data)

    if matched is None:
        unknown_entry = next(
            c for c in revision_data["classes"] if c["canonical_class_id"] == "hw.class.unknown"
        )
        canonical_class_id = unknown_entry["canonical_class_id"]
        display_label = unknown_entry["display_label"]
        entity_role = "unclassified"
        classification_state = "unclassified"
    else:
        canonical_class_id = matched["canonical_class_id"]
        display_label = matched["display_label"]
        entity_role = matched["entity_role"]
        classification_state = "extension" if matched["is_extension"] else "classified"

    constituents = request.get("constituent_components", [])
    if entity_role == "constituent_component" and constituents:
        return {
            "disposition": "refused",
            "reason": "constituent_component_cannot_contain_subcomponents",
        }
    if entity_role == "chassis_or_device" and not constituents:
        return {
            "disposition": "refused",
            "reason": "composite_appliance_requires_constituents",
        }

    normalized_constituents: list[dict[str, Any]] = []
    for item in constituents:
        comp_entry = _resolve_class_entry(str(item.get("raw_class_input", "")), revision_data)
        comp_class = comp_entry["canonical_class_id"] if comp_entry else "hw.class.unknown"
        normalized_constituents.append(
            {
                "canonical_class_id": comp_class,
                "component_model_code": str(item["component_model_code"]),
                "quantity": int(item["quantity"]),
            }
        )

    revision_id = request.get("revision_id")
    if isinstance(revision_id, str) and revision_id.strip():
        revision_status = "verified"
        revision_id_out: str | None = revision_id.strip()
    else:
        revision_status = "unresolved"
        revision_id_out = None

    spec_claims = []
    for spec in request.get("spec_claims", []):
        ver_state = spec.get("verification_state", "unverified")
        if ver_state not in {"verified", "unverified", "unknown"}:
            return {"disposition": "refused", "reason": "invalid_spec_verification_state"}
        spec_claims.append(
            {
                "field": str(spec["field"]),
                "value": spec.get("value"),
                "verification_state": ver_state,
            }
        )

    product_id = str(uuid.uuid5(PRODUCT_NAMESPACE, f"{manufacturer_ns}|{model_code}"))

    return {
        "disposition": "accepted",
        "reason": "ok",
        "collection": COLLECTION,
        "record": {
            "contract_version": CONTRACT_VERSION,
            "collection": COLLECTION,
            "taxonomy_revision": revision,
            "canonical_class_id": canonical_class_id,
            "display_label": display_label,
            "entity_role": entity_role,
            "classification_state": classification_state,
            "raw_class_input": raw_class,
            "product_record": {
                "product_id": product_id,
                "manufacturer_ns": manufacturer_ns,
                "model_code": model_code,
                "revision_status": revision_status,
                "revision_id": revision_id_out,
                "constituent_components": normalized_constituents,
                "spec_claims": spec_claims,
            },
            "seed_licensing": {
                "license_state": license_state,
                "rights_cleared": True,
                "source_bytes_published": False,
                "provenance": dict(provenance),
            },
        },
    }
