"""Reference resolver and validator for UAD Product Model Catalog v1 (#529).

Functional model identities under a manufacturer and family, with
evidence-backed part references. Rules:

* A model id is uuid5 over manufacturer id, family id and model slug.
  Two ambiguous model names under different families stay separate: identity
  is never merged from plain text.
* Regional naming is recorded as region-scoped labels and never splits one
  product; an OEM relabel is an evidence-backed alias that never creates a
  new identity.
* Publishing requires curation: every published canonical record carries a
  curated source and an explicit status (``curated``); records without it
  stay unpublished with ``unverified`` specs.
* hardware_catalog only: tenant, serial, unit, device and raw observation
  keys are refused at any depth; source bytes are never published.

Standard library only; Python 3.12+.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any
import uuid

CONTRACT_VERSION = "1.0.0"
COLLECTION = "hardware_catalog"
MODEL_NAMESPACE = uuid.UUID("9a4b1c7d-2e5f-4a8b-9c3d-6f1e8a2b5d47")

ISO_DT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")

VALID_ALIAS_TYPES = {"oem", "regional", "marketing", "historical"}
VALID_CURATION_STATUSES = {"curated", "disputed"}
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
    "raw_source_bytes",
    "publish_source_bytes",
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


def _model_id(manufacturer_id: str, family_id: str, model_slug: str) -> str:
    return str(uuid.uuid5(
        MODEL_NAMESPACE, f"{manufacturer_id}\x1f{family_id}\x1f{model_slug}"
    ))


@dataclass
class ProductModelCatalogStore:
    """In-memory reference catalog for manufacturer/family-scoped product models."""

    models: dict[str, dict[str, Any]] = field(default_factory=dict)

    def register_model(self, operation: dict[str, Any]) -> dict[str, Any]:
        manufacturer_id = str(operation.get("manufacturer_id") or "")
        family_id = str(operation.get("family_id") or "")
        model_slug = str(operation.get("model_slug") or "").strip().lower()
        effective_name = str(operation.get("effective_name") or "").strip()
        if not manufacturer_id or not family_id or not model_slug or not effective_name:
            return {"disposition": "refused", "reason": "invalid_model_shape"}

        model_id = _model_id(manufacturer_id, family_id, model_slug)
        if model_id in self.models:
            return {"disposition": "refused", "reason": "duplicate_model"}

        registered_at = operation.get("registered_at")
        if not _is_iso_utc(registered_at):
            return {"disposition": "refused", "reason": "invalid_model_shape"}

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

        spec_claims = operation.get("spec_claims", [])
        if not isinstance(spec_claims, list):
            return {"disposition": "refused", "reason": "invalid_model_shape"}
        validated_claims: list[dict[str, Any]] = []
        for claim in spec_claims:
            if not isinstance(claim, dict) or not str(claim.get("field", "")).strip():
                return {"disposition": "refused", "reason": "invalid_model_shape"}
            state = claim.get("verification_state", "unverified")
            if state not in VALID_VERIFICATION_STATES:
                return {"disposition": "refused", "reason": "invalid_model_shape"}
            validated_claims.append({
                "field": str(claim["field"]),
                "value": claim.get("value"),
                "verification_state": state,
            })

        record = {
            "contract_version": CONTRACT_VERSION,
            "collection": COLLECTION,
            "model": {
                "model_id": model_id,
                "manufacturer_id": manufacturer_id,
                "family_id": family_id,
                "model_slug": model_slug,
                "effective_name": effective_name,
                "registered_at": registered_at,
                "part_references": [],
                "regional_names": [],
                "aliases": [],
                "spec_claims": validated_claims,
                "evidence": validated_evidence,
                "published": False,
                "curation": None,
            },
        }
        self.models[model_id] = record
        return {"disposition": "accepted", "reason": "ok", "record": record}

    def publish_model(self, operation: dict[str, Any]) -> dict[str, Any]:
        model_id = str(operation.get("model_id") or "")
        record = self.models.get(model_id)
        if record is None:
            return {"disposition": "refused", "reason": "unknown_model"}
        curator_source = str(operation.get("curated_by") or "").strip()
        status = operation.get("curation_status")
        if not curator_source or status not in VALID_CURATION_STATUSES:
            return {"disposition": "refused", "reason": "curation_required"}
        if not _is_iso_utc(operation.get("curated_at")):
            return {"disposition": "refused", "reason": "curation_required"}
        record["model"]["published"] = True
        record["model"]["curation"] = {
            "curated_by": curator_source,
            "curation_status": status,
            "curated_at": operation["curated_at"],
        }
        return {"disposition": "accepted", "reason": "ok", "record": record}

    def record_part_reference(self, operation: dict[str, Any]) -> dict[str, Any]:
        model_id = str(operation.get("model_id") or "")
        record = self.models.get(model_id)
        if record is None:
            return {"disposition": "refused", "reason": "unknown_model"}
        part_number = str(operation.get("part_number") or "").strip()
        source_id = str(operation.get("source_id") or "").strip()
        if not part_number or not source_id or not _is_iso_utc(operation.get("recorded_at")):
            return {"disposition": "refused", "reason": "invalid_part_reference"}
        record["model"]["part_references"].append({
            "part_number": part_number,
            "source_id": source_id,
            "recorded_at": operation["recorded_at"],
        })
        return {"disposition": "accepted", "reason": "ok", "record": record}

    def record_regional_name(self, operation: dict[str, Any]) -> dict[str, Any]:
        model_id = str(operation.get("model_id") or "")
        record = self.models.get(model_id)
        if record is None:
            return {"disposition": "refused", "reason": "unknown_model"}
        name = str(operation.get("name") or "").strip()
        region = str(operation.get("region") or "").strip()
        source_id = str(operation.get("source_id") or "").strip()
        if not name or not region or not source_id or not _is_iso_utc(operation.get("recorded_at")):
            return {"disposition": "refused", "reason": "invalid_regional_name"}
        record["model"]["regional_names"].append({
            "name": name,
            "region": region,
            "source_id": source_id,
            "recorded_at": operation["recorded_at"],
        })
        return {"disposition": "accepted", "reason": "ok", "record": record}

    def record_alias(self, operation: dict[str, Any]) -> dict[str, Any]:
        model_id = str(operation.get("model_id") or "")
        record = self.models.get(model_id)
        if record is None:
            return {"disposition": "refused", "reason": "unknown_model"}
        alias = str(operation.get("alias") or "").strip()
        alias_type = operation.get("alias_type")
        source_id = str(operation.get("source_id") or "").strip()
        if not alias or alias_type not in VALID_ALIAS_TYPES or not source_id:
            return {"disposition": "refused", "reason": "invalid_alias_shape"}
        if not _is_iso_utc(operation.get("recorded_at")):
            return {"disposition": "refused", "reason": "invalid_alias_shape"}
        record["model"]["aliases"].append({
            "alias": alias,
            "alias_type": alias_type,
            "source_id": source_id,
            "recorded_at": operation["recorded_at"],
        })
        return {"disposition": "accepted", "reason": "ok", "record": record}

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

        op_type = operation.get("operation", "register_model")
        if op_type == "register_model":
            return self.register_model(operation)
        if op_type == "publish_model":
            return self.publish_model(operation)
        if op_type == "record_part_reference":
            return self.record_part_reference(operation)
        if op_type == "record_regional_name":
            return self.record_regional_name(operation)
        if op_type == "record_alias":
            return self.record_alias(operation)
        return {"disposition": "refused", "reason": "unknown_operation"}
