"""Reference validator for UAD SMBIOS Identification v1."""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any
import uuid

from smbios_ids import (
    SUPPORTED_SMBIOS_TYPES,
    TYPE_FIELDS,
    normalize_sentinel_string,
    normalize_uuid_status,
    to_canonical_identifier,
)

CONTRACT_VERSION = "1.0.0"
COLLECTION = "hardware_catalog"
SMBIOS_NAMESPACE = uuid.UUID("5d2a9e4c-8f7b-4c1e-a6d3-9b4f2e8c1d57")

ISO_DT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")

VALID_RIGHTS = {"cleared", "synthetic"}
VALID_CLAIM_ORIGINS = {"submitted", "observed", "inferred"}

FORBIDDEN_KEYS = {
    "tenant_id",
    "user_id",
    "device_id",
    "device_uuid",
    "enrollment_id",
    "observation_id",
    "installation_id",
    "hostname",
    "mac_address",
    "asset_tag",
    "system_uuid",
    "uuid",
    "sku",
    "sku_number",
    "system_sku",
    "chassis_asset_tag",
    "raw_value",
    "raw_payload",
    "serial_number",
    "unit_serial",
    "physical_serial",
    "system_serial_number",
    "chassis_serial_number",
    "memory_serial_number",
    "processor_serial_number",
}


def _is_iso_utc(value: Any) -> bool:
    return isinstance(value, str) and bool(ISO_DT_RE.fullmatch(value))


def find_forbidden_keys(payload: Any) -> list[str]:
    """Recursively detect unit, serial, UUID, SKU or raw-observation keys.

    Exact names from the universal hardware catalog model plus any key whose
    name contains ``serial`` at any depth.
    """
    found: list[str] = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            if key in FORBIDDEN_KEYS or "serial" in key.lower():
                if value is not None:
                    found.append(key)
            found.extend(find_forbidden_keys(value))
    elif isinstance(payload, list):
        for item in payload:
            found.extend(find_forbidden_keys(item))
    return sorted(set(found))


@dataclass
class SmbiosIdentifierStore:
    """In-memory reference store: placeholder suppression, model identity."""

    identities: dict[str, dict[str, Any]] = field(default_factory=dict)

    def apply(self, operation: dict[str, Any]) -> dict[str, Any]:
        """Dispatch an smbios-identification fixture operation."""
        if operation.get("target_collection", COLLECTION) != COLLECTION:
            return {"disposition": "refused", "reason": "forbidden_target_collection"}

        # classify_smbios_uuid is the one operation that may carry a uuid
        # field: it classifies it as unit telemetry and excludes it.
        if operation.get("operation") != "classify_smbios_uuid":
            forbidden = find_forbidden_keys(operation)
            if forbidden:
                return {
                    "disposition": "refused",
                    "reason": "forbidden_unit_or_tenant_identifier",
                    "forbidden_fields": forbidden,
                }

        op_type = operation.get("operation", "normalize_smbios_type")
        if op_type == "normalize_smbios_type":
            return self.normalize_smbios_type(operation)
        if op_type == "register_smbios_type":
            return self.register_smbios_type(operation)
        if op_type == "classify_smbios_uuid":
            return self.classify_smbios_uuid(operation)
        if op_type == "report_smbios_read_error":
            return self.report_smbios_read_error(operation)
        return {"disposition": "refused", "reason": "unknown_operation"}

    def _resolve_fields(
        self, request: dict[str, Any], smbios_type: str
    ) -> dict[str, Any]:
        """Normalize the permitted fields for one SMBIOS type.

        Returns normalized fields plus placeholder flags, or a refusal record.
        """
        allowed = TYPE_FIELDS[smbios_type]
        supplied = {key for key in request if key in allowed}
        unknown = {
            key
            for key in request
            if key
            not in allowed
            and key
            not in {
                "target_collection",
                "operation",
                "smbios_type",
                "raw_evidence",
                "evidence",
                "claims",
            }
        }
        if unknown:
            return {"disposition": "refused", "reason": "unexpected_smbios_field"}

        resolved: dict[str, Any] = {}
        unknown_fields: dict[str, str] = {}
        for key in allowed:
            if key not in request:
                resolved[key] = None
                continue
            raw = request.get(key)
            value, reason = normalize_sentinel_string(raw)
            resolved[key] = value
            if value is None and reason is not None:
                unknown_fields[key] = reason

        manufacturer_field = next(
            (k for k, role in allowed.items() if role == "manufacturer"), None
        )
        product_field = next(
            (k for k, role in allowed.items() if role == "product"), None
        )
        matched = bool(
            manufacturer_field
            and product_field
            and resolved[manufacturer_field]
            and resolved[product_field]
        )
        identity_status = "matched" if matched else (
            "partial"
            if (resolved[manufacturer_field] or resolved[product_field])
            else "unmatched"
        )
        return {
            "smbios_type": smbios_type,
            "resolved": resolved,
            "unknown_fields": unknown_fields,
            "matched": matched,
            "identity_status": identity_status,
            "manufacturer_field": manufacturer_field,
            "product_field": product_field,
        }

    def _raw_evidence_conflicts(
        self, resolved: dict[str, Any], raw_evidence: Any
    ) -> str | None:
        if raw_evidence is None:
            return None
        if not isinstance(raw_evidence, dict):
            return "raw_evidence"
        for field, raw in raw_evidence.items():
            if field not in resolved:
                return field
            value, _ = normalize_sentinel_string(raw)
            if value != resolved[field]:
                return field
        return None

    def normalize_smbios_type(self, request: dict[str, Any]) -> dict[str, Any]:
        """Normalize one SMBIOS type with placeholder suppression."""
        smbios_type = request.get("smbios_type")
        if not isinstance(smbios_type, str) or smbios_type not in SUPPORTED_SMBIOS_TYPES:
            if smbios_type is None:
                return {"disposition": "refused", "reason": "missing_smbios_type"}
            return {"disposition": "refused", "reason": "unsupported_smbios_type"}

        outcome = self._resolve_fields(request, smbios_type)
        if "disposition" in outcome:
            return outcome

        canonical = None
        device_model_id = None
        if outcome["matched"]:
            manufacturer_field = outcome["manufacturer_field"]
            product_field = outcome["product_field"]
            assert isinstance(manufacturer_field, str)
            assert isinstance(product_field, str)
            manufacturer = outcome["resolved"][manufacturer_field]
            product = outcome["resolved"][product_field]
            canonical = to_canonical_identifier(smbios_type, manufacturer, product)
            device_model_id = str(
                uuid.uuid5(SMBIOS_NAMESPACE, self._identity_key(smbios_type, outcome))
            )

        raw_evidence = {
            key: request[key]
            for key in TYPE_FIELDS[smbios_type]
            if request.get(key) is not None
        }
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "record": {
                "contract_version": CONTRACT_VERSION,
                "collection": COLLECTION,
                "smbios_type": smbios_type,
                "fields": outcome["resolved"],
                "unknown_fields": outcome["unknown_fields"],
                "identity_status": outcome["identity_status"],
                "device_model_id": device_model_id,
                "canonical_identifier": canonical,
                "raw_evidence": raw_evidence,
            },
        }

    def _identity_key(self, smbios_type: str, outcome: dict[str, Any]) -> str:
        resolved = outcome["resolved"]
        parts = [f"type{smbios_type}"]
        for key in TYPE_FIELDS[smbios_type]:
            if TYPE_FIELDS[smbios_type][key] in ("manufacturer", "product"):
                parts.append(resolved.get(key) or "")
            elif smbios_type == "4" and key == "processor_part_number":
                parts.append(resolved.get(key) or "")
        return "|".join(parts)

    def register_smbios_type(self, request: dict[str, Any]) -> dict[str, Any]:
        """Store an SMBIOS type record with evidence and stable identity."""
        smbios_type = request.get("smbios_type")
        if not isinstance(smbios_type, str) or smbios_type not in SUPPORTED_SMBIOS_TYPES:
            if smbios_type is None:
                return {"disposition": "refused", "reason": "missing_smbios_type"}
            return {"disposition": "refused", "reason": "unsupported_smbios_type"}

        outcome = self._resolve_fields(request, smbios_type)
        if "disposition" in outcome:
            return outcome

        conflict = self._raw_evidence_conflicts(
            outcome["resolved"], request.get("raw_evidence")
        )
        if conflict is not None:
            return {
                "disposition": "refused",
                "reason": "normalization_contradiction",
                "field": conflict,
            }

        evidence = request.get("evidence", [])
        if not isinstance(evidence, list) or not evidence:
            return {"disposition": "refused", "reason": "missing_rights_evidence"}
        for item in evidence:
            if not isinstance(item, dict):
                return {"disposition": "refused", "reason": "invalid_rights_evidence"}
            rights = item.get("rights")
            if rights not in VALID_RIGHTS:
                return {"disposition": "refused", "reason": "unapproved_source_bytes_or_license"}
            if rights == "cleared" and (
                item.get("terms") is None or not str(item["terms"]).strip()
            ):
                return {"disposition": "refused", "reason": "cleared_rights_require_terms"}
            if not _is_iso_utc(item.get("retrieved_at")):
                return {"disposition": "refused", "reason": "invalid_rights_evidence"}
            if not str(item.get("kind", "")).strip() or not str(item.get("source", "")).strip():
                return {"disposition": "refused", "reason": "invalid_rights_evidence"}

        claims_in = request.get("claims", [])
        if not isinstance(claims_in, list):
            return {"disposition": "refused", "reason": "invalid_claims_shape"}
        validated_claims: list[dict[str, Any]] = []
        for idx, claim in enumerate(claims_in, 1):
            origin = claim.get("claim_origin")
            if origin not in VALID_CLAIM_ORIGINS:
                return {"disposition": "refused", "reason": "invalid_claim_origin"}
            if not _is_iso_utc(claim.get("recorded_at")):
                return {"disposition": "refused", "reason": "invalid_claim_timestamp"}
            validated_claims.append(
                {
                    "claim_id": str(claim.get("claim_id") or f"claim-{idx}"),
                    "field": str(claim["field"]),
                    "value": claim.get("value"),
                    "claim_origin": origin,
                    "source_id": str(claim["source_id"]),
                    "recorded_at": claim["recorded_at"],
                }
            )

        canonical = None
        device_model_id = None
        if outcome["matched"]:
            manufacturer_field = outcome["manufacturer_field"]
            product_field = outcome["product_field"]
            assert isinstance(manufacturer_field, str)
            assert isinstance(product_field, str)
            manufacturer = outcome["resolved"][manufacturer_field]
            product = outcome["resolved"][product_field]
            canonical = to_canonical_identifier(smbios_type, manufacturer, product)
            device_model_id = str(
                uuid.uuid5(SMBIOS_NAMESPACE, self._identity_key(smbios_type, outcome))
            )

        raw_evidence = {
            key: request[key]
            for key in TYPE_FIELDS[smbios_type]
            if request.get(key) is not None
        }

        record = {
            "contract_version": CONTRACT_VERSION,
            "collection": COLLECTION,
            "smbios_identity": {
                "smbios_type": smbios_type,
                "fields": outcome["resolved"],
                "unknown_fields": outcome["unknown_fields"],
                "identity_status": outcome["identity_status"],
                "device_model_id": device_model_id,
                "canonical_identifier": canonical,
                "raw_evidence": raw_evidence,
                "evidence": [dict(item) for item in evidence],
                "claims": validated_claims,
            },
        }
        if device_model_id is not None:
            self.identities[device_model_id] = record
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "record": record,
        }

    def classify_smbios_uuid(self, request: dict[str, Any]) -> dict[str, Any]:
        """Classify a system UUID; every variant is excluded unit telemetry."""
        status = normalize_uuid_status(request.get("uuid"))
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "record": {
                "contract_version": CONTRACT_VERSION,
                "collection": COLLECTION,
                "uuid_classification": status,
            },
        }

    def report_smbios_read_error(self, request: dict[str, Any]) -> dict[str, Any]:
        """Report a failed SMBIOS read with fields left unknown, no escalation."""
        error_kind = request.get("error_kind")
        if error_kind not in {"permission_denied", "unavailable"}:
            return {"disposition": "refused", "reason": "invalid_read_error_kind"}
        smbios_type = request.get("smbios_type")
        if not isinstance(smbios_type, str) or smbios_type not in SUPPORTED_SMBIOS_TYPES:
            return {"disposition": "refused", "reason": "unsupported_smbios_type"}
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "record": {
                "contract_version": CONTRACT_VERSION,
                "collection": COLLECTION,
                "smbios_read_error": {
                    "smbios_type": smbios_type,
                    "error_kind": error_kind,
                    "fields_unknown": True,
                    "elevated_attempted": False,
                },
            },
        }
