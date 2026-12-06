"""Reference validator for UAD PCI Identifiers v1."""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any
import uuid

from pci_ids import (
    normalize_hex_field,
    normalize_revision,
    to_canonical_identifier,
)

CONTRACT_VERSION = "1.0.0"
COLLECTION = "hardware_catalog"
PCI_NAMESPACE = uuid.UUID("6c1f4e8a-2d5b-4a3e-9f7c-8e0d2b5a4c19")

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
    "smbios_uuid",
    "raw_value",
    "raw_payload",
    "serial_number",
    "unit_serial",
    "physical_serial",
}


def _is_iso_utc(value: Any) -> bool:
    return isinstance(value, str) and bool(ISO_DT_RE.fullmatch(value))


def find_forbidden_keys(payload: Any) -> list[str]:
    """Recursively detect unit, device, tenant, network-address or serial keys.

    Exact names from the universal hardware catalog model, plus any key whose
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
class PciIdentifierStore:
    """In-memory reference store: normalization, raw evidence, model identity."""

    identities: dict[str, dict[str, Any]] = field(default_factory=dict)

    def apply(self, operation: dict[str, Any]) -> dict[str, Any]:
        """Dispatch a pci-identifiers fixture operation."""
        if operation.get("target_collection", COLLECTION) != COLLECTION:
            return {"disposition": "refused", "reason": "forbidden_target_collection"}

        forbidden = find_forbidden_keys(operation)
        if forbidden:
            return {
                "disposition": "refused",
                "reason": "forbidden_unit_or_tenant_identifier",
                "forbidden_fields": forbidden,
            }

        op_type = operation.get("operation", "normalize_pci_identity")
        if op_type == "normalize_pci_identity":
            return self.normalize_pci_identity(operation)
        if op_type == "register_pci_identity":
            return self.register_pci_identity(operation)
        return {"disposition": "refused", "reason": "unknown_operation"}

    def _normalize_fields(
        self, request: dict[str, Any]
    ) -> dict[str, Any]:
        """Normalize the identity fields; failures come back as refusal records."""
        vendor = request.get("pci_vendor_id")
        device = request.get("pci_device_id")
        if not isinstance(vendor, str) or not isinstance(device, str):
            return {"disposition": "refused", "reason": "missing_pci_identity_fields"}
        try:
            vendor_norm = normalize_hex_field(vendor, "pci_vendor_id")
            device_norm = normalize_hex_field(device, "pci_device_id")
        except ValueError as error:
            return {
                "disposition": "refused",
                "reason": f"invalid_pci_hex_field:{error.args[0]}",
            }

        subsystem_vendor = request.get("pci_subsystem_vendor_id")
        subsystem_device = request.get("pci_subsystem_device_id")
        if (subsystem_vendor is None) != (subsystem_device is None):
            return {"disposition": "refused", "reason": "partial_subsystem_pair"}
        subsystem_vendor_norm: str | None = None
        subsystem_device_norm: str | None = None
        if subsystem_vendor is not None:
            try:
                subsystem_vendor_norm = normalize_hex_field(
                    subsystem_vendor, "pci_subsystem_vendor_id"
                )
                subsystem_device_norm = normalize_hex_field(
                    subsystem_device, "pci_subsystem_device_id"
                )
            except ValueError as error:
                return {
                    "disposition": "refused",
                    "reason": f"invalid_pci_hex_field:{error.args[0]}",
                }

        revision_norm: str | None = None
        revision_raw = request.get("revision_id")
        if revision_raw is not None:
            try:
                revision_norm = normalize_revision(revision_raw)
            except ValueError as error:
                return {
                    "disposition": "refused",
                    "reason": f"invalid_pci_hex_field:{error.args[0]}",
                }

        return {
            "pci_vendor_id": vendor_norm,
            "pci_device_id": device_norm,
            "pci_subsystem_vendor_id": subsystem_vendor_norm,
            "pci_subsystem_device_id": subsystem_device_norm,
            "revision_id": revision_norm,
            "revision_status": "evidenced" if revision_norm is not None else "unresolved",
        }

    def _raw_evidence_conflicts(
        self, normalized: dict[str, Any], raw_evidence: Any
    ) -> str | None:
        """Return the first field whose raw evidence contradicts the normalized value."""
        if raw_evidence is None:
            return None
        if not isinstance(raw_evidence, dict):
            return "raw_evidence"
        for field, raw in raw_evidence.items():
            if field not in ("pci_vendor_id", "pci_device_id", "pci_subsystem_vendor_id",
                             "pci_subsystem_device_id", "revision_id"):
                return field
            expected = normalized.get(field)
            if expected is None:
                return field
            try:
                if field == "revision_id":
                    actual = normalize_revision(raw)
                else:
                    actual = normalize_hex_field(raw, field)
            except ValueError:
                return field
            if actual != expected:
                return field
        return None

    def normalize_pci_identity(self, request: dict[str, Any]) -> dict[str, Any]:
        """Normalize raw PCI fields and return the canonical identifier."""
        outcome = self._normalize_fields(request)
        if "disposition" in outcome:
            return outcome
        canonical = to_canonical_identifier(
            outcome["pci_vendor_id"],
            outcome["pci_device_id"],
            outcome["pci_subsystem_vendor_id"],
            outcome["pci_subsystem_device_id"],
        )
        raw_evidence = {
            key: request[key]
            for key in (
                "pci_vendor_id",
                "pci_device_id",
                "pci_subsystem_vendor_id",
                "pci_subsystem_device_id",
                "revision_id",
            )
            if request.get(key) is not None
        }
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "record": {
                "contract_version": CONTRACT_VERSION,
                "collection": COLLECTION,
                "pci_vendor_id": outcome["pci_vendor_id"],
                "pci_device_id": outcome["pci_device_id"],
                "pci_subsystem_vendor_id": outcome["pci_subsystem_vendor_id"],
                "pci_subsystem_device_id": outcome["pci_subsystem_device_id"],
                "revision_id": outcome["revision_id"],
                "canonical_identifier": canonical,
                "raw_evidence": raw_evidence,
            },
        }

    def register_pci_identity(self, request: dict[str, Any]) -> dict[str, Any]:
        """Store a PCI identity with raw evidence, rights-cleared provenance, and
        a stable model identity that never conflates shared base device IDs."""
        outcome = self._normalize_fields(request)
        if "disposition" in outcome:
            return outcome

        conflict = self._raw_evidence_conflicts(outcome, request.get("raw_evidence"))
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

        canonical = to_canonical_identifier(
            outcome["pci_vendor_id"],
            outcome["pci_device_id"],
            outcome["pci_subsystem_vendor_id"],
            outcome["pci_subsystem_device_id"],
        )
        model_key = (
            f"{outcome['pci_vendor_id']}|{outcome['pci_device_id']}|"
            f"{outcome['pci_subsystem_vendor_id'] or ''}|"
            f"{outcome['pci_subsystem_device_id'] or ''}"
        )
        device_model_id = str(uuid.uuid5(PCI_NAMESPACE, model_key))

        raw_evidence = {
            key: request[key]
            for key in (
                "pci_vendor_id",
                "pci_device_id",
                "pci_subsystem_vendor_id",
                "pci_subsystem_device_id",
                "revision_id",
            )
            if request.get(key) is not None
        }

        record = {
            "contract_version": CONTRACT_VERSION,
            "collection": COLLECTION,
            "pci_identity": {
                "device_model_id": device_model_id,
                "canonical_identifier": canonical,
                "pci_vendor_id": outcome["pci_vendor_id"],
                "pci_device_id": outcome["pci_device_id"],
                "pci_subsystem_vendor_id": outcome["pci_subsystem_vendor_id"],
                "pci_subsystem_device_id": outcome["pci_subsystem_device_id"],
                "revision_status": outcome["revision_status"],
                "revision_id": outcome["revision_id"],
                "raw_evidence": raw_evidence,
                "evidence": [dict(item) for item in evidence],
                "claims": validated_claims,
            },
        }
        self.identities[device_model_id] = record
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "record": record,
        }
