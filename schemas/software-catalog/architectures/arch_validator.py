"""Reference validator for UAD Software Architectures v1."""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any
import uuid

from arch_catalog import (
    ARCH_TABLE,
    compare_architectures,
    normalize_architecture,
    normalize_build_architectures,
)

CONTRACT_VERSION = "1.0.0"
COLLECTION = "software_catalog"
ARCH_NAMESPACE = uuid.UUID("4c8e2b7d-9f3a-4d5e-8b6c-1a7e3c5d9f42")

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
    "installed_at",
    "host_id",
    "hostname",
    "mac_address",
    "principal_id",
    "raw_value",
    "raw_payload",
    "serial_number",
    "unit_serial",
    "physical_serial",
}

FORBIDDEN_KEY_SUBSTRINGS = ("serial", "install")


def _is_iso_utc(value: Any) -> bool:
    return isinstance(value, str) and bool(ISO_DT_RE.fullmatch(value))


def find_forbidden_keys(payload: Any) -> list[str]:
    """Recursively detect device, installation, tenant or serial keys.

    Exact names from FORBIDDEN_KEYS plus any key whose name contains a
    forbidden substring (``serial``, ``install``) at any depth.
    """
    found: list[str] = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            key_lower = key.lower()
            if (key in FORBIDDEN_KEYS or any(
                token in key_lower for token in FORBIDDEN_KEY_SUBSTRINGS
            )) and value is not None:
                found.append(key)
            found.extend(find_forbidden_keys(value))
    elif isinstance(payload, list):
        for item in payload:
            found.extend(find_forbidden_keys(item))
    return sorted(set(found))


@dataclass
class ArchitectureCatalogStore:
    """In-memory reference store for canonical architecture identities."""

    architectures: dict[str, dict[str, Any]] = field(default_factory=dict)

    def apply(self, operation: dict[str, Any]) -> dict[str, Any]:
        """Dispatch an architectures fixture operation."""
        if operation.get("target_collection", COLLECTION) != COLLECTION:
            return {"disposition": "refused", "reason": "forbidden_target_collection"}

        forbidden = find_forbidden_keys(operation)
        if forbidden:
            return {
                "disposition": "refused",
                "reason": "forbidden_installation_or_tenant_data",
                "forbidden_fields": forbidden,
            }

        op_type = operation.get("operation", "normalize_architecture")
        if op_type == "normalize_architecture":
            return self.normalize_architecture_op(operation)
        if op_type == "normalize_build_architectures":
            return self.normalize_build_architectures_op(operation)
        if op_type == "compare_architectures":
            return self.compare_architectures_op(operation)
        if op_type == "register_architecture":
            return self.register_architecture(operation)
        return {"disposition": "refused", "reason": "unknown_operation"}

    def normalize_architecture_op(self, request: dict[str, Any]) -> dict[str, Any]:
        """Normalize one raw architecture label."""
        resolution = normalize_architecture(
            request.get("architecture"), request.get("ecosystem")
        )
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "record": {
                "contract_version": CONTRACT_VERSION,
                "collection": COLLECTION,
                "architecture_resolution": {
                    "canonical_id": resolution.canonical_id,
                    "resolution": resolution.resolution,
                    "family": resolution.family,
                    "bits": resolution.bits,
                    "ecosystem": resolution.ecosystem,
                    "ecosystem_label": resolution.ecosystem_label,
                    "abi_notes": list(resolution.abi_notes),
                    "raw": resolution.raw,
                },
            },
        }

    def normalize_build_architectures_op(self, request: dict[str, Any]) -> dict[str, Any]:
        """Normalize a multi-arch build member list."""
        outcome = normalize_build_architectures(
            request.get("members"), request.get("ecosystem")
        )
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "record": {
                "contract_version": CONTRACT_VERSION,
                "collection": COLLECTION,
                "build_architectures": outcome,
            },
        }

    def compare_architectures_op(self, request: dict[str, Any]) -> dict[str, Any]:
        """Compare two raw labels through their canonical ids."""
        result = compare_architectures(
            request.get("left"), request.get("right")
        )
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "record": {
                "contract_version": CONTRACT_VERSION,
                "collection": COLLECTION,
                "compatibility": {
                    "compatible": result.compatible,
                    "relation": result.relation,
                },
            },
        }

    def register_architecture(self, request: dict[str, Any]) -> dict[str, Any]:
        """Store a canonical architecture entry with rights-cleared evidence."""
        raw = request.get("architecture")
        resolution = normalize_architecture(raw, request.get("ecosystem"))
        if resolution.canonical_id not in ARCH_TABLE:
            return {"disposition": "refused", "reason": "non_canonical_architecture"}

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

        arch_id = str(
            uuid.uuid5(ARCH_NAMESPACE, resolution.canonical_id)
        )
        record = {
            "contract_version": CONTRACT_VERSION,
            "collection": COLLECTION,
            "architecture": {
                "arch_id": arch_id,
                "canonical_id": resolution.canonical_id,
                "family": resolution.family,
                "bits": resolution.bits,
                "ecosystem": resolution.ecosystem,
                "ecosystem_label": resolution.ecosystem_label,
                "aliases": sorted(ARCH_TABLE[resolution.canonical_id]["aliases"]),
                "raw_evidence": raw,
                "evidence": [dict(item) for item in evidence],
                "claims": validated_claims,
            },
        }
        self.architectures[arch_id] = record
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "record": record,
        }
