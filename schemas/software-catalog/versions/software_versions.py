"""Reference resolver and validator for UAD Software Versions Catalog v1 (#714).

Persists raw release versions under software products with an
ecosystem-aware version state. Rules:

* The raw release version string is always preserved exactly — build
  metadata, Debian epochs, prerelease/postrelease markers and leading-zero
  vendor versions are never rewritten or coerced.
* ``version_state`` is one of ``comparable``, ``opaque`` or ``unparseable``,
  derived from the merged sibling comparator
  (``schemas/software-catalog/package-identifiers/versions.py``): ecosystems
  with ordering rules are comparable, equality-only ecosystems are opaque,
  and everything else stays unparseable. There is no global coercion to
  SemVer.
* Comparison always delegates to the sibling comparator, so the catalog
  never develops a second ordering implementation.
* software_catalog stores versions/releases/licensing claims — never device
  installations: installation, device, tenant and user keys are refused at
  any depth.

Standard library only; Python 3.12+.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re
import sys
from pathlib import Path
from typing import Any
import uuid

CONTRACT_VERSION = "1.0.0"
COLLECTION = "software_catalog"
VERSION_NAMESPACE = uuid.UUID("5e7c2a9b-3d4f-4b6a-8e1d-9c3f5a7b2e64")

ISO_DT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")

VALID_CLAIM_ORIGINS = {"submitted", "observed", "inferred"}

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

_SIBLING_DIR = str(Path(__file__).resolve().parents[1] / "package-identifiers")
if _SIBLING_DIR not in sys.path:
    sys.path.insert(0, _SIBLING_DIR)
from versions import (  # noqa: E402
    VALID_ECOSYSTEMS,
    compare_versions,
    version_state,
)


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


def _version_id(product_id: str, raw_version: str) -> str:
    return str(uuid.uuid5(VERSION_NAMESPACE, f"{product_id}\x1f{raw_version}"))


@dataclass
class SoftwareVersionsStore:
    """In-memory reference catalog for raw release versions under products."""

    versions: dict[str, dict[str, Any]] = field(default_factory=dict)

    def register_version(self, operation: dict[str, Any]) -> dict[str, Any]:
        product_id = str(operation.get("product_id") or "")
        raw_version = operation.get("raw_version")
        if not product_id or not isinstance(raw_version, str) or not raw_version.strip():
            return {"disposition": "refused", "reason": "invalid_version_shape"}
        ecosystem = str(operation.get("ecosystem") or "").strip().lower()
        if ecosystem not in VALID_ECOSYSTEMS:
            return {"disposition": "refused", "reason": "invalid_ecosystem"}

        version_id = _version_id(product_id, raw_version)
        if version_id in self.versions:
            return {"disposition": "refused", "reason": "duplicate_version"}

        registered_at = operation.get("registered_at")
        if not _is_iso_utc(registered_at):
            return {"disposition": "refused", "reason": "invalid_version_shape"}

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

        claims_in = operation.get("claims", [])
        if not isinstance(claims_in, list):
            return {"disposition": "refused", "reason": "invalid_claim_shape"}
        validated_claims: list[dict[str, Any]] = []
        for claim in claims_in:
            if not isinstance(claim, dict):
                return {"disposition": "refused", "reason": "invalid_claim_shape"}
            origin = claim.get("claim_origin")
            if origin not in VALID_CLAIM_ORIGINS:
                return {"disposition": "refused", "reason": "invalid_claim_origin"}
            if not str(claim.get("field", "")).strip() or not str(claim.get("source_id", "")).strip():
                return {"disposition": "refused", "reason": "invalid_claim_shape"}
            if not _is_iso_utc(claim.get("recorded_at")):
                return {"disposition": "refused", "reason": "invalid_claim_shape"}
            validated_claims.append({
                "claim_id": str(claim.get("claim_id") or f"claim-{len(validated_claims) + 1}"),
                "field": str(claim["field"]),
                "value": claim.get("value"),
                "claim_origin": origin,
                "source_id": str(claim["source_id"]),
                "recorded_at": claim["recorded_at"],
            })

        state = version_state(ecosystem, raw_version)
        record = {
            "contract_version": CONTRACT_VERSION,
            "collection": COLLECTION,
            "version": {
                "version_id": version_id,
                "product_id": product_id,
                "raw_version": raw_version,
                "ecosystem": ecosystem,
                "version_state": state,
                "registered_at": registered_at,
                "release_metadata": operation.get("release_metadata")
                if isinstance(operation.get("release_metadata"), dict) else None,
                "claims": validated_claims,
                "evidence": validated_evidence,
            },
        }
        self.versions[version_id] = record
        return {"disposition": "accepted", "reason": "ok", "record": record}

    def compare_versions(self, operation: dict[str, Any]) -> dict[str, Any]:
        ecosystem = str(operation.get("ecosystem") or "").strip().lower()
        version_a = operation.get("version_a")
        version_b = operation.get("version_b")
        if ecosystem not in VALID_ECOSYSTEMS:
            return {"disposition": "refused", "reason": "invalid_ecosystem"}
        if not isinstance(version_a, str) or not isinstance(version_b, str):
            return {"disposition": "refused", "reason": "invalid_version_shape"}
        outcome = compare_versions(ecosystem, version_a, version_b)
        return {
            "disposition": "accepted",
            "reason": "ok",
            "comparison": {
                "ecosystem": ecosystem,
                "version_a": version_a,
                "version_b": version_b,
                "state": outcome["state"],
                "result": outcome["result"],
            },
        }

    def classify_version(self, operation: dict[str, Any]) -> dict[str, Any]:
        ecosystem = str(operation.get("ecosystem") or "").strip().lower()
        version = operation.get("version")
        if not isinstance(version, str):
            return {"disposition": "refused", "reason": "invalid_version_shape"}
        if ecosystem not in VALID_ECOSYSTEMS:
            return {"disposition": "refused", "reason": "invalid_ecosystem"}
        return {
            "disposition": "accepted",
            "reason": "ok",
            "classification": {
                "ecosystem": ecosystem,
                "version": version,
                "version_state": version_state(ecosystem, version),
            },
        }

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

        op_type = operation.get("operation", "register_version")
        if op_type == "register_version":
            return self.register_version(operation)
        if op_type == "compare_versions":
            return self.compare_versions(operation)
        if op_type == "classify_version":
            return self.classify_version(operation)
        return {"disposition": "refused", "reason": "unknown_operation"}
