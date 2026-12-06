"""Package manager support contract (UAD-E10-WP10-T01, #719).

Defines the supported read-only package-manager inventory/source interfaces
and records their OS/edition/permission and error status by a pinned snapshot.
Standard library only; Python 3.12+.

Rules:

* A supported manager is read-only; this contract never triggers an
  install/update/remove or a production discovery.
* An unrecognized manager or an unsupported OS yields an explicit refusal
  (``unknown_manager`` / ``unsupported_os``).
* OS/edition/permission and error status are recorded per pinned snapshot.
* submitted, observed and inferred claim origins stay distinct.
* software_catalog never stores device installations: tenant, device,
  installation and serial keys are refused at any depth.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

CONTRACT_VERSION = "1.0.0"
COLLECTION = "software_catalog"

ISO_DT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")

VALID_CLAIM_ORIGINS = {"submitted", "observed", "inferred"}
VALID_STATUSES = {"ok", "partial", "unavailable", "permission_denied"}
FORBIDDEN_ACTIONS = {"install", "update", "remove", "upgrade", "uninstall", "refresh"}

SUPPORTED_MANAGERS = {
    "dpkg": {"os": frozenset({"linux"}), "formats": ("dpkg-status",)},
    "rpm": {"os": frozenset({"linux"}), "formats": ("rpm-qa",)},
    "winget": {"os": frozenset({"windows"}), "formats": ("winget-list",)},
    "brew": {"os": frozenset({"macos"}), "formats": ("brew-list",)},
}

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


@dataclass
class PackageManagerSupportStore:
    """In-memory reference store of package-manager inventory snapshots."""

    records: list[dict[str, Any]] = field(default_factory=list)

    def record_inventory(self, operation: dict[str, Any]) -> dict[str, Any]:
        manager = str(operation.get("manager") or "").strip().lower()
        if manager not in SUPPORTED_MANAGERS:
            return {"disposition": "refused", "reason": "unknown_manager"}

        spec = SUPPORTED_MANAGERS[manager]
        os_name = str(operation.get("os") or "").strip().lower()
        if os_name not in spec["os"]:
            return {"disposition": "refused", "reason": "unsupported_os"}

        if operation.get("action") in FORBIDDEN_ACTIONS:
            return {"disposition": "refused", "reason": "mutation_forbidden"}

        status = operation.get("status")
        if status not in VALID_STATUSES:
            return {"disposition": "refused", "reason": "invalid_status"}

        claim_origin = operation.get("claim_origin")
        if claim_origin not in VALID_CLAIM_ORIGINS:
            return {"disposition": "refused", "reason": "invalid_claim_origin"}

        snapshot = str(operation.get("snapshot") or "").strip()
        recorded_at = operation.get("recorded_at")
        if not snapshot or not _is_iso_utc(recorded_at):
            return {"disposition": "refused", "reason": "invalid_inventory_shape"}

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

        packages = operation.get("packages", [])
        if not isinstance(packages, list):
            return {"disposition": "refused", "reason": "invalid_inventory_shape"}

        record = {
            "manager": manager,
            "os": os_name,
            "edition": operation.get("edition"),
            "permission": operation.get("permission", "read_only"),
            "status": status,
            "snapshot": snapshot,
            "recorded_at": recorded_at,
            "formats": list(spec["formats"]),
            "packages": list(packages),
            "claim_origin": claim_origin,
            "evidence": validated_evidence,
        }
        self.records.append(record)
        return {"disposition": "accepted", "reason": "ok", "record": dict(record)}

    def apply(self, operation: dict[str, Any]) -> dict[str, Any]:
        if operation.get("target_collection", COLLECTION) != COLLECTION:
            return {"disposition": "refused", "reason": "forbidden_target_collection"}
        forbidden = find_forbidden_keys(operation)
        if forbidden:
            return {"disposition": "refused", "reason": "forbidden_installation_or_tenant_data", "forbidden_fields": forbidden}
        op_type = operation.get("operation", "record_inventory")
        if op_type == "record_inventory":
            return self.record_inventory(operation)
        return {"disposition": "refused", "reason": "unknown_operation"}
