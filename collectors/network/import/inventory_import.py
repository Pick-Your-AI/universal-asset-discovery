"""Owner-provided network equipment inventory import (Python 3.12+ stdlib only).

Imports an explicit, owner-provided network equipment export — never active
discovery. The importer is pure file processing with zero network activity:

- bounded allowlist of source export IDs (out-of-allowlist sources are refused);
- HMAC-SHA256 export signature verification (key supplied in-memory, never
  stored, logged or echoed);
- SNMPv3 ``authPriv`` read-only boundary: SNMPv1/v2c community transports and
  ``noAuthNoPriv``/``authNoPriv`` security levels are refused; SET/INFORM
  operations are refused; scan/probe material is refused;
- strict OID allowlist from RFC 3418 / RFC 1213 / RFC 2790 / RFC 4133 —
  unknown OIDs are reported, never fetched;
- strict unknown-field handling: unknown keys are reported, never dropped;
- unit serials and MACs stay in the ``user_data`` observation and are redacted
  out of the catalog projection — shared catalogs never receive them.
"""
from __future__ import annotations

from datetime import datetime
import hashlib
import hmac
import json
from typing import Any
import uuid

EXPORT_SCHEMA_VERSION = "1.0.0"
IMPORT_COLLECTOR_VERSION = "snmp-owner-export-import-1a"

#: Bounded allowlist of source export IDs accepted by default.
DEFAULT_ALLOWED_SOURCE_IDS = frozenset({"network-owner-export"})

#: Read-only SNMP operations accepted in an export header.
READ_ONLY_OPERATIONS = ("walk", "get", "getnext", "getbulk")
WRITE_OPERATIONS = ("set", "inform", "trap")

#: Keys that constitute credential material; their presence fails the import.
SECRET_KEYS = frozenset(
    {
        "community",
        "community_string",
        "auth_key",
        "priv_key",
        "auth_passphrase",
        "priv_passphrase",
        "credentials",
        "private_key",
        "password",
        "passphrase",
    }
)
#: Keys that constitute active discovery/control material; refused.
SCAN_KEYS = frozenset(
    {
        "scan_ranges",
        "target_ranges",
        "probe",
        "discovery_scan",
        "set_operations",
        "workload",
    }
)

#: Allowed inventory OIDs (exact scalars) with their RFC provenance.
ALLOWED_OIDS: dict[str, dict] = {
    "1.3.6.1.2.1.1.1.0": {"name": "sysDescr", "rfc": "RFC 3418", "scope": "catalog_safe"},
    "1.3.6.1.2.1.1.2.0": {"name": "sysObjectID", "rfc": "RFC 3418", "scope": "catalog_safe"},
    "1.3.6.1.2.1.1.5.0": {"name": "sysName", "rfc": "RFC 3418", "scope": "user_data_only"},
}

#: Allowed inventory tables (OID prefixes).
ALLOWED_OID_PREFIXES: dict[str, dict] = {
    "1.3.6.1.2.1.25.3": {"name": "hrDeviceTable", "rfc": "RFC 2790", "scope": "catalog_safe"},
    "1.3.6.1.2.1.25.6": {"name": "hrSWInstalledTable", "rfc": "RFC 2790", "scope": "catalog_safe"},
    "1.3.6.1.2.1.47.31": {"name": "entPhysicalTable", "rfc": "RFC 4133", "scope": "catalog_safe"},
}

#: Unit-identifying columns: user_data only, redacted from catalog projections.
SENSITIVE_OIDS: dict[str, dict] = {
    "1.3.6.1.2.1.47.31.1.1.1.11": {
        "name": "entPhysicalSerialNum",
        "rfc": "RFC 4133",
        "scope": "user_data_only",
    },
    "1.3.6.1.2.1.2.2.1.6": {
        "name": "ifPhysAddress",
        "rfc": "RFC 1213",
        "scope": "user_data_only",
    },
}

RFC_REFERENCES = {
    "RFC 1213": "https://www.rfc-editor.org/rfc/rfc1213",
    "RFC 3418": "https://www.rfc-editor.org/rfc/rfc3418",
    "RFC 2790": "https://www.rfc-editor.org/rfc/rfc2790",
    "RFC 4133": "https://www.rfc-editor.org/rfc/rfc4133",
    "RFC 3410": "https://www.rfc-editor.org/rfc/rfc3410",
    "RFC 3414": "https://www.rfc-editor.org/rfc/rfc3414",
    "RFC 3415": "https://www.rfc-editor.org/rfc/rfc3415",
    "RFC 1905": "https://www.rfc-editor.org/rfc/rfc1905",
}

EXPORT_TOP_LEVEL_KEYS = frozenset(
    {"schema_version", "source_id", "protocol", "exported_at", "signature", "devices"}
)
DEVICE_KEYS = frozenset({"device_id", "oid_values"})
OID_VALUE_KEYS = frozenset({"oid", "value"})


def _error(code: str, path: str, detail: str | None = None) -> dict:
    entry: dict = {"code": code, "path": path}
    if detail:
        entry["detail"] = detail
    return entry


def _parse_utc(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset().total_seconds() != 0:
        return None
    return parsed


def classify_oid(oid: str) -> dict | None:
    """Return the allowlist metadata for an OID, or None for unknown OIDs."""
    if oid in SENSITIVE_OIDS:
        return dict(SENSITIVE_OIDS[oid])
    if oid in ALLOWED_OIDS:
        return dict(ALLOWED_OIDS[oid])
    for prefix, metadata in ALLOWED_OID_PREFIXES.items():
        if oid.startswith(prefix + "."):
            return dict(metadata)
    return None


def sign_export(export: dict, key: bytes) -> str:
    """HMAC-SHA256 over the canonical export (signature field excluded)."""
    payload = {k: v for k, v in export.items() if k != "signature"}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(key, canonical, hashlib.sha256).hexdigest()


def _verify_signature(export: dict, key: bytes) -> bool:
    signature = export.get("signature")
    if not isinstance(signature, str) or not signature.strip():
        return False
    try:
        expected = sign_export(export, key)
    except (TypeError, ValueError):
        return False
    return hmac.compare_digest(expected, signature)


def import_inventory(export: Any, *, allowed_source_ids: set[str] | frozenset[str] | None = None, signature_key: bytes) -> dict:
    """Import an owner-provided export; returns result with errors, observations
    and redacted catalog records. The signature key is used in-memory only and
    is never stored, logged or included in the result."""
    allowlist = DEFAULT_ALLOWED_SOURCE_IDS if allowed_source_ids is None else set(allowed_source_ids)
    errors: list[dict] = []
    observations: list[dict] = []
    catalog_records: list[dict] = []

    if not isinstance(export, dict):
        return {
            "valid": False,
            "errors": [_error("invalid_type", "$", "export must be an object")],
            "source_id": None,
            "exported_at": None,
            "observations": [],
            "catalog_records": [],
        }

    for key in export:
        if key not in EXPORT_TOP_LEVEL_KEYS:
            errors.append(_error("unknown_extension", key, "unknown export field; never silently dropped"))

    if export.get("schema_version") != EXPORT_SCHEMA_VERSION:
        errors.append(
            _error(
                "unsupported_schema_version",
                "schema_version",
                f"expected {EXPORT_SCHEMA_VERSION!r}, got {export.get('schema_version')!r}",
            )
        )

    source_id = export.get("source_id")
    if not isinstance(source_id, str) or not source_id.strip():
        errors.append(_error("missing_field", "source_id", "export must name its source"))
    elif source_id not in allowlist:
        errors.append(
            _error(
                "out_of_allowlist_source",
                "source_id",
                f"{source_id!r} is not an allowlisted owner export source",
            )
        )

    exported_at = export.get("exported_at")
    parsed_exported_at = _parse_utc(exported_at)
    if exported_at is None:
        errors.append(_error("missing_field", "exported_at", "never invented"))
    elif parsed_exported_at is None:
        errors.append(_error("invalid_timestamp", "exported_at", "must be ISO-8601 UTC; retained verbatim"))

    protocol = export.get("protocol")
    if not isinstance(protocol, dict):
        errors.append(_error("invalid_type", "protocol", "must be an object"))
    else:
        for key in protocol:
            if key not in ("name", "version", "security_level", "operation"):
                errors.append(_error("unknown_extension", f"protocol.{key}", "unknown protocol field"))
        if protocol.get("name") != "snmp":
            errors.append(_error("invalid_value", "protocol.name", "only SNMP exports are imported"))
        version = protocol.get("version")
        if version != 3:
            errors.append(
                _error(
                    "insecure_transport",
                    "protocol.version",
                    "only SNMPv3 is accepted (v1/v2c community strings travel in cleartext)",
                )
            )
        security_level = protocol.get("security_level")
        if security_level != "authPriv":
            errors.append(
                _error(
                    "insecure_security_level",
                    "protocol.security_level",
                    "only SNMPv3 authPriv (authentication + encryption) is accepted",
                )
            )
        operation = protocol.get("operation")
        if operation in WRITE_OPERATIONS:
            errors.append(
                _error(
                    "non_read_only_operation",
                    "protocol.operation",
                    "SET/INFORM/TRAP are active operations and are never imported",
                )
            )
        elif operation not in READ_ONLY_OPERATIONS:
            errors.append(_error("invalid_value", "protocol.operation", f"must be one of {READ_ONLY_OPERATIONS}"))

    if not _verify_signature(export, signature_key):
        errors.append(
            _error(
                "invalid_signature",
                "signature",
                "export signature does not verify; import fails closed",
            )
        )

    def scan_for_forbidden(value: Any, path: str) -> None:
        if isinstance(value, dict):
            for key, child in value.items():
                if key in SCAN_KEYS:
                    errors.append(
                        _error("active_probe_disallowed", f"{path}.{key}", "zero active scanning/probing/control")
                    )
                if key in SECRET_KEYS:
                    errors.append(
                        _error("secret_present", f"{path}.{key}", "raw secrets are never stored")
                    )
                scan_for_forbidden(child, f"{path}.{key}")
        elif isinstance(value, list):
            for index, child in enumerate(value):
                scan_for_forbidden(child, f"{path}[{index}]")

    scan_for_forbidden(export, "$")

    devices = export.get("devices")
    if not isinstance(devices, list):
        errors.append(_error("invalid_type", "devices", "must be a list"))
    else:
        for index, device in enumerate(devices):
            device_path = f"devices[{index}]"
            if not isinstance(device, dict):
                errors.append(_error("invalid_type", device_path, "device must be an object"))
                continue
            for key in device:
                if key not in DEVICE_KEYS:
                    errors.append(_error("unknown_extension", f"{device_path}.{key}", "unknown device field"))

            device_id = device.get("device_id")
            if not isinstance(device_id, str):
                errors.append(_error("invalid_type", f"{device_path}.device_id", "must be a UUID string"))
            else:
                try:
                    uuid.UUID(device_id)
                except ValueError:
                    errors.append(_error("invalid_uuid", f"{device_path}.device_id", f"bad UUID: {device_id!r}"))

            oid_values = device.get("oid_values")
            if not isinstance(oid_values, list) or not oid_values:
                errors.append(_error("invalid_type", f"{device_path}.oid_values", "must be a non-empty list"))
                continue

            kept_values: list[dict] = []
            catalog_fields: list[dict] = []
            redacted: list[dict] = []
            for oid_index, entry in enumerate(oid_values):
                entry_path = f"{device_path}.oid_values[{oid_index}]"
                if not isinstance(entry, dict):
                    errors.append(_error("invalid_type", entry_path, "oid value entry must be an object"))
                    continue
                for key in entry:
                    if key not in OID_VALUE_KEYS:
                        errors.append(_error("unknown_extension", f"{entry_path}.{key}", "unknown oid value field"))
                oid = entry.get("oid")
                if not isinstance(oid, str) or not oid.strip():
                    errors.append(_error("missing_field", f"{entry_path}.oid", "oid is required"))
                    continue
                metadata = classify_oid(oid)
                if metadata is None:
                    errors.append(
                        _error(
                            "unknown_oid",
                            f"{entry_path}.oid",
                            f"{oid!r} is outside the bounded inventory allowlist; never fetched",
                        )
                    )
                    continue
                value = entry.get("value")
                kept_values.append({"oid": oid, "value": value, "name": metadata["name"], "rfc": metadata["rfc"]})
                if metadata["scope"] == "user_data_only":
                    redacted.append({"name": metadata["name"], "oid": oid})
                else:
                    catalog_fields.append({"name": metadata["name"], "value": value, "rfc": metadata["rfc"]})

            record_id = f"{device_id}-{index:04d}"
            observations.append(
                {
                    "source_id": source_id if isinstance(source_id, str) else None,
                    "source_record_id": record_id,
                    "device_id": device_id,
                    "observed_at": exported_at if isinstance(exported_at, str) else None,
                    "schema_version": EXPORT_SCHEMA_VERSION,
                    "collector_version": IMPORT_COLLECTOR_VERSION,
                    "raw_value": {"oid_values": kept_values},
                    "catalog_id": None,
                    "match_confidence": None,
                }
            )
            catalog_records.append(
                {
                    "record_id": record_id,
                    "fields": catalog_fields,
                    "redacted": redacted,
                }
            )

    return {
        "valid": not errors,
        "errors": errors,
        "source_id": source_id if isinstance(source_id, str) else None,
        "exported_at": exported_at if isinstance(exported_at, str) else None,
        "observations": observations,
        "catalog_records": catalog_records,
    }
