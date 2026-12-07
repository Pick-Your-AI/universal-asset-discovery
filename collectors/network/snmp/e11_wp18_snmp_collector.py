"""Owner-authorized read-only SNMPv3 MIB collector over test transport.

Implements UAD-E11-WP18-T01 (#841), building on the signed owner-export
boundary defined in UAD-E11-WP17-T01 (e11-17-network-import.md):

- Python 3.12+ standard library only; zero real network I/O, zero sockets,
  zero subprocess calls. All MIB reads go through an injected test transport.
- Owner-authorized endpoint allowlist: only explicitly configured devices with
  ``owner_authorized=True`` are queried. Unknown endpoints, unauthorized
  endpoints, CIDRs, wildcards, and IP ranges (sweeps) fail closed BEFORE any
  transport call.
- SNMPv3 ``authPriv`` read-only boundary: SNMPv1/v2c, ``noAuthNoPriv``,
  ``authNoPriv``, and mutating/control operations (``set``, ``inform``,
  ``trap``, ``write``) fail closed BEFORE any transport call.
- Zero secret fields: community strings, USM auth/priv keys/passphrases,
  passwords, and tokens anywhere in requests, configs, or responses fail closed
  and are never stored, logged, or echoed.
- Approved RFC 3418 (system), RFC 4133 (entity), RFC 2790 (host resources), and
  RFC 1213 (interface MAC) OID allowlist with explicit ``unknown_object`` /
  ``unknown_oid`` handling and zero speculative inference.
- Three-collection separation: emits a ``schemas/observations/v1.json``
  ``user_data`` envelope and unit-free ``hardware_catalog`` /
  ``software_catalog`` projections with serials, MACs, hostnames, contacts,
  locations, and asset IDs redacted from catalogs.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import hashlib
import json
import re
from typing import Any, Callable, Protocol
import uuid

CONTRACT_ID = "uad.e11.network.snmp"
SCHEMA_VERSION = "1.0.0"
COLLECTOR_VERSION = "e11-wp18-snmp-collector-1.0.0"
PINNED_PLATFORM_MATRIX_STATUS = "not-yet-verified"

READ_ONLY_OPERATIONS = frozenset({"get", "getnext", "getbulk", "walk"})
FORBIDDEN_WRITE_OPERATIONS = frozenset({"set", "snmpset", "inform", "trap", "write"})

MAX_BOUNDED_OIDS_PER_REQUEST = 64
MAX_BOUNDED_VARBINDS_PER_RESPONSE = 256

RFC_REFERENCES: dict[str, str] = {
    "RFC 1213": "https://www.rfc-editor.org/rfc/rfc1213",
    "RFC 1905": "https://www.rfc-editor.org/rfc/rfc1905",
    "RFC 2790": "https://www.rfc-editor.org/rfc/rfc2790",
    "RFC 3410": "https://www.rfc-editor.org/rfc/rfc3410",
    "RFC 3414": "https://www.rfc-editor.org/rfc/rfc3414",
    "RFC 3415": "https://www.rfc-editor.org/rfc/rfc3415",
    "RFC 3416": "https://www.rfc-editor.org/rfc/rfc3416",
    "RFC 3418": "https://www.rfc-editor.org/rfc/rfc3418",
    "RFC 4133": "https://www.rfc-editor.org/rfc/rfc4133",
}

SECRET_KEYS: frozenset[str] = frozenset(
    {
        "access_token",
        "api_key",
        "auth_key",
        "auth_passphrase",
        "auth_token",
        "community",
        "community_string",
        "credentials",
        "passphrase",
        "passwd",
        "password",
        "priv_key",
        "priv_passphrase",
        "private_key",
        "secret",
        "session_key",
        "usm_auth_key",
        "usm_password",
        "usm_priv_key",
    }
)

SWEEP_AND_SCAN_KEYS: frozenset[str] = frozenset(
    {
        "active_probe",
        "auto_discover",
        "broadcast",
        "cidr",
        "discovery_scan",
        "ip_range",
        "probe",
        "scan_network",
        "scan_ranges",
        "subnet",
        "sweep",
        "target_ranges",
    }
)

PASSIVE_CONTROL_KEYS: frozenset[str] = frozenset(
    {
        "attach_project",
        "benchmark",
        "compute_opt_in",
        "device_control",
        "reboot",
        "set_operations",
        "start_compute",
        "workload",
        "write_mib",
    }
)

SNMP_EXCEPTION_VALUES: frozenset[str] = frozenset(
    {"noSuchObject", "noSuchInstance", "endOfMibView"}
)

# Exact scalar OIDs (RFC 3418 System MIB-2).
EXACT_APPROVED_OIDS: dict[str, dict[str, Any]] = {
    "1.3.6.1.2.1.1.1.0": {
        "name": "sysDescr",
        "rfc": "RFC 3418",
        "group": "system",
        "scope": "catalog_safe",
        "catalog_target": "hardware_catalog",
        "field": "sys_descr",
    },
    "1.3.6.1.2.1.1.2.0": {
        "name": "sysObjectID",
        "rfc": "RFC 3418",
        "group": "system",
        "scope": "catalog_safe",
        "catalog_target": "hardware_catalog",
        "field": "sys_object_id",
    },
    "1.3.6.1.2.1.1.3.0": {
        "name": "sysUpTime",
        "rfc": "RFC 3418",
        "group": "system",
        "scope": "user_data_only",
        "catalog_target": None,
        "field": "sys_up_time",
    },
    "1.3.6.1.2.1.1.4.0": {
        "name": "sysContact",
        "rfc": "RFC 3418",
        "group": "system",
        "scope": "user_data_only",
        "catalog_target": None,
        "field": "sys_contact",
    },
    "1.3.6.1.2.1.1.5.0": {
        "name": "sysName",
        "rfc": "RFC 3418",
        "group": "system",
        "scope": "user_data_only",
        "catalog_target": None,
        "field": "sys_name",
    },
    "1.3.6.1.2.1.1.6.0": {
        "name": "sysLocation",
        "rfc": "RFC 3418",
        "group": "system",
        "scope": "user_data_only",
        "catalog_target": None,
        "field": "sys_location",
    },
    "1.3.6.1.2.1.1.7.0": {
        "name": "sysServices",
        "rfc": "RFC 3418",
        "group": "system",
        "scope": "catalog_safe",
        "catalog_target": "hardware_catalog",
        "field": "sys_services",
    },
}

# Column / subtree OIDs (RFC 4133 Entity MIB, RFC 2790 Host Resources, RFC 1213 IF-MIB).
PREFIX_APPROVED_OIDS: dict[str, dict[str, Any]] = {
    # RFC 4133 canonical entPhysicalEntry columns (1.3.6.1.2.1.47.1.1.1.<col>[.<idx>])
    "1.3.6.1.2.1.47.1.1.1.2": {
        "name": "entPhysicalDescr",
        "rfc": "RFC 4133",
        "group": "entity",
        "scope": "catalog_safe",
        "catalog_target": "hardware_catalog",
        "field": "ent_physical_descr",
    },
    "1.3.6.1.2.1.47.1.1.1.3": {
        "name": "entPhysicalVendorType",
        "rfc": "RFC 4133",
        "group": "entity",
        "scope": "catalog_safe",
        "catalog_target": "hardware_catalog",
        "field": "ent_physical_vendor_type",
    },
    "1.3.6.1.2.1.47.1.1.1.5": {
        "name": "entPhysicalClass",
        "rfc": "RFC 4133",
        "group": "entity",
        "scope": "catalog_safe",
        "catalog_target": "hardware_catalog",
        "field": "ent_physical_class",
    },
    "1.3.6.1.2.1.47.1.1.1.7": {
        "name": "entPhysicalName",
        "rfc": "RFC 4133",
        "group": "entity",
        "scope": "catalog_safe",
        "catalog_target": "hardware_catalog",
        "field": "ent_physical_name",
    },
    "1.3.6.1.2.1.47.1.1.1.8": {
        "name": "entPhysicalHardwareRev",
        "rfc": "RFC 4133",
        "group": "entity",
        "scope": "catalog_safe",
        "catalog_target": "hardware_catalog",
        "field": "ent_physical_hardware_rev",
    },
    "1.3.6.1.2.1.47.1.1.1.9": {
        "name": "entPhysicalFirmwareRev",
        "rfc": "RFC 4133",
        "group": "entity",
        "scope": "catalog_safe",
        "catalog_target": "software_catalog",
        "field": "ent_physical_firmware_rev",
    },
    "1.3.6.1.2.1.47.1.1.1.10": {
        "name": "entPhysicalSoftwareRev",
        "rfc": "RFC 4133",
        "group": "entity",
        "scope": "catalog_safe",
        "catalog_target": "software_catalog",
        "field": "ent_physical_software_rev",
    },
    "1.3.6.1.2.1.47.1.1.1.11": {
        "name": "entPhysicalSerialNum",
        "rfc": "RFC 4133",
        "group": "entity",
        "scope": "user_data_only",
        "catalog_target": None,
        "field": "ent_physical_serial_num",
    },
    "1.3.6.1.2.1.47.1.1.1.12": {
        "name": "entPhysicalMfgName",
        "rfc": "RFC 4133",
        "group": "entity",
        "scope": "catalog_safe",
        "catalog_target": "hardware_catalog",
        "field": "ent_physical_mfg_name",
    },
    "1.3.6.1.2.1.47.1.1.1.13": {
        "name": "entPhysicalModelName",
        "rfc": "RFC 4133",
        "group": "entity",
        "scope": "catalog_safe",
        "catalog_target": "hardware_catalog",
        "field": "ent_physical_model_name",
    },
    "1.3.6.1.2.1.47.1.1.1.14": {
        "name": "entPhysicalAlias",
        "rfc": "RFC 4133",
        "group": "entity",
        "scope": "user_data_only",
        "catalog_target": None,
        "field": "ent_physical_alias",
    },
    "1.3.6.1.2.1.47.1.1.1.15": {
        "name": "entPhysicalAssetID",
        "rfc": "RFC 4133",
        "group": "entity",
        "scope": "user_data_only",
        "catalog_target": None,
        "field": "ent_physical_asset_id",
    },
    "1.3.6.1.2.1.47.1.1.1.16": {
        "name": "entPhysicalIsFRU",
        "rfc": "RFC 4133",
        "group": "entity",
        "scope": "catalog_safe",
        "catalog_target": "hardware_catalog",
        "field": "ent_physical_is_fru",
    },
    # WP17 compatibility prefix for entPhysicalSerialNum and entPhysicalTable
    "1.3.6.1.2.1.47.31.1.1.1.11": {
        "name": "entPhysicalSerialNum",
        "rfc": "RFC 4133",
        "group": "entity",
        "scope": "user_data_only",
        "catalog_target": None,
        "field": "ent_physical_serial_num",
    },
    "1.3.6.1.2.1.47.31": {
        "name": "entPhysicalTable",
        "rfc": "RFC 4133",
        "group": "entity",
        "scope": "catalog_safe",
        "catalog_target": "hardware_catalog",
        "field": "ent_physical_table",
    },
    # RFC 2790 Host Resources MIB
    "1.3.6.1.2.1.25.3": {
        "name": "hrDeviceTable",
        "rfc": "RFC 2790",
        "group": "host_device",
        "scope": "catalog_safe",
        "catalog_target": "hardware_catalog",
        "field": "hr_device_table",
    },
    "1.3.6.1.2.1.25.6": {
        "name": "hrSWInstalledTable",
        "rfc": "RFC 2790",
        "group": "host_software",
        "scope": "catalog_safe",
        "catalog_target": "software_catalog",
        "field": "hr_sw_installed_table",
    },
    # RFC 1213 IF-MIB physical address (unit MAC)
    "1.3.6.1.2.1.2.2.1.6": {
        "name": "ifPhysAddress",
        "rfc": "RFC 1213",
        "group": "interface",
        "scope": "user_data_only",
        "catalog_target": None,
        "field": "if_phys_address",
    },
}

DEFAULT_APPROVED_REQUEST_OIDS: tuple[str, ...] = (
    "1.3.6.1.2.1.1.1.0",
    "1.3.6.1.2.1.1.2.0",
    "1.3.6.1.2.1.1.5.0",
    "1.3.6.1.2.1.1.7.0",
    "1.3.6.1.2.1.47.1.1.1.2",
    "1.3.6.1.2.1.47.1.1.1.8",
    "1.3.6.1.2.1.47.1.1.1.9",
    "1.3.6.1.2.1.47.1.1.1.10",
    "1.3.6.1.2.1.47.1.1.1.11",
    "1.3.6.1.2.1.47.1.1.1.12",
    "1.3.6.1.2.1.47.1.1.1.13",
    "1.3.6.1.2.1.2.2.1.6",
)

REQUEST_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "source_id",
        "device_id",
        "observation_id",
        "endpoint",
        "protocol",
        "requested_oids",
        "observed_at",
        "ingested_at",
    }
)
PROTOCOL_KEYS: frozenset[str] = frozenset(
    {"name", "version", "security_level", "operation", "credential_ref", "timeout_ms"}
)
DEVICE_CONFIG_KEYS: frozenset[str] = frozenset(
    {
        "device_id",
        "endpoint",
        "owner_authorized",
        "authorization_id",
        "source_id",
        "credential_ref",
        "allowed_oids",
    }
)
RESPONSE_KEYS: frozenset[str] = frozenset(
    {"status", "error_code", "detail", "varbinds", "engine_boots", "engine_time", "security_level"}
)
VARBIND_KEYS: frozenset[str] = frozenset({"oid", "value", "exception"})

_OID_RE = re.compile(r"^\d+(?:\.\d+)+$")
_UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")
_SWEEP_TARGET_RE = re.compile(r"(/|\*|,|\s|\d+-\d+)")


class SnmpContractError(Exception):
    """Raised when a three-collection invariant is violated internally."""


class SnmpTimeoutError(TimeoutError):
    """Raised by a mocked test transport to simulate an SNMP request timeout."""


class SnmpTransportProtocol(Protocol):
    """Offline test transport protocol for read-only SNMPv3 queries."""

    def fetch(self, request: dict[str, Any]) -> dict[str, Any]: ...


@dataclass
class MockSnmpTransport:
    """Deterministic in-memory SNMPv3 test transport with zero network I/O."""

    canned_responses: dict[str, dict[str, Any]]
    timeout_endpoints: frozenset[str] = frozenset()
    calls: list[dict[str, Any]] | None = None

    def __post_init__(self) -> None:
        if self.calls is None:
            self.calls = []

    def fetch(self, request: dict[str, Any]) -> dict[str, Any]:
        assert self.calls is not None
        self.calls.append(json.loads(json.dumps(request)))

        protocol = request.get("protocol", {})
        operation = protocol.get("operation")
        if operation in FORBIDDEN_WRITE_OPERATIONS or operation not in READ_ONLY_OPERATIONS:
            return {
                "status": "rejected",
                "error_code": "non_read_only_operation",
                "detail": "test transport enforces read-only operations only",
            }
        if protocol.get("version") != 3 or protocol.get("security_level") != "authPriv":
            return {
                "status": "rejected",
                "error_code": "insecure_transport",
                "detail": "test transport enforces SNMPv3 authPriv only",
            }

        endpoint = request.get("endpoint", "")
        if endpoint in self.timeout_endpoints:
            raise SnmpTimeoutError(f"mocked SNMPv3 transport timeout for {endpoint}")

        response = self.canned_responses.get(endpoint)
        if response is None:
            return {
                "status": "unauthorized",
                "error_code": "unauthorized_endpoint",
                "detail": f"endpoint {endpoint!r} is not configured in test transport",
            }
        return json.loads(json.dumps(response))


def _error(code: str, path: str, detail: str) -> dict[str, str]:
    return {"code": code, "path": path, "detail": detail}


def _is_valid_uuid(value: Any) -> bool:
    if not isinstance(value, str) or not _UUID_RE.fullmatch(value):
        return False
    try:
        uuid.UUID(value)
        return True
    except ValueError:
        return False


def _parse_utc(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    if not (value.endswith("Z") or value.endswith("+00:00")):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    if parsed.utcoffset().total_seconds() != 0:
        return None
    return parsed


def classify_oid(oid: str) -> dict[str, Any] | None:
    """Return RFC metadata for an approved OID, or None for unknown/unapproved OIDs."""
    if not isinstance(oid, str) or not _OID_RE.fullmatch(oid):
        return None
    if oid in EXACT_APPROVED_OIDS:
        return dict(EXACT_APPROVED_OIDS[oid])
    # Match longest prefix first so specific columns (e.g. .47.1.1.1.11) win.
    for prefix in sorted(PREFIX_APPROVED_OIDS, key=len, reverse=True):
        if oid == prefix or oid.startswith(prefix + "."):
            return dict(PREFIX_APPROVED_OIDS[prefix])
    return None


def _is_sweep_endpoint(endpoint: str) -> bool:
    if not endpoint or not endpoint.strip():
        return True
    lower = endpoint.strip().lower()
    if lower in ("*", "0.0.0.0", "::", "255.255.255.255"):
        return True
    if _SWEEP_TARGET_RE.search(lower):
        return True
    if any(tok in lower for tok in ("sweep", "subnet", "cidr", "range")):
        return True
    return False


def _scan_forbidden_keys(value: Any, path: str, errors: list[dict[str, str]]) -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            lower_key = str(key).lower()
            if lower_key in SECRET_KEYS:
                errors.append(
                    _error(
                        "secret_present",
                        f"{path}.{key}",
                        "secret/credential fields are rejected and never stored or echoed",
                    )
                )
            elif lower_key in SWEEP_AND_SCAN_KEYS:
                errors.append(
                    _error(
                        "sweep_disallowed",
                        f"{path}.{key}",
                        "network scans/sweeps/ranges are disallowed in read-only collector",
                    )
                )
            elif lower_key in PASSIVE_CONTROL_KEYS:
                errors.append(
                    _error(
                        "passive_discovery_violation",
                        f"{path}.{key}",
                        "compute or mutating control keys are disallowed",
                    )
                )
            _scan_forbidden_keys(child, f"{path}.{key}", errors)
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            _scan_forbidden_keys(item, f"{path}[{idx}]", errors)


def _assert_no_unit_identifiers(
    catalog_projection: dict[str, Any],
    forbidden_values: set[str],
) -> None:
    """Fail-closed guard ensuring unit-specific values never enter shared catalogs."""
    cleaned = {v for v in forbidden_values if isinstance(v, str) and v.strip()}
    if not cleaned:
        return
    for catalog_name in ("hardware_catalog", "software_catalog"):
        section = catalog_projection.get(catalog_name)
        dumped = json.dumps(section, sort_keys=True)
        for token in cleaned:
            if token in dumped:
                raise SnmpContractError(
                    f"unit-specific identifier leaked into {catalog_name}"
                )


def _build_rejected_result(
    *,
    status: str,
    errors: list[dict[str, str]],
    transport_called: bool,
    endpoint: str | None = None,
) -> dict[str, Any]:
    return {
        "valid": False,
        "status": status,
        "contract": CONTRACT_ID,
        "schema_version": SCHEMA_VERSION,
        "collector_version": COLLECTOR_VERSION,
        "transport_called": transport_called,
        "endpoint": endpoint,
        "errors": errors,
        "observation": None,
        "catalog_projection": None,
        "raw_lineage": None,
        "redacted_fields": [],
        "unverified_objects": [],
    }


def _validate_configured_devices(
    configured_devices: Any,
    errors: list[dict[str, str]],
) -> dict[str, dict[str, Any]]:
    by_endpoint: dict[str, dict[str, Any]] = {}
    if not isinstance(configured_devices, list):
        errors.append(
            _error("invalid_type", "configured_devices", "configured_devices must be a list")
        )
        return by_endpoint
    for idx, entry in enumerate(configured_devices):
        cpath = f"configured_devices[{idx}]"
        if not isinstance(entry, dict):
            errors.append(_error("invalid_type", cpath, "configured device must be an object"))
            continue
        _scan_forbidden_keys(entry, cpath, errors)
        for key in entry:
            if key not in DEVICE_CONFIG_KEYS and key.lower() not in (
                SECRET_KEYS | SWEEP_AND_SCAN_KEYS | PASSIVE_CONTROL_KEYS
            ):
                errors.append(
                    _error("unknown_extension", f"{cpath}.{key}", "unknown configured device field")
                )
        endpoint = entry.get("endpoint")
        if not isinstance(endpoint, str) or not endpoint.strip():
            errors.append(_error("missing_field", f"{cpath}.endpoint", "endpoint is required"))
            continue
        if _is_sweep_endpoint(endpoint):
            errors.append(
                _error(
                    "sweep_disallowed",
                    f"{cpath}.endpoint",
                    "configured endpoint must be a single host target, never a sweep/range",
                )
            )
            continue
        if not _is_valid_uuid(entry.get("device_id")):
            errors.append(
                _error("invalid_uuid", f"{cpath}.device_id", "device_id must be a valid UUID")
            )
        if "source_id" in entry and not _is_valid_uuid(entry.get("source_id")):
            errors.append(
                _error("invalid_uuid", f"{cpath}.source_id", "source_id must be a valid UUID")
            )
        by_endpoint[endpoint] = entry
    return by_endpoint


def _validate_request_envelope(
    request: dict[str, Any],
    errors: list[dict[str, str]],
) -> tuple[datetime | None, datetime | None]:
    _scan_forbidden_keys(request, "$", errors)
    for key in request:
        if key not in REQUEST_KEYS and key.lower() not in (
            SECRET_KEYS | SWEEP_AND_SCAN_KEYS | PASSIVE_CONTROL_KEYS
        ):
            errors.append(
                _error("unknown_extension", key, "unknown request field; never silently dropped")
            )

    if request.get("schema_version") != SCHEMA_VERSION:
        errors.append(
            _error(
                "unsupported_schema_version",
                "schema_version",
                f"expected {SCHEMA_VERSION!r}",
            )
        )

    for uuid_key in ("source_id", "device_id", "observation_id"):
        val = request.get(uuid_key)
        if val is None:
            errors.append(_error("missing_field", uuid_key, f"{uuid_key} is required"))
        elif not _is_valid_uuid(val):
            errors.append(_error("invalid_uuid", uuid_key, f"{uuid_key} must be a UUID"))

    observed_raw = request.get("observed_at")
    ingested_raw = request.get("ingested_at")
    observed_dt = _parse_utc(observed_raw)
    ingested_dt = _parse_utc(ingested_raw)
    if observed_raw is None:
        errors.append(_error("missing_field", "observed_at", "observed_at is required"))
    elif observed_dt is None:
        errors.append(
            _error("invalid_timestamp", "observed_at", "must be ISO-8601 UTC timestamp")
        )
    if ingested_raw is None:
        errors.append(_error("missing_field", "ingested_at", "ingested_at is required"))
    elif ingested_dt is None:
        errors.append(
            _error("invalid_timestamp", "ingested_at", "must be ISO-8601 UTC timestamp")
        )
    if observed_dt is not None and ingested_dt is not None and ingested_dt < observed_dt:
        errors.append(
            _error(
                "invalid_timestamp",
                "ingested_at",
                "ingested_at must not precede observed_at",
            )
        )

    endpoint = request.get("endpoint")
    if not isinstance(endpoint, str) or not endpoint.strip():
        errors.append(_error("missing_field", "endpoint", "endpoint is required"))
    elif _is_sweep_endpoint(endpoint):
        errors.append(
            _error(
                "sweep_disallowed",
                "endpoint",
                "CIDR ranges, wildcards, and sweeps are disallowed",
            )
        )

    return observed_dt, ingested_dt


def _validate_protocol(protocol: Any, errors: list[dict[str, str]]) -> None:
    if not isinstance(protocol, dict):
        errors.append(_error("invalid_type", "protocol", "protocol must be an object"))
        return
    for key in protocol:
        if key not in PROTOCOL_KEYS and key.lower() not in (
            SECRET_KEYS | SWEEP_AND_SCAN_KEYS | PASSIVE_CONTROL_KEYS
        ):
            errors.append(
                _error(
                    "unknown_extension",
                    f"protocol.{key}",
                    "unknown protocol field; never silently dropped",
                )
            )
    if protocol.get("name") != "snmp":
        errors.append(_error("invalid_value", "protocol.name", "only 'snmp' is supported"))
    if protocol.get("version") != 3:
        errors.append(
            _error(
                "insecure_transport",
                "protocol.version",
                "only SNMPv3 is accepted; v1/v2c community transports are disallowed",
            )
        )
    if protocol.get("security_level") != "authPriv":
        errors.append(
            _error(
                "insecure_security_level",
                "protocol.security_level",
                "only SNMPv3 authPriv is accepted",
            )
        )
    operation = protocol.get("operation")
    if isinstance(operation, str) and operation.lower() in FORBIDDEN_WRITE_OPERATIONS:
        errors.append(
            _error(
                "non_read_only_operation",
                "protocol.operation",
                "SET/INFORM/TRAP write operations are strictly prohibited",
            )
        )
    elif operation not in READ_ONLY_OPERATIONS:
        errors.append(
            _error(
                "invalid_value",
                "protocol.operation",
                f"operation must be one of {sorted(READ_ONLY_OPERATIONS)}",
            )
        )
    cred_ref = protocol.get("credential_ref")
    if not isinstance(cred_ref, str) or not cred_ref.strip():
        errors.append(
            _error(
                "missing_field",
                "protocol.credential_ref",
                "opaque credential_ref handle is required (never raw secrets)",
            )
        )


def _validate_requested_oids(
    requested_oids: Any,
    device_cfg: dict[str, Any] | None,
    errors: list[dict[str, str]],
) -> list[str]:
    if requested_oids is None:
        oids = list(DEFAULT_APPROVED_REQUEST_OIDS)
    elif not isinstance(requested_oids, list) or not requested_oids:
        errors.append(
            _error("invalid_type", "requested_oids", "requested_oids must be a non-empty list")
        )
        return []
    else:
        oids = requested_oids

    if len(oids) > MAX_BOUNDED_OIDS_PER_REQUEST:
        errors.append(
            _error(
                "sweep_disallowed",
                "requested_oids",
                f"exceeds bounded max OID count ({MAX_BOUNDED_OIDS_PER_REQUEST})",
            )
        )
        return []

    device_allowed = None
    if device_cfg is not None and "allowed_oids" in device_cfg:
        raw_allowed = device_cfg["allowed_oids"]
        if not isinstance(raw_allowed, list):
            errors.append(
                _error(
                    "invalid_type",
                    "configured_device.allowed_oids",
                    "allowed_oids must be a list",
                )
            )
        else:
            device_allowed = set(raw_allowed)

    validated: list[str] = []
    for idx, oid in enumerate(oids):
        if not isinstance(oid, str) or not oid.strip():
            errors.append(_error("invalid_type", f"requested_oids[{idx}]", "OID must be a string"))
            continue
        if classify_oid(oid) is None:
            errors.append(
                _error(
                    "unknown_oid",
                    f"requested_oids[{idx}]",
                    f"OID {oid!r} is outside the approved RFC system/entity/host allowlist",
                )
            )
            continue
        if device_allowed is not None and oid not in device_allowed:
            errors.append(
                _error(
                    "unauthorized_oid",
                    f"requested_oids[{idx}]",
                    f"OID {oid!r} is not authorized for this configured device",
                )
            )
            continue
        validated.append(oid)
    return validated


def _check_authorization(
    request: dict[str, Any],
    devices_by_endpoint: dict[str, dict[str, Any]],
    errors: list[dict[str, str]],
) -> dict[str, Any] | None:
    endpoint = request.get("endpoint")
    if not isinstance(endpoint, str) or _is_sweep_endpoint(endpoint):
        return None
    device_cfg = devices_by_endpoint.get(endpoint)
    if device_cfg is None:
        errors.append(
            _error(
                "unauthorized_endpoint",
                "endpoint",
                f"endpoint {endpoint!r} is not in owner-authorized configured_devices",
            )
        )
        return None
    if device_cfg.get("owner_authorized") is not True:
        errors.append(
            _error(
                "unauthorized_endpoint",
                "endpoint",
                f"endpoint {endpoint!r} lacks explicit owner_authorized=True",
            )
        )
        return None
    if request.get("device_id") != device_cfg.get("device_id"):
        errors.append(
            _error(
                "unauthorized_endpoint",
                "device_id",
                "request device_id does not match configured owner-authorized device",
            )
        )
        return None
    if (
        "source_id" in device_cfg
        and request.get("source_id") != device_cfg.get("source_id")
    ):
        errors.append(
            _error(
                "unauthorized_endpoint",
                "source_id",
                "request source_id does not match configured device source_id",
            )
        )
        return None
    if (
        "credential_ref" in device_cfg
        and isinstance(request.get("protocol"), dict)
        and request["protocol"].get("credential_ref") != device_cfg.get("credential_ref")
    ):
        errors.append(
            _error(
                "unauthorized_endpoint",
                "protocol.credential_ref",
                "credential_ref does not match configured device authorization",
            )
        )
        return None
    return device_cfg


def _status_from_errors(errors: list[dict[str, str]]) -> str:
    codes = {err["code"] for err in errors}
    if "secret_present" in codes or "passive_discovery_violation" in codes:
        return "rejected"
    if "unauthorized_endpoint" in codes or "unauthorized_oid" in codes:
        return "unauthorized"
    if "sweep_disallowed" in codes or "non_read_only_operation" in codes:
        return "rejected"
    if "insecure_transport" in codes or "insecure_security_level" in codes:
        return "rejected"
    if "unknown_oid" in codes or "unknown_object" in codes:
        return "unknown_object"
    return "malformed"


def collect_snmp_observation(
    request: Any,
    *,
    configured_devices: Any,
    transport: SnmpTransportProtocol | Callable[[dict[str, Any]], dict[str, Any]],
) -> dict[str, Any]:
    """Collect and map owner-authorized read-only SNMPv3 MIB observations via test transport."""
    if not isinstance(request, dict):
        return _build_rejected_result(
            status="malformed",
            errors=[_error("invalid_type", "$", "request must be an object")],
            transport_called=False,
        )

    pre_errors: list[dict[str, str]] = []
    devices_by_endpoint = _validate_configured_devices(configured_devices, pre_errors)
    _validate_request_envelope(request, pre_errors)
    _validate_protocol(request.get("protocol"), pre_errors)
    device_cfg = _check_authorization(request, devices_by_endpoint, pre_errors)
    validated_oids = _validate_requested_oids(
        request.get("requested_oids"), device_cfg, pre_errors
    )

    endpoint = request.get("endpoint") if isinstance(request.get("endpoint"), str) else None
    if pre_errors:
        return _build_rejected_result(
            status=_status_from_errors(pre_errors),
            errors=pre_errors,
            transport_called=False,
            endpoint=endpoint,
        )

    transport_request = {
        "endpoint": request["endpoint"],
        "device_id": request["device_id"],
        "protocol": {
            "name": "snmp",
            "version": 3,
            "security_level": "authPriv",
            "operation": request["protocol"]["operation"],
            "credential_ref": request["protocol"]["credential_ref"],
            "timeout_ms": request["protocol"].get("timeout_ms", 2000),
        },
        "requested_oids": validated_oids,
    }

    fetch_fn = transport.fetch if hasattr(transport, "fetch") else transport
    try:
        raw_response = fetch_fn(transport_request)
    except SnmpTimeoutError as exc:
        return _build_rejected_result(
            status="timeout",
            errors=[_error("transport_timeout", "transport", str(exc) or "SNMP transport timed out")],
            transport_called=True,
            endpoint=endpoint,
        )
    except TimeoutError as exc:
        return _build_rejected_result(
            status="timeout",
            errors=[_error("transport_timeout", "transport", str(exc) or "SNMP transport timed out")],
            transport_called=True,
            endpoint=endpoint,
        )

    if not isinstance(raw_response, dict):
        return _build_rejected_result(
            status="malformed",
            errors=[_error("invalid_type", "transport_response", "response must be an object")],
            transport_called=True,
            endpoint=endpoint,
        )

    resp_errors: list[dict[str, str]] = []
    _scan_forbidden_keys(raw_response, "transport_response", resp_errors)
    for key in raw_response:
        if key not in RESPONSE_KEYS and key.lower() not in (
            SECRET_KEYS | SWEEP_AND_SCAN_KEYS | PASSIVE_CONTROL_KEYS
        ):
            resp_errors.append(
                _error(
                    "unknown_extension",
                    f"transport_response.{key}",
                    "unknown transport response field; never silently dropped",
                )
            )

    if resp_errors:
        return _build_rejected_result(
            status=_status_from_errors(resp_errors),
            errors=resp_errors,
            transport_called=True,
            endpoint=endpoint,
        )

    resp_sec = raw_response.get("security_level")
    if resp_sec is not None and resp_sec != "authPriv":
        return _build_rejected_result(
            status="rejected",
            errors=[
                _error(
                    "insecure_security_level",
                    "transport_response.security_level",
                    "transport downgraded below SNMPv3 authPriv",
                )
            ],
            transport_called=True,
            endpoint=endpoint,
        )

    resp_status = raw_response.get("status")
    if resp_status == "timeout":
        return _build_rejected_result(
            status="timeout",
            errors=[
                _error(
                    "transport_timeout",
                    "transport_response.status",
                    str(raw_response.get("detail") or "mocked transport reported timeout"),
                )
            ],
            transport_called=True,
            endpoint=endpoint,
        )
    if resp_status == "unauthorized":
        return _build_rejected_result(
            status="unauthorized",
            errors=[
                _error(
                    raw_response.get("error_code") or "unauthorized_endpoint",
                    "transport_response.status",
                    str(raw_response.get("detail") or "endpoint rejected authorization"),
                )
            ],
            transport_called=True,
            endpoint=endpoint,
        )
    if resp_status == "unknown_object":
        return _build_rejected_result(
            status="unknown_object",
            errors=[
                _error(
                    "unknown_object",
                    "transport_response.status",
                    str(raw_response.get("detail") or "SNMP agent reported unknown object"),
                )
            ],
            transport_called=True,
            endpoint=endpoint,
        )
    if resp_status != "ok":
        return _build_rejected_result(
            status="rejected" if resp_status == "rejected" else "malformed",
            errors=[
                _error(
                    raw_response.get("error_code") or "transport_error",
                    "transport_response.status",
                    str(raw_response.get("detail") or f"unexpected transport status {resp_status!r}"),
                )
            ],
            transport_called=True,
            endpoint=endpoint,
        )

    varbinds = raw_response.get("varbinds")
    if not isinstance(varbinds, list) or not varbinds:
        return _build_rejected_result(
            status="malformed",
            errors=[
                _error(
                    "invalid_type",
                    "transport_response.varbinds",
                    "varbinds must be a non-empty list",
                )
            ],
            transport_called=True,
            endpoint=endpoint,
        )
    if len(varbinds) > MAX_BOUNDED_VARBINDS_PER_RESPONSE:
        return _build_rejected_result(
            status="rejected",
            errors=[
                _error(
                    "sweep_disallowed",
                    "transport_response.varbinds",
                    f"response exceeds bounded varbind limit ({MAX_BOUNDED_VARBINDS_PER_RESPONSE})",
                )
            ],
            transport_called=True,
            endpoint=endpoint,
        )

    raw_payload_sha256 = hashlib.sha256(
        json.dumps(raw_response, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    return _map_varbinds_to_collections(
        request=request,
        device_cfg=device_cfg,
        raw_response=raw_response,
        varbinds=varbinds,
        raw_payload_sha256=raw_payload_sha256,
    )


def _map_varbinds_to_collections(
    *,
    request: dict[str, Any],
    device_cfg: dict[str, Any] | None,
    raw_response: dict[str, Any],
    varbinds: list[Any],
    raw_payload_sha256: str,
) -> dict[str, Any]:
    errors: list[dict[str, str]] = []
    kept_raw_varbinds: list[dict[str, Any]] = []
    system_fields: dict[str, Any] = {}
    entity_fields: dict[str, list[dict[str, Any]]] = {}
    host_device_entries: list[dict[str, Any]] = []
    host_software_entries: list[dict[str, Any]] = []
    user_data_identifiers: dict[str, list[dict[str, Any]]] = {}

    hw_catalog_fields: list[dict[str, Any]] = []
    sw_catalog_fields: list[dict[str, Any]] = []
    redacted_fields: list[dict[str, str]] = []
    unverified_objects: list[dict[str, str]] = []
    forbidden_catalog_values: set[str] = {
        request["source_id"],
        request["device_id"],
        request["observation_id"],
        request["endpoint"],
    }

    for idx, entry in enumerate(varbinds):
        vpath = f"transport_response.varbinds[{idx}]"
        if not isinstance(entry, dict):
            errors.append(_error("invalid_type", vpath, "varbind must be an object"))
            continue
        for key in entry:
            if key not in VARBIND_KEYS:
                errors.append(
                    _error("unknown_extension", f"{vpath}.{key}", "unknown varbind field")
                )
        oid = entry.get("oid")
        if not isinstance(oid, str) or not oid.strip():
            errors.append(_error("missing_field", f"{vpath}.oid", "oid is required"))
            continue

        meta = classify_oid(oid)
        if meta is None:
            errors.append(
                _error(
                    "unknown_object",
                    f"{vpath}.oid",
                    f"returned OID {oid!r} is outside the approved allowlist; never stored",
                )
            )
            continue

        exception_val = entry.get("exception")
        if exception_val is not None:
            if exception_val not in SNMP_EXCEPTION_VALUES:
                errors.append(
                    _error(
                        "invalid_value",
                        f"{vpath}.exception",
                        f"unsupported SNMP exception {exception_val!r}",
                    )
                )
                continue
            unverified_objects.append(
                {
                    "oid": oid,
                    "name": meta["name"],
                    "rfc": meta["rfc"],
                    "reason": str(exception_val),
                }
            )
            continue

        if "value" not in entry:
            errors.append(_error("missing_field", f"{vpath}.value", "value is required"))
            continue

        value = entry["value"]
        kept_raw_varbinds.append(
            {
                "oid": oid,
                "name": meta["name"],
                "rfc": meta["rfc"],
                "group": meta["group"],
                "value": value,
            }
        )

        if meta["scope"] == "user_data_only":
            if isinstance(value, str):
                forbidden_catalog_values.add(value)
            user_data_identifiers.setdefault(meta["field"], []).append(
                {"oid": oid, "name": meta["name"], "value": value, "rfc": meta["rfc"]}
            )
            redacted_fields.append(
                {
                    "oid": oid,
                    "name": meta["name"],
                    "rfc": meta["rfc"],
                    "reason": "user_data_only",
                }
            )
            continue

        # Catalog-safe approved fields
        catalog_entry = {
            "oid": oid,
            "name": meta["name"],
            "rfc": meta["rfc"],
            "value": value,
        }
        if meta["catalog_target"] == "hardware_catalog":
            hw_catalog_fields.append(catalog_entry)
        elif meta["catalog_target"] == "software_catalog":
            sw_catalog_fields.append(catalog_entry)

        if meta["group"] == "system":
            system_fields[meta["field"]] = value
        elif meta["group"] == "entity":
            entity_fields.setdefault(meta["field"], []).append(
                {"oid": oid, "value": value, "rfc": meta["rfc"]}
            )
        elif meta["group"] == "host_device":
            host_device_entries.append({"oid": oid, "value": value, "rfc": meta["rfc"]})
        elif meta["group"] == "host_software":
            host_software_entries.append({"oid": oid, "value": value, "rfc": meta["rfc"]})

    if errors:
        return _build_rejected_result(
            status=_status_from_errors(errors),
            errors=errors,
            transport_called=True,
            endpoint=request["endpoint"],
        )

    if not kept_raw_varbinds and unverified_objects:
        return _build_rejected_result(
            status="unknown_object",
            errors=[
                _error(
                    "unknown_object",
                    "transport_response.varbinds",
                    "all requested MIB objects returned SNMP exception values",
                )
            ],
            transport_called=True,
            endpoint=request["endpoint"],
        )

    reasons: list[str] = []
    if unverified_objects:
        reasons.append("unknown_object_partial")
    if not system_fields:
        reasons.append("missing_system_fields")
    if not entity_fields and not host_device_entries:
        reasons.append("missing_entity_fields")

    quality_state = "partial" if reasons else "observed"
    status = "partial" if reasons else "complete"

    source_record_id = f"snmpv3-{request['device_id']}-{request['observation_id']}"
    observation = {
        "source_id": request["source_id"],
        "source_record_id": source_record_id,
        "device_id": request["device_id"],
        "observation_id": request["observation_id"],
        "observed_at": request["observed_at"],
        "ingested_at": request["ingested_at"],
        "schema_version": SCHEMA_VERSION,
        "collector_version": COLLECTOR_VERSION,
        "raw_value": {
            "endpoint": request["endpoint"],
            "authorization_id": device_cfg.get("authorization_id") if device_cfg else None,
            "protocol": {
                "name": "snmp",
                "version": 3,
                "security_level": "authPriv",
                "operation": request["protocol"]["operation"],
                "credential_ref": request["protocol"]["credential_ref"],
            },
            "varbinds": kept_raw_varbinds,
            "unverified_objects": unverified_objects,
        },
        "normalized_value": {
            "passive_only": True,
            "compute_opt_in_granted": False,
            "read_only": True,
            "transport_mode": "mocked_test_transport",
            "system": system_fields,
            "entity": entity_fields,
            "host_device": host_device_entries,
            "host_software": host_software_entries,
            "unit_identifiers": user_data_identifiers,
            "unverified_objects": unverified_objects,
        },
        "catalog_id": None,
        "match_confidence": None,
        "quality": {
            "state": quality_state,
            "reasons": reasons,
        },
    }

    catalog_projection = {
        "hardware_catalog": {
            "admissible": bool(hw_catalog_fields),
            "fields": hw_catalog_fields,
        },
        "software_catalog": {
            "admissible": bool(sw_catalog_fields),
            "fields": sw_catalog_fields,
        },
        "redacted": redacted_fields,
    }

    _assert_no_unit_identifiers(catalog_projection, forbidden_catalog_values)

    raw_lineage = {
        "source_record_id": source_record_id,
        "raw_payload_sha256": raw_payload_sha256,
        "varbind_count": len(varbinds),
        "kept_varbind_count": len(kept_raw_varbinds),
        "unverified_count": len(unverified_objects),
        "engine_boots": raw_response.get("engine_boots"),
        "engine_time": raw_response.get("engine_time"),
    }

    return {
        "valid": True,
        "status": status,
        "contract": CONTRACT_ID,
        "schema_version": SCHEMA_VERSION,
        "collector_version": COLLECTOR_VERSION,
        "transport_called": True,
        "endpoint": request["endpoint"],
        "errors": [],
        "observation": observation,
        "catalog_projection": catalog_projection,
        "raw_lineage": raw_lineage,
        "redacted_fields": redacted_fields,
        "unverified_objects": unverified_objects,
    }
