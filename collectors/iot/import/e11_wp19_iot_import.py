"""Import opt-in inventory from an existing approved IoT controller export (Python 3.12+ stdlib only).

Implements UAD-E11-WP19-T01 (#842):
- Consumes only signed, bounded, owner-approved IoT controller exports with zero
  network I/O, zero subprocess calls, zero beacon tracking, and zero
  unsolicited discovery.
- Enforces independent sourcing between controller capability and device
  firmware (never derives firmware from controller capability or hardware SKU).
- Rejects raw private addresses (RFC 1918 IPv4, RFC 4193 IPv6 ULA, link-local,
  CGNAT, loopback, MAC/EUI-48/EUI-64, BLE addresses) fail-closed without storing
  or echoing them.
- Enforces consent boundaries: export-level consent withdrawal fails closed with
  zero records; per-device consent withdrawal inside a fleet export excludes
  the withdrawn device with zero observation/catalog emission while preserving
  auditability for consented devices.
- Handles duplicate SKUs across distinct physical units cleanly: retains
  separate ``user_data`` observations per physical unit and projects a single
  unit-free ``hardware_catalog`` record (or marks ``conflicting`` when specs
  disagree).
- Keeps unknown firmware explicit (``null`` version, ``status="unknown"``,
  explicit ``unverified_fields``) without coercion and separates ``user_data``,
  ``hardware_catalog``, and ``software_catalog``.
"""
from __future__ import annotations

from collections.abc import Mapping
import copy
from datetime import datetime
import hashlib
import hmac
import ipaddress
import json
import re
from typing import Any
import uuid

CONTRACT_ID = "uad.e11.iot.import"
WORK_ITEM_ID = "UAD-E11-WP19-T01"
EXPORT_SCHEMA_VERSION = "1.0.0"
COLLECTOR_VERSION = "iot-controller-import-1.0.0"
PINNED_PLATFORM_MATRIX_STATUS = "not-yet-verified"

DEFAULT_SOURCE_ID = "e1119000-0000-4000-8000-000000000019"
DEFAULT_ALLOWED_SOURCE_IDS = frozenset({DEFAULT_SOURCE_ID})
DEFAULT_ALLOWED_CONTROLLER_IDS = frozenset(
    {
        "approved-iot-controller-v1",
        "synthetic-iot-controller-v1",
    }
)

ALLOWED_EXPORT_MODES = frozenset({"approved_controller_export"})
DISALLOWED_EXPORT_MODES = frozenset(
    {
        "beacon_scan",
        "ble_advertisement_sniff",
        "mdns_sweep",
        "ssdp_probe",
        "unsolicited_discovery",
        "active_poll",
        "arp_scan",
    }
)

ALLOWED_PROTOCOLS = frozenset({"matter", "zigbee", "thread", "lwm2m", "coap", "mqtt-opt-in"})
ALLOWED_CONSENT_STATUSES = frozenset({"active", "withdrawn", "expired", "pending"})
ALLOWED_FIRMWARE_STATUSES = frozenset({"observed", "unknown", "unverified"})

#: Pinned standards & architecture references (checked 2026-12-07 UTC).
PINNED_REFERENCES: dict[str, str] = {
    "rfc1918": "https://www.rfc-editor.org/rfc/rfc1918",
    "rfc3927": "https://www.rfc-editor.org/rfc/rfc3927",
    "rfc4193": "https://www.rfc-editor.org/rfc/rfc4193",
    "rfc6598": "https://www.rfc-editor.org/rfc/rfc6598",
    "rfc7252": "https://www.rfc-editor.org/rfc/rfc7252",
    "rfc8520": "https://www.rfc-editor.org/rfc/rfc8520",
}

#: Keys representing beacon tracking or unsolicited network/RF discovery.
BEACON_UNSOLICITED_KEYS = frozenset(
    {
        "beacon",
        "beacons",
        "beacon_id",
        "beacon_payload",
        "beacon_tracking",
        "ibeacon",
        "eddystone",
        "ble_scan",
        "ble_advertisement",
        "ble_advertisements",
        "rf_scan",
        "wifi_probe",
        "probe_request",
        "mdns_sweep",
        "ssdp_discovery",
        "upnp_probe",
        "arp_scan",
        "subnet_scan",
        "unsolicited_discovery",
        "promiscuous_capture",
        "neighbor_sweep",
        "scan_ranges",
        "target_ranges",
    }
)

#: Keys representing compute participation or active device control (forbidden in passive discovery).
PASSIVE_VIOLATION_KEYS = frozenset(
    {
        "start_compute",
        "attach_project",
        "workload",
        "benchmark",
        "device_control",
        "firmware_flash",
        "ota_push",
        "reboot_device",
        "set_state",
        "command_dispatch",
        "actuator_write",
    }
)

#: Credential-bearing keys refused fail-closed and never stored or echoed.
SECRET_KEYS = frozenset(
    {
        "api_key",
        "auth_token",
        "access_token",
        "refresh_token",
        "password",
        "passwd",
        "passphrase",
        "private_key",
        "secret",
        "client_secret",
        "credentials",
        "psk",
        "wifi_password",
        "zigbee_network_key",
        "matter_fabric_key",
        "tls_private_key",
        "pairing_pin",
    }
)

#: Keys that carry raw private or link-layer addresses (forbidden fail-closed).
RAW_ADDRESS_KEYS = frozenset(
    {
        "private_ip",
        "ip_address",
        "lan_ip",
        "local_ip",
        "endpoint_ip",
        "ipv4",
        "ipv6",
        "mac",
        "mac_address",
        "mac_addresses",
        "bssid",
        "ble_address",
        "bd_addr",
        "eui48",
        "eui64",
        "ieee_address",
        "hwaddr",
        "link_local_address",
        "ula_address",
    }
)

#: Unit-identifying keys kept strictly out of shared catalog projections.
UNIT_ONLY_KEYS = frozenset(
    {
        "device_id",
        "observation_id",
        "tenant_id",
        "controller_unit_ref",
        "serial_number",
        "serial",
    }
)

EXPORT_TOP_LEVEL_KEYS = frozenset(
    {
        "schema_version",
        "source_id",
        "controller_id",
        "tenant_id",
        "export_mode",
        "exported_at",
        "ingested_at",
        "signature",
        "consent",
        "controller_capability",
        "devices",
    }
)

CONSENT_KEYS = frozenset(
    {
        "status",
        "opt_in",
        "consent_version",
        "updated_at",
        "compute_opt_in",
        "policy_version",
        "revoked_at",
    }
)

CONTROLLER_CAPABILITY_KEYS = frozenset(
    {
        "source_id",
        "source_record_id",
        "controller_family",
        "controller_version",
        "observed_at",
        "supported_protocols",
        "export_surface",
        "verified",
        "derived_from_device_firmware",
    }
)

DEVICE_KEYS = frozenset(
    {
        "device_id",
        "observation_id",
        "source_record_id",
        "observed_at",
        "protocol",
        "controller_unit_ref",
        "serial_number",
        "consent",
        "hardware",
        "firmware",
    }
)

HARDWARE_KEYS = frozenset(
    {
        "manufacturer",
        "model",
        "sku",
        "hardware_revision",
        "device_category",
    }
)

FIRMWARE_KEYS = frozenset(
    {
        "source_id",
        "source_record_id",
        "version",
        "status",
        "observed_at",
        "build_id",
        "derived_from_controller",
    }
)

_UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
_IPV4_RE = re.compile(r"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9.])")
_IPV6_RE = re.compile(r"(?<![0-9a-fA-F:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![0-9a-fA-F:])")
_MAC_EUI_RE = re.compile(
    r"(?<![0-9a-fA-F:])(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){0,2}(?![0-9a-fA-F:])"
)
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")


def _error(code: str, path: str, detail: str | None = None) -> dict[str, Any]:
    entry: dict[str, Any] = {"code": code, "path": path}
    if detail:
        entry["detail"] = detail
    return entry


def _is_valid_uuid(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    lowered = value.strip().lower()
    if not _UUID_RE.fullmatch(lowered):
        return False
    try:
        uuid.UUID(lowered)
    except ValueError:
        return False
    return True


def _parse_utc(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    candidate = value.strip()
    if candidate.endswith("Z"):
        candidate = candidate[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    if parsed.utcoffset().total_seconds() != 0:
        return None
    return parsed


def _canonical_sha256(payload: Any) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def sign_export(export: dict[str, Any], key: bytes) -> str:
    """Compute HMAC-SHA256 hex digest over canonical export (signature excluded)."""
    payload = {k: v for k, v in export.items() if k != "signature"}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(key, canonical, hashlib.sha256).hexdigest()


def _verify_signature(export: dict[str, Any], key: bytes) -> bool:
    signature = export.get("signature")
    if not isinstance(signature, str) or not signature.strip():
        return False
    try:
        expected = sign_export(export, key)
    except (TypeError, ValueError):
        return False
    return hmac.compare_digest(expected, signature)


def _contains_raw_private_address(text: str) -> bool:
    """Detect raw private/link-local/loopback/CGNAT IPv4, private/link-local IPv6, or MAC/EUI literals."""
    if _MAC_EUI_RE.search(text):
        return True

    for match in _IPV4_RE.finditer(text):
        token = match.group(0)
        try:
            addr = ipaddress.ip_address(token)
        except ValueError:
            continue
        if isinstance(addr, ipaddress.IPv4Address):
            if (
                addr.is_private
                or addr.is_link_local
                or addr.is_loopback
                or addr.is_reserved
                or addr.is_multicast
                or addr.is_unspecified
                or addr in _CGNAT_NET
            ):
                return True

    # Inspect regex-matched IPv6 candidates (skipping URLs).
    for match in _IPV6_RE.finditer(text):
        candidate = match.group(0)
        try:
            addr6 = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if isinstance(addr6, ipaddress.IPv6Address):
            if (
                addr6.is_private
                or addr6.is_link_local
                or addr6.is_loopback
                or addr6.is_site_local
                or addr6.is_multicast
                or addr6.is_unspecified
            ):
                return True
    return False


def _scan_forbidden_structure(
    value: Any,
    path: str,
    errors: list[dict[str, Any]],
) -> None:
    """Recursively reject beacon/unsolicited discovery, secrets, passive violations, and raw private addresses."""
    if isinstance(value, Mapping):
        for raw_key, child in value.items():
            key = str(raw_key)
            lower_key = key.lower()
            child_path = f"{path}.{key}"
            if lower_key in BEACON_UNSOLICITED_KEYS:
                errors.append(
                    _error(
                        "beacon_or_unsolicited_discovery_disallowed",
                        child_path,
                        "beacon tracking and unsolicited discovery are prohibited",
                    )
                )
            elif lower_key in SECRET_KEYS:
                errors.append(
                    _error(
                        "secret_present",
                        child_path,
                        "credential or key material is refused and never stored or echoed",
                    )
                )
            elif lower_key in PASSIVE_VIOLATION_KEYS:
                errors.append(
                    _error(
                        "passive_discovery_violation",
                        child_path,
                        "compute participation or active device control requires separate opt-in",
                    )
                )
            elif lower_key in RAW_ADDRESS_KEYS:
                errors.append(
                    _error(
                        "raw_private_address_disallowed",
                        child_path,
                        "raw private or link-layer addresses are prohibited and never stored",
                    )
                )
                continue
            elif lower_key == "compute_opt_in" and child is not False:
                errors.append(
                    _error(
                        "passive_discovery_violation",
                        child_path,
                        "passive discovery requires compute_opt_in to remain false",
                    )
                )
            _scan_forbidden_structure(child, child_path, errors)
    elif isinstance(value, list):
        for idx, child in enumerate(value):
            _scan_forbidden_structure(child, f"{path}[{idx}]", errors)
    elif isinstance(value, str):
        leaf_key = path.rsplit(".", 1)[-1].lower()
        skip_ipv4_literal = leaf_key in {
            "signature",
            "schema_version",
            "version",
            "controller_version",
            "build_id",
            "policy_version",
        }
        if path != "$.signature" and (
            _MAC_EUI_RE.search(value)
            or (not skip_ipv4_literal and _contains_raw_private_address(value))
        ):
            errors.append(
                _error(
                    "raw_private_address_disallowed",
                    path,
                    "raw private IP or MAC/EUI address literal detected; redacted and rejected",
                )
            )


def _validate_consent_block(
    consent: Any,
    path: str,
    errors: list[dict[str, Any]],
) -> dict[str, Any]:
    """Validate consent object structure and return normalized consent summary."""
    if not isinstance(consent, Mapping):
        errors.append(_error("invalid_type", path, "consent must be an object"))
        return {"valid": False, "active": False, "withdrawn": False, "status": None}

    for key in consent:
        if key not in CONSENT_KEYS:
            errors.append(_error("unknown_extension", f"{path}.{key}", "unknown consent field"))

    status = consent.get("status")
    if status not in ALLOWED_CONSENT_STATUSES:
        errors.append(
            _error(
                "invalid_value",
                f"{path}.status",
                f"consent.status must be one of {sorted(ALLOWED_CONSENT_STATUSES)}",
            )
        )

    opt_in = consent.get("opt_in")
    if not isinstance(opt_in, bool):
        errors.append(_error("invalid_type", f"{path}.opt_in", "consent.opt_in must be a boolean"))

    consent_version = consent.get("consent_version")
    if not isinstance(consent_version, int) or isinstance(consent_version, bool) or consent_version < 1:
        errors.append(
            _error(
                "invalid_value",
                f"{path}.consent_version",
                "consent.consent_version must be an integer >= 1",
            )
        )

    updated_at = consent.get("updated_at")
    if updated_at is None:
        errors.append(_error("missing_field", f"{path}.updated_at", "consent.updated_at is required"))
    elif _parse_utc(updated_at) is None:
        errors.append(
            _error("invalid_timestamp", f"{path}.updated_at", "consent.updated_at must be ISO-8601 UTC")
        )

    compute_opt_in = consent.get("compute_opt_in")
    if compute_opt_in is not False:
        errors.append(
            _error(
                "passive_discovery_violation",
                f"{path}.compute_opt_in",
                "compute_opt_in must be explicitly false for passive discovery",
            )
        )

    revoked_at = consent.get("revoked_at")
    if revoked_at is not None and _parse_utc(revoked_at) is None:
        errors.append(
            _error("invalid_timestamp", f"{path}.revoked_at", "consent.revoked_at must be ISO-8601 UTC")
        )

    withdrawn = status == "withdrawn" or revoked_at is not None or opt_in is False
    active = status == "active" and opt_in is True and revoked_at is None
    return {
        "valid": True,
        "active": active,
        "withdrawn": withdrawn,
        "status": status,
        "opt_in": opt_in,
        "consent_version": consent_version,
        "updated_at": updated_at,
        "policy_version": consent.get("policy_version"),
    }


def _validate_controller_capability(
    cap: Any,
    ingested_dt: datetime | None,
    errors: list[dict[str, Any]],
) -> dict[str, Any] | None:
    path = "controller_capability"
    if not isinstance(cap, Mapping):
        errors.append(_error("invalid_type", path, "controller_capability must be an object"))
        return None

    for key in cap:
        if key not in CONTROLLER_CAPABILITY_KEYS:
            errors.append(
                _error("unknown_extension", f"{path}.{key}", "unknown controller_capability field")
            )

    if cap.get("derived_from_device_firmware") is True:
        errors.append(
            _error(
                "firmware_capability_conflated",
                f"{path}.derived_from_device_firmware",
                "controller capability must be independently sourced from device firmware",
            )
        )

    cap_source_id = cap.get("source_id")
    if not _is_valid_uuid(cap_source_id):
        errors.append(
            _error(
                "invalid_uuid",
                f"{path}.source_id",
                "controller_capability.source_id must be a valid UUID",
            )
        )

    cap_record_id = cap.get("source_record_id")
    if not isinstance(cap_record_id, str) or not cap_record_id.strip():
        errors.append(
            _error(
                "missing_field",
                f"{path}.source_record_id",
                "controller_capability.source_record_id is required",
            )
        )

    family = cap.get("controller_family")
    if not isinstance(family, str) or not family.strip():
        errors.append(
            _error(
                "missing_field",
                f"{path}.controller_family",
                "controller_capability.controller_family is required",
            )
        )

    version = cap.get("controller_version")
    if not isinstance(version, str) or not version.strip():
        errors.append(
            _error(
                "missing_field",
                f"{path}.controller_version",
                "controller_capability.controller_version is required",
            )
        )

    cap_observed_at = cap.get("observed_at")
    cap_obs_dt = _parse_utc(cap_observed_at)
    if cap_observed_at is None:
        errors.append(
            _error(
                "missing_field",
                f"{path}.observed_at",
                "controller_capability.observed_at is required",
            )
        )
    elif cap_obs_dt is None:
        errors.append(
            _error(
                "invalid_timestamp",
                f"{path}.observed_at",
                "controller_capability.observed_at must be ISO-8601 UTC",
            )
        )
    elif ingested_dt is not None and cap_obs_dt > ingested_dt:
        errors.append(
            _error(
                "timestamp_skew",
                f"{path}.observed_at",
                "controller_capability.observed_at must not exceed ingested_at",
            )
        )

    protocols = cap.get("supported_protocols")
    if not isinstance(protocols, list) or not protocols:
        errors.append(
            _error(
                "invalid_type",
                f"{path}.supported_protocols",
                "supported_protocols must be a non-empty list",
            )
        )
        normalized_protocols: list[str] = []
    else:
        normalized_protocols = []
        for idx, proto in enumerate(protocols):
            if not isinstance(proto, str) or proto not in ALLOWED_PROTOCOLS:
                errors.append(
                    _error(
                        "invalid_value",
                        f"{path}.supported_protocols[{idx}]",
                        f"unsupported protocol {proto!r}",
                    )
                )
            else:
                normalized_protocols.append(proto)

    if cap.get("export_surface") != "read_only_opt_in_inventory":
        errors.append(
            _error(
                "invalid_value",
                f"{path}.export_surface",
                "export_surface must be 'read_only_opt_in_inventory'",
            )
        )

    verified = cap.get("verified")
    if not isinstance(verified, bool):
        errors.append(
            _error("invalid_type", f"{path}.verified", "controller_capability.verified must be boolean")
        )

    return {
        "source_id": cap_source_id,
        "source_record_id": cap_record_id,
        "controller_family": family,
        "controller_version": version,
        "observed_at": cap_observed_at,
        "supported_protocols": sorted(set(normalized_protocols)),
        "export_surface": cap.get("export_surface"),
        "verified": bool(verified) if isinstance(verified, bool) else False,
    }


def _non_empty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _project_empty_catalog() -> dict[str, list[dict[str, Any]]]:
    return {"hardware_catalog": [], "software_catalog": []}


def import_iot_inventory(
    export: Any,
    *,
    allowed_source_ids: set[str] | frozenset[str] | None = None,
    allowed_controller_ids: set[str] | frozenset[str] | None = None,
    signature_key: bytes,
) -> dict[str, Any]:
    """Import an owner-approved IoT controller inventory export offline.

    ``signature_key`` is verified in-memory only and is never stored, logged, or
    echoed in the returned dictionary.
    """
    source_allowlist = (
        DEFAULT_ALLOWED_SOURCE_IDS if allowed_source_ids is None else frozenset(allowed_source_ids)
    )
    controller_allowlist = (
        DEFAULT_ALLOWED_CONTROLLER_IDS
        if allowed_controller_ids is None
        else frozenset(allowed_controller_ids)
    )

    if not isinstance(export, dict):
        return {
            "valid": False,
            "status": "rejected",
            "contract": CONTRACT_ID,
            "work_item": WORK_ITEM_ID,
            "platform_matrix_status": PINNED_PLATFORM_MATRIX_STATUS,
            "passive_discovery_only": True,
            "compute_opt_in_granted": False,
            "source_id": None,
            "controller_id": None,
            "exported_at": None,
            "ingested_at": None,
            "raw_payload_sha256": None,
            "errors": [_error("invalid_type", "$", "export must be an object")],
            "excluded_devices": [],
            "observations": [],
            "catalog_projection": _project_empty_catalog(),
            "unverified_fields": [],
        }

    errors: list[dict[str, Any]] = []

    # Scan for forbidden keys/literals before doing anything else.
    _scan_forbidden_structure(export, "$", errors)

    for key in export:
        if key not in EXPORT_TOP_LEVEL_KEYS:
            errors.append(
                _error("unknown_extension", key, "unknown export field; never silently dropped")
            )

    if export.get("schema_version") != EXPORT_SCHEMA_VERSION:
        errors.append(
            _error(
                "unsupported_schema_version",
                "schema_version",
                f"expected {EXPORT_SCHEMA_VERSION!r}, got {export.get('schema_version')!r}",
            )
        )

    source_id = export.get("source_id")
    if not _non_empty_str(source_id):
        errors.append(_error("missing_field", "source_id", "source_id is required"))
    elif not _is_valid_uuid(source_id):
        errors.append(_error("invalid_uuid", "source_id", "source_id must be a valid UUID"))
    elif source_id not in source_allowlist:
        errors.append(
            _error(
                "out_of_allowlist_source",
                "source_id",
                f"{source_id!r} is outside the bounded allowlist",
            )
        )

    controller_id = export.get("controller_id")
    if not _non_empty_str(controller_id):
        errors.append(_error("missing_field", "controller_id", "controller_id is required"))
    elif controller_id not in controller_allowlist:
        errors.append(
            _error(
                "out_of_allowlist_controller",
                "controller_id",
                f"{controller_id!r} is not an approved IoT controller export source",
            )
        )

    tenant_id = export.get("tenant_id")
    if not _is_valid_uuid(tenant_id):
        errors.append(_error("invalid_uuid", "tenant_id", "tenant_id must be a valid UUID"))

    export_mode = export.get("export_mode")
    if export_mode in DISALLOWED_EXPORT_MODES:
        errors.append(
            _error(
                "unsolicited_discovery_disallowed",
                "export_mode",
                f"export_mode {export_mode!r} violates approved opt-in export boundary",
            )
        )
    elif export_mode not in ALLOWED_EXPORT_MODES:
        errors.append(
            _error(
                "invalid_value",
                "export_mode",
                f"export_mode must be one of {sorted(ALLOWED_EXPORT_MODES)}",
            )
        )

    exported_at = export.get("exported_at")
    exported_dt = _parse_utc(exported_at)
    if exported_at is None:
        errors.append(_error("missing_field", "exported_at", "exported_at is required"))
    elif exported_dt is None:
        errors.append(
            _error("invalid_timestamp", "exported_at", "exported_at must be ISO-8601 UTC")
        )

    ingested_at = export.get("ingested_at")
    ingested_dt = _parse_utc(ingested_at)
    if ingested_at is None:
        errors.append(_error("missing_field", "ingested_at", "ingested_at is required"))
    elif ingested_dt is None:
        errors.append(
            _error("invalid_timestamp", "ingested_at", "ingested_at must be ISO-8601 UTC")
        )
    elif exported_dt is not None and ingested_dt < exported_dt:
        errors.append(
            _error(
                "timestamp_skew",
                "ingested_at",
                "ingested_at must not be earlier than exported_at",
            )
        )

    if not _verify_signature(export, signature_key):
        errors.append(
            _error(
                "invalid_signature",
                "signature",
                "export signature does not verify; import fails closed",
            )
        )

    export_consent = _validate_consent_block(export.get("consent"), "consent", errors)
    cap_info = _validate_controller_capability(
        export.get("controller_capability"), ingested_dt, errors
    )

    # Check if export-level consent is withdrawn or inactive before admitting devices.
    export_consent_denied = export_consent["valid"] and not export_consent["active"]
    if export_consent_denied:
        code = "consent_withdrawn" if export_consent["withdrawn"] else "consent_not_granted"
        errors.append(
            _error(
                code,
                "consent",
                "export-level opt-in consent is not active; zero devices admitted",
            )
        )

    devices = export.get("devices")
    if not isinstance(devices, list) or not devices:
        errors.append(_error("invalid_type", "devices", "devices must be a non-empty list"))

    # If any pre-device or structural/consent/security error exists, fail closed with zero output.
    if errors:
        status = "denied" if export_consent_denied else "rejected"
        return {
            "valid": False,
            "status": status,
            "contract": CONTRACT_ID,
            "work_item": WORK_ITEM_ID,
            "platform_matrix_status": PINNED_PLATFORM_MATRIX_STATUS,
            "passive_discovery_only": True,
            "compute_opt_in_granted": False,
            "source_id": source_id if isinstance(source_id, str) else None,
            "controller_id": controller_id if isinstance(controller_id, str) else None,
            "exported_at": exported_at if isinstance(exported_at, str) else None,
            "ingested_at": ingested_at if isinstance(ingested_at, str) else None,
            "raw_payload_sha256": None,
            "errors": errors,
            "excluded_devices": [],
            "observations": [],
            "catalog_projection": _project_empty_catalog(),
            "unverified_fields": [],
        }

    assert cap_info is not None
    assert ingested_dt is not None
    assert isinstance(devices, list)

    seen_device_ids: set[str] = set()
    seen_observation_ids: set[str] = set()
    excluded_devices: list[dict[str, Any]] = []
    candidate_records: list[dict[str, Any]] = []

    for idx, device in enumerate(devices):
        dev_path = f"devices[{idx}]"
        if not isinstance(device, Mapping):
            errors.append(_error("invalid_type", dev_path, "device must be an object"))
            continue

        for key in device:
            if key not in DEVICE_KEYS:
                errors.append(
                    _error("unknown_extension", f"{dev_path}.{key}", "unknown device field")
                )

        device_id = device.get("device_id")
        if not _is_valid_uuid(device_id):
            errors.append(_error("invalid_uuid", f"{dev_path}.device_id", "must be a valid UUID"))
        elif device_id in seen_device_ids:
            errors.append(
                _error(
                    "duplicate_device_id",
                    f"{dev_path}.device_id",
                    "duplicate device_id in the same fleet export",
                )
            )
        else:
            seen_device_ids.add(device_id)

        observation_id = device.get("observation_id")
        if not _is_valid_uuid(observation_id):
            errors.append(
                _error("invalid_uuid", f"{dev_path}.observation_id", "must be a valid UUID")
            )
        elif observation_id in seen_observation_ids:
            errors.append(
                _error(
                    "duplicate_observation_id",
                    f"{dev_path}.observation_id",
                    "duplicate observation_id in the same fleet export",
                )
            )
        else:
            seen_observation_ids.add(observation_id)

        dev_record_id = device.get("source_record_id")
        if not _non_empty_str(dev_record_id) or len(dev_record_id) > 256:
            errors.append(
                _error(
                    "invalid_value",
                    f"{dev_path}.source_record_id",
                    "source_record_id must be a non-empty string <= 256 chars",
                )
            )

        dev_observed_at = device.get("observed_at")
        dev_obs_dt = _parse_utc(dev_observed_at)
        if dev_observed_at is None:
            errors.append(
                _error("missing_field", f"{dev_path}.observed_at", "device observed_at is required")
            )
        elif dev_obs_dt is None:
            errors.append(
                _error(
                    "invalid_timestamp",
                    f"{dev_path}.observed_at",
                    "device observed_at must be ISO-8601 UTC",
                )
            )
        elif dev_obs_dt > ingested_dt:
            errors.append(
                _error(
                    "timestamp_skew",
                    f"{dev_path}.observed_at",
                    "device observed_at must not exceed ingested_at",
                )
            )

        dev_consent = _validate_consent_block(device.get("consent"), f"{dev_path}.consent", errors)

        # If device consent is withdrawn / not active, exclude device from emission and catalog.
        if dev_consent["valid"] and not dev_consent["active"]:
            if isinstance(device_id, str) and _is_valid_uuid(device_id):
                excluded_devices.append(
                    {
                        "device_id": device_id,
                        "reason": "consent_withdrawn"
                        if dev_consent["withdrawn"]
                        else "consent_not_granted",
                        "consent_status": dev_consent["status"],
                        "payload_retained": False,
                        "catalog_projected": False,
                    }
                )
            continue

        # Validate protocol alignment with controller capability.
        protocol = device.get("protocol")
        if protocol is not None:
            if not isinstance(protocol, str) or protocol not in ALLOWED_PROTOCOLS:
                errors.append(
                    _error(
                        "invalid_value",
                        f"{dev_path}.protocol",
                        f"unsupported IoT protocol {protocol!r}",
                    )
                )
            elif protocol not in cap_info["supported_protocols"]:
                errors.append(
                    _error(
                        "capability_protocol_mismatch",
                        f"{dev_path}.protocol",
                        f"protocol {protocol!r} is not listed in controller_capability.supported_protocols",
                    )
                )

        # Validate hardware block.
        hw = device.get("hardware")
        if not isinstance(hw, Mapping):
            errors.append(_error("invalid_type", f"{dev_path}.hardware", "hardware must be an object"))
        else:
            for key in hw:
                if key not in HARDWARE_KEYS:
                    errors.append(
                        _error("unknown_extension", f"{dev_path}.hardware.{key}", "unknown hardware field")
                    )
            for req_key in ("manufacturer", "model", "sku", "device_category"):
                if not _non_empty_str(hw.get(req_key)):
                    errors.append(
                        _error(
                            "missing_field",
                            f"{dev_path}.hardware.{req_key}",
                            f"hardware.{req_key} is required",
                        )
                    )
            hw_rev = hw.get("hardware_revision")
            if hw_rev is not None and not _non_empty_str(hw_rev):
                errors.append(
                    _error(
                        "invalid_value",
                        f"{dev_path}.hardware.hardware_revision",
                        "hardware_revision must be non-empty string or null",
                    )
                )

        # Validate firmware block (strictly independent from controller capability).
        fw = device.get("firmware")
        if not isinstance(fw, Mapping):
            errors.append(_error("invalid_type", f"{dev_path}.firmware", "firmware must be an object"))
        else:
            for key in fw:
                if key not in FIRMWARE_KEYS:
                    errors.append(
                        _error("unknown_extension", f"{dev_path}.firmware.{key}", "unknown firmware field")
                    )

            if fw.get("derived_from_controller") is True:
                errors.append(
                    _error(
                        "firmware_capability_conflated",
                        f"{dev_path}.firmware.derived_from_controller",
                        "firmware must be sourced independently from controller capability",
                    )
                )

            fw_status = fw.get("status")
            if fw_status not in ALLOWED_FIRMWARE_STATUSES:
                errors.append(
                    _error(
                        "invalid_value",
                        f"{dev_path}.firmware.status",
                        f"firmware.status must be one of {sorted(ALLOWED_FIRMWARE_STATUSES)}",
                    )
                )

            fw_source_id = fw.get("source_id")
            fw_record_id = fw.get("source_record_id")
            fw_version = fw.get("version")
            fw_obs_at = fw.get("observed_at")

            if fw_source_id is not None:
                if not _is_valid_uuid(fw_source_id):
                    errors.append(
                        _error("invalid_uuid", f"{dev_path}.firmware.source_id", "must be a valid UUID")
                    )
                elif fw_source_id == cap_info["source_id"]:
                    errors.append(
                        _error(
                            "firmware_capability_conflated",
                            f"{dev_path}.firmware.source_id",
                            "firmware.source_id must differ from controller_capability.source_id",
                        )
                    )

            if fw_record_id is not None:
                if not _non_empty_str(fw_record_id):
                    errors.append(
                        _error(
                            "invalid_value",
                            f"{dev_path}.firmware.source_record_id",
                            "firmware.source_record_id must be a non-empty string or null",
                        )
                    )
                elif fw_record_id == cap_info["source_record_id"]:
                    errors.append(
                        _error(
                            "firmware_capability_conflated",
                            f"{dev_path}.firmware.source_record_id",
                            "firmware.source_record_id must differ from controller_capability.source_record_id",
                        )
                    )

            if fw_obs_at is not None:
                fw_obs_dt = _parse_utc(fw_obs_at)
                if fw_obs_dt is None:
                    errors.append(
                        _error(
                            "invalid_timestamp",
                            f"{dev_path}.firmware.observed_at",
                            "firmware.observed_at must be ISO-8601 UTC",
                        )
                    )
                elif fw_obs_dt > ingested_dt:
                    errors.append(
                        _error(
                            "timestamp_skew",
                            f"{dev_path}.firmware.observed_at",
                            "firmware.observed_at must not exceed ingested_at",
                        )
                    )

            if fw_status == "observed":
                if not _non_empty_str(fw_version):
                    errors.append(
                        _error(
                            "missing_field",
                            f"{dev_path}.firmware.version",
                            "observed firmware requires non-empty version",
                        )
                    )
                if fw_source_id is None or fw_record_id is None:
                    errors.append(
                        _error(
                            "missing_independent_firmware_source",
                            f"{dev_path}.firmware",
                            "observed firmware must cite independent source_id and source_record_id",
                        )
                    )
            elif fw_status in ("unknown", "unverified"):
                if fw_version is not None:
                    errors.append(
                        _error(
                            "explicit_unknown_requires_null",
                            f"{dev_path}.firmware.version",
                            "unknown/unverified firmware must keep version as null (never coerced)",
                        )
                    )

        candidate_records.append(dict(device))

    if not errors and not candidate_records and excluded_devices:
        errors.append(
            _error(
                "consent_withdrawn",
                "devices",
                "all devices in export have withdrawn or inactive consent; zero records admitted",
            )
        )

    if errors:
        all_withdrawn = bool(excluded_devices) and not candidate_records
        return {
            "valid": False,
            "status": "denied" if all_withdrawn else "rejected",
            "contract": CONTRACT_ID,
            "work_item": WORK_ITEM_ID,
            "platform_matrix_status": PINNED_PLATFORM_MATRIX_STATUS,
            "passive_discovery_only": True,
            "compute_opt_in_granted": False,
            "source_id": source_id,
            "controller_id": controller_id,
            "exported_at": exported_at,
            "ingested_at": ingested_at,
            "raw_payload_sha256": None,
            "errors": errors,
            "excluded_devices": excluded_devices,
            "observations": [],
            "catalog_projection": _project_empty_catalog(),
            "unverified_fields": [],
        }

    # Build raw payload SHA-256 over canonical export excluding signature.
    raw_payload_sha256 = _canonical_sha256(
        {k: v for k, v in export.items() if k != "signature"}
    )

    # First pass over consented devices: detect duplicate SKU metadata consistency.
    sku_signatures: dict[str, dict[str, Any]] = {}
    conflicting_skus: set[str] = set()
    sku_unit_counts: dict[str, int] = {}

    for dev in candidate_records:
        hw = dev["hardware"]
        sku = hw["sku"].strip()
        spec = {
            "manufacturer": hw["manufacturer"].strip(),
            "model": hw["model"].strip(),
            "hardware_revision": hw.get("hardware_revision"),
            "device_category": hw["device_category"].strip(),
        }
        sku_unit_counts[sku] = sku_unit_counts.get(sku, 0) + 1
        existing = sku_signatures.get(sku)
        if existing is None:
            sku_signatures[sku] = spec
        elif existing != spec:
            conflicting_skus.add(sku)

    observations: list[dict[str, Any]] = []
    hardware_catalog_by_sku: dict[str, dict[str, Any]] = {}
    software_catalog: list[dict[str, Any]] = []
    seen_firmware_keys: set[tuple[str | None, str | None, str, str | None]] = set()
    top_unverified: set[str] = set()

    # Controller capability entry in software_catalog (independently sourced).
    if not cap_info["verified"]:
        top_unverified.add("controller_capability.verified")

    software_catalog.append(
        {
            "role": "controller_capability",
            "source_id": cap_info["source_id"],
            "source_record_id": cap_info["source_record_id"],
            "controller_family": cap_info["controller_family"],
            "controller_version": cap_info["controller_version"],
            "supported_protocols": list(cap_info["supported_protocols"]),
            "export_surface": cap_info["export_surface"],
            "verified": cap_info["verified"],
            "admissible": cap_info["verified"],
        }
    )

    any_partial = bool(excluded_devices)

    for dev in candidate_records:
        hw = dev["hardware"]
        fw = dev["firmware"]
        sku = hw["sku"].strip()
        hw_rev = hw.get("hardware_revision")
        fw_status = fw["status"]
        fw_version = fw.get("version")

        dev_unverified: list[str] = []
        quality_reasons: list[str] = []

        if hw_rev is None:
            dev_unverified.append("hardware.hardware_revision")
            top_unverified.add("hardware.hardware_revision")
            quality_reasons.append("unverified_hardware_revision")

        if fw_status != "observed":
            dev_unverified.append("firmware.version")
            top_unverified.add("firmware.version")
            quality_reasons.append(f"{fw_status}_firmware")

        if not cap_info["verified"]:
            dev_unverified.append("controller_capability")
            quality_reasons.append("unverified_controller_capability")

        if sku in conflicting_skus:
            quality_reasons.append("sku_metadata_conflict")
            quality_state = "conflicting"
            any_partial = True
        elif dev_unverified:
            quality_state = "partial"
            any_partial = True
        else:
            quality_state = "observed"

        if sku_unit_counts[sku] > 1 and sku not in conflicting_skus:
            quality_reasons.append("duplicate_sku_unit")

        dev_raw = copy.deepcopy(dev)
        dev_raw_sha256 = _canonical_sha256(dev_raw)

        normalized_value = {
            "tenant_id": tenant_id,
            "controller_id": controller_id,
            "protocol": dev.get("protocol"),
            "hardware": {
                "manufacturer": hw["manufacturer"].strip(),
                "model": hw["model"].strip(),
                "sku": sku,
                "hardware_revision": hw_rev,
                "device_category": hw["device_category"].strip(),
            },
            "firmware": {
                "source_id": fw.get("source_id"),
                "source_record_id": fw.get("source_record_id"),
                "version": fw_version,
                "status": fw_status,
                "build_id": fw.get("build_id"),
                "observed_at": fw.get("observed_at"),
                "independently_sourced": True,
            },
            "controller_capability_ref": {
                "source_id": cap_info["source_id"],
                "source_record_id": cap_info["source_record_id"],
                "controller_family": cap_info["controller_family"],
                "controller_version": cap_info["controller_version"],
                "verified": cap_info["verified"],
            },
            "consent": {
                "status": dev["consent"]["status"],
                "opt_in": dev["consent"]["opt_in"],
                "consent_version": dev["consent"]["consent_version"],
                "compute_opt_in": False,
            },
            "unverified_fields": sorted(set(dev_unverified)),
            "passive_only": True,
            "compute_opt_in_granted": False,
            "raw_payload_sha256": dev_raw_sha256,
        }

        observations.append(
            {
                "source_id": source_id,
                "source_record_id": dev["source_record_id"],
                "device_id": dev["device_id"],
                "observation_id": dev["observation_id"],
                "observed_at": dev["observed_at"],
                "ingested_at": ingested_at,
                "collector_version": COLLECTOR_VERSION,
                "schema_version": EXPORT_SCHEMA_VERSION,
                "raw_value": {
                    "raw_payload_sha256": dev_raw_sha256,
                    "export_payload_sha256": raw_payload_sha256,
                    "device": dev_raw,
                },
                "normalized_value": normalized_value,
                "catalog_id": None,
                "match_confidence": None,
                "quality": {
                    "state": quality_state,
                    "reasons": sorted(set(quality_reasons)),
                },
            }
        )

        # Project unit-free hardware_catalog entry (deduplicated by SKU, zero unit IDs).
        if sku not in hardware_catalog_by_sku:
            is_conflicting = sku in conflicting_skus
            hardware_catalog_by_sku[sku] = {
                "sku": sku,
                "manufacturer": None if is_conflicting else hw["manufacturer"].strip(),
                "model": None if is_conflicting else hw["model"].strip(),
                "hardware_revision": None if is_conflicting else hw_rev,
                "device_category": None if is_conflicting else hw["device_category"].strip(),
                "observed_unit_count": sku_unit_counts[sku],
                "duplicate_sku_observed": sku_unit_counts[sku] > 1,
                "conflict": is_conflicting,
                "conflict_reasons": ["sku_metadata_conflict"] if is_conflicting else [],
                "admissible": not is_conflicting,
            }

        # Project unit-free device firmware entry into software_catalog.
        fw_key = (fw.get("source_id"), fw.get("source_record_id"), fw_status, fw_version)
        if fw_key not in seen_firmware_keys:
            seen_firmware_keys.add(fw_key)
            software_catalog.append(
                {
                    "role": "device_firmware",
                    "source_id": fw.get("source_id"),
                    "source_record_id": fw.get("source_record_id"),
                    "sku": sku,
                    "version": fw_version,
                    "build_id": fw.get("build_id"),
                    "firmware_status": fw_status,
                    "unverified": fw_status != "observed",
                    "independently_sourced": True,
                    "admissible": fw_status == "observed",
                }
            )

    overall_status = "partial" if (any_partial or conflicting_skus) else "imported"
    return {
        "valid": True,
        "status": overall_status,
        "contract": CONTRACT_ID,
        "work_item": WORK_ITEM_ID,
        "platform_matrix_status": PINNED_PLATFORM_MATRIX_STATUS,
        "passive_discovery_only": True,
        "compute_opt_in_granted": False,
        "source_id": source_id,
        "controller_id": controller_id,
        "exported_at": exported_at,
        "ingested_at": ingested_at,
        "raw_payload_sha256": raw_payload_sha256,
        "errors": [],
        "excluded_devices": excluded_devices,
        "observations": observations,
        "catalog_projection": {
            "hardware_catalog": list(hardware_catalog_by_sku.values()),
            "software_catalog": software_catalog,
        },
        "unverified_fields": sorted(top_unverified),
    }
