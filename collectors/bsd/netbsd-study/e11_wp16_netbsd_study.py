"""NetBSD pkgsrc and kernel/hardware inventory coverage study (Python 3.12+ stdlib only).

Implements UAD-E11-WP16-T01 (#787):
- Evaluates NetBSD kernel, hardware, base-set, and ``pkgsrc`` inventory
  visibility independently of FreeBSD, OpenBSD, DragonFlyBSD, and Linux.
- Charts hardware and ``pkgsrc`` visibility by tested NetBSD
  ``(osrelease, hw.machine, hw.machine_arch)`` while keeping any missing,
  unconfigured, or permission-denied source explicitly ``"unknown"`` (never
  coerced to zero packages, empty hardware, or cross-BSD parity).
- Preserves raw payload lineage (``raw_payload_sha256`` plus non-sensitive raw
  fields and ``dropped_fields``) and suppresses unit-identifying values
  (serials, UUIDs, MAC/LLADDR addresses, hostnames, machine IDs) from emitted
  observations, normalized output, errors, and catalog projections.
- Enforces PostgreSQL three-collection separation (``user_data``,
  ``hardware_catalog``, ``software_catalog``) and passive Phase 1 discovery
  (compute control and credential-bearing payloads fail closed).

Zero network calls, zero subprocess invocations, and zero host-filesystem reads.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
import copy
from datetime import datetime
import hashlib
import json
import re
from typing import Any
import uuid

CONTRACT_ID = "uad.e11.bsd.netbsd_study"
CONTRACT_VERSION = "1.0.0"
SCHEMA_VERSION = "1.0.0"
COLLECTOR_VERSION = "netbsd-study-1.0.0"
DEFAULT_SOURCE_ID = "e1116000-0000-4000-8000-000000000016"
PINNED_PLATFORM_MATRIX_STATUS = "not-yet-verified"

#: Pinned primary NetBSD and pkgsrc references (checked 2026-12-07 UTC).
PINNED_REFERENCES: dict[str, str] = {
    "netbsd_uname": "https://man.netbsd.org/uname.1",
    "netbsd_sysctl_7": "https://man.netbsd.org/sysctl.7",
    "netbsd_sysctl_8": "https://man.netbsd.org/sysctl.8",
    "netbsd_drvctl": "https://man.netbsd.org/drvctl.8",
    "netbsd_pcictl": "https://man.netbsd.org/pcictl.8",
    "netbsd_usbdevs": "https://man.netbsd.org/usbdevs.8",
    "netbsd_cpuctl": "https://man.netbsd.org/cpuctl.8",
    "netbsd_pkg_info": "https://man.netbsd.org/pkg_info.1",
    "netbsd_pkg_admin": "https://man.netbsd.org/pkg_admin.1",
    "pkgsrc_guide": "https://www.netbsd.org/docs/pkgsrc/",
    "netbsd_ports": "https://www.netbsd.org/ports/",
}

#: Other BSD kernels whose interfaces MUST NOT be assumed equivalent to NetBSD.
OTHER_BSD_OS_NAMES = frozenset(
    {"freebsd", "openbsd", "dragonfly", "dragonflybsd", "hardenedbsd", "midnightbsd"}
)

#: Tested synthetic NetBSD (osrelease, hw.machine, hw.machine_arch) targets.
TESTED_RELEASE_ARCH_MATRIX: dict[tuple[str, str, str], dict[str, Any]] = {
    ("10.0", "amd64", "x86_64"): {
        "release_branch": "NetBSD 10.x",
        "port": "amd64",
        "arch": "x86_64",
        "bits": 64,
        "pkgdb_default": "/usr/pkg/pkgdb",
        "supports_dmi": True,
        "supports_fdt": False,
        "dmi_mode": "supported",
        "fdt_mode": "unsupported_on_arch",
    },
    ("10.1", "evbarm", "aarch64"): {
        "release_branch": "NetBSD 10.x",
        "port": "evbarm",
        "arch": "aarch64",
        "bits": 64,
        "pkgdb_default": "/usr/pkg/pkgdb",
        "supports_dmi": False,
        "supports_fdt": True,
        "dmi_mode": "unsupported_on_arch",
        "fdt_mode": "supported",
    },
    ("10.0", "evbarm", "earmv7hf"): {
        "release_branch": "NetBSD 10.x",
        "port": "evbarm",
        "arch": "earmv7hf",
        "bits": 32,
        "pkgdb_default": "/usr/pkg/pkgdb",
        "supports_dmi": False,
        "supports_fdt": True,
        "dmi_mode": "unsupported_on_arch",
        "fdt_mode": "supported",
    },
    ("9.4", "amd64", "x86_64"): {
        "release_branch": "NetBSD 9.x",
        "port": "amd64",
        "arch": "x86_64",
        "bits": 64,
        "pkgdb_default": "/var/db/pkg",
        "supports_dmi": True,
        "supports_fdt": False,
        "dmi_mode": "supported",
        "fdt_mode": "unsupported_on_arch",
    },
}

#: Valid NetBSD port -> allowed hw.machine_arch combinations for conflict checks.
KNOWN_PORT_ARCHES: dict[str, frozenset[str]] = {
    "amd64": frozenset({"x86_64"}),
    "i386": frozenset({"i386"}),
    "evbarm": frozenset({"aarch64", "aarch64eb", "earmv7hf", "earmv7hfeb", "earmv6hf", "earmv5"}),
    "sparc64": frozenset({"sparc64"}),
    "macppc": frozenset({"powerpc"}),
}

#: Proposed NetBSD capabilities, each pinned to a contract section and synthetic fixture.
CAPABILITY_SPECS: dict[str, dict[str, str]] = {
    "kernel_identity_uname_sysctl": {
        "doc_anchor": "section-3-1-kernel-identity",
        "pinned_fixture_id": "netbsd-10-0-amd64-full-baseline",
        "upstream_ref_key": "netbsd_uname",
        "surface": "kernel",
        "privilege_model": "unprivileged",
        "collection_target": "software_catalog",
    },
    "hardware_cpu_memory_sysctl": {
        "doc_anchor": "section-3-2-cpu-memory-sysctl",
        "pinned_fixture_id": "netbsd-10-0-amd64-cpu-memory-sysctl",
        "upstream_ref_key": "netbsd_sysctl_7",
        "surface": "hardware",
        "privilege_model": "unprivileged",
        "collection_target": "hardware_catalog",
    },
    "hardware_dmi_smbios_amd64": {
        "doc_anchor": "section-3-3-dmi-smbios",
        "pinned_fixture_id": "netbsd-10-0-amd64-dmi-and-suppression",
        "upstream_ref_key": "netbsd_sysctl_8",
        "surface": "hardware",
        "privilege_model": "unprivileged",
        "collection_target": "hardware_catalog",
    },
    "hardware_fdt_evbarm": {
        "doc_anchor": "section-3-4-fdt-evbarm",
        "pinned_fixture_id": "netbsd-10-1-evbarm-aarch64-fdt",
        "upstream_ref_key": "netbsd_ports",
        "surface": "hardware",
        "privilege_model": "unprivileged",
        "collection_target": "hardware_catalog",
    },
    "hardware_device_tree_drvctl": {
        "doc_anchor": "section-3-5-drvctl-autoconf",
        "pinned_fixture_id": "netbsd-10-0-amd64-drvctl-permission-denied",
        "upstream_ref_key": "netbsd_drvctl",
        "surface": "hardware",
        "privilege_model": "device_node_read",
        "collection_target": "hardware_catalog",
    },
    "hardware_pci_usb_bus_enumeration": {
        "doc_anchor": "section-3-6-pci-usb-buses",
        "pinned_fixture_id": "netbsd-10-0-amd64-pci-usb-permission-limited",
        "upstream_ref_key": "netbsd_pcictl",
        "surface": "hardware",
        "privilege_model": "device_node_read",
        "collection_target": "hardware_catalog",
    },
    "pkgsrc_installed_pkg_info": {
        "doc_anchor": "section-4-1-pkgsrc-pkg-info",
        "pinned_fixture_id": "netbsd-9-4-amd64-legacy-var-db-pkg",
        "upstream_ref_key": "netbsd_pkg_info",
        "surface": "pkgsrc",
        "privilege_model": "unprivileged",
        "collection_target": "software_catalog",
    },
    "pkgsrc_binary_db_pkgin": {
        "doc_anchor": "section-4-2-pkgin-optional",
        "pinned_fixture_id": "netbsd-10-0-evbarm-earmv7hf-missing-pkgin",
        "upstream_ref_key": "pkgsrc_guide",
        "surface": "pkgsrc",
        "privilege_model": "unprivileged",
        "collection_target": "software_catalog",
    },
    "base_system_sets_boundary": {
        "doc_anchor": "section-4-3-base-sets-boundary",
        "pinned_fixture_id": "netbsd-10-0-amd64-missing-pkgdb-unknown",
        "upstream_ref_key": "netbsd_pkg_admin",
        "surface": "base_os",
        "privilege_model": "unprivileged",
        "collection_target": "software_catalog",
    },
}

VALID_VISIBILITY_STATES = frozenset(
    {"observed", "partial", "os_permission_limited", "unsupported_on_arch", "unknown"}
)

PASSIVE_VIOLATION_KEYS = frozenset(
    {
        "compute_opt_in",
        "start_compute",
        "attach_project",
        "workload",
        "benchmark",
        "device_control",
        "reboot",
        "pkg_add",
        "pkg_delete",
        "pkgin_install",
        "sysctl_write",
        "drvctl_detach",
        "active_probe",
        "scan_network",
    }
)

SECRET_KEYS = frozenset(
    {
        "password",
        "passwd",
        "secret",
        "private_key",
        "api_key",
        "auth_token",
        "credentials",
        "passphrase",
    }
)

UNIT_SENSITIVE_KEYS = frozenset(
    {
        "serial",
        "serial_number",
        "serial-number",
        "system-serial",
        "system_serial",
        "system-uuid",
        "system_uuid",
        "board-serial",
        "board_serial",
        "chassis-serial",
        "chassis_serial",
        "cpu_serial",
        "mac",
        "mac_address",
        "mac_addresses",
        "lladdr",
        "hwaddr",
        "if_phys_address",
        "machine_id",
        "hostid",
        "hostname",
        "host_name",
    }
)

SUPPRESSED_DMI_SUBKEYS = frozenset(
    {"system-serial", "system-uuid", "board-serial", "chassis-serial", "serial-number"}
)

ALLOWED_DMI_SUBKEYS = frozenset(
    {
        "system-vendor",
        "system-product",
        "system-version",
        "board-vendor",
        "board-product",
        "board-version",
        "bios-vendor",
        "bios-version",
    }
)

ALLOWED_SYSCTL_PREFIXES = ("kern.", "hw.", "machdep.dmi.", "machdep.fdt.")

ALLOWED_ROOT_KEYS = frozenset(
    {
        "schema_version",
        "source_id",
        "source_record_id",
        "device_id",
        "observation_id",
        "observed_at",
        "ingested_at",
        "tenant_id",
        "synthetic",
        "consent_active",
        "uname",
        "sysctl",
        "dmi",
        "fdt",
        "drvctl",
        "pci",
        "usb",
        "dmesg",
        "pkgsrc",
        "pkgin",
        "base_sets",
        "network_interfaces",
        *UNIT_SENSITIVE_KEYS,
    }
)

_SENSITIVE_IFACE_KEYS = frozenset({"lladdr", "mac", "mac_address", "hwaddr", "address"})
_RAW_TEXT_SENSITIVE_RE = re.compile(
    r"(?im)^\s*(?:machdep\.dmi\.(?:system-serial|system-uuid|board-serial|chassis-serial)|"
    r"kern\.hostname|kern\.hostid)\s*[:=]\s*(.+?)\s*$"
)
_ISO_TZ_RE = re.compile(r"(Z|[+-]\d{2}:\d{2})$")


class NetBSDStudyError(ValueError):
    """Raised when catalog boundary isolation or NetBSD invariants fail."""


def _canonical_json_sha256(value: Any) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _validate_uuid(value: Any, field: str, errors: list[dict[str, str]]) -> str | None:
    if not isinstance(value, str) or not value.strip():
        errors.append({"code": "invalid_uuid", "field": field, "message": f"{field} must be a UUID"})
        return None
    try:
        parsed = uuid.UUID(value)
    except ValueError:
        errors.append({"code": "invalid_uuid", "field": field, "message": f"{field} is not a valid UUID"})
        return None
    if str(parsed) != value.lower():
        errors.append({"code": "invalid_uuid", "field": field, "message": f"{field} must be canonical lowercase UUID"})
        return None
    return value.lower()


def _parse_utc_timestamp(value: Any, field: str, errors: list[dict[str, str]]) -> datetime | None:
    if not isinstance(value, str) or not _ISO_TZ_RE.search(value):
        errors.append(
            {
                "code": "invalid_timestamp",
                "field": field,
                "message": f"{field} must be an ISO-8601 timestamp with timezone",
            }
        )
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        errors.append(
            {
                "code": "invalid_timestamp",
                "field": field,
                "message": f"{field} is not a valid ISO-8601 timestamp",
            }
        )
        return None


def _scan_forbidden_keys(
    value: Any,
    path: str,
    passive_hits: list[str],
    secret_hits: list[str],
) -> None:
    if isinstance(value, Mapping):
        for raw_key, child in value.items():
            key_str = str(raw_key)
            key_lower = key_str.lower()
            child_path = f"{path}.{key_str}" if path else key_str
            if key_lower in PASSIVE_VIOLATION_KEYS:
                passive_hits.append(child_path)
            if key_lower in SECRET_KEYS:
                secret_hits.append(child_path)
            _scan_forbidden_keys(child, child_path, passive_hits, secret_hits)
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            _scan_forbidden_keys(item, f"{path}[{idx}]", passive_hits, secret_hits)


def parse_sysctl_text(raw_sysctl: str) -> dict[str, str]:
    """Parse recorded ``sysctl`` output (``key = value`` or ``key=value``)."""
    parsed: dict[str, str] = {}
    for line in raw_sysctl.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "=" not in stripped:
            continue
        key, val = stripped.split("=", 1)
        key = key.strip()
        val = val.strip()
        if key:
            parsed[key] = val
    return parsed


def _split_pkgname(pkgname: str) -> tuple[str, str | None]:
    if "-" not in pkgname:
        return pkgname, None
    base, ver = pkgname.rsplit("-", 1)
    if not base or not ver:
        return pkgname, None
    return base, ver


def parse_pkg_info_summary(raw_summary: str) -> list[dict[str, Any]]:
    """Parse recorded NetBSD ``pkg_info -X`` (``pkg_summary(5)``) output."""
    stanzas: list[dict[str, Any]] = []
    current: dict[str, str] = {}
    for line in raw_summary.splitlines():
        stripped = line.strip()
        if not stripped:
            if current:
                stanzas.append(_pkg_stanza_to_record(current))
                current = {}
            continue
        if "=" not in stripped:
            continue
        key, val = stripped.split("=", 1)
        current[key.strip().upper()] = val.strip()
    if current:
        stanzas.append(_pkg_stanza_to_record(current))
    return stanzas


def _pkg_stanza_to_record(stanza: Mapping[str, str]) -> dict[str, Any]:
    raw_pkgname = stanza.get("PKGNAME", "")
    name, version = _split_pkgname(raw_pkgname)
    return {
        "pkgname": raw_pkgname,
        "package_name": name,
        "package_version": version,
        "pkgpath": stanza.get("PKGPATH"),
        "opsys": stanza.get("OPSYS"),
        "os_version": stanza.get("OS_VERSION"),
        "machine_arch": stanza.get("MACHINE_ARCH"),
        "license": stanza.get("LICENSE"),
        "categories": stanza.get("CATEGORIES"),
        "origin": "pkgsrc",
    }


def _sanitize_sysctl_and_dmi(
    raw_sysctl: Any,
    raw_dmi: Any,
    suppressed_fields: set[str],
    dropped_fields: set[str],
    errors: list[dict[str, str]],
) -> tuple[dict[str, Any], dict[str, str], dict[str, str]]:
    if raw_sysctl is None:
        sysctl_map: dict[str, Any] = {}
    elif isinstance(raw_sysctl, str):
        sysctl_map = parse_sysctl_text(raw_sysctl)
    elif isinstance(raw_sysctl, Mapping):
        sysctl_map = dict(raw_sysctl)
    else:
        errors.append({"code": "invalid_type", "field": "sysctl", "message": "sysctl must be mapping, string, or null"})
        return {}, {}, {}

    safe_sysctl: dict[str, Any] = {}
    dmi_values: dict[str, str] = {}

    for key, val in sysctl_map.items():
        key_str = str(key)
        key_lower = key_str.lower()
        if key_lower in UNIT_SENSITIVE_KEYS or key_lower in {"kern.hostname", "kern.hostid"}:
            suppressed_fields.add(f"sysctl.{key_str}")
            continue
        if key_lower.startswith("machdep.dmi."):
            subkey = key_lower.removeprefix("machdep.dmi.")
            if subkey in SUPPRESSED_DMI_SUBKEYS:
                suppressed_fields.add(f"sysctl.{key_str}")
                continue
            if subkey in ALLOWED_DMI_SUBKEYS:
                dmi_values[subkey] = str(val)
                safe_sysctl[key_str] = val
                continue
            dropped_fields.add(f"sysctl.{key_str}")
            continue
        if key_lower.startswith(ALLOWED_SYSCTL_PREFIXES):
            safe_sysctl[key_str] = val
        else:
            dropped_fields.add(f"sysctl.{key_str}")

    if raw_dmi is not None:
        if not isinstance(raw_dmi, Mapping):
            errors.append({"code": "invalid_type", "field": "dmi", "message": "dmi must be mapping or null"})
        else:
            for key, val in raw_dmi.items():
                key_str = str(key)
                key_lower = key_str.lower()
                if key_lower in SUPPRESSED_DMI_SUBKEYS or key_lower in UNIT_SENSITIVE_KEYS:
                    suppressed_fields.add(f"dmi.{key_str}")
                elif key_lower in ALLOWED_DMI_SUBKEYS:
                    if val is not None:
                        dmi_values[key_lower] = str(val)
                else:
                    dropped_fields.add(f"dmi.{key_str}")

    return safe_sysctl, dmi_values, {k: str(v) for k, v in sysctl_map.items() if str(k).lower().startswith("machdep.fdt.")}


def _collect_suppressed_surfaces(
    payload: Mapping[str, Any],
    suppressed_fields: set[str],
    dropped_fields: set[str],
) -> None:
    for key in payload:
        key_str = str(key)
        if key_str.lower() in UNIT_SENSITIVE_KEYS:
            suppressed_fields.add(key_str)
        elif key_str not in ALLOWED_ROOT_KEYS:
            dropped_fields.add(key_str)

    ifaces = payload.get("network_interfaces")
    if isinstance(ifaces, list):
        for idx, iface in enumerate(ifaces):
            if not isinstance(iface, Mapping):
                continue
            for key in iface:
                if str(key).lower() in _SENSITIVE_IFACE_KEYS:
                    suppressed_fields.add(f"network_interfaces[{idx}].{key}")

    dmesg = payload.get("dmesg")
    if isinstance(dmesg, Mapping) and "raw_text" in dmesg and isinstance(dmesg["raw_text"], str):
        for m in _RAW_TEXT_SENSITIVE_RE.finditer(dmesg["raw_text"]):
            suppressed_fields.add("dmesg.raw_text.sensitive_line")


def _sanitize_dmesg_text(raw_text: str) -> str:
    return _RAW_TEXT_SENSITIVE_RE.sub(lambda m: m.group(0).split("=")[0].split(":")[0] + ": [SUPPRESSED]", raw_text)


def _source_status(
    source_obj: Any,
    field_name: str,
    errors: list[dict[str, str]],
) -> tuple[str, str | None, Mapping[str, Any] | None]:
    """Return (visibility_state, reason_code, mapping_or_none) without ever inferring missing sources."""
    if source_obj is None:
        return "unknown", f"missing_{field_name}", None
    if not isinstance(source_obj, Mapping):
        errors.append({"code": "invalid_type", "field": field_name, "message": f"{field_name} must be mapping or null"})
        return "unknown", f"invalid_{field_name}", None

    status = str(source_obj.get("status", "observed")).strip().lower()
    if status in ("permission_denied", "os_permission_limited", "eacces", "eperm"):
        return "os_permission_limited", str(source_obj.get("reason") or f"{field_name}_permission_denied"), source_obj
    if status in ("missing", "unavailable", "not_found", "unknown"):
        return "unknown", str(source_obj.get("reason") or f"missing_{field_name}"), source_obj
    if status in ("unsupported", "unsupported_on_arch"):
        return "unsupported_on_arch", str(source_obj.get("reason") or f"{field_name}_unsupported"), source_obj
    if status != "observed":
        errors.append({"code": "invalid_value", "field": f"{field_name}.status", "message": f"unsupported status {status!r}"})
        return "unknown", f"invalid_{field_name}_status", source_obj
    return "observed", None, source_obj


def _evaluate_pkgsrc(
    pkgsrc_obj: Any,
    pkgin_obj: Any,
    base_sets_obj: Any,
    target_meta: Mapping[str, Any] | None,
    errors: list[dict[str, str]],
    reasons: list[str],
) -> dict[str, Any]:
    pkgsrc_vis, pkgsrc_reason, pkgsrc_map = _source_status(pkgsrc_obj, "pkgsrc", errors)
    packages: list[dict[str, Any]] = []
    pkgdb_path: str | None = None
    pkg_info_format: str | None = None

    if pkgsrc_map is not None:
        pkgdb_path = pkgsrc_map.get("pkgdb_dir")
        if pkgsrc_vis == "observed":
            pkg_info_format = str(pkgsrc_map.get("format") or "structured")
            if isinstance(pkgsrc_map.get("raw_pkg_info_x"), str):
                packages = parse_pkg_info_summary(pkgsrc_map["raw_pkg_info_x"])
                pkg_info_format = "pkg_info_x"
            elif isinstance(pkgsrc_map.get("packages"), list):
                for idx, pkg in enumerate(pkgsrc_map["packages"]):
                    if not isinstance(pkg, Mapping):
                        errors.append(
                            {
                                "code": "invalid_type",
                                "field": f"pkgsrc.packages[{idx}]",
                                "message": "pkgsrc package entry must be mapping",
                            }
                        )
                        continue
                    pkgname = str(pkg.get("pkgname") or "")
                    name, ver = _split_pkgname(pkgname)
                    packages.append(
                        {
                            "pkgname": pkgname,
                            "package_name": pkg.get("package_name") or name,
                            "package_version": pkg.get("package_version") or ver,
                            "pkgpath": pkg.get("pkgpath"),
                            "opsys": pkg.get("opsys"),
                            "os_version": pkg.get("os_version"),
                            "machine_arch": pkg.get("machine_arch"),
                            "license": pkg.get("license"),
                            "categories": pkg.get("categories"),
                            "origin": "pkgsrc",
                        }
                    )
            else:
                pkgsrc_vis = "unknown"
                pkgsrc_reason = "pkgsrc_missing_package_payload"
    if pkgsrc_vis != "observed" and pkgsrc_reason:
        reasons.append(pkgsrc_reason)

    # Optional pkgin visibility: missing pkgin never hides pkg_info packages or infers zero packages.
    pkgin_vis, pkgin_reason, pkgin_map = _source_status(pkgin_obj, "pkgin", errors)
    pkgin_count: int | None = None
    if pkgin_vis == "observed" and pkgin_map is not None:
        raw_pkgs = pkgin_map.get("packages")
        if isinstance(raw_pkgs, list):
            pkgin_count = len(raw_pkgs)
        else:
            pkgin_vis = "unknown"
            pkgin_reason = "pkgin_missing_package_list"
    if pkgin_vis != "observed" and pkgin_reason:
        reasons.append(pkgin_reason)

    # Base OS sets boundary: NetBSD base system is tracked separately from pkgsrc.
    base_vis, base_reason, base_map = _source_status(base_sets_obj, "base_sets", errors)
    base_set_names: list[str] | None = None
    if base_vis == "observed" and base_map is not None:
        raw_sets = base_map.get("sets")
        if isinstance(raw_sets, list):
            base_set_names = [str(s) for s in raw_sets]
        else:
            base_vis = "unknown"
            base_reason = "base_sets_missing_list"
    if base_vis != "observed" and base_reason:
        reasons.append(base_reason)

    expected_pkgdb = target_meta["pkgdb_default"] if target_meta else None
    pkgdb_matches_default: bool | None = (
        (pkgdb_path == expected_pkgdb) if (pkgdb_path is not None and expected_pkgdb is not None) else None
    )

    return {
        "pkgsrc_visibility": pkgsrc_vis,
        "pkgsrc_reason": pkgsrc_reason,
        "pkgsrc_package_count": len(packages) if pkgsrc_vis == "observed" else None,
        "pkgsrc_packages": packages if pkgsrc_vis == "observed" else None,
        "pkgdb_dir": pkgdb_path,
        "expected_pkgdb_default": expected_pkgdb,
        "pkgdb_matches_release_default": pkgdb_matches_default,
        "pkg_info_format": pkg_info_format,
        "pkgin_visibility": pkgin_vis,
        "pkgin_reason": pkgin_reason,
        "pkgin_package_count": pkgin_count,
        "base_sets_visibility": base_vis,
        "base_sets_reason": base_reason,
        "base_sets": base_set_names,
        "base_vs_pkgsrc_separated": True,
        "inferred": False,
    }


def _assert_no_unit_identifiers(value: Any, path: str = "") -> None:
    if isinstance(value, Mapping):
        for raw_key, child in value.items():
            key_str = str(raw_key)
            key_lower = key_str.lower()
            child_path = f"{path}.{key_str}" if path else key_str
            if key_lower in UNIT_SENSITIVE_KEYS or key_lower in {
                "device_id",
                "source_id",
                "observation_id",
                "tenant_id",
            }:
                raise NetBSDStudyError(f"unit identifier {child_path!r} leaked into catalog projection")
            _assert_no_unit_identifiers(child, child_path)
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            _assert_no_unit_identifiers(item, f"{path}[{idx}]")


def evaluate_netbsd_inventory(payload: Any) -> dict[str, Any]:
    """Validate and evaluate a synthetic NetBSD inventory study payload offline."""
    if not isinstance(payload, Mapping):
        return {
            "valid": False,
            "status": "malformed",
            "errors": [{"code": "invalid_type", "field": "root", "message": "payload must be a JSON object"}],
            "observation": None,
            "catalog_projection": None,
            "capability_visibility": None,
            "coverage_row": None,
            "suppressed_fields": [],
            "raw_lineage": None,
        }

    # Passive discovery and secret checks run before anything else (fail closed).
    passive_hits: list[str] = []
    secret_hits: list[str] = []
    _scan_forbidden_keys(payload, "", passive_hits, secret_hits)
    if passive_hits or secret_hits:
        errors: list[dict[str, str]] = []
        for hit in passive_hits:
            errors.append(
                {
                    "code": "passive_discovery_violation",
                    "field": hit,
                    "message": "active control or compute key disallowed in passive discovery",
                }
            )
        for hit in secret_hits:
            errors.append(
                {
                    "code": "secret_present",
                    "field": hit,
                    "message": "credential-bearing key disallowed and never echoed",
                }
            )
        return {
            "valid": False,
            "status": "rejected",
            "errors": errors,
            "observation": None,
            "catalog_projection": None,
            "capability_visibility": None,
            "coverage_row": None,
            "suppressed_fields": [],
            "raw_lineage": None,
        }

    if payload.get("consent_active") is False:
        return {
            "valid": False,
            "status": "rejected",
            "errors": [
                {
                    "code": "consent_revoked",
                    "field": "consent_active",
                    "message": "consent_active is false; passive collection stopped fail-closed",
                }
            ],
            "observation": None,
            "catalog_projection": None,
            "capability_visibility": None,
            "coverage_row": None,
            "suppressed_fields": [],
            "raw_lineage": None,
        }

    raw_payload_sha256 = _canonical_json_sha256(payload)
    errors = []

    schema_version = payload.get("schema_version")
    if schema_version != SCHEMA_VERSION:
        errors.append(
            {
                "code": "unsupported_schema_version",
                "field": "schema_version",
                "message": f"expected schema_version {SCHEMA_VERSION!r}",
            }
        )

    for required in ("source_id", "device_id", "observation_id", "observed_at", "ingested_at"):
        if required not in payload:
            errors.append({"code": "missing_field", "field": required, "message": f"missing required field {required}"})

    source_id = _validate_uuid(payload.get("source_id"), "source_id", errors) if "source_id" in payload else None
    device_id = _validate_uuid(payload.get("device_id"), "device_id", errors) if "device_id" in payload else None
    observation_id = (
        _validate_uuid(payload.get("observation_id"), "observation_id", errors)
        if "observation_id" in payload
        else None
    )
    obs_dt = _parse_utc_timestamp(payload.get("observed_at"), "observed_at", errors) if "observed_at" in payload else None
    ing_dt = _parse_utc_timestamp(payload.get("ingested_at"), "ingested_at", errors) if "ingested_at" in payload else None
    if obs_dt is not None and ing_dt is not None and ing_dt < obs_dt:
        errors.append(
            {
                "code": "invalid_timestamp_order",
                "field": "ingested_at",
                "message": "ingested_at must be >= observed_at",
            }
        )

    suppressed_fields: set[str] = set()
    dropped_fields: set[str] = set()
    _collect_suppressed_surfaces(payload, suppressed_fields, dropped_fields)

    safe_sysctl, dmi_values, fdt_sysctl = _sanitize_sysctl_and_dmi(
        payload.get("sysctl"),
        payload.get("dmi"),
        suppressed_fields,
        dropped_fields,
        errors,
    )

    if errors:
        return {
            "valid": False,
            "status": "malformed",
            "errors": errors,
            "observation": None,
            "catalog_projection": None,
            "capability_visibility": None,
            "coverage_row": None,
            "suppressed_fields": sorted(suppressed_fields),
            "raw_lineage": None,
        }

    uname = payload.get("uname")
    if uname is not None and not isinstance(uname, Mapping):
        return {
            "valid": False,
            "status": "malformed",
            "errors": [{"code": "invalid_type", "field": "uname", "message": "uname must be mapping or null"}],
            "observation": None,
            "catalog_projection": None,
            "capability_visibility": None,
            "coverage_row": None,
            "suppressed_fields": sorted(suppressed_fields),
            "raw_lineage": None,
        }
    uname_map: Mapping[str, Any] = uname or {}

    ostype = str(safe_sysctl.get("kern.ostype") or uname_map.get("sysname") or "").strip()
    ostype_lower = ostype.lower()
    if ostype_lower in OTHER_BSD_OS_NAMES:
        return {
            "valid": False,
            "status": "rejected",
            "errors": [
                {
                    "code": "cross_bsd_parity_rejected",
                    "field": "kern.ostype",
                    "message": f"non-NetBSD BSD {ostype!r} must be evaluated independently, never under NetBSD rules",
                }
            ],
            "observation": None,
            "catalog_projection": None,
            "capability_visibility": None,
            "coverage_row": None,
            "suppressed_fields": sorted(suppressed_fields),
            "raw_lineage": None,
        }
    if ostype_lower != "netbsd":
        return {
            "valid": False,
            "status": "rejected",
            "errors": [
                {
                    "code": "unsupported_os",
                    "field": "kern.ostype",
                    "message": f"expected NetBSD kernel identity, got {ostype!r}",
                }
            ],
            "observation": None,
            "catalog_projection": None,
            "capability_visibility": None,
            "coverage_row": None,
            "suppressed_fields": sorted(suppressed_fields),
            "raw_lineage": None,
        }

    reasons: list[str] = []
    osrelease = str(safe_sysctl.get("kern.osrelease") or uname_map.get("release") or "").strip() or None
    hw_machine = str(safe_sysctl.get("hw.machine") or uname_map.get("machine") or "").strip() or None
    hw_machine_arch = str(safe_sysctl.get("hw.machine_arch") or uname_map.get("processor") or "").strip() or None

    # Check uname vs sysctl conflicts when both are supplied.
    uname_release = str(uname_map.get("release") or "").strip() or None
    sysctl_release = str(safe_sysctl.get("kern.osrelease") or "").strip() or None
    uname_machine = str(uname_map.get("machine") or "").strip() or None
    sysctl_machine = str(safe_sysctl.get("hw.machine") or "").strip() or None
    uname_arch = str(uname_map.get("processor") or "").strip() or None
    sysctl_arch = str(safe_sysctl.get("hw.machine_arch") or "").strip() or None

    has_conflict = False
    if uname_release and sysctl_release and uname_release != sysctl_release:
        has_conflict = True
        reasons.append("kernel_release_conflict")
    if uname_machine and sysctl_machine and uname_machine != sysctl_machine:
        has_conflict = True
        reasons.append("machine_port_conflict")
    if uname_arch and sysctl_arch and uname_arch != sysctl_arch:
        has_conflict = True
        reasons.append("machine_arch_conflict")

    if hw_machine and hw_machine_arch and hw_machine in KNOWN_PORT_ARCHES:
        if hw_machine_arch not in KNOWN_PORT_ARCHES[hw_machine]:
            has_conflict = True
            reasons.append("port_architecture_mismatch")

    target_key = (osrelease or "", hw_machine or "", hw_machine_arch or "")
    target_meta = TESTED_RELEASE_ARCH_MATRIX.get(target_key)
    release_arch_tested = target_meta is not None
    if not release_arch_tested:
        reasons.append("untested_release_architecture")

    # Capability 1: Kernel identity (uname / sysctl).
    if osrelease and hw_machine and hw_machine_arch:
        kernel_cap_vis = "observed"
    elif osrelease or hw_machine or hw_machine_arch:
        kernel_cap_vis = "partial"
        reasons.append("partial_kernel_identity")
    else:
        kernel_cap_vis = "unknown"
        reasons.append("missing_kernel_identity")

    # Capability 2: CPU & memory sysctl.
    cpu_fields = {
        "hw_model": safe_sysctl.get("hw.model"),
        "hw_ncpu": safe_sysctl.get("hw.ncpu"),
        "hw_ncpuonline": safe_sysctl.get("hw.ncpuonline"),
        "hw_physmem64": safe_sysctl.get("hw.physmem64"),
        "hw_usermem64": safe_sysctl.get("hw.usermem64"),
        "hw_pagesize": safe_sysctl.get("hw.pagesize"),
    }
    present_cpu = sum(1 for v in cpu_fields.values() if v is not None)
    if present_cpu == len(cpu_fields):
        cpu_mem_vis = "observed"
    elif present_cpu > 0:
        cpu_mem_vis = "partial"
        reasons.append("partial_cpu_memory_sysctl")
    else:
        cpu_mem_vis = "unknown"
        reasons.append("missing_cpu_memory_sysctl")

    # Capability 3: DMI/SMBIOS on amd64/i386.
    if target_meta and not target_meta["supports_dmi"]:
        dmi_vis = "unsupported_on_arch"
    elif hw_machine and hw_machine not in ("amd64", "i386"):
        dmi_vis = "unsupported_on_arch"
    elif dmi_values:
        dmi_vis = "observed"
    else:
        dmi_vis = "unknown"
        reasons.append("missing_dmi_smbios")

    # Capability 4: FDT on evbarm.
    fdt_obj = payload.get("fdt")
    fdt_vis_raw, fdt_reason, fdt_map = _source_status(fdt_obj, "fdt", errors)
    fdt_compatible: list[str] = []
    fdt_model: str | None = None
    if target_meta and not target_meta["supports_fdt"]:
        fdt_vis = "unsupported_on_arch"
    elif hw_machine and hw_machine != "evbarm":
        fdt_vis = "unsupported_on_arch"
    else:
        if fdt_vis_raw == "observed" and fdt_map is not None:
            fdt_model = fdt_map.get("model")
            comp = fdt_map.get("compatible")
            if isinstance(comp, list):
                fdt_compatible = [str(c) for c in comp]
            fdt_vis = "observed" if (fdt_model or fdt_compatible) else "unknown"
        elif fdt_sysctl:
            fdt_vis = "observed"
            fdt_model = fdt_sysctl.get("machdep.fdt.model")
        else:
            fdt_vis = fdt_vis_raw
            if fdt_reason:
                reasons.append(fdt_reason)

    # Capability 5: drvctl autoconf device tree.
    drvctl_vis, drvctl_reason, drvctl_map = _source_status(payload.get("drvctl"), "drvctl", errors)
    drvctl_devices: list[str] | None = None
    if drvctl_vis == "observed" and drvctl_map is not None:
        raw_devs = drvctl_map.get("devices")
        if isinstance(raw_devs, list):
            drvctl_devices = [str(d) for d in raw_devs]
        else:
            drvctl_vis = "unknown"
            drvctl_reason = "drvctl_missing_devices"
    if drvctl_vis != "observed" and drvctl_reason:
        reasons.append(drvctl_reason)

    # Capability 6: pcictl + usbdevs bus enumeration.
    pci_vis, pci_reason, pci_map = _source_status(payload.get("pci"), "pci", errors)
    usb_vis, usb_reason, usb_map = _source_status(payload.get("usb"), "usb", errors)
    pci_count = len(pci_map.get("devices", [])) if (pci_vis == "observed" and pci_map and isinstance(pci_map.get("devices"), list)) else None
    usb_count = len(usb_map.get("devices", [])) if (usb_vis == "observed" and usb_map and isinstance(usb_map.get("devices"), list)) else None
    if pci_vis != "observed" and pci_reason:
        reasons.append(pci_reason)
    if usb_vis != "observed" and usb_reason:
        reasons.append(usb_reason)

    if pci_vis == "observed" and usb_vis == "observed":
        bus_vis = "observed"
    elif pci_vis == "os_permission_limited" or usb_vis == "os_permission_limited":
        bus_vis = "os_permission_limited"
    elif pci_vis == "observed" or usb_vis == "observed":
        bus_vis = "partial"
    else:
        bus_vis = "unknown"

    # Capabilities 7-9: pkgsrc, pkgin, base sets.
    pkgsrc_result = _evaluate_pkgsrc(
        payload.get("pkgsrc"),
        payload.get("pkgin"),
        payload.get("base_sets"),
        target_meta,
        errors,
        reasons,
    )

    if errors:
        return {
            "valid": False,
            "status": "malformed",
            "errors": errors,
            "observation": None,
            "catalog_projection": None,
            "capability_visibility": None,
            "coverage_row": None,
            "suppressed_fields": sorted(suppressed_fields),
            "raw_lineage": None,
        }

    capability_visibility = {
        "kernel_identity_uname_sysctl": kernel_cap_vis,
        "hardware_cpu_memory_sysctl": cpu_mem_vis,
        "hardware_dmi_smbios_amd64": dmi_vis,
        "hardware_fdt_evbarm": fdt_vis,
        "hardware_device_tree_drvctl": drvctl_vis,
        "hardware_pci_usb_bus_enumeration": bus_vis,
        "pkgsrc_installed_pkg_info": pkgsrc_result["pkgsrc_visibility"],
        "pkgsrc_binary_db_pkgin": pkgsrc_result["pkgin_visibility"],
        "base_system_sets_boundary": pkgsrc_result["base_sets_visibility"],
    }

    applicable_hw = [
        v
        for k, v in capability_visibility.items()
        if k.startswith("hardware_") and v != "unsupported_on_arch"
    ]
    if all(v == "observed" for v in applicable_hw):
        hardware_visibility = "observed"
    elif any(v == "observed" for v in applicable_hw):
        hardware_visibility = "partial"
    elif any(v == "os_permission_limited" for v in applicable_hw):
        hardware_visibility = "os_permission_limited"
    else:
        hardware_visibility = "unknown"

    pkgsrc_visibility = pkgsrc_result["pkgsrc_visibility"]

    if has_conflict:
        quality_state = "conflicting"
        result_status = "conflicting"
    elif not release_arch_tested:
        quality_state = "unknown"
        result_status = "unverified_target"
    elif (
        hardware_visibility == "observed"
        and pkgsrc_visibility == "observed"
        and kernel_cap_vis == "observed"
    ):
        quality_state = "observed"
        result_status = "complete"
    elif hardware_visibility == "unknown" and pkgsrc_visibility == "unknown" and kernel_cap_vis == "unknown":
        quality_state = "unknown"
        result_status = "partial"
    else:
        quality_state = "partial"
        result_status = "partial"

    sanitized_raw = _build_sanitized_raw_value(payload, safe_sysctl, dmi_values)
    normalized_value = {
        "platform": "NetBSD",
        "platform_matrix_status": PINNED_PLATFORM_MATRIX_STATUS,
        "independent_from_other_bsds": True,
        "passive_only": True,
        "compute_opt_in_granted": False,
        "osquery_parity_assumed": False,
        "release_arch_tested": release_arch_tested,
        "kernel": {
            "ostype": ostype,
            "osrelease": osrelease,
            "machine_port": hw_machine,
            "machine_arch": hw_machine_arch,
            "kernel_version_present": bool(safe_sysctl.get("kern.version") or uname_map.get("version")),
        },
        "hardware": {
            "visibility": hardware_visibility,
            "cpu_memory": cpu_fields,
            "dmi": dmi_values if dmi_values else None,
            "fdt": {"model": fdt_model, "compatible": fdt_compatible} if fdt_vis == "observed" else None,
            "drvctl_device_count": len(drvctl_devices) if drvctl_devices is not None else None,
            "pci_device_count": pci_count,
            "usb_device_count": usb_count,
            "inferred": False,
        },
        "pkgsrc": pkgsrc_result,
        "capability_visibility": capability_visibility,
    }

    source_record_id = str(payload.get("source_record_id") or f"netbsd-study:{observation_id}")[:256]
    observation = {
        "source_id": source_id,
        "source_record_id": source_record_id,
        "device_id": device_id,
        "observation_id": observation_id,
        "observed_at": payload["observed_at"],
        "ingested_at": payload["ingested_at"],
        "collector_version": COLLECTOR_VERSION,
        "schema_version": SCHEMA_VERSION,
        "raw_value": sanitized_raw,
        "normalized_value": normalized_value,
        "catalog_id": None,
        "match_confidence": None,
        "quality": {
            "state": quality_state,
            "reasons": sorted(set(reasons)),
        },
    }

    pkgsrc_catalog_entries = []
    if pkgsrc_result["pkgsrc_packages"] is not None:
        for pkg in pkgsrc_result["pkgsrc_packages"]:
            pkgsrc_catalog_entries.append(
                {
                    "package_manager": "pkgsrc",
                    "origin": "pkgsrc",
                    "pkgname": pkg["pkgname"],
                    "package_name": pkg["package_name"],
                    "package_version": pkg["package_version"],
                    "pkgpath": pkg["pkgpath"],
                    "license": pkg["license"],
                    "machine_arch": pkg["machine_arch"] or hw_machine_arch,
                    "opsys": pkg["opsys"] or "NetBSD",
                    "os_version": pkg["os_version"] or osrelease,
                }
            )

    hardware_admissible = bool(
        release_arch_tested and not has_conflict and hardware_visibility in ("observed", "partial")
    )
    software_admissible = bool(
        release_arch_tested and not has_conflict and kernel_cap_vis == "observed" and pkgsrc_visibility == "observed"
    )

    catalog_projection = {
        "hardware_catalog": {
            "admissible": hardware_admissible,
            "platform": "NetBSD",
            "machine_port": hw_machine,
            "machine_arch": hw_machine_arch,
            "cpu_model": cpu_fields["hw_model"],
            "dmi_product": dmi_values if dmi_values else None,
            "fdt_compatible": fdt_compatible if fdt_vis == "observed" else None,
            "inferred": False,
        },
        "software_catalog": {
            "admissible": software_admissible,
            "opsys": "NetBSD",
            "osrelease": osrelease,
            "machine_port": hw_machine,
            "machine_arch": hw_machine_arch,
            "package_manager": "pkgsrc",
            "pkgsrc_packages": pkgsrc_catalog_entries,
            "base_vs_pkgsrc_separated": True,
            "inferred": False,
        },
        "suppressed_fields": sorted(suppressed_fields),
    }
    _assert_no_unit_identifiers(catalog_projection)

    coverage_row = {
        "osrelease": osrelease or "unknown",
        "machine_port": hw_machine or "unknown",
        "machine_arch": hw_machine_arch or "unknown",
        "release_arch_tested": release_arch_tested,
        "hardware_visibility": hardware_visibility,
        "pkgsrc_visibility": pkgsrc_visibility,
        "pkgin_visibility": pkgsrc_result["pkgin_visibility"],
        "base_sets_visibility": pkgsrc_result["base_sets_visibility"],
        "pkgsrc_package_count": pkgsrc_result["pkgsrc_package_count"],
        "capability_visibility": capability_visibility,
        "quality_state": quality_state,
        "inferred": False,
    }

    raw_lineage = {
        "raw_payload_sha256": raw_payload_sha256,
        "sysctl_raw": safe_sysctl,
        "dropped_fields": sorted(dropped_fields),
        "suppressed_fields": sorted(suppressed_fields),
    }

    return {
        "valid": True,
        "status": result_status,
        "errors": [],
        "observation": observation,
        "catalog_projection": catalog_projection,
        "capability_visibility": capability_visibility,
        "coverage_row": coverage_row,
        "suppressed_fields": sorted(suppressed_fields),
        "raw_lineage": raw_lineage,
    }


def _build_sanitized_raw_value(
    payload: Mapping[str, Any],
    safe_sysctl: Mapping[str, Any],
    dmi_values: Mapping[str, str],
) -> dict[str, Any]:
    raw_out: dict[str, Any] = {
        "synthetic": bool(payload.get("synthetic", False)),
        "uname": copy.deepcopy(payload.get("uname")),
        "sysctl": dict(safe_sysctl),
        "dmi": dict(dmi_values) if dmi_values else None,
        "fdt": copy.deepcopy(payload.get("fdt")),
        "drvctl": copy.deepcopy(payload.get("drvctl")),
        "pci": copy.deepcopy(payload.get("pci")),
        "usb": copy.deepcopy(payload.get("usb")),
        "pkgsrc": copy.deepcopy(payload.get("pkgsrc")),
        "pkgin": copy.deepcopy(payload.get("pkgin")),
        "base_sets": copy.deepcopy(payload.get("base_sets")),
    }
    dmesg = payload.get("dmesg")
    if isinstance(dmesg, Mapping):
        dmesg_copy = dict(copy.deepcopy(dmesg))
        if isinstance(dmesg_copy.get("raw_text"), str):
            dmesg_copy["raw_text"] = _sanitize_dmesg_text(dmesg_copy["raw_text"])
        raw_out["dmesg"] = dmesg_copy
    else:
        raw_out["dmesg"] = None
    return raw_out


def build_coverage_chart(evaluations: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Chart hardware and pkgsrc visibility by tested NetBSD release/architecture."""
    rows: list[dict[str, Any]] = []
    seen_targets: set[tuple[str, str, str]] = set()

    for item in evaluations:
        if not item.get("valid") or not isinstance(item.get("coverage_row"), Mapping):
            continue
        row = dict(item["coverage_row"])
        rows.append(row)
        seen_targets.add((row["osrelease"], row["machine_port"], row["machine_arch"]))

    untested_or_missing_targets = []
    for key in sorted(TESTED_RELEASE_ARCH_MATRIX):
        if key not in seen_targets:
            untested_or_missing_targets.append(
                {
                    "osrelease": key[0],
                    "machine_port": key[1],
                    "machine_arch": key[2],
                    "hardware_visibility": "unknown",
                    "pkgsrc_visibility": "unknown",
                    "reason": "missing_evaluation_source",
                }
            )

    return {
        "contract": CONTRACT_ID,
        "platform": "NetBSD",
        "platform_matrix_status": PINNED_PLATFORM_MATRIX_STATUS,
        "independent_from_other_bsds": True,
        "rows": rows,
        "missing_tested_targets": untested_or_missing_targets,
    }
