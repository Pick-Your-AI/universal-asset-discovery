"""Parse authorized FreeBSD package and hardware snapshots (Python 3.12+ stdlib only).

Implements UAD-E11-WP14-T01 (#785):
- Distinguishes ``pkg`` package product, version, and origin from base-system
  kernel and userland versions/revisions.
- Distinguishes ``host`` vs ``jail`` execution contexts (never permitting a
  jail to claim physical host hardware ownership).
- Preserves unknown hardware, kernel/userland, and package revisions/origins
  explicitly (``inferred: false``, ``null`` normalized fields, raw lineage
  retained without mutation).
- Suppresses unit-identifying fields (serial numbers, MAC addresses, hostuuid,
  hostid, hostnames, IP addresses) across all input surfaces while keeping
  jail instance IDs (``jid``, ``jail_name``) strictly inside ``user_data``.
- Enforces explicit snapshot authorization and passive Phase 1 discovery
  (compute participation, package/jail mutation, device control, and
  secret-bearing payloads fail closed).

Zero network, subprocess, or live host-filesystem probing is performed.
"""
from __future__ import annotations

from collections.abc import Mapping
import copy
from datetime import datetime
import hashlib
import json
import re
from typing import Any
import uuid

SCHEMA_VERSION = "1.0.0"
COLLECTOR_VERSION = "freebsd-collector-1.0.0"
CONTRACT_ID = "uad.e11.bsd.freebsd"
DEFAULT_SOURCE_ID = "e1114000-0000-4000-8000-000000000014"
PINNED_PLATFORM_MATRIX_STATUS = "not-yet-verified"

#: Pinned FreeBSD official documentation references (checked 2026-12-07 UTC).
PINNED_REFERENCES: dict[str, str] = {
    "freebsd_pkg_query": "https://man.freebsd.org/cgi/man.cgi?query=pkg-query&sektion=8",
    "freebsd_version": "https://man.freebsd.org/cgi/man.cgi?query=freebsd-version&sektion=1",
    "freebsd_uname": "https://man.freebsd.org/cgi/man.cgi?query=uname&sektion=1",
    "freebsd_sysctl": "https://man.freebsd.org/cgi/man.cgi?query=sysctl&sektion=8",
    "freebsd_jail": "https://man.freebsd.org/cgi/man.cgi?query=jail&sektion=8",
    "freebsd_releases": "https://www.freebsd.org/releases/",
}

#: Approved FreeBSD base-system release trains.
APPROVED_FREEBSD_RELEASES: frozenset[str] = frozenset(
    {
        "13.3-RELEASE",
        "13.4-RELEASE",
        "14.1-RELEASE",
        "14.2-RELEASE",
        "14.3-RELEASE",
        "15.0-RELEASE",
    }
)

#: Approved synthetic/reference host hardware profiles keyed by
#: ``(maker_lower, product_lower, revision_lower)``.
#: Unknown or placeholder hardware revisions never match here.
APPROVED_HARDWARE_PROFILES: dict[tuple[str, str, str], dict[str, Any]] = {
    ("freebsd-synth-vendor", "synth-rack-server-g2", "rev-2.1"): {
        "manufacturer": "FreeBSD-Synth-Vendor",
        "product": "Synth-Rack-Server-G2",
        "revision": "rev-2.1",
        "form_factor": "rack_server",
        "supported_arches": ("amd64", "arm64"),
    },
    ("freebsd-synth-vendor", "synth-arm64-board", "rev-1.0"): {
        "manufacturer": "FreeBSD-Synth-Vendor",
        "product": "Synth-ARM64-Board",
        "revision": "rev-1.0",
        "form_factor": "sbc",
        "supported_arches": ("arm64", "aarch64"),
    },
}

PLACEHOLDER_REVISIONS: frozenset[str] = frozenset(
    {
        "to be filled by o.e.m.",
        "not specified",
        "system version",
        "default string",
        "unknown",
        "tbd",
        "n/a",
        "none",
        "null",
    }
)

SUPPORTED_FREEBSD_ARCHES: dict[str, int] = {
    "amd64": 64,
    "arm64": 64,
    "aarch64": 64,
    "i386": 32,
    "armv7": 32,
    "powerpc64le": 64,
    "riscv64": 64,
}

UNSUPPORTED_ARCHES: frozenset[str] = frozenset(
    {"x86_64", "armhf", "armel", "armv6l", "armv7l", "s390x"}
)

#: Unit-identifying field names (case-insensitive) suppressed everywhere.
SUPPRESSED_KEY_NAMES: frozenset[str] = frozenset(
    {
        "serial",
        "serial_number",
        "serial-number",
        "board_serial",
        "chassis_serial",
        "smbios.system.serial",
        "smbios.chassis.serial",
        "smbios.planar.serial",
        "hostuuid",
        "kern.hostuuid",
        "hostid",
        "kern.hostid",
        "machine_id",
        "mac",
        "mac_address",
        "mac_addresses",
        "hwaddr",
        "ether",
        "if_phys_address",
        "hostname",
        "host_name",
        "kern.hostname",
        "jail_hostname",
        "ip_address",
        "ip_addr",
    }
)

#: Unit-scoped fields allowed in user_data observation but forbidden in catalogs.
CATALOG_FORBIDDEN_UNIT_KEYS: frozenset[str] = SUPPRESSED_KEY_NAMES | frozenset(
    {"device_id", "source_id", "tenant_id", "observation_id", "jid", "jail_id", "jail_name"}
)

#: Keys representing active control, mutation, or compute participation (refused).
PASSIVE_VIOLATION_KEYS: frozenset[str] = frozenset(
    {
        "compute_opt_in",
        "start_compute",
        "attach_project",
        "workload",
        "benchmark",
        "device_control",
        "reboot",
        "pkg_install",
        "pkg_upgrade",
        "pkg_delete",
        "jail_create",
        "jail_exec",
        "service_restart",
        "kldload",
        "sysctl_write",
        "scan_network",
        "active_probe",
    }
)

#: Credential-bearing keys refused fail-closed and never echoed.
SECRET_KEYS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "secret",
        "private_key",
        "api_key",
        "auth_token",
        "credentials",
        "passphrase",
        "ssh_key",
    }
)

SYSCTL_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "kern.ostype",
        "kern.osrelease",
        "kern.osrevision",
        "kern.osreldate",
        "kern.version",
        "hw.model",
        "hw.machine",
        "hw.machine_arch",
        "hw.ncpu",
        "hw.physmem",
        "security.jail.jailed",
        "security.jail.jid",
        "security.jail.name",
        "smbios.system.maker",
        "smbios.system.product",
        "smbios.system.version",
        "smbios.bios.version",
    }
)

PKG_ALLOWED_KEYS: frozenset[str] = frozenset(
    {"name", "product", "version", "origin", "abi", "arch", "comment", "automatic", "vital", "locked"}
)

HARDWARE_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "maker",
        "manufacturer",
        "smbios_maker",
        "product",
        "model",
        "smbios_product",
        "revision",
        "board_revision",
        "smbios_version",
        "bios_version",
        "cpu_model",
        "ncpu",
        "physmem_bytes",
    }
)

EXECUTION_CONTEXT_ALLOWED_KEYS: frozenset[str] = frozenset({"jailed", "jid", "jail_name"})

BASE_SYSTEM_ALLOWED_KEYS: frozenset[str] = frozenset(
    {"kernel", "userland", "uname_r", "uname_m", "uname_p", "freebsd_version_k", "freebsd_version_u"}
)

TOP_LEVEL_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "authorized",
        "source_id",
        "device_id",
        "observation_id",
        "observed_at",
        "ingested_at",
        "execution_context",
        "base_system",
        "sysctl",
        "hardware",
        "packages",
        "pkg_abi",
        "network_interfaces",
        "serial_number",
        "mac_address",
        "mac_addresses",
        "machine_id",
        "hostname",
        "hostuuid",
        "hostid",
    }
)

VALID_RECORD_STATUSES: frozenset[str] = frozenset(
    {"complete", "partial", "unknown", "conflicting", "unsupported", "malformed", "rejected"}
)

_UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
_RELEASE_RE = re.compile(
    r"^(?P<major>\d+)\.(?P<minor>\d+)-(?P<branch>RELEASE|STABLE|CURRENT|RC\d*|BETA\d*|ALPHA\d*|PRERELEASE)(?:-(?P<patch>p\d+))?$"
)
_ORIGIN_RE = re.compile(r"^[a-z0-9][a-z0-9._+-]*/[a-z0-9][a-z0-9._+-]*$")
_PKG_VERSION_RE = re.compile(r"^(?P<upstream>.+?)(?:_(?P<rev>\d+))?(?:,(?P<epoch>\d+))?$")


class FreeBSDContractError(ValueError):
    """Raised when a FreeBSD discovery contract invariant is violated."""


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


def _is_suppressed_key(key: str) -> bool:
    lowered = key.strip().lower()
    if lowered in SUPPRESSED_KEY_NAMES:
        return True
    if "." in lowered:
        leaf = lowered.rsplit(".", 1)[-1]
        if leaf in SUPPRESSED_KEY_NAMES:
            return True
    return False


def _scan_forbidden_and_suppressed(
    value: Any,
    path: str,
    errors: list[dict[str, Any]],
    suppressed: list[str],
) -> None:
    """Recursively fail closed on passive/secret keys and collect suppressed paths."""
    if isinstance(value, Mapping):
        for key, child in value.items():
            key_str = str(key)
            lower_key = key_str.lower()
            child_path = f"{path}.{key_str}" if path != "$" else key_str
            if lower_key in PASSIVE_VIOLATION_KEYS:
                errors.append(
                    _error(
                        "passive_discovery_violation",
                        child_path,
                        "passive Phase 1 discovery requires separate opt-in before compute or control",
                    )
                )
            if lower_key in SECRET_KEYS:
                errors.append(
                    _error(
                        "secret_present",
                        child_path,
                        "credentials or private keys are never accepted or stored",
                    )
                )
            if _is_suppressed_key(key_str):
                suppressed.append(child_path)
            _scan_forbidden_and_suppressed(child, child_path, errors, suppressed)
    elif isinstance(value, list):
        for idx, child in enumerate(value):
            _scan_forbidden_and_suppressed(child, f"{path}[{idx}]", errors, suppressed)


def parse_freebsd_release(raw_release: Any) -> dict[str, Any]:
    """Parse a FreeBSD release string (e.g. ``14.2-RELEASE-p1``) without inventing missing parts."""
    if raw_release is None or (isinstance(raw_release, str) and not raw_release.strip()):
        return {
            "raw_release": raw_release,
            "release_train": None,
            "major": None,
            "minor": None,
            "branch": None,
            "patch_level": None,
            "release_status": "missing",
            "approved": False,
            "inferred": False,
        }
    if not isinstance(raw_release, str):
        return {
            "raw_release": raw_release,
            "release_train": None,
            "major": None,
            "minor": None,
            "branch": None,
            "patch_level": None,
            "release_status": "malformed",
            "approved": False,
            "inferred": False,
        }
    cleaned = raw_release.strip()
    match = _RELEASE_RE.fullmatch(cleaned)
    if match is None:
        return {
            "raw_release": raw_release,
            "release_train": None,
            "major": None,
            "minor": None,
            "branch": None,
            "patch_level": None,
            "release_status": "unapproved" if cleaned.lower() != "unknown" else "unknown",
            "approved": False,
            "inferred": False,
        }
    major = int(match.group("major"))
    minor = int(match.group("minor"))
    branch = match.group("branch")
    patch = match.group("patch")
    train = f"{major}.{minor}-{branch}"
    approved = train in APPROVED_FREEBSD_RELEASES
    return {
        "raw_release": raw_release,
        "release_train": train,
        "major": major,
        "minor": minor,
        "branch": branch,
        "patch_level": patch,
        "release_status": "approved" if approved else "unapproved",
        "approved": approved,
        "inferred": False,
    }


def parse_pkg_version(raw_version: Any) -> dict[str, Any]:
    """Parse a FreeBSD ``pkg`` version string into upstream version, portrevision, and epoch."""
    if not isinstance(raw_version, str) or not raw_version.strip():
        return {
            "raw_version": raw_version,
            "version": None,
            "upstream_version": None,
            "port_revision": None,
            "port_epoch": None,
            "version_status": "missing" if raw_version is None or raw_version == "" else "malformed",
            "inferred": False,
        }
    cleaned = raw_version.strip()
    if cleaned.lower() == "unknown":
        return {
            "raw_version": raw_version,
            "version": None,
            "upstream_version": None,
            "port_revision": None,
            "port_epoch": None,
            "version_status": "unknown",
            "inferred": False,
        }
    match = _PKG_VERSION_RE.fullmatch(cleaned)
    if match is None:
        return {
            "raw_version": raw_version,
            "version": cleaned,
            "upstream_version": None,
            "port_revision": None,
            "port_epoch": None,
            "version_status": "malformed",
            "inferred": False,
        }
    rev_raw = match.group("rev")
    epoch_raw = match.group("epoch")
    return {
        "raw_version": raw_version,
        "version": cleaned,
        "upstream_version": match.group("upstream"),
        "port_revision": int(rev_raw) if rev_raw is not None else None,
        "port_epoch": int(epoch_raw) if epoch_raw is not None else None,
        "version_status": "known",
        "inferred": False,
    }


def parse_pkg_origin(raw_origin: Any) -> dict[str, Any]:
    """Validate a FreeBSD ports ``origin`` (``category/port``); never guess missing origin."""
    if raw_origin is None:
        return {
            "raw_origin": None,
            "origin": None,
            "origin_category": None,
            "origin_port": None,
            "origin_status": "unknown_origin",
            "inferred": False,
        }
    if not isinstance(raw_origin, str):
        return {
            "raw_origin": raw_origin,
            "origin": None,
            "origin_category": None,
            "origin_port": None,
            "origin_status": "malformed_origin",
            "inferred": False,
        }
    cleaned = raw_origin.strip()
    if not cleaned or cleaned.lower() in {"unknown", "none", "null", "n/a", "(unknown)"}:
        return {
            "raw_origin": raw_origin,
            "origin": None,
            "origin_category": None,
            "origin_port": None,
            "origin_status": "unknown_origin",
            "inferred": False,
        }
    if not _ORIGIN_RE.fullmatch(cleaned):
        return {
            "raw_origin": raw_origin,
            "origin": None,
            "origin_category": None,
            "origin_port": None,
            "origin_status": "malformed_origin",
            "inferred": False,
        }
    category, port = cleaned.split("/", 1)
    return {
        "raw_origin": raw_origin,
        "origin": cleaned,
        "origin_category": category,
        "origin_port": port,
        "origin_status": "known",
        "inferred": False,
    }


def _parse_sysctl(sysctl_input: Any) -> tuple[dict[str, Any], list[str], list[str], list[dict[str, Any]]]:
    suppressed: list[str] = []
    dropped: list[str] = []
    errors: list[dict[str, Any]] = []
    extracted: dict[str, Any] = {}

    if sysctl_input is None:
        return extracted, suppressed, dropped, errors

    if isinstance(sysctl_input, str):
        for raw_line in sysctl_input.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if ":" in line:
                key_raw, val_raw = line.split(":", 1)
            elif "=" in line:
                key_raw, val_raw = line.split("=", 1)
            else:
                errors.append(_error("malformed_sysctl_line", "sysctl", "expected 'key: value' or 'key=value'"))
                continue
            key = key_raw.strip()
            val = val_raw.strip()
            lower_key = key.lower()
            if lower_key in PASSIVE_VIOLATION_KEYS:
                errors.append(_error("passive_discovery_violation", f"sysctl.{key}", "active sysctl forbidden"))
                continue
            if lower_key in SECRET_KEYS:
                errors.append(_error("secret_present", f"sysctl.{key}", "secret key forbidden"))
                continue
            if _is_suppressed_key(key):
                suppressed.append(f"sysctl.{key}")
            elif key in SYSCTL_ALLOWED_KEYS:
                extracted[key] = val
            else:
                dropped.append(f"sysctl.{key}")
        return extracted, sorted(set(suppressed)), sorted(set(dropped)), errors

    if isinstance(sysctl_input, Mapping):
        for key in sorted(sysctl_input):
            key_str = str(key)
            if _is_suppressed_key(key_str):
                suppressed.append(f"sysctl.{key_str}")
            elif key_str in SYSCTL_ALLOWED_KEYS:
                extracted[key_str] = sysctl_input[key]
            else:
                dropped.append(f"sysctl.{key_str}")
        return extracted, sorted(set(suppressed)), sorted(set(dropped)), errors

    errors.append(_error("invalid_type", "sysctl", "sysctl must be an object, string, or null"))
    return extracted, suppressed, dropped, errors


def _coerce_bool_flag(raw: Any, path: str, errors: list[dict[str, Any]]) -> bool | None:
    if raw is None:
        return None
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, int) and raw in (0, 1):
        return bool(raw)
    if isinstance(raw, str):
        cleaned = raw.strip().lower()
        if cleaned in ("0", "false", "no"):
            return False
        if cleaned in ("1", "true", "yes"):
            return True
    errors.append(_error("invalid_value", path, "jailed flag must be boolean or 0/1"))
    return None


def _coerce_optional_int(raw: Any, path: str, errors: list[dict[str, Any]]) -> int | None:
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return None
    if isinstance(raw, bool):
        errors.append(_error("invalid_type", path, "integer field cannot be boolean"))
        return None
    if isinstance(raw, int):
        return raw
    if isinstance(raw, str):
        try:
            return int(raw.strip())
        except ValueError:
            errors.append(_error("invalid_value", path, "expected integer value"))
            return None
    errors.append(_error("invalid_type", path, "expected integer or null"))
    return None


def resolve_execution_context(
    ctx_input: Any,
    sysctl_safe: Mapping[str, Any],
) -> tuple[dict[str, Any], list[str], list[dict[str, Any]]]:
    """Resolve host vs jail context and detect contradictory signals."""
    dropped: list[str] = []
    errors: list[dict[str, Any]] = []

    ctx_jailed: bool | None = None
    jid: int | None = None
    jail_name: str | None = None

    if ctx_input is not None:
        if not isinstance(ctx_input, Mapping):
            errors.append(_error("invalid_type", "execution_context", "must be an object or null"))
        else:
            for key in sorted(ctx_input):
                if key not in EXECUTION_CONTEXT_ALLOWED_KEYS and not _is_suppressed_key(str(key)):
                    dropped.append(f"execution_context.{key}")
            ctx_jailed = _coerce_bool_flag(ctx_input.get("jailed"), "execution_context.jailed", errors)
            jid = _coerce_optional_int(ctx_input.get("jid"), "execution_context.jid", errors)
            raw_jname = ctx_input.get("jail_name")
            if raw_jname is not None:
                if not isinstance(raw_jname, str):
                    errors.append(_error("invalid_type", "execution_context.jail_name", "must be string or null"))
                elif raw_jname.strip():
                    jail_name = raw_jname.strip()

    sys_jailed = _coerce_bool_flag(
        sysctl_safe.get("security.jail.jailed"), "sysctl.security.jail.jailed", errors
    )
    sys_jid = _coerce_optional_int(sysctl_safe.get("security.jail.jid"), "sysctl.security.jail.jid", errors)
    sys_jname_raw = sysctl_safe.get("security.jail.name")
    sys_jname = sys_jname_raw.strip() if isinstance(sys_jname_raw, str) and sys_jname_raw.strip() else None

    if jid is None:
        jid = sys_jid
    if jail_name is None:
        jail_name = sys_jname

    conflict = False
    if ctx_jailed is not None and sys_jailed is not None and ctx_jailed != sys_jailed:
        conflict = True
    if sys_jid is not None and jid is not None and sys_jid != jid:
        conflict = True

    effective_jailed = ctx_jailed if ctx_jailed is not None else sys_jailed
    if effective_jailed is False and ((jid is not None and jid > 0) or jail_name is not None):
        conflict = True
    if effective_jailed is True and jid is not None and jid <= 0:
        conflict = True

    if conflict:
        context_type = "conflicting"
    elif effective_jailed is True:
        context_type = "jail"
    elif effective_jailed is False:
        context_type = "host"
    elif (jid is not None and jid > 0) or jail_name is not None:
        context_type = "conflicting"
    else:
        context_type = "unknown"

    return (
        {
            "context_type": context_type,
            "jailed": effective_jailed,
            "jid": jid,
            "jail_name": jail_name,
            "inferred": False,
        },
        sorted(set(dropped)),
        errors,
    )


def _normalize_revision_value(raw_rev: Any) -> tuple[str | None, str]:
    """Normalize a kernel or hardware revision while preserving unknown revisions."""
    if raw_rev is None:
        return None, "missing_revision"
    if isinstance(raw_rev, int) and not isinstance(raw_rev, bool):
        return str(raw_rev), "known"
    if not isinstance(raw_rev, str):
        return None, "malformed_revision"
    cleaned = raw_rev.strip()
    if not cleaned:
        return None, "missing_revision"
    if cleaned.lower() in PLACEHOLDER_REVISIONS:
        return None, "unknown_revision"
    return cleaned, "known"


def _parse_base_component(
    comp_input: Any,
    *,
    surface: str,
    fallback_release: Any,
    fallback_revision: Any,
    errors: list[dict[str, Any]],
    dropped: list[str],
    path: str,
) -> dict[str, Any]:
    raw_release = fallback_release
    raw_revision = fallback_revision
    if comp_input is not None:
        if isinstance(comp_input, str):
            raw_release = comp_input
        elif isinstance(comp_input, Mapping):
            allowed = {"version", "release", "revision", "osrevision", "osreldate", "patch_level"}
            for key in sorted(comp_input):
                if key not in allowed and not _is_suppressed_key(str(key)):
                    dropped.append(f"{path}.{key}")
            if "version" in comp_input:
                raw_release = comp_input.get("version")
            elif "release" in comp_input:
                raw_release = comp_input.get("release")
            if "revision" in comp_input:
                raw_revision = comp_input.get("revision")
            elif "osrevision" in comp_input:
                raw_revision = comp_input.get("osrevision")
            elif "osreldate" in comp_input:
                raw_revision = comp_input.get("osreldate")
        else:
            errors.append(_error("invalid_type", path, "must be an object, string, or null"))

    rel_parsed = parse_freebsd_release(raw_release)
    rev_norm, rev_status = _normalize_revision_value(raw_revision)
    if rev_status in ("missing_revision", "unknown_revision"):
        rev_status = "unknown"
    return {
        "collection_surface": surface,
        "raw_release": rel_parsed["raw_release"],
        "release": raw_release.strip() if isinstance(raw_release, str) and raw_release.strip() else None,
        "release_train": rel_parsed["release_train"],
        "major": rel_parsed["major"],
        "minor": rel_parsed["minor"],
        "branch": rel_parsed["branch"],
        "patch_level": rel_parsed["patch_level"],
        "release_status": rel_parsed["release_status"],
        "approved": rel_parsed["approved"],
        "raw_revision": raw_revision,
        "revision": rev_norm,
        "revision_status": rev_status,
        "inferred": False,
    }


def _classify_freebsd_arch(
    kernel_arch: Any,
    userspace_arch: Any,
    pkg_abi: Any,
) -> dict[str, Any]:
    k_norm = kernel_arch.strip().lower() if isinstance(kernel_arch, str) and kernel_arch.strip() else None
    u_norm = userspace_arch.strip().lower() if isinstance(userspace_arch, str) and userspace_arch.strip() else None
    abi_norm = pkg_abi.strip() if isinstance(pkg_abi, str) and pkg_abi.strip() else None

    if (k_norm in UNSUPPORTED_ARCHES) or (u_norm in UNSUPPORTED_ARCHES):
        status = "unsupported"
    elif k_norm is None and u_norm is None:
        status = "unknown"
    elif (k_norm and k_norm not in SUPPORTED_FREEBSD_ARCHES) or (
        u_norm and u_norm not in SUPPORTED_FREEBSD_ARCHES
    ):
        status = "unsupported"
    elif k_norm is not None and u_norm is not None:
        k_canon = "arm64" if k_norm == "aarch64" else k_norm
        u_canon = "arm64" if u_norm == "aarch64" else u_norm
        if k_canon == u_canon:
            status = k_canon
        else:
            status = "mixed_architecture"
    else:
        status = "partial"

    return {
        "kernel_arch": k_norm,
        "userspace_arch": u_norm,
        "pkg_abi": abi_norm,
        "kernel_bits": SUPPORTED_FREEBSD_ARCHES.get(k_norm) if k_norm else None,
        "userspace_bits": SUPPORTED_FREEBSD_ARCHES.get(u_norm) if u_norm else None,
        "architecture_status": status,
    }


def lookup_approved_hardware(
    maker: Any,
    product: Any,
    raw_revision: Any,
    context_type: str,
) -> dict[str, Any]:
    """Resolve FreeBSD hardware profile against ``APPROVED_HARDWARE_PROFILES`` without inference."""
    maker_norm = maker.strip() if isinstance(maker, str) and maker.strip() else None
    product_norm = product.strip() if isinstance(product, str) and product.strip() else None
    rev_norm, rev_status = _normalize_revision_value(raw_revision)

    if context_type == "jail":
        return {
            "hardware_status": "restricted_in_jail",
            "hardware_scope": "jail_cannot_claim_host_hardware",
            "manufacturer": None,
            "product": None,
            "raw_revision": raw_revision,
            "revision": None,
            "revision_status": "restricted_in_jail" if rev_status == "missing_revision" else rev_status,
            "approved": False,
            "inferred": False,
        }

    if rev_status != "known":
        return {
            "hardware_status": "unknown_revision" if rev_status == "unknown_revision" else "missing_revision",
            "hardware_scope": "host" if context_type == "host" else context_type,
            "manufacturer": maker_norm,
            "product": product_norm,
            "raw_revision": raw_revision,
            "revision": None,
            "revision_status": rev_status,
            "approved": False,
            "inferred": False,
        }

    assert rev_norm is not None
    profile = None
    if maker_norm and product_norm and context_type == "host":
        profile = APPROVED_HARDWARE_PROFILES.get(
            (maker_norm.lower(), product_norm.lower(), rev_norm.lower())
        )

    if profile is None:
        return {
            "hardware_status": "unknown_revision",
            "hardware_scope": "host" if context_type == "host" else context_type,
            "manufacturer": maker_norm,
            "product": product_norm,
            "raw_revision": raw_revision,
            "revision": None,
            "revision_status": "unknown_revision",
            "approved": False,
            "inferred": False,
        }

    return {
        "hardware_status": "approved",
        "hardware_scope": "host",
        "manufacturer": profile["manufacturer"],
        "product": profile["product"],
        "raw_revision": raw_revision,
        "revision": profile["revision"],
        "revision_status": "approved",
        "approved": True,
        "inferred": False,
        "form_factor": profile["form_factor"],
        "supported_arches": list(profile["supported_arches"]),
    }


def parse_pkg_entries(
    packages_input: Any,
) -> tuple[list[dict[str, Any]], list[str], list[dict[str, Any]]]:
    """Parse ``pkg`` package entries from structured records or ``pkg query`` lines."""
    entries: list[dict[str, Any]] = []
    dropped: list[str] = []
    errors: list[dict[str, Any]] = []

    if packages_input is None:
        return entries, dropped, errors

    raw_items: list[tuple[int, Any]] = []
    if isinstance(packages_input, str):
        for idx, raw_line in enumerate(packages_input.splitlines()):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if "\t" in line:
                parts = [p.strip() for p in line.split("\t")]
            elif "|" in line:
                parts = [p.strip() for p in line.split("|")]
            else:
                parts = line.split()
            if len(parts) < 2 or not parts[0] or not parts[1]:
                errors.append(
                    _error(
                        "malformed_package_entry",
                        f"packages[{idx}]",
                        "pkg query line requires at least name and version",
                    )
                )
                continue
            if len(parts) > 4:
                errors.append(
                    _error(
                        "malformed_package_entry",
                        f"packages[{idx}]",
                        "pkg query line has unexpected extra columns",
                    )
                )
                continue
            raw_items.append(
                (
                    idx,
                    {
                        "name": parts[0],
                        "version": parts[1],
                        "origin": parts[2] if len(parts) >= 3 else None,
                        "abi": parts[3] if len(parts) >= 4 else None,
                    },
                )
            )
    elif isinstance(packages_input, list):
        raw_items = list(enumerate(packages_input))
    else:
        errors.append(_error("invalid_type", "packages", "packages must be a list, string, or null"))
        return entries, dropped, errors

    for idx, item in raw_items:
        if not isinstance(item, Mapping):
            errors.append(_error("invalid_type", f"packages[{idx}]", "package entry must be an object"))
            continue
        for key in sorted(item):
            key_str = str(key)
            if key_str not in PKG_ALLOWED_KEYS and not _is_suppressed_key(key_str):
                dropped.append(f"packages[{idx}].{key_str}")

        raw_product = item.get("product") if "product" in item else item.get("name")
        if not isinstance(raw_product, str) or not raw_product.strip():
            errors.append(
                _error("malformed_package_entry", f"packages[{idx}].name", "package product/name is required")
            )
            continue
        product = raw_product.strip()

        ver_info = parse_pkg_version(item.get("version"))
        if ver_info["version_status"] in ("missing", "malformed"):
            errors.append(
                _error(
                    "malformed_package_entry",
                    f"packages[{idx}].version",
                    "package version must be a non-empty version string",
                )
            )
            continue

        origin_info = parse_pkg_origin(item.get("origin"))
        abi_raw = item.get("abi")
        abi = abi_raw.strip() if isinstance(abi_raw, str) and abi_raw.strip() else None
        automatic = item.get("automatic") if isinstance(item.get("automatic"), bool) else None
        catalog_admissible = (
            ver_info["version_status"] == "known" and origin_info["origin_status"] == "known"
        )

        entries.append(
            {
                "collection_surface": "pkg",
                "product": product,
                "version": ver_info["version"],
                "raw_version": ver_info["raw_version"],
                "upstream_version": ver_info["upstream_version"],
                "port_revision": ver_info["port_revision"],
                "port_epoch": ver_info["port_epoch"],
                "version_status": ver_info["version_status"],
                "origin": origin_info["origin"],
                "raw_origin": origin_info["raw_origin"],
                "origin_category": origin_info["origin_category"],
                "origin_port": origin_info["origin_port"],
                "origin_status": origin_info["origin_status"],
                "abi": abi,
                "automatic": automatic,
                "inferred": False,
                "catalog_admissible": catalog_admissible,
            }
        )

    return entries, sorted(set(dropped)), errors


def _assert_no_unit_identifiers(node: Any, path: str = "$") -> None:
    if isinstance(node, Mapping):
        for key, value in node.items():
            lower_key = str(key).lower()
            if lower_key in CATALOG_FORBIDDEN_UNIT_KEYS:
                raise FreeBSDContractError(f"catalog projection cannot carry unit field {path}.{key}")
            _assert_no_unit_identifiers(value, f"{path}.{key}")
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _assert_no_unit_identifiers(item, f"{path}[{idx}]")


def _build_catalog_projection(
    *,
    context_result: dict[str, Any],
    hardware_result: dict[str, Any],
    kernel_result: dict[str, Any],
    userland_result: dict[str, Any],
    arch_result: dict[str, Any],
    packages: list[dict[str, Any]],
    kernel_userland_skew: bool,
    userland_newer_than_kernel: bool,
    cpu_model: str | None,
    ncpu: int | None,
    physmem_mb: int | None,
    suppressed_fields: list[str],
) -> dict[str, Any]:
    """Project unit-free ``hardware_catalog`` and ``software_catalog`` payloads."""
    context_type = context_result["context_type"]
    if context_type == "jail":
        hw_blocked_reason: str | None = "jail_context_cannot_claim_host_hardware"
    elif context_type == "conflicting":
        hw_blocked_reason = "jail_context_conflict"
    elif context_type == "unknown":
        hw_blocked_reason = "unknown_execution_context"
    elif not hardware_result["approved"]:
        hw_blocked_reason = hardware_result["revision_status"]
    elif arch_result["architecture_status"] == "unsupported":
        hw_blocked_reason = "unsupported_architecture"
    else:
        hw_blocked_reason = None

    hardware_admissible = hw_blocked_reason is None and hardware_result["approved"]
    if context_type == "jail":
        hardware_catalog = {
            "admissible": False,
            "hardware_scope": "restricted_in_jail",
            "manufacturer": None,
            "product": None,
            "revision": None,
            "revision_status": "restricted_in_jail",
            "inferred": False,
            "arch": arch_result["kernel_arch"],
            "cpu_model": None,
            "ncpu": None,
            "physmem_mb": None,
            "blocked_reason": hw_blocked_reason,
        }
    else:
        hardware_catalog = {
            "admissible": hardware_admissible,
            "hardware_scope": hardware_result["hardware_scope"],
            "manufacturer": hardware_result["manufacturer"],
            "product": hardware_result["product"],
            "revision": hardware_result["revision"],
            "revision_status": hardware_result["revision_status"],
            "inferred": False,
            "arch": arch_result["kernel_arch"],
            "cpu_model": cpu_model,
            "ncpu": ncpu,
            "physmem_mb": physmem_mb,
            "blocked_reason": hw_blocked_reason,
        }

    admissible_packages = [
        {
            "product": pkg["product"],
            "version": pkg["version"],
            "upstream_version": pkg["upstream_version"],
            "port_revision": pkg["port_revision"],
            "port_epoch": pkg["port_epoch"],
            "origin": pkg["origin"],
            "origin_category": pkg["origin_category"],
            "origin_port": pkg["origin_port"],
            "abi": pkg["abi"],
        }
        for pkg in packages
        if pkg["catalog_admissible"]
    ]
    excluded_packages = [
        {
            "product": pkg["product"],
            "version": pkg["version"],
            "origin": pkg["origin"],
            "origin_status": pkg["origin_status"],
            "version_status": pkg["version_status"],
            "inferred": False,
            "exclusion_reason": (
                pkg["origin_status"]
                if pkg["origin_status"] != "known"
                else pkg["version_status"]
            ),
        }
        for pkg in packages
        if not pkg["catalog_admissible"]
    ]

    os_admissible = (
        userland_result["approved"]
        and (kernel_result["approved"] or (context_type == "jail" and kernel_result["release_status"] == "missing"))
        and not userland_newer_than_kernel
        and arch_result["architecture_status"] not in ("unsupported", "unknown")
    )
    packages_all_verified = len(excluded_packages) == 0

    software_catalog = {
        "admissible": os_admissible and packages_all_verified,
        "os_admissible": os_admissible,
        "packages_all_verified": packages_all_verified,
        "os_family": "freebsd",
        "kernel_release": kernel_result["release"],
        "kernel_release_train": kernel_result["release_train"],
        "kernel_release_status": kernel_result["release_status"],
        "kernel_revision": kernel_result["revision"],
        "kernel_revision_status": kernel_result["revision_status"],
        "userland_release": userland_result["release"],
        "userland_release_train": userland_result["release_train"],
        "userland_release_status": userland_result["release_status"],
        "userland_revision": userland_result["revision"],
        "userland_revision_status": userland_result["revision_status"],
        "kernel_userland_skew": kernel_userland_skew,
        "arch": arch_result["userspace_arch"] or arch_result["kernel_arch"],
        "abi": arch_result["pkg_abi"],
        "admissible_packages": admissible_packages,
        "excluded_packages": excluded_packages,
    }

    projection = {
        "hardware_catalog": hardware_catalog,
        "software_catalog": software_catalog,
        "suppressed_fields": list(suppressed_fields),
    }
    _assert_no_unit_identifiers(projection)
    return projection


def parse_freebsd_snapshot(payload: Any) -> dict[str, Any]:
    """Parse an authorized FreeBSD package and hardware snapshot deterministically.

    Never mutates ``payload`` and performs zero network, subprocess, or live
    host-filesystem reads.
    """
    errors: list[dict[str, Any]] = []

    if not isinstance(payload, Mapping):
        return {
            "valid": False,
            "status": "malformed",
            "errors": [_error("invalid_type", "$", "payload must be an object")],
            "observation": None,
            "catalog_projection": None,
            "suppressed_fields": [],
            "raw_lineage": None,
        }

    try:
        canonical_bytes = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    except (TypeError, ValueError):
        return {
            "valid": False,
            "status": "malformed",
            "errors": [_error("invalid_type", "$", "payload must be JSON-serializable")],
            "observation": None,
            "catalog_projection": None,
            "suppressed_fields": [],
            "raw_lineage": None,
        }
    raw_payload_sha256 = hashlib.sha256(canonical_bytes).hexdigest()

    suppressed: list[str] = []
    _scan_forbidden_and_suppressed(payload, "$", errors, suppressed)

    for key in sorted(payload):
        key_str = str(key)
        lower_key = key_str.lower()
        if (
            key_str not in TOP_LEVEL_KEYS
            and lower_key not in PASSIVE_VIOLATION_KEYS
            and lower_key not in SECRET_KEYS
            and not _is_suppressed_key(key_str)
        ):
            errors.append(_error("unknown_extension", key_str, "unknown top-level field; never silently dropped"))

    if "authorized" not in payload or payload.get("authorized") is None:
        errors.append(_error("missing_authorization", "authorized", "authorized=true is required"))
    elif not isinstance(payload.get("authorized"), bool):
        errors.append(_error("invalid_type", "authorized", "authorized must be a boolean"))
    elif payload.get("authorized") is False:
        errors.append(
            _error("unauthorized_snapshot", "authorized", "unauthorized snapshot rejected fail-closed")
        )

    if payload.get("schema_version") != SCHEMA_VERSION:
        errors.append(
            _error("unsupported_schema_version", "schema_version", f"expected {SCHEMA_VERSION!r}")
        )

    source_id = payload.get("source_id", DEFAULT_SOURCE_ID)
    if not _is_valid_uuid(source_id):
        errors.append(_error("invalid_uuid", "source_id", "source_id must be a lowercase UUID"))

    device_id = payload.get("device_id")
    if device_id is None:
        errors.append(_error("missing_field", "device_id", "platform-generated device_id UUID is required"))
    elif not _is_valid_uuid(device_id):
        errors.append(_error("invalid_uuid", "device_id", "device_id must be a lowercase UUID"))

    observation_id = payload.get("observation_id")
    if observation_id is None:
        errors.append(_error("missing_field", "observation_id", "observation_id UUID is required"))
    elif not _is_valid_uuid(observation_id):
        errors.append(_error("invalid_uuid", "observation_id", "observation_id must be a lowercase UUID"))

    observed_at = payload.get("observed_at")
    parsed_observed = _parse_utc(observed_at)
    if observed_at is None:
        errors.append(_error("missing_field", "observed_at", "observed_at is required and never invented"))
    elif parsed_observed is None:
        errors.append(_error("invalid_timestamp", "observed_at", "must be ISO-8601 UTC"))

    ingested_at = payload.get("ingested_at")
    parsed_ingested = _parse_utc(ingested_at)
    if ingested_at is None:
        errors.append(_error("missing_field", "ingested_at", "ingested_at is required and never invented"))
    elif parsed_ingested is None:
        errors.append(_error("invalid_timestamp", "ingested_at", "must be ISO-8601 UTC"))

    if parsed_observed is not None and parsed_ingested is not None and parsed_ingested < parsed_observed:
        errors.append(_error("timestamp_skew", "ingested_at", "ingested_at cannot precede observed_at"))

    sysctl_safe, sysctl_suppressed, sysctl_dropped, sysctl_errors = _parse_sysctl(payload.get("sysctl"))
    errors.extend(sysctl_errors)

    context_result, ctx_dropped, ctx_errors = resolve_execution_context(
        payload.get("execution_context"), sysctl_safe
    )
    errors.extend(ctx_errors)

    base_input = payload.get("base_system")
    base_dropped: list[str] = []
    if base_input is None:
        base_map: Mapping[str, Any] = {}
    elif isinstance(base_input, Mapping):
        base_map = base_input
        for key in sorted(base_map):
            if key not in BASE_SYSTEM_ALLOWED_KEYS and not _is_suppressed_key(str(key)):
                base_dropped.append(f"base_system.{key}")
    else:
        errors.append(_error("invalid_type", "base_system", "base_system must be an object or null"))
        base_map = {}

    kernel_result = _parse_base_component(
        base_map.get("kernel"),
        surface="base_system_kernel",
        fallback_release=base_map.get("freebsd_version_k") or base_map.get("uname_r") or sysctl_safe.get("kern.osrelease"),
        fallback_revision=sysctl_safe.get("kern.osrevision") or sysctl_safe.get("kern.osreldate"),
        errors=errors,
        dropped=base_dropped,
        path="base_system.kernel",
    )
    userland_result = _parse_base_component(
        base_map.get("userland"),
        surface="base_system_userland",
        fallback_release=base_map.get("freebsd_version_u"),
        fallback_revision=None,
        errors=errors,
        dropped=base_dropped,
        path="base_system.userland",
    )

    hw_input = payload.get("hardware")
    hw_dropped: list[str] = []
    if hw_input is None:
        hw_map: Mapping[str, Any] = {}
    elif isinstance(hw_input, Mapping):
        hw_map = hw_input
        for key in sorted(hw_map):
            if key not in HARDWARE_ALLOWED_KEYS and not _is_suppressed_key(str(key)):
                hw_dropped.append(f"hardware.{key}")
    else:
        errors.append(_error("invalid_type", "hardware", "hardware must be an object or null"))
        hw_map = {}

    ncpu = _coerce_optional_int(
        hw_map.get("ncpu") if "ncpu" in hw_map else sysctl_safe.get("hw.ncpu"),
        "hardware.ncpu",
        errors,
    )
    physmem_bytes = _coerce_optional_int(
        hw_map.get("physmem_bytes") if "physmem_bytes" in hw_map else sysctl_safe.get("hw.physmem"),
        "hardware.physmem_bytes",
        errors,
    )
    physmem_mb = physmem_bytes // (1024 * 1024) if physmem_bytes is not None and physmem_bytes >= 0 else None

    packages, pkg_dropped, pkg_errors = parse_pkg_entries(payload.get("packages"))
    errors.extend(pkg_errors)

    net_ifaces = payload.get("network_interfaces")
    if net_ifaces is not None:
        if isinstance(net_ifaces, list):
            for idx, iface in enumerate(net_ifaces):
                prefix = f"network_interfaces[{idx}]"
                already_suppressed = any(s.startswith(prefix) for s in suppressed)
                if isinstance(iface, Mapping):
                    if "address" in iface:
                        suppressed.append(f"{prefix}.address")
                    elif not already_suppressed:
                        suppressed.append(prefix)
                elif not already_suppressed:
                    suppressed.append(prefix)
        else:
            suppressed.append("network_interfaces")

    all_suppressed = sorted(set(suppressed) | set(sysctl_suppressed))
    all_dropped = sorted(set(sysctl_dropped) | set(ctx_dropped) | set(base_dropped) | set(hw_dropped) | set(pkg_dropped))

    if errors:
        has_rejected = any(
            e["code"] in ("passive_discovery_violation", "secret_present", "unauthorized_snapshot")
            for e in errors
        )
        return {
            "valid": False,
            "status": "rejected" if has_rejected else "malformed",
            "errors": errors,
            "observation": None,
            "catalog_projection": None,
            "suppressed_fields": all_suppressed,
            "raw_lineage": {
                "raw_payload_sha256": raw_payload_sha256,
                "suppressed_fields": all_suppressed,
                "dropped_fields": all_dropped,
            },
        }

    maker = hw_map.get("maker") or hw_map.get("manufacturer") or hw_map.get("smbios_maker") or sysctl_safe.get("smbios.system.maker")
    product = hw_map.get("product") or hw_map.get("model") or hw_map.get("smbios_product") or sysctl_safe.get("smbios.system.product")
    raw_hw_rev = (
        hw_map.get("revision")
        if "revision" in hw_map
        else hw_map.get("board_revision")
        if "board_revision" in hw_map
        else hw_map.get("smbios_version")
        if "smbios_version" in hw_map
        else sysctl_safe.get("smbios.system.version")
    )
    hardware_result = lookup_approved_hardware(
        maker, product, raw_hw_rev, context_result["context_type"]
    )
    cpu_model_raw = hw_map.get("cpu_model") or sysctl_safe.get("hw.model")
    cpu_model = cpu_model_raw.strip() if isinstance(cpu_model_raw, str) and cpu_model_raw.strip() else None

    arch_result = _classify_freebsd_arch(
        base_map.get("uname_m") or sysctl_safe.get("hw.machine"),
        base_map.get("uname_p") or sysctl_safe.get("hw.machine_arch"),
        payload.get("pkg_abi"),
    )

    kernel_userland_skew = (
        kernel_result["release"] is not None
        and userland_result["release"] is not None
        and kernel_result["release"] != userland_result["release"]
    )
    userland_newer_than_kernel = (
        kernel_result["major"] is not None
        and userland_result["major"] is not None
        and userland_result["major"] > kernel_result["major"]
    )

    unknown_origin_count = sum(1 for p in packages if p["origin_status"] == "unknown_origin")
    malformed_origin_count = sum(1 for p in packages if p["origin_status"] == "malformed_origin")
    known_origin_count = sum(1 for p in packages if p["origin_status"] == "known")
    admissible_pkg_count = sum(1 for p in packages if p["catalog_admissible"])

    reasons: list[str] = []
    if context_result["context_type"] == "conflicting":
        reasons.append("jail_context_conflict")
    elif context_result["context_type"] == "unknown":
        reasons.append("unknown_execution_context")
    elif context_result["context_type"] == "jail":
        reasons.append("jail_hardware_restricted")

    if hardware_result["revision_status"] == "unknown_revision":
        reasons.append("unknown_hardware_revision")
    elif hardware_result["revision_status"] == "missing_revision" and context_result["context_type"] != "jail":
        reasons.append("missing_hardware_revision")

    if kernel_result["release_status"] == "missing":
        reasons.append("missing_kernel_release")
    elif kernel_result["release_status"] == "unapproved":
        reasons.append("unapproved_kernel_release")
    if kernel_result["revision_status"] == "unknown" and kernel_result["release"] is not None:
        reasons.append("unknown_kernel_revision")

    if userland_result["release_status"] == "missing":
        reasons.append("missing_userland_release")
    elif userland_result["release_status"] == "unapproved":
        reasons.append("unapproved_userland_release")

    if kernel_userland_skew:
        reasons.append("kernel_userland_version_skew")
    if userland_newer_than_kernel:
        reasons.append("unsupported_userland_newer_than_kernel")

    if arch_result["architecture_status"] == "unsupported":
        reasons.append("unsupported_architecture")
    elif arch_result["architecture_status"] in ("unknown", "partial"):
        reasons.append("incomplete_architecture")

    if unknown_origin_count > 0:
        reasons.append("unknown_package_origin")
    if malformed_origin_count > 0:
        reasons.append("malformed_package_origin")
    if all_suppressed:
        reasons.append("unit_identifiers_suppressed")

    if context_result["context_type"] == "conflicting" or userland_newer_than_kernel:
        quality_state = "conflicting"
        record_status = "conflicting"
    elif arch_result["architecture_status"] == "unsupported":
        quality_state = "conflicting"
        record_status = "unsupported"
    elif (
        kernel_result["release_status"] == "missing"
        and userland_result["release_status"] == "missing"
        and not packages
        and hardware_result["revision_status"] in ("missing_revision", "unknown_revision")
    ):
        quality_state = "unknown"
        record_status = "unknown"
    elif (
        reasons
        and any(
            r
            not in ("unit_identifiers_suppressed",)
            for r in reasons
        )
    ):
        quality_state = "partial"
        record_status = "partial"
    else:
        quality_state = "observed"
        record_status = "complete"

    raw_lineage = {
        "raw_payload_sha256": raw_payload_sha256,
        "sysctl_raw": copy.deepcopy(sysctl_safe),
        "base_system_raw": {
            "kernel_release": kernel_result["raw_release"],
            "kernel_revision": kernel_result["raw_revision"],
            "userland_release": userland_result["raw_release"],
            "userland_revision": userland_result["raw_revision"],
        },
        "hardware_raw": {
            "maker": maker,
            "product": product,
            "revision": raw_hw_rev,
            "cpu_model": cpu_model,
            "ncpu": ncpu,
            "physmem_bytes": physmem_bytes,
        },
        "package_origins_raw": [
            {"product": p["product"], "raw_version": p["raw_version"], "raw_origin": p["raw_origin"]}
            for p in packages
        ],
        "suppressed_fields": all_suppressed,
        "dropped_fields": all_dropped,
    }

    normalized_value = {
        "execution_context": context_result,
        "base_system": {
            "kernel": kernel_result,
            "userland": userland_result,
            "kernel_userland_skew": kernel_userland_skew,
            "userland_newer_than_kernel": userland_newer_than_kernel,
        },
        "hardware": {
            **hardware_result,
            "cpu_model": cpu_model if context_result["context_type"] != "jail" else None,
            "ncpu": ncpu if context_result["context_type"] != "jail" else None,
            "physmem_mb": physmem_mb if context_result["context_type"] != "jail" else None,
        },
        "architecture": arch_result,
        "packages": packages,
        "package_summary": {
            "total_count": len(packages),
            "known_origin_count": known_origin_count,
            "unknown_origin_count": unknown_origin_count,
            "malformed_origin_count": malformed_origin_count,
            "catalog_admissible_count": admissible_pkg_count,
        },
        "passive_only": True,
        "compute_opt_in_granted": False,
        "platform_matrix_status": PINNED_PLATFORM_MATRIX_STATUS,
        "suppressed_fields": list(all_suppressed),
    }

    observation = {
        "source_id": str(source_id).lower(),
        "source_record_id": f"freebsd-collector:{raw_payload_sha256[:16]}",
        "device_id": str(device_id).lower(),
        "observation_id": str(observation_id).lower(),
        "observed_at": observed_at,
        "ingested_at": ingested_at,
        "collector_version": COLLECTOR_VERSION,
        "schema_version": SCHEMA_VERSION,
        "raw_value": copy.deepcopy(raw_lineage),
        "normalized_value": normalized_value,
        "catalog_id": None,
        "match_confidence": None,
        "quality": {
            "state": quality_state,
            "reasons": reasons,
        },
    }

    catalog_projection = _build_catalog_projection(
        context_result=context_result,
        hardware_result=hardware_result,
        kernel_result=kernel_result,
        userland_result=userland_result,
        arch_result=arch_result,
        packages=packages,
        kernel_userland_skew=kernel_userland_skew,
        userland_newer_than_kernel=userland_newer_than_kernel,
        cpu_model=cpu_model,
        ncpu=ncpu,
        physmem_mb=physmem_mb,
        suppressed_fields=all_suppressed,
    )

    return {
        "valid": True,
        "status": record_status,
        "errors": [],
        "observation": observation,
        "catalog_projection": catalog_projection,
        "suppressed_fields": all_suppressed,
        "raw_lineage": raw_lineage,
    }
