"""Parse approved OS and board metadata for Raspberry Pi (Python 3.12+ stdlib only).

Implements UAD-E11-WP12-T01 (#783):
- Normalizes board revisions strictly against ``APPROVED_REVISION_TABLE`` (never
  speculatively bit-decodes or infers unlisted revisions).
- Preserves raw payload lineage (``raw_payload_sha256`` and raw non-sensitive
  board/OS/device-tree/architecture fields) without mutation.
- Suppresses unit serial numbers, MAC addresses, machine IDs, and hostnames so
  their values never appear in emitted observations, normalized metadata, error
  details, or shared catalog projections; only suppressed field paths are
  recorded.
- Handles missing device tree, device-tree vs revision conflicts, approved vs
  unapproved OS metadata, and mixed kernel/userspace architectures (e.g.,
  64-bit ``aarch64`` kernel with 32-bit ``armhf`` userspace).
- Enforces passive Phase 1 discovery: compute participation, workload launch,
  device control, and secret-bearing payloads fail closed.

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
COLLECTOR_VERSION = "rpi-collector-1.0.0"
DEFAULT_SOURCE_ID = "e1112000-0000-4000-8000-000000000012"

#: Pinned upstream documentation references (checked 2026-12-07 UTC).
PINNED_REFERENCES: dict[str, str] = {
    "rpi_revision_codes": "https://www.raspberrypi.com/documentation/computers/raspberry-pi.html#raspberry-pi-revision-codes",
    "rpi_device_tree": "https://www.raspberrypi.com/documentation/computers/configuration.html#device-trees-overlays-and-parameters",
    "os_release_spec": "https://www.freedesktop.org/software/systemd/man/latest/os-release.html",
    "debian_multiarch": "https://wiki.debian.org/Multiarch/HOWTO",
}

#: Approved Raspberry Pi board revision lookup table.
#: Only codes listed here may normalize to hardware catalog metadata.
APPROVED_REVISION_TABLE: dict[str, dict[str, Any]] = {
    "0010": {
        "model": "Raspberry Pi Model B+",
        "pcb_revision": "1.2",
        "soc": "BCM2835",
        "memory_mb": 512,
        "manufacturer": "Sony UK",
        "revision_style": "old",
        "dt_compatible_prefixes": ("raspberrypi,model-b-plus", "brcm,bcm2835"),
        "supported_arches": ("armv6l", "armhf", "armel"),
    },
    "a01041": {
        "model": "Raspberry Pi 2 Model B",
        "pcb_revision": "1.1",
        "soc": "BCM2836",
        "memory_mb": 1024,
        "manufacturer": "Sony UK",
        "revision_style": "new",
        "dt_compatible_prefixes": ("raspberrypi,2-model-b", "brcm,bcm2836"),
        "supported_arches": ("armv7l", "armhf", "armel"),
    },
    "a02082": {
        "model": "Raspberry Pi 3 Model B",
        "pcb_revision": "1.2",
        "soc": "BCM2837",
        "memory_mb": 1024,
        "manufacturer": "Sony UK",
        "revision_style": "new",
        "dt_compatible_prefixes": ("raspberrypi,3-model-b", "brcm,bcm2837"),
        "supported_arches": ("aarch64", "arm64", "armv7l", "armhf"),
    },
    "a22082": {
        "model": "Raspberry Pi 3 Model B",
        "pcb_revision": "1.2",
        "soc": "BCM2837",
        "memory_mb": 1024,
        "manufacturer": "Embest",
        "revision_style": "new",
        "dt_compatible_prefixes": ("raspberrypi,3-model-b", "brcm,bcm2837"),
        "supported_arches": ("aarch64", "arm64", "armv7l", "armhf"),
    },
    "a020d3": {
        "model": "Raspberry Pi 3 Model B+",
        "pcb_revision": "1.3",
        "soc": "BCM2837",
        "memory_mb": 1024,
        "manufacturer": "Sony UK",
        "revision_style": "new",
        "dt_compatible_prefixes": ("raspberrypi,3-model-b-plus", "brcm,bcm2837"),
        "supported_arches": ("aarch64", "arm64", "armv7l", "armhf"),
    },
    "9020e0": {
        "model": "Raspberry Pi 3 Model A+",
        "pcb_revision": "1.0",
        "soc": "BCM2837",
        "memory_mb": 512,
        "manufacturer": "Sony UK",
        "revision_style": "new",
        "dt_compatible_prefixes": ("raspberrypi,3-model-a-plus", "brcm,bcm2837"),
        "supported_arches": ("aarch64", "arm64", "armv7l", "armhf"),
    },
    "9000c1": {
        "model": "Raspberry Pi Zero W",
        "pcb_revision": "1.1",
        "soc": "BCM2835",
        "memory_mb": 512,
        "manufacturer": "Sony UK",
        "revision_style": "new",
        "dt_compatible_prefixes": ("raspberrypi,model-zero-w", "brcm,bcm2835"),
        "supported_arches": ("armv6l", "armhf", "armel"),
    },
    "902120": {
        "model": "Raspberry Pi Zero 2 W",
        "pcb_revision": "1.0",
        "soc": "BCM2837",
        "memory_mb": 512,
        "manufacturer": "Sony UK",
        "revision_style": "new",
        "dt_compatible_prefixes": ("raspberrypi,model-zero-2-w", "brcm,bcm2837"),
        "supported_arches": ("aarch64", "arm64", "armv7l", "armhf"),
    },
    "b03111": {
        "model": "Raspberry Pi 4 Model B",
        "pcb_revision": "1.1",
        "soc": "BCM2711",
        "memory_mb": 2048,
        "manufacturer": "Sony UK",
        "revision_style": "new",
        "dt_compatible_prefixes": ("raspberrypi,4-model-b", "brcm,bcm2711"),
        "supported_arches": ("aarch64", "arm64", "armv7l", "armhf"),
    },
    "c03114": {
        "model": "Raspberry Pi 4 Model B",
        "pcb_revision": "1.4",
        "soc": "BCM2711",
        "memory_mb": 4096,
        "manufacturer": "Sony UK",
        "revision_style": "new",
        "dt_compatible_prefixes": ("raspberrypi,4-model-b", "brcm,bcm2711"),
        "supported_arches": ("aarch64", "arm64", "armv7l", "armhf"),
    },
    "d03114": {
        "model": "Raspberry Pi 4 Model B",
        "pcb_revision": "1.4",
        "soc": "BCM2711",
        "memory_mb": 8192,
        "manufacturer": "Sony UK",
        "revision_style": "new",
        "dt_compatible_prefixes": ("raspberrypi,4-model-b", "brcm,bcm2711"),
        "supported_arches": ("aarch64", "arm64", "armv7l", "armhf"),
    },
    "d03115": {
        "model": "Raspberry Pi 4 Model B",
        "pcb_revision": "1.5",
        "soc": "BCM2711",
        "memory_mb": 8192,
        "manufacturer": "Sony UK",
        "revision_style": "new",
        "dt_compatible_prefixes": ("raspberrypi,4-model-b", "brcm,bcm2711"),
        "supported_arches": ("aarch64", "arm64", "armv7l", "armhf"),
    },
    "c03130": {
        "model": "Raspberry Pi 400",
        "pcb_revision": "1.0",
        "soc": "BCM2711",
        "memory_mb": 4096,
        "manufacturer": "Sony UK",
        "revision_style": "new",
        "dt_compatible_prefixes": ("raspberrypi,400", "brcm,bcm2711"),
        "supported_arches": ("aarch64", "arm64", "armv7l", "armhf"),
    },
    "c04170": {
        "model": "Raspberry Pi 5 Model B",
        "pcb_revision": "1.0",
        "soc": "BCM2712",
        "memory_mb": 4096,
        "manufacturer": "Sony UK",
        "revision_style": "new",
        "dt_compatible_prefixes": ("raspberrypi,5-model-b", "brcm,bcm2712"),
        "supported_arches": ("aarch64", "arm64", "armv7l", "armhf"),
    },
    "d04170": {
        "model": "Raspberry Pi 5 Model B",
        "pcb_revision": "1.0",
        "soc": "BCM2712",
        "memory_mb": 8192,
        "manufacturer": "Sony UK",
        "revision_style": "new",
        "dt_compatible_prefixes": ("raspberrypi,5-model-b", "brcm,bcm2712"),
        "supported_arches": ("aarch64", "arm64", "armv7l", "armhf"),
    },
}

#: Approved OS distributions and version IDs for Raspberry Pi.
APPROVED_OS_ALLOWLIST: dict[str, dict[str, Any]] = {
    "raspbian": {
        "family": "debian",
        "approved_versions": ("11", "12", "13"),
    },
    "debian": {
        "family": "debian",
        "approved_versions": ("11", "12", "13"),
    },
    "ubuntu": {
        "family": "ubuntu",
        "approved_versions": ("22.04", "24.04"),
    },
}

#: Allowlisted keys retained from /etc/os-release.
OS_RELEASE_ALLOWED_KEYS = frozenset(
    {"ID", "NAME", "VERSION_ID", "VERSION_CODENAME", "PRETTY_NAME", "ID_LIKE"}
)

#: Allowlisted keys retained from /proc/cpuinfo (Serial is explicitly suppressed).
CPUINFO_ALLOWED_KEYS = frozenset({"Hardware", "Revision", "Model"})

#: Allowlisted keys retained from /proc/device-tree (serial-number is suppressed).
DEVICE_TREE_ALLOWED_KEYS = frozenset({"model", "compatible"})

#: Field names (case-insensitive) suppressed from all emitted records & catalogs.
SUPPRESSED_KEY_NAMES = frozenset(
    {
        "serial",
        "serial_number",
        "serial-number",
        "cpu_serial",
        "board_serial",
        "mac",
        "mac_address",
        "mac_addresses",
        "eth_mac",
        "eth0_mac",
        "wlan_mac",
        "wlan0_mac",
        "hwaddr",
        "if_phys_address",
        "machine_id",
        "hostname",
        "host_name",
    }
)

#: Keys representing active control / compute participation (refused in Phase 1).
PASSIVE_VIOLATION_KEYS = frozenset(
    {
        "compute_opt_in",
        "start_compute",
        "attach_project",
        "workload",
        "benchmark",
        "device_control",
        "reboot",
        "overclock",
        "eeprom_write",
        "gpio_write",
        "scan_network",
        "active_probe",
    }
)

#: Credential-bearing keys refused fail-closed and never stored or echoed.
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

KERNEL_ARCH_BITS: dict[str, int] = {
    "aarch64": 64,
    "arm64": 64,
    "armv7l": 32,
    "armv7hl": 32,
    "armv6l": 32,
}

USERSPACE_ARCH_BITS: dict[str, int] = {
    "arm64": 64,
    "aarch64": 64,
    "armhf": 32,
    "armv7l": 32,
    "armel": 32,
    "armv6l": 32,
}

UNSUPPORTED_ARCHES = frozenset(
    {"x86_64", "amd64", "i386", "i686", "riscv64", "s390x", "ppc64le"}
)

TOP_LEVEL_KEYS = frozenset(
    {
        "schema_version",
        "source_id",
        "device_id",
        "observation_id",
        "observed_at",
        "ingested_at",
        "cpuinfo",
        "device_tree",
        "os_release",
        "architecture",
        "network_interfaces",
        "serial_number",
        "mac_address",
        "mac_addresses",
        "machine_id",
        "hostname",
    }
)

ARCH_KEYS = frozenset({"kernel_arch", "userspace_arch"})

VALID_RECORD_STATUSES = frozenset(
    {"complete", "partial", "unknown", "conflicting", "unsupported", "malformed", "rejected"}
)

_HEX_RE = re.compile(r"^[0-9a-f]{4,8}$")
_UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")


class RpiContractError(ValueError):
    """Raised when a Raspberry Pi metadata contract invariant is violated."""


def _error(code: str, path: str, detail: str | None = None) -> dict[str, Any]:
    entry: dict[str, Any] = {"code": code, "path": path}
    if detail:
        entry["detail"] = detail
    return entry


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


def _clean_dt_string(value: str) -> str:
    return value.replace("\x00", "").strip()


def normalize_revision_code(raw_revision: Any) -> tuple[str | None, str]:
    """Normalize a raw revision string to canonical lowercase hex without decoding.

    Returns ``(normalized_hex, status)`` where status is ``"ok"``, ``"missing"``,
    or ``"malformed"``.
    """
    if raw_revision is None:
        return None, "missing"
    if not isinstance(raw_revision, str):
        return None, "malformed"
    cleaned = raw_revision.strip().lower()
    if not cleaned:
        return None, "missing"
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    if not _HEX_RE.fullmatch(cleaned):
        return None, "malformed"
    # Canonicalize padded 8-hex representations like "00c03114" -> "c03114"
    # while keeping 4-hex old-style codes like "0010" intact.
    stripped = cleaned.lstrip("0")
    if not stripped:
        return None, "malformed"
    if len(stripped) <= 4:
        return stripped.zfill(4), "ok"
    return stripped, "ok"


def lookup_approved_revision(raw_revision: Any) -> dict[str, Any]:
    """Resolve a raw board revision strictly against ``APPROVED_REVISION_TABLE``.

    Unknown revisions are never bitwise-decoded or guessed: ``inferred`` is
    always ``False`` and ``board`` remains ``None``.
    """
    normalized, parse_status = normalize_revision_code(raw_revision)
    if parse_status == "missing":
        return {
            "raw_revision": raw_revision,
            "normalized_code": None,
            "revision_status": "missing",
            "approved": False,
            "inferred": False,
            "board": None,
        }
    if parse_status == "malformed":
        return {
            "raw_revision": raw_revision,
            "normalized_code": None,
            "revision_status": "malformed",
            "approved": False,
            "inferred": False,
            "board": None,
        }
    assert normalized is not None
    entry = APPROVED_REVISION_TABLE.get(normalized)
    if entry is None:
        return {
            "raw_revision": raw_revision,
            "normalized_code": normalized,
            "revision_status": "unknown_revision",
            "approved": False,
            "inferred": False,
            "board": None,
        }
    return {
        "raw_revision": raw_revision,
        "normalized_code": normalized,
        "revision_status": "approved",
        "approved": True,
        "inferred": False,
        "board": {
            "model": entry["model"],
            "pcb_revision": entry["pcb_revision"],
            "soc": entry["soc"],
            "memory_mb": entry["memory_mb"],
            "manufacturer": entry["manufacturer"],
            "revision_style": entry["revision_style"],
            "dt_compatible_prefixes": list(entry["dt_compatible_prefixes"]),
            "supported_arches": list(entry["supported_arches"]),
        },
    }


def _parse_cpuinfo(cpuinfo: Any) -> tuple[dict[str, Any], list[str], list[str], list[dict[str, Any]]]:
    """Extract safe cpuinfo fields and suppress serials without echoing them."""
    suppressed: list[str] = []
    dropped: list[str] = []
    errors: list[dict[str, Any]] = []
    extracted: dict[str, Any] = {}

    if cpuinfo is None:
        return extracted, suppressed, dropped, errors

    if isinstance(cpuinfo, str):
        for raw_line in cpuinfo.splitlines():
            line = raw_line.strip()
            if not line or ":" not in line:
                continue
            key_raw, val_raw = line.split(":", 1)
            key = key_raw.strip()
            val = val_raw.strip()
            lower_key = key.lower()
            if lower_key in SUPPRESSED_KEY_NAMES:
                suppressed.append(f"cpuinfo.{key}")
            elif key in CPUINFO_ALLOWED_KEYS:
                extracted[key] = val
            else:
                dropped.append(f"cpuinfo.{key}")
        return extracted, sorted(set(suppressed)), sorted(set(dropped)), errors

    if isinstance(cpuinfo, Mapping):
        for key in sorted(cpuinfo):
            val = cpuinfo[key]
            lower_key = str(key).lower()
            if lower_key in SUPPRESSED_KEY_NAMES:
                suppressed.append(f"cpuinfo.{key}")
            elif key in CPUINFO_ALLOWED_KEYS:
                extracted[key] = val
            else:
                dropped.append(f"cpuinfo.{key}")
        return extracted, sorted(set(suppressed)), sorted(set(dropped)), errors

    errors.append(_error("invalid_type", "cpuinfo", "cpuinfo must be an object, string, or null"))
    return extracted, suppressed, dropped, errors


def _parse_device_tree(dt_input: Any) -> tuple[dict[str, Any], list[str], list[str], list[dict[str, Any]]]:
    """Parse device-tree metadata; handle missing DT and suppress serial-number."""
    suppressed: list[str] = []
    dropped: list[str] = []
    errors: list[dict[str, Any]] = []

    if dt_input is None:
        return (
            {
                "device_tree_status": "missing",
                "model": None,
                "compatible": [],
                "raw": None,
            },
            suppressed,
            dropped,
            errors,
        )

    if not isinstance(dt_input, Mapping):
        errors.append(_error("invalid_type", "device_tree", "device_tree must be an object or null"))
        return (
            {
                "device_tree_status": "malformed",
                "model": None,
                "compatible": [],
                "raw": None,
            },
            suppressed,
            dropped,
            errors,
        )

    if not dt_input:
        return (
            {
                "device_tree_status": "missing",
                "model": None,
                "compatible": [],
                "raw": {},
            },
            suppressed,
            dropped,
            errors,
        )

    raw_safe: dict[str, Any] = {}
    model: str | None = None
    compatible: list[str] = []
    malformed = False

    for key in sorted(dt_input):
        val = dt_input[key]
        if str(key).lower() in SUPPRESSED_KEY_NAMES:
            suppressed.append(f"device_tree.{key}")
            continue
        if key not in DEVICE_TREE_ALLOWED_KEYS:
            dropped.append(f"device_tree.{key}")
            continue

        if key == "model":
            raw_safe["model"] = val
            if val is None:
                model = None
            elif isinstance(val, str):
                cleaned = _clean_dt_string(val)
                model = cleaned if cleaned else None
            else:
                malformed = True
                errors.append(_error("invalid_type", "device_tree.model", "must be a string or null"))
        elif key == "compatible":
            raw_safe["compatible"] = val
            if isinstance(val, str):
                parts = [p.strip() for p in val.split("\x00") if p.strip()]
                compatible = parts
            elif isinstance(val, list) and all(isinstance(item, str) for item in val):
                compatible = [_clean_dt_string(item) for item in val if _clean_dt_string(item)]
            else:
                malformed = True
                errors.append(
                    _error("invalid_type", "device_tree.compatible", "must be a string or list of strings")
                )

    if malformed:
        dt_status = "malformed"
    elif model is None and not compatible:
        dt_status = "missing"
    else:
        dt_status = "present"

    return (
        {
            "device_tree_status": dt_status,
            "model": model,
            "compatible": compatible,
            "raw": raw_safe,
        },
        sorted(set(suppressed)),
        sorted(set(dropped)),
        errors,
    )


def _parse_os_release(os_input: Any) -> tuple[dict[str, Any], list[str], list[dict[str, Any]]]:
    """Parse approved OS release fields from dict or /etc/os-release text."""
    dropped: list[str] = []
    errors: list[dict[str, Any]] = []

    if os_input is None:
        return (
            {
                "os_approval_status": "missing",
                "approved": False,
                "os_id": None,
                "name": None,
                "version_id": None,
                "version_codename": None,
                "pretty_name": None,
                "id_like": None,
                "raw": None,
            },
            dropped,
            errors,
        )

    parsed_raw: dict[str, Any] = {}
    if isinstance(os_input, str):
        for raw_line in os_input.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key_raw, val_raw = line.split("=", 1)
            key = key_raw.strip()
            val = val_raw.strip()
            if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
                val = val[1:-1]
            if key in OS_RELEASE_ALLOWED_KEYS:
                parsed_raw[key] = val
            else:
                dropped.append(f"os_release.{key}")
    elif isinstance(os_input, Mapping):
        for key in sorted(os_input):
            if key in OS_RELEASE_ALLOWED_KEYS:
                val = os_input[key]
                if val is not None and not isinstance(val, str):
                    errors.append(_error("invalid_type", f"os_release.{key}", "must be a string or null"))
                    return (
                        {
                            "os_approval_status": "malformed",
                            "approved": False,
                            "os_id": None,
                            "name": None,
                            "version_id": None,
                            "version_codename": None,
                            "pretty_name": None,
                            "id_like": None,
                            "raw": None,
                        },
                        sorted(set(dropped)),
                        errors,
                    )
                parsed_raw[key] = val
            else:
                dropped.append(f"os_release.{key}")
    else:
        errors.append(_error("invalid_type", "os_release", "os_release must be an object, string, or null"))
        return (
            {
                "os_approval_status": "malformed",
                "approved": False,
                "os_id": None,
                "name": None,
                "version_id": None,
                "version_codename": None,
                "pretty_name": None,
                "id_like": None,
                "raw": None,
            },
            dropped,
            errors,
        )

    if not parsed_raw:
        return (
            {
                "os_approval_status": "missing",
                "approved": False,
                "os_id": None,
                "name": None,
                "version_id": None,
                "version_codename": None,
                "pretty_name": None,
                "id_like": None,
                "raw": {},
            },
            sorted(set(dropped)),
            errors,
        )

    os_id = parsed_raw.get("ID")
    os_id_norm = os_id.strip().lower() if isinstance(os_id, str) and os_id.strip() else None
    version_id = parsed_raw.get("VERSION_ID")
    version_norm = version_id.strip() if isinstance(version_id, str) and version_id.strip() else None

    if os_id_norm is None:
        approval_status = "malformed"
        approved = False
    else:
        policy_entry = APPROVED_OS_ALLOWLIST.get(os_id_norm)
        if policy_entry is not None and version_norm in policy_entry["approved_versions"]:
            approval_status = "approved"
            approved = True
        else:
            approval_status = "unapproved"
            approved = False

    return (
        {
            "os_approval_status": approval_status,
            "approved": approved,
            "os_id": os_id_norm,
            "name": parsed_raw.get("NAME"),
            "version_id": version_norm,
            "version_codename": parsed_raw.get("VERSION_CODENAME"),
            "pretty_name": parsed_raw.get("PRETTY_NAME"),
            "id_like": parsed_raw.get("ID_LIKE"),
            "raw": parsed_raw,
        },
        sorted(set(dropped)),
        errors,
    )


def classify_architecture(kernel_arch: Any, userspace_arch: Any) -> dict[str, Any]:
    """Classify kernel + userspace architecture, detecting mixed 64/32 setups."""
    k_norm = kernel_arch.strip().lower() if isinstance(kernel_arch, str) and kernel_arch.strip() else None
    u_norm = userspace_arch.strip().lower() if isinstance(userspace_arch, str) and userspace_arch.strip() else None

    if (k_norm in UNSUPPORTED_ARCHES) or (u_norm in UNSUPPORTED_ARCHES):
        return {
            "kernel_arch": k_norm,
            "userspace_arch": u_norm,
            "kernel_bits": None,
            "userspace_bits": None,
            "mixed_architecture": False,
            "architecture_status": "unsupported",
        }

    k_bits = KERNEL_ARCH_BITS.get(k_norm) if k_norm else None
    u_bits = USERSPACE_ARCH_BITS.get(u_norm) if u_norm else None

    if k_norm is None or u_norm is None:
        return {
            "kernel_arch": k_norm,
            "userspace_arch": u_norm,
            "kernel_bits": k_bits,
            "userspace_bits": u_bits,
            "mixed_architecture": False,
            "architecture_status": "unknown",
        }

    if k_bits is None or u_bits is None:
        return {
            "kernel_arch": k_norm,
            "userspace_arch": u_norm,
            "kernel_bits": k_bits,
            "userspace_bits": u_bits,
            "mixed_architecture": False,
            "architecture_status": "unsupported",
        }

    if k_bits == 64 and u_bits == 32:
        return {
            "kernel_arch": k_norm,
            "userspace_arch": u_norm,
            "kernel_bits": 64,
            "userspace_bits": 32,
            "mixed_architecture": True,
            "architecture_status": "mixed_64_kernel_32_userspace",
        }

    if k_bits == 32 and u_bits == 64:
        return {
            "kernel_arch": k_norm,
            "userspace_arch": u_norm,
            "kernel_bits": 32,
            "userspace_bits": 64,
            "mixed_architecture": True,
            "architecture_status": "unsupported",
        }

    if k_bits == 64 and u_bits == 64:
        return {
            "kernel_arch": k_norm,
            "userspace_arch": u_norm,
            "kernel_bits": 64,
            "userspace_bits": 64,
            "mixed_architecture": False,
            "architecture_status": "arm64",
        }

    return {
        "kernel_arch": k_norm,
        "userspace_arch": u_norm,
        "kernel_bits": 32,
        "userspace_bits": 32,
        "mixed_architecture": False,
        "architecture_status": "armhf",
    }


def _scan_forbidden_and_suppressed(
    value: Any,
    path: str,
    errors: list[dict[str, Any]],
    suppressed: list[str],
) -> None:
    """Recursively fail-closed on active-control/secrets and collect unit IDs."""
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
            if lower_key in SUPPRESSED_KEY_NAMES:
                suppressed.append(child_path)
            _scan_forbidden_and_suppressed(child, child_path, errors, suppressed)
    elif isinstance(value, list):
        for index, child in enumerate(value):
            _scan_forbidden_and_suppressed(child, f"{path}[{index}]", errors, suppressed)


def _check_dt_board_match(
    rev_result: dict[str, Any],
    dt_result: dict[str, Any],
) -> str:
    if dt_result["device_tree_status"] != "present" or not rev_result["approved"]:
        return "unverified"
    board = rev_result["board"]
    assert board is not None
    expected_prefixes = set(board["dt_compatible_prefixes"])
    compatible = dt_result["compatible"]
    if not compatible:
        return "unverified"
    # The primary board compatible string (e.g. "raspberrypi,4-model-b") must match
    # the approved revision entry's board compatible prefix, not contradict it.
    board_compat = expected_prefixes & set(compatible)
    if board_compat and compatible[0] in expected_prefixes:
        return "matched"
    return "mismatch"


def _build_catalog_projection(
    *,
    rev_result: dict[str, Any],
    os_result: dict[str, Any],
    arch_result: dict[str, Any],
    dt_match: str,
    suppressed_fields: list[str],
) -> dict[str, Any]:
    """Project catalog-safe hardware/software metadata, strictly unit-free."""
    board = rev_result["board"]
    if rev_result["approved"] and board is not None:
        hardware_catalog = {
            "admissible": dt_match != "mismatch",
            "revision_code": rev_result["normalized_code"],
            "revision_status": rev_result["revision_status"],
            "manufacturer": board["manufacturer"],
            "model": board["model"],
            "pcb_revision": board["pcb_revision"],
            "soc": board["soc"],
            "memory_mb": board["memory_mb"],
            "device_tree_board_match": dt_match,
            "inferred": False,
        }
    else:
        hardware_catalog = {
            "admissible": False,
            "revision_code": rev_result["normalized_code"],
            "revision_status": rev_result["revision_status"],
            "manufacturer": None,
            "model": None,
            "pcb_revision": None,
            "soc": None,
            "memory_mb": None,
            "device_tree_board_match": dt_match,
            "inferred": False,
        }

    software_catalog = {
        "admissible": os_result["approved"] and arch_result["architecture_status"] != "unsupported",
        "os_id": os_result["os_id"],
        "name": os_result["name"],
        "version_id": os_result["version_id"],
        "version_codename": os_result["version_codename"],
        "pretty_name": os_result["pretty_name"],
        "os_approval_status": os_result["os_approval_status"],
        "kernel_arch": arch_result["kernel_arch"],
        "userspace_arch": arch_result["userspace_arch"],
        "kernel_bits": arch_result["kernel_bits"],
        "userspace_bits": arch_result["userspace_bits"],
        "mixed_architecture": arch_result["mixed_architecture"],
        "architecture_status": arch_result["architecture_status"],
    }

    projection = {
        "hardware_catalog": hardware_catalog,
        "software_catalog": software_catalog,
        "suppressed_fields": list(suppressed_fields),
    }
    _assert_no_unit_identifiers(projection)
    return projection


def _assert_no_unit_identifiers(node: Any, path: str = "$") -> None:
    if isinstance(node, Mapping):
        for key, value in node.items():
            lower_key = str(key).lower()
            if lower_key in SUPPRESSED_KEY_NAMES or lower_key in {"device_id", "tenant_id", "source_id"}:
                raise RpiContractError(f"catalog projection cannot carry unit field {path}.{key}")
            _assert_no_unit_identifiers(value, f"{path}.{key}")
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _assert_no_unit_identifiers(item, f"{path}[{idx}]")


def parse_rpi_metadata(payload: Any) -> dict[str, Any]:
    """Parse and normalize Raspberry Pi OS and board metadata deterministically.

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

    # Compute cryptographic lineage over the original input before suppression.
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
        lower_key = str(key).lower()
        if (
            key not in TOP_LEVEL_KEYS
            and lower_key not in PASSIVE_VIOLATION_KEYS
            and lower_key not in SECRET_KEYS
            and lower_key not in SUPPRESSED_KEY_NAMES
        ):
            errors.append(_error("unknown_extension", str(key), "unknown top-level field; never silently dropped"))

    if payload.get("schema_version") != SCHEMA_VERSION:
        errors.append(
            _error(
                "unsupported_schema_version",
                "schema_version",
                f"expected {SCHEMA_VERSION!r}",
            )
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

    cpuinfo_safe, cpu_suppressed, cpu_dropped, cpu_errors = _parse_cpuinfo(payload.get("cpuinfo"))
    dt_result, dt_suppressed, dt_dropped, dt_errors = _parse_device_tree(payload.get("device_tree"))
    os_result, os_dropped, os_errors = _parse_os_release(payload.get("os_release"))
    errors.extend(cpu_errors)
    errors.extend(dt_errors)
    errors.extend(os_errors)

    arch_raw = payload.get("architecture")
    if arch_raw is None:
        arch_result = classify_architecture(None, None)
        arch_lineage: Any = None
    elif not isinstance(arch_raw, Mapping):
        errors.append(_error("invalid_type", "architecture", "architecture must be an object or null"))
        arch_result = classify_architecture(None, None)
        arch_lineage = None
    else:
        for arch_key in sorted(arch_raw):
            if arch_key not in ARCH_KEYS:
                errors.append(
                    _error("unknown_extension", f"architecture.{arch_key}", "unknown architecture field")
                )
        arch_result = classify_architecture(
            arch_raw.get("kernel_arch"),
            arch_raw.get("userspace_arch"),
        )
        arch_lineage = {
            "kernel_arch": arch_raw.get("kernel_arch"),
            "userspace_arch": arch_raw.get("userspace_arch"),
        }

    # Suppress network interface entries if provided (never retain MACs).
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

    all_suppressed = sorted(set(suppressed) | set(cpu_suppressed) | set(dt_suppressed))
    all_dropped = sorted(set(cpu_dropped) | set(dt_dropped) | set(os_dropped))

    # Fail closed on any passive violation, secret, or schema/input contract error.
    if errors:
        has_passive_or_secret = any(
            e["code"] in ("passive_discovery_violation", "secret_present") for e in errors
        )
        return {
            "valid": False,
            "status": "rejected" if has_passive_or_secret else "malformed",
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

    raw_revision = cpuinfo_safe.get("Revision")
    rev_result = lookup_approved_revision(raw_revision)
    dt_match = _check_dt_board_match(rev_result, dt_result)

    reasons: list[str] = []
    if rev_result["revision_status"] == "unknown_revision":
        reasons.append("unknown_board_revision")
    elif rev_result["revision_status"] == "missing":
        reasons.append("missing_board_revision")
    elif rev_result["revision_status"] == "malformed":
        reasons.append("malformed_board_revision")

    if dt_result["device_tree_status"] == "missing":
        reasons.append("missing_device_tree")
    elif dt_result["device_tree_status"] == "malformed":
        reasons.append("malformed_device_tree")

    if dt_match == "mismatch":
        reasons.append("device_tree_revision_mismatch")

    if os_result["os_approval_status"] == "unapproved":
        reasons.append("unapproved_os")
    elif os_result["os_approval_status"] == "missing":
        reasons.append("missing_os_release")
    elif os_result["os_approval_status"] == "malformed":
        reasons.append("malformed_os_release")

    if arch_result["architecture_status"] == "mixed_64_kernel_32_userspace":
        reasons.append("mixed_architecture")
    elif arch_result["architecture_status"] == "unsupported":
        reasons.append("unsupported_architecture")
    elif arch_result["architecture_status"] == "unknown":
        reasons.append("unknown_architecture")

    if rev_result["approved"] and arch_result["kernel_arch"] is not None:
        supported_arches = set(rev_result["board"]["supported_arches"])
        if arch_result["kernel_arch"] not in supported_arches:
            reasons.append("board_architecture_mismatch")

    if all_suppressed:
        reasons.append("serial_and_mac_suppressed")

    # Determine explicit quality.state and overall record status.
    if dt_match == "mismatch" or arch_result["architecture_status"] == "unsupported" or "board_architecture_mismatch" in reasons:
        quality_state = "conflicting"
        record_status = "unsupported" if arch_result["architecture_status"] == "unsupported" else "conflicting"
    elif rev_result["revision_status"] in ("unknown_revision", "missing") and dt_result["device_tree_status"] == "missing" and os_result["os_approval_status"] == "missing":
        quality_state = "unknown"
        record_status = "unknown"
    elif rev_result["revision_status"] == "unknown_revision":
        quality_state = "unknown"
        record_status = "unknown"
    elif any(
        r in reasons
        for r in (
            "missing_board_revision",
            "malformed_board_revision",
            "missing_device_tree",
            "malformed_device_tree",
            "unapproved_os",
            "missing_os_release",
            "malformed_os_release",
            "mixed_architecture",
            "unknown_architecture",
        )
    ):
        quality_state = "partial"
        record_status = "partial"
    else:
        quality_state = "observed"
        record_status = "complete"

    raw_lineage = {
        "raw_payload_sha256": raw_payload_sha256,
        "board_raw": {
            "cpuinfo": copy.deepcopy(cpuinfo_safe),
            "revision_raw": raw_revision,
        },
        "device_tree_raw": copy.deepcopy(dt_result["raw"]),
        "os_release_raw": copy.deepcopy(os_result["raw"]),
        "architecture_raw": copy.deepcopy(arch_lineage),
        "suppressed_fields": all_suppressed,
        "dropped_fields": all_dropped,
    }

    board_norm = rev_result["board"]
    normalized_value = {
        "board": {
            "revision_code": rev_result["normalized_code"],
            "revision_status": rev_result["revision_status"],
            "inferred": False,
            "model": board_norm["model"] if board_norm else None,
            "pcb_revision": board_norm["pcb_revision"] if board_norm else None,
            "soc": board_norm["soc"] if board_norm else None,
            "memory_mb": board_norm["memory_mb"] if board_norm else None,
            "manufacturer": board_norm["manufacturer"] if board_norm else None,
            "device_tree_status": dt_result["device_tree_status"],
            "device_tree_model": dt_result["model"],
            "device_tree_compatible": list(dt_result["compatible"]),
            "device_tree_board_match": dt_match,
        },
        "os": {
            "os_approval_status": os_result["os_approval_status"],
            "os_id": os_result["os_id"],
            "name": os_result["name"],
            "version_id": os_result["version_id"],
            "version_codename": os_result["version_codename"],
            "pretty_name": os_result["pretty_name"],
            "id_like": os_result["id_like"],
        },
        "architecture": copy.deepcopy(arch_result),
        "passive_only": True,
        "compute_opt_in_granted": False,
        "suppressed_fields": list(all_suppressed),
    }

    source_record_id = f"rpi-collector:{raw_payload_sha256[:16]}"
    observation = {
        "source_id": str(source_id).lower(),
        "source_record_id": source_record_id,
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
        rev_result=rev_result,
        os_result=os_result,
        arch_result=arch_result,
        dt_match=dt_match,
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
