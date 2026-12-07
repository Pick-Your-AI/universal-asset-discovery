"""Define ARM embedded adapter profiles without a universal package probe.

Implements UAD-E11-WP13-T01 (#784):
- Separates three independent channels: ``board``, ``cpu_abi`` (ARM32 vs ARM64),
  and ``firmware_software`` (firmware layer vs distribution/package channel).
- Never runs or assumes a universal package probe: raw firmware without a
  package manager records ``package_manager: "none"`` and ``unavailable``
  package inventory while preserving firmware metadata.
- Unsupported or unrecognized distributions emit an explicit
  ``capability_only`` result (``collection_mode: "capability_only"``) rather
  than failing or probing arbitrary package managers.
- Ambiguous board inputs (multiple matching board profiles, generic SoC-only
  device-tree compatibles, or conflicting board vs device-tree claims) resolve
  explicitly as ``board_status: "ambiguous"`` with ``inferred: false``.
- Preserves raw payload lineage (``raw_payload_sha256`` and non-sensitive raw
  channel data), suppresses unit-identifying serials/MACs/chip IDs, enforces
  PostgreSQL three-collection separation, and fails closed on active-control,
  universal-probe, or secret-bearing payloads.

Python 3.12+ standard library only; 100% offline.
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
COLLECTOR_VERSION = "arm-embedded-adapter-1.0.0"
DEFAULT_SOURCE_ID = "e1113000-0000-4000-8000-000000000013"

#: Pinned upstream specifications (checked 2026-12-07 UTC).
PINNED_REFERENCES: dict[str, str] = {
    "arm_aapcs64": "https://github.com/ARM-software/abi-aa/blob/main/aapcs64/aapcs64.rst",
    "arm_aapcs32": "https://github.com/ARM-software/abi-aa/blob/main/aapcs32/aapcs32.rst",
    "devicetree_spec": "https://www.devicetree.org/specifications/",
    "os_release_spec": "https://www.freedesktop.org/software/systemd/man/latest/os-release.html",
    "debian_multiarch": "https://wiki.debian.org/Multiarch/HOWTO",
}

#: Approved ARM embedded board profiles indexed by canonical board_id.
APPROVED_BOARD_PROFILES: dict[str, dict[str, Any]] = {
    "beaglebone-black": {
        "vendor": "BeagleBoard.org",
        "model": "BeagleBone Black",
        "soc": "AM3358",
        "board_class": "sbc_linux",
        "dt_compatible_prefixes": ("ti,am335x-bone-black",),
        "supported_arch_families": ("arm32",),
    },
    "beaglebone-green": {
        "vendor": "Seeed Studio",
        "model": "BeagleBone Green",
        "soc": "AM3358",
        "board_class": "sbc_linux",
        "dt_compatible_prefixes": ("ti,am335x-bone-green",),
        "supported_arch_families": ("arm32",),
    },
    "nxp-imx8mp-evk": {
        "vendor": "NXP Semiconductors",
        "model": "i.MX8M Plus EVK",
        "soc": "i.MX8MP",
        "board_class": "industrial_embedded",
        "dt_compatible_prefixes": ("fsl,imx8mp-evk",),
        "supported_arch_families": ("arm64", "arm32"),
    },
    "nxp-imx8mp-var-dart": {
        "vendor": "Variscite",
        "model": "DART-MX8M-PLUS",
        "soc": "i.MX8MP",
        "board_class": "som_module",
        "dt_compatible_prefixes": ("variscite,imx8mp-var-dart",),
        "supported_arch_families": ("arm64", "arm32"),
    },
    "jetson-orin-nano-devkit": {
        "vendor": "NVIDIA",
        "model": "Jetson Orin Nano Developer Kit",
        "soc": "Tegra234",
        "board_class": "edge_compute_module",
        "dt_compatible_prefixes": ("nvidia,p3768-0000+p3767-0005",),
        "supported_arch_families": ("arm64",),
    },
    "stm32mp157f-dk2": {
        "vendor": "STMicroelectronics",
        "model": "STM32MP157F-DK2",
        "soc": "STM32MP157F",
        "board_class": "embedded_mpu",
        "dt_compatible_prefixes": ("st,stm32mp157f-dk2",),
        "supported_arch_families": ("arm32",),
    },
    "nrf52840-dk": {
        "vendor": "Nordic Semiconductor",
        "model": "nRF52840 DK",
        "soc": "nRF52840",
        "board_class": "mcu_rtos",
        "dt_compatible_prefixes": ("nordic,nrf52840-dk-nrf52840",),
        "supported_arch_families": ("arm32",),
    },
}

#: Generic SoC/family compatibles that match multiple boards and remain ambiguous
#: unless paired with a specific board compatible.
AMBIGUOUS_COMPATIBLE_CANDIDATES: dict[str, tuple[str, ...]] = {
    "ti,am335x-bone": ("beaglebone-black", "beaglebone-green"),
    "ti,am33xx": ("beaglebone-black", "beaglebone-green"),
    "fsl,imx8mp": ("nxp-imx8mp-evk", "nxp-imx8mp-var-dart"),
}

#: Approved ARM32 and ARM64 CPU ABI definitions (no cross-ABI inference).
APPROVED_CPU_ABIS: dict[str, dict[str, Any]] = {
    "aarch64": {
        "canonical_abi": "aarch64",
        "arch_family": "arm64",
        "bitness": 64,
        "execution_state": "AArch64",
        "abi": "aapcs64",
        "float_abi": "hard",
        "endianness": "little",
        "isa_level": "armv8-a",
    },
    "arm64": {
        "canonical_abi": "aarch64",
        "arch_family": "arm64",
        "bitness": 64,
        "execution_state": "AArch64",
        "abi": "aapcs64",
        "float_abi": "hard",
        "endianness": "little",
        "isa_level": "armv8-a",
    },
    "aarch64-linux-gnu": {
        "canonical_abi": "aarch64-linux-gnu",
        "arch_family": "arm64",
        "bitness": 64,
        "execution_state": "AArch64",
        "abi": "aapcs64",
        "float_abi": "hard",
        "endianness": "little",
        "isa_level": "armv8-a",
    },
    "aarch64-linux-musl": {
        "canonical_abi": "aarch64-linux-musl",
        "arch_family": "arm64",
        "bitness": 64,
        "execution_state": "AArch64",
        "abi": "aapcs64",
        "float_abi": "hard",
        "endianness": "little",
        "isa_level": "armv8-a",
    },
    "aarch64-none-elf": {
        "canonical_abi": "aarch64-none-elf",
        "arch_family": "arm64",
        "bitness": 64,
        "execution_state": "AArch64",
        "abi": "aapcs64",
        "float_abi": "hard",
        "endianness": "little",
        "isa_level": "armv8-a",
    },
    "aarch64_be": {
        "canonical_abi": "aarch64_be",
        "arch_family": "arm64",
        "bitness": 64,
        "execution_state": "AArch64",
        "abi": "aapcs64",
        "float_abi": "hard",
        "endianness": "big",
        "isa_level": "armv8-a",
    },
    "armhf": {
        "canonical_abi": "armv7l-eabihf",
        "arch_family": "arm32",
        "bitness": 32,
        "execution_state": "AArch32",
        "abi": "eabi_hf",
        "float_abi": "hard",
        "endianness": "little",
        "isa_level": "armv7-a",
    },
    "armv7l-eabihf": {
        "canonical_abi": "armv7l-eabihf",
        "arch_family": "arm32",
        "bitness": 32,
        "execution_state": "AArch32",
        "abi": "eabi_hf",
        "float_abi": "hard",
        "endianness": "little",
        "isa_level": "armv7-a",
    },
    "arm-linux-gnueabihf": {
        "canonical_abi": "armv7l-eabihf",
        "arch_family": "arm32",
        "bitness": 32,
        "execution_state": "AArch32",
        "abi": "eabi_hf",
        "float_abi": "hard",
        "endianness": "little",
        "isa_level": "armv7-a",
    },
    "armv7hl": {
        "canonical_abi": "armv7l-eabihf",
        "arch_family": "arm32",
        "bitness": 32,
        "execution_state": "AArch32",
        "abi": "eabi_hf",
        "float_abi": "hard",
        "endianness": "little",
        "isa_level": "armv7-a",
    },
    "armel": {
        "canonical_abi": "armv7l-eabi",
        "arch_family": "arm32",
        "bitness": 32,
        "execution_state": "AArch32",
        "abi": "eabi_sf",
        "float_abi": "soft",
        "endianness": "little",
        "isa_level": "armv7-a",
    },
    "armv7l-eabi": {
        "canonical_abi": "armv7l-eabi",
        "arch_family": "arm32",
        "bitness": 32,
        "execution_state": "AArch32",
        "abi": "eabi_sf",
        "float_abi": "soft",
        "endianness": "little",
        "isa_level": "armv7-a",
    },
    "armv7l": {
        "canonical_abi": "armv7l-eabi",
        "arch_family": "arm32",
        "bitness": 32,
        "execution_state": "AArch32",
        "abi": "eabi_sf",
        "float_abi": "soft",
        "endianness": "little",
        "isa_level": "armv7-a",
    },
    "arm-linux-gnueabi": {
        "canonical_abi": "armv7l-eabi",
        "arch_family": "arm32",
        "bitness": 32,
        "execution_state": "AArch32",
        "abi": "eabi_sf",
        "float_abi": "soft",
        "endianness": "little",
        "isa_level": "armv7-a",
    },
    "armv6l": {
        "canonical_abi": "armv6l-eabihf",
        "arch_family": "arm32",
        "bitness": 32,
        "execution_state": "AArch32",
        "abi": "eabi_hf",
        "float_abi": "hard",
        "endianness": "little",
        "isa_level": "armv6",
    },
    "armv6l-eabihf": {
        "canonical_abi": "armv6l-eabihf",
        "arch_family": "arm32",
        "bitness": 32,
        "execution_state": "AArch32",
        "abi": "eabi_hf",
        "float_abi": "hard",
        "endianness": "little",
        "isa_level": "armv6",
    },
    "arm-none-eabi": {
        "canonical_abi": "arm-none-eabi",
        "arch_family": "arm32",
        "bitness": 32,
        "execution_state": "AArch32",
        "abi": "eabi",
        "float_abi": "soft",
        "endianness": "little",
        "isa_level": "armv7-m",
    },
    "arm-none-eabihf": {
        "canonical_abi": "arm-none-eabihf",
        "arch_family": "arm32",
        "bitness": 32,
        "execution_state": "AArch32",
        "abi": "eabi_hf",
        "float_abi": "hard",
        "endianness": "little",
        "isa_level": "armv7e-m",
    },
}

UNSUPPORTED_ARCH_NAMES = frozenset(
    {"x86_64", "amd64", "i386", "i686", "riscv64", "riscv32", "mips", "mipsel", "ppc64le", "s390x"}
)

#: Adapter profiles explicitly avoid any universal package probe.
APPROVED_ADAPTER_PROFILES: dict[str, dict[str, Any]] = {
    "arm-linux-dpkg": {
        "channel_kind": "os_package_manager",
        "distributions": ("debian", "ubuntu", "armbian"),
        "package_manager": "dpkg",
        "supports_package_inventory": True,
        "universal_package_probe": False,
    },
    "arm-linux-opkg": {
        "channel_kind": "os_package_manager",
        "distributions": ("openwrt",),
        "package_manager": "opkg",
        "supports_package_inventory": True,
        "universal_package_probe": False,
    },
    "arm-linux-apk": {
        "channel_kind": "os_package_manager",
        "distributions": ("alpine",),
        "package_manager": "apk",
        "supports_package_inventory": True,
        "universal_package_probe": False,
    },
    "arm-embedded-yocto-manifest": {
        "channel_kind": "embedded_image_manifest",
        "distributions": ("yocto", "poky"),
        "package_manager": "none",
        "supports_package_inventory": False,
        "universal_package_probe": False,
    },
    "arm-embedded-buildroot-manifest": {
        "channel_kind": "embedded_image_manifest",
        "distributions": ("buildroot",),
        "package_manager": "none",
        "supports_package_inventory": False,
        "universal_package_probe": False,
    },
    "arm-raw-firmware-only": {
        "channel_kind": "raw_firmware",
        "distributions": ("raw_firmware", "zephyr", "freertos", "bare_metal"),
        "package_manager": "none",
        "supports_package_inventory": False,
        "universal_package_probe": False,
    },
}

CAPABILITY_ONLY_PROFILE_ID = "arm-embedded-capability-only"

APPROVED_FIRMWARE_FORMATS = frozenset(
    {"u-boot", "fit_image", "zephyr", "freertos", "raw_elf", "raw_bin", "tfm", "optee"}
)

OS_RELEASE_ALLOWED_KEYS = frozenset(
    {"ID", "NAME", "VERSION_ID", "VERSION_CODENAME", "PRETTY_NAME", "ID_LIKE"}
)
BOARD_ALLOWED_KEYS = frozenset({"board_id", "device_tree", "vendor", "model"})
DEVICE_TREE_ALLOWED_KEYS = frozenset({"model", "compatible"})
CPU_ABI_ALLOWED_KEYS = frozenset(
    {
        "abi",
        "arch",
        "kernel_arch",
        "userspace_arch",
        "bitness",
        "endianness",
        "float_abi",
        "isa_level",
    }
)
FIRMWARE_ALLOWED_KEYS = frozenset(
    {
        "firmware_format",
        "firmware_version",
        "bootloader",
        "bootloader_version",
        "rtos",
        "build_id",
        "image_sha256",
    }
)
SOFTWARE_ALLOWED_KEYS = frozenset(
    {"distribution", "version_id", "package_manager", "os_release", "packages"}
)
TOP_LEVEL_KEYS = frozenset(
    {
        "schema_version",
        "source_id",
        "device_id",
        "observation_id",
        "observed_at",
        "ingested_at",
        "board",
        "cpu_abi",
        "firmware",
        "software",
        "network_interfaces",
        "serial_number",
        "mac_address",
        "mac_addresses",
        "machine_id",
        "hostname",
    }
)

SUPPRESSED_KEY_NAMES = frozenset(
    {
        "serial",
        "serial_number",
        "serial-number",
        "cpu_serial",
        "board_serial",
        "chip_id",
        "die_id",
        "unique_id",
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

PASSIVE_VIOLATION_KEYS = frozenset(
    {
        "compute_opt_in",
        "start_compute",
        "attach_project",
        "workload",
        "benchmark",
        "device_control",
        "reboot",
        "flash_firmware",
        "firmware_write",
        "eeprom_write",
        "gpio_write",
        "jtag_write",
        "swd_write",
        "scan_network",
        "active_probe",
    }
)

UNIVERSAL_PROBE_KEYS = frozenset(
    {
        "universal_package_probe",
        "probe_all_package_managers",
        "auto_probe_packages",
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
        "signing_key",
    }
)

_UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class ArmEmbeddedContractError(ValueError):
    """Raised when an ARM embedded adapter contract invariant is violated."""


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


def _clean_dt_string(value: str) -> str:
    return value.replace("\x00", "").strip()


def _scan_forbidden_and_suppressed(
    value: Any,
    path: str,
    errors: list[dict[str, Any]],
    suppressed: list[str],
) -> None:
    """Recursively fail-closed on active-control/probe/secrets and record unit IDs."""
    if isinstance(value, Mapping):
        for key, child in value.items():
            key_str = str(key)
            lower_key = key_str.lower()
            child_path = f"{path}.{key_str}" if path != "$" else key_str
            if lower_key in UNIVERSAL_PROBE_KEYS and child is not False:
                errors.append(
                    _error(
                        "universal_package_probe_prohibited",
                        child_path,
                        "universal package probing is prohibited; use explicit adapter profiles only",
                    )
                )
            if lower_key in PASSIVE_VIOLATION_KEYS:
                errors.append(
                    _error(
                        "passive_discovery_violation",
                        child_path,
                        "passive Phase 1 discovery prohibits compute control or hardware/firmware writes",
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
        for idx, child in enumerate(value):
            _scan_forbidden_and_suppressed(child, f"{path}[{idx}]", errors, suppressed)


def _parse_device_tree(dt_raw: Any) -> tuple[dict[str, Any], list[str], list[str], list[dict[str, Any]]]:
    suppressed: list[str] = []
    dropped: list[str] = []
    errors: list[dict[str, Any]] = []

    if dt_raw is None:
        return {
            "device_tree_status": "missing",
            "model": None,
            "compatible": [],
            "raw": None,
        }, suppressed, dropped, errors

    if not isinstance(dt_raw, Mapping):
        errors.append(_error("invalid_type", "board.device_tree", "device_tree must be an object or null"))
        return {
            "device_tree_status": "malformed",
            "model": None,
            "compatible": [],
            "raw": None,
        }, suppressed, dropped, errors

    if not dt_raw:
        return {
            "device_tree_status": "missing",
            "model": None,
            "compatible": [],
            "raw": {},
        }, suppressed, dropped, errors

    cleaned_raw: dict[str, Any] = {}
    for key in sorted(dt_raw):
        lower_key = str(key).lower()
        if lower_key in SUPPRESSED_KEY_NAMES:
            suppressed.append(f"board.device_tree.{key}")
        elif key not in DEVICE_TREE_ALLOWED_KEYS:
            dropped.append(f"board.device_tree.{key}")
        else:
            cleaned_raw[key] = copy.deepcopy(dt_raw[key])

    model_raw = dt_raw.get("model")
    model = _clean_dt_string(model_raw) if isinstance(model_raw, str) and _clean_dt_string(model_raw) else None

    compat_raw = dt_raw.get("compatible")
    compatible: list[str] = []
    if compat_raw is None:
        pass
    elif isinstance(compat_raw, str):
        for part in compat_raw.split("\x00"):
            cleaned = part.strip().lower()
            if cleaned:
                compatible.append(cleaned)
    elif isinstance(compat_raw, list) and all(isinstance(item, str) for item in compat_raw):
        for item in compat_raw:
            for part in item.split("\x00"):
                cleaned = part.strip().lower()
                if cleaned:
                    compatible.append(cleaned)
    else:
        errors.append(
            _error(
                "invalid_type",
                "board.device_tree.compatible",
                "compatible must be a string or list of strings",
            )
        )
        return {
            "device_tree_status": "malformed",
            "model": model,
            "compatible": [],
            "raw": cleaned_raw,
        }, sorted(set(suppressed)), sorted(set(dropped)), errors

    if model is None and not compatible:
        return {
            "device_tree_status": "missing",
            "model": None,
            "compatible": [],
            "raw": cleaned_raw,
        }, sorted(set(suppressed)), sorted(set(dropped)), errors

    return {
        "device_tree_status": "present",
        "model": model,
        "compatible": compatible,
        "raw": cleaned_raw,
    }, sorted(set(suppressed)), sorted(set(dropped)), errors


def resolve_board_channel(board_raw: Any) -> tuple[dict[str, Any], list[str], list[str], list[dict[str, Any]]]:
    """Resolve the independent board channel without cross-channel inference.

    Returns ``(board_result, suppressed_fields, dropped_fields, errors)``.
    """
    suppressed: list[str] = []
    dropped: list[str] = []
    errors: list[dict[str, Any]] = []

    if board_raw is None:
        return {
            "board_status": "missing",
            "board_id": None,
            "vendor": None,
            "model": None,
            "soc": None,
            "board_class": None,
            "device_tree_status": "missing",
            "device_tree_model": None,
            "device_tree_compatible": [],
            "candidate_board_ids": [],
            "inferred": False,
            "raw": None,
        }, suppressed, dropped, errors

    if not isinstance(board_raw, Mapping):
        errors.append(_error("invalid_type", "board", "board must be an object or null"))
        return {
            "board_status": "malformed",
            "board_id": None,
            "vendor": None,
            "model": None,
            "soc": None,
            "board_class": None,
            "device_tree_status": "missing",
            "device_tree_model": None,
            "device_tree_compatible": [],
            "candidate_board_ids": [],
            "inferred": False,
            "raw": None,
        }, suppressed, dropped, errors

    for key in sorted(board_raw):
        lower_key = str(key).lower()
        if lower_key in SUPPRESSED_KEY_NAMES or lower_key in SECRET_KEYS or lower_key in PASSIVE_VIOLATION_KEYS:
            continue
        if key not in BOARD_ALLOWED_KEYS:
            dropped.append(f"board.{key}")

    dt_res, dt_suppressed, dt_dropped, dt_errors = _parse_device_tree(board_raw.get("device_tree"))
    suppressed.extend(dt_suppressed)
    dropped.extend(dt_dropped)
    errors.extend(dt_errors)

    declared_id_raw = board_raw.get("board_id")
    declared_id: str | None = None
    if declared_id_raw is not None:
        if not isinstance(declared_id_raw, str):
            errors.append(_error("invalid_type", "board.board_id", "board_id must be a string or null"))
        else:
            cleaned = declared_id_raw.strip().lower()
            if cleaned:
                declared_id = cleaned

    raw_lineage = {
        "board_id": declared_id_raw,
        "vendor": board_raw.get("vendor") if isinstance(board_raw.get("vendor"), str) else None,
        "model": board_raw.get("model") if isinstance(board_raw.get("model"), str) else None,
        "device_tree": copy.deepcopy(dt_res["raw"]),
    }

    if errors:
        return {
            "board_status": "malformed",
            "board_id": None,
            "vendor": None,
            "model": None,
            "soc": None,
            "board_class": None,
            "device_tree_status": dt_res["device_tree_status"],
            "device_tree_model": dt_res["model"],
            "device_tree_compatible": list(dt_res["compatible"]),
            "candidate_board_ids": [],
            "inferred": False,
            "raw": raw_lineage,
        }, sorted(set(suppressed)), sorted(set(dropped)), errors

    # Match specific board compatible prefixes across approved profiles.
    dt_specific_matches: list[str] = []
    for compat in dt_res["compatible"]:
        for profile_id, profile in APPROVED_BOARD_PROFILES.items():
            if compat in profile["dt_compatible_prefixes"] and profile_id not in dt_specific_matches:
                dt_specific_matches.append(profile_id)

    # Match generic SoC/family compatibles only when no specific board compatible matched.
    dt_generic_candidates: list[str] = []
    if not dt_specific_matches:
        for compat in dt_res["compatible"]:
            for cand in AMBIGUOUS_COMPATIBLE_CANDIDATES.get(compat, ()):
                if cand not in dt_generic_candidates:
                    dt_generic_candidates.append(cand)

    # Detect ambiguity across multiple specific matches, generic matches, or declared vs DT conflicts.
    if len(dt_specific_matches) > 1:
        candidates = sorted(set(dt_specific_matches) | ({declared_id} if declared_id in APPROVED_BOARD_PROFILES else set()))
        return _ambiguous_board_result(dt_res, candidates, raw_lineage), sorted(set(suppressed)), sorted(set(dropped)), errors

    if dt_generic_candidates:
        if declared_id in dt_generic_candidates:
            resolved_id = declared_id
            return _resolved_board_result(resolved_id, dt_res, raw_lineage), sorted(set(suppressed)), sorted(set(dropped)), errors
        candidates = sorted(set(dt_generic_candidates) | ({declared_id} if declared_id in APPROVED_BOARD_PROFILES else set()))
        return _ambiguous_board_result(dt_res, candidates, raw_lineage), sorted(set(suppressed)), sorted(set(dropped)), errors

    if len(dt_specific_matches) == 1:
        dt_board_id = dt_specific_matches[0]
        if declared_id is not None and declared_id != dt_board_id:
            candidates = sorted({dt_board_id} | ({declared_id} if declared_id in APPROVED_BOARD_PROFILES else set()))
            return _ambiguous_board_result(dt_res, candidates, raw_lineage), sorted(set(suppressed)), sorted(set(dropped)), errors
        return _resolved_board_result(dt_board_id, dt_res, raw_lineage), sorted(set(suppressed)), sorted(set(dropped)), errors

    # No DT board match; check declared_id strictly against APPROVED_BOARD_PROFILES.
    if declared_id is not None:
        if declared_id in APPROVED_BOARD_PROFILES:
            return _resolved_board_result(declared_id, dt_res, raw_lineage), sorted(set(suppressed)), sorted(set(dropped)), errors
        return {
            "board_status": "unknown",
            "board_id": None,
            "vendor": None,
            "model": None,
            "soc": None,
            "board_class": None,
            "device_tree_status": dt_res["device_tree_status"],
            "device_tree_model": dt_res["model"],
            "device_tree_compatible": list(dt_res["compatible"]),
            "candidate_board_ids": [],
            "inferred": False,
            "raw": raw_lineage,
        }, sorted(set(suppressed)), sorted(set(dropped)), errors

    if dt_res["device_tree_status"] == "present":
        status = "unknown"
    else:
        status = "missing"

    return {
        "board_status": status,
        "board_id": None,
        "vendor": None,
        "model": None,
        "soc": None,
        "board_class": None,
        "device_tree_status": dt_res["device_tree_status"],
        "device_tree_model": dt_res["model"],
        "device_tree_compatible": list(dt_res["compatible"]),
        "candidate_board_ids": [],
        "inferred": False,
        "raw": raw_lineage,
    }, sorted(set(suppressed)), sorted(set(dropped)), errors


def _resolved_board_result(
    board_id: str,
    dt_res: dict[str, Any],
    raw_lineage: dict[str, Any],
) -> dict[str, Any]:
    profile = APPROVED_BOARD_PROFILES[board_id]
    return {
        "board_status": "resolved",
        "board_id": board_id,
        "vendor": profile["vendor"],
        "model": profile["model"],
        "soc": profile["soc"],
        "board_class": profile["board_class"],
        "device_tree_status": dt_res["device_tree_status"],
        "device_tree_model": dt_res["model"],
        "device_tree_compatible": list(dt_res["compatible"]),
        "candidate_board_ids": [board_id],
        "inferred": False,
        "raw": raw_lineage,
    }


def _ambiguous_board_result(
    dt_res: dict[str, Any],
    candidates: list[str],
    raw_lineage: dict[str, Any],
) -> dict[str, Any]:
    return {
        "board_status": "ambiguous",
        "board_id": None,
        "vendor": None,
        "model": None,
        "soc": None,
        "board_class": None,
        "device_tree_status": dt_res["device_tree_status"],
        "device_tree_model": dt_res["model"],
        "device_tree_compatible": list(dt_res["compatible"]),
        "candidate_board_ids": list(candidates),
        "inferred": False,
        "raw": raw_lineage,
    }


def classify_cpu_abi(cpu_abi_raw: Any) -> tuple[dict[str, Any], list[str], list[dict[str, Any]]]:
    """Classify the CPU ABI channel independently (ARM32 vs ARM64, no inference)."""
    dropped: list[str] = []
    errors: list[dict[str, Any]] = []

    if cpu_abi_raw is None:
        return _empty_cpu_abi("missing", raw=None), dropped, errors

    if isinstance(cpu_abi_raw, str):
        token = cpu_abi_raw.strip().lower()
        if not token:
            return _empty_cpu_abi("missing", raw=cpu_abi_raw), dropped, errors
        return _classify_abi_token(token, raw={"abi": cpu_abi_raw}), dropped, errors

    if not isinstance(cpu_abi_raw, Mapping):
        errors.append(_error("invalid_type", "cpu_abi", "cpu_abi must be an object, string, or null"))
        return _empty_cpu_abi("malformed", raw=None), dropped, errors

    for key in sorted(cpu_abi_raw):
        if key not in CPU_ABI_ALLOWED_KEYS:
            dropped.append(f"cpu_abi.{key}")

    raw_lineage = {k: copy.deepcopy(cpu_abi_raw[k]) for k in sorted(cpu_abi_raw) if k in CPU_ABI_ALLOWED_KEYS}

    kernel_raw = cpu_abi_raw.get("kernel_arch")
    userspace_raw = cpu_abi_raw.get("userspace_arch")
    abi_raw = cpu_abi_raw.get("abi") or cpu_abi_raw.get("arch")

    if kernel_raw is not None or userspace_raw is not None:
        return _classify_split_kernel_userspace_abi(
            kernel_raw=kernel_raw,
            userspace_raw=userspace_raw,
            declared_abi=abi_raw,
            declared_bitness=cpu_abi_raw.get("bitness"),
            declared_endianness=cpu_abi_raw.get("endianness"),
            declared_float_abi=cpu_abi_raw.get("float_abi"),
            declared_isa=cpu_abi_raw.get("isa_level"),
            raw=raw_lineage,
            errors=errors,
        ), sorted(set(dropped)), errors

    if abi_raw is None:
        return _empty_cpu_abi("missing", raw=raw_lineage), sorted(set(dropped)), errors
    if not isinstance(abi_raw, str) or not abi_raw.strip():
        errors.append(_error("invalid_type", "cpu_abi.abi", "abi/arch must be a non-empty string"))
        return _empty_cpu_abi("malformed", raw=raw_lineage), sorted(set(dropped)), errors

    res = _classify_abi_token(
        abi_raw.strip().lower(),
        raw=raw_lineage,
        declared_bitness=cpu_abi_raw.get("bitness"),
        declared_endianness=cpu_abi_raw.get("endianness"),
        declared_float_abi=cpu_abi_raw.get("float_abi"),
        declared_isa=cpu_abi_raw.get("isa_level"),
    )
    return res, sorted(set(dropped)), errors


def _empty_cpu_abi(status: str, *, raw: Any) -> dict[str, Any]:
    return {
        "cpu_abi_status": status,
        "arch_family": None,
        "bitness": None,
        "execution_state": None,
        "abi": None,
        "float_abi": None,
        "endianness": None,
        "isa_level": None,
        "kernel_arch": None,
        "userspace_arch": None,
        "mixed_abi": False,
        "cross_abi_parity": False,
        "inferred": False,
        "raw": raw,
    }


def _classify_abi_token(
    token: str,
    *,
    raw: Any,
    declared_bitness: Any = None,
    declared_endianness: Any = None,
    declared_float_abi: Any = None,
    declared_isa: Any = None,
) -> dict[str, Any]:
    if token in UNSUPPORTED_ARCH_NAMES:
        res = _empty_cpu_abi("unsupported", raw=raw)
        res["abi"] = token
        return res

    entry = APPROVED_CPU_ABIS.get(token)
    if entry is None:
        res = _empty_cpu_abi("unknown", raw=raw)
        res["abi"] = token
        return res

    # Detect explicit bitness/endianness/float contradictions rather than coercing.
    if declared_bitness is not None and declared_bitness != entry["bitness"]:
        res = _empty_cpu_abi("conflicting", raw=raw)
        res["abi"] = entry["canonical_abi"]
        return res
    if isinstance(declared_endianness, str) and declared_endianness.strip().lower() not in ("", entry["endianness"]):
        res = _empty_cpu_abi("conflicting", raw=raw)
        res["abi"] = entry["canonical_abi"]
        return res
    if isinstance(declared_float_abi, str) and declared_float_abi.strip().lower() not in ("", entry["float_abi"]):
        res = _empty_cpu_abi("conflicting", raw=raw)
        res["abi"] = entry["canonical_abi"]
        return res

    isa_level = (
        declared_isa.strip().lower()
        if isinstance(declared_isa, str) and declared_isa.strip()
        else entry["isa_level"]
    )
    return {
        "cpu_abi_status": entry["arch_family"],
        "arch_family": entry["arch_family"],
        "bitness": entry["bitness"],
        "execution_state": entry["execution_state"],
        "abi": entry["canonical_abi"],
        "float_abi": entry["float_abi"],
        "endianness": entry["endianness"],
        "isa_level": isa_level,
        "kernel_arch": None,
        "userspace_arch": None,
        "mixed_abi": False,
        "cross_abi_parity": False,
        "inferred": False,
        "raw": raw,
    }


def _classify_split_kernel_userspace_abi(
    *,
    kernel_raw: Any,
    userspace_raw: Any,
    declared_abi: Any,
    declared_bitness: Any,
    declared_endianness: Any,
    declared_float_abi: Any,
    declared_isa: Any,
    raw: dict[str, Any],
    errors: list[dict[str, Any]],
) -> dict[str, Any]:
    k_tok = kernel_raw.strip().lower() if isinstance(kernel_raw, str) and kernel_raw.strip() else None
    u_tok = userspace_raw.strip().lower() if isinstance(userspace_raw, str) and userspace_raw.strip() else None

    if kernel_raw is not None and not isinstance(kernel_raw, str):
        errors.append(_error("invalid_type", "cpu_abi.kernel_arch", "kernel_arch must be a string"))
    if userspace_raw is not None and not isinstance(userspace_raw, str):
        errors.append(_error("invalid_type", "cpu_abi.userspace_arch", "userspace_arch must be a string"))
    if errors:
        return _empty_cpu_abi("malformed", raw=raw)

    if k_tok is None or u_tok is None:
        res = _empty_cpu_abi("unknown", raw=raw)
        res["kernel_arch"] = k_tok
        res["userspace_arch"] = u_tok
        return res

    if k_tok in UNSUPPORTED_ARCH_NAMES or u_tok in UNSUPPORTED_ARCH_NAMES:
        res = _empty_cpu_abi("unsupported", raw=raw)
        res["kernel_arch"] = k_tok
        res["userspace_arch"] = u_tok
        return res

    k_entry = APPROVED_CPU_ABIS.get(k_tok)
    u_entry = APPROVED_CPU_ABIS.get(u_tok)
    if k_entry is None or u_entry is None:
        res = _empty_cpu_abi("unknown", raw=raw)
        res["kernel_arch"] = k_tok
        res["userspace_arch"] = u_tok
        return res

    if k_entry["bitness"] == 32 and u_entry["bitness"] == 64:
        res = _empty_cpu_abi("unsupported", raw=raw)
        res["kernel_arch"] = k_tok
        res["userspace_arch"] = u_tok
        res["mixed_abi"] = True
        return res

    if k_entry["bitness"] == 64 and u_entry["bitness"] == 32:
        if declared_bitness is not None and declared_bitness != 32:
            res = _empty_cpu_abi("conflicting", raw=raw)
            res["kernel_arch"] = k_tok
            res["userspace_arch"] = u_tok
            res["mixed_abi"] = True
            return res
        return {
            "cpu_abi_status": "mixed_arm64_kernel_arm32_userspace",
            "arch_family": "arm32",
            "bitness": 32,
            "execution_state": "AArch32",
            "abi": u_entry["canonical_abi"],
            "float_abi": u_entry["float_abi"],
            "endianness": u_entry["endianness"],
            "isa_level": (
                declared_isa.strip().lower()
                if isinstance(declared_isa, str) and declared_isa.strip()
                else u_entry["isa_level"]
            ),
            "kernel_arch": k_tok,
            "userspace_arch": u_tok,
            "mixed_abi": True,
            "cross_abi_parity": False,
            "inferred": False,
            "raw": raw,
        }

    abi_tok = declared_abi.strip().lower() if isinstance(declared_abi, str) and declared_abi.strip() else u_tok
    res = _classify_abi_token(
        abi_tok,
        raw=raw,
        declared_bitness=declared_bitness,
        declared_endianness=declared_endianness,
        declared_float_abi=declared_float_abi,
        declared_isa=declared_isa,
    )
    res["kernel_arch"] = k_tok
    res["userspace_arch"] = u_tok
    return res


def _parse_os_release(os_raw: Any) -> tuple[dict[str, Any], list[str], list[dict[str, Any]]]:
    dropped: list[str] = []
    errors: list[dict[str, Any]] = []

    if os_raw is None:
        return {"present": False, "fields": {}, "raw": None}, dropped, errors

    parsed_fields: dict[str, str] = {}
    if isinstance(os_raw, str):
        for raw_line in os_raw.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip()
            if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
                val = val[1:-1]
            if key in OS_RELEASE_ALLOWED_KEYS:
                parsed_fields[key] = val
            else:
                dropped.append(f"software.os_release.{key}")
        raw_out: Any = os_raw
    elif isinstance(os_raw, Mapping):
        raw_out = {}
        for key in sorted(os_raw):
            val = os_raw[key]
            if key in OS_RELEASE_ALLOWED_KEYS:
                if isinstance(val, str):
                    parsed_fields[key] = val.strip()
                    raw_out[key] = val
                elif val is not None:
                    errors.append(
                        _error("invalid_type", f"software.os_release.{key}", "os_release field must be string")
                    )
            else:
                lower_key = str(key).lower()
                if lower_key not in SECRET_KEYS and lower_key not in PASSIVE_VIOLATION_KEYS:
                    dropped.append(f"software.os_release.{key}")
    else:
        errors.append(_error("invalid_type", "software.os_release", "os_release must be an object, string, or null"))
        return {"present": False, "fields": {}, "raw": None}, dropped, errors

    return {"present": True, "fields": parsed_fields, "raw": raw_out}, sorted(set(dropped)), errors


def _parse_firmware_channel(fw_raw: Any) -> tuple[dict[str, Any], list[str], list[dict[str, Any]]]:
    dropped: list[str] = []
    errors: list[dict[str, Any]] = []

    if fw_raw is None:
        return {
            "firmware_status": "missing",
            "firmware_format": None,
            "firmware_version": None,
            "bootloader": None,
            "bootloader_version": None,
            "rtos": None,
            "build_id": None,
            "image_sha256": None,
            "raw": None,
        }, dropped, errors

    if not isinstance(fw_raw, Mapping):
        errors.append(_error("invalid_type", "firmware", "firmware must be an object or null"))
        return {
            "firmware_status": "malformed",
            "firmware_format": None,
            "firmware_version": None,
            "bootloader": None,
            "bootloader_version": None,
            "rtos": None,
            "build_id": None,
            "image_sha256": None,
            "raw": None,
        }, dropped, errors

    for key in sorted(fw_raw):
        lower_key = str(key).lower()
        if lower_key in SUPPRESSED_KEY_NAMES or lower_key in SECRET_KEYS or lower_key in PASSIVE_VIOLATION_KEYS:
            continue
        if key not in FIRMWARE_ALLOWED_KEYS:
            dropped.append(f"firmware.{key}")

    raw_lineage = {k: copy.deepcopy(fw_raw[k]) for k in sorted(fw_raw) if k in FIRMWARE_ALLOWED_KEYS}

    fmt_raw = fw_raw.get("firmware_format")
    fmt: str | None = None
    if fmt_raw is not None:
        if not isinstance(fmt_raw, str):
            errors.append(_error("invalid_type", "firmware.firmware_format", "firmware_format must be string"))
        elif fmt_raw.strip():
            fmt = fmt_raw.strip().lower()

    sha_raw = fw_raw.get("image_sha256")
    image_sha: str | None = None
    if sha_raw is not None:
        if not isinstance(sha_raw, str) or not _SHA256_RE.fullmatch(sha_raw.strip().lower()):
            errors.append(_error("invalid_digest", "firmware.image_sha256", "image_sha256 must be 64-char hex"))
        else:
            image_sha = sha_raw.strip().lower()

    def _opt_str(field_name: str) -> str | None:
        val = fw_raw.get(field_name)
        if val is None:
            return None
        if not isinstance(val, str):
            errors.append(_error("invalid_type", f"firmware.{field_name}", f"{field_name} must be string"))
            return None
        cleaned = val.strip()
        return cleaned or None

    fw_ver = _opt_str("firmware_version")
    bootloader = _opt_str("bootloader")
    bootloader_ver = _opt_str("bootloader_version")
    rtos = _opt_str("rtos")
    build_id = _opt_str("build_id")

    if errors:
        status = "malformed"
    elif fmt is None and fw_ver is None and bootloader is None and rtos is None and image_sha is None:
        status = "missing"
    elif fmt is not None and fmt not in APPROVED_FIRMWARE_FORMATS:
        status = "unrecognized_format"
    else:
        status = "observed"

    return {
        "firmware_status": status,
        "firmware_format": fmt,
        "firmware_version": fw_ver,
        "bootloader": bootloader,
        "bootloader_version": bootloader_ver,
        "rtos": rtos,
        "build_id": build_id,
        "image_sha256": image_sha,
        "raw": raw_lineage,
    }, sorted(set(dropped)), errors


def _select_adapter_profile(distribution: str | None) -> tuple[str, dict[str, Any] | None]:
    if distribution is None:
        return CAPABILITY_ONLY_PROFILE_ID, None
    for profile_id, profile in APPROVED_ADAPTER_PROFILES.items():
        if distribution in profile["distributions"]:
            return profile_id, profile
    return CAPABILITY_ONLY_PROFILE_ID, None


def _parse_software_channel(
    sw_raw: Any,
    fw_result: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any], list[str], list[dict[str, Any]]]:
    """Parse software/distribution channel and select profile without universal probing."""
    dropped: list[str] = []
    errors: list[dict[str, Any]] = []

    if sw_raw is not None and not isinstance(sw_raw, Mapping):
        errors.append(_error("invalid_type", "software", "software must be an object or null"))
        sw_map: Mapping[str, Any] = {}
    else:
        sw_map = sw_raw or {}

    for key in sorted(sw_map):
        lower_key = str(key).lower()
        if (
            lower_key in SUPPRESSED_KEY_NAMES
            or lower_key in SECRET_KEYS
            or lower_key in PASSIVE_VIOLATION_KEYS
            or lower_key in UNIVERSAL_PROBE_KEYS
        ):
            continue
        if key not in SOFTWARE_ALLOWED_KEYS:
            dropped.append(f"software.{key}")

    os_res, os_dropped, os_errors = _parse_os_release(sw_map.get("os_release"))
    dropped.extend(os_dropped)
    errors.extend(os_errors)

    dist_raw = sw_map.get("distribution")
    if dist_raw is not None and not isinstance(dist_raw, str):
        errors.append(_error("invalid_type", "software.distribution", "distribution must be string"))
        dist_raw = None

    os_id = os_res["fields"].get("ID", "").strip().lower() or None
    dist_norm = dist_raw.strip().lower() if isinstance(dist_raw, str) and dist_raw.strip() else None

    distribution_conflict = bool(dist_norm and os_id and dist_norm != os_id)
    effective_dist = dist_norm or os_id

    # If no Linux distribution is given, check whether raw firmware/RTOS identifies the profile.
    if effective_dist is None and fw_result["firmware_status"] == "observed":
        if fw_result["rtos"]:
            effective_dist = fw_result["rtos"].strip().lower()
        elif fw_result["firmware_format"] in ("zephyr", "freertos"):
            effective_dist = fw_result["firmware_format"]
        else:
            effective_dist = "raw_firmware"

    pkg_mgr_raw = sw_map.get("package_manager")
    if pkg_mgr_raw is not None and not isinstance(pkg_mgr_raw, str):
        errors.append(_error("invalid_type", "software.package_manager", "package_manager must be string"))
        pkg_mgr_raw = None
    pkg_mgr_norm = pkg_mgr_raw.strip().lower() if isinstance(pkg_mgr_raw, str) and pkg_mgr_raw.strip() else None

    version_id = sw_map.get("version_id") or os_res["fields"].get("VERSION_ID")
    if version_id is not None and not isinstance(version_id, str):
        errors.append(_error("invalid_type", "software.version_id", "version_id must be string"))
        version_id = None
    elif isinstance(version_id, str):
        version_id = version_id.strip() or None

    packages_raw = sw_map.get("packages")
    parsed_packages: list[dict[str, Any]] = []
    if packages_raw is not None:
        if not isinstance(packages_raw, list):
            errors.append(_error("invalid_type", "software.packages", "packages must be a list or null"))
        else:
            for idx, item in enumerate(packages_raw):
                if not isinstance(item, Mapping):
                    errors.append(_error("invalid_type", f"software.packages[{idx}]", "package entry must be object"))
                    continue
                name = item.get("name")
                ver = item.get("version")
                arch = item.get("arch")
                if not isinstance(name, str) or not name.strip():
                    errors.append(_error("missing_field", f"software.packages[{idx}].name", "package name required"))
                    continue
                parsed_packages.append(
                    {
                        "name": name.strip(),
                        "version": ver.strip() if isinstance(ver, str) and ver.strip() else None,
                        "arch": arch.strip().lower() if isinstance(arch, str) and arch.strip() else None,
                    }
                )

    raw_lineage = {
        "distribution": dist_raw,
        "version_id": sw_map.get("version_id"),
        "package_manager": pkg_mgr_raw,
        "os_release": copy.deepcopy(os_res["raw"]),
        "packages_count_raw": len(packages_raw) if isinstance(packages_raw, list) else None,
    }

    profile_id, profile = _select_adapter_profile(effective_dist)

    if distribution_conflict:
        dist_status = "conflicting"
        pkg_inv_status = "unavailable"
        emitted_packages: list[dict[str, Any]] = []
        actual_pkg_mgr = pkg_mgr_norm or "unknown"
        channel_kind = "capability_only"
        profile_id = CAPABILITY_ONLY_PROFILE_ID
    elif effective_dist is None:
        dist_status = "missing"
        pkg_inv_status = "unavailable"
        emitted_packages = []
        actual_pkg_mgr = pkg_mgr_norm or "none"
        channel_kind = "capability_only"
    elif profile is None:
        # Unsupported distribution -> emit capability-only result, never probe packages.
        dist_status = "unsupported"
        pkg_inv_status = "unsupported"
        emitted_packages = []
        actual_pkg_mgr = pkg_mgr_norm or "unsupported"
        channel_kind = "capability_only"
    else:
        expected_pm = profile["package_manager"]
        channel_kind = profile["channel_kind"]
        if expected_pm == "none":
            if (pkg_mgr_norm is not None and pkg_mgr_norm != "none") or parsed_packages:
                dist_status = "conflicting"
                pkg_inv_status = "unavailable"
                emitted_packages = []
                actual_pkg_mgr = pkg_mgr_norm or "none"
            else:
                dist_status = "approved"
                pkg_inv_status = "unavailable"
                emitted_packages = []
                actual_pkg_mgr = "none"
        else:
            if pkg_mgr_norm == "none":
                dist_status = "conflicting" if parsed_packages else "approved"
                pkg_inv_status = "unavailable"
                emitted_packages = []
                actual_pkg_mgr = "none"
            elif pkg_mgr_norm is not None and pkg_mgr_norm != expected_pm:
                dist_status = "conflicting"
                pkg_inv_status = "unavailable"
                emitted_packages = []
                actual_pkg_mgr = pkg_mgr_norm
            else:
                dist_status = "approved"
                actual_pkg_mgr = expected_pm
                if packages_raw is None:
                    pkg_inv_status = "not_collected"
                    emitted_packages = []
                else:
                    pkg_inv_status = "observed"
                    emitted_packages = parsed_packages

    software_channel = {
        "distribution_status": dist_status,
        "distribution": effective_dist,
        "version_id": version_id,
        "package_manager": actual_pkg_mgr,
        "package_inventory_status": pkg_inv_status,
        "packages_count": len(emitted_packages),
        "packages": emitted_packages,
        "raw": raw_lineage,
    }
    adapter_profile = {
        "profile_id": profile_id,
        "channel_kind": channel_kind,
        "universal_package_probe": False,
        "package_probe_attempted": False,
        "supports_package_inventory": bool(profile and profile["supports_package_inventory"]),
    }
    return software_channel, adapter_profile, sorted(set(dropped)), errors


def _assert_no_unit_identifiers(node: Any, path: str = "$") -> None:
    if isinstance(node, Mapping):
        for key, value in node.items():
            lower_key = str(key).lower()
            if lower_key in SUPPRESSED_KEY_NAMES or lower_key in {"device_id", "tenant_id", "source_id"}:
                raise ArmEmbeddedContractError(f"catalog projection cannot carry unit field {path}.{key}")
            _assert_no_unit_identifiers(value, f"{path}.{key}")
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _assert_no_unit_identifiers(item, f"{path}[{idx}]")


def _build_catalog_projection(
    *,
    board_res: dict[str, Any],
    abi_res: dict[str, Any],
    fw_res: dict[str, Any],
    sw_res: dict[str, Any],
    adapter_profile: dict[str, Any],
    board_abi_conflict: bool,
    suppressed_fields: list[str],
) -> dict[str, Any]:
    abi_valid = abi_res["cpu_abi_status"] in ("arm32", "arm64", "mixed_arm64_kernel_arm32_userspace")
    hardware_admissible = (
        board_res["board_status"] == "resolved"
        and abi_valid
        and not board_abi_conflict
    )
    hardware_catalog = {
        "admissible": hardware_admissible,
        "board_status": board_res["board_status"],
        "board_id": board_res["board_id"],
        "vendor": board_res["vendor"],
        "model": board_res["model"],
        "soc": board_res["soc"],
        "board_class": board_res["board_class"],
        "arch_family": abi_res["arch_family"],
        "bitness": abi_res["bitness"],
        "abi": abi_res["abi"],
        "endianness": abi_res["endianness"],
        "inferred": False,
    }

    software_admissible = (
        sw_res["distribution_status"] == "approved"
        and abi_valid
        and not board_abi_conflict
        and fw_res["firmware_status"] != "unrecognized_format"
    )
    software_catalog = {
        "admissible": software_admissible,
        "adapter_profile_id": adapter_profile["profile_id"],
        "channel_kind": adapter_profile["channel_kind"],
        "universal_package_probe": False,
        "distribution_status": sw_res["distribution_status"],
        "distribution": sw_res["distribution"],
        "version_id": sw_res["version_id"],
        "package_manager": sw_res["package_manager"],
        "package_inventory_available": sw_res["package_inventory_status"] == "observed",
        "firmware_format": fw_res["firmware_format"],
        "firmware_version": fw_res["firmware_version"],
        "arch_family": abi_res["arch_family"],
        "bitness": abi_res["bitness"],
        "abi": abi_res["abi"],
        "inferred": False,
    }

    projection = {
        "hardware_catalog": hardware_catalog,
        "software_catalog": software_catalog,
        "suppressed_fields": list(suppressed_fields),
    }
    _assert_no_unit_identifiers(projection)
    return projection


def _validate_envelope_metadata(payload: Mapping[str, Any], errors: list[dict[str, Any]]) -> tuple[str, str, str]:
    if payload.get("schema_version") != SCHEMA_VERSION:
        errors.append(
            _error("unsupported_schema_version", "schema_version", f"expected {SCHEMA_VERSION!r}")
        )

    source_id = payload.get("source_id", DEFAULT_SOURCE_ID)
    if not _is_valid_uuid(source_id):
        errors.append(_error("invalid_uuid", "source_id", "source_id must be a lowercase UUID"))

    device_id = payload.get("device_id")
    if device_id is None:
        errors.append(_error("missing_field", "device_id", "device_id UUID is required"))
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
        errors.append(_error("missing_field", "observed_at", "observed_at is required"))
    elif parsed_observed is None:
        errors.append(_error("invalid_timestamp", "observed_at", "must be ISO-8601 UTC"))

    ingested_at = payload.get("ingested_at")
    parsed_ingested = _parse_utc(ingested_at)
    if ingested_at is None:
        errors.append(_error("missing_field", "ingested_at", "ingested_at is required"))
    elif parsed_ingested is None:
        errors.append(_error("invalid_timestamp", "ingested_at", "must be ISO-8601 UTC"))

    if parsed_observed is not None and parsed_ingested is not None and parsed_ingested < parsed_observed:
        errors.append(_error("timestamp_skew", "ingested_at", "ingested_at cannot precede observed_at"))

    return str(source_id).lower(), str(device_id).lower(), str(observation_id).lower()


def _collect_suppressed_network_paths(payload: Mapping[str, Any], suppressed: list[str]) -> None:
    net_ifaces = payload.get("network_interfaces")
    if net_ifaces is None:
        return
    if isinstance(net_ifaces, list):
        for idx, iface in enumerate(net_ifaces):
            prefix = f"network_interfaces[{idx}]"
            already = any(s.startswith(prefix) for s in suppressed)
            if isinstance(iface, Mapping) and "address" in iface:
                suppressed.append(f"{prefix}.address")
            elif not already:
                suppressed.append(prefix)
    else:
        suppressed.append("network_interfaces")


def parse_arm_embedded_metadata(payload: Any) -> dict[str, Any]:
    """Parse ARM embedded adapter input into separated channels and observation envelope.

    Never mutates ``payload`` and performs zero network, subprocess, or live
    host-filesystem reads.
    """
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

    errors: list[dict[str, Any]] = []
    suppressed: list[str] = []
    _scan_forbidden_and_suppressed(payload, "$", errors, suppressed)

    for key in sorted(payload):
        lower_key = str(key).lower()
        if (
            key not in TOP_LEVEL_KEYS
            and lower_key not in PASSIVE_VIOLATION_KEYS
            and lower_key not in UNIVERSAL_PROBE_KEYS
            and lower_key not in SECRET_KEYS
            and lower_key not in SUPPRESSED_KEY_NAMES
        ):
            errors.append(_error("unknown_extension", str(key), "unknown top-level field; never silently dropped"))

    source_id, device_id, observation_id = _validate_envelope_metadata(payload, errors)

    board_res, board_suppressed, board_dropped, board_errors = resolve_board_channel(payload.get("board"))
    abi_res, abi_dropped, abi_errors = classify_cpu_abi(payload.get("cpu_abi"))
    fw_res, fw_dropped, fw_errors = _parse_firmware_channel(payload.get("firmware"))
    sw_res, adapter_profile, sw_dropped, sw_errors = _parse_software_channel(payload.get("software"), fw_res)

    errors.extend(board_errors)
    errors.extend(abi_errors)
    errors.extend(fw_errors)
    errors.extend(sw_errors)

    _collect_suppressed_network_paths(payload, suppressed)
    all_suppressed = sorted(set(suppressed) | set(board_suppressed))
    all_dropped = sorted(set(board_dropped) | set(abi_dropped) | set(fw_dropped) | set(sw_dropped))

    if errors:
        rejected_codes = {"passive_discovery_violation", "secret_present", "universal_package_probe_prohibited"}
        has_rejected = any(e["code"] in rejected_codes for e in errors)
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

    # Cross-check board supported arch_families vs cpu_abi arch_family without inferring either.
    board_abi_conflict = False
    if board_res["board_status"] == "resolved" and abi_res["arch_family"] is not None:
        supported = set(APPROVED_BOARD_PROFILES[board_res["board_id"]]["supported_arch_families"])
        if abi_res["arch_family"] not in supported:
            board_abi_conflict = True

    reasons: list[str] = []
    if board_res["board_status"] == "ambiguous":
        reasons.append("ambiguous_board")
    elif board_res["board_status"] == "unknown":
        reasons.append("unknown_board")
    elif board_res["board_status"] == "missing":
        reasons.append("missing_board")

    if abi_res["cpu_abi_status"] == "unsupported":
        reasons.append("unsupported_cpu_abi")
    elif abi_res["cpu_abi_status"] == "conflicting":
        reasons.append("conflicting_cpu_abi")
    elif abi_res["cpu_abi_status"] in ("unknown", "missing"):
        reasons.append(f"{abi_res['cpu_abi_status']}_cpu_abi")
    elif abi_res["cpu_abi_status"] == "mixed_arm64_kernel_arm32_userspace":
        reasons.append("mixed_kernel_userspace_abi")

    if board_abi_conflict:
        reasons.append("board_cpu_abi_mismatch")

    if fw_res["firmware_status"] == "unrecognized_format":
        reasons.append("unrecognized_firmware_format")
    elif fw_res["firmware_status"] == "missing":
        reasons.append("missing_firmware_metadata")

    if sw_res["distribution_status"] == "unsupported":
        reasons.append("unsupported_distribution")
        reasons.append("capability_only_result")
    elif sw_res["distribution_status"] == "conflicting":
        reasons.append("conflicting_software_channel")
    elif sw_res["distribution_status"] == "missing":
        reasons.append("missing_distribution")
        reasons.append("capability_only_result")
    elif sw_res["package_manager"] == "none":
        reasons.append("no_package_manager")

    if all_suppressed:
        reasons.append("unit_identifiers_suppressed")

    capabilities = {
        "board_identification": (
            "available"
            if board_res["board_status"] == "resolved"
            else ("ambiguous" if board_res["board_status"] == "ambiguous" else "unavailable")
        ),
        "cpu_abi_identification": (
            "available"
            if abi_res["cpu_abi_status"] in ("arm32", "arm64", "mixed_arm64_kernel_arm32_userspace")
            else ("unsupported" if abi_res["cpu_abi_status"] == "unsupported" else "unavailable")
        ),
        "firmware_metadata": "available" if fw_res["firmware_status"] == "observed" else "unavailable",
        "package_inventory": (
            "available"
            if sw_res["package_inventory_status"] == "observed"
            else ("unsupported" if sw_res["distribution_status"] == "unsupported" else "unavailable")
        ),
        "universal_package_probe": False,
    }

    # Determine collection_mode, overall status, and schema quality.state.
    if sw_res["distribution_status"] in ("unsupported", "missing"):
        collection_mode = "capability_only"
    elif adapter_profile["channel_kind"] in ("raw_firmware", "embedded_image_manifest"):
        collection_mode = "firmware_only"
    else:
        collection_mode = "full_channel"

    if (
        board_abi_conflict
        or board_res["board_status"] == "ambiguous"
        or abi_res["cpu_abi_status"] in ("conflicting", "unsupported")
        or sw_res["distribution_status"] == "conflicting"
    ):
        quality_state = "conflicting"
        record_status = "unsupported" if abi_res["cpu_abi_status"] == "unsupported" else "conflicting"
    elif sw_res["distribution_status"] == "unsupported":
        quality_state = "partial"
        record_status = "capability_only"
    elif (
        board_res["board_status"] in ("unknown", "missing")
        and abi_res["cpu_abi_status"] in ("unknown", "missing")
        and fw_res["firmware_status"] == "missing"
        and sw_res["distribution_status"] == "missing"
    ):
        quality_state = "unknown"
        record_status = "unknown"
    elif sw_res["distribution_status"] == "missing":
        quality_state = "partial"
        record_status = "capability_only"
    elif any(
        r in reasons
        for r in (
            "unknown_board",
            "missing_board",
            "unknown_cpu_abi",
            "missing_cpu_abi",
            "mixed_kernel_userspace_abi",
            "unrecognized_firmware_format",
        )
    ):
        quality_state = "partial"
        record_status = "partial"
    else:
        quality_state = "observed"
        record_status = "complete"

    raw_lineage = {
        "raw_payload_sha256": raw_payload_sha256,
        "board_raw": copy.deepcopy(board_res["raw"]),
        "cpu_abi_raw": copy.deepcopy(abi_res["raw"]),
        "firmware_raw": copy.deepcopy(fw_res["raw"]),
        "software_raw": copy.deepcopy(sw_res["raw"]),
        "suppressed_fields": all_suppressed,
        "dropped_fields": all_dropped,
    }

    normalized_value = {
        "board": {k: v for k, v in board_res.items() if k != "raw"},
        "cpu_abi": {k: v for k, v in abi_res.items() if k != "raw"},
        "firmware_software": {
            "adapter_profile": adapter_profile,
            "firmware": {k: v for k, v in fw_res.items() if k != "raw"},
            "software": {k: v for k, v in sw_res.items() if k != "raw"},
        },
        "capabilities": capabilities,
        "collection_mode": collection_mode,
        "passive_only": True,
        "compute_opt_in_granted": False,
        "suppressed_fields": list(all_suppressed),
    }

    observation = {
        "source_id": source_id,
        "source_record_id": f"arm-embedded:{raw_payload_sha256[:16]}",
        "device_id": device_id,
        "observation_id": observation_id,
        "observed_at": payload["observed_at"],
        "ingested_at": payload["ingested_at"],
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
        board_res=board_res,
        abi_res=abi_res,
        fw_res=fw_res,
        sw_res=sw_res,
        adapter_profile=adapter_profile,
        board_abi_conflict=board_abi_conflict,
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
