"""Passive Folding@home hardware metadata normalization contract (#420).

Normalize the reported CPU / GPU / PCI / memory / OS metadata from the passive
Bastet ``info`` branch into device-local claims (with provenance) and separate
sanitized public catalog facts. Unit IDs, serials, usernames, account IDs, and
raw network attributes are never admitted to ``hardware_catalog``; large byte
values are preserved exactly; missing values stay unknown; and every claim is
``unverified``. Standard library only (Python 3.12+).
"""

from __future__ import annotations

import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

CONTRACT_VERSION = (1, 0, 0)
CONTRACT_VERSION_STR = "1.0.0"

#: Keys that must never reach hardware_catalog (unit/tenant/account/raw/network).
FORBIDDEN_CATALOG_KEYS = frozenset(
    {
        "serial_number",
        "unit_serial",
        "uuid",
        "gpu_uuid",
        "device_uuid",
        "device_id",
        "tenant_id",
        "account_id",
        "username",
        "hostname",
        "ip_addr",
        "mac_addr",
        "raw_value",
        "raw_payload",
    }
)


class HardwareMetadataError(ValueError):
    """Raised on a malformed snapshot or an inadmissible catalog fact."""


@dataclass(frozen=True)
class HardwareClaim:
    """One device-local hardware claim with provenance (user_data scope)."""

    kind: str  # cpu | os | gpu | memory | pci
    field: str
    value: int | float | str | None
    unit: str | None
    source_field: str
    source_value: str | None
    unverified: bool = True


@dataclass(frozen=True)
class HardwareMetadata:
    """Normalized hardware metadata, split device-local vs public catalog."""

    claims: tuple[HardwareClaim, ...]
    catalog_facts: tuple[dict[str, Any], ...]
    unknown_fields: tuple[str, ...]
    workload_executed: bool = False


def _validate_snapshot(snapshot: Any) -> dict:
    """Reuse the sibling client contract's fail-closed snapshot check (#384)."""
    client_dir = str(Path(__file__).resolve().parents[1])
    if client_dir not in sys.path:
        sys.path.insert(0, client_dir)
    from client import validate_state_snapshot  # noqa: PLC0415

    return validate_state_snapshot(snapshot)


def _clean(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _parse_bytes(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int) and value >= 0:
        return value  # arbitrary-precision, no overflow
    if isinstance(value, str) and value.strip():
        try:
            return int(value.strip())
        except ValueError:
            return None
    return None


def _find_forbidden_keys(payload: Any, forbidden: frozenset[str]) -> list[str]:
    found: list[str] = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            if str(key).lower() in forbidden:
                found.append(str(key))
            found.extend(_find_forbidden_keys(value, forbidden))
    elif isinstance(payload, list):
        for item in payload:
            found.extend(_find_forbidden_keys(item, forbidden))
    return found


def assert_catalog_admissible(fact: dict[str, Any]) -> None:
    """Fail closed when a catalog fact carries unit/tenant/account/raw keys."""
    leaked = _find_forbidden_keys(fact, FORBIDDEN_CATALOG_KEYS)
    if leaked:
        raise HardwareMetadataError(
            "catalog fact carries forbidden keys: " + ", ".join(sorted(set(leaked)))
        )


def _gpu_entries(info: dict) -> list[dict]:
    gpus = info.get("gpus")
    if gpus is None or gpus == {} or gpus == []:
        return []
    if isinstance(gpus, list):
        return [entry for entry in gpus if isinstance(entry, dict)]
    if isinstance(gpus, dict):
        return [value for value in gpus.values() if isinstance(value, dict)]
    raise HardwareMetadataError("info.gpus must be an object or array")


def normalize_hardware(snapshot: Any) -> HardwareMetadata:
    """Normalize the passive snapshot's ``info`` branch into typed claims + facts."""
    validated = _validate_snapshot(snapshot)
    info = validated["info"]

    claims: list[HardwareClaim] = []
    facts: list[dict[str, Any]] = []
    unknown: list[str] = []

    # --- CPU ---
    architecture = _clean(info.get("cpu"))
    brand = _clean(info.get("cpu_brand"))
    cpus = info.get("cpus")
    logical_processors = cpus if isinstance(cpus, int) and not isinstance(cpus, bool) and cpus >= 0 else None

    claims.append(
        HardwareClaim("cpu", "architecture", architecture, None, "cpu",
                      info.get("cpu") if isinstance(info.get("cpu"), str) else None)
    )
    claims.append(
        HardwareClaim("cpu", "brand", brand, None, "cpu_brand",
                      info.get("cpu_brand") if isinstance(info.get("cpu_brand"), str) else None)
    )
    claims.append(
        HardwareClaim("cpu", "logical_processors", logical_processors, "count", "cpus",
                      str(cpus) if cpus is not None else None)
    )
    cpu_fact: dict[str, Any] = {"kind": "cpu", "architecture": architecture, "brand": brand,
                                "logical_processors": logical_processors}
    assert_catalog_admissible(cpu_fact)
    facts.append(cpu_fact)
    if architecture is None:
        unknown.append("cpu")
    if brand is None:
        unknown.append("cpu_brand")
    if logical_processors is None:
        unknown.append("cpus")

    # --- OS ---
    os_name = _clean(info.get("os"))
    os_version = info.get("os_version")
    os_version_value = os_version if isinstance(os_version, (str, int)) else None
    claims.append(
        HardwareClaim("os", "name", os_name, None, "os",
                      info.get("os") if isinstance(info.get("os"), str) else None)
    )
    claims.append(
        HardwareClaim("os", "version", os_version_value, None, "os_version",
                      str(os_version) if os_version is not None else None)
    )
    os_fact: dict[str, Any] = {"kind": "os", "name": os_name,
                               "version": str(os_version_value) if os_version_value is not None else None}
    assert_catalog_admissible(os_fact)
    facts.append(os_fact)
    if os_name is None:
        unknown.append("os")
    if os_version_value is None:
        unknown.append("os_version")

    # --- GPU / PCI / memory ---
    for ordinal, entry in enumerate(_gpu_entries(info)):
        vendor = _clean(entry.get("vendor"))
        device = _clean(entry.get("device"))
        pci_bus = _clean(entry.get("pci_bus"))
        pci_slot = _clean(entry.get("pci_slot"))
        vram_bytes = _parse_bytes(entry.get("vram_bytes"))

        claims.append(
            HardwareClaim("gpu", "vendor", vendor, None, "vendor",
                          entry.get("vendor") if isinstance(entry.get("vendor"), str) else None)
        )
        claims.append(
            HardwareClaim("gpu", "device", device, None, "device",
                          entry.get("device") if isinstance(entry.get("device"), str) else None)
        )
        claims.append(HardwareClaim("pci", "pci_bus", pci_bus, None, "pci_bus", pci_bus))
        claims.append(HardwareClaim("pci", "pci_slot", pci_slot, None, "pci_slot", pci_slot))
        claims.append(
            HardwareClaim("memory", "vram_bytes", vram_bytes, "bytes", "vram_bytes",
                          str(vram_bytes) if vram_bytes is not None else None)
        )

        gpu_fact: dict[str, Any] = {
            "kind": "gpu",
            "ordinal": ordinal,
            "vendor": vendor,
            "device": device,
            "pci_bus": pci_bus,
            "pci_slot": pci_slot,
            "vram_bytes": vram_bytes,
        }
        assert_catalog_admissible(gpu_fact)
        facts.append(gpu_fact)

        if vram_bytes is None:
            unknown.append(f"gpu_{ordinal}_vram_bytes")

    return HardwareMetadata(
        claims=tuple(claims),
        catalog_facts=tuple(facts),
        unknown_fields=tuple(unknown),
        workload_executed=False,
    )
