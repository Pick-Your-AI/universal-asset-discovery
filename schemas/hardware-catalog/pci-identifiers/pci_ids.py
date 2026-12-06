"""PCI identifier normalization for UAD hardware_catalog.

Canonical form aligns with the universal hardware catalog model
(schemas/hardware-catalog/universal-hardware-catalog-model/contract.json):
lowercase hex fields joined as ``vvvv:dddd[:ssss:ssss]`` for the
``pci`` identifier namespace. Identifiers are matching evidence only,
never unit identity. Raw evidence strings are preserved verbatim so
normalization stays reversible.
"""

from __future__ import annotations

import re
from typing import Any

CANONICAL_PCI_RE = re.compile(
    r"^[0-9a-f]{4}:[0-9a-f]{4}(?::[0-9a-f]{4}:[0-9a-f]{4})?$"
)
HEX_PREFIX_RE = re.compile(r"^0[xX]")


def normalize_hex_field(raw: Any, field: str, width: int = 4) -> str:
    """Normalize one raw hex field: strip, drop 0x, lowercase, pad to width.

    Raises ValueError with the field name when the value is not hex or is
    longer than the field width. Leading zeros are insignificant.
    """
    if not isinstance(raw, str):
        raise ValueError(field)
    value = HEX_PREFIX_RE.sub("", raw.strip())
    if not re.fullmatch(rf"[0-9a-fA-F]{{1,{width}}}", value):
        raise ValueError(field)
    return value.lower().rjust(width, "0")


def normalize_revision(raw: Any) -> str:
    """Normalize a PCI revision byte to two lowercase hex digits."""
    return normalize_hex_field(raw, "revision_id", width=2)


def to_canonical_identifier(
    vendor: str,
    device: str,
    subsystem_vendor: str | None = None,
    subsystem_device: str | None = None,
) -> str:
    """Build the canonical pci identifier string."""
    base = f"{vendor}:{device}"
    if subsystem_vendor is not None and subsystem_device is not None:
        return f"{base}:{subsystem_vendor}:{subsystem_device}"
    return base


def from_canonical_identifier(value: str) -> dict[str, str | None]:
    """Split a canonical pci identifier string back into its fields."""
    if not CANONICAL_PCI_RE.fullmatch(value):
        raise ValueError("canonical_identifier")
    parts = value.split(":")
    if len(parts) == 4:
        return {
            "pci_vendor_id": parts[0],
            "pci_device_id": parts[1],
            "pci_subsystem_vendor_id": parts[2],
            "pci_subsystem_device_id": parts[3],
        }
    return {
        "pci_vendor_id": parts[0],
        "pci_device_id": parts[1],
        "pci_subsystem_vendor_id": None,
        "pci_subsystem_device_id": None,
    }
