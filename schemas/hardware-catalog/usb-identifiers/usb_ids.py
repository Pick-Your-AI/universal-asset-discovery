"""USB identifier normalization for UAD hardware_catalog.

Canonical form aligns with the universal hardware catalog model
(schemas/hardware-catalog/universal-hardware-catalog-model/contract.json):
lowercase hex fields joined as ``vvvv:pppp`` for the ``usb`` identifier
namespace. Identifiers are matching evidence only, never unit identity.
Raw evidence strings are preserved verbatim so normalization stays
reversible. Vendor-only input never resolves a product.
"""

from __future__ import annotations

import re
from typing import Any

CANONICAL_USB_RE = re.compile(r"^[0-9a-f]{4}:[0-9a-f]{4}$")
HEX_PREFIX_RE = re.compile(r"^0[xX]")

DEVICE_CLASS_SCOPES = frozenset({"device", "interface_defined", "unresolved"})
TRANSPORT_MODES = frozenset({"normal", "bootloader", "unresolved"})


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


def normalize_bcd_device(raw: Any) -> str:
    """Normalize a BCD-encoded device release to four lowercase hex digits."""
    return normalize_hex_field(raw, "bcd_device", width=4)


def decode_bcd_release(bcd: str) -> str | None:
    """Decode a BCD device release into major.minor, or None when not strict BCD.

    Strict BCD requires all four nibbles to be decimal digits (0-9).
    Real devices sometimes violate this; the raw hex stays preserved and the
    decoded release stays explicitly null.
    """
    if len(bcd) != 4 or not all(char in "0123456789" for char in bcd):
        return None
    return f"{int(bcd[0:2]):d}.{bcd[2:4]}"


def to_canonical_identifier(vendor: str, product: str) -> str:
    """Build the canonical usb identifier string."""
    return f"{vendor}:{product}"


def from_canonical_identifier(value: str) -> dict[str, str]:
    """Split a canonical usb identifier string back into its fields."""
    if not CANONICAL_USB_RE.fullmatch(value):
        raise ValueError("canonical_identifier")
    vendor, product = value.split(":")
    return {"usb_vendor_id": vendor, "usb_product_id": product}
