"""SMBIOS field normalization for UAD hardware_catalog.

Canonical form aligns with the universal hardware catalog model
(schemas/hardware-catalog/universal-hardware-catalog-model/contract.json):
``type[124]:<manufacturer>|<product>`` for the ``smbios_product`` identifier
namespace; types 0, 3 and 17 use the same shape as a documented extension.
OEM placeholder strings normalize to explicit ``unknown`` and never become
catalog values. Serial, UUID and SKU fields are unit identity and stay out
of hardware_catalog entirely.
"""

from __future__ import annotations

import re
from typing import Any

UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)

SUPPORTED_SMBIOS_TYPES = frozenset({"0", "1", "2", "3", "4", "17"})

TYPE_FIELDS: dict[str, dict[str, str]] = {
    "0": {
        "bios_vendor": "manufacturer",
        "bios_version": "product",
        "bios_release_date": "release_date",
    },
    "1": {
        "system_manufacturer": "manufacturer",
        "system_product_name": "product",
        "system_version": "version",
        "system_family": "family",
    },
    "2": {
        "baseboard_manufacturer": "manufacturer",
        "baseboard_product": "product",
        "baseboard_version": "version",
    },
    "3": {
        "chassis_manufacturer": "manufacturer",
        "chassis_type": "product",
        "chassis_version": "version",
    },
    "4": {
        "processor_socket": "socket",
        "processor_manufacturer": "manufacturer",
        "processor_version": "product",
        "processor_part_number": "part_number",
        "processor_id": "processor_id",
    },
    "17": {
        "memory_manufacturer": "manufacturer",
        "memory_part_number": "product",
        "memory_size_mb": "size",
        "memory_type": "memory_type",
        "memory_speed_mts": "speed",
    },
}

# Casefolded OEM placeholder strings. Matching is case-insensitive and
# ignores leading/trailing whitespace and NUL padding (0x00-filled strings).
SENTINEL_STRINGS = frozenset(
    {
        "to be filled by o.e.m.",
        "not specified",
        "default string",
        "system product name",
        "system version",
        "system manufacturer",
        "base board product name",
        "base board version",
        "chassis version",
        "chassis manufacture",
        "none",
    }
)


def normalize_sentinel_string(raw: Any) -> tuple[str | None, str | None]:
    """Normalize one SMBIOS string field.

    Returns ``(value, unknown_reason)``. Placeholder strings and empty or
    NUL-padded values return ``(None, reason)`` so they never enter the
    catalog as real values.
    """
    if not isinstance(raw, str):
        return None, "not_a_string"
    value = raw.strip().strip("\x00").strip()
    if value == "":
        return None, "empty"
    if value.casefold() in SENTINEL_STRINGS:
        return None, "oem_placeholder"
    return value, None


def normalize_uuid_status(raw: Any) -> dict[str, Any]:
    """Classify a system UUID. Every variant is unit identity and excluded
    from hardware_catalog; sentinel UUIDs are additionally marked unknown."""
    if not isinstance(raw, str):
        return {"status": "invalid_uuid", "unit_telemetry_excluded": True}
    value = raw.strip().upper()
    if value == "00000000-0000-0000-0000-000000000000":
        return {"status": "unknown_zero", "unit_telemetry_excluded": True}
    if value == "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF":
        return {"status": "unknown_ff", "unit_telemetry_excluded": True}
    if re.fullmatch(r"^03000000-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}$", value):
        return {"status": "unknown_legacy_byteorder", "unit_telemetry_excluded": True}
    if UUID_RE.fullmatch(value):
        return {"status": "valid_unit_uuid", "unit_telemetry_excluded": True}
    return {"status": "invalid_uuid", "unit_telemetry_excluded": True}


def to_canonical_identifier(smbios_type: str, manufacturer: str, product: str) -> str:
    """Build the canonical smbios_product identifier string."""
    return f"type{smbios_type}:{manufacturer}|{product}"
