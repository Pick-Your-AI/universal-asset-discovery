"""Canonical ingest normalization (UAD-E12-WP05-T01, #857).

Transforms validated v1 observation envelopes into typed hardware/software
observations and catalog-safe projections. Python 3.12+ standard library only
plus the repo's stdlib-only `uad_provenance` package for raw lineage digests.

Guarantees:
- Deterministic: output is a pure function of the input; no wall-clock data.
- Raw immutability: `raw_value` / `normalized_value` are copied verbatim and
  never mutated, dropped, rounded or coerced.
- Original units, precision and unrecognized labels stay recoverable: the
  typed value keeps the original unit string, numbers are never re-rounded,
  and unrecognized field names/units are carried as explicit labels.
- Explicit verification: values typed as `verified`, `unverified` or
  `unknown`; locale-formatted or unrecognized numeric strings are never
  silently reinterpreted.
- Catalog boundary: projections carry product-class data plus source lineage
  (source id + raw digest) only — no device ids, tenant ids, serials or MACs.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT / "packages") not in sys.path:
    sys.path.insert(0, str(ROOT / "packages"))

from uad_provenance.source_provenance import canonical, sha256  # noqa: E402

NORMALIZER_VERSION = "1.0.0"

#: field_name -> (observation_type, kind)
FIELD_KIND_MAP = {
    "cpu_logical_processors": ("hardware", "cpu"),
    "cpu_model": ("hardware", "cpu"),
    "cpu_clock_mhz": ("hardware", "cpu"),
    "gpu_vram_mb": ("hardware", "gpu"),
    "gpu_model": ("hardware", "gpu"),
    "cuda_capable": ("hardware", "gpu"),
    "opencl_capable": ("hardware", "gpu"),
    "memory_total_bytes": ("hardware", "memory"),
    "storage_total_bytes": ("hardware", "storage"),
    "pci_device_id": ("hardware", "system"),
    "os_name": ("software", "operating_system"),
    "os_version": ("software", "operating_system"),
    "firmware_version": ("software", "firmware"),
    "installed_software_name": ("software", "installed_software"),
}

#: field_name suffix -> canonical unit name. Anything else is "unknown" but
#: the original suffix stays recoverable in unit_original.
UNIT_SUFFIX_MAP = {
    "_mb": "megabytes",
    "_gb": "gigabytes",
    "_kb": "kilobytes",
    "_bytes": "bytes",
    "_mhz": "megahertz",
    "_ghz": "gigahertz",
    "_count": "count",
    "_processors": "count",
}

#: Keys that must never appear in catalog projections.
CATALOG_EXCLUDED_KEYS = frozenset(
    {"device_id", "device_uuid", "tenant_id", "serial", "serial_number", "mac_address"}
)

VERIFIED_SPECIFICITY = ("exact_identifier", "structured_attribute")


def _error(code: str, path: str, detail: str | None = None) -> dict:
    entry: dict = {"code": code, "path": path}
    if detail:
        entry["detail"] = detail
    return entry


def _unit_for_field(field_name: str) -> tuple[str | None, str | None]:
    """Return (canonical_unit, original_suffix) for a field name."""
    for suffix in sorted(UNIT_SUFFIX_MAP, key=len, reverse=True):
        if field_name.endswith(suffix):
            return UNIT_SUFFIX_MAP[suffix], suffix.lstrip("_")
    segments = field_name.split("_")
    return "unknown", segments[-1] if len(segments) > 1 else None


def _verification_state(normalized: dict) -> str:
    value_state = normalized.get("value_state")
    permission = normalized.get("permission_state")
    specificity = normalized.get("specificity")
    if value_state in ("unknown", "unavailable") or permission in ("denied", "restricted"):
        return "unknown"
    if value_state == "observed" and permission == "granted" and specificity in VERIFIED_SPECIFICITY:
        return "verified"
    return "unverified"


def _typed_value(field_name: str, value) -> dict:
    unit, unit_original = _unit_for_field(field_name)
    if isinstance(value, str):
        if any(separator in value for separator in (",", " ")) and any(
            char.isdigit() for char in value
        ):
            # Locale-formatted numeric string: preserved verbatim, never
            # silently reinterpreted as a number.
            return {
                "value": value,
                "value_type": "string",
                "unit": None,
                "unit_original": None,
                "numeric_interpretation": None,
                "unverified_reason": "locale_separator_unparsed",
            }
        return {
            "value": value,
            "value_type": "string",
            "unit": None,
            "unit_original": None,
            "numeric_interpretation": None,
        }
    if isinstance(value, bool):
        return {"value": value, "value_type": "boolean", "unit": None, "unit_original": None}
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return {
            "value": value,
            "value_type": "number",
            "unit": unit,
            "unit_original": unit_original,
            "precision_preserved": True,
        }
    if value is None:
        return {"value": None, "value_type": "null", "unit": None, "unit_original": None}
    return {
        "value": value,
        "value_type": "unrecognized",
        "unit": unit,
        "unit_original": unit_original,
        "numeric_interpretation": None,
    }


def normalize_record(observation: dict) -> dict:
    """Normalize one validated envelope into a typed observation + projection.

    Returns {"ok", "errors", "observation", "catalog_projection"}. The input
    is never mutated.
    """
    errors: list[dict] = []
    if not isinstance(observation, dict):
        return {
            "ok": False,
            "errors": [_error("invalid_type", "$", "observation must be an object")],
            "observation": None,
            "catalog_projection": None,
        }

    raw_value = observation.get("raw_value")
    normalized_value = observation.get("normalized_value")
    if not isinstance(raw_value, dict):
        errors.append(_error("invalid_type", "raw_value", "must be an object"))
    if not isinstance(normalized_value, dict):
        errors.append(_error("invalid_type", "normalized_value", "must be an object"))
    if errors:
        return {"ok": False, "errors": errors, "observation": None, "catalog_projection": None}

    field_name = normalized_value.get("field_name")
    if not isinstance(field_name, str) or not field_name.strip():
        errors.append(_error("missing_field", "normalized_value.field_name", "field_name is required"))
        return {"ok": False, "errors": errors, "observation": None, "catalog_projection": None}

    observation_type, kind = FIELD_KIND_MAP.get(field_name, ("hardware", "generic"))
    unrecognized_label = None if field_name in FIELD_KIND_MAP else field_name
    value = normalized_value.get("value")
    verification = _verification_state(normalized_value)

    raw_lineage = {
        "source_id": observation.get("source_id"),
        "source_record_id": observation.get("source_record_id"),
        "device_id": observation.get("device_id"),
        "observed_at": observation.get("observed_at"),
        "ingested_at": observation.get("ingested_at"),
        "collector_version": observation.get("collector_version"),
        "schema_version": observation.get("schema_version"),
        "raw_digest": sha256(canonical(raw_value)),
    }

    typed = {
        "normalizer_version": NORMALIZER_VERSION,
        "observation_type": observation_type,
        "kind": kind,
        "field_name": field_name,
        "typed_value": _typed_value(field_name, value),
        "verification_state": verification,
        "unrecognized_label": unrecognized_label,
        "raw_lineage": raw_lineage,
        # Raw evidence is preserved verbatim (deep-copied, never mutated).
        "raw_value": copy.deepcopy(raw_value),
        "normalized_value": copy.deepcopy(normalized_value),
    }

    projection = {
        "record_kind": "hardware_product" if observation_type == "hardware" else "software_product",
        "kind": kind,
        "field_name": field_name,
        "typed_value": _typed_value(field_name, value),
        "verification_state": verification,
        "unrecognized_label": unrecognized_label,
        "lineage": {
            "source_id": observation.get("source_id"),
            "source_record_id": observation.get("source_record_id"),
            "raw_digest": raw_lineage["raw_digest"],
        },
    }

    return {
        "ok": True,
        "errors": [],
        "observation": typed,
        "catalog_projection": projection,
    }


def projection_leaks_unit_identity(projection: dict) -> list[str]:
    """Return excluded keys found at any depth of a catalog projection."""
    leaks: list[str] = []

    def walk(value, path: str) -> None:
        if isinstance(value, dict):
            for key, child in value.items():
                if key in CATALOG_EXCLUDED_KEYS:
                    leaks.append(f"{path}.{key}".lstrip("."))
                walk(child, f"{path}.{key}")
        elif isinstance(value, list):
            for index, child in enumerate(value):
                walk(child, f"{path}[{index}]")

    walk(projection, "")
    return leaks


def canonical_json(value) -> str:
    """Deterministic serialization used for golden comparisons."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
