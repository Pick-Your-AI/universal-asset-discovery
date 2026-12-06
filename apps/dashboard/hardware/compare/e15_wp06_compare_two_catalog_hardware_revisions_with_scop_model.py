"""View model for comparing two catalog hardware revisions with scoped evidence.

Stdlib only (Python 3.12+). Turns two E13-09 hardware revision documents into
a read-only, shared-plane comparison model:

- no inferred performance or specification difference for missing/unknown
  values (``comparison_status == "unknown"``, ``delta is None``,
  ``difference_inferred is False``);
- display units are preserved verbatim on every cell, with exact ``Decimal``
  normalization for compatible dimensions (e.g. ``3 GHz`` == ``3000000000 Hz``)
  and explicit ``unit_mismatch`` refusal on incompatible/unrecognized units;
- verified, unverified, and disputed values stay explicit; disputed claims keep
  all attributed values and evidence without silent coercion;
- product facts and revision facts remain separate and specification evidence
  is strictly scoped to each revision's own ID;
- unit, tenant, device, host, and serial data are rejected before rendering;
- WCAG 2.2 AA semantics come from the E15-01 shell contract.
"""

from __future__ import annotations

from collections.abc import Mapping
from decimal import Decimal
import json
import math
from pathlib import Path
from typing import Any

from services.api.architecture.contracts import ERROR_CATALOG
from services.api.catalog.hardware import hardware_catalog_api as catalog_api

from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y
from apps.dashboard.architecture.shell import dashboard_security as shell_security
from apps.dashboard.hardware.compare import (
    e15_wp06_compare_two_catalog_hardware_revisions_with_scop_routes as routes,
)

SLOW_THRESHOLD_MS = 1500

STATUS_LOADING = "loading"
STATUS_SLOW = "slow"
STATUS_READY = "ready"
STATUS_EMPTY = "empty"
STATUS_DENIED = "denied"
STATUS_ERROR = "error"
STATUSES = frozenset(
    {
        STATUS_LOADING,
        STATUS_SLOW,
        STATUS_READY,
        STATUS_EMPTY,
        STATUS_DENIED,
        STATUS_ERROR,
    }
)
DENIED_HTTP_STATUSES = frozenset({401, 402, 403})

PAGE_HEADING = {
    "level": 1,
    "id": "hardware-compare-heading",
    "text": "Compare hardware revisions",
}
SECTION_HEADING_LEVEL = 2
ITEM_HEADING_LEVEL = 3

PASSIVE_CAPABILITIES = {"read_only": True, "actions": []}

UNIT_FACTORS: dict[str, tuple[str, Decimal]] = {
    "Hz": ("Hz", Decimal("1")),
    "kHz": ("Hz", Decimal("1000")),
    "MHz": ("Hz", Decimal("1000000")),
    "GHz": ("Hz", Decimal("1000000000")),
    "mW": ("W", Decimal("0.001")),
    "W": ("W", Decimal("1")),
    "kW": ("W", Decimal("1000")),
    "B": ("byte", Decimal("1")),
    "byte": ("byte", Decimal("1")),
    "bytes": ("byte", Decimal("1")),
    "KB": ("byte", Decimal("1000")),
    "MB": ("byte", Decimal("1000000")),
    "GB": ("byte", Decimal("1000000000")),
    "TB": ("byte", Decimal("1000000000000")),
    "KiB": ("byte", Decimal("1024")),
    "MiB": ("byte", Decimal("1048576")),
    "GiB": ("byte", Decimal("1073741824")),
    "TiB": ("byte", Decimal("1099511627776")),
    "count": ("count", Decimal("1")),
}

EXPECTED_SPEC_UNITS: dict[str, str] = dict(catalog_api.CONTRACT["spec_units"])
PRESENT_VALUE_STATUSES = frozenset({"published", "measured", "unverified"})
ALLOWED_VERIFICATION_STATUSES = frozenset(
    {"verified", "unverified", "disputed", "unknown"}
)

FIXTURE_GROUPS = ("routes", "query_states", "states", "comparisons")
FIXTURE_FIELDS = frozenset(
    {
        "synthetic",
        "description",
        "api_fixture",
        "revision_a0_id",
        "revision_b1_id",
        "revision_unresolved_id",
        "revision_y200_id",
        *FIXTURE_GROUPS,
    }
)


class HardwareCompareModelError(ValueError):
    """Raised when a comparison payload violates the contract."""


def _format_decimal(value: Decimal) -> str:
    if value == value.to_integral_value():
        return str(int(value))
    text = format(value.normalize(), "f")
    return text.rstrip("0").rstrip(".") if "." in text else text


def _json_number(value: Decimal) -> int | float:
    if value == value.to_integral_value():
        return int(value)
    return float(value)


def _assert_compare_safe(payload: Any) -> None:
    """Fail closed if input or rendered output carries unit, tenant, device, or serial data."""
    catalog_api.assert_no_unit_data(payload)
    leaked = shell_security.find_private_keys(payload)
    if leaked:
        raise shell_security.ShellSecurityError(
            "private_key_in_compare", f"comparison contains private keys {leaked}"
        )
    serialized = json.dumps(payload)
    if shell_security.private_value_kind(serialized) is not None:
        raise shell_security.ShellSecurityError(
            "private_value_in_compare",
            "comparison contains a private identifier value",
        )


def _edges(evidence: Any, *, allow_empty: bool = False) -> list[dict[str, Any]]:
    if not isinstance(evidence, list):
        raise HardwareCompareModelError("evidence must be a list")
    if not evidence:
        if allow_empty:
            return []
        raise HardwareCompareModelError("catalog records must carry evidence")
    edges = []
    for item in evidence:
        if not isinstance(item, Mapping):
            raise HardwareCompareModelError("evidence items must be objects")
        rights = item.get("rights")
        if rights not in catalog_api.CONTRACT["evidence_rights"]["publishable"]:
            raise HardwareCompareModelError(
                f"evidence rights are not publishable: {rights!r}"
            )
        if rights == "cleared" and not item.get("terms"):
            raise HardwareCompareModelError("cleared evidence requires terms")
        for req in ("kind", "source", "retrieved_at"):
            if not item.get(req):
                raise HardwareCompareModelError(f"evidence item missing {req!r}")
        edges.append(
            {
                "kind": item["kind"],
                "source": item["source"],
                "rights": rights,
                "terms": item.get("terms"),
                "retrieved_at": item["retrieved_at"],
            }
        )
    return edges


def _validate_numeric(value: Any, label: str) -> Decimal:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value < 0
    ):
        raise HardwareCompareModelError(
            f"{label} value must be a finite non-negative number"
        )
    return Decimal(str(value))


def _normalize_unit_value(
    value_dec: Decimal, unit: Any, label: str
) -> tuple[str, str | None, Decimal | None, bool]:
    if not isinstance(unit, str) or not unit.strip():
        raise HardwareCompareModelError(f"{label} must specify a non-empty unit")
    factor_entry = UNIT_FACTORS.get(unit)
    if factor_entry is None:
        return unit, None, None, False
    canonical_unit, factor = factor_entry
    return unit, canonical_unit, value_dec * factor, True


def _parse_claim(claim: Mapping[str, Any], index: int) -> dict[str, Any]:
    if not isinstance(claim, Mapping):
        raise HardwareCompareModelError(f"claims[{index}] must be an object")
    value_dec = _validate_numeric(claim.get("value"), f"claims[{index}]")
    value_status = claim.get("value_status")
    if value_status not in PRESENT_VALUE_STATUSES:
        raise HardwareCompareModelError(
            f"claims[{index}].value_status must be one of {sorted(PRESENT_VALUE_STATUSES)}"
        )
    raw_unit, canonical_unit, norm_dec, recognized = _normalize_unit_value(
        value_dec, claim.get("unit"), f"claims[{index}]"
    )
    edges = _edges(claim.get("evidence"))
    verification = claim.get("verification_status")
    if verification is None:
        verification = "unverified" if value_status == "unverified" else "verified"
    elif verification not in {"verified", "unverified"}:
        raise HardwareCompareModelError(
            f"claims[{index}].verification_status must be verified or unverified"
        )
    return {
        "value": _json_number(value_dec),
        "unit": raw_unit,
        "display": f"{_format_decimal(value_dec)} {raw_unit}",
        "canonical_unit": canonical_unit,
        "normalized_value": _json_number(norm_dec) if norm_dec is not None else None,
        "normalized_decimal": norm_dec,
        "unit_recognized": recognized,
        "value_status": value_status,
        "verification_status": verification,
        "evidence": edges,
    }


def _parse_spec(spec: Mapping[str, Any], revision_id: str) -> dict[str, Any]:
    if not isinstance(spec, Mapping) or not isinstance(spec.get("name"), str) or not spec["name"]:
        raise HardwareCompareModelError("specification must be an object with a non-empty name")
    name = spec["name"]
    subject_id = spec.get("subject_id")
    if subject_id is not None and subject_id != revision_id:
        raise HardwareCompareModelError(
            f"specification {name!r} subject_id {subject_id!r} is outside revision {revision_id!r}"
        )

    explicit_verification = spec.get("verification_status")
    if (
        explicit_verification is not None
        and explicit_verification not in ALLOWED_VERIFICATION_STATUSES
    ):
        raise HardwareCompareModelError(
            f"specification {name!r} has invalid verification_status {explicit_verification!r}"
        )

    raw_claims = spec.get("claims")
    if raw_claims is not None:
        if not isinstance(raw_claims, list) or not raw_claims:
            raise HardwareCompareModelError(
                f"specification {name!r} claims must be a non-empty list"
            )
        claims = [_parse_claim(item, idx) for idx, item in enumerate(raw_claims)]
        normalized_signatures = {
            (
                item["canonical_unit"],
                item["normalized_decimal"]
                if item["unit_recognized"]
                else (item["unit"], item["value"]),
            )
            for item in claims
        }
        is_disputed = (
            explicit_verification == "disputed" or len(normalized_signatures) > 1
        )
        if explicit_verification == "disputed" and len(claims) < 2:
            raise HardwareCompareModelError(
                f"disputed specification {name!r} requires at least two claims"
            )
        if is_disputed:
            all_evidence = [edge for claim in claims for edge in claim["evidence"]]
            public_claims = [
                {k: v for k, v in claim.items() if k != "normalized_decimal"}
                for claim in claims
            ]
            summary_parts = [claim["display"] for claim in claims]
            return {
                "name": name,
                "has_value": True,
                "present": True,
                "value": None,
                "unit": None,
                "display": "disputed: " + " vs ".join(summary_parts),
                "canonical_unit": None,
                "normalized_value": None,
                "normalized_decimal": None,
                "unit_recognized": False,
                "value_status": "disputed",
                "verification_status": "disputed",
                "recorded_unknown": False,
                "evidence": all_evidence,
                "claims": public_claims,
            }
        chosen = claims[0]
        verification = (
            explicit_verification
            if explicit_verification in {"verified", "unverified"}
            else (
                "unverified"
                if any(c["verification_status"] == "unverified" for c in claims)
                else "verified"
            )
        )
        return {
            "name": name,
            "has_value": True,
            "present": True,
            "value": chosen["value"],
            "unit": chosen["unit"],
            "display": chosen["display"],
            "canonical_unit": chosen["canonical_unit"],
            "normalized_value": chosen["normalized_value"],
            "normalized_decimal": chosen["normalized_decimal"],
            "unit_recognized": chosen["unit_recognized"],
            "value_status": chosen["value_status"],
            "verification_status": verification,
            "recorded_unknown": False,
            "evidence": [edge for claim in claims for edge in claim["evidence"]],
            "claims": [],
        }

    if explicit_verification == "disputed":
        raise HardwareCompareModelError(
            f"disputed specification {name!r} requires a claims list with at least two claims"
        )

    value = spec.get("value")
    value_status = spec.get("value_status")
    present_flag = spec.get("present")

    if value_status == "unknown" and value is not None:
        raise HardwareCompareModelError(
            f"unknown specification {name!r} must have a null value"
        )
    if present_flag is False and value is not None:
        raise HardwareCompareModelError(
            f"absent specification {name!r} must have a null value"
        )

    if value is None or value_status == "unknown" or present_flag is False:
        recorded = present_flag is True and value_status == "unknown"
        edges = _edges(spec.get("evidence", []), allow_empty=not recorded)
        return {
            "name": name,
            "has_value": False,
            "present": recorded,
            "value": None,
            "unit": spec.get("unit"),
            "display": "unknown",
            "canonical_unit": None,
            "normalized_value": None,
            "normalized_decimal": None,
            "unit_recognized": False,
            "value_status": "unknown",
            "verification_status": "unknown",
            "recorded_unknown": recorded,
            "evidence": edges,
            "claims": [],
        }

    if value_status not in PRESENT_VALUE_STATUSES:
        raise HardwareCompareModelError(
            f"specification {name!r} has invalid value_status {value_status!r}"
        )
    value_dec = _validate_numeric(value, f"specification {name!r}")
    raw_unit, canonical_unit, norm_dec, recognized = _normalize_unit_value(
        value_dec, spec.get("unit"), f"specification {name!r}"
    )
    edges = _edges(spec.get("evidence"))
    verification = explicit_verification
    if verification is None:
        verification = "unverified" if value_status == "unverified" else "verified"
    elif verification not in {"verified", "unverified"}:
        raise HardwareCompareModelError(
            f"present specification {name!r} cannot have verification_status {verification!r}"
        )

    return {
        "name": name,
        "has_value": True,
        "present": True,
        "value": _json_number(value_dec),
        "unit": raw_unit,
        "display": f"{_format_decimal(value_dec)} {raw_unit}",
        "canonical_unit": canonical_unit,
        "normalized_value": _json_number(norm_dec) if norm_dec is not None else None,
        "normalized_decimal": norm_dec,
        "unit_recognized": recognized,
        "value_status": value_status,
        "verification_status": verification,
        "recorded_unknown": False,
        "evidence": edges,
        "claims": [],
    }


def _missing_spec(name: str, default_unit: str | None = None) -> dict[str, Any]:
    return {
        "name": name,
        "has_value": False,
        "present": False,
        "value": None,
        "unit": default_unit,
        "display": "unknown",
        "canonical_unit": None,
        "normalized_value": None,
        "normalized_decimal": None,
        "unit_recognized": False,
        "value_status": "unknown",
        "verification_status": "unknown",
        "recorded_unknown": False,
        "evidence": [],
        "claims": [],
    }


def _public_cell(cell: Mapping[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in cell.items() if k != "normalized_decimal"}


def _parse_revision_doc(document: Mapping[str, Any], side: str) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    if not isinstance(document, Mapping) or not isinstance(document.get("revision"), Mapping):
        raise HardwareCompareModelError(f"{side} document must contain a 'revision' object")
    revision = document["revision"]
    revision_id = revision.get("id")
    if not isinstance(revision_id, str) or not revision_id:
        raise HardwareCompareModelError(f"{side} revision must carry a non-empty 'id'")
    status = revision.get("revision_status")
    label = revision.get("revision_label")
    if status == "evidenced":
        if not isinstance(label, str) or not label:
            raise HardwareCompareModelError(f"{side} evidenced revision requires a label")
        resolved = True
    elif status == "unresolved":
        if label is not None:
            raise HardwareCompareModelError(f"{side} unresolved revision must have a null label")
        resolved = False
    else:
        raise HardwareCompareModelError(f"{side} revision has invalid status {status!r}")

    if "resolved" in revision and revision["resolved"] is not resolved:
        raise HardwareCompareModelError(
            f"{side} revision resolved flag disagrees with revision_status"
        )

    handle = routes.revision_handle(revision_id)
    identifiers = []
    for item in revision.get("identifiers", []):
        if not isinstance(item, Mapping):
            raise HardwareCompareModelError(f"{side} identifier must be an object")
        identifiers.append(
            {
                "namespace": item.get("namespace"),
                "value": item.get("value"),
                "evidence": _edges(item.get("evidence")),
            }
        )

    raw_specs = revision.get("specifications", [])
    if not isinstance(raw_specs, list):
        raise HardwareCompareModelError(f"{side} specifications must be a list")
    specs: dict[str, dict[str, Any]] = {}
    for raw_spec in raw_specs:
        parsed = _parse_spec(raw_spec, revision_id)
        if parsed["name"] in specs:
            raise HardwareCompareModelError(
                f"{side} duplicate specification {parsed['name']!r}"
            )
        specs[parsed["name"]] = parsed

    product_raw = document.get("product")
    product_context = {}
    if isinstance(product_raw, Mapping):
        product_context = {
            "id": product_raw.get("id"),
            "vendor_id": product_raw.get("vendor_id"),
            "vendor_name": product_raw.get("vendor_name"),
            "category": product_raw.get("category"),
            "title": product_raw.get("title"),
        }

    summary = {
        "side": side,
        "handle": handle,
        "revision_id": revision_id,
        "product_id": revision.get("product_id"),
        "label": label,
        "status": status,
        "resolved": resolved,
        "title": f"Revision {label}" if label else "Revision unresolved",
        "heading": {
            "level": ITEM_HEADING_LEVEL,
            "id": f"revision-{side}-{handle}",
            "text": f"Revision {label}" if label else "Revision unresolved",
        },
        "product": product_context,
        "identifiers": identifiers,
        "evidence": _edges(revision.get("evidence")),
        "caveat": None
        if resolved
        else "The evidence does not settle this revision; revision-dependent specifications stay unknown.",
    }
    return summary, specs


def _compare_spec(name: str, left: dict[str, Any], right: dict[str, Any]) -> dict[str, Any]:
    missing_sides = [
        side for side, cell in (("left", left), ("right", right)) if not cell["has_value"]
    ]
    if missing_sides:
        return {
            "name": name,
            "comparison_status": "unknown",
            "comparable": False,
            "difference_inferred": False,
            "equivalent": None,
            "unit_mismatch": False,
            "unit_converted": False,
            "has_unverified": "unverified"
            in (left["verification_status"], right["verification_status"]),
            "missing_sides": missing_sides,
            "disputed_sides": [
                side
                for side, cell in (("left", left), ("right", right))
                if cell["verification_status"] == "disputed"
            ],
            "delta": None,
            "delta_unit": None,
            "delta_display": None,
            "caveat": "Missing or unknown specification value; no performance or specification difference is inferred.",
            "left": _public_cell(left),
            "right": _public_cell(right),
        }

    disputed_sides = [
        side
        for side, cell in (("left", left), ("right", right))
        if cell["verification_status"] == "disputed"
    ]
    if disputed_sides:
        return {
            "name": name,
            "comparison_status": "disputed",
            "comparable": False,
            "difference_inferred": False,
            "equivalent": None,
            "unit_mismatch": False,
            "unit_converted": False,
            "has_unverified": "unverified"
            in (left["verification_status"], right["verification_status"]),
            "missing_sides": [],
            "disputed_sides": disputed_sides,
            "delta": None,
            "delta_unit": None,
            "delta_display": None,
            "caveat": "At least one revision has disputed specification claims; all attributed values are displayed without coercing a difference.",
            "left": _public_cell(left),
            "right": _public_cell(right),
        }

    expected_unit = EXPECTED_SPEC_UNITS.get(name)
    mismatch = (
        not left["unit_recognized"]
        or not right["unit_recognized"]
        or left["canonical_unit"] != right["canonical_unit"]
        or (
            expected_unit is not None
            and (
                left["canonical_unit"] != expected_unit
                or right["canonical_unit"] != expected_unit
            )
        )
    )
    if mismatch:
        return {
            "name": name,
            "comparison_status": "unit_mismatch",
            "comparable": False,
            "difference_inferred": False,
            "equivalent": None,
            "unit_mismatch": True,
            "unit_converted": False,
            "has_unverified": "unverified"
            in (left["verification_status"], right["verification_status"]),
            "missing_sides": [],
            "disputed_sides": [],
            "delta": None,
            "delta_unit": None,
            "delta_display": None,
            "caveat": "Units are incompatible or unrecognized; no normalized comparison or difference is inferred.",
            "left": _public_cell(left),
            "right": _public_cell(right),
        }

    canonical_unit = left["canonical_unit"]
    left_dec = left["normalized_decimal"]
    right_dec = right["normalized_decimal"]
    assert left_dec is not None and right_dec is not None and canonical_unit is not None
    delta_dec = right_dec - left_dec
    unit_converted = left["unit"] != right["unit"]
    has_unverified = "unverified" in (
        left["verification_status"],
        right["verification_status"],
    )

    if delta_dec == 0:
        caveats = []
        if unit_converted:
            caveats.append("Values differ in display units but are equivalent after normalization.")
        if has_unverified:
            caveats.append("Includes unverified specification value; treat comparison as provisional.")
        return {
            "name": name,
            "comparison_status": "equivalent",
            "comparable": True,
            "difference_inferred": False,
            "equivalent": True,
            "unit_mismatch": False,
            "unit_converted": unit_converted,
            "has_unverified": has_unverified,
            "missing_sides": [],
            "disputed_sides": [],
            "delta": 0,
            "delta_unit": canonical_unit,
            "delta_display": f"0 {canonical_unit}",
            "caveat": " ".join(caveats) if caveats else None,
            "left": _public_cell(left),
            "right": _public_cell(right),
        }

    sign = "+" if delta_dec > 0 else ""
    delta_num = _json_number(delta_dec)
    caveat = (
        "Includes unverified specification value; treat comparison as provisional."
        if has_unverified
        else None
    )
    return {
        "name": name,
        "comparison_status": "different",
        "comparable": True,
        "difference_inferred": False,
        "equivalent": False,
        "unit_mismatch": False,
        "unit_converted": unit_converted,
        "has_unverified": has_unverified,
        "missing_sides": [],
        "disputed_sides": [],
        "delta": delta_num,
        "delta_unit": canonical_unit,
        "delta_display": f"{sign}{_format_decimal(delta_dec)} {canonical_unit}",
        "caveat": caveat,
        "left": _public_cell(left),
        "right": _public_cell(right),
    }


def build_revision_comparison(
    left_doc: Mapping[str, Any],
    right_doc: Mapping[str, Any],
    *,
    view: str = "all",
) -> dict[str, Any]:
    """Compare two catalog hardware revision documents with scoped evidence."""
    if view not in routes.VIEW_VALUES:
        raise HardwareCompareModelError(
            f"view must be one of {sorted(routes.VIEW_VALUES)}"
        )
    _assert_compare_safe(left_doc)
    _assert_compare_safe(right_doc)

    left_summary, left_specs = _parse_revision_doc(left_doc, "left")
    right_summary, right_specs = _parse_revision_doc(right_doc, "right")
    if left_summary["revision_id"] == right_summary["revision_id"]:
        raise HardwareCompareModelError(
            "cannot compare a hardware revision with itself"
        )

    all_names = sorted(set(left_specs) | set(right_specs))
    all_rows: list[dict[str, Any]] = []
    for name in all_names:
        default_unit = EXPECTED_SPEC_UNITS.get(name)
        left_cell = left_specs.get(name) or _missing_spec(name, default_unit)
        right_cell = right_specs.get(name) or _missing_spec(name, default_unit)
        all_rows.append(_compare_spec(name, left_cell, right_cell))

    if view == "differences":
        rows = [row for row in all_rows if row["comparison_status"] == "different"]
    elif view == "disputed":
        rows = [row for row in all_rows if row["comparison_status"] == "disputed"]
    else:
        rows = all_rows

    counts = {
        status: sum(1 for row in all_rows if row["comparison_status"] == status)
        for status in ("equivalent", "different", "unknown", "unit_mismatch", "disputed")
    }
    verification_counts = {
        status: sum(
            1
            for row in all_rows
            for side in ("left", "right")
            if row[side]["verification_status"] == status
        )
        for status in ("verified", "unverified", "disputed", "unknown")
    }

    left_pid = left_summary.get("product_id")
    right_pid = right_summary.get("product_id")
    same_product = bool(left_pid and right_pid and left_pid == right_pid)
    has_unresolved = not left_summary["resolved"] or not right_summary["resolved"]
    state = STATUS_READY if rows else STATUS_EMPTY
    query = routes.build_compare_query(
        left_summary["handle"],
        right_summary["handle"],
        view=None if view == "all" else view,
    )

    tab_order = [
        {
            "position": 0,
            "role": "revision_link",
            "side": "left",
            "handle": left_summary["handle"],
            "label": left_summary["title"],
        },
        {
            "position": 1,
            "role": "revision_link",
            "side": "right",
            "handle": right_summary["handle"],
            "label": right_summary["title"],
        },
        *[
            {
                "position": index + 2,
                "role": "spec_row",
                "name": row["name"],
                "label": row["name"],
            }
            for index, row in enumerate(rows)
        ],
    ]

    comparison = {
        "view_kind": "hardware_revision_comparison",
        "collection": "hardware_catalog",
        "unit_data": "excluded",
        "personal_device": False,
        "capabilities": dict(PASSIVE_CAPABILITIES),
        "state": state,
        "path": routes.COMPARE_PATH,
        "query": query,
        "view": view,
        "same_product": same_product,
        "left": left_summary,
        "right": right_summary,
        "rows": rows,
        "summary": {
            "total_specs": len(all_rows),
            "displayed_specs": len(rows),
            "comparable": counts["equivalent"] + counts["different"],
            "equivalent": counts["equivalent"],
            "different": counts["different"],
            "unknown": counts["unknown"],
            "unit_mismatch": counts["unit_mismatch"],
            "disputed": counts["disputed"],
            "verified_cells": verification_counts["verified"],
            "unverified_cells": verification_counts["unverified"],
            "disputed_cells": verification_counts["disputed"],
            "unknown_cells": verification_counts["unknown"],
            "has_unresolved_revision": has_unresolved,
            "inferred_differences": 0,
        },
        "tab_order": tab_order,
        "a11y": {
            "page_heading": dict(PAGE_HEADING),
            "region": {"role": "region", "aria_labelledby": PAGE_HEADING["id"]},
            "table": {
                "role": "table",
                "caption": "Hardware revision specification comparison",
                "column_headers": [
                    {"role": "columnheader", "scope": "col", "text": "Specification"},
                    {"role": "columnheader", "scope": "col", "text": left_summary["title"]},
                    {"role": "columnheader", "scope": "col", "text": right_summary["title"]},
                    {"role": "columnheader", "scope": "col", "text": "Comparison"},
                    {"role": "columnheader", "scope": "col", "text": "Verification"},
                    {"role": "columnheader", "scope": "col", "text": "Evidence"},
                ],
                "row_header_role": "rowheader",
                "row_header_scope": "row",
                "row_count": len(rows),
            },
            "non_color_only": True,
        },
    }
    _assert_compare_safe(comparison)
    return comparison


def compare_state(
    *,
    http_status: int | None = None,
    document: Mapping[str, Any] | None = None,
    elapsed_ms: int = 0,
) -> dict[str, Any]:
    """Map a loading timer or catalog response to the shell boundary state."""
    if http_status is None:
        status = STATUS_LOADING if elapsed_ms < SLOW_THRESHOLD_MS else STATUS_SLOW
        message = (
            "Loading hardware revision comparison."
            if status == STATUS_LOADING
            else "Still loading hardware revision comparison."
        )
        return _state(status, message, aria_busy=True)
    if not isinstance(http_status, int) or isinstance(http_status, bool):
        raise HardwareCompareModelError("http_status must be an integer")
    if http_status == 200:
        rows = document.get("rows") if isinstance(document, Mapping) else None
        if isinstance(rows, list) and not rows:
            return _state(STATUS_EMPTY, "No hardware revision comparison rows to display.")
        return _state(STATUS_READY, "Hardware revision comparison loaded.")
    code = document.get("code") if isinstance(document, Mapping) else None
    spec = ERROR_CATALOG.get(code) if isinstance(code, str) else None
    message = (
        spec.default_message
        if spec
        else "The hardware revision comparison failed safely."
    )
    retryable = (
        spec.retryable if spec else (http_status == 429 or 500 <= http_status <= 599)
    )
    status = STATUS_DENIED if http_status in DENIED_HTTP_STATUSES else STATUS_ERROR
    return _state(status, message, retryable=retryable, code=code)


def _state(
    status: str,
    message: str,
    *,
    aria_busy: bool = False,
    retryable: bool = False,
    code: str | None = None,
) -> dict[str, Any]:
    if status not in STATUSES:
        raise HardwareCompareModelError(f"unknown status {status!r}")
    if shell_security.private_value_kind(message) is not None:
        raise shell_security.ShellSecurityError(
            "private_value_in_message", "announcement would expose an identifier"
        )
    base = shell_a11y.announce(status)
    return {
        "status": status,
        "code": code,
        "message": message,
        "retryable": retryable,
        "aria_busy": aria_busy,
        "aria": {
            "role": base["role"],
            "aria_live": base["aria_live"],
            "aria_atomic": True,
            "message": message,
            "focus": base["focus"],
        },
    }


def a11y_contract() -> dict[str, Any]:
    """The comparison accessibility contract, built on the E15-01 shell values."""
    return {
        "page_heading": dict(PAGE_HEADING),
        "landmarks": [dict(landmark) for landmark in shell_a11y.LANDMARKS],
        "skip_link": dict(shell_a11y.SKIP_LINK),
        "live_regions": [dict(region) for region in shell_a11y.LIVE_REGIONS],
        "section_heading_level": SECTION_HEADING_LEVEL,
        "item_heading_level": ITEM_HEADING_LEVEL,
        "table_semantics": {
            "role": "table",
            "column_header_role": "columnheader",
            "row_header_role": "rowheader",
        },
        "list_semantics": {"role": "list", "item_role": "listitem"},
        "keyboard": list(shell_a11y.KEYBOARD),
        "target_size_px": shell_a11y.TARGET_SIZE_PX,
        "breakpoints_px": dict(shell_a11y.BREAKPOINTS_PX),
        "non_color_only": True,
        "wcag_criteria": list(shell_a11y.WCAG_CRITERIA),
    }


def load_fixture(path: str | Path) -> dict[str, Any]:
    """Read and validate the synthetic hardware comparison fixture."""
    source = Path(path)
    try:
        document = json.loads(source.read_text(encoding="utf-8"))
    except OSError as exc:
        raise HardwareCompareModelError(f"{source}: cannot read fixture: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise HardwareCompareModelError(f"{source}: invalid JSON: {exc}") from exc
    if not isinstance(document, dict) or document.get("synthetic") is not True:
        raise HardwareCompareModelError("fixture must be a synthetic object")
    if set(document) != FIXTURE_FIELDS:
        raise HardwareCompareModelError(
            f"fixture must have exactly {sorted(FIXTURE_FIELDS)}"
        )
    if not str(document["api_fixture"]).startswith("services/api/catalog/hardware/"):
        raise HardwareCompareModelError("api_fixture must reference the E13-09 fixture")
    for group in FIXTURE_GROUPS:
        cases = document[group]
        if not isinstance(cases, list) or not cases:
            raise HardwareCompareModelError(f"{group} must be a non-empty list")
        ids = [case.get("id") for case in cases]
        if len(set(ids)) != len(ids) or not all(
            isinstance(value, str) for value in ids
        ):
            raise HardwareCompareModelError(f"{group} case ids must be unique strings")
    return document


def render_case_table(fixture: Mapping[str, Any]) -> str:
    """Render every fixture group as one Markdown table."""
    lines = ["| case | group | expected |", "|---|---|---|"]
    for group in FIXTURE_GROUPS:
        for case in fixture[group]:
            expected = case.get("expected", {})
            outcome = (
                ", ".join(f"{key}={value}" for key, value in expected.items()) or "-"
            )
            lines.append(f"| `{case['id']}` | {group} | {outcome} |")
    return "\n".join(lines)
