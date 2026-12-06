"""Folding@home (Bastet & CBang) license and dependency audit evaluator (`UAD-E05-WP02-T01` / `#382`).

Standard library only (Python 3.12+). Separates API/reference usage from
redistribution and fails closed on the license boundaries that matter:

* an archive header vs. file-level license mismatch blocks reuse until reviewed;
* binary or code reuse with an unresolved owner gate or unknown SPDX blocks reuse;
* mixing a GPL-3.0-family license with ``GPL-2.0-only`` in a reused artifact blocks reuse.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

UNKNOWN_MARKERS = frozenset({"", "UNKNOWN", "NOASSERTION", "NONE", "UNSPECIFIED"})
GPLV3_FAMILY = frozenset({"GPL-3.0-only", "GPL-3.0-or-later", "LGPL-3.0-only", "LGPL-3.0-or-later"})
GPL2_ONLY = "GPL-2.0-only"


@dataclass(frozen=True)
class FahAuditResult:
    """Deterministic outcome of evaluating a Folding@home license audit manifest or fixture."""

    status: str  # "allowed" | "blocked"
    decision: str  # "allow_api_reference_only" | "allow_reuse" | "block_reuse_until_reviewed"
    blocking_reasons: tuple[str, ...]
    component_count: int


def evaluate_fah_audit(manifest: dict[str, Any]) -> FahAuditResult:
    """Evaluate Folding@home Bastet, web client, CBang, and transitive package license rules."""
    reasons: list[str] = []
    components = manifest.get("components", [])
    delivery_mode = manifest.get("delivery_mode", "")

    if not components:
        reasons.append("empty_component_inventory")

    reused_licenses: set[str] = set()

    for comp in components:
        cid = comp.get("component_id", "<unknown>")
        archive_license = str(comp.get("archive_header_license", "")).strip()
        file_licenses = {str(x).strip() for x in comp.get("file_level_licenses", []) if str(x).strip()}
        spdx = str(comp.get("spdx_expression", "")).strip()
        usage_mode = str(comp.get("usage_mode", "")).strip()
        reuse = bool(comp.get("binary_or_code_reuse", False)) or usage_mode == "redistribution" or delivery_mode == "reuse"
        gate_status = str(comp.get("owner_gate_status", "")).strip()

        # Archive header and file-level mismatch always blocks reuse until reviewed.
        if archive_license and file_licenses:
            if file_licenses != {archive_license}:
                reasons.append(
                    f"{cid}:archive_header_file_mismatch_blocks_reuse:{archive_license}!={sorted(file_licenses)}"
                )

        if reuse:
            if spdx.upper() in UNKNOWN_MARKERS or archive_license.upper() in UNKNOWN_MARKERS:
                reasons.append(f"{cid}:unknown_license_blocks_reuse")
            if gate_status != "approved":
                reasons.append(f"{cid}:unresolved_owner_gate:{gate_status or 'missing'}")
            if not comp.get("notice_obligations"):
                reasons.append(f"{cid}:missing_notice_obligations")
            if spdx:
                reused_licenses.add(spdx)

    if (reused_licenses & GPLV3_FAMILY) and (GPL2_ONLY in reused_licenses):
        reasons.append("incompatible_license_combination:GPLv3_family_with_GPL-2.0-only")

    if reasons:
        return FahAuditResult(
            status="blocked",
            decision="block_reuse_until_reviewed",
            blocking_reasons=tuple(reasons),
            component_count=len(components),
        )

    if delivery_mode == "api_reference_only":
        return FahAuditResult(
            status="allowed",
            decision="allow_api_reference_only",
            blocking_reasons=(),
            component_count=len(components),
        )

    return FahAuditResult(
        status="allowed",
        decision="allow_reuse",
        blocking_reasons=(),
        component_count=len(components),
    )
