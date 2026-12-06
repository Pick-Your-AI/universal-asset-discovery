"""BOINC license and dependency audit (E04-WP02-T01 / #350).

Audits BOINC and linked/transitively shipped components at exact refs,
distinguishing API access, redistribution, and documentation rights. The
clean-room adapter boundary (out-of-process read-only GUI RPC over
loopback plus file parsing) is declared in the fixture and verified: with
zero copied source, zero linked libraries, and zero bundled binaries,
copyleft obligations do not attach to the MIT adapter. Unknown
(NOASSERTION/NONE) or contradictory notices hard-block redistribution
while the evidence assessment rows are still produced. Redistribution of
copyleft components stays blocked pending the named owner gates.

Standard library only (Python 3.12+).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Mapping

PINNED_REVISION = "2feb97963f86a2e483d399adbf627696b8b05b82"
BOINC_REPOSITORY = "https://github.com/BOINC/boinc"

UNKNOWN_NOTICES = {"NOASSERTION", "NONE", "", None}

COPYLEFT_LICENSES = {
    "GPL-2.0-only",
    "GPL-2.0-or-later",
    "GPL-3.0-only",
    "GPL-3.0-or-later",
    "LGPL-2.1-only",
    "LGPL-2.1-or-later",
    "LGPL-3.0-only",
    "LGPL-3.0-or-later",
}

PERMISSIVE_LICENSES = {"MIT", "BSD-2-Clause", "BSD-3-Clause", "Apache-2.0"}

#: Shipped-usage classes that trigger copyleft redistribution obligations.
SHIPPED_USAGES = {"redistribution", "bundled_binary", "linked"}

#: Contradictory mixes: GPL-2.0-only cannot be combined with GPL-3.0-* or
#: LGPL-3.0-* in one shipped set (per the W18 research brief).
CONTRADICTORY_PAIRS = frozenset(
    {
        ("GPL-2.0-only", "GPL-3.0-only"),
        ("GPL-2.0-only", "GPL-3.0-or-later"),
        ("GPL-2.0-only", "LGPL-3.0-only"),
        ("GPL-2.0-only", "LGPL-3.0-or-later"),
    }
)

REDISTRIBUTION_GATES = (
    "gate_e04_boinc_file_headers",
    "gate_e04_boinc_link_boundary",
    "gate_e04_static_tls_closure",
)


@dataclass(frozen=True)
class AssessmentRow:
    """Per-component SPDX evidence and rights classification."""

    component_id: str
    license_spdx: str | None
    usage_class: str
    rights: str
    obligation: str
    component_verdict: str
    reason: str
    evidence: Mapping[str, str]


@dataclass(frozen=True)
class AuditVerdict:
    """Set-level redistribution verdict with explicit reasons."""

    redistribution: str  # "allowed" | "blocked"
    reasons: tuple[str, ...] = ()
    rows: tuple[AssessmentRow, ...] = ()


def _component_row(component: Mapping, gate_statuses: Mapping[str, str]) -> AssessmentRow:
    license_spdx = component.get("license_spdx")
    usage = component.get("usage_class", "")
    component_id = str(component.get("component_id"))
    evidence = dict(component.get("evidence") or {})

    if license_spdx in UNKNOWN_NOTICES:
        return AssessmentRow(
            component_id=component_id,
            license_spdx=license_spdx,
            usage_class=usage,
            rights="unknown",
            obligation="block_redistribution",
            component_verdict="blocked",
            reason="unknown_notice",
            evidence=evidence,
        )

    if usage == "api_access":
        if license_spdx in COPYLEFT_LICENSES:
            obligation = "copyleft_does_not_attach_clean_room"
        elif license_spdx in PERMISSIVE_LICENSES:
            obligation = "attribution_only"
        else:
            obligation = "review_required"
        return AssessmentRow(
            component_id=component_id,
            license_spdx=license_spdx,
            usage_class=usage,
            rights="api_access_only",
            obligation=obligation,
            component_verdict="allowed",
            reason="out_of_process_protocol_boundary",
            evidence=evidence,
        )

    if usage == "documentation":
        return AssessmentRow(
            component_id=component_id,
            license_spdx=license_spdx,
            usage_class=usage,
            rights="documentation",
            obligation="attribution_with_notice",
            component_verdict="allowed",
            reason="documentation_rights",
            evidence=evidence,
        )

    if usage in SHIPPED_USAGES:
        if license_spdx in COPYLEFT_LICENSES:
            pending = [
                gate
                for gate in REDISTRIBUTION_GATES
                if gate_statuses.get(gate, "pending") != "approved"
            ]
            if pending:
                return AssessmentRow(
                    component_id=component_id,
                    license_spdx=license_spdx,
                    usage_class=usage,
                    rights="redistribution_blocked",
                    obligation="block_redistribution",
                    component_verdict="blocked",
                    reason="redistribution_pending_gates",
                    evidence=evidence,
                )
            return AssessmentRow(
                component_id=component_id,
                license_spdx=license_spdx,
                usage_class=usage,
                rights="redistribution",
                obligation="copyleft_source_and_notice",
                component_verdict="allowed",
                reason="gates_approved",
                evidence=evidence,
            )
        if license_spdx in PERMISSIVE_LICENSES:
            return AssessmentRow(
                component_id=component_id,
                license_spdx=license_spdx,
                usage_class=usage,
                rights="redistribution",
                obligation="attribution_only",
                component_verdict="allowed",
                reason="permissive_license",
                evidence=evidence,
            )
        return AssessmentRow(
            component_id=component_id,
            license_spdx=license_spdx,
            usage_class=usage,
            rights="unknown",
            obligation="block_redistribution",
            component_verdict="blocked",
            reason="unclassified_license",
            evidence=evidence,
        )

    return AssessmentRow(
        component_id=component_id,
        license_spdx=license_spdx,
        usage_class=usage,
        rights="unknown",
        obligation="block_redistribution",
        component_verdict="blocked",
        reason="unknown_usage_class",
        evidence=evidence,
    )


def _contradictory_mix(shipped_licenses: set[str | None]) -> bool:
    normalized = {license_spdx for license_spdx in shipped_licenses if license_spdx not in UNKNOWN_NOTICES}
    for pair in CONTRADICTORY_PAIRS:
        if pair[0] in normalized and pair[1] in normalized:
            return True
    return False


def audit(fixture: Mapping) -> AuditVerdict:
    """Run the license audit; evidence rows are always produced."""
    boundary = fixture.get("uad_boundary", {})
    gate_statuses = {gate["gate_id"]: gate.get("status", "pending") for gate in fixture.get("gates", [])}
    components = [component for component in fixture.get("components", []) if not component.get("excluded")]

    rows = tuple(_component_row(component, gate_statuses) for component in components)
    reasons: list[str] = []

    clean_room = (
        boundary.get("adapter_license") == "MIT"
        and boundary.get("copied_source") is False
        and boundary.get("linked_libraries") == []
        and boundary.get("bundled_binaries") == []
    )
    if not clean_room:
        reasons.append("clean_room_boundary_not_declared")

    unknown_rows = [row for row in rows if row.reason == "unknown_notice"]
    if unknown_rows:
        reasons.append("unknown_notice_blocks_redistribution")

    shipped_licenses = {row.license_spdx for row in rows if row.usage_class in SHIPPED_USAGES}
    if _contradictory_mix(shipped_licenses):
        reasons.append("contradictory_notices_block_redistribution")

    if any(row.component_verdict == "blocked" for row in rows):
        reasons.append("component_blocked")

    redistribution = "blocked" if reasons else "allowed"
    return AuditVerdict(redistribution=redistribution, reasons=tuple(sorted(set(reasons))), rows=rows)


def check_fixture_metadata(fixture: Mapping) -> None:
    """Assert the fixture conforms to this contract's pinned metadata."""
    assert fixture.get("source") == "boinc", "fixture source must be boinc"
    assert fixture.get("repository") == BOINC_REPOSITORY, "repository mismatch"
    assert fixture.get("pinned_revision") == PINNED_REVISION, "pinned revision mismatch"
    assert fixture.get("synthetic_only") is True, "fixture must be synthetic-only"
    assert fixture.get("contains_real_pii_or_serials") is False, "fixture must be sanitized"
