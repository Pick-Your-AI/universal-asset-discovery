"""Offline acceptance and release requirements validation for
docs/planning/e01/release.md (#231, UAD-E01-WP18-T01).

Verifies:
- Markdown contract structure, link integrity, and alignment with the five
  upstream E01 dependency specs (compatibility, functional, nonfunctional,
  performance, privacy) and ADR/three-collection boundaries.
- Per-phase gates for verified version, law/license/approval, isolation,
  synthetic tests, and owner signoff with no automatic rollout.
- End-to-end traceability from Phase 1 source acceptance through dual-source
  unification and later expansion.
- Fail-closed readiness blocking when consent proof is absent, provenance
  proof is absent, or any in-scope platform remains unqualified.

Standard library only (Python 3.12+); 100% offline, synthetic data only,
no secrets. ZERO __init__.py in docs/planning/e01/.
"""

from __future__ import annotations

import copy
import re
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]  # docs/planning/e01 -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

RELEASE_DOC = ROOT / "docs" / "planning" / "e01" / "release.md"

PHASES = (
    "phase_1_source_acceptance",
    "phase_2_dual_source_unification",
    "phase_3_later_expansion",
)

PHASE_PREDECESSORS: dict[str, str | None] = {
    "phase_1_source_acceptance": None,
    "phase_2_dual_source_unification": "phase_1_source_acceptance",
    "phase_3_later_expansion": "phase_2_dual_source_unification",
}

REQUIRED_PHASE_OWNERS: dict[str, tuple[str, ...]] = {
    "phase_1_source_acceptance": (
        "platform-collectors",
        "legal-licensing",
        "security-privacy",
        "product-management",
    ),
    "phase_2_dual_source_unification": (
        "platform-collectors",
        "privacy-owner",
        "legal-licensing",
        "catalog-curator",
        "release-owner",
    ),
    "phase_3_later_expansion": (
        "mobile-platform",
        "release-owner",
        "independent-ops",
        "independent-privacy-security-licensing",
    ),
}

CANONICAL_ENVELOPE_FIELDS = frozenset(
    {
        "source_id",
        "source_record_id",
        "observed_at",
        "ingested_at",
        "collector_version",
        "schema_version",
    }
)

FORBIDDEN_CATALOG_UNIT_KEYS = frozenset(
    {
        "device_id",
        "device_uuid",
        "serial_number",
        "unit_serial",
        "tenant_id",
        "user_id",
        "account_id",
        "mac_address",
    }
)

COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
MARKDOWN_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")


@dataclass(frozen=True)
class PhaseGateSpec:
    """Parsed row from the per-phase release gates table."""

    phase_id: str
    milestone: str
    verified_version_gate: str
    law_license_approval_gate: str
    isolation_gate: str
    synthetic_tests_gate: str
    owner_signoff_gate: str
    rollout_policy: str
    predecessor: str


@dataclass(frozen=True)
class TraceabilitySpec:
    """Parsed row from the end-to-end traceability matrix."""

    trace_id: str
    phase_id: str
    milestone: str
    upstream_specs: str
    gate_dimensions: str
    block_condition: str


def _parse_markdown_table(doc_text: str, marker: str) -> list[list[str]]:
    begin = f"<!-- BEGIN {marker} -->"
    end = f"<!-- END {marker} -->"
    assert begin in doc_text and end in doc_text, f"missing {marker} block"
    block = doc_text.split(begin, 1)[1].split(end, 1)[0].strip()
    rows: list[list[str]] = []
    for idx, line in enumerate(block.splitlines()):
        stripped = line.strip()
        if not stripped.startswith("|") or idx < 2:
            continue
        cells = [cell.strip().strip("`") for cell in stripped.strip("|").split("|")]
        rows.append(cells)
    return rows


def load_phase_gates() -> dict[str, PhaseGateSpec]:
    doc_text = RELEASE_DOC.read_text(encoding="utf-8")
    specs: dict[str, PhaseGateSpec] = {}
    for cells in _parse_markdown_table(doc_text, "phase_gates"):
        assert len(cells) == 9, f"unexpected phase_gates row width: {cells}"
        spec = PhaseGateSpec(*cells)
        specs[spec.phase_id] = spec
    return specs


def load_traceability() -> list[TraceabilitySpec]:
    doc_text = RELEASE_DOC.read_text(encoding="utf-8")
    rows: list[TraceabilitySpec] = []
    for cells in _parse_markdown_table(doc_text, "traceability"):
        assert len(cells) == 6, f"unexpected traceability row width: {cells}"
        rows.append(TraceabilitySpec(*cells))
    return rows


# ----------------------------------------------------------- gate evaluator


def _check_verified_versions(candidate: dict, phase_id: str, reasons: list[str]) -> None:
    versions = candidate.get("verified_versions")
    if not isinstance(versions, dict):
        reasons.append("unverified_version:missing_block")
        return
    commit_sha = str(versions.get("commit_sha", ""))
    if not COMMIT_SHA_RE.fullmatch(commit_sha):
        reasons.append("unverified_version:invalid_commit_sha")
    collectors = versions.get("collector_versions")
    if not isinstance(collectors, dict) or not collectors:
        reasons.append("unverified_version:missing_collector_versions")
    elif any(not str(v).strip() for v in collectors.values()):
        reasons.append("unverified_version:unpinned_collector_version")
    if not str(versions.get("schema_version", "")).strip():
        reasons.append("unverified_version:missing_schema_version")
    if phase_id == "phase_3_later_expansion":
        digest = str(versions.get("artifact_digest", ""))
        if not SHA256_RE.fullmatch(digest) or digest == "sha256:" + ("0" * 64):
            reasons.append("unverified_version:unverified_artifact_digest")


def _check_consent_proof(candidate: dict, reasons: list[str]) -> None:
    consent = candidate.get("consent_proof")
    if not isinstance(consent, dict) or not consent.get("consent_present", False):
        reasons.append("missing_consent_proof")
        return
    if consent.get("consent_state") != "granted":
        reasons.append("missing_consent_proof:not_granted")
    if consent.get("purpose") != "passive_inventory":
        reasons.append("missing_consent_proof:invalid_purpose")
    if not consent.get("per_source_consent", False):
        reasons.append("missing_consent_proof:per_source_consent_required")


def _check_provenance_proof(candidate: dict, reasons: list[str]) -> None:
    prov = candidate.get("provenance_proof")
    if not isinstance(prov, dict) or not prov.get("provenance_present", False):
        reasons.append("missing_provenance_proof")
        return
    envelope = prov.get("envelope_fields")
    if not isinstance(envelope, dict):
        reasons.append("missing_provenance_proof:envelope_missing")
        return
    missing = sorted(
        field for field in CANONICAL_ENVELOPE_FIELDS if not str(envelope.get(field, "")).strip()
    )
    if missing:
        reasons.append("missing_provenance_proof:fields:" + ",".join(missing))
    if not prov.get("raw_value_preserved", False):
        reasons.append("missing_provenance_proof:raw_lineage_missing")
    if not prov.get("unverified_fields_explicit", False):
        reasons.append("isolation_violation:unverified_fields_must_be_explicit")


def _check_platforms(candidate: dict, reasons: list[str]) -> None:
    platforms = candidate.get("platform_qualifications")
    if not isinstance(platforms, list) or not platforms:
        reasons.append("unqualified_platform:empty_platform_list")
        return
    for entry in platforms:
        if not isinstance(entry, dict):
            reasons.append("unqualified_platform:invalid_entry")
            continue
        label = str(entry.get("platform") or entry.get("os_arch") or "unknown")
        if entry.get("inherited_parity", False):
            reasons.append(f"unqualified_platform:{label}:inherited_parity_forbidden")
            continue
        support = entry.get("support")
        gate_status = entry.get("gate_status")
        matrix_status = entry.get("status")
        evidence_ref = str(entry.get("evidence_ref", "")).strip()
        if (
            support != "supported"
            or gate_status != "evidence_pinned"
            or matrix_status == "not-yet-verified"
            or not evidence_ref
            or evidence_ref.lower().startswith("none")
        ):
            reasons.append(f"unqualified_platform:{label}")


def _check_isolation(candidate: dict, reasons: list[str]) -> None:
    iso = candidate.get("isolation_checks")
    if not isinstance(iso, dict):
        reasons.append("isolation_violation:missing_block")
        return
    if not iso.get("tenant_scoped", False):
        reasons.append("isolation_violation:tenant_scoping_missing")
    if not iso.get("catalog_unit_keys_stripped", False):
        reasons.append("isolation_violation:unit_keys_in_catalog")
    catalog_payload = iso.get("catalog_payload_keys") or []
    leaked = sorted(FORBIDDEN_CATALOG_UNIT_KEYS & set(catalog_payload))
    if leaked:
        reasons.append("isolation_violation:leaked_catalog_keys:" + ",".join(leaked))
    if not iso.get("separate_compute_opt_in", False):
        reasons.append("isolation_violation:separate_compute_opt_in_required")
    if iso.get("passive_workload_starts", 0) != 0:
        reasons.append("isolation_violation:passive_workload_starts_nonzero")


def _check_law_license_approval(candidate: dict, reasons: list[str]) -> None:
    legal = candidate.get("law_license_approval")
    if not isinstance(legal, dict):
        reasons.append("law_license_approval_pending:missing_block")
        return
    if legal.get("license_status") != "cleared":
        reasons.append("law_license_approval_pending:license_not_cleared")
    if legal.get("legal_pending", True):
        reasons.append("law_license_approval_pending:legal_pending")
    if not legal.get("privacy_review_cleared", False):
        reasons.append("law_license_approval_pending:privacy_review_open")


def _check_synthetic_tests(candidate: dict, reasons: list[str]) -> None:
    tests = candidate.get("synthetic_tests")
    if not isinstance(tests, dict):
        reasons.append("synthetic_test_gate_failed:missing_block")
        return
    if not tests.get("synthetic_only", False):
        reasons.append("synthetic_test_gate_failed:live_user_data_forbidden")
    if not tests.get("suite_passed", False):
        reasons.append("synthetic_test_gate_failed:suite_failed")
    if not tests.get("negative_controls_blocked", False):
        reasons.append("synthetic_test_gate_failed:negative_controls_unblocked")
    if not tests.get("perf_within_budget", False):
        reasons.append("synthetic_test_gate_failed:perf_budget_exceeded")


def _check_owner_signoffs(candidate: dict, phase_id: str, reasons: list[str]) -> None:
    signoffs = candidate.get("owner_signoffs")
    if not isinstance(signoffs, dict):
        reasons.append("owner_signoff_violation:missing_block")
        return
    if signoffs.get("automatic_rollout") is not False:
        reasons.append("owner_signoff_violation:automatic_rollout_forbidden")
    approvers = signoffs.get("approvers")
    if not isinstance(approvers, dict):
        reasons.append("owner_signoff_violation:missing_approvers")
        return
    required_roles = REQUIRED_PHASE_OWNERS[phase_id]
    missing_roles = [role for role in required_roles if not str(approvers.get(role, "")).strip()]
    if missing_roles:
        reasons.append("owner_signoff_violation:missing_owner_signoff:" + ",".join(missing_roles))
        return
    seen_humans: dict[str, str] = {}
    for role in required_roles:
        human = str(approvers[role]).strip()
        if human in seen_humans:
            reasons.append(f"owner_signoff_violation:self_approval_forbidden:{seen_humans[human]}={role}")
            break
        seen_humans[human] = role


def evaluate_release_readiness(candidate: dict) -> dict:
    """Pure fail-closed release readiness evaluator matching docs/planning/e01/release.md."""
    if not isinstance(candidate, dict):
        return {
            "phase_id": None,
            "decision": "blocked",
            "blocking_reasons": ["invalid_candidate_shape"],
            "automatic_rollout": False,
            "trace_links": [],
        }

    phase_id = candidate.get("phase_id")
    if phase_id not in PHASES:
        return {
            "phase_id": phase_id,
            "decision": "blocked",
            "blocking_reasons": ["unknown_release_phase"],
            "automatic_rollout": False,
            "trace_links": [],
        }

    reasons: list[str] = []
    predecessor = PHASE_PREDECESSORS[phase_id]
    if predecessor is not None and not candidate.get("predecessor_accepted", False):
        reasons.append(f"missing_predecessor_phase:{predecessor}")

    _check_verified_versions(candidate, phase_id, reasons)
    _check_consent_proof(candidate, reasons)
    _check_provenance_proof(candidate, reasons)
    _check_platforms(candidate, reasons)
    _check_isolation(candidate, reasons)
    _check_law_license_approval(candidate, reasons)
    _check_synthetic_tests(candidate, reasons)
    _check_owner_signoffs(candidate, phase_id, reasons)

    return {
        "phase_id": phase_id,
        "decision": "ready" if not reasons else "blocked",
        "blocking_reasons": reasons,
        "automatic_rollout": False,
        "trace_links": [r.trace_id for r in load_traceability() if r.phase_id == phase_id],
    }


def _make_valid_candidate(phase_id: str) -> dict:
    approvers_by_phase = {
        "phase_1_source_acceptance": {
            "platform-collectors": "synthetic-owner-collectors",
            "legal-licensing": "synthetic-owner-legal",
            "security-privacy": "synthetic-owner-privacy",
            "product-management": "synthetic-owner-pm",
        },
        "phase_2_dual_source_unification": {
            "platform-collectors": "synthetic-owner-collectors",
            "privacy-owner": "synthetic-owner-privacy",
            "legal-licensing": "synthetic-owner-legal",
            "catalog-curator": "synthetic-owner-curator",
            "release-owner": "synthetic-owner-release",
        },
        "phase_3_later_expansion": {
            "mobile-platform": "synthetic-owner-mobile",
            "release-owner": "synthetic-owner-release",
            "independent-ops": "synthetic-owner-ops",
            "independent-privacy-security-licensing": "synthetic-owner-psl",
        },
    }
    return {
        "phase_id": phase_id,
        "predecessor_accepted": True,
        "verified_versions": {
            "commit_sha": "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678",
            "collector_versions": {"boinc": "6.10+", "osquery": "5.18.1", "fleet": "fleet-v4.62.0"},
            "schema_version": "v1.json",
            "artifact_digest": "sha256:" + ("ab" * 32),
        },
        "consent_proof": {
            "consent_present": True,
            "consent_state": "granted",
            "purpose": "passive_inventory",
            "per_source_consent": True,
            "compute_opt_in": False,
        },
        "provenance_proof": {
            "provenance_present": True,
            "envelope_fields": {
                "source_id": "synthetic-source-01",
                "source_record_id": "synthetic-record-01",
                "observed_at": "2026-12-06T00:00:00Z",
                "ingested_at": "2026-12-06T00:00:05Z",
                "collector_version": "synthetic-collector-1.0.0",
                "schema_version": "1.0.0",
            },
            "raw_value_preserved": True,
            "unverified_fields_explicit": True,
        },
        "platform_qualifications": [
            {
                "platform": "Linux x86-64",
                "source": "osquery",
                "version": "5.18.1",
                "os_arch": "linux/x86-64",
                "support": "supported",
                "gate_status": "evidence_pinned",
                "status": "fully-supported",
                "evidence_ref": "docs/planning/e01/osquery-research.md",
                "inherited_parity": False,
            }
        ],
        "isolation_checks": {
            "tenant_scoped": True,
            "catalog_unit_keys_stripped": True,
            "catalog_payload_keys": ["vendor", "model", "revision"],
            "separate_compute_opt_in": True,
            "passive_workload_starts": 0,
        },
        "law_license_approval": {
            "license_status": "cleared",
            "legal_pending": False,
            "privacy_review_cleared": True,
        },
        "synthetic_tests": {
            "synthetic_only": True,
            "suite_passed": True,
            "negative_controls_blocked": True,
            "perf_within_budget": True,
        },
        "owner_signoffs": {
            "approvers": approvers_by_phase[phase_id],
            "automatic_rollout": False,
        },
    }


# --------------------------------------------------------------- doc checks


def test_release_doc_has_required_sections_and_boundaries() -> None:
    doc = RELEASE_DOC.read_text(encoding="utf-8")
    for heading in (
        "## 1. Purpose",
        "## 2. Inputs",
        "## 3. Expected outputs",
        "## 4. Per-phase release gates",
        "## 5. Owner gates",
        "## 6. Traceability matrix: Phase 1 through unification and later expansion",
        "## 7. Relation to the three collections and trust boundaries",
        "## 8. Verification",
    ):
        assert heading in doc, heading

    for phrase in (
        "user_data",
        "hardware_catalog",
        "software_catalog",
        "no automatic rollout",
        "separate explicit opt-in",
        "raw_value",
    ):
        assert phrase in doc.lower(), phrase


def test_release_doc_links_resolve_to_existing_files() -> None:
    doc = RELEASE_DOC.read_text(encoding="utf-8")
    relative_links = [
        target
        for target in MARKDOWN_LINK_RE.findall(doc)
        if not target.startswith(("http://", "https://", "#"))
    ]
    assert relative_links, "expected relative links in release.md"
    for target in relative_links:
        resolved = (RELEASE_DOC.parent / target).resolve()
        assert resolved.is_file(), f"broken relative link in release.md: {target} -> {resolved}"


def test_phase_gates_cover_all_phases_and_dimensions() -> None:
    specs = load_phase_gates()
    assert tuple(specs.keys()) == PHASES
    for phase_id, spec in specs.items():
        assert spec.rollout_policy == "no_automatic_rollout", phase_id
        expected_pred = PHASE_PREDECESSORS[phase_id] or "none"
        assert spec.predecessor == expected_pred, phase_id
        assert spec.verified_version_gate
        assert spec.law_license_approval_gate
        assert spec.isolation_gate
        assert spec.synthetic_tests_gate
        assert spec.owner_signoff_gate


def test_traceability_covers_phase1_to_unification_and_expansion() -> None:
    rows = load_traceability()
    phases_seen = [row.phase_id for row in rows]
    for phase_id in PHASES:
        assert phase_id in phases_seen, f"missing traceability for {phase_id}"
    joined_specs = " ".join(row.upstream_specs for row in rows)
    for dep in (
        "source-assessment.md",
        "boinc-research.md",
        "fah-research.md",
        "fleet-research.md",
        "osquery-research.md",
        "mobile-research.md",
        "compatibility.md",
        "functional.md",
        "nonfunctional.md",
        "performance.md",
        "privacy.md",
        "platform-matrix.yaml",
        "automation.md",
    ):
        assert dep in joined_specs, f"traceability missing upstream spec {dep}"


# ----------------------------------------------------------- positive tests


def test_positive_all_three_phases_ready_without_automatic_rollout() -> None:
    for phase_id in PHASES:
        result = evaluate_release_readiness(_make_valid_candidate(phase_id))
        assert result["phase_id"] == phase_id
        assert result["decision"] == "ready", result
        assert result["blocking_reasons"] == []
        assert result["automatic_rollout"] is False
        assert len(result["trace_links"]) >= 2


# ------------------------------------ testing requirement negative cases


def test_blocks_when_consent_proof_is_absent_or_revoked() -> None:
    for mutation in (
        lambda c: c.pop("consent_proof"),
        lambda c: c["consent_proof"].update({"consent_present": False}),
        lambda c: c["consent_proof"].update({"consent_state": "revoked"}),
        lambda c: c["consent_proof"].update({"purpose": "compute_scheduling"}),
        lambda c: c["consent_proof"].update({"per_source_consent": False}),
    ):
        candidate = copy.deepcopy(_make_valid_candidate("phase_1_source_acceptance"))
        mutation(candidate)
        result = evaluate_release_readiness(candidate)
        assert result["decision"] == "blocked"
        assert any(r.startswith("missing_consent_proof") for r in result["blocking_reasons"]), result


def test_blocks_when_provenance_proof_is_absent_or_incomplete() -> None:
    for mutation in (
        lambda c: c.pop("provenance_proof"),
        lambda c: c["provenance_proof"].update({"provenance_present": False}),
        lambda c: c["provenance_proof"]["envelope_fields"].pop("source_record_id"),
        lambda c: c["provenance_proof"].update({"raw_value_preserved": False}),
    ):
        candidate = copy.deepcopy(_make_valid_candidate("phase_2_dual_source_unification"))
        mutation(candidate)
        result = evaluate_release_readiness(candidate)
        assert result["decision"] == "blocked"
        assert any(r.startswith("missing_provenance_proof") for r in result["blocking_reasons"]), result


def test_blocks_when_any_platform_remains_unqualified() -> None:
    for bad_platform in (
        {
            "platform": "Linux ARM64",
            "source": "osquery",
            "version": "5.18.1",
            "os_arch": "linux/arm64",
            "support": "untested",
            "gate_status": "open_owner_gate",
            "status": "not-yet-verified",
            "evidence_ref": "none (untested)",
            "inherited_parity": False,
        },
        {
            "platform": "macOS Apple Silicon",
            "source": "osquery",
            "version": "5.18.1",
            "os_arch": "darwin/arm64",
            "support": "supported",
            "gate_status": "evidence_pinned",
            "status": "fully-supported",
            "evidence_ref": "docs/planning/e01/osquery-research.md",
            "inherited_parity": True,
        },
        {
            "platform": "Android",
            "source": "android",
            "version": "14",
            "os_arch": "android/arm64",
            "support": "supported",
            "gate_status": "open_owner_gate",
            "status": "not-yet-verified",
            "evidence_ref": "",
            "inherited_parity": False,
        },
    ):
        candidate = copy.deepcopy(_make_valid_candidate("phase_3_later_expansion"))
        candidate["platform_qualifications"].append(bad_platform)
        result = evaluate_release_readiness(candidate)
        assert result["decision"] == "blocked"
        assert any(r.startswith("unqualified_platform:") for r in result["blocking_reasons"]), result


# -------------------------------------------- gate-specific & boundary cases


def test_blocks_unverified_version_and_placeholder_artifact_digest() -> None:
    candidate = copy.deepcopy(_make_valid_candidate("phase_3_later_expansion"))
    candidate["verified_versions"]["commit_sha"] = "not-a-40-hex-pin"
    candidate["verified_versions"]["artifact_digest"] = "sha256:" + ("0" * 64)
    result = evaluate_release_readiness(candidate)
    assert result["decision"] == "blocked"
    assert "unverified_version:invalid_commit_sha" in result["blocking_reasons"]
    assert "unverified_version:unverified_artifact_digest" in result["blocking_reasons"]


def test_blocks_law_license_and_legal_pending() -> None:
    candidate = copy.deepcopy(_make_valid_candidate("phase_2_dual_source_unification"))
    candidate["law_license_approval"]["license_status"] = "review_required"
    candidate["law_license_approval"]["legal_pending"] = True
    result = evaluate_release_readiness(candidate)
    assert result["decision"] == "blocked"
    assert "law_license_approval_pending:license_not_cleared" in result["blocking_reasons"]
    assert "law_license_approval_pending:legal_pending" in result["blocking_reasons"]


def test_blocks_isolation_and_passive_compute_violations() -> None:
    candidate = copy.deepcopy(_make_valid_candidate("phase_2_dual_source_unification"))
    candidate["isolation_checks"]["tenant_scoped"] = False
    candidate["isolation_checks"]["catalog_payload_keys"] = ["vendor", "serial_number", "device_uuid"]
    candidate["isolation_checks"]["separate_compute_opt_in"] = False
    candidate["isolation_checks"]["passive_workload_starts"] = 1
    candidate["provenance_proof"]["unverified_fields_explicit"] = False
    result = evaluate_release_readiness(candidate)
    assert result["decision"] == "blocked"
    reasons = set(result["blocking_reasons"])
    assert "isolation_violation:tenant_scoping_missing" in reasons
    assert "isolation_violation:leaked_catalog_keys:device_uuid,serial_number" in reasons
    assert "isolation_violation:separate_compute_opt_in_required" in reasons
    assert "isolation_violation:passive_workload_starts_nonzero" in reasons
    assert "isolation_violation:unverified_fields_must_be_explicit" in reasons


def test_blocks_live_user_data_or_failed_synthetic_tests() -> None:
    candidate = copy.deepcopy(_make_valid_candidate("phase_1_source_acceptance"))
    candidate["synthetic_tests"]["synthetic_only"] = False
    candidate["synthetic_tests"]["negative_controls_blocked"] = False
    candidate["synthetic_tests"]["perf_within_budget"] = False
    result = evaluate_release_readiness(candidate)
    assert result["decision"] == "blocked"
    reasons = set(result["blocking_reasons"])
    assert "synthetic_test_gate_failed:live_user_data_forbidden" in reasons
    assert "synthetic_test_gate_failed:negative_controls_unblocked" in reasons
    assert "synthetic_test_gate_failed:perf_budget_exceeded" in reasons


def test_blocks_automatic_rollout_missing_signoff_and_self_approval() -> None:
    c_auto = copy.deepcopy(_make_valid_candidate("phase_1_source_acceptance"))
    c_auto["owner_signoffs"]["automatic_rollout"] = True
    r_auto = evaluate_release_readiness(c_auto)
    assert r_auto["decision"] == "blocked"
    assert r_auto["automatic_rollout"] is False
    assert "owner_signoff_violation:automatic_rollout_forbidden" in r_auto["blocking_reasons"]

    c_self = copy.deepcopy(_make_valid_candidate("phase_3_later_expansion"))
    c_self["owner_signoffs"]["approvers"]["independent-ops"] = "synthetic-owner-release"
    r_self = evaluate_release_readiness(c_self)
    assert r_self["decision"] == "blocked"
    assert any(r.startswith("owner_signoff_violation:self_approval_forbidden:") for r in r_self["blocking_reasons"])

    c_missing = copy.deepcopy(_make_valid_candidate("phase_2_dual_source_unification"))
    c_missing["owner_signoffs"]["approvers"].pop("catalog-curator")
    r_missing = evaluate_release_readiness(c_missing)
    assert r_missing["decision"] == "blocked"
    assert "owner_signoff_violation:missing_owner_signoff:catalog-curator" in r_missing["blocking_reasons"]


def test_blocks_missing_predecessor_and_boundary_inputs() -> None:
    for phase_id in ("phase_2_dual_source_unification", "phase_3_later_expansion"):
        candidate = copy.deepcopy(_make_valid_candidate(phase_id))
        candidate["predecessor_accepted"] = False
        result = evaluate_release_readiness(candidate)
        assert result["decision"] == "blocked"
        assert any(r.startswith("missing_predecessor_phase:") for r in result["blocking_reasons"])

    bad_shape = evaluate_release_readiness("not-a-dict")  # type: ignore[arg-type]
    assert bad_shape["decision"] == "blocked"
    assert bad_shape["blocking_reasons"] == ["invalid_candidate_shape"]
    assert bad_shape["automatic_rollout"] is False

    bad_phase = evaluate_release_readiness({"phase_id": "phase_99_auto"})
    assert bad_phase["decision"] == "blocked"
    assert bad_phase["blocking_reasons"] == ["unknown_release_phase"]
    assert bad_phase["automatic_rollout"] is False

    empty_platforms = copy.deepcopy(_make_valid_candidate("phase_1_source_acceptance"))
    empty_platforms["platform_qualifications"] = []
    res_empty = evaluate_release_readiness(empty_platforms)
    assert res_empty["decision"] == "blocked"
    assert "unqualified_platform:empty_platform_list" in res_empty["blocking_reasons"]
