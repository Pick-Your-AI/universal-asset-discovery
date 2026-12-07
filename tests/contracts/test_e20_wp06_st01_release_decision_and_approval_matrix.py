"""Offline ST01 contract tests for release decision & approval matrix (UAD-E20-WP06-T01-ST01, #1495).

Independently compares the runbook decision and evidence format at
`docs/release/production-readiness.md` against `tests/fixtures/release/e20-wp06/receipt.json`
and exercises every fixture case, disposition boundary (`observed_pass` vs
`expected_fail_blocked` vs `not_run` vs `not_supported`), decision-record binding,
and negative control against the parent T01 module:
  `tests/contracts/e20_wp06_and_verify_release_decision_and_approval_matrix.py`

Python 3.12+ stdlib + pytest only. 100% offline, synthetic data only.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
DOC_PATH = ROOT / "docs" / "release" / "production-readiness.md"
RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp06" / "receipt.json"
EVAL_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "e20_wp06_and_verify_release_decision_and_approval_matrix.py"
)
PARENT_TEST_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "test_e20_wp06_and_verify_release_decision_and_approval_matrix.py"
)


def _load_parent_module() -> Any:
    module_name = "e20_wp06_and_verify_release_decision_and_approval_matrix"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, EVAL_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load parent T01 evaluator from {EVAL_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


ev = _load_parent_module()
RECEIPT: dict[str, Any] = json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))
RUNBOOK: str = DOC_PATH.read_text(encoding="utf-8")


def _parse_markdown_section(doc_text: str, heading: str) -> str:
    pattern = re.compile(
        rf"^{re.escape(heading)}\s*$\n(.*?)(?=^##\s|\Z)",
        re.MULTILINE | re.DOTALL,
    )
    match = pattern.search(doc_text)
    assert match is not None, f"Missing markdown section: {heading}"
    return match.group(1)


def _parse_markdown_table(section_text: str, header_prefix: str) -> list[list[str]]:
    lines = section_text.splitlines()
    start_idx: int | None = None
    for idx, raw_line in enumerate(lines):
        if raw_line.strip().startswith(header_prefix):
            start_idx = idx
            break
    assert start_idx is not None, f"Missing table starting with {header_prefix!r}"

    rows: list[list[str]] = []
    for raw_line in lines[start_idx + 1 :]:
        stripped = raw_line.strip()
        if not stripped.startswith("|"):
            break
        cells = [cell.strip() for cell in stripped.strip("|").split("|")]
        if all(set(cell) <= {"-", ":"} for cell in cells):
            continue
        rows.append(cells)
    assert rows, f"Table starting with {header_prefix!r} has no data rows"
    return rows


def _strip_ticks(value: str) -> str:
    return value.strip().strip("`")


def _synthetic_distinct_approvals() -> dict[str, dict[str, Any]]:
    dr = RECEIPT["decision_record"]
    role_map = {
        "operational": ("SRE_ENGINEER", "synthetic-approver-sre-example-01"),
        "privacy": ("PRIVACY_ENGINEER", "synthetic-approver-privacy-example-01"),
        "provenance": ("SECURITY_ENGINEER", "synthetic-approver-sec-example-01"),
        "review": ("TECHNICAL_REVIEWER", "synthetic-approver-arch-example-01"),
        "release_owner": ("RELEASE_MANAGER", "synthetic-approver-rm-example-01"),
    }
    return {
        pillar: {
            "approved": True,
            "advisory_ai_only": False,
            "author_id": "synthetic-author-example-01",
            "approver_id": approver_id,
            "owner_role": role,
            "artifact_digest": dr["artifact_digest"],
            "image_digests": copy.deepcopy(dr["image_digests"]),
            "schema_version": dr["schema_version"],
        }
        for pillar, (role, approver_id) in role_map.items()
    }


def compare_runbook_with_receipt(
    runbook_text: str, receipt: dict[str, Any], *, root: Path = ROOT
) -> list[str]:
    """Independently compare docs/release/production-readiness.md against receipt.json."""
    mismatches: list[str] = []

    decision_match = re.search(
        r"\*\*Runbook decision \(`overall_decision`\):\*\*\s*`([^`]+)`",
        runbook_text,
    )
    if decision_match is None or decision_match.group(1) != receipt.get("overall_decision"):
        mismatches.append("overall_decision_mismatch")

    approval_match = re.search(
        r"\*\*Operational approval:\*\*\s*`(true|false)`",
        runbook_text,
    )
    expected_approval = (receipt.get("execution_controls") or {}).get(
        "operational_approval_granted"
    )
    if (
        approval_match is None
        or (approval_match.group(1) == "true") is not expected_approval
    ):
        mismatches.append("operational_approval_mismatch")

    dr = receipt.get("decision_record") or {}
    required_tokens = [
        str(dr.get("decision_id", "")),
        str(dr.get("artifact_id", "")),
        str(dr.get("version", "")),
        str(dr.get("schema_version", "")),
        str(dr.get("contract_version", "")),
        str(dr.get("artifact_digest", "")),
        str((receipt.get("source") or {}).get("commit_sha", "")),
        str(dr.get("sbom_ref", "")),
        str(dr.get("provenance_ref", "")),
        str((dr.get("validated_restoration") or {}).get("restore_drill_id", "")),
        str((dr.get("validated_restoration") or {}).get("backup_digest", "")),
        str((dr.get("validated_restoration") or {}).get("recovery_point_id", "")),
        str((dr.get("validated_restoration") or {}).get("lsn", "")),
        str((dr.get("documented_stop") or {}).get("stop_id", "")),
        str((dr.get("documented_stop") or {}).get("rollback_target_version", "")),
        str((dr.get("documented_stop") or {}).get("rollback_target_digest", "")),
    ]
    for img_digest in (dr.get("image_digests") or {}).values():
        required_tokens.append(str(img_digest))
    for comp_digest in (dr.get("component_digests") or {}).values():
        required_tokens.append(str(comp_digest))
    for tok in required_tokens:
        if not tok or tok not in runbook_text:
            mismatches.append(f"missing_decision_token:{tok}")

    # Compare pinned input digests table in Section 3.
    sec3 = _parse_markdown_section(
        runbook_text,
        "## 3. Decision Record Binding Artifact, Image Digests, Schema Version, Restoration, Limitations, Owners, and Stop",
    )
    pinned_rows = _parse_markdown_table(sec3, "| Pinned Input Path | SHA-256 Digest |")
    doc_inputs: dict[str, str] = {}
    for path_cell, sha_cell in pinned_rows:
        link_match = re.search(r"\[([^\]]+)\]\(([^)]+)\)", path_cell)
        rel_path = link_match.group(1) if link_match else _strip_ticks(path_cell)
        doc_inputs[rel_path] = _strip_ticks(sha_cell)
    if doc_inputs != (receipt.get("input_digests") or {}):
        mismatches.append("input_digests_table_mismatch")

    # Compare accountable owners table in Section 3.
    owner_rows = _parse_markdown_table(sec3, "| Domain | Accountable Role |")
    doc_owners = {_strip_ticks(dom): _strip_ticks(role) for dom, role in owner_rows}
    if doc_owners != (dr.get("accountable_owners") or {}):
        mismatches.append("accountable_owners_table_mismatch")

    # Compare known limitations table in Section 3.
    lim_rows = _parse_markdown_table(
        sec3, "| Limitation ID | Disposition | Owner | Impact & Mitigation |"
    )
    doc_lims = {
        _strip_ticks(lid): (_strip_ticks(disp), _strip_ticks(owner), detail)
        for lid, disp, owner, detail in lim_rows
    }
    receipt_lims = {
        item["limitation_id"]: item for item in (dr.get("known_limitations") or [])
    }
    if set(doc_lims) != set(receipt_lims):
        mismatches.append("known_limitations_set_mismatch")
    else:
        for lid, item in receipt_lims.items():
            d_disp, d_owner, d_detail = doc_lims[lid]
            d_detail_plain = d_detail.replace("`", "")
            if d_disp != item["disposition"] or d_owner != item["owner"]:
                mismatches.append(f"known_limitation_mismatch:{lid}")
            if item["impact"] not in d_detail_plain or item["mitigation"] not in d_detail_plain:
                mismatches.append(f"known_limitation_detail_mismatch:{lid}")

    # Compare Section 4 approval matrix.
    sec4 = _parse_markdown_section(
        runbook_text, "## 4. Release Approval Matrix (`approval_matrix`)"
    )
    matrix_rows = _parse_markdown_table(
        sec4,
        "| Pillar | Gate ID | Accountable Owner | Offline Rehearsal | Human Sign-Off | Required Evidence |",
    )
    doc_matrix = {
        _strip_ticks(pillar): (
            _strip_ticks(gate_id),
            _strip_ticks(owner),
            _strip_ticks(rehearsal),
            _strip_ticks(human),
        )
        for pillar, gate_id, owner, rehearsal, human, _ in matrix_rows
    }
    receipt_matrix = {
        entry["pillar"]: entry for entry in (receipt.get("approval_matrix") or [])
    }
    if set(doc_matrix) != set(receipt_matrix):
        mismatches.append("approval_matrix_pillars_mismatch")
    else:
        for pillar, entry in receipt_matrix.items():
            expected_tuple = (
                entry["gate_id"],
                entry["owner"],
                entry["offline_synthetic_rehearsal"],
                entry["human_operational_signoff"],
            )
            if doc_matrix[pillar] != expected_tuple:
                mismatches.append(f"approval_matrix_row_mismatch:{pillar}")

    # Compare Section 5 verification matrix against receipt checks.
    sec5 = _parse_markdown_section(
        runbook_text, "## 5. Production Readiness Verification Matrix"
    )
    check_rows = _parse_markdown_table(
        sec5,
        "| Case ID | Surface | Expected -> Actual Disposition | Status / Reason | Owner |",
    )
    doc_checks = {
        _strip_ticks(cid): (_strip_ticks(surface), disp, status_reason, _strip_ticks(owner))
        for cid, surface, disp, status_reason, owner in check_rows
    }
    receipt_checks = {chk["case_id"]: chk for chk in (receipt.get("checks") or [])}
    if set(doc_checks) != set(receipt_checks):
        mismatches.append("verification_matrix_case_ids_mismatch")
    else:
        for cid, chk in receipt_checks.items():
            d_surface, d_disp, d_sr, d_owner = doc_checks[cid]
            expected_disp = f"`{chk['expected_disposition']}` -> `{chk['actual_disposition']}`"
            if d_surface != chk["surface"] or d_disp != expected_disp or d_owner != chk["owner"]:
                mismatches.append(f"verification_matrix_row_mismatch:{cid}")
            if chk["status"] not in d_sr or chk["reason"] not in d_sr:
                mismatches.append(f"verification_matrix_status_mismatch:{cid}")

    # Compare Section 6 non-covered cases table.
    sec6 = _parse_markdown_section(
        runbook_text, "## 6. Runbook Decision and Explicit Non-Covered Cases (`non_covered_cases`)"
    )
    nc_rows = _parse_markdown_table(
        sec6, "| Case ID | Disposition | Owner | Reason & Next Action |"
    )
    doc_nc = {
        _strip_ticks(cid): (_strip_ticks(disp), _strip_ticks(owner), detail)
        for cid, disp, owner, detail in nc_rows
    }
    receipt_nc = {item["case_id"]: item for item in (receipt.get("non_covered_cases") or [])}
    if set(doc_nc) != set(receipt_nc):
        mismatches.append("non_covered_cases_set_mismatch")
    else:
        for cid, item in receipt_nc.items():
            d_disp, d_owner, d_detail = doc_nc[cid]
            d_detail_plain = d_detail.replace("`", "")
            if d_disp != item["disposition"] or d_owner != item["owner"]:
                mismatches.append(f"non_covered_case_mismatch:{cid}")
            if item["reason"] not in d_detail_plain or item["next_action"] not in d_detail_plain:
                mismatches.append(f"non_covered_reason_mismatch:{cid}")

    # Verify all relative markdown links resolve inside ROOT.
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", runbook_text):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (DOC_PATH.parent / target.split("#", 1)[0]).resolve()
        if not resolved.exists() or not str(resolved).startswith(str(root)):
            mismatches.append(f"broken_relative_link:{target}")

    return mismatches


# ---------------------------------------------------------------------------
# 1. Deliverables, ST01 metadata, & disposition format documentation
# ---------------------------------------------------------------------------


def test_st01_deliverables_metadata_and_disposition_rules() -> None:
    assert DOC_PATH.is_file(), DOC_PATH
    assert RECEIPT_PATH.is_file(), RECEIPT_PATH
    assert EVAL_PATH.is_file(), EVAL_PATH
    assert PARENT_TEST_PATH.is_file(), PARENT_TEST_PATH
    assert not (ROOT / "db").exists()

    assert "UAD-E20-WP06-T01-ST01" in RECEIPT["subtasks"]
    assert "#1495" in RUNBOOK
    assert "test_e20_wp06_st01_release_decision_and_approval_matrix.py" in RUNBOOK
    assert RECEIPT["synthetic_only"] is True
    assert RECEIPT["contains_real_pii_or_serials"] is False
    assert RECEIPT["redacted"] is True
    assert RECEIPT["redaction_policy"]["replacement_marker"] == "[REDACTED-SYNTHETIC]"

    # Section 2 must distinguish observed_pass, expected_fail_blocked, not_run, not_supported.
    sec2 = _parse_markdown_section(
        RUNBOOK, "## 2. Evidence Format & Mutually Exclusive Disposition States"
    )
    disp_rows = _parse_markdown_table(
        sec2, "| Disposition | Meaning | Production Gate Effect |"
    )
    documented_dispositions = {_strip_ticks(row[0]) for row in disp_rows}
    assert documented_dispositions == {
        "observed_pass",
        "expected_fail_blocked",
        "not_run",
        "not_supported",
    }
    assert "`observed_pass` is never inferred from `not_run` or `not_supported`" in sec2
    assert "### Reporting `unknown` vs `unsupported` Separately" in sec2


# ---------------------------------------------------------------------------
# 2. Independent runbook vs receipt comparison (including drift controls)
# ---------------------------------------------------------------------------


def test_independent_runbook_decision_and_matrix_match_receipt_and_pinned_files() -> None:
    mismatches = compare_runbook_with_receipt(RUNBOOK, RECEIPT, root=ROOT)
    assert mismatches == [], mismatches

    # Independently recompute SHA-256 of every pinned input against disk.
    for rel_path, recorded_sha in RECEIPT["input_digests"].items():
        target = ROOT / rel_path
        assert target.is_file(), f"Missing pinned input: {rel_path}"
        assert ev.sha256_file(target) == recorded_sha, f"Hash drift in {rel_path}"

    # Verify every accountable owner role has a valid role definition.
    for role in RECEIPT["decision_record"]["accountable_owners"].values():
        assert (ROOT / "prompts" / "roles" / f"{role}.md").is_file(), role


@pytest.mark.parametrize(
    ("mutation_desc", "mutator"),
    [
        (
            "overall_decision_drift",
            lambda r: r.__setitem__("overall_decision", "approved_for_production"),
        ),
        (
            "operational_approval_drift",
            lambda r: r["execution_controls"].__setitem__("operational_approval_granted", True),
        ),
        (
            "image_digest_drift",
            lambda r: r["decision_record"]["image_digests"].__setitem__(
                "api", "sha256:" + ("0" * 64)
            ),
        ),
        (
            "input_digest_drift",
            lambda r: r["input_digests"].__setitem__(
                "docs/release/beta.md", "sha256:" + ("a" * 64)
            ),
        ),
        (
            "approval_matrix_human_signoff_drift",
            lambda r: r["approval_matrix"][0].__setitem__(
                "human_operational_signoff", "approved"
            ),
        ),
        (
            "check_disposition_drift",
            lambda r: r["checks"][11].__setitem__("actual_disposition", "observed_pass"),
        ),
        (
            "non_covered_case_drift",
            lambda r: r["non_covered_cases"][0].__setitem__("disposition", "observed_pass"),
        ),
    ],
)
def test_independent_comparison_detects_runbook_vs_receipt_drift(
    mutation_desc: str, mutator: Any
) -> None:
    drifted = copy.deepcopy(RECEIPT)
    mutator(drifted)
    mismatches = compare_runbook_with_receipt(RUNBOOK, drifted, root=ROOT)
    assert mismatches, f"Expected mismatch for {mutation_desc}"


# ---------------------------------------------------------------------------
# 3. Every fixture case & disposition boundary in receipt["checks"]
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    RECEIPT["checks"],
    ids=lambda c: c["case_id"],
)
def test_every_receipt_check_satisfies_lineage_boundaries_and_dispositions(
    case: dict[str, Any],
) -> None:
    assert case["expected_disposition"] in ev.ALLOWED_DISPOSITIONS
    assert case["actual_disposition"] in ev.ALLOWED_DISPOSITIONS
    assert case["expected_disposition"] == case["actual_disposition"]
    assert case["evidence_tier"] in ev.VALID_EVIDENCE_TIERS
    assert case["evidence_grade"] in ev.VALID_EVIDENCE_GRADES
    assert (ROOT / "prompts" / "roles" / f"{case['owner']}.md").is_file()

    # Three-collection lineage & passive-only zero counters.
    lineage = case["raw_lineage"]
    assert lineage["collection"] == "user_data"
    assert lineage["raw_ref_scheme"] == "raw-store://"
    assert lineage["source_evidence_preserved"] is True
    assert case["cross_tenant_writes"] == 0
    assert case["mutating_endpoints_touched"] == 0
    assert case["egress_attempts"] == 0
    assert case["device_actions"] == 0
    assert case["execution_controls_set"] is False

    # Unknown and unsupported fields remain strictly disjoint.
    unknowns = set(case.get("unknown_fields") or [])
    unsupported = set(case.get("unsupported_fields") or [])
    assert not (unknowns & unsupported), case["case_id"]

    # Kind -> disposition / status mapping.
    kind = case["kind"]
    if kind == "positive":
        assert case["actual_disposition"] == "observed_pass"
        assert case["status"] in {"ok", "partial"}
        assert case["observed_at"] is not None
        assert case["evidence_grade"] != "approved-native"
    elif kind == "negative_control":
        assert case["actual_disposition"] == "expected_fail_blocked"
        assert case["status"] == "refused"
    elif kind == "out_of_scope":
        assert case["actual_disposition"] == "not_supported"
        assert case["status"] == "unsupported"
        assert unsupported, f"{case['case_id']} must declare unsupported_fields"
    elif kind == "deferred":
        assert case["actual_disposition"] == "not_run"
        assert case["status"] == "not_run"
        assert case["observed_at"] is None
        assert unknowns, f"{case['case_id']} must declare unknown_fields"
    else:
        pytest.fail(f"Unexpected check kind {kind!r} in {case['case_id']}")


def test_unknown_rejected_not_run_and_not_supported_cases_present_and_redacted() -> None:
    by_id = {chk["case_id"]: chk for chk in RECEIPT["checks"]}

    # Explicit unknown case + redaction marker check.
    unknown_case = by_id["PRD-04-THREE-COLLECTIONS-AND-EXPLICIT-UNKNOWNS"]
    assert unknown_case["actual_disposition"] == "observed_pass"
    assert unknown_case["status"] == "partial"
    assert unknown_case["unknown_fields"]
    assert unknown_case["redacted_sample"] == {
        "hardware_serial": "[REDACTED-SYNTHETIC]",
        "user_email": "[REDACTED-SYNTHETIC]",
        "authorization_header": "[REDACTED-SYNTHETIC]",
    }

    # Rejected negative control cases.
    rejected_ids = [
        cid for cid, chk in by_id.items() if chk["kind"] == "negative_control"
    ]
    assert len(rejected_ids) == 5
    for cid in rejected_ids:
        assert by_id[cid]["actual_disposition"] == "expected_fail_blocked"
        assert by_id[cid]["status"] == "refused"

    # Unsupported & deferred cases remain distinct from observed_pass.
    assert by_id["PRD-11-UNSUPPORTED-LIVE-PROD-BYOD-AND-COMPUTE"]["actual_disposition"] == "not_supported"
    assert by_id["PRD-12-HUMAN-6A-SIGNOFF-AND-LIVE-POSTGRES-DEFERRED"]["actual_disposition"] == "not_run"


# ---------------------------------------------------------------------------
# 4. Parent T01 evaluator offline verification & negative controls
# ---------------------------------------------------------------------------


def test_parent_evaluator_verifies_artifact_dependencies_and_blocks_promotion_offline() -> None:
    with (
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("no network allowed")
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("no subprocess allowed")
        ),
    ):
        built = ev.build_production_candidate_artifact()
        readiness = ev.evaluate_production_readiness_receipt(
            copy.deepcopy(RECEIPT),
            root=ROOT,
            artifact_bytes=built["artifact_bytes"],
        )
        gate_default = ev.evaluate_production_promotion_gate(
            copy.deepcopy(RECEIPT),
            root=ROOT,
            artifact_bytes=built["artifact_bytes"],
        )
        deps = ev.verify_upstream_dependencies(root=ROOT)

    assert readiness["valid"] is True, readiness["violations"]
    assert readiness["decision"] == "verified_no_operational_approval"
    assert readiness["operational_approval_granted"] is False

    assert gate_default["promotion_allowed"] is False
    assert gate_default["decision"] == "block"
    assert gate_default["operational_approval_granted"] is False
    assert "operational_approval_not_granted" in gate_default["violations"]

    assert deps["e20_wp05_passed"] is True
    assert deps["e14_wp16_passed"] is True
    assert deps["e16_wp21_passed"] is True
    assert deps["restore_drill"]["corrupt_archive_blocked"] is True
    assert deps["restore_drill"]["missing_migration_blocked"] is True


@pytest.mark.parametrize(
    ("expected_violation", "mutator"),
    [
        (
            "invalid_image_digest:api",
            lambda r: r["decision_record"]["image_digests"].__setitem__("api", "invalid-digest"),
        ),
        (
            "placeholder_image_digest:dashboard",
            lambda r: r["decision_record"]["image_digests"].__setitem__(
                "dashboard", "sha256:" + ("0" * 64)
            ),
        ),
        (
            "invalid_decision_schema_version",
            lambda r: r["decision_record"].__setitem__("schema_version", "0.0.0"),
        ),
        (
            "restoration_not_validated",
            lambda r: r["decision_record"]["validated_restoration"].__setitem__(
                "promotable_in_disposable_env", False
            ),
        ),
        (
            "restoration_legal_holds_not_preserved",
            lambda r: r["decision_record"]["validated_restoration"].__setitem__(
                "legal_holds_preserved", False
            ),
        ),
        (
            "restoration_falsely_claims_live_prod",
            lambda r: r["decision_record"]["validated_restoration"].__setitem__(
                "live_prod_restore_verified", True
            ),
        ),
        (
            "invalid_limitation_disposition:LIM-PROD-01-OFFLINE-SYNTHETIC-ONLY",
            lambda r: r["decision_record"]["known_limitations"][0].__setitem__(
                "disposition", "observed_pass"
            ),
        ),
        (
            "invalid_accountable_owner:privacy",
            lambda r: r["decision_record"]["accountable_owners"].__setitem__(
                "privacy", "NONEXISTENT_ROLE"
            ),
        ),
        (
            "documented_stop_not_rehearsed",
            lambda r: r["decision_record"]["documented_stop"].__setitem__(
                "rehearsed_offline", False
            ),
        ),
        (
            "invalid_stop_rollback_digest",
            lambda r: r["decision_record"]["documented_stop"].__setitem__(
                "rollback_target_digest", "not-a-sha256"
            ),
        ),
        (
            "compute_opt_in_gate_missing",
            lambda r: r["collections_boundary"].__setitem__(
                "separate_opt_in_required_before_compute", False
            ),
        ),
        (
            "unit_identifiers_in_catalogs",
            lambda r: r["collections_boundary"].__setitem__(
                "unit_identifiers_in_catalogs", True
            ),
        ),
        (
            "non_covered_must_cover_not_run_and_not_supported",
            lambda r: r.__setitem__(
                "non_covered_cases",
                [item for item in r["non_covered_cases"] if item["disposition"] == "not_run"],
            ),
        ),
    ],
)
def test_decision_record_and_boundary_negative_controls_block_promotion(
    expected_violation: str, mutator: Any
) -> None:
    tampered = copy.deepcopy(RECEIPT)
    mutator(tampered)
    approvals = _synthetic_distinct_approvals()
    gate = ev.evaluate_production_promotion_gate(
        tampered, approvals=approvals, root=ROOT
    )
    assert gate["promotion_allowed"] is False
    assert gate["decision"] == "block"
    assert gate["operational_approval_granted"] is False
    assert expected_violation in gate["violations"]


def test_secret_marker_injection_and_not_run_promotion_conflation_blocked() -> None:
    secret_tampered = copy.deepcopy(RECEIPT)
    synthetic_secret_marker = "-----" + "BEGIN " + "PRIVATE KEY" + "-----"
    secret_tampered["checks"][0]["reason"] = synthetic_secret_marker
    res_secret = ev.evaluate_production_readiness_receipt(secret_tampered, root=ROOT)
    assert res_secret["valid"] is False
    assert "secret_pattern_detected:BEGIN PRIVATE KEY" in res_secret["violations"]

    # Turning a not_supported or not_run check into observed_pass must fail closed.
    conflated = copy.deepcopy(RECEIPT)
    conflated["checks"][10]["actual_disposition"] = "observed_pass"
    conflated["checks"][11]["actual_disposition"] = "observed_pass"
    res_conflated = ev.evaluate_production_readiness_receipt(conflated, root=ROOT)
    assert res_conflated["valid"] is False
    assert "missing_not_supported_case" in res_conflated["violations"]
    assert "emulator_labeled_native:PRD-12-HUMAN-6A-SIGNOFF-AND-LIVE-POSTGRES-DEFERRED" in res_conflated["violations"]


def test_disposable_rollback_and_incident_rehearsal_via_parent_module() -> None:
    cand_digest = RECEIPT["decision_record"]["artifact_digest"]
    for incident_class in ev.REQUIRED_INCIDENT_CLASSES:
        rolled_back = ev.rehearse_rollback_and_incident_ownership(
            incident_class=incident_class,
            candidate_digest=cand_digest,
            expected_digest=cand_digest,
            smoke_check_passed=False,
            root=ROOT,
        )
        assert rolled_back["rehearsal_passed"] is True
        assert rolled_back["promotion_blocked"] is True
        assert rolled_back["rollback_executed"] is True
        assert rolled_back["disposition"] == "expected_fail_blocked"
        assert rolled_back["operational_approval_granted"] is False
        assert rolled_back["compute_opt_in"] is False

    # Disallowed live production environment fails closed as not_supported.
    blocked_prod = ev.rehearse_rollback_and_incident_ownership(
        environment="production",
        candidate_digest=cand_digest,
        expected_digest=cand_digest,
        root=ROOT,
    )
    assert blocked_prod["rehearsal_passed"] is False
    assert blocked_prod["promotion_blocked"] is True
    assert blocked_prod["disposition"] == "not_supported"
