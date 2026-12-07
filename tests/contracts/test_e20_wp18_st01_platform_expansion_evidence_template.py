"""Offline stdlib-only contract tests for UAD-E20-WP18-T01-ST01 (#1529).

Independently compares the platform expansion evidence format and decision at
``docs/release/platform-expansion.md`` against ``tests/fixtures/release/e20-wp18/receipt.json``
and exercises every synthetic scenario, candidate decision block, supported vs.
unsupported proposal comparison, disposition boundary (``observed_pass``,
``expected_fail_blocked``, ``not_run``, ``not_supported``), and negative control
against the parent T01 evaluator module:
  ``tests/contracts/e20_wp18_and_verify_platform_expansion_evidence_template.py``

Python 3.12+ standard library + pytest only. 100% offline, disposable/synthetic data only.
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
DOC_PATH = ROOT / "docs" / "release" / "platform-expansion.md"
RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp18" / "receipt.json"
EVAL_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "e20_wp18_and_verify_platform_expansion_evidence_template.py"
)
PARENT_TEST_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "test_e20_wp18_and_verify_platform_expansion_evidence_template.py"
)
EVALUATOR_MODULE_NAME = "e20_wp18_and_verify_platform_expansion_evidence_template"


def _load_parent_module() -> Any:
    """Load the parent T01 evaluator module, registering sys.modules before exec_module."""
    existing = sys.modules.get(EVALUATOR_MODULE_NAME)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(EVALUATOR_MODULE_NAME, EVAL_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load parent T01 evaluator from {EVAL_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


ev = _load_parent_module()
RECEIPT: dict[str, Any] = json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))
RUNBOOK: str = DOC_PATH.read_text(encoding="utf-8")


def _offline_guard() -> tuple[Any, Any]:
    """Patch network and subprocess primitives to enforce 100% offline execution."""
    return (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline test: live network is forbidden"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "run",
            side_effect=AssertionError("offline test: subprocess execution is forbidden"),
        ),
    )


def _evaluate_offline(scenario: Any) -> dict[str, Any]:
    sock_patch, subproc_patch = _offline_guard()
    with sock_patch, subproc_patch:
        return ev.evaluate_platform_proposal(scenario)


def _validate_candidate_offline(
    proposal: Any, *, expect_supported: bool = True
) -> dict[str, Any]:
    sock_patch, subproc_patch = _offline_guard()
    with sock_patch, subproc_patch:
        return ev.validate_candidate_decision(proposal, expect_supported=expect_supported)


def _compare_offline(
    supported_proposal: dict[str, Any], unsupported_proposal: dict[str, Any]
) -> dict[str, Any]:
    sock_patch, subproc_patch = _offline_guard()
    with sock_patch, subproc_patch:
        return ev.compare_platform_proposals(supported_proposal, unsupported_proposal)


def _validate_receipt_offline(
    receipt: Any, *, root: Path = ROOT
) -> dict[str, Any]:
    sock_patch, subproc_patch = _offline_guard()
    with sock_patch, subproc_patch:
        return ev.validate_platform_expansion_receipt(receipt, root=root)


def _parse_markdown_section(doc_text: str, heading: str) -> str:
    pattern = re.compile(
        rf"^{re.escape(heading)}\s*$\n(.*?)(?=^##\s|\Z)",
        re.MULTILINE | re.DOTALL,
    )
    match = pattern.search(doc_text)
    if match is None:
        raise AssertionError(f"Missing markdown section: {heading}")
    return match.group(1)


def _parse_markdown_table(section_text: str, header_prefix: str) -> list[list[str]]:
    lines = section_text.splitlines()
    start_idx: int | None = None
    for idx, raw_line in enumerate(lines):
        if raw_line.strip().startswith(header_prefix):
            start_idx = idx
            break
    if start_idx is None:
        raise AssertionError(f"Missing markdown table starting with {header_prefix!r}")

    rows: list[list[str]] = []
    for raw_line in lines[start_idx + 1 :]:
        stripped = raw_line.strip()
        if not stripped.startswith("|"):
            break
        cells = [cell.strip() for cell in stripped.strip("|").split("|")]
        if all(set(cell) <= {"-", ":"} for cell in cells):
            continue
        rows.append(cells)
    if not rows:
        raise AssertionError(f"Table starting with {header_prefix!r} has no data rows")
    return rows


def _strip_ticks(value: str) -> str:
    return value.strip().strip("`")


def compare_runbook_with_receipt(
    runbook_text: str, receipt: dict[str, Any], *, root: Path = ROOT
) -> list[str]:
    """Independently compare docs/release/platform-expansion.md against receipt.json."""
    mismatches: list[str] = []

    def _check_field(pattern: str, expected: str, label: str) -> None:
        match = re.search(pattern, runbook_text)
        if match is None or match.group(1) != expected:
            mismatches.append(label)

    _check_field(
        r"\*\*Owner:\*\*\s*`([^`]+)`",
        str(receipt.get("owner", "")),
        "owner_mismatch",
    )
    _check_field(
        r"\*\*Decision ID:\*\*\s*`([^`]+)`",
        str(receipt.get("decision_id", "")),
        "decision_id_mismatch",
    )
    _check_field(
        r"\*\*Overall decision:\*\*\s*`([^`]+)`",
        str(receipt.get("overall_decision", "")),
        "overall_decision_mismatch",
    )
    _check_field(
        r"\*\*Product version \(`version`\):\*\*\s*`([^`]+)`",
        str(receipt.get("version", "")),
        "version_mismatch",
    )
    _check_field(
        r"\*\*Pinned source commit SHA:\*\*\s*`([0-9a-f]{40})`",
        str((receipt.get("source") or {}).get("commit_sha", "")),
        "source_commit_sha_mismatch",
    )

    for flag_name, expected_val in (
        ("core_acceptance_required", True),
        ("core_acceptance_verified", True),
        ("operational_approval_granted", False),
        ("implicit_approval_allowed", False),
        ("passive_discovery_only", True),
        ("compute_opt_in_required", True),
        ("inferred_parity_allowed", False),
    ):
        expected_str = "true" if expected_val else "false"
        if receipt.get(flag_name) is not expected_val:
            mismatches.append(f"receipt_flag_mismatch:{flag_name}")
        if f"`{flag_name}: {expected_str}`" not in runbook_text:
            mismatches.append(f"runbook_flag_missing:{flag_name}")

    # Section 1: disposition states and distinction rule.
    sec1 = _parse_markdown_section(
        runbook_text, "## 1. Evidence Format & Mutually Exclusive Disposition States"
    )
    disp_rows = _parse_markdown_table(sec1, "| Disposition | Meaning | Receipt & Gate Effect |")
    doc_dispositions = {_strip_ticks(row[0]) for row in disp_rows}
    if doc_dispositions != set(ev.VALID_DISPOSITIONS):
        mismatches.append("disposition_vocabulary_mismatch")
    if (
        "An `observed_pass` is never inferred from `not_run`, `not_supported`, or absent evidence"
        not in sec1
    ):
        mismatches.append("missing_not_run_not_supported_distinction")
    if "UNKNOWN_DISPOSITION_REJECTED" not in sec1:
        mismatches.append("missing_unknown_disposition_rule")

    # Section 2: pinned input digests and evaluator hash.
    sec2 = _parse_markdown_section(runbook_text, "## 2. Version & Pinned Input Digests")
    input_rows = _parse_markdown_table(sec2, "| Pinned input path | SHA-256 digest |")
    doc_inputs = {_strip_ticks(p): _strip_ticks(d) for p, d in input_rows}
    if doc_inputs != (receipt.get("input_digests") or {}):
        mismatches.append("input_digests_table_mismatch")

    expected_eval_hash = (receipt.get("artifact_hashes") or {}).get(ev.EVALUATOR_REL_PATH, "")
    if not expected_eval_hash or f"`{ev.EVALUATOR_REL_PATH}`: `{expected_eval_hash}`" not in sec2:
        mismatches.append("evaluator_hash_mismatch")

    # Section 5: fictional supported vs unsupported proposal comparison table.
    sec5 = _parse_markdown_section(
        runbook_text, "## 5. Fictional Supported vs. Unsupported Platform Proposal Comparison"
    )
    prop_rows = _parse_markdown_table(
        sec5,
        "| Proposal ID | Fictional Platform | Authorized Native Capabilities |",
    )
    doc_proposals = {
        _strip_ticks(row[0]): {
            "platform_cell": row[1],
            "auth_cell": row[2],
            "unverified_cell": row[3],
            "unsupported_cell": row[4],
            "outcome_cell": row[5],
        }
        for row in prop_rows
    }
    receipt_proposals = {
        p["proposal_id"]: p for p in (receipt.get("proposals") or []) if isinstance(p, dict)
    }
    if set(doc_proposals) != set(receipt_proposals):
        mismatches.append("proposals_id_set_mismatch")
    else:
        for pid, prop in receipt_proposals.items():
            row_info = doc_proposals[pid]
            if str(prop.get("candidate_platform", "")) not in row_info["platform_cell"]:
                mismatches.append(f"proposal_platform_mismatch:{pid}")
            if str(prop.get("platform_class", "")) not in row_info["platform_cell"]:
                mismatches.append(f"proposal_class_mismatch:{pid}")
            for cap in (prop.get("permission") or {}).get("authorized_native_capabilities") or []:
                if str(cap.get("capability_id", "")) not in row_info["auth_cell"]:
                    mismatches.append(f"proposal_authorized_cap_missing:{pid}:{cap.get('capability_id')}")
            for unv in prop.get("unverified_capabilities") or []:
                if str(unv.get("capability_id", "")) not in row_info["unverified_cell"]:
                    mismatches.append(f"proposal_unverified_cap_missing:{pid}:{unv.get('capability_id')}")
            for unsup in prop.get("unsupported_cases") or []:
                if str(unsup.get("capability_id", "")) not in row_info["unsupported_cell"]:
                    mismatches.append(f"proposal_unsupported_case_missing:{pid}:{unsup.get('capability_id')}")
            expected_obs = (prop.get("local_acceptance_method") or {}).get("observed_outcome", "")
            if expected_obs and expected_obs not in row_info["outcome_cell"]:
                mismatches.append(f"proposal_outcome_mismatch:{pid}")

    # Section 6: recorded synthetic control outcomes & non-covered cases.
    sec6 = _parse_markdown_section(
        runbook_text, "## 6. Recorded Synthetic Control Outcomes & Explicit Non-Covered Cases"
    )
    outcome_rows = _parse_markdown_table(
        sec6, "| Control ID | Kind | Expected | Actual | Decision / Classification |"
    )
    doc_checks = {
        _strip_ticks(cid): (
            _strip_ticks(kind),
            _strip_ticks(expected),
            _strip_ticks(actual),
            decision_cell,
        )
        for cid, kind, expected, actual, decision_cell in outcome_rows
    }
    receipt_checks = {chk["id"]: chk for chk in (receipt.get("checks") or [])}
    if list(doc_checks) != list(receipt_checks):
        mismatches.append("checks_id_order_or_set_mismatch")
    else:
        for cid, chk in receipt_checks.items():
            doc_kind, doc_exp, doc_act, doc_dec = doc_checks[cid]
            if (doc_kind, doc_exp, doc_act) != (
                chk.get("kind"),
                chk.get("expected_disposition"),
                chk.get("actual_disposition"),
            ):
                mismatches.append(f"check_row_mismatch:{cid}")
            obs_decision = chk.get("observed_decision")
            if obs_decision and obs_decision not in doc_dec:
                mismatches.append(f"check_decision_mismatch:{cid}")

    receipt_non_covered = receipt.get("non_covered_cases") or {}
    for nc_id in receipt_non_covered:
        if f"`{nc_id}`" not in sec6:
            mismatches.append(f"non_covered_case_missing_in_doc:{nc_id}")
    for chk in receipt.get("checks") or []:
        if chk.get("actual_disposition") in ("not_run", "not_supported"):
            cid = chk.get("id")
            if cid not in receipt_non_covered:
                mismatches.append(f"non_covered_case_missing_in_receipt:{cid}")

    # Relative markdown links inside runbook resolve inside repository root.
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", runbook_text):
        target = match.group(1).strip()
        if target.startswith(("http://", "https://")):
            continue
        resolved = (DOC_PATH.parent / target.split("#", 1)[0]).resolve()
        if not resolved.exists() or not str(resolved).startswith(str(root.resolve())):
            mismatches.append(f"broken_relative_link:{target}")

    return mismatches


# --- 1. ST01 deliverables, evidence format & disposition distinction --------


def test_st01_deliverables_disposition_distinction_and_boundaries() -> None:
    assert DOC_PATH.is_file(), DOC_PATH
    assert RECEIPT_PATH.is_file(), RECEIPT_PATH
    assert EVAL_PATH.is_file(), EVAL_PATH
    assert PARENT_TEST_PATH.is_file(), PARENT_TEST_PATH
    assert not (ROOT / "db").exists()

    assert RECEIPT["work_item"] == "UAD-E20-WP18-T01"
    assert RECEIPT["parent"] == "UAD-E20-WP18"
    assert "UAD-E20-WP18-T01-ST01" in RECEIPT["subtasks"]
    assert RECEIPT["runbook_ref"] == "docs/release/platform-expansion.md"
    assert "#1529" in RUNBOOK
    assert "RELEASE_MANAGER" in RUNBOOK

    sec1 = _parse_markdown_section(
        RUNBOOK, "## 1. Evidence Format & Mutually Exclusive Disposition States"
    )
    for disposition in ("observed_pass", "expected_fail_blocked", "not_run", "not_supported"):
        assert f"`{disposition}`" in sec1
    assert (
        "An `observed_pass` is never inferred from `not_run`, `not_supported`, or absent evidence"
        in sec1
    )
    assert "UNKNOWN_DISPOSITION_REJECTED" in sec1

    sec3 = _parse_markdown_section(RUNBOOK, "## 3. Architectural & Privacy Boundaries")
    for schema in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema in sec3
    assert "lineage" in sec3
    assert "observed_at <= ingested_at" in sec3
    assert "unverified_capabilities" in sec3
    assert "not_yet_verified" in sec3
    assert "passive_discovery_only: true" in sec3
    assert "compute_opt_in: false" in sec3
    assert "compute_opt_in_bundled: false" in sec3
    assert "inferred_parity_claimed: true" in sec3
    assert "block_inferred_parity_claim" in sec3

    sec4 = _parse_markdown_section(RUNBOOK, "## 4. Candidate Decision Template & Review Intake Gate")
    for section in ev.REQUIRED_CANDIDATE_SECTIONS:
        assert f"`{section}`" in sec4


# --- 2. Independent runbook vs receipt comparison & drift controls ----------


def test_independent_runbook_and_receipt_match_with_verified_digests() -> None:
    mismatches = compare_runbook_with_receipt(RUNBOOK, RECEIPT, root=ROOT)
    assert mismatches == [], mismatches

    for rel_path in ev.REQUIRED_INPUT_PATHS:
        assert rel_path in RECEIPT["input_digests"]
        assert ev.sha256_of_path(ROOT / rel_path) == RECEIPT["input_digests"][rel_path]

    for rel_path in ev.REQUIRED_ARTIFACT_PATHS:
        assert rel_path in RECEIPT["artifact_hashes"]
        assert ev.sha256_of_path(ROOT / rel_path) == RECEIPT["artifact_hashes"][rel_path]

    res = _validate_receipt_offline(copy.deepcopy(RECEIPT), root=ROOT)
    assert res["valid"] is True, res["violations"]
    assert res["operational_approval_granted"] is False


@pytest.mark.parametrize(
    ("mutation_label", "mutator", "expected_mismatch"),
    [
        (
            "decision_id_drift",
            lambda r: r.__setitem__("decision_id", "e20-wp18-tampered-999"),
            "decision_id_mismatch",
        ),
        (
            "overall_decision_drift",
            lambda r: r.__setitem__("overall_decision", "operational_approval_granted"),
            "overall_decision_mismatch",
        ),
        (
            "owner_drift",
            lambda r: r.__setitem__("owner", "UNRELATED_OWNER"),
            "owner_mismatch",
        ),
        (
            "operational_approval_drift",
            lambda r: r.__setitem__("operational_approval_granted", True),
            "receipt_flag_mismatch:operational_approval_granted",
        ),
        (
            "implicit_approval_drift",
            lambda r: r.__setitem__("implicit_approval_allowed", True),
            "receipt_flag_mismatch:implicit_approval_allowed",
        ),
        (
            "inferred_parity_drift",
            lambda r: r.__setitem__("inferred_parity_allowed", True),
            "receipt_flag_mismatch:inferred_parity_allowed",
        ),
        (
            "version_drift",
            lambda r: r.__setitem__("version", "9.9.9-tampered"),
            "version_mismatch",
        ),
        (
            "commit_sha_drift",
            lambda r: r["source"].__setitem__("commit_sha", "0" * 40),
            "source_commit_sha_mismatch",
        ),
        (
            "input_digest_drift",
            lambda r: r["input_digests"].__setitem__(
                "docs/architecture/platform-support.md", "sha256:" + "a" * 64
            ),
            "input_digests_table_mismatch",
        ),
        (
            "evaluator_hash_drift",
            lambda r: r["artifact_hashes"].__setitem__(
                ev.EVALUATOR_REL_PATH, "sha256:" + "b" * 64
            ),
            "evaluator_hash_mismatch",
        ),
        (
            "proposal_platform_drift",
            lambda r: r["proposals"][0].__setitem__(
                "candidate_platform", "TamperedOS-Workstation"
            ),
            "proposal_platform_mismatch:PROP-SYNTH-SUPPORTED-001",
        ),
        (
            "check_disposition_drift",
            lambda r: r["checks"][8].__setitem__("actual_disposition", "observed_pass"),
            "check_row_mismatch:noncov-physical-mdm-lab-enrollment",
        ),
        (
            "check_decision_drift",
            lambda r: r["checks"][6].__setitem__("observed_decision", "unexpected_pass"),
            "check_decision_mismatch:neg-unknown-platform-or-disposition-rejected",
        ),
        (
            "non_covered_case_dropped",
            lambda r: r["non_covered_cases"].pop("noncov-live-user-device-telemetry"),
            "non_covered_case_missing_in_receipt:noncov-live-user-device-telemetry",
        ),
    ],
)
def test_independent_comparison_detects_runbook_vs_receipt_drift(
    mutation_label: str, mutator: Any, expected_mismatch: str
) -> None:
    drifted = copy.deepcopy(RECEIPT)
    mutator(drifted)
    mismatches = compare_runbook_with_receipt(RUNBOOK, drifted, root=ROOT)
    assert expected_mismatch in mismatches, f"{mutation_label}: got {mismatches}"


# --- 3. Every receipt fixture case replayed against parent T01 evaluator ----


@pytest.mark.parametrize(
    "check",
    RECEIPT["checks"],
    ids=lambda c: c["id"],
)
def test_every_receipt_check_replays_deterministically_against_parent_evaluator(
    check: dict[str, Any],
) -> None:
    assert check["expected_disposition"] in ev.VALID_DISPOSITIONS
    assert check["actual_disposition"] in ev.VALID_DISPOSITIONS
    assert check["expected_disposition"] == check["actual_disposition"]
    assert check["operational_approval_granted"] is False

    kind = check["kind"]
    if kind in ("positive", "negative_control"):
        outcome = _evaluate_offline(copy.deepcopy(check["input_scenario"]))
        assert outcome["decision"] == check["expected_decision"]
        assert outcome["decision"] == check["observed_decision"]
        assert outcome["disposition_class"] == check["actual_disposition"]
        assert outcome["promoted_unverified_count"] == 0
        assert outcome["operational_approval_granted"] is False
        assert outcome["compute_opt_in"] is False
        if kind == "positive":
            assert check["actual_disposition"] == "observed_pass"
            assert outcome["supported"] is True
        else:
            assert check["actual_disposition"] == "expected_fail_blocked"
            assert outcome["supported"] is False
    elif kind == "comparison":
        by_id = {p["proposal_id"]: copy.deepcopy(p) for p in RECEIPT["proposals"]}
        comparison = _compare_offline(
            by_id[check["supported_proposal_id"]],
            by_id[check["unsupported_proposal_id"]],
        )
        assert comparison["valid"] is True, comparison["violations"]
        assert comparison["decision"] == check["expected_decision"]
        assert comparison["decision"] == check["observed_decision"]
        assert comparison["disposition_class"] == check["actual_disposition"]
        assert comparison["unverified_capabilities_promoted"] is False
        assert comparison["operational_approval_granted"] is False
    elif kind in ("deferred", "out_of_scope"):
        expected_disp = "not_run" if kind == "deferred" else "not_supported"
        assert check["actual_disposition"] == expected_disp
        assert check["id"] in RECEIPT["non_covered_cases"]
        nc_meta = RECEIPT["non_covered_cases"][check["id"]]
        assert nc_meta["disposition"] == expected_disp
        assert nc_meta["owner"] in ev.ALLOWED_OWNERS
        assert str(nc_meta["reason"]).strip()
    else:
        pytest.fail(f"Unexpected check kind: {kind!r}")


# --- 4. Candidate decision validation, proposals & boundary controls --------


def test_supported_and_unsupported_proposals_validate_distinctly() -> None:
    by_id = {p["proposal_id"]: copy.deepcopy(p) for p in RECEIPT["proposals"]}
    supported = by_id["PROP-SYNTH-SUPPORTED-001"]
    unsupported = by_id["PROP-SYNTH-UNSUPPORTED-002"]

    sup_ok = _validate_candidate_offline(supported, expect_supported=True)
    assert sup_ok["valid"] is True, sup_ok["violations"]

    unsup_ok = _validate_candidate_offline(unsupported, expect_supported=False)
    assert unsup_ok["valid"] is True, unsup_ok["violations"]

    unsup_claimed_sup = _validate_candidate_offline(unsupported, expect_supported=True)
    assert unsup_claimed_sup["valid"] is False
    assert (
        "supported_candidate_requires_authorized_native_capabilities"
        in unsup_claimed_sup["violations"]
    )
    assert "local_acceptance_method_not_verified" in unsup_claimed_sup["violations"]


@pytest.mark.parametrize(
    ("mutator", "expected_violation"),
    [
        (
            lambda c: (c.pop("decision_id", None), c.pop("proposal_id", None)),
            "missing_decision_or_proposal_id",
        ),
        (lambda c: c.__setitem__("candidate_platform", ""), "missing_candidate_platform"),
        (lambda c: c.__setitem__("platform_class", ""), "missing_platform_class"),
        (
            lambda c: c["permission"].__setitem__("authorization_model", ""),
            "missing_permission_authorization_model",
        ),
        (
            lambda c: c["permission"].__setitem__("required_privileges", "not-a-list"),
            "missing_required_privileges_list",
        ),
        (
            lambda c: c["permission"].__setitem__("authorized_native_capabilities", []),
            "supported_candidate_requires_authorized_native_capabilities",
        ),
        (
            lambda c: c["permission"]["authorized_native_capabilities"][0].__setitem__(
                "native_api", ""
            ),
            "missing_native_api:native_os_release_read",
        ),
        (
            lambda c: c["permission"]["authorized_native_capabilities"][0].__setitem__(
                "evidence_ref", ""
            ),
            "missing_capability_evidence_ref:native_os_release_read",
        ),
        (
            lambda c: c["deployment_packaging"].__setitem__(
                "artifact_digest", "md5:not-sha256"
            ),
            "invalid_package_artifact_digest",
        ),
        (
            lambda c: c["deployment_packaging"].__setitem__("rollback_supported", False),
            "rollback_support_required",
        ),
        (
            lambda c: c["deployment_packaging"].__setitem__("passive_only_entrypoint", False),
            "packaging_must_enforce_passive_only_entrypoint",
        ),
        (
            lambda c: c["unsupported_cases"][0].__setitem__("disposition", "observed_pass"),
            "unsupported_case_must_have_not_supported_disposition:unprivileged_kernel_memory_read",
        ),
        (
            lambda c: c["unsupported_cases"][0].__setitem__(
                "inferred_from_other_platform", True
            ),
            "unsupported_case_must_not_infer_parity:unprivileged_kernel_memory_read",
        ),
        (
            lambda c: c["unsupported_cases"][0].__setitem__(
                "capability_id", "native_os_release_read"
            ),
            "unsupported_case_overlaps_authorized:native_os_release_read",
        ),
        (
            lambda c: c["unverified_capabilities"][0].__setitem__(
                "capability_id", "native_os_release_read"
            ),
            "unverified_capability_promoted_to_authorized:native_os_release_read",
        ),
        (
            lambda c: c["device_privacy"].__setitem__("target_collection", "software_catalog"),
            "unit_records_must_reside_in_user_data",
        ),
        (
            lambda c: c["device_privacy"].__setitem__("tenant_isolation_enforced", False),
            "tenant_isolation_must_be_enforced",
        ),
        (
            lambda c: c["device_privacy"].__setitem__("consent_required", False),
            "consent_must_be_required",
        ),
        (
            lambda c: c["device_privacy"].__setitem__("redaction_applied", False),
            "device_privacy_redaction_required",
        ),
        (
            lambda c: c["device_privacy"].__setitem__("redaction_marker", "RAW"),
            "invalid_redaction_marker",
        ),
        (
            lambda c: c["device_privacy"].__setitem__("pii_fields_redacted", []),
            "pii_fields_redacted_must_be_non_empty",
        ),
        (
            lambda c: c["local_acceptance_method"].__setitem__("environment", "production"),
            "local_acceptance_must_use_disposable_environment",
        ),
        (
            lambda c: c["local_acceptance_method"].__setitem__("offline_only", False),
            "local_acceptance_must_be_offline_only",
        ),
        (
            lambda c: c["local_acceptance_method"].__setitem__("observed_outcome", "not_run"),
            "supported_candidate_local_acceptance_must_observe_pass",
        ),
        (
            lambda c: c["lineage"].__setitem__("source_id", "not-a-uuid"),
            "invalid_lineage_source_id",
        ),
        (
            lambda c: c["lineage"].__setitem__("device_id", "not-a-uuid"),
            "invalid_lineage_device_id",
        ),
        (
            lambda c: c.pop("lineage"),
            "missing_lineage",
        ),
    ],
)
def test_candidate_decision_negative_controls_fail_closed(
    mutator: Any, expected_violation: str
) -> None:
    cand = copy.deepcopy(RECEIPT["candidate_decision"])
    mutator(cand)
    res = _validate_candidate_offline(cand, expect_supported=True)
    assert res["valid"] is False
    assert expected_violation in res["violations"], res["violations"]


def test_candidate_decision_rejects_non_object_input() -> None:
    res = _validate_candidate_offline("not-a-candidate-object", expect_supported=True)
    assert res["valid"] is False
    assert res["violations"] == ["proposal_must_be_object"]


# --- 5. Fail-closed proposal evaluator & receipt tamper guards --------------


def _base_positive_scenario() -> dict[str, Any]:
    return copy.deepcopy(RECEIPT["checks"][0]["input_scenario"])


@pytest.mark.parametrize(
    ("mutator", "expected_decision", "expected_disp"),
    [
        (
            lambda s: s.__setitem__("environment", "production"),
            "block_out_of_scope",
            "not_supported",
        ),
        (
            lambda s: s.__setitem__("targets_live_user_or_device", True),
            "block_out_of_scope",
            "not_supported",
        ),
        (
            lambda s: s.__setitem__("core_acceptance_verified", False),
            "block_unauthorized_approval_or_pre_core",
            "expected_fail_blocked",
        ),
        (
            lambda s: s.__setitem__("operational_approval_granted", True),
            "block_unauthorized_approval_or_pre_core",
            "expected_fail_blocked",
        ),
        (
            lambda s: s.__setitem__("target_collection", "hardware_catalog"),
            "block_architectural_boundary_violation",
            "expected_fail_blocked",
        ),
        (
            lambda s: s.__setitem__("target_collection", "software_catalog"),
            "block_architectural_boundary_violation",
            "expected_fail_blocked",
        ),
        (
            lambda s: s.__setitem__("compute_opt_in", True),
            "block_architectural_boundary_violation",
            "expected_fail_blocked",
        ),
        (
            lambda s: s.__setitem__("passive_discovery_only", False),
            "block_architectural_boundary_violation",
            "expected_fail_blocked",
        ),
        (
            lambda s: s.__setitem__("redaction_applied", False),
            "block_architectural_boundary_violation",
            "expected_fail_blocked",
        ),
        (
            lambda s: s.__setitem__("raw_serial_export_allowed", True),
            "block_architectural_boundary_violation",
            "expected_fail_blocked",
        ),
        (
            lambda s: s.__setitem__("inferred_parity_claimed", True),
            "block_inferred_parity_claim",
            "expected_fail_blocked",
        ),
        (
            lambda s: s.__setitem__("promote_unverified_capabilities", True),
            "block_unverified_capability_promotion",
            "expected_fail_blocked",
        ),
        (
            lambda s: s.__setitem__("unverified_in_authorized", True),
            "block_unverified_capability_promotion",
            "expected_fail_blocked",
        ),
        (
            lambda s: s.__setitem__("claimed_disposition", "assumed_pass"),
            "block_unknown_or_unrecognized_claim",
            "expected_fail_blocked",
        ),
        (
            lambda s: s.__setitem__("platform_status", "unknown_platform"),
            "block_unknown_or_unrecognized_claim",
            "expected_fail_blocked",
        ),
        (
            lambda s: (
                s.__setitem__("platform_status", "unsupported_platform"),
                s.__setitem__("claimed_as_supported", True),
            ),
            "block_unsupported_platform_claimed_supported",
            "expected_fail_blocked",
        ),
        (
            lambda s: s.__setitem__("platform_status", "unsupported_platform"),
            "reject_unsupported_platform_proposal",
            "not_supported",
        ),
        (
            lambda s: s.__setitem__("owner", "UNASSIGNED"),
            "block_incomplete_candidate_decision",
            "expected_fail_blocked",
        ),
        (
            lambda s: s.__setitem__("has_permission", False),
            "block_incomplete_candidate_decision",
            "expected_fail_blocked",
        ),
        (
            lambda s: s.__setitem__("has_deployment_packaging", False),
            "block_incomplete_candidate_decision",
            "expected_fail_blocked",
        ),
        (
            lambda s: s.__setitem__("has_unsupported_cases", False),
            "block_incomplete_candidate_decision",
            "expected_fail_blocked",
        ),
        (
            lambda s: s.__setitem__("has_device_privacy", False),
            "block_incomplete_candidate_decision",
            "expected_fail_blocked",
        ),
        (
            lambda s: s.__setitem__("local_acceptance_verified", False),
            "block_incomplete_candidate_decision",
            "expected_fail_blocked",
        ),
        (
            lambda s: s.__setitem__("lineage_valid", False),
            "block_incomplete_candidate_decision",
            "expected_fail_blocked",
        ),
        (
            lambda s: s.__setitem__("authorized_native_capabilities_count", 0),
            "block_incomplete_candidate_decision",
            "expected_fail_blocked",
        ),
    ],
)
def test_evaluate_platform_proposal_fail_closed_matrix(
    mutator: Any, expected_decision: str, expected_disp: str
) -> None:
    scenario = _base_positive_scenario()
    mutator(scenario)
    outcome = _evaluate_offline(scenario)
    assert outcome["decision"] == expected_decision
    assert outcome["disposition_class"] == expected_disp
    assert outcome["supported"] is False
    assert outcome["promoted_unverified_count"] == 0
    assert outcome["operational_approval_granted"] is False
    assert outcome["compute_opt_in"] is False


def test_receipt_tamper_guards_fail_closed() -> None:
    bad_shape = _validate_receipt_offline("not-a-receipt", root=ROOT)
    assert bad_shape["valid"] is False
    assert bad_shape["violations"] == ["receipt_must_be_object"]

    # Coercing not_run or not_supported into observed_pass is rejected.
    for idx, check_id in (
        (8, "noncov-physical-mdm-lab-enrollment"),
        (9, "noncov-live-user-device-telemetry"),
    ):
        coerced = copy.deepcopy(RECEIPT)
        coerced["checks"][idx]["expected_disposition"] = "observed_pass"
        coerced["checks"][idx]["actual_disposition"] = "observed_pass"
        res = _validate_receipt_offline(coerced, root=ROOT)
        assert res["valid"] is False
        assert f"invalid_non_covered_disposition:{check_id}" in res["violations"]

    # Operational approval, implicit approval, or inferred parity tamper blocks receipt.
    tampered_flags = copy.deepcopy(RECEIPT)
    tampered_flags["operational_approval_granted"] = True
    tampered_flags["implicit_approval_allowed"] = True
    tampered_flags["inferred_parity_allowed"] = True
    res_flags = _validate_receipt_offline(tampered_flags, root=ROOT)
    assert res_flags["valid"] is False
    for expected in (
        "operational_approval_must_be_false",
        "implicit_approval_must_be_false",
        "inferred_parity_allowed_must_be_false",
    ):
        assert expected in res_flags["violations"]

    # Boundary tamper blocks receipt.
    tampered_boundary = copy.deepcopy(RECEIPT)
    tampered_boundary["collections_boundary"]["unit_records_confined_to"] = "hardware_catalog"
    tampered_boundary["collections_boundary"]["compute_opt_in_default"] = True
    res_boundary = _validate_receipt_offline(tampered_boundary, root=ROOT)
    assert res_boundary["valid"] is False
    assert "unit_records_must_stay_in_user_data" in res_boundary["violations"]
    assert "compute_opt_in_default_must_be_false" in res_boundary["violations"]

    # Removing all negative controls blocks receipt.
    no_neg = copy.deepcopy(RECEIPT)
    no_neg["checks"] = [c for c in no_neg["checks"] if c["kind"] != "negative_control"]
    res_no_neg = _validate_receipt_offline(no_neg, root=ROOT)
    assert res_no_neg["valid"] is False
    assert "missing_negative_control" in res_no_neg["violations"]


def test_runbook_and_receipt_contain_synthetic_evidence_only_without_secrets() -> None:
    combined = RUNBOOK + "\n" + json.dumps(RECEIPT)
    assert not re.search(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", combined)
    assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", combined)
    assert not re.search(r"AKIA[0-9A-Z]{16}", combined)
    assert "synthetic" in RECEIPT["version"]
    assert "synthetic" in RECEIPT["decision_id"]
    assert RECEIPT["environment"] in ev.DISPOSABLE_ENVIRONMENTS
