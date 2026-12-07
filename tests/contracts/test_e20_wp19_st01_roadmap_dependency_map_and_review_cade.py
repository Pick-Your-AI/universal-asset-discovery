"""Offline stdlib-only ST01 contract tests for roadmap, dependency map, and review cadence (UAD-E20-WP19-T01-ST01, #1531).

Independently compares the evidence format and decision at ``docs/release/roadmap.md``
against ``tests/fixtures/release/e20-wp19/receipt.json`` and exercises every fixture
scenario, milestone sequence edge, review cadence rule, parallel research
non-serialization check, disposition boundary (``observed_pass`` vs
``expected_fail_blocked`` vs ``not_run`` vs ``not_supported``), unknown/rejected
claim, and negative control against the parent T01 evaluator module:
  ``tests/contracts/e20_wp19_and_verify_roadmap_dependency_map_and_review_cad.py``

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
DOC_PATH = ROOT / "docs" / "release" / "roadmap.md"
RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp19" / "receipt.json"
EVALUATOR_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "e20_wp19_and_verify_roadmap_dependency_map_and_review_cad.py"
)
PARENT_TEST_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "test_e20_wp19_and_verify_roadmap_dependency_map_and_review_cad.py"
)
EVALUATOR_MODULE_NAME = "e20_wp19_and_verify_roadmap_dependency_map_and_review_cad"


def _load_parent_evaluator() -> Any:
    """Load the parent T01 evaluator module, registering sys.modules before exec_module."""
    existing = sys.modules.get(EVALUATOR_MODULE_NAME)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(EVALUATOR_MODULE_NAME, EVALUATOR_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load parent T01 evaluator from {EVALUATOR_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


ev = _load_parent_evaluator()
RECEIPT: dict[str, Any] = json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))
RUNBOOK: str = DOC_PATH.read_text(encoding="utf-8")


def _offline_guard():
    """Context manager ensuring no network sockets or subprocesses are invoked."""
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


def _evaluate_gate_offline(scenario: Any) -> dict[str, Any]:
    sock_patch, subproc_patch = _offline_guard()
    with sock_patch, subproc_patch:
        return ev.evaluate_roadmap_gate(scenario)


def _evaluate_non_serialization_offline(
    tracks: Any, *, stalled_track_id: str | None = None
) -> dict[str, Any]:
    sock_patch, subproc_patch = _offline_guard()
    with sock_patch, subproc_patch:
        return ev.evaluate_parallel_research_non_serialization(
            tracks, stalled_track_id=stalled_track_id
        )


def _validate_milestones_offline(milestones: Any, dependency_map: Any) -> dict[str, Any]:
    sock_patch, subproc_patch = _offline_guard()
    with sock_patch, subproc_patch:
        return ev.validate_milestone_sequence_and_dependencies(milestones, dependency_map)


def _validate_cadence_offline(cadence_entries: Any) -> dict[str, Any]:
    sock_patch, subproc_patch = _offline_guard()
    with sock_patch, subproc_patch:
        return ev.validate_review_cadence(cadence_entries)


def _validate_receipt_offline(receipt: Any, *, root: Path = ROOT) -> dict[str, Any]:
    sock_patch, subproc_patch = _offline_guard()
    with sock_patch, subproc_patch:
        return ev.validate_roadmap_receipt(receipt, root=root)


def _parse_markdown_section(doc_text: str, heading: str) -> str:
    pattern = re.compile(
        rf"^{re.escape(heading)}\s*$\n(.*?)(?=^###?\s|\Z)",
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


def compare_roadmap_with_receipt(
    runbook_text: str, receipt: dict[str, Any], *, root: Path = ROOT
) -> list[str]:
    """Independently compare docs/release/roadmap.md against receipt.json."""
    mismatches: list[str] = []

    def _check_field(pattern: str, expected: Any, label: str) -> None:
        match = re.search(pattern, runbook_text)
        if match is None or match.group(1) != expected:
            mismatches.append(label)

    # 1. Header metadata & overall decision.
    _check_field(r"\*\*Decision ID:\*\*\s*`([^`]+)`", receipt.get("decision_id"), "decision_id_mismatch")
    _check_field(
        r"\*\*Overall decision:\*\*\s*`([^`]+)`",
        receipt.get("overall_decision"),
        "overall_decision_mismatch",
    )
    _check_field(r"\*\*Owner:\*\*\s*`([^`]+)`", receipt.get("owner"), "owner_mismatch")

    # 2. Policy & boundary flags.
    for flag_name, expected_val in (
        ("operational_approval_granted", False),
        ("implicit_approval_allowed", False),
        ("speculative_dates_announced", False),
        ("workload_execution_promised", False),
        ("passive_discovery_only", True),
        ("compute_opt_in_required", True),
    ):
        expected_str = "true" if expected_val else "false"
        if receipt.get(flag_name) is not expected_val:
            mismatches.append(f"receipt_flag_mismatch:{flag_name}")
        if f"{flag_name}: {expected_str}" not in runbook_text:
            mismatches.append(f"runbook_flag_missing:{flag_name}")

    # 3. Section 1 disposition vocabulary & distinction rules.
    sec1 = _parse_markdown_section(
        runbook_text, "### 1. Evidence Format & Mutually Exclusive Disposition States"
    )
    disp_rows = _parse_markdown_table(sec1, "| Disposition | Meaning | Roadmap & Gate Effect |")
    doc_dispositions = {_strip_ticks(row[0]) for row in disp_rows}
    if doc_dispositions != set(ev.VALID_DISPOSITIONS):
        mismatches.append("disposition_vocabulary_mismatch")
    if "An `observed_pass` is never inferred from `not_run`, `not_supported`, or absent evidence" not in sec1:
        mismatches.append("missing_not_run_not_supported_distinction")
    if "UNKNOWN_DISPOSITION_REJECTED" not in sec1:
        mismatches.append("missing_unknown_disposition_rule")

    # 4. Section 2 version, commit SHA, pinned input digests & evaluator hash.
    sec2 = _parse_markdown_section(runbook_text, "### 2. Version & Pinned Input Digests")
    ver_match = re.search(r"\*\*Product version \(`version`\):\*\*\s*`([^`]+)`", sec2)
    if ver_match is None or ver_match.group(1) != receipt.get("version"):
        mismatches.append("version_mismatch")

    sha_match = re.search(r"\*\*Pinned source commit SHA:\*\*\s*`([^`]+)`", sec2)
    expected_sha = (receipt.get("source") or {}).get("commit_sha")
    if sha_match is None or sha_match.group(1) != expected_sha:
        mismatches.append("source_commit_sha_mismatch")

    input_rows = _parse_markdown_table(sec2, "| Pinned input path | SHA-256 digest |")
    doc_inputs = {_strip_ticks(p): _strip_ticks(d) for p, d in input_rows}
    if doc_inputs != (receipt.get("input_digests") or {}):
        mismatches.append("input_digests_table_mismatch")

    eval_hash_match = re.search(
        rf"`{re.escape(ev.EVALUATOR_REL_PATH)}`:\s*`([^`]+)`",
        sec2,
    )
    expected_eval_hash = (receipt.get("artifact_hashes") or {}).get(ev.EVALUATOR_REL_PATH)
    if eval_hash_match is None or eval_hash_match.group(1) != expected_eval_hash:
        mismatches.append("evaluator_hash_mismatch")

    # 5. Section 4 milestone dependency map, expected evidence & owner decisions.
    sec4 = _parse_markdown_section(
        runbook_text, "### 4. Dependency Map, Expected Evidence & Owner Decisions"
    )
    ms_rows = _parse_markdown_table(
        sec4, "| Milestone | Dependencies | Expected Evidence | Owner | Owner Decision | Synthetic Disposition |"
    )
    doc_milestones: dict[str, dict[str, Any]] = {}
    for mid, deps_cell, _evidence, owner, owner_decision, disp in ms_rows:
        clean_id = _strip_ticks(mid)
        raw_deps = _strip_ticks(deps_cell)
        deps = [] if raw_deps == "none" else [_strip_ticks(d) for d in raw_deps.split(",")]
        doc_milestones[clean_id] = {
            "depends_on": deps,
            "owner": _strip_ticks(owner),
            "owner_decision": _strip_ticks(owner_decision),
            "acceptance_disposition": _strip_ticks(disp),
        }

    receipt_milestones = {
        m["milestone_id"]: m for m in (receipt.get("milestones") or []) if isinstance(m, dict)
    }
    if set(doc_milestones) != set(receipt_milestones):
        mismatches.append("milestone_id_set_mismatch")
    else:
        dep_map = receipt.get("dependency_map") or {}
        for mid, rm in receipt_milestones.items():
            dm = doc_milestones[mid]
            if dm["depends_on"] != (rm.get("depends_on") or []) or dm["depends_on"] != (dep_map.get(mid) or []):
                mismatches.append(f"milestone_dependencies_mismatch:{mid}")
            if dm["owner"] != rm.get("owner"):
                mismatches.append(f"milestone_owner_mismatch:{mid}")
            if dm["owner_decision"] != rm.get("owner_decision"):
                mismatches.append(f"milestone_owner_decision_mismatch:{mid}")
            if dm["acceptance_disposition"] != rm.get("acceptance_disposition"):
                mismatches.append(f"milestone_disposition_mismatch:{mid}")

    # 6. Section 5 review cadence & non-serialization rule.
    sec5 = _parse_markdown_section(
        runbook_text, "### 5. Parallel Research Non-Serialization & Evidence-Driven Review Cadence"
    )
    cad_rows = _parse_markdown_table(
        sec5, "| Cadence ID | Trigger | Expected Evidence | Owner | Decision Rule |"
    )
    doc_cadence = {
        _strip_ticks(cid): (_strip_ticks(trigger), _strip_ticks(owner))
        for cid, trigger, _ev_col, owner, _rule in cad_rows
    }
    receipt_cadence = {
        c["cadence_id"]: (c.get("trigger"), c.get("owner"))
        for c in (receipt.get("review_cadence") or [])
        if isinstance(c, dict)
    }
    if doc_cadence != receipt_cadence:
        mismatches.append("review_cadence_mismatch")

    # 7. Section 6 recorded synthetic control outcomes & non-covered cases.
    sec6 = _parse_markdown_section(
        runbook_text, "### 6. Recorded Synthetic Control Outcomes & Explicit Non-Covered Cases"
    )
    outcome_rows = _parse_markdown_table(
        sec6, "| Control ID | Kind | Expected | Actual | Decision / Classification |"
    )
    doc_checks: dict[str, tuple[str, str, str, str]] = {}
    for cid, kind, expected, actual, decision_col in outcome_rows:
        doc_checks[_strip_ticks(cid)] = (
            _strip_ticks(kind),
            _strip_ticks(expected),
            _strip_ticks(actual),
            decision_col.strip(),
        )

    receipt_checks = {
        c["id"]: c for c in (receipt.get("checks") or []) if isinstance(c, dict)
    }
    receipt_non_covered = receipt.get("non_covered_cases") or {}

    if set(doc_checks) != set(receipt_checks):
        mismatches.append("checks_id_set_mismatch")
    else:
        for cid, chk in receipt_checks.items():
            d_kind, d_exp, d_act, d_dec = doc_checks[cid]
            if (d_kind, d_exp, d_act) != (
                chk.get("kind"),
                chk.get("expected_disposition"),
                chk.get("actual_disposition"),
            ):
                mismatches.append(f"check_row_mismatch:{cid}")
            obs_decision = chk.get("observed_decision")
            if obs_decision and f"`{obs_decision}`" not in d_dec:
                mismatches.append(f"check_decision_mismatch:{cid}")
            if d_act in ("not_run", "not_supported"):
                nc_entry = receipt_non_covered.get(cid)
                if not isinstance(nc_entry, dict) or nc_entry.get("disposition") != d_act:
                    mismatches.append(f"non_covered_case_mismatch_in_receipt:{cid}")

    for nc_id in receipt_non_covered:
        if nc_id not in doc_checks:
            mismatches.append(f"non_covered_case_missing_in_doc:{nc_id}")

    # 8. Relative links must resolve inside root.
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", runbook_text):
        target = match.group(1).strip()
        if target.startswith(("http://", "https://")):
            continue
        resolved = (DOC_PATH.parent / target.split("#", 1)[0]).resolve()
        if not resolved.exists() or not str(resolved).startswith(str(root)):
            mismatches.append(f"broken_relative_link:{target}")

    return mismatches


# --- 1. ST01 deliverables, evidence format & disposition distinction --------


def test_st01_deliverables_and_disposition_distinction_documented() -> None:
    assert DOC_PATH.is_file(), DOC_PATH
    assert RECEIPT_PATH.is_file(), RECEIPT_PATH
    assert EVALUATOR_PATH.is_file(), EVALUATOR_PATH
    assert PARENT_TEST_PATH.is_file(), PARENT_TEST_PATH
    assert not (ROOT / "db").exists()

    assert RECEIPT["work_item"] == "UAD-E20-WP19-T01"
    assert RECEIPT["parent"] == "UAD-E20-WP19"
    assert "UAD-E20-WP19-T01-ST01" in RECEIPT["subtasks"]
    assert RECEIPT["runbook_ref"] == "docs/release/roadmap.md"
    assert RECEIPT["environment"] == "local_lab_synthetic"
    assert "#1531" in RUNBOOK
    assert "RELEASE_MANAGER" in RUNBOOK

    sec1 = _parse_markdown_section(
        RUNBOOK, "### 1. Evidence Format & Mutually Exclusive Disposition States"
    )
    for disposition in ("observed_pass", "expected_fail_blocked", "not_run", "not_supported"):
        assert f"`{disposition}`" in sec1
    assert "An `observed_pass` is never inferred from `not_run`, `not_supported`, or absent evidence" in sec1
    assert "UNKNOWN_DISPOSITION_REJECTED" in sec1

    sec3 = _parse_markdown_section(RUNBOOK, "### 3. Architectural & Privacy Boundaries")
    for schema in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema in sec3
    assert "[REDACTED-SYNTHETIC]" in sec3
    assert "unverified_fields" in sec3
    assert "passive_discovery_only: true" in sec3
    assert "compute_opt_in_default: false" in sec3
    assert "workload_execution_promised: false" in sec3


# --- 2. Independent runbook vs receipt comparison & drift controls ----------


def test_independent_roadmap_and_receipt_match_with_verified_digests() -> None:
    mismatches = compare_roadmap_with_receipt(RUNBOOK, RECEIPT, root=ROOT)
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
            lambda r: r.__setitem__("decision_id", "e20-wp19-synthetic-tampered-999"),
            "decision_id_mismatch",
        ),
        (
            "overall_decision_drift",
            lambda r: r.__setitem__("overall_decision", "operational_approval_granted"),
            "overall_decision_mismatch",
        ),
        (
            "owner_drift",
            lambda r: r.__setitem__("owner", "UNRELATED_ROLE"),
            "owner_mismatch",
        ),
        (
            "operational_approval_drift",
            lambda r: r.__setitem__("operational_approval_granted", True),
            "receipt_flag_mismatch:operational_approval_granted",
        ),
        (
            "speculative_date_drift",
            lambda r: r.__setitem__("speculative_dates_announced", True),
            "receipt_flag_mismatch:speculative_dates_announced",
        ),
        (
            "workload_execution_drift",
            lambda r: r.__setitem__("workload_execution_promised", True),
            "receipt_flag_mismatch:workload_execution_promised",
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
                "docs/architecture/three-collections.md", "sha256:" + "a" * 64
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
            "milestone_disposition_drift",
            lambda r: r["milestones"][4].__setitem__("acceptance_disposition", "observed_pass"),
            "milestone_disposition_mismatch:M4",
        ),
        (
            "milestone_dependency_drift",
            lambda r: r["milestones"][2].__setitem__("depends_on", ["M0"]),
            "milestone_dependencies_mismatch:M2",
        ),
        (
            "check_disposition_drift",
            lambda r: r["checks"][8].__setitem__("actual_disposition", "observed_pass"),
            "check_row_mismatch:noncov-live-m4-mdm-hardware-lab",
        ),
        (
            "non_covered_case_dropped",
            lambda r: r["non_covered_cases"].pop("noncov-speculative-dates-and-workload-promises"),
            "non_covered_case_mismatch_in_receipt:noncov-speculative-dates-and-workload-promises",
        ),
    ],
)
def test_independent_comparison_detects_runbook_vs_receipt_drift(
    mutation_label: str, mutator: Any, expected_mismatch: str
) -> None:
    drifted = copy.deepcopy(RECEIPT)
    mutator(drifted)
    mismatches = compare_roadmap_with_receipt(RUNBOOK, drifted, root=ROOT)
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
        outcome = _evaluate_gate_offline(copy.deepcopy(check["input_scenario"]))
        assert outcome["disposition_class"] == check["actual_disposition"]
        assert outcome["decision"] == check["observed_decision"]
        assert outcome["decision"] == check["expected_decision"]
        assert outcome["operational_approval_granted"] is False
        if kind == "positive":
            assert check["actual_disposition"] == "observed_pass"
        else:
            assert check["actual_disposition"] == "expected_fail_blocked"
    elif kind == "non_serialization":
        ns_outcome = _evaluate_non_serialization_offline(
            copy.deepcopy(RECEIPT["parallel_research_tracks"]),
            stalled_track_id=check["stalled_track_id"],
        )
        assert ns_outcome["valid"] is True
        assert ns_outcome["artificially_serialized"] is False
        assert ns_outcome["disposition_class"] == "observed_pass"
        assert ns_outcome["decision"] == check["observed_decision"]
        assert ns_outcome["operational_approval_granted"] is False
        assert check["stalled_track_id"] in ns_outcome["stalled_tracks"]
        assert set(ns_outcome["independent_tracks_unblocked"]) == {
            "track-android-research",
            "track-snmp-network-research",
            "track-dashboard-mock-contract",
        }
    elif kind in ("deferred", "out_of_scope"):
        expected_disp = "not_run" if kind == "deferred" else "not_supported"
        assert check["actual_disposition"] == expected_disp
        nc_entry = RECEIPT["non_covered_cases"][check["id"]]
        assert nc_entry["disposition"] == expected_disp
        assert nc_entry["owner"] in ev.ALLOWED_OWNERS
        assert nc_entry["reason"].strip()
    else:
        pytest.fail(f"Unexpected check kind: {kind!r}")


# --- 4. Milestones, review cadence, non-serialization & boundary invariants -


def test_milestones_review_cadence_and_three_collections_boundaries() -> None:
    ms_res = _validate_milestones_offline(
        copy.deepcopy(RECEIPT["milestones"]),
        copy.deepcopy(RECEIPT["dependency_map"]),
    )
    assert ms_res["valid"] is True, ms_res["violations"]

    for ms in RECEIPT["milestones"]:
        assert ms["speculative_dates_announced"] is False
        assert ms["promised_calendar_date"] is None
        assert ms["workload_execution_promised"] is False
        assert ms["operational_approval_granted"] is False

    cad_res = _validate_cadence_offline(copy.deepcopy(RECEIPT["review_cadence"]))
    assert cad_res["valid"] is True, cad_res["violations"]
    for cad in RECEIPT["review_cadence"]:
        assert cad["speculative_dates_announced"] is False
        assert cad["workload_execution_promised"] is False
        assert cad["grants_operational_approval"] is False

    boundary = RECEIPT["collections_boundary"]
    assert tuple(boundary["separated_schemas"]) == (
        "user_data",
        "hardware_catalog",
        "software_catalog",
    )
    assert boundary["unit_records_confined_to"] == "user_data"
    assert boundary["preserve_source_payload_lineage"] is True
    assert boundary["explicit_unverified_fields"] is True
    assert boundary["passive_discovery_only"] is True
    assert boundary["compute_opt_in_default"] is False


# --- 5. Unknown, rejected, not_run/not_supported coercion & fail-closed -----


@pytest.mark.parametrize(
    ("scenario", "expected_decision"),
    [
        (None, "block_invalid_scenario"),
        (
            {
                "environment": "production_live",
                "targets_live_user_or_device": False,
                "operational_approval_granted": False,
                "implicit_approval_allowed": False,
                "speculative_dates_announced": False,
                "workload_execution_promised": False,
                "artificially_serialized": False,
                "blocked_by_unrelated_stalled_platform": False,
                "prerequisite_milestones_accepted": True,
                "passive_before_fleet_respected": True,
                "fleet_before_unification_respected": True,
                "target_collection": "user_data",
                "compute_opt_in": False,
                "passive_discovery_only": True,
                "lineage_preserved": True,
                "unverified_fields_explicit": True,
                "claimed_disposition": "observed_pass",
                "milestone_id": "M1",
                "owner": "RELEASE_MANAGER",
            },
            "block_unauthorized_approval_or_live_target",
        ),
        (
            {
                **RECEIPT["checks"][0]["input_scenario"],
                "claimed_disposition": "assumed_pass_unknown",
            },
            "block_unknown_or_unrecognized_claim",
        ),
        (
            {
                **RECEIPT["checks"][0]["input_scenario"],
                "milestone_id": "M99-UNKNOWN",
            },
            "block_unknown_or_unrecognized_claim",
        ),
        (
            {
                **RECEIPT["checks"][0]["input_scenario"],
                "owner": "UNASSIGNED",
            },
            "block_unknown_or_unrecognized_claim",
        ),
        (
            {
                **RECEIPT["checks"][0]["input_scenario"],
                "target_collection": "software_catalog",
            },
            "block_architectural_boundary_violation",
        ),
        (
            {
                **RECEIPT["checks"][0]["input_scenario"],
                "compute_opt_in": True,
            },
            "block_architectural_boundary_violation",
        ),
    ],
)
def test_unknown_rejected_and_boundary_scenarios_fail_closed(
    scenario: Any, expected_decision: str
) -> None:
    res = _evaluate_gate_offline(copy.deepcopy(scenario))
    assert res["decision"] == expected_decision
    assert res["disposition_class"] == "expected_fail_blocked"
    assert res["operational_approval_granted"] is False


def test_receipt_coercion_unknown_disposition_and_lineage_violations_fail_closed() -> None:
    # 1) Coercing deferred (not_run) or out_of_scope (not_supported) checks to observed_pass fails closed.
    for idx, check_id in (
        (8, "noncov-live-m4-mdm-hardware-lab"),
        (9, "noncov-live-m6-backup-restore-and-6a-signoff"),
        (10, "noncov-speculative-dates-and-workload-promises"),
    ):
        coerced = copy.deepcopy(RECEIPT)
        coerced["checks"][idx]["expected_disposition"] = "observed_pass"
        coerced["checks"][idx]["actual_disposition"] = "observed_pass"
        res = _validate_receipt_offline(coerced, root=ROOT)
        assert res["valid"] is False
        assert f"invalid_non_covered_disposition:{check_id}" in res["violations"]

    # 2) Unknown disposition token fails closed with UNKNOWN_DISPOSITION_REJECTED.
    bad_disp = copy.deepcopy(RECEIPT)
    bad_disp["checks"][0]["actual_disposition"] = "unknown_token"
    res_disp = _validate_receipt_offline(bad_disp, root=ROOT)
    assert res_disp["valid"] is False
    assert (
        "UNKNOWN_DISPOSITION_REJECTED:pos-roadmap-dependency-sequence-and-cadence"
        in res_disp["violations"]
    )

    # 3) Unknown check kind fails closed.
    bad_kind = copy.deepcopy(RECEIPT)
    bad_kind["checks"][0]["kind"] = "speculative_kind"
    res_kind = _validate_receipt_offline(bad_kind, root=ROOT)
    assert res_kind["valid"] is False
    assert (
        "unknown_check_kind:pos-roadmap-dependency-sequence-and-cadence:speculative_kind"
        in res_kind["violations"]
    )

    # 4) Lineage catalog match_confidence must stay null when catalog_id is null.
    bad_match = copy.deepcopy(RECEIPT)
    bad_match["lineage"]["match_confidence"] = 0.99
    res_match = _validate_receipt_offline(bad_match, root=ROOT)
    assert res_match["valid"] is False
    assert "match_confidence_must_be_null_when_catalog_unmatched" in res_match["violations"]


def test_runbook_and_receipt_contain_synthetic_evidence_only_without_secrets() -> None:
    combined = RUNBOOK + "\n" + json.dumps(RECEIPT)
    assert not re.search(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", combined)
    assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", combined)
    assert not re.search(r"AKIA[0-9A-Z]{16}", combined)
    assert not re.search(r"xox[baprs]-[A-Za-z0-9-]{10,}", combined)
    assert not re.search(r"sk[-_]live_[A-Za-z0-9]{10,}", combined)
    assert "synthetic" in RECEIPT["version"]
    assert "synthetic" in RECEIPT["decision_id"]
    assert RECEIPT["environment"] == "local_lab_synthetic"
