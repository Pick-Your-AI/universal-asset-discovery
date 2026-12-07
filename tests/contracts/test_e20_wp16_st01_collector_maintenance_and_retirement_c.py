"""Offline stdlib-only contract tests for UAD-E20-WP16-T01-ST01 (#1525).

Independently compares the collector compatibility maintenance and retirement
checklist runbook (``docs/release/collector-compatibility.md``) against the
synthetic maintenance receipt (``tests/fixtures/release/e20-wp16/receipt.json``)
and exercises every fixture case, compatibility matrix transition, disposition
boundary (``observed_pass`` vs ``expected_fail_blocked`` vs ``not_run`` vs
``not_supported``), and negative control against the parent T01 evaluator
(``tests/contracts/e20_wp16_and_verify_collector_maintenance_and_retirement.py``).

Python 3.12+ stdlib + pytest only. 100% offline, disposable/synthetic data only.
"""
from __future__ import annotations

import copy
from datetime import datetime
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
DOC_PATH = ROOT / "docs" / "release" / "collector-compatibility.md"
RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp16" / "receipt.json"
EVALUATOR_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "e20_wp16_and_verify_collector_maintenance_and_retirement.py"
)
PARENT_TEST_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "test_e20_wp16_and_verify_collector_maintenance_and_retirement.py"
)
EVALUATOR_MODULE_NAME = "e20_wp16_and_verify_collector_maintenance_and_retirement"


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
PRIOR_MATRIX: dict[str, Any] = RECEIPT["compatibility_matrices"]["prior"]
CURRENT_MATRIX: dict[str, Any] = RECEIPT["compatibility_matrices"]["current"]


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


def _evaluate_offline(
    matrix: dict[str, Any],
    fixture: dict[str, Any],
    *,
    at: str | None = None,
) -> dict[str, Any]:
    sock_patch, subproc_patch = _offline_guard()
    with sock_patch, subproc_patch:
        return ev.evaluate_fixture_against_matrix(matrix, fixture, at=at)


def _replay_offline(
    prior_matrix: dict[str, Any],
    current_matrix: dict[str, Any],
    fixture: dict[str, Any],
) -> dict[str, Any]:
    sock_patch, subproc_patch = _offline_guard()
    with sock_patch, subproc_patch:
        return ev.replay_prior_and_current(prior_matrix, current_matrix, fixture)


def _validate_offline(receipt: dict[str, Any], *, root: Path = ROOT) -> dict[str, Any]:
    sock_patch, subproc_patch = _offline_guard()
    with sock_patch, subproc_patch:
        return ev.validate_maintenance_receipt(receipt, root=root)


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
    """Independently compare docs/release/collector-compatibility.md against receipt.json."""
    mismatches: list[str] = []

    def _check_field(pattern: str, expected: str, label: str) -> None:
        m = re.search(pattern, runbook_text)
        if m is None or m.group(1) != expected:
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
        "product_version_mismatch",
    )
    _check_field(
        r"\*\*Pinned source commit SHA:\*\*\s*`([0-9a-f]{40})`",
        str((receipt.get("source") or {}).get("commit_sha", "")),
        "source_commit_sha_mismatch",
    )

    for flag_key in (
        "operational_approval_granted",
        "implicit_approval_allowed",
        "passive_discovery_only",
        "compute_opt_in_required",
    ):
        expected_str = "true" if receipt.get(flag_key) is True else "false"
        if f"`{flag_key}: {expected_str}`" not in runbook_text:
            mismatches.append(f"control_flag_mismatch:{flag_key}")

    # Section 2: Evidence format and disposition states.
    sec2 = _parse_markdown_section(
        runbook_text, "## 2. Evidence Format & Disposition States"
    )
    disp_rows = _parse_markdown_table(sec2, "| Disposition | Meaning | Gate Effect |")
    documented_dispositions = [_strip_ticks(row[0]) for row in disp_rows]
    if set(documented_dispositions) != set(ev.VALID_DISPOSITIONS):
        mismatches.append("disposition_table_mismatch")

    # Section 3: Version, pinned input digests & evaluator hash.
    sec3 = _parse_markdown_section(
        runbook_text, "## 3. Version, Pinned Input Digests & Evaluator Hash"
    )
    matrices = receipt.get("compatibility_matrices") or {}
    prior_m = matrices.get("prior") or {}
    current_m = matrices.get("current") or {}
    if f"`{prior_m.get('matrix_version')}`" not in sec3:
        mismatches.append("prior_matrix_version_mismatch")
    if f"`{current_m.get('matrix_version')}`" not in sec3:
        mismatches.append("current_matrix_version_mismatch")
    if str(prior_m.get("evaluated_at", "")) not in sec3:
        mismatches.append("prior_evaluated_at_mismatch")
    if str(current_m.get("evaluated_at", "")) not in sec3:
        mismatches.append("current_evaluated_at_mismatch")

    digest_rows = _parse_markdown_table(sec3, "| Pinned input path | SHA-256 digest |")
    doc_digests = {_strip_ticks(p): _strip_ticks(d) for p, d in digest_rows}
    if doc_digests != (receipt.get("input_digests") or {}):
        mismatches.append("input_digests_table_mismatch")

    eval_hash = (receipt.get("artifact_hashes") or {}).get(ev.EVALUATOR_REL_PATH, "")
    if not eval_hash or f"`{ev.EVALUATOR_REL_PATH}`: `{eval_hash}`" not in sec3:
        mismatches.append("evaluator_hash_mismatch")

    # Section 4: Source/Version/Platform Compatibility Matrix & Changed Source Contracts.
    sec4 = _parse_markdown_section(
        runbook_text,
        "## 4. Source / Version / Platform Compatibility Matrix & Changed Source Contracts",
    )
    contract_rows = _parse_markdown_table(
        sec4, "| Adapter (`adapter_id`) | Prior -> Current Contract |"
    )
    doc_contracts = {
        _strip_ticks(row[0]): {
            "versions": row[1],
            "platforms": row[2],
            "evidence": _strip_ticks(row[3]),
            "permissions": row[4],
            "retirement": row[5],
            "owner": _strip_ticks(row[6]),
        }
        for row in contract_rows
    }
    receipt_contracts = {
        c["adapter_id"]: c for c in (receipt.get("changed_source_contracts") or [])
    }
    if set(doc_contracts) != set(receipt_contracts):
        mismatches.append("changed_source_contracts_set_mismatch")
    else:
        for aid, contract in receipt_contracts.items():
            row = doc_contracts[aid]
            if row["owner"] != contract.get("owner"):
                mismatches.append(f"contract_owner_mismatch:{aid}")
            ver_pair = (
                f"`{contract.get('prior_contract_version')}` -> "
                f"`{contract.get('current_contract_version')}`"
            )
            if ver_pair not in row["versions"]:
                mismatches.append(f"contract_version_mismatch:{aid}")
            fx_paths = [fx["path"] for fx in contract.get("independent_fixture_evidence") or []]
            if not fx_paths or row["evidence"] not in fx_paths:
                mismatches.append(f"contract_fixture_evidence_mismatch:{aid}")
            mig = (contract.get("retirement_and_migration_path") or {}).get(
                "migration_target", ""
            )
            if not mig or mig not in row["retirement"]:
                mismatches.append(f"contract_migration_target_mismatch:{aid}")

    # Section 5: Collector Maintenance & Retirement Checklist.
    sec5 = _parse_markdown_section(
        runbook_text, "## 5. Collector Maintenance & Retirement Checklist"
    )
    chk_rows = _parse_markdown_table(
        sec5, "| Checklist ID | Requirement | Owner | Expected -> Actual Disposition |"
    )
    doc_checklist = {
        _strip_ticks(cid): (_strip_ticks(owner), disp)
        for cid, _, owner, disp in chk_rows
    }
    receipt_checklist = {item["id"]: item for item in (receipt.get("checklist") or [])}
    if set(doc_checklist) != set(receipt_checklist):
        mismatches.append("checklist_ids_mismatch")
    else:
        for cid, item in receipt_checklist.items():
            d_owner, d_disp = doc_checklist[cid]
            expected_disp = (
                f"`{item['expected_disposition']}` -> `{item['actual_disposition']}`"
            )
            if d_owner != item["owner"] or d_disp != expected_disp:
                mismatches.append(f"checklist_row_mismatch:{cid}")

    # Section 6: Replay matrix & synthetic control outcomes.
    sec6 = _parse_markdown_section(
        runbook_text,
        "## 6. Prior vs Current Matrix Replay & Synthetic Control Outcomes",
    )
    replay_rows = _parse_markdown_table(
        sec6, "| Replay ID | Kind | Adapter / Version / Platform |"
    )
    doc_replays = {
        _strip_ticks(rid): (
            _strip_ticks(kind),
            target,
            prior_cell,
            current_cell,
        )
        for rid, kind, target, prior_cell, current_cell in replay_rows
    }
    receipt_replays = {fx["id"]: fx for fx in (receipt.get("replay_fixtures") or [])}
    if set(doc_replays) != set(receipt_replays):
        mismatches.append("replay_ids_mismatch")
    else:
        for rid, fx in receipt_replays.items():
            d_kind, d_target, d_prior, d_current = doc_replays[rid]
            if d_kind != fx["kind"]:
                mismatches.append(f"replay_kind_mismatch:{rid}")
            target_detail = (
                fx["api_surface"] if fx["kind"] == "retired_api" else fx["platform"]
            )
            if (
                fx["adapter_id"] not in d_target
                or fx["collector_version"] not in d_target
                or target_detail not in d_target
            ):
                mismatches.append(f"replay_target_mismatch:{rid}")
            p_out = fx["prior_outcome"]
            c_out = fx["current_outcome"]
            if (
                p_out["disposition"] not in d_prior
                or p_out["classification"] not in d_prior
            ):
                mismatches.append(f"replay_prior_outcome_mismatch:{rid}")
            if (
                c_out["disposition"] not in d_current
                or c_out["classification"] not in d_current
            ):
                mismatches.append(f"replay_current_outcome_mismatch:{rid}")

    ctrl_rows = _parse_markdown_table(
        sec6, "| Control ID | Kind | Expected -> Actual Disposition |"
    )
    doc_ctrls = {
        _strip_ticks(cid): (_strip_ticks(kind), disp, outcome, _strip_ticks(owner))
        for cid, kind, disp, outcome, owner in ctrl_rows
    }
    receipt_ctrls = {ctrl["id"]: ctrl for ctrl in (receipt.get("controls") or [])}
    if set(doc_ctrls) != set(receipt_ctrls):
        mismatches.append("control_ids_mismatch")
    else:
        for cid, ctrl in receipt_ctrls.items():
            d_kind, d_disp, d_outcome, d_owner = doc_ctrls[cid]
            expected_disp = (
                f"`{ctrl['expected_disposition']}` -> `{ctrl['actual_disposition']}`"
            )
            if d_kind != ctrl["kind"] or d_disp != expected_disp or d_owner != ctrl["owner"]:
                mismatches.append(f"control_row_mismatch:{cid}")
            exp_cls = ctrl.get("expected_classification")
            if exp_cls and exp_cls not in d_outcome:
                mismatches.append(f"control_classification_mismatch:{cid}")

    # Section 7: Non-covered cases.
    sec7 = _parse_markdown_section(
        runbook_text, "## 7. Explicit Non-Covered Cases (`non_covered_cases`)"
    )
    for ncc_id, ncc_entry in (receipt.get("non_covered_cases") or {}).items():
        disp = ncc_entry.get("disposition", "")
        if f"`{ncc_id}` (`{disp}`)" not in sec7:
            mismatches.append(f"non_covered_case_mismatch:{ncc_id}")

    # Verify all local relative markdown links resolve inside ROOT.
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", runbook_text):
        target = match.group(1).strip()
        if target.startswith(("http://", "https://")):
            continue
        resolved = (DOC_PATH.parent / target.split("#", 1)[0]).resolve()
        if not resolved.exists() or not str(resolved).startswith(str(root)):
            mismatches.append(f"broken_relative_link:{target}")

    return mismatches


# --- 1. Deliverables, ST01 metadata, & disposition format --------------------


def test_st01_deliverables_exist_and_distinguish_disposition_states() -> None:
    assert DOC_PATH.is_file(), DOC_PATH
    assert RECEIPT_PATH.is_file(), RECEIPT_PATH
    assert EVALUATOR_PATH.is_file(), EVALUATOR_PATH
    assert PARENT_TEST_PATH.is_file(), PARENT_TEST_PATH
    assert not (ROOT / "db").exists()

    assert RECEIPT["work_item"] == "UAD-E20-WP16-T01"
    assert "UAD-E20-WP16-T01-ST01" in RECEIPT["subtasks"]
    assert "#1525" in RUNBOOK and "ST01" in RUNBOOK
    assert RECEIPT["environment"] in ev.DISPOSABLE_ENVIRONMENTS
    assert RECEIPT["evidence_kind"] == "synthetic_disposable_only"
    assert RECEIPT["operational_approval_granted"] is False
    assert RECEIPT["implicit_approval_allowed"] is False
    assert RECEIPT["passive_discovery_only"] is True
    assert RECEIPT["compute_opt_in_required"] is True

    sec2 = _parse_markdown_section(RUNBOOK, "## 2. Evidence Format & Disposition States")
    assert "`observed_pass` is never inferred from `not_run` or `not_supported`" in sec2
    assert "UNKNOWN_DISPOSITION_REJECTED" in sec2
    disp_rows = _parse_markdown_table(sec2, "| Disposition | Meaning | Gate Effect |")
    assert [_strip_ticks(r[0]) for r in disp_rows] == [
        "observed_pass",
        "expected_fail_blocked",
        "not_run",
        "not_supported",
    ]


# --- 2. Independent comparison: runbook vs receipt (with drift detection) ----


def test_independent_runbook_and_receipt_comparison_passes_and_hashes_match() -> None:
    mismatches = compare_runbook_with_receipt(RUNBOOK, RECEIPT, root=ROOT)
    assert mismatches == [], mismatches

    validation = _validate_offline(copy.deepcopy(RECEIPT), root=ROOT)
    assert validation["valid"] is True, validation["violations"]
    assert validation["operational_approval_granted"] is False

    # Independently verify pinned input digests & artifact hashes against disk.
    for rel_path, expected_sha in RECEIPT["input_digests"].items():
        target = ROOT / rel_path
        assert target.is_file(), rel_path
        assert ev.sha256_of_path(target) == expected_sha, rel_path

    for artifact_path in (ev.DOC_REL_PATH, ev.EVALUATOR_REL_PATH):
        assert ev.sha256_of_path(ROOT / artifact_path) == RECEIPT["artifact_hashes"][artifact_path]

    # Every referenced owner role resolves to prompts/roles/<ROLE>.md.
    owners = (
        {RECEIPT["owner"]}
        | {c["owner"] for c in RECEIPT["changed_source_contracts"]}
        | {c["owner"] for c in RECEIPT["checklist"]}
        | {c["owner"] for c in RECEIPT["controls"]}
        | {v["owner"] for v in RECEIPT["non_covered_cases"].values()}
    )
    for role in sorted(owners):
        assert (ROOT / "prompts" / "roles" / f"{role}.md").is_file(), role


@pytest.mark.parametrize(
    ("drift_label", "mutator", "expected_mismatch"),
    [
        (
            "overall_decision_drift",
            lambda r: r.__setitem__("overall_decision", "operational_approval_granted"),
            "overall_decision_mismatch",
        ),
        (
            "operational_approval_drift",
            lambda r: r.__setitem__("operational_approval_granted", True),
            "control_flag_mismatch:operational_approval_granted",
        ),
        (
            "input_digest_drift",
            lambda r: r["input_digests"].__setitem__(
                "schemas/observations/v1.json", "sha256:" + ("0" * 64)
            ),
            "input_digests_table_mismatch",
        ),
        (
            "changed_contract_migration_drift",
            lambda r: r["changed_source_contracts"][0]["retirement_and_migration_path"].__setitem__(
                "migration_target", "unverified_v0"
            ),
            "contract_migration_target_mismatch:boinc",
        ),
        (
            "checklist_disposition_drift",
            lambda r: r["checklist"][0].__setitem__("actual_disposition", "not_run"),
            "checklist_row_mismatch:CHK-COMPAT-01-CONTRACT-EVIDENCE",
        ),
        (
            "replay_outcome_drift",
            lambda r: r["replay_fixtures"][0]["current_outcome"].__setitem__(
                "classification", "refuse_unknown"
            ),
            "replay_current_outcome_mismatch:RPL-ADDITIVE-BOINC-GPU-BRANCH",
        ),
        (
            "control_disposition_drift",
            lambda r: r["controls"][3].__setitem__("actual_disposition", "observed_pass"),
            "control_row_mismatch:neg-retired-api-fah-v7-blocked",
        ),
        (
            "non_covered_disposition_drift",
            lambda r: r["non_covered_cases"]["live-daemon-and-mdm-hardware-run"].__setitem__(
                "disposition", "observed_pass"
            ),
            "non_covered_case_mismatch:live-daemon-and-mdm-hardware-run",
        ),
    ],
)
def test_independent_comparison_detects_runbook_vs_receipt_drift(
    drift_label: str, mutator: Any, expected_mismatch: str
) -> None:
    drifted = copy.deepcopy(RECEIPT)
    mutator(drifted)
    mismatches = compare_runbook_with_receipt(RUNBOOK, drifted, root=ROOT)
    assert expected_mismatch in mismatches, f"{drift_label}: got {mismatches}"


# --- 3. Changed source contracts & compatibility matrices (all 7 adapters) --


@pytest.mark.parametrize(
    "contract",
    RECEIPT["changed_source_contracts"],
    ids=lambda c: c["adapter_id"],
)
def test_changed_source_contract_completeness_and_matrix_consistency(
    contract: dict[str, Any],
) -> None:
    aid = contract["adapter_id"]
    assert aid in ev.ONBOARDED_ADAPTERS
    assert contract["prior_contract_version"] == "1.0.0"
    assert contract["current_contract_version"] == "1.1.0"

    # Independent fixture evidence exists and matches recorded SHA-256.
    fixtures = contract["independent_fixture_evidence"]
    assert fixtures
    for fx in fixtures:
        fx_path = ROOT / fx["path"]
        assert fx_path.is_file(), fx["path"]
        assert fx["kind"] == "synthetic_offline_fixture"
        assert ev.sha256_of_path(fx_path) == fx["sha256"]

    # Least-privilege read-only permissions & user_data isolation.
    perms = contract["permission_requirements"]
    assert perms["read_only_only"] is True
    assert perms["collection_scope"] == "user_data"
    assert perms["required_scope"].strip()
    assert perms["forbidden_actions"]

    # Retirement & migration path targets an active API in the current matrix.
    ret = contract["retirement_and_migration_path"]
    datetime.fromisoformat(ret["retired_at"])
    assert ret["retired_apis"]
    assert ret["rollback_rule"].strip()
    assert ret["provenance_preservation_rule"].strip()

    prior_spec = PRIOR_MATRIX["adapters"][aid]
    current_spec = CURRENT_MATRIX["adapters"][aid]
    assert ret["migration_target"] in current_spec["active_apis"]
    assert set(current_spec["supported_platforms"]).isdisjoint(
        set(current_spec["unsupported_platforms"])
    )
    assert prior_spec["additive_fields"] == []
    assert len(current_spec["additive_fields"]) == 1
    assert current_spec["additive_fields"][0] in contract["change_summary"]
    for retired_api in ret["retired_apis"]:
        assert retired_api in current_spec["retired_apis"]


# --- 4. All replay fixtures & controls exercised offline via T01 evaluator ----


@pytest.mark.parametrize(
    "replay_fx",
    RECEIPT["replay_fixtures"],
    ids=lambda fx: fx["id"],
)
def test_every_replay_fixture_matches_prior_and_current_outcomes(
    replay_fx: dict[str, Any],
) -> None:
    replayed = _replay_offline(PRIOR_MATRIX, CURRENT_MATRIX, replay_fx)
    assert replayed["operational_approval_granted"] is False

    for phase, outcome_key in (("prior", "prior_outcome"), ("current", "current_outcome")):
        observed = replayed[phase]
        recorded = replay_fx[outcome_key]
        assert observed["disposition"] == recorded["disposition"]
        assert observed["classification"] == recorded["classification"]
        assert observed["state"] == recorded["state"]
        assert observed["unknown_fields"] == recorded["unknown_fields"]
        assert observed["operational_approval_granted"] is False
        assert observed["passive_discovery_only"] is True
        assert observed["compute_opt_in"] is False
        assert observed["absent_means_unknown"] is True


@pytest.mark.parametrize(
    "ctrl",
    RECEIPT["controls"],
    ids=lambda c: c["id"],
)
def test_every_receipt_control_matches_t01_evaluator_and_non_covered_rules(
    ctrl: dict[str, Any],
) -> None:
    assert ctrl["expected_disposition"] in ev.VALID_DISPOSITIONS
    assert ctrl["actual_disposition"] in ev.VALID_DISPOSITIONS
    assert ctrl["expected_disposition"] == ctrl["actual_disposition"]
    assert ctrl["operational_approval_granted"] is False

    if "fixture" in ctrl:
        mat = PRIOR_MATRIX if ctrl.get("matrix_target") == "prior" else CURRENT_MATRIX
        res = _evaluate_offline(mat, ctrl["fixture"])
        assert res["disposition"] == ctrl["actual_disposition"]
        assert res["classification"] == ctrl["expected_classification"]
        assert res["operational_approval_granted"] is False
        assert res["passive_discovery_only"] is True
        assert res["compute_opt_in"] is False

    if ctrl["actual_disposition"] in ("not_run", "not_supported"):
        assert ctrl["id"] in RECEIPT["non_covered_cases"]
        ncc = RECEIPT["non_covered_cases"][ctrl["id"]]
        assert ncc["disposition"] == ctrl["actual_disposition"]
        assert ncc["owner"] == ctrl["owner"]
        ops_res = ev.evaluate_operational_approval(copy.deepcopy(RECEIPT), root=ROOT)
        assert ops_res["approved"] is False
        assert f"incomplete_for_ops:{ctrl['id']}" in ops_res["reasons"]


# --- 5. Unknown/rejected controls, absence=unknown, & architectural bounds --


@pytest.mark.parametrize("bad_disposition", ["unknown", "pass", "skipped", ""])
def test_unknown_or_invalid_disposition_rejected_fail_closed(bad_disposition: str) -> None:
    bad_ctrl = copy.deepcopy(RECEIPT)
    bad_ctrl["controls"][0]["actual_disposition"] = bad_disposition
    res_ctrl = _validate_offline(bad_ctrl, root=ROOT)
    assert res_ctrl["valid"] is False
    assert f"UNKNOWN_DISPOSITION_REJECTED:{bad_ctrl['controls'][0]['id']}" in res_ctrl["violations"]

    bad_chk = copy.deepcopy(RECEIPT)
    bad_chk["checklist"][0]["actual_disposition"] = bad_disposition
    res_chk = _validate_offline(bad_chk, root=ROOT)
    assert res_chk["valid"] is False
    assert (
        f"UNKNOWN_DISPOSITION_REJECTED:checklist:{bad_chk['checklist'][0]['id']}"
        in res_chk["violations"]
    )


def test_not_run_and_not_supported_never_coerced_to_observed_pass() -> None:
    for kind in ("deferred", "out_of_scope"):
        tampered = copy.deepcopy(RECEIPT)
        target = next(c for c in tampered["controls"] if c["kind"] == kind)
        target["expected_disposition"] = "observed_pass"
        target["actual_disposition"] = "observed_pass"
        # Even if both expected and actual are coerced to observed_pass,
        # receipt-level non_covered_cases and operational approval remain strict.
        ops_res = ev.evaluate_operational_approval(tampered, root=ROOT)
        assert ops_res["approved"] is False

        mismatch = copy.deepcopy(RECEIPT)
        target_m = next(c for c in mismatch["controls"] if c["kind"] == kind)
        target_m["actual_disposition"] = "observed_pass"
        res_m = _validate_offline(mismatch, root=ROOT)
        assert res_m["valid"] is False
        assert any(v.startswith(f"disposition_mismatch:{target_m['id']}") for v in res_m["violations"])


def test_version_window_sunset_and_future_introduced_at_fail_closed() -> None:
    base_boinc = {
        "adapter_id": "boinc",
        "collector_version": "1.1.0",
        "platform": "linux-x86_64",
        "api_surface": "gui_rpc_v8_readonly",
        "environment": "local_lab_synthetic",
        "target_collection": "user_data",
        "permission_granted": True,
        "payload_fields": [
            "source_id",
            "source_record_id",
            "device_id",
            "observed_at",
            "collector_version",
            "schema_version",
        ],
    }

    # Before introduced_at (2026-05-01) -> version_not_yet_active = unknown.
    pre_intro = _evaluate_offline(
        CURRENT_MATRIX, base_boinc, at="2026-04-01T00:00:00+00:00"
    )
    assert pre_intro["compatible"] is False
    assert pre_intro["state"] == "unknown"
    assert pre_intro["classification"] == "refuse_unknown"
    assert pre_intro["disposition"] == "expected_fail_blocked"

    # BOINC 1.0.0 past retired_at (2027-06-01) in current matrix -> refuse_retired.
    v100_fixture = {**base_boinc, "collector_version": "1.0.0"}
    within_window = _evaluate_offline(
        CURRENT_MATRIX, v100_fixture, at="2026-12-06T00:00:00+00:00"
    )
    assert within_window["compatible"] is True
    assert within_window["disposition"] == "observed_pass"

    past_window = _evaluate_offline(
        CURRENT_MATRIX, v100_fixture, at="2027-06-01T00:00:00+00:00"
    )
    assert past_window["compatible"] is False
    assert past_window["state"] == "retired"
    assert past_window["classification"] == "refuse_retired"
    assert past_window["migration_target"] == "1.1.0"


@pytest.mark.parametrize("action", sorted(ev.FORBIDDEN_WORKLOAD_OR_WRITE_ACTIONS))
def test_every_forbidden_workload_or_write_action_fails_closed(action: str) -> None:
    fixture = {
        "adapter_id": "boinc",
        "collector_version": "1.1.0",
        "platform": "linux-x86_64",
        "api_surface": "gui_rpc_v8_readonly",
        "environment": "local_lab_synthetic",
        "target_collection": "user_data",
        "permission_granted": True,
        "action": action,
        "payload_fields": [
            "source_id",
            "source_record_id",
            "device_id",
            "observed_at",
            "collector_version",
            "schema_version",
        ],
    }
    res = _evaluate_offline(CURRENT_MATRIX, fixture)
    assert res["compatible"] is False
    assert res["classification"] == "refuse_boundary_violation"
    assert res["disposition"] == "expected_fail_blocked"
    assert f"forbidden_workload_or_write_action:{action}" in res["reasons"]
    assert res["operational_approval_granted"] is False


def test_malformed_inputs_and_synthetic_credential_hygiene() -> None:
    malformed = _evaluate_offline("not-a-matrix", {})  # type: ignore[arg-type]
    assert malformed["compatible"] is False
    assert malformed["state"] == "unknown"
    assert malformed["classification"] == "refuse_unknown"
    assert malformed["disposition"] == "expected_fail_blocked"

    malformed_receipt = _validate_offline("not-a-receipt", root=ROOT)  # type: ignore[arg-type]
    assert malformed_receipt["valid"] is False
    assert malformed_receipt["violations"] == ["receipt_must_be_object"]
    assert malformed_receipt["operational_approval_granted"] is False

    # Synthetic-only & zero-credential/telemetry hygiene.
    combined = RUNBOOK + "\n" + json.dumps(RECEIPT)
    assert not re.search(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", combined)
    assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", combined)
    assert not re.search(r"AKIA[0-9A-Z]{16}", combined)
    assert "synthetic" in RECEIPT["decision_id"]
    assert "synthetic" in RECEIPT["version"]
    assert "synthetic" in RECEIPT["evidence_kind"]
    assert RECEIPT["artifact_hashes"]["synthetic_maintenance_bundle_digest"] == "sha256:" + ("0" * 64)
