"""Offline stdlib-only contract tests for UAD-E20-WP11-T01-ST01 (#1505).

Independently compares the rollback runbook decision tree and evidence format at
``docs/release/rollback.md`` against the synthetic rollback evidence receipt at
``tests/fixtures/release/e20-wp11/receipt.json`` and exercises every fixture
scenario, disposition boundary (``observed_pass`` vs ``expected_fail_blocked``
vs ``not_run`` vs ``not_supported``), unknown/rejected case, and fail-closed
negative control against the parent T01 module:
``tests/contracts/test_e20_wp11_and_verify_rollback_decision_tree_and_evidence.py``.

100% offline, Python 3.12+ stdlib + pytest only, synthetic evidence only.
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
DOC_PATH = ROOT / "docs" / "release" / "rollback.md"
RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp11" / "receipt.json"
T01_MODULE_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "test_e20_wp11_and_verify_rollback_decision_tree_and_evidence.py"
)


def _load_t01_module(module_name: str, file_path: Path) -> Any:
    """Load the parent T01 module, registering sys.modules before exec_module."""
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load parent T01 module from {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


T01 = _load_t01_module(
    "test_e20_wp11_and_verify_rollback_decision_tree_and_evidence",
    T01_MODULE_PATH,
)
RUNBOOK: str = DOC_PATH.read_text(encoding="utf-8")
RECEIPT: dict[str, Any] = json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))

DISPOSITIONS = (
    "observed_pass",
    "expected_fail_blocked",
    "not_run",
    "not_supported",
)

EXPECTED_MATRIX_ROWS = [
    ("1", "scope_guard", "block_out_of_scope", "not_supported"),
    ("2", "input_integrity", "block_invalid_input", "expected_fail_blocked"),
    ("3", "unknown_compatibility", "block_unknown_compatibility", "expected_fail_blocked"),
    ("4", "healthy_release", "no_action_healthy", "observed_pass"),
    ("5", "compatible_app_rollback", "app_rollback_only", "observed_pass"),
    ("6", "explicit_roll_forward", "db_roll_forward", "observed_pass"),
    ("7", "human_approval_gate", "block_awaiting_human_approval", "expected_fail_blocked"),
    ("8", "backup_recovery_gate", "block_unverified_recovery_point", "expected_fail_blocked"),
    ("9", "verified_restore_branch", "app_rollback_and_db_restore", "observed_pass"),
]


def _evaluate_offline(scenario: Any) -> dict[str, Any]:
    """Run T01.evaluate_rollback_decision with network and subprocess calls blocked."""
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline test: no network"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "run",
            side_effect=AssertionError("offline test: no subprocess"),
        ),
    ):
        return T01.evaluate_rollback_decision(scenario)


def _validate_offline(receipt: Any, *, root: Path = ROOT) -> list[str]:
    """Run T01.validate_rollback_receipt with network and subprocess calls blocked."""
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline test: no network"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "run",
            side_effect=AssertionError("offline test: no subprocess"),
        ),
    ):
        return T01.validate_rollback_receipt(receipt, root=root)


def _extract_section(doc_text: str, heading_prefix: str) -> str:
    pattern = re.compile(
        rf"^({re.escape(heading_prefix)}[^\n]*\n.*?)(?=^##\s|\Z)",
        re.MULTILINE | re.DOTALL,
    )
    match = pattern.search(doc_text)
    assert match is not None, f"Missing markdown section: {heading_prefix}"
    return match.group(1)


def _parse_markdown_table(section_text: str, header_prefix: str) -> list[list[str]]:
    lines = section_text.splitlines()
    start_idx: int | None = None
    for idx, line in enumerate(lines):
        if line.strip().startswith(header_prefix):
            start_idx = idx
            break
    assert start_idx is not None, f"Missing markdown table starting with {header_prefix!r}"

    rows: list[list[str]] = []
    for line in lines[start_idx + 1 :]:
        stripped = line.strip()
        if not stripped.startswith("|"):
            break
        cells = [cell.strip() for cell in stripped.strip("|").split("|")]
        if all(set(cell) <= {"-", ":"} for cell in cells):
            continue
        rows.append(cells)
    assert rows, f"Markdown table starting with {header_prefix!r} has no rows"
    return rows


# ---------------------------------------------------------------------------
# 1. Deliverables, metadata, synthetic boundaries, and link integrity
# ---------------------------------------------------------------------------


def test_st01_deliverables_metadata_and_synthetic_boundaries() -> None:
    assert DOC_PATH.is_file()
    assert RECEIPT_PATH.is_file()
    assert T01_MODULE_PATH.is_file()
    assert not (ROOT / "db").exists()

    assert RECEIPT["work_item"] == "UAD-E20-WP11-T01"
    assert "UAD-E20-WP11-T01-ST01" in RECEIPT["subtasks"]
    assert RECEIPT["owner"] == "RELEASE_MANAGER"
    assert RECEIPT["environment"] in T01.DISPOSABLE_ENVIRONMENTS
    assert RECEIPT["runbook_ref"] == "docs/release/rollback.md"
    assert RECEIPT["operational_approval_granted"] is False
    assert RECEIPT["implicit_approval_allowed"] is False
    assert RECEIPT["overall_decision"] == "synthetic_rollback_evidence_recorded_no_operational_approval"

    # Synthetic markers and zero credential/secret material.
    assert "synthetic" in RECEIPT["dry_run_id"]
    assert "synthetic" in RECEIPT["version"]
    assert "synthetic" in RECEIPT["candidate_version"]
    combined = RUNBOOK + "\n" + json.dumps(RECEIPT)
    for pattern in (
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----",
        r"gh[pousr]_[A-Za-z0-9]{20,}",
        r"AKIA[0-9A-Z]{16}",
        r"AIza[0-9A-Za-z_-]{20,}",
        r"xox[baprs]-[A-Za-z0-9-]{10,}",
    ):
        assert not re.search(pattern, combined), pattern

    # Relative links inside docs/release/rollback.md resolve within the repo.
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", RUNBOOK):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (DOC_PATH.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), f"Broken relative link in rollback.md: {target}"
        assert str(resolved).startswith(str(ROOT)), target


# ---------------------------------------------------------------------------
# 2. Evidence format & disposition states (observed_pass vs not_run vs not_supported)
# ---------------------------------------------------------------------------


def test_runbook_distinguishes_observed_pass_from_not_run_and_not_supported() -> None:
    sec1 = _extract_section(RUNBOOK, "## 1. Evidence Disposition States")
    rows = _parse_markdown_table(sec1, "| Disposition | Meaning |")
    table_by_disp = {cells[0].strip("`"): (cells[1], cells[2]) for cells in rows}

    assert set(table_by_disp) == set(DISPOSITIONS)
    assert "A pass is never inferred from silence or missing entries" in sec1

    # Verify mutually exclusive semantics for each disposition.
    assert "positive control" in table_by_disp["observed_pass"][1].lower()
    assert "negative control" in table_by_disp["expected_fail_blocked"][1].lower()
    assert "non_covered_cases" in table_by_disp["not_run"][1]
    assert "blocks operational approval" in table_by_disp["not_run"][1].lower()
    assert "non_covered_cases" in table_by_disp["not_supported"][1]
    assert "rejected if executed" in table_by_disp["not_supported"][1].lower()

    # Required Evidence Format lists digest, backup, recovery point, approval, and exclusions.
    for token in (
        "work_item",
        "subtasks",
        "dry_run_id",
        "version",
        "RELEASE_MANAGER",
        "operational_approval_granted: false",
        "implicit_approval_allowed: false",
        "source.commit_sha",
        "input_digests",
        "rollback_anchor.last_compatible_digest",
        "rollback_anchor.last_compatible_version",
        "rollback_anchor.backup",
        "rollback_anchor.recovery_point",
        "destructive_reversal_approval",
        "non_covered_cases",
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ):
        assert token in sec1, f"Missing {token!r} in Section 1 of rollback.md"


def test_receipt_identifies_last_compatible_digest_backup_recovery_point_and_human_approval() -> None:
    anchor = RECEIPT["rollback_anchor"]
    assert anchor["last_compatible_version"] == RECEIPT["version"]
    assert T01.SHA256_RE.fullmatch(anchor["last_compatible_digest"])
    assert "synthetic placeholder" in anchor["last_compatible_digest_note"]
    assert T01.SHA256_RE.fullmatch(anchor["candidate_digest"])
    assert anchor["candidate_digest"] != anchor["last_compatible_digest"]

    backup = anchor["backup"]
    assert "synthetic" in backup["backup_id"]
    assert T01.SHA256_RE.fullmatch(backup["backup_digest"])
    assert "synthetic" in backup["backup_digest_note"]
    assert backup["verified"] is True
    assert backup["disposable"] is True

    rp = anchor["recovery_point"]
    assert rp["recovery_point_id"] == "rp-staging-synthetic-001"
    assert rp["lsn"] == "0/16B4A80"
    assert rp["verified"] is True
    assert rp["recovery_point_id"] in RUNBOOK
    assert rp["lsn"] in RUNBOOK

    approval = RECEIPT["destructive_reversal_approval"]
    assert approval["required"] is True
    assert approval["approved"] is True
    assert approval["approver_role"] == "RELEASE_MANAGER"
    assert approval["operator_role"] == "DEVOPS_ENGINEER"
    assert approval["approver_role"] != approval["operator_role"]
    assert approval["separate_from_operator"] is True
    assert "synthetic" in approval["scope"]
    assert approval["operational_approval_granted"] is False

    # Pinned input digests match repository files on disk.
    for rel_path in T01.REQUIRED_INPUT_PATHS:
        assert rel_path in RECEIPT["input_digests"]
        assert T01.sha256_of_path(ROOT / rel_path) == RECEIPT["input_digests"][rel_path]

    assert _validate_offline(copy.deepcopy(RECEIPT)) == []


# ---------------------------------------------------------------------------
# 3. Independent comparison: runbook decision tree vs receipt.json outcomes
# ---------------------------------------------------------------------------


def test_runbook_decision_matrix_and_mermaid_match_t01_evaluator() -> None:
    sec2 = _extract_section(RUNBOOK, "## 2. Rollback Decision Tree")
    rows = _parse_markdown_table(sec2, "| Priority | Rule |")
    parsed = [
        (cells[0], cells[1].strip("`"), cells[3].strip("`"), cells[4].strip("`"))
        for cells in rows
    ]
    assert parsed == EXPECTED_MATRIX_ROWS
    assert tuple(row[2] for row in parsed) == T01.DECISION_NAMES
    assert set(row[3] for row in parsed) <= set(DISPOSITIONS)

    # Every decision in the matrix also appears in the Mermaid decision tree.
    for _, _, decision_name, _ in parsed:
        assert decision_name in sec2

    # Runbook non-covered cases and receipt non_covered_cases align without granting approval.
    sec6 = _extract_section(RUNBOOK, "## 6. Explicit Non-Covered Cases")
    non_covered_joined = "\n".join(RECEIPT["non_covered_cases"])
    for marker in ("not_supported", "not_run", "1A", "2A", "M6", "operational_approval_granted"):
        assert marker in sec6, f"Missing {marker!r} in Section 6 of rollback.md"
        assert marker in non_covered_joined, f"Missing {marker!r} in receipt non_covered_cases"


def test_independent_comparison_of_every_receipt_check_including_unknown_and_rejected() -> None:
    checks = RECEIPT["checks"]
    by_id = {chk["id"]: chk for chk in checks}
    assert set(by_id) == {
        "pos-app-rollback-compatible",
        "pos-db-roll-forward-incompatible",
        "pos-forced-smoke-fail-restore-and-reconcile",
        "neg-destructive-reversal-without-approval",
        "neg-unverified-backup-or-recovery-point",
        "neg-unknown-compatibility-rejected",
        "neg-input-digest-mismatch",
        "not-run-live-postgres-ha-failover",
        "not-supported-prod-live-telemetry-rollback",
    }

    matrix_disp_by_decision = {
        decision: disp for _, _, decision, disp in EXPECTED_MATRIX_ROWS
    }

    for check_id, check in by_id.items():
        expected_disp = check["expected_disposition"]
        actual_disp = check["actual_disposition"]
        assert expected_disp in DISPOSITIONS
        assert actual_disp in DISPOSITIONS
        assert actual_disp == expected_disp, check_id
        assert check["operational_approval_granted"] is False

        scenario = check["input_scenario"]
        if scenario is None:
            assert check["kind"] == "deferred"
            assert actual_disp == "not_run"
            assert check["expected_decision"] is None
            assert check["observed_decision"] is None
            continue

        result = _evaluate_offline(copy.deepcopy(scenario))
        assert result["decision"] == check["expected_decision"], check_id
        assert result["decision"] == check["observed_decision"], check_id
        assert result["disposition_class"] == actual_disp, check_id
        assert result["disposition_class"] == matrix_disp_by_decision[result["decision"]], check_id
        assert result["operational_approval_granted"] is False

    # Explicit assertion on unknown compatibility & rejected out-of-scope cases.
    unknown_case = by_id["neg-unknown-compatibility-rejected"]
    assert unknown_case["input_scenario"]["schema_compatibility"] == "unknown"
    assert unknown_case["observed_decision"] == "block_unknown_compatibility"
    assert unknown_case["actual_disposition"] == "expected_fail_blocked"

    rejected_case = by_id["not-supported-prod-live-telemetry-rollback"]
    assert rejected_case["input_scenario"]["environment"] == "production"
    assert rejected_case["observed_decision"] == "block_out_of_scope"
    assert rejected_case["actual_disposition"] == "not_supported"

    deferred_case = by_id["not-run-live-postgres-ha-failover"]
    assert deferred_case["actual_disposition"] == "not_run"
    assert deferred_case["actual_disposition"] != "observed_pass"


# ---------------------------------------------------------------------------
# 4. Negative controls & decision/validation fail-closed boundaries
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_env",
    ["production", "prod", "live_cohort", "", None],
)
def test_non_disposable_environment_is_rejected_as_not_supported(bad_env: Any) -> None:
    base = copy.deepcopy(RECEIPT["checks"][0]["input_scenario"])
    base["environment"] = bad_env
    res = _evaluate_offline(base)
    assert res["decision"] == "block_out_of_scope"
    assert res["rule"] == "scope_guard"
    assert res["disposition_class"] == "not_supported"
    assert res["operational_approval_granted"] is False


@pytest.mark.parametrize(
    ("mutator", "expected_decision", "expected_rule"),
    [
        (
            lambda s: s.update({"last_compatible_digest": "invalid-digest"}),
            "block_invalid_input",
            "input_integrity",
        ),
        (
            lambda s: s.update({"input_digests_verified": False}),
            "block_invalid_input",
            "input_integrity",
        ),
        (
            lambda s: s.update({"schema_compatibility": "unknown"}),
            "block_unknown_compatibility",
            "unknown_compatibility",
        ),
        (
            lambda s: s.update({"schema_compatibility": "unrecognized_state"}),
            "block_unknown_compatibility",
            "unknown_compatibility",
        ),
        (
            lambda s: s.update(
                {
                    "schema_compatibility": "incompatible_contract",
                    "roll_forward_available": False,
                    "destructive_reversal_required": True,
                    "human_approval": {
                        "approved": False,
                        "approver_role": "",
                        "operator_role": "DEVOPS_ENGINEER",
                    },
                }
            ),
            "block_awaiting_human_approval",
            "human_approval_gate",
        ),
        (
            lambda s: s.update(
                {
                    "schema_compatibility": "incompatible_contract",
                    "roll_forward_available": False,
                    "destructive_reversal_required": True,
                    "human_approval": {
                        "approved": True,
                        "approver_role": "DEVOPS_ENGINEER",
                        "operator_role": "DEVOPS_ENGINEER",
                    },
                }
            ),
            "block_awaiting_human_approval",
            "human_approval_gate",
        ),
        (
            lambda s: s.update(
                {
                    "schema_compatibility": "incompatible_contract",
                    "roll_forward_available": False,
                    "destructive_reversal_required": True,
                    "human_approval": {
                        "approved": True,
                        "approver_role": "RELEASE_MANAGER",
                        "operator_role": "DEVOPS_ENGINEER",
                    },
                    "backup_verified": False,
                }
            ),
            "block_unverified_recovery_point",
            "backup_recovery_gate",
        ),
        (
            lambda s: s.update(
                {
                    "schema_compatibility": "incompatible_contract",
                    "roll_forward_available": False,
                    "destructive_reversal_required": True,
                    "human_approval": {
                        "approved": True,
                        "approver_role": "RELEASE_MANAGER",
                        "operator_role": "DEVOPS_ENGINEER",
                    },
                    "backup_digest": "sha256:bad",
                }
            ),
            "block_unverified_recovery_point",
            "backup_recovery_gate",
        ),
        (
            lambda s: s.update(
                {
                    "schema_compatibility": "incompatible_contract",
                    "roll_forward_available": False,
                    "destructive_reversal_required": True,
                    "human_approval": {
                        "approved": True,
                        "approver_role": "RELEASE_MANAGER",
                        "operator_role": "DEVOPS_ENGINEER",
                    },
                    "recovery_point_verified": False,
                }
            ),
            "block_unverified_recovery_point",
            "backup_recovery_gate",
        ),
    ],
)
def test_evaluator_negative_controls_fail_closed(
    mutator: Any, expected_decision: str, expected_rule: str
) -> None:
    scenario = copy.deepcopy(RECEIPT["checks"][2]["input_scenario"])
    mutator(scenario)
    res = _evaluate_offline(scenario)
    assert res["decision"] == expected_decision
    assert res["rule"] == expected_rule
    assert res["disposition_class"] == "expected_fail_blocked"
    assert res["violations"]
    assert res["operational_approval_granted"] is False


def test_evaluator_non_dict_and_roll_forward_branches() -> None:
    bad_shape = _evaluate_offline(["not", "a", "dict"])
    assert bad_shape["decision"] == "block_invalid_input"
    assert bad_shape["violations"] == ["invalid_scenario"]
    assert bad_shape["operational_approval_granted"] is False

    base = copy.deepcopy(RECEIPT["checks"][2]["input_scenario"])
    # Healthy compatible release takes no_action_healthy.
    healthy = {**base, "smoke_check_passed": True, "schema_compatibility": "compatible"}
    res_healthy = _evaluate_offline(healthy)
    assert res_healthy["decision"] == "no_action_healthy"
    assert res_healthy["disposition_class"] == "observed_pass"

    # Destructive roll-forward with independent human approval is allowed as db_roll_forward.
    destructive_rf_approved = {
        **base,
        "roll_forward_available": True,
        "roll_forward_verified": True,
        "destructive_reversal_required": True,
    }
    res_rf = _evaluate_offline(destructive_rf_approved)
    assert res_rf["decision"] == "db_roll_forward"
    assert res_rf["disposition_class"] == "observed_pass"

    # Destructive roll-forward without approval fails closed.
    destructive_rf_unapproved = {
        **destructive_rf_approved,
        "human_approval": {
            "approved": False,
            "approver_role": "",
            "operator_role": "DEVOPS_ENGINEER",
        },
    }
    res_rf_block = _evaluate_offline(destructive_rf_unapproved)
    assert res_rf_block["decision"] == "block_awaiting_human_approval"
    assert res_rf_block["disposition_class"] == "expected_fail_blocked"


@pytest.mark.parametrize(
    ("mutator", "expected_problem_prefix"),
    [
        (lambda r: r.update({"operational_approval_granted": True}), "operational_approval_must_be_false"),
        (lambda r: r.update({"implicit_approval_allowed": True}), "implicit_approval_must_be_false"),
        (lambda r: r.update({"owner": "OTHER_ROLE"}), "invalid_owner"),
        (lambda r: r.update({"environment": "production"}), "non_disposable_environment"),
        (lambda r: r["source"].update({"commit_sha": "not-40-hex"}), "invalid_source_commit_sha"),
        (
            lambda r: r["rollback_anchor"].update({"last_compatible_digest": "bad"}),
            "invalid_last_compatible_digest",
        ),
        (
            lambda r: r["rollback_anchor"]["backup"].update({"verified": False}),
            "backup_must_be_verified_and_disposable",
        ),
        (
            lambda r: r["rollback_anchor"]["backup"].update({"disposable": False}),
            "backup_must_be_verified_and_disposable",
        ),
        (
            lambda r: r["rollback_anchor"]["recovery_point"].update({"verified": False}),
            "invalid_or_unverified_recovery_point",
        ),
        (
            lambda r: r["destructive_reversal_approval"].update({"separate_from_operator": False}),
            "missing_independent_human_approval",
        ),
        (
            lambda r: r["destructive_reversal_approval"].update({"operational_approval_granted": True}),
            "approval_must_not_grant_operational_approval",
        ),
        (
            lambda r: r["checks"][0].update({"actual_disposition": "not_run"}),
            "positive_control_not_passed:",
        ),
        (
            lambda r: r["checks"][3].update({"actual_disposition": "observed_pass"}),
            "negative_control_failed_to_block:",
        ),
        (
            lambda r: r["checks"][5].update({"observed_decision": "app_rollback_only"}),
            "decision_mismatch:",
        ),
        (
            lambda r: r.update({"non_covered_cases": ["only misc"]}),
            "undocumented_not_run:",
        ),
        (
            lambda r: r["reconciliation"]["post_restore_counters"].update({"user_data_observations": 99}),
            "counters_not_reconciled",
        ),
        (
            lambda r: r["reconciliation"]["post_restore_schema_versions"].update({"user_data": "2.0.0"}),
            "schema_versions_not_reconciled",
        ),
        (
            lambda r: r["reconciliation"]["invariants"].update({"source_payload_lineage_preserved": False}),
            "architectural_invariants_failed",
        ),
    ],
)
def test_validate_receipt_blocks_invalid_states_and_tampering(
    mutator: Any, expected_problem_prefix: str
) -> None:
    mutated = copy.deepcopy(RECEIPT)
    mutator(mutated)
    problems = _validate_offline(mutated)
    assert any(p.startswith(expected_problem_prefix) for p in problems), (
        expected_problem_prefix,
        problems,
    )


@pytest.mark.parametrize("rel_path", T01.REQUIRED_INPUT_PATHS)
def test_validate_receipt_blocks_each_pinned_input_digest_mismatch(rel_path: str) -> None:
    mutated = copy.deepcopy(RECEIPT)
    mutated["input_digests"][rel_path] = "sha256:" + "cd" * 32
    problems = _validate_offline(mutated)
    assert f"input_digest_mismatch:{rel_path}" in problems


# ---------------------------------------------------------------------------
# 5. Disposable offline SQLite restore & reconciliation cross-check
# ---------------------------------------------------------------------------


def test_disposable_restore_reconciles_with_runbook_section_5_and_receipt(tmp_path: Path) -> None:
    recon = RECEIPT["reconciliation"]
    assert recon["smoke_check"]["status"] == "failed_forced"
    assert recon["smoke_check"]["failure_reason"] in RUNBOOK
    assert recon["pre_upgrade_schema_versions"] == recon["post_restore_schema_versions"]
    assert recon["pre_upgrade_counters"] == recon["post_restore_counters"]
    assert recon["reconciled"] is True

    staging_db = tmp_path / "st01_staging_synthetic.sqlite"
    restored_db = tmp_path / "st01_restored_synthetic.sqlite"
    T01._init_disposable_staging_db(staging_db)
    pre_metrics = T01._snapshot_metrics(staging_db)
    backup_bytes = staging_db.read_bytes()
    backup_digest = T01.sha256_of_bytes(backup_bytes)

    # Apply incompatible upgrade matching receipt.reconciliation.upgraded_incompatible_schema_versions.
    T01._apply_incompatible_staging_upgrade(staging_db)
    upgraded_metrics = T01._snapshot_metrics(staging_db)
    assert upgraded_metrics["schema_versions"] == recon["upgraded_incompatible_schema_versions"]

    scenario = copy.deepcopy(RECEIPT["checks"][2]["input_scenario"])
    scenario["backup_digest"] = backup_digest

    # Tampered backup bytes fail closed before touching restored_db.
    with pytest.raises(T01.RollbackGateError, match="backup digest mismatch"):
        T01._restore_disposable_backup(
            backup_bytes=backup_bytes + b"-corrupted",
            expected_backup_digest=backup_digest,
            restore_target=restored_db,
            scenario=scenario,
        )
    assert not restored_db.exists()

    # Verified restore reconciles versions, counters, and three-schema invariants.
    outcome = T01._restore_disposable_backup(
        backup_bytes=backup_bytes,
        expected_backup_digest=backup_digest,
        restore_target=restored_db,
        scenario=scenario,
    )
    assert outcome["decision"] == "app_rollback_and_db_restore"
    assert outcome["restored_app_digest"] == RECEIPT["rollback_anchor"]["last_compatible_digest"]
    post_metrics = outcome["metrics"]
    assert post_metrics["schema_versions"] == pre_metrics["schema_versions"] == recon["post_restore_schema_versions"]
    assert post_metrics["counters"] == pre_metrics["counters"] == recon["post_restore_counters"]
    assert "device_id" not in post_metrics["hw_cols"]
    assert "device_id" not in post_metrics["sw_cols"]
