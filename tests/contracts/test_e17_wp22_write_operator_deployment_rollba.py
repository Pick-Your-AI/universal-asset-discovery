"""Offline contract tests for operator deployment and rollback walkthrough.

Covers UAD-E17-WP22-T01 (#1342), parent UAD-E17-WP22 (#1321), and subtask
UAD-E17-WP22-T01-ST01 (#1364):
- Validates docs/operations/deployment.md completeness and repository alignment;
- Exercises clean deployment and blocked rollback receipts against the runbook;
- Tests all decision tree branches, readiness/drain/retry bounds, candidate
  identities, compatibility order, three-collection and passive-discovery
  invariants, and ST01 tabletop stop conditions (missing receipt, migration
  incompatibility, failed health check) with explicit owners and escalation paths.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
MOD_PATH = ROOT / "ops" / "deployment" / "e17_wp22_write_operator_deployment_rollba.py"
RUNBOOK_PATH = ROOT / "docs" / "operations" / "deployment.md"
FIXTURES_DIR = ROOT / "tests" / "fixtures" / "release" / "e17-wp22"
CLEAN_RECEIPT_PATH = FIXTURES_DIR / "clean-deployment-receipt.json"
BLOCKED_RECEIPT_PATH = FIXTURES_DIR / "blocked-rollback-receipt.json"
CASES_PATH = FIXTURES_DIR / "walkthrough-cases.json"

_SPEC = importlib.util.spec_from_file_location(
    "e17_wp22_write_operator_deployment_rollba", MOD_PATH
)
assert _SPEC is not None and _SPEC.loader is not None
mod = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = mod
_SPEC.loader.exec_module(mod)


def _load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# 1. Deliverables layout, uniqueness, and runbook content coverage
# ---------------------------------------------------------------------------


def test_deliverables_exist_unique_and_no_init_py() -> None:
    assert RUNBOOK_PATH.is_file()
    assert MOD_PATH.is_file()
    assert CLEAN_RECEIPT_PATH.is_file()
    assert BLOCKED_RECEIPT_PATH.is_file()
    assert CASES_PATH.is_file()

    assert not (ROOT / "db").exists()
    assert not (ROOT / "ops" / "deployment" / "__init__.py").exists()
    assert not (FIXTURES_DIR / "__init__.py").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "docs" / "operations" / "__init__.py").exists()

    for tracked in (Path(__file__).name, MOD_PATH.name):
        matches = [p for p in ROOT.rglob(tracked) if ".git" not in p.parts]
        assert len(matches) == 1, f"expected unique {tracked}, got {matches}"


def test_runbook_covers_required_t01_and_st01_topics() -> None:
    text = RUNBOOK_PATH.read_text(encoding="utf-8")
    required_terms = (
        "UAD-E17-WP22-T01",
        "UAD-E17-WP22-T01-ST01",
        "user_data",
        "hardware_catalog",
        "software_catalog",
        "operational_approval_granted: false",
        "uad-api",
        "uad-dashboard",
        "uad-collector",
        "postgres:16.8-alpine",
        "0002_display_name_expand",
        "0003_drop_label_contract",
        "uad_migrator",
        "uad_backup_reader",
        "uad_app_reader",
        "schema_expand",
        "api_rollout",
        "dashboard_rollout",
        "collector_rollout",
        "smoke_and_receipt",
        "/healthz",
        "/readyz",
        "Idempotency-Key",
        "drain_deadline_ms",
        "RETRY_BUDGET_EXHAUSTED",
        "app_rollback_only",
        "db_roll_forward",
        "app_rollback_and_db_restore",
        "STOP-MISSING-RECEIPT",
        "STOP-MIGRATION-INCOMPATIBILITY",
        "STOP-FAILED-HEALTH-CHECK",
        "STOP-MISSING-HUMAN-APPROVAL",
        "STOP-UNVERIFIED-OR-NON-ISOLATED-RESTORE",
        "STOP-SCOPE-OR-PRIVACY-VIOLATION",
        "clean-deployment-receipt.json",
        "blocked-rollback-receipt.json",
        "walkthrough-cases.json",
    )
    for term in required_terms:
        assert term in text, f"missing runbook requirement: {term}"


# ---------------------------------------------------------------------------
# 2. Clean deployment and blocked rollback receipt verification
# ---------------------------------------------------------------------------


def test_clean_and_blocked_receipts_reconcile_against_runbook() -> None:
    clean = _load_json(CLEAN_RECEIPT_PATH)
    clean_res = mod.compare_receipt_against_runbook(clean, repo_root=ROOT)
    assert clean_res["valid"] is True, clean_res["errors"]
    assert clean_res["overall_outcome"] == "clean_deployment_verified_no_operational_approval"
    assert clean_res["checks_verified"] == 4

    blocked = _load_json(BLOCKED_RECEIPT_PATH)
    blocked_res = mod.compare_receipt_against_runbook(blocked, repo_root=ROOT)
    assert blocked_res["valid"] is True, blocked_res["errors"]
    assert blocked_res["overall_outcome"] == "blocked_rollback_verified_fail_closed"
    assert blocked_res["checks_verified"] == 3


def test_verify_all_fixtures_passes_cleanly() -> None:
    summary = mod.verify_all_fixtures(repo_root=ROOT)
    assert summary["valid"] is True, summary
    assert summary["cases_total"] == 11
    assert summary["cases_passed"] == 11


@pytest.mark.parametrize(
    ("mutator", "expected_fragment"),
    [
        (lambda r: r.__setitem__("operational_approval_granted", True), "operational_approval_granted"),
        (lambda r: r.__setitem__("implicit_approval_allowed", True), "implicit_approval_allowed"),
        (lambda r: r.__setitem__("synthetic_only", False), "synthetic_only"),
        (lambda r: r.__setitem__("contains_real_pii_or_serials", True), "contains_real_pii_or_serials"),
        (lambda r: r.__setitem__("environment", "production"), "environment"),
        (lambda r: r.__setitem__("branch_name", "main"), "branch_name"),
        (lambda r: r["source"].__setitem__("branch", "main"), "source.branch"),
        (lambda r: r["candidates"]["api"].__setitem__("candidate_version", "latest"), "non-floating"),
        (lambda r: r["candidates"]["api"].__setitem__("run_as_uid", 0), "65532:65532"),
        (lambda r: r["candidates"]["dashboard"].__setitem__("read_only_root_filesystem", False), "read_only_root_filesystem"),
        (lambda r: r["candidates"]["collector"].__setitem__("compute_opt_in_default", True), "compute_opt_in_default"),
        (
            lambda r: r["input_digests"].__setitem__(
                "schemas/observations/v1.json",
                "sha256:" + "0" * 64,
            ),
            "input_digest mismatch",
        ),
        (
            lambda r: r.__setitem__(
                "compatibility_order",
                [r["compatibility_order"][1], r["compatibility_order"][0], *r["compatibility_order"][2:]],
            ),
            "compatibility_order prefix mismatch",
        ),
        (lambda r: r["readiness_and_drain"].__setitem__("candidate_traffic_before_ready", 1), "candidate_traffic_before_ready"),
        (lambda r: r["rollback_anchor"].__setitem__("isolated_restore_target", "uad_prod"), "isolated_restore_target"),
        (lambda r: r["architectural_invariants"].__setitem__("compute_opt_in_default", True), "compute_opt_in_default"),
        (lambda r: r.__setitem__("non_covered_cases", []), "missing from non_covered_cases"),
    ],
)
def test_receipt_negative_mutations_fail_closed(mutator, expected_fragment: str) -> None:
    receipt = copy.deepcopy(_load_json(CLEAN_RECEIPT_PATH))
    mutator(receipt)
    res = mod.compare_receipt_against_runbook(receipt, repo_root=ROOT)
    assert res["valid"] is False
    assert any(expected_fragment in err for err in res["errors"]), res["errors"]


def test_blocked_receipt_stop_owner_escalation_and_mutation_guards() -> None:
    base = _load_json(BLOCKED_RECEIPT_PATH)

    wrong_owner = copy.deepcopy(base)
    wrong_owner["rollback_decision"]["stop_owner"] = "DEVOPS_ENGINEER"
    res_owner = mod.compare_receipt_against_runbook(wrong_owner, repo_root=ROOT)
    assert res_owner["valid"] is False
    assert any("stop_owner mismatch" in e for e in res_owner["errors"])

    wrong_esc = copy.deepcopy(base)
    wrong_esc["rollback_decision"]["escalation_path"] = "SELF_APPROVED"
    res_esc = mod.compare_receipt_against_runbook(wrong_esc, repo_root=ROOT)
    assert res_esc["valid"] is False
    assert any("escalation_path mismatch" in e for e in res_esc["errors"])

    mutated = copy.deepcopy(base)
    mutated["rollback_decision"]["state_mutated"] = True
    res_mut = mod.compare_receipt_against_runbook(mutated, repo_root=ROOT)
    assert res_mut["valid"] is False
    assert any("state_mutated=false" in e for e in res_mut["errors"])


# ---------------------------------------------------------------------------
# 3. Compatibility order & architectural invariants
# ---------------------------------------------------------------------------


def test_contract_stage_blocked_while_reader_one_active() -> None:
    clean = _load_json(CLEAN_RECEIPT_PATH)
    stages = copy.deepcopy(clean["compatibility_order"])
    stages[-1]["status"] = "applied"
    errors = mod.validate_compatibility_order(stages, active_readers=[1, 2])
    assert any("reader 1" in e for e in errors)
    assert mod.validate_compatibility_order(stages, active_readers=[2]) == []


def test_architectural_invariants_reject_catalog_unit_keys_and_workload_keys() -> None:
    valid_payload = {
        "three_collections_separated": True,
        "unit_records_in_user_data_only": True,
        "source_payload_lineage_preserved": True,
        "unverified_fields_explicit": True,
        "passive_discovery_only": True,
        "compute_opt_in_default": False,
        "hardware_catalog_sample": {"vendor": "Acme", "model": "CPU-X", "architecture": "x86_64"},
        "software_catalog_sample": {"publisher": "Example", "product": "Agent", "version": "1.0.0"},
    }
    assert mod.validate_architectural_invariants(valid_payload) == []

    leaked_hw = copy.deepcopy(valid_payload)
    leaked_hw["hardware_catalog_sample"]["nested"] = {"serial_number": "synthetic-serial-001"}
    assert any("serial_number" in e for e in mod.validate_architectural_invariants(leaked_hw))

    leaked_sw = copy.deepcopy(valid_payload)
    leaked_sw["software_catalog_sample"]["tenant_id"] = "tenant-example"
    assert any("tenant_id" in e for e in mod.validate_architectural_invariants(leaked_sw))

    compute_trigger = copy.deepcopy(valid_payload)
    compute_trigger["start_compute"] = True
    assert any("start_compute" in e for e in mod.validate_architectural_invariants(compute_trigger))


# ---------------------------------------------------------------------------
# 4. Decision tree, backup/restore, and ST01 tabletop stop conditions
# ---------------------------------------------------------------------------


def _base_scenario(**overrides) -> dict:
    data = {
        "environment": "staging_disposable",
        "branch_name": "bnext/1342-synthetic-operator-exercise",
        "secret_ref_scheme": "secretref://staging-synthetic-example/",
        "live_workload_targeted": False,
        "receipt_present": True,
        "last_compatible_digest": "sha256:" + "1" * 64,
        "input_digests_verified": True,
        "schema_compatibility": "additive_expand",
        "health_check_passed": True,
        "smoke_check_passed": True,
    }
    data.update(overrides)
    return data


def test_decision_tree_positive_and_negative_branches() -> None:
    healthy = mod.evaluate_deployment_and_rollback_decision(_base_scenario())
    assert healthy.decision == "no_action_healthy"
    assert healthy.disposition_class == "observed_pass"
    assert healthy.operational_approval_granted is False

    app_rb = mod.evaluate_deployment_and_rollback_decision(_base_scenario(smoke_check_passed=False))
    assert app_rb.decision == "app_rollback_only"
    assert app_rb.state_mutated is False

    roll_fwd = mod.evaluate_deployment_and_rollback_decision(
        _base_scenario(
            schema_compatibility="incompatible_contract",
            smoke_check_passed=False,
            roll_forward_available=True,
            roll_forward_verified=True,
            destructive_reversal_required=False,
        )
    )
    assert roll_fwd.decision == "db_roll_forward"
    assert roll_fwd.state_mutated is True

    restore = mod.evaluate_deployment_and_rollback_decision(
        _base_scenario(
            schema_compatibility="incompatible_contract",
            smoke_check_passed=False,
            destructive_reversal_required=True,
            human_approval={"approved": True, "operator_role": "DEVOPS_ENGINEER", "approver_role": "RELEASE_MANAGER"},
            backup_verified=True,
            backup_digest="sha256:" + "3" * 64,
            recovery_point_verified=True,
            isolated_restore_target="uad_restore_test_e17_wp22",
        )
    )
    assert restore.decision == "app_rollback_and_db_restore"
    assert restore.state_mutated is True


def test_st01_tabletop_stop_conditions_with_owner_and_escalation() -> None:
    # 1. Missing receipt
    missing = mod.evaluate_deployment_and_rollback_decision(_base_scenario(receipt_present=False))
    assert missing.decision == "block_missing_receipt"
    assert missing.stop_id == "STOP-MISSING-RECEIPT"
    assert missing.owner == "DEVOPS_ENGINEER"
    assert missing.escalation_path == "RELEASE_MANAGER"
    assert missing.state_mutated is False

    # 2. Migration incompatibility / checksum drift
    mig = mod.evaluate_deployment_and_rollback_decision(
        _base_scenario(migration_incompatible=True, checksum_drift_detected=True)
    )
    assert mig.decision == "block_migration_incompatibility"
    assert mig.stop_id == "STOP-MIGRATION-INCOMPATIBILITY"
    assert mig.owner == "DATABASE_ENGINEER"
    assert mig.escalation_path == "RELEASE_MANAGER -> SRE_ENGINEER"
    assert mig.state_mutated is False

    # 3. Failed health check
    health = mod.evaluate_deployment_and_rollback_decision(
        _base_scenario(health_check_passed=False, health_failure_reason="pending_migrations")
    )
    assert health.decision == "block_failed_health_check"
    assert health.stop_id == "STOP-FAILED-HEALTH-CHECK"
    assert health.owner == "DEVOPS_ENGINEER"
    assert health.escalation_path == "SRE_ENGINEER -> RELEASE_MANAGER"
    assert health.state_mutated is False

    # Verify every catalogued stop explicitly rejects assumed approval.
    for stop_id, meta in mod.STOP_CATALOG.items():
        assert meta["never_assumes_approval"] is True, stop_id
        assert meta["owner"]
        assert meta["escalation_path"]


def test_scope_guards_block_production_default_branch_and_live_workloads() -> None:
    for overrides in (
        {"environment": "production"},
        {"branch_name": "main"},
        {"secret_ref_scheme": "secretref://production/db-dsn"},
        {"live_workload_targeted": True},
    ):
        res = mod.evaluate_deployment_and_rollback_decision(_base_scenario(**overrides))
        assert res.decision == "block_out_of_scope"
        assert res.disposition_class == "not_supported"
        assert res.stop_id == "STOP-SCOPE-OR-PRIVACY-VIOLATION"
        assert res.state_mutated is False


# ---------------------------------------------------------------------------
# 5. Readiness, drain, bounded retry, and CLI offline checks
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("overrides", "expected_reason"),
    [
        ({"database_reachable": False}, "database_unavailable"),
        ({"current_revision": None}, "missing_schema_revision"),
        ({"current_revision": "0001"}, "old_schema_revision"),
        ({"current_revision": "0003"}, "schema_revision_blocked"),
        ({"pending_migrations": ["0002_display_name_expand"]}, "pending_migrations"),
        ({"ledger_checksum_valid": False}, "ledger_checksum_mismatch"),
        ({"active_readers": [1]}, "schema_window_mismatch"),
        ({"retry_attempts_used": 4}, "RETRY_BUDGET_EXHAUSTED"),
    ],
)
def test_readiness_fail_closed_keeps_liveness_up_without_routing(overrides: dict, expected_reason: str) -> None:
    state = {
        "process_alive": True,
        "database_reachable": True,
        "current_revision": "0002",
        "pending_migrations": [],
        "ledger_checksum_valid": True,
        "active_readers": [1, 2],
        "draining": False,
        "retry_attempts_used": 1,
    }
    state.update(overrides)
    probe = mod.evaluate_readiness_and_drain(state)
    assert probe["liveness_status"] == 200
    assert probe["readiness_status"] == 503
    assert probe["reason"] == expected_reason
    assert probe["route_traffic"] is False
    assert probe["mass_restart_triggered"] is False
    assert probe["stop_id"] == "STOP-FAILED-HEALTH-CHECK"


def test_draining_instance_returns_retryable_503_without_stop_escalation() -> None:
    probe = mod.evaluate_readiness_and_drain({"process_alive": True, "database_reachable": True, "draining": True})
    assert probe["liveness_status"] == 200
    assert probe["readiness_status"] == 503
    assert probe["reason"] == "instance_draining"
    assert probe["retryable"] is True
    assert probe["retry_after_seconds"] == 2
    assert probe["route_traffic"] is False


def test_cli_verify_all_and_missing_receipt_stop_offline() -> None:
    ok_proc = subprocess.run(
        [sys.executable, "-B", str(MOD_PATH), "--verify-all", "--json"],
        capture_output=True,
        text=True,
        cwd=str(ROOT),
    )
    assert ok_proc.returncode == 0, ok_proc.stderr
    ok_data = json.loads(ok_proc.stdout)
    assert ok_data["valid"] is True
    assert ok_data["cases_passed"] == ok_data["cases_total"] == 11

    missing_proc = subprocess.run(
        [
            sys.executable,
            "-B",
            str(MOD_PATH),
            "--verify-receipt",
            "tests/fixtures/release/e17-wp22/does-not-exist-receipt.json",
            "--json",
        ],
        capture_output=True,
        text=True,
        cwd=str(ROOT),
    )
    assert missing_proc.returncode == 1
    missing_data = json.loads(missing_proc.stdout)
    assert missing_data["valid"] is False
    assert missing_data["stop_id"] == "STOP-MISSING-RECEIPT"
    assert missing_data["owner"] == "DEVOPS_ENGINEER"
