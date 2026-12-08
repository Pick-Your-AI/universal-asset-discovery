"""Offline ST01 contract tests for operator prerequisites and stop conditions
(UAD-E17-WP22-T01-ST01, #1364; parent UAD-E17-WP22-T01, #1342).

Independently verifies:
  - Deliverable layout, synthetic safety flags (`synthetic_only`,
    `contains_real_pii_or_serials`, `operational_approval_granted`,
    `implicit_approval_allowed`), absence of top-level `db/` and
    `tests/contracts/__init__.py`, and alignment with `docs/operations/deployment.md`.
  - Required grants, secret-reference schemes, least-privilege PostgreSQL roles
    (via `deploy/postgres/access_matrix.json`), and non-assumed sign-off rules
    across `local_lab_synthetic`, `staging_disposable`, and `production` (blocked).
  - Separation of safe idempotent replay and safe reversible rollback from
    controlled archive/restore and irreversible fail-closed data changes,
    including reader-window enforcement on `0003_drop_label_contract`.
  - Complete stop-condition checklist parity (`STOP-MISSING-RECEIPT`,
    `STOP-MIGRATION-INCOMPATIBILITY`, `STOP-FAILED-HEALTH-CHECK`,
    `STOP-MISSING-HUMAN-APPROVAL`, `STOP-UNVERIFIED-OR-NON-ISOLATED-RESTORE`,
    `STOP-SCOPE-OR-PRIVACY-VIOLATION`) verifying explicit owner, escalation path,
    non-assumed approval, and `state_mutated == False` on every stop.
  - Positive controls, ST01 tabletop scenarios (missing receipt, migration
    incompatibility/checksum drift, failed health check), readiness/drain probes,
    architectural three-collection & passive-discovery controls, and fail-closed
    negative receipt mutations + CLI checks.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
RUNBOOK_PATH = ROOT / "docs" / "operations" / "deployment.md"
MOD_PATH = ROOT / "ops" / "deployment" / "e17_wp22_write_operator_deployment_rollba.py"
PARENT_FIXTURES_DIR = ROOT / "tests" / "fixtures" / "release" / "e17-wp22"
CLEAN_RECEIPT_PATH = PARENT_FIXTURES_DIR / "clean-deployment-receipt.json"
BLOCKED_RECEIPT_PATH = PARENT_FIXTURES_DIR / "blocked-rollback-receipt.json"
ST01_FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "ops" / "e17-wp22-st01" / "review_operator_prerequisites_st.json"
)
ACCESS_MATRIX_PATH = ROOT / "deploy" / "postgres" / "access_matrix.json"
READERS_PATH = ROOT / "database" / "migrate" / "releases" / "synthetic" / "readers.json"


def _load_parent_module() -> Any:
    """Load parent T01 verifier with a unique sys.modules key before exec_module."""
    mod_name = "e17_wp22_write_operator_deployment_rollba_st01_mod"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, MOD_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


_MOD = _load_parent_module()


def _load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# 1. Deliverables, safety metadata, and runbook/repository alignment
# ---------------------------------------------------------------------------


def test_st01_deliverables_safety_metadata_and_runbook_alignment() -> None:
    assert RUNBOOK_PATH.is_file(), RUNBOOK_PATH
    assert MOD_PATH.is_file(), MOD_PATH
    assert CLEAN_RECEIPT_PATH.is_file(), CLEAN_RECEIPT_PATH
    assert BLOCKED_RECEIPT_PATH.is_file(), BLOCKED_RECEIPT_PATH
    assert ST01_FIXTURE_PATH.is_file(), ST01_FIXTURE_PATH
    assert ACCESS_MATRIX_PATH.is_file(), ACCESS_MATRIX_PATH
    assert READERS_PATH.is_file(), READERS_PATH

    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ST01_FIXTURE_PATH.parent / "__init__.py").exists()

    fixture = _load_json(ST01_FIXTURE_PATH)
    assert fixture["work_item"] == "UAD-E17-WP22-T01-ST01"
    assert fixture["parent_work_item"] == "UAD-E17-WP22-T01"
    assert fixture["issue_number"] == 1364
    assert fixture["parent_issue"] == 1342
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["operational_approval_granted"] is False
    assert fixture["implicit_approval_allowed"] is False
    assert fixture["runbook_ref"] == "docs/operations/deployment.md"
    assert fixture["three_collections"] == list(_MOD.THREE_COLLECTIONS)
    assert fixture["passive_discovery_only"] is True
    assert fixture["compute_opt_in_default"] is False

    runbook_text = RUNBOOK_PATH.read_text(encoding="utf-8")
    for token in (
        "UAD-E17-WP22-T01-ST01",
        "#1364",
        "Required Grants and Sign-Off by Environment",
        "Safe Replay and Rollback vs. Irreversible Data Changes",
        "Stop Conditions, Owners, and Escalation Checklist",
        "operational_approval_granted: false",
        "approver_role != operator_role",
        "forward-repair release",
    ):
        assert token in runbook_text, f"missing ST01 runbook token: {token}"


def test_parent_t01_verifier_passes_cleanly() -> None:
    summary = _MOD.verify_all_fixtures(repo_root=ROOT)
    assert summary["valid"] is True, summary
    assert summary["cases_total"] == summary["cases_passed"] == 11


# ---------------------------------------------------------------------------
# 2. Environment grants, PostgreSQL least-privilege roles, and sign-off rules
# ---------------------------------------------------------------------------


def test_environment_grants_overlays_and_postgres_role_least_privilege() -> None:
    fixture = _load_json(ST01_FIXTURE_PATH)
    envs = fixture["environment_prerequisites"]
    access_matrix = _load_json(ACCESS_MATRIX_PATH)

    assert set(envs) == {"local_lab_synthetic", "staging_disposable", "production"}
    assert access_matrix["schemas"] == list(_MOD.THREE_COLLECTIONS)

    for env_name, spec in envs.items():
        overlay_path = ROOT / spec["overlay_path"]
        assert overlay_path.is_file(), overlay_path
        overlay = _load_json(overlay_path)
        assert overlay["environment"] == spec["overlay_environment"]
        assert overlay["tenant_defaults"]["passive_discovery_only"] is True
        assert overlay["tenant_defaults"]["compute_opt_in_default"] is False
        assert spec["signoff_policy"]["approver_role_must_differ_from_operator"] is True
        assert spec["signoff_policy"]["never_assumes_approval"] is True

        for dsn_value in overlay["secret_refs"].values():
            assert str(dsn_value).startswith(spec["secret_ref_scheme"]), (env_name, dsn_value)

        if env_name in _MOD.DISPOSABLE_ENVIRONMENTS:
            assert spec["walkthrough_allowed"] is True
            assert spec["expected_disposition"] == "observed_pass"
            for role_name in spec["postgres_roles_required"]:
                role_cfg = access_matrix["roles"][role_name]
                assert role_cfg["login"] is False
                assert role_cfg["superuser"] is False
                assert role_cfg["createdb"] is False
                assert role_cfg["createrole"] is False
                if role_name not in ("uad_migrator", "uad_backup_reader"):
                    assert role_cfg["bypassrls"] is False
        else:
            assert env_name == "production"
            assert spec["walkthrough_allowed"] is False
            assert spec["expected_disposition"] == "not_supported"
            assert spec["expected_stop_id"] == "STOP-SCOPE-OR-PRIVACY-VIOLATION"
            assert spec["signoff_policy"]["adr_0003_6a_bundle_required"] is True

    # Backup reader remains read-only SELECT across all three collections.
    backup_grants = access_matrix["grants"]["uad_backup_reader"]
    assert backup_grants
    for ops in backup_grants.values():
        assert ops == ["SELECT"]
    assert "uad_backup_reader" in access_matrix["database_create_denied_roles"]


# ---------------------------------------------------------------------------
# 3. Reversibility boundary & stop-condition checklist parity
# ---------------------------------------------------------------------------


def test_reversibility_separation_and_reader_window_guard() -> None:
    fixture = _load_json(ST01_FIXTURE_PATH)
    classes = {item["class_id"]: item for item in fixture["reversibility_classification"]}
    assert set(classes) == {
        "safe_replay_idempotent",
        "safe_reversible_rollback",
        "controlled_reversible_archive_and_signoff",
        "irreversible_or_prohibited_fail_closed",
    }

    assert classes["safe_replay_idempotent"]["reversible"] is True
    assert classes["safe_replay_idempotent"]["db_state_mutated"] is False
    assert classes["safe_replay_idempotent"]["requires_independent_approval"] is False

    assert classes["safe_reversible_rollback"]["reversible"] is True
    assert classes["safe_reversible_rollback"]["preserves_raw_envelopes"] is True
    assert classes["safe_reversible_rollback"]["requires_independent_approval"] is False

    controlled = classes["controlled_reversible_archive_and_signoff"]
    assert controlled["reversible"] is True
    assert controlled["requires_independent_approval"] is True
    assert controlled["requires_verified_backup_and_recovery_point"] is True
    assert controlled["requires_isolated_target"] is True

    irreversible = classes["irreversible_or_prohibited_fail_closed"]
    assert irreversible["reversible"] is False
    assert irreversible["blocked_fail_closed"] is True
    assert irreversible["history_mutation_allowed"] is False
    assert irreversible["remediation"] == "forward_repair_release_NNNN_plus_1"

    readers_doc = _load_json(READERS_PATH)
    assert set(readers_doc) == {"1", "2"}

    stages = copy.deepcopy(_load_json(CLEAN_RECEIPT_PATH)["compatibility_order"])
    assert _MOD.validate_compatibility_order(stages, active_readers=[1, 2]) == []
    stages[-1]["status"] = "applied"
    assert _MOD.validate_compatibility_order(stages, active_readers=[1, 2])
    assert _MOD.validate_compatibility_order(stages, active_readers=[2]) == []


def test_stop_condition_checklist_matches_catalog_and_runbook() -> None:
    fixture = _load_json(ST01_FIXTURE_PATH)
    runbook_text = RUNBOOK_PATH.read_text(encoding="utf-8")
    checklist = fixture["stop_condition_checklist"]
    by_id = {entry["stop_id"]: entry for entry in checklist}

    assert len(checklist) == len(_MOD.STOP_CATALOG)
    assert set(by_id) == set(_MOD.STOP_CATALOG)

    for stop_id, expected in _MOD.STOP_CATALOG.items():
        entry = by_id[stop_id]
        assert entry["gate_phase"] == expected["gate_phase"]
        assert entry["expected_disposition"] == expected["expected_disposition"]
        assert entry["owner"] == expected["owner"]
        assert entry["escalation_path"] == expected["escalation_path"]
        assert entry["approval_required_to_resume"] is expected["approval_required_to_resume"]
        assert entry["never_assumes_approval"] is True
        assert entry["expected_state_mutated"] is False
        assert stop_id in runbook_text
        assert expected["owner"] in runbook_text


# ---------------------------------------------------------------------------
# 4. ST01 tabletop scenarios, positive controls, and negative controls
# ---------------------------------------------------------------------------


def _decision_cases() -> list[dict[str, Any]]:
    return _load_json(ST01_FIXTURE_PATH)["tabletop_and_control_cases"]


@pytest.mark.parametrize("case", _decision_cases(), ids=lambda c: c["id"])
def test_st01_tabletop_positive_and_negative_decision_cases(case: dict[str, Any]) -> None:
    assert case["evaluator"] == "decision"
    res = _MOD.evaluate_deployment_and_rollback_decision(case["input"])
    assert res.decision == case["expected_decision"]
    assert res.disposition_class == case["expected_disposition"]
    assert res.stop_id == case["expected_stop_id"]
    assert res.owner == case["expected_owner"]
    assert res.escalation_path == case["expected_escalation_path"]
    assert res.state_mutated is case["expected_state_mutated"]
    assert res.operational_approval_granted is False

    if res.stop_id is not None:
        assert res.state_mutated is False
        assert res.escalation_path == _MOD.STOP_CATALOG[res.stop_id]["escalation_path"]
        assert res.owner == _MOD.STOP_CATALOG[res.stop_id]["owner"]


def _readiness_cases() -> list[dict[str, Any]]:
    return _load_json(ST01_FIXTURE_PATH)["readiness_tabletop_cases"]


@pytest.mark.parametrize("case", _readiness_cases(), ids=lambda c: c["id"])
def test_st01_readiness_tabletop_and_drain_cases(case: dict[str, Any]) -> None:
    probe = _MOD.evaluate_readiness_and_drain(case["input"])
    assert probe["liveness_status"] == case["expected_liveness_status"]
    assert probe["readiness_status"] == case["expected_readiness_status"]
    assert probe["reason"] == case["expected_reason"]
    assert probe["route_traffic"] is case["expected_route_traffic"]
    assert probe["stop_id"] == case["expected_stop_id"]
    if case["expected_reason"] == "instance_draining":
        assert probe["retryable"] is True
        assert probe["retry_after_seconds"] == 2


# ---------------------------------------------------------------------------
# 5. Architectural invariants, non-covered boundaries, and receipt mutations
# ---------------------------------------------------------------------------


def test_st01_architectural_invariants_positive_and_negative_controls() -> None:
    samples = _load_json(ST01_FIXTURE_PATH)["architectural_invariant_samples"]
    positive = copy.deepcopy(samples["positive_passive_sample"])
    assert _MOD.validate_architectural_invariants(positive) == []

    for neg in samples["negative_controls"]:
        mutated = copy.deepcopy(positive)
        mutated.update(neg["patch"])
        errors = _MOD.validate_architectural_invariants(mutated)
        assert errors, f"expected failure for {neg['id']}"
        assert any(neg["expected_error_fragment"] in err for err in errors), (neg["id"], errors)


def test_st01_non_covered_cases_explicit_and_disjoint() -> None:
    fixture = _load_json(ST01_FIXTURE_PATH)
    non_cov = fixture["non_covered_cases"]
    assert len(non_cov) >= 2
    seen_ids: set[str] = set()
    for item in non_cov:
        assert item["id"] not in seen_ids
        seen_ids.add(item["id"])
        assert item["disposition"] in ("not_run", "not_supported")
        assert item["reason"].strip()


@pytest.mark.parametrize(
    ("mutator", "expected_fragment"),
    [
        (lambda r: r["prerequisites"].__setitem__("required_grants_verified", False), "required_grants_verified"),
        (lambda r: r["prerequisites"].__setitem__("role_separation_verified", False), "role_separation_verified"),
        (lambda r: r.__setitem__("operational_approval_granted", True), "operational_approval_granted"),
        (lambda r: r.__setitem__("implicit_approval_allowed", True), "implicit_approval_allowed"),
        (lambda r: r["rollback_decision"].__setitem__("stop_owner", "SELF_OWNER"), "stop_owner mismatch"),
        (lambda r: r["rollback_decision"].__setitem__("escalation_path", "NONE"), "escalation_path mismatch"),
        (lambda r: r["rollback_decision"].__setitem__("state_mutated", True), "state_mutated=false"),
    ],
)
def test_st01_blocked_receipt_prerequisite_and_stop_mutations_fail_closed(
    mutator: Any, expected_fragment: str
) -> None:
    receipt = copy.deepcopy(_load_json(BLOCKED_RECEIPT_PATH))
    mutator(receipt)
    res = _MOD.compare_receipt_against_runbook(receipt, repo_root=ROOT)
    assert res["valid"] is False
    assert any(expected_fragment in err for err in res["errors"]), res["errors"]


def test_st01_cli_missing_receipt_and_verify_all_offline() -> None:
    missing = subprocess.run(
        [
            sys.executable,
            "-B",
            str(MOD_PATH),
            "--verify-receipt",
            "tests/fixtures/ops/e17-wp22-st01/nonexistent-receipt.json",
            "--json",
        ],
        capture_output=True,
        text=True,
        cwd=str(ROOT),
    )
    assert missing.returncode == 1
    missing_payload = json.loads(missing.stdout)
    assert missing_payload["valid"] is False
    assert missing_payload["stop_id"] == "STOP-MISSING-RECEIPT"
    assert missing_payload["owner"] == "DEVOPS_ENGINEER"
    assert missing_payload["escalation_path"] == "RELEASE_MANAGER"

    ok = subprocess.run(
        [sys.executable, "-B", str(MOD_PATH), "--verify-all", "--json"],
        capture_output=True,
        text=True,
        cwd=str(ROOT),
    )
    assert ok.returncode == 0, ok.stderr
    ok_payload = json.loads(ok.stdout)
    assert ok_payload["valid"] is True
    assert ok_payload["cases_total"] == ok_payload["cases_passed"] == 11
