"""Offline stdlib-only contract tests for UAD-E19-WP10-T01 (#1419) and ST01 (#1440).

Verifies ``docs/runbooks/deploy.md``, ``ops/deployment/e19_wp10_write_repeatable_staged_rollout.py``,
and ``tests/fixtures/release/e19-wp10/`` against repository migration, overlay-validation,
and three-collection contracts:

  - Pinned artifact IDs, container image digests, source-pinned repo digests, and
    deterministic migration checksums (zero floating tags).
  - Database preflight and schema-mismatch gates preventing promotion while
    recording verifiable image and migration digests.
  - Pre-promotion explicit previous image, previous migration, and recovery choice.
  - ST01 environment-marker dry-run against fixture namespace asserting all
    selectors resolve to scratch and production targets are rejected fail-closed.
  - Disposable deployment walkthroughs for both clean success and incompatible
    migration cases, plus all rollback stop points and smoke checks.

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
assert (ROOT / "packages").is_dir(), "repo root marker missing"

RUNBOOK_PATH = ROOT / "docs" / "runbooks" / "deploy.md"
MOD_PATH = ROOT / "ops" / "deployment" / "e19_wp10_write_repeatable_staged_rollout.py"
FIXTURES_DIR = ROOT / "tests" / "fixtures" / "release" / "e19-wp10"
CLEAN_RECEIPT_PATH = FIXTURES_DIR / "clean-rollout-receipt.json"
BLOCKED_RECEIPT_PATH = FIXTURES_DIR / "incompatible-migration-receipt.json"
MARKERS_DRY_RUN_PATH = FIXTURES_DIR / "environment-markers-dry-run.json"
CASES_PATH = FIXTURES_DIR / "rollout-cases.json"

_SPEC = importlib.util.spec_from_file_location(
    "e19_wp10_write_repeatable_staged_rollout", MOD_PATH
)
assert _SPEC is not None and _SPEC.loader is not None
mod = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = mod
_SPEC.loader.exec_module(mod)


def _load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# 1. Deliverables layout, uniqueness, and runbook parity
# ---------------------------------------------------------------------------


def test_deliverables_exist_unique_and_no_init_py() -> None:
    assert RUNBOOK_PATH.is_file()
    assert MOD_PATH.is_file()
    assert CLEAN_RECEIPT_PATH.is_file()
    assert BLOCKED_RECEIPT_PATH.is_file()
    assert MARKERS_DRY_RUN_PATH.is_file()
    assert CASES_PATH.is_file()

    assert not (ROOT / "db").exists()
    assert not (ROOT / "docs" / "runbooks" / "__init__.py").exists()
    assert not (ROOT / "ops" / "deployment" / "__init__.py").exists()
    assert not (FIXTURES_DIR / "__init__.py").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()

    for filename in (Path(__file__).name, MOD_PATH.name):
        matches = [p for p in ROOT.rglob(filename) if ".git" not in p.parts]
        assert len(matches) == 1, f"expected globally unique {filename}, found {matches}"


def test_runbook_parity_links_and_migration_checksums() -> None:
    assert mod.verify_runbook_parity(ROOT) == []


# ---------------------------------------------------------------------------
# 2. Disposable walkthrough receipts (success + incompatible migration)
# ---------------------------------------------------------------------------


def test_clean_rollout_receipt_passes_and_records_verifiable_digests() -> None:
    clean = _load_json(CLEAN_RECEIPT_PATH)
    res = mod.verify_receipt(clean, repo_root=ROOT)
    assert res["valid"] is True, res["findings"]
    assert res["evaluated"]["promoted"] is True
    assert res["evaluated"]["disposition"] == "observed_pass"
    assert res["evaluated"]["recovery_choice"] == "app_rollback_only"
    assert clean["operational_approval_granted"] is False
    assert len(res["evaluated"]["recorded_migration_digests"]) == 2
    assert {m["release_id"] for m in res["evaluated"]["recorded_migration_digests"]} == {
        "0001",
        "0002",
    }


def test_incompatible_migration_receipt_blocks_promotion_fail_closed() -> None:
    blocked = _load_json(BLOCKED_RECEIPT_PATH)
    res = mod.verify_receipt(blocked, repo_root=ROOT)
    assert res["valid"] is True, res["findings"]
    assert res["evaluated"]["promoted"] is False
    assert res["evaluated"]["state_mutated"] is False
    assert res["evaluated"]["disposition"] == "expected_fail_blocked"
    assert res["evaluated"]["stop_id"] == "STOP-SCHEMA-MISMATCH"
    assert res["evaluated"]["last_compatible_migration"] == "0002_display_name_expand"
    assert res["evaluated"]["recovery_choice"] == "app_rollback_and_db_restore"


def test_rollout_cases_fixture_matrix() -> None:
    report = mod.verify_all(ROOT)
    assert report["valid"] is True, report


# ---------------------------------------------------------------------------
# 3. ST01: Environment markers dry-run & non-production enforcement
# ---------------------------------------------------------------------------


def test_st01_environment_markers_dry_run_resolves_all_to_scratch() -> None:
    markers = _load_json(MARKERS_DRY_RUN_PATH)
    res = mod.dry_run_environment_markers(markers)
    assert res["valid"] is True, res["findings"]
    assert res["all_resolved_to_scratch"] is True
    assert res["production_targeted"] is False
    assert len(res["checked_selectors"]) == len(mod.REQUIRED_SELECTOR_NAMES)


@pytest.mark.parametrize(
    ("selector_name", "bad_value"),
    [
        ("environment", "production"),
        ("namespace", "uad-prod"),
        ("git_branch", "main"),
        ("overlay_path", "config/overlays/production.json"),
        ("secret_refs", ["secretref://production/db-dsn/user-data-dummy#v1"]),
        ("database_target", "uad_prod"),
        ("endpoint_hosts", ["api.prod.uad.example"]),
        ("collector_cohort", "live-user-devices"),
        (
            "operational_approval",
            {"operational_approval_granted": True, "implicit_approval_allowed": False},
        ),
    ],
)
def test_st01_environment_marker_production_targets_fail_closed(
    selector_name: str, bad_value: object
) -> None:
    markers = _load_json(MARKERS_DRY_RUN_PATH)
    for entry in markers["selectors"]:
        if entry["selector"] == selector_name:
            entry["resolved_value"] = bad_value
    res = mod.dry_run_environment_markers(markers)
    assert res["valid"] is False
    assert res["all_resolved_to_scratch"] is False
    assert res["production_targeted"] is True


# ---------------------------------------------------------------------------
# 4. Schema mismatch, ledger drift, approval, config, and artifact gates
# ---------------------------------------------------------------------------


def test_schema_mismatch_gates_prevent_proceeding() -> None:
    base = _load_json(CLEAN_RECEIPT_PATH)

    # 1) Attempting 0003 contract while reader 1 is still active -> GateError.
    m1 = copy.deepcopy(base)
    m1["migration_preflight"] = {
        "applied_ids": ["0001", "0002"],
        "direction": "up",
        "target_id": "0003",
        "active_readers": [1, 2],
        "approvals": ["up:0003:c87883f59e3924d1"],
    }
    res1 = mod.evaluate_staged_rollout(m1, repo_root=ROOT)
    assert res1["promoted"] is False
    assert res1["state_mutated"] is False
    assert res1["stop_id"] == "STOP-SCHEMA-MISMATCH"

    # 2) Attempting rollback 0002 -> 0001 while reader 2 is active -> GateError.
    m2 = copy.deepcopy(base)
    m2["migration_preflight"] = {
        "applied_ids": ["0001", "0002"],
        "direction": "down",
        "target_id": "0001",
        "active_readers": [2],
        "approvals": [],
    }
    res2 = mod.evaluate_staged_rollout(m2, repo_root=ROOT)
    assert res2["promoted"] is False
    assert res2["state_mutated"] is False
    assert res2["stop_id"] == "STOP-SCHEMA-MISMATCH"

    # 3) /readyz 503 old_schema_revision -> blocked.
    m3 = copy.deepcopy(base)
    m3["readiness"] = {
        "liveness_status": 200,
        "readiness_status": 503,
        "readiness_reason": "old_schema_revision",
        "candidate_traffic_before_ready": 0,
    }
    res3 = mod.evaluate_staged_rollout(m3, repo_root=ROOT)
    assert res3["promoted"] is False
    assert res3["state_mutated"] is False
    assert res3["stop_id"] == "STOP-SCHEMA-MISMATCH"

    # 4) Unready candidate receiving traffic -> blocked.
    m4 = copy.deepcopy(base)
    m4["readiness"]["candidate_traffic_before_ready"] = 3
    res4 = mod.evaluate_staged_rollout(m4, repo_root=ROOT)
    assert res4["promoted"] is False
    assert res4["stop_id"] == "STOP-SCHEMA-MISMATCH"


def test_contract_0003_requires_drained_readers_and_content_bound_approval() -> None:
    base = _load_json(CLEAN_RECEIPT_PATH)

    # Drained to reader [2], but missing approval token -> STOP-MISSING-HUMAN-APPROVAL.
    missing_approval = copy.deepcopy(base)
    missing_approval["migration_preflight"] = {
        "applied_ids": ["0001", "0002"],
        "direction": "up",
        "target_id": "0003",
        "active_readers": [2],
        "approvals": [],
    }
    res_no_tok = mod.evaluate_staged_rollout(missing_approval, repo_root=ROOT)
    assert res_no_tok["promoted"] is False
    assert res_no_tok["state_mutated"] is False
    assert res_no_tok["stop_id"] == "STOP-MISSING-HUMAN-APPROVAL"

    # Drained to reader [2] WITH exact content-bound token -> passes and records 0003 digest.
    approved = copy.deepcopy(missing_approval)
    approved["migration_preflight"]["approvals"] = ["up:0003:c87883f59e3924d1"]
    res_ok = mod.evaluate_staged_rollout(approved, repo_root=ROOT)
    assert res_ok["promoted"] is True
    assert res_ok["disposition"] == "observed_pass"
    assert [m["release_id"] for m in res_ok["recorded_migration_digests"]] == [
        "0001",
        "0002",
        "0003",
    ]


def test_ledger_drift_and_target_checksum_mismatch_fail_closed() -> None:
    base = _load_json(CLEAN_RECEIPT_PATH)

    drifted = copy.deepcopy(base)
    drifted["migration_preflight"]["ledger_tampered"] = True
    res_drift = mod.evaluate_staged_rollout(drifted, repo_root=ROOT)
    assert res_drift["promoted"] is False
    assert res_drift["stop_id"] == "STOP-LEDGER-DRIFT"

    bad_target_sum = copy.deepcopy(base)
    bad_target_sum["migration_preflight"]["expected_target_checksum"] = "sha256:" + "0" * 64
    res_sum = mod.evaluate_staged_rollout(bad_target_sum, repo_root=ROOT)
    assert res_sum["promoted"] is False
    assert res_sum["stop_id"] == "STOP-LEDGER-DRIFT"


def test_missing_rollback_choice_and_artifact_config_gates_fail_closed() -> None:
    base = _load_json(CLEAN_RECEIPT_PATH)

    # Missing recovery choice before promotion -> STOP-MISSING-ROLLBACK-CHOICE.
    no_choice = copy.deepcopy(base)
    no_choice["rollback_anchor"]["migration_recovery_choice"] = ""
    res_choice = mod.evaluate_staged_rollout(no_choice, repo_root=ROOT)
    assert res_choice["promoted"] is False
    assert res_choice["stop_id"] == "STOP-MISSING-ROLLBACK-CHOICE"

    # Non-isolated restore target -> STOP-MISSING-ROLLBACK-CHOICE.
    bad_restore = copy.deepcopy(base)
    bad_restore["rollback_anchor"]["isolated_restore_target"] = "uad_prod"
    res_restore = mod.evaluate_staged_rollout(bad_restore, repo_root=ROOT)
    assert res_restore["promoted"] is False
    assert res_restore["stop_id"] == "STOP-MISSING-ROLLBACK-CHOICE"

    # Floating :latest tag -> STOP-ARTIFACT-DIGEST-MISMATCH.
    floating = copy.deepcopy(base)
    floating["candidates"]["api"]["image_ref"] = "uad-api:latest"
    res_float = mod.evaluate_staged_rollout(floating, repo_root=ROOT)
    assert res_float["promoted"] is False
    assert res_float["stop_id"] == "STOP-ARTIFACT-DIGEST-MISMATCH"

    # Pinned input digest tamper -> STOP-ARTIFACT-DIGEST-MISMATCH.
    bad_pin = copy.deepcopy(base)
    bad_pin["input_digests"]["schemas/observations/v1.json"] = "sha256:" + "f" * 64
    res_pin = mod.evaluate_staged_rollout(bad_pin, repo_root=ROOT)
    assert res_pin["promoted"] is False
    assert res_pin["stop_id"] == "STOP-ARTIFACT-DIGEST-MISMATCH"

    # Missing overlay file -> STOP-CONFIG-INVALID.
    bad_overlay = copy.deepcopy(base)
    bad_overlay["overlay_path"] = "config/overlays/does-not-exist.json"
    res_cfg = mod.evaluate_staged_rollout(bad_overlay, repo_root=ROOT)
    assert res_cfg["promoted"] is False
    assert res_cfg["stop_id"] == "STOP-CONFIG-INVALID"


def test_smoke_and_architectural_invariants_fail_closed() -> None:
    base = _load_json(CLEAN_RECEIPT_PATH)

    for smoke_name in mod.REQUIRED_SMOKE_CHECKS:
        bad = copy.deepcopy(base)
        bad["smoke_checks"][smoke_name] = False
        res = mod.evaluate_staged_rollout(bad, repo_root=ROOT)
        assert res["promoted"] is False
        assert res["stop_id"] == "STOP-SMOKE-FAILED"

    for inv_key, bad_val in (
        ("three_collections_separated", False),
        ("unit_records_in_user_data_only", False),
        ("source_payload_lineage_preserved", False),
        ("unverified_fields_explicit", False),
        ("passive_discovery_only", False),
        ("compute_opt_in_default", True),
    ):
        bad = copy.deepcopy(base)
        bad["architectural_invariants"][inv_key] = bad_val
        res = mod.evaluate_staged_rollout(bad, repo_root=ROOT)
        assert res["promoted"] is False
        assert res["stop_id"] == "STOP-SMOKE-FAILED"


def test_receipt_tampering_and_exclusions_fail_closed() -> None:
    clean = _load_json(CLEAN_RECEIPT_PATH)

    tampered_mig = copy.deepcopy(clean)
    tampered_mig["recorded_digests"]["migrations"][0]["checksum"] = "sha256:" + "0" * 64
    res_mig = mod.verify_receipt(tampered_mig, repo_root=ROOT)
    assert res_mig["valid"] is False
    assert "recorded_migration_digest_mismatch" in str(res_mig["findings"])

    bad_excl = copy.deepcopy(clean)
    bad_excl["non_covered_cases"] = []
    res_excl = mod.verify_receipt(bad_excl, repo_root=ROOT)
    assert res_excl["valid"] is False
    assert any("missing_from_non_covered_cases" in f for f in res_excl["findings"])

    bad_op_approval = copy.deepcopy(clean)
    bad_op_approval["operational_approval_granted"] = True
    res_op = mod.verify_receipt(bad_op_approval, repo_root=ROOT)
    assert res_op["valid"] is False


# ---------------------------------------------------------------------------
# 5. Live CLI execution of verifier, overlay validator, and migrate check
# ---------------------------------------------------------------------------


def test_offline_cli_tools_execute_cleanly() -> None:
    proc_verify = subprocess.run(
        [sys.executable, "-B", str(MOD_PATH), "--verify-all", "--json"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_verify.returncode == 0, proc_verify.stderr
    assert json.loads(proc_verify.stdout)["valid"] is True

    proc_markers = subprocess.run(
        [
            sys.executable,
            "-B",
            str(MOD_PATH),
            "--dry-run-env-markers",
            str(MARKERS_DRY_RUN_PATH),
            "--json",
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_markers.returncode == 0, proc_markers.stderr
    assert json.loads(proc_markers.stdout)["all_resolved_to_scratch"] is True

    proc_overlay = subprocess.run(
        [
            sys.executable,
            "-B",
            str(mod.OVERLAY_VALIDATOR_PATH),
            "--overlay",
            str(ROOT / "config" / "overlays" / "staging.json"),
            "--json",
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_overlay.returncode == 0, proc_overlay.stderr
    assert json.loads(proc_overlay.stdout)["valid"] is True

    proc_mig = subprocess.run(
        [
            sys.executable,
            "-B",
            str(mod.MIGRATE_PATH),
            "check",
            "--releases",
            str(mod.SYNTHETIC_RELEASES_DIR),
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_mig.returncode == 0, proc_mig.stderr
    assert "3 releases valid" in proc_mig.stdout
