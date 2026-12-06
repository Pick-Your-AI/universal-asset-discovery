"""Contract tests for rollback decision tree and evidence (UAD-E20-WP11-T01, #1478).

Covers UAD-E20-WP11-T01, ST01 (#1505), and ST02 (#1506):
- Validates docs/release/rollback.md and tests/fixtures/release/e20-wp11/receipt.json;
- Independently compares the deterministic decision tree against every scenario
  recorded in receipt.json (including unknown, rejected, not_run, and not_supported);
- Executes a disposable offline SQLite staging upgrade with a forced failed smoke
  check, verifies human-approval and backup-checksum fail-closed gates, restores
  from a verified disposable backup, and reconciles counters, schema versions,
  three-schema boundaries, source payload lineage, and passive-discovery opt-in.
"""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import re
import sqlite3

import pytest

ROOT = Path(__file__).resolve().parents[2]
RUNBOOK_PATH = ROOT / "docs" / "release" / "rollback.md"
RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp11" / "receipt.json"
RECEIPT = json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))

SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")

DISPOSITIONS = (
    "observed_pass",
    "expected_fail_blocked",
    "not_run",
    "not_supported",
)
DISPOSABLE_ENVIRONMENTS = ("staging_disposable", "local_lab_synthetic")
KNOWN_COMPATIBILITY_STATES = ("compatible", "additive_expand", "incompatible_contract")
THREE_SCHEMAS = ("user_data", "hardware_catalog", "software_catalog")
REQUIRED_INPUT_PATHS = (
    "schemas/observations/v1.json",
    "tests/fixtures/observations/dual-source.json",
    "docs/architecture/three-collections.md",
)
DECISION_NAMES = (
    "block_out_of_scope",
    "block_invalid_input",
    "block_unknown_compatibility",
    "no_action_healthy",
    "app_rollback_only",
    "db_roll_forward",
    "block_awaiting_human_approval",
    "block_unverified_recovery_point",
    "app_rollback_and_db_restore",
)


class RollbackGateError(RuntimeError):
    """Fail-closed error raised when a rollback or restore gate blocks execution."""


def sha256_of_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def sha256_of_path(path: Path) -> str:
    return sha256_of_bytes(path.read_bytes())


def _has_independent_human_approval(approval: dict | None) -> bool:
    if not isinstance(approval, dict) or approval.get("approved") is not True:
        return False
    approver = str(approval.get("approver_role", "")).strip()
    operator = str(approval.get("operator_role", "")).strip()
    if not approver or not operator:
        return False
    return approver != operator


def evaluate_rollback_decision(scenario: dict) -> dict:
    """Deterministic rollback decision tree matching docs/release/rollback.md.

    Pure and side-effect free: never mutates state and never grants operational approval.
    """
    if not isinstance(scenario, dict):
        return {
            "decision": "block_invalid_input",
            "rule": "input_integrity",
            "disposition_class": "expected_fail_blocked",
            "violations": ["invalid_scenario"],
            "operational_approval_granted": False,
        }

    env = scenario.get("environment")
    if env not in DISPOSABLE_ENVIRONMENTS:
        return {
            "decision": "block_out_of_scope",
            "rule": "scope_guard",
            "disposition_class": "not_supported",
            "violations": [f"unsupported_environment:{env}"],
            "operational_approval_granted": False,
        }

    last_digest = str(scenario.get("last_compatible_digest", ""))
    if not SHA256_RE.fullmatch(last_digest) or scenario.get("input_digests_verified") is not True:
        violations = []
        if not SHA256_RE.fullmatch(last_digest):
            violations.append("invalid_last_compatible_digest")
        if scenario.get("input_digests_verified") is not True:
            violations.append("input_digest_mismatch")
        return {
            "decision": "block_invalid_input",
            "rule": "input_integrity",
            "disposition_class": "expected_fail_blocked",
            "violations": violations,
            "operational_approval_granted": False,
        }

    compat = scenario.get("schema_compatibility")
    if compat not in KNOWN_COMPATIBILITY_STATES:
        return {
            "decision": "block_unknown_compatibility",
            "rule": "unknown_compatibility",
            "disposition_class": "expected_fail_blocked",
            "violations": [f"unknown_schema_compatibility:{compat}"],
            "operational_approval_granted": False,
        }

    smoke_ok = scenario.get("smoke_check_passed") is True
    if smoke_ok and compat != "incompatible_contract":
        return {
            "decision": "no_action_healthy",
            "rule": "healthy_release",
            "disposition_class": "observed_pass",
            "violations": [],
            "operational_approval_granted": False,
        }

    if compat in ("compatible", "additive_expand"):
        return {
            "decision": "app_rollback_only",
            "rule": "compatible_app_rollback",
            "disposition_class": "observed_pass",
            "violations": [],
            "operational_approval_granted": False,
        }

    destructive = scenario.get("destructive_reversal_required") is True
    human_approved = _has_independent_human_approval(scenario.get("human_approval"))

    if scenario.get("roll_forward_available") is True and scenario.get("roll_forward_verified") is True:
        if destructive and not human_approved:
            return {
                "decision": "block_awaiting_human_approval",
                "rule": "human_approval_gate",
                "disposition_class": "expected_fail_blocked",
                "violations": ["missing_independent_human_approval"],
                "operational_approval_granted": False,
            }
        return {
            "decision": "db_roll_forward",
            "rule": "explicit_roll_forward",
            "disposition_class": "observed_pass",
            "violations": [],
            "operational_approval_granted": False,
        }

    if destructive and not human_approved:
        return {
            "decision": "block_awaiting_human_approval",
            "rule": "human_approval_gate",
            "disposition_class": "expected_fail_blocked",
            "violations": ["missing_independent_human_approval"],
            "operational_approval_granted": False,
        }

    backup_digest = str(scenario.get("backup_digest", ""))
    if (
        scenario.get("backup_verified") is not True
        or not SHA256_RE.fullmatch(backup_digest)
        or scenario.get("recovery_point_verified") is not True
    ):
        violations = []
        if scenario.get("backup_verified") is not True:
            violations.append("unverified_backup")
        if not SHA256_RE.fullmatch(backup_digest):
            violations.append("invalid_backup_digest")
        if scenario.get("recovery_point_verified") is not True:
            violations.append("unverified_recovery_point")
        return {
            "decision": "block_unverified_recovery_point",
            "rule": "backup_recovery_gate",
            "disposition_class": "expected_fail_blocked",
            "violations": violations,
            "operational_approval_granted": False,
        }

    return {
        "decision": "app_rollback_and_db_restore",
        "rule": "verified_restore_branch",
        "disposition_class": "observed_pass",
        "violations": [],
        "operational_approval_granted": False,
    }


def validate_rollback_receipt(receipt: dict, *, root: Path = ROOT) -> list[str]:
    """Validate receipt integrity, pinned digests, negative controls, and exclusions."""
    problems: list[str] = []
    if not isinstance(receipt, dict):
        return ["receipt_must_be_object"]

    if receipt.get("owner") != "RELEASE_MANAGER":
        problems.append("invalid_owner")
    if not str(receipt.get("version", "")).strip():
        problems.append("missing_version")
    if not str(receipt.get("candidate_version", "")).strip():
        problems.append("missing_candidate_version")
    if receipt.get("environment") not in DISPOSABLE_ENVIRONMENTS:
        problems.append("non_disposable_environment")
    if receipt.get("operational_approval_granted") is not False:
        problems.append("operational_approval_must_be_false")
    if receipt.get("implicit_approval_allowed") is not False:
        problems.append("implicit_approval_must_be_false")

    commit_sha = str((receipt.get("source") or {}).get("commit_sha", ""))
    if not COMMIT_SHA_RE.fullmatch(commit_sha):
        problems.append("invalid_source_commit_sha")

    input_digests = receipt.get("input_digests") or {}
    for rel_path in REQUIRED_INPUT_PATHS:
        recorded = input_digests.get(rel_path)
        if not recorded:
            problems.append(f"missing_input_digest:{rel_path}")
            continue
        target = root / rel_path
        if not target.is_file():
            problems.append(f"missing_input_file:{rel_path}")
            continue
        if not SHA256_RE.fullmatch(str(recorded)) or sha256_of_path(target) != recorded:
            problems.append(f"input_digest_mismatch:{rel_path}")

    anchor = receipt.get("rollback_anchor") or {}
    if not SHA256_RE.fullmatch(str(anchor.get("last_compatible_digest", ""))):
        problems.append("invalid_last_compatible_digest")
    backup = anchor.get("backup") or {}
    if not SHA256_RE.fullmatch(str(backup.get("backup_digest", ""))):
        problems.append("invalid_backup_digest")
    if backup.get("verified") is not True or backup.get("disposable") is not True:
        problems.append("backup_must_be_verified_and_disposable")
    rp = anchor.get("recovery_point") or {}
    if not rp.get("recovery_point_id") or not rp.get("lsn") or rp.get("verified") is not True:
        problems.append("invalid_or_unverified_recovery_point")

    approval = receipt.get("destructive_reversal_approval") or {}
    if approval.get("operational_approval_granted") is not False:
        problems.append("approval_must_not_grant_operational_approval")
    if approval.get("required") is True:
        if not _has_independent_human_approval(approval) or approval.get("separate_from_operator") is not True:
            problems.append("missing_independent_human_approval")

    checks = receipt.get("checks") or []
    if not checks:
        problems.append("missing_checks")

    non_covered = receipt.get("non_covered_cases") or []
    if not non_covered:
        problems.append("missing_non_covered_cases")
    non_covered_text = "\n".join(str(item) for item in non_covered).lower()

    for check in checks:
        cid = str(check.get("id", ""))
        kind = check.get("kind")
        expected = check.get("expected_disposition")
        actual = check.get("actual_disposition")
        if expected not in DISPOSITIONS or actual not in DISPOSITIONS:
            problems.append(f"invalid_disposition:{cid}")
        if check.get("operational_approval_granted") is not False:
            problems.append(f"check_granted_operational_approval:{cid}")
        if kind == "positive" and actual != "observed_pass":
            problems.append(f"positive_control_not_passed:{cid}")
        if kind == "negative_control" and actual != "expected_fail_blocked":
            problems.append(f"negative_control_failed_to_block:{cid}")
        if actual == "not_run" and "not_run" not in non_covered_text:
            problems.append(f"undocumented_not_run:{cid}")
        if actual == "not_supported" and "not_supported" not in non_covered_text:
            problems.append(f"undocumented_not_supported:{cid}")
        scenario = check.get("input_scenario")
        if scenario is not None:
            evaluated = evaluate_rollback_decision(scenario)
            if evaluated["decision"] != check.get("observed_decision"):
                problems.append(
                    f"decision_mismatch:{cid}:{evaluated['decision']}!={check.get('observed_decision')}"
                )

    recon = receipt.get("reconciliation") or {}
    if recon.get("reconciled") is not True:
        problems.append("reconciliation_not_completed")
    if recon.get("pre_upgrade_schema_versions") != recon.get("post_restore_schema_versions"):
        problems.append("schema_versions_not_reconciled")
    if recon.get("pre_upgrade_counters") != recon.get("post_restore_counters"):
        problems.append("counters_not_reconciled")
    if not all((recon.get("invariants") or {}).values()):
        problems.append("architectural_invariants_failed")

    return problems


# ---------------------------------------------------------------------------
# Disposable offline SQLite staging upgrade & restore reconciliation harness
# ---------------------------------------------------------------------------

def _init_disposable_staging_db(db_path: Path) -> None:
    """Seed disposable staging DB representing the three independent collections."""
    conn = sqlite3.connect(db_path)
    try:
        cur = conn.cursor()
        cur.executescript(
            """
            CREATE TABLE schema_versions (
                schema_name TEXT PRIMARY KEY,
                version TEXT NOT NULL
            );
            CREATE TABLE user_data_observations (
                observation_id TEXT PRIMARY KEY,
                device_id TEXT NOT NULL,
                source_id TEXT NOT NULL,
                source_record_id TEXT NOT NULL,
                raw_value TEXT NOT NULL,
                normalized_value TEXT NOT NULL,
                unverified_fields TEXT NOT NULL,
                passive_discovery_only INTEGER NOT NULL CHECK (passive_discovery_only IN (0, 1)),
                compute_opt_in INTEGER NOT NULL CHECK (compute_opt_in IN (0, 1))
            );
            CREATE TABLE hardware_catalog_products (
                catalog_id TEXT PRIMARY KEY,
                manufacturer TEXT NOT NULL,
                model TEXT NOT NULL,
                revision TEXT NOT NULL
            );
            CREATE TABLE software_catalog_packages (
                package_id TEXT PRIMARY KEY,
                publisher TEXT NOT NULL,
                product TEXT NOT NULL,
                version TEXT NOT NULL
            );
            """
        )
        cur.executemany(
            "INSERT INTO schema_versions (schema_name, version) VALUES (?, ?)",
            [
                ("user_data", "1.2.0"),
                ("hardware_catalog", "1.1.0"),
                ("software_catalog", "1.1.0"),
            ],
        )
        cur.executemany(
            """
            INSERT INTO user_data_observations (
                observation_id, device_id, source_id, source_record_id,
                raw_value, normalized_value, unverified_fields,
                passive_discovery_only, compute_opt_in
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    "obs-synthetic-001",
                    "dev-synthetic-001",
                    "src-boinc-synthetic",
                    "rec-boinc-001",
                    '{"cpu":"synthetic-ryzen","serial":"synthetic-unit-001"}',
                    '{"cpu_family":"synthetic-x86_64"}',
                    '["stepping"]',
                    1,
                    0,
                ),
                (
                    "obs-synthetic-002",
                    "dev-synthetic-001",
                    "src-fah-synthetic",
                    "rec-fah-001",
                    '{"gpu":"synthetic-gpu","slot":"0"}',
                    '{"gpu_vendor":"synthetic-vendor"}',
                    '["vram_revision"]',
                    1,
                    0,
                ),
            ],
        )
        cur.execute(
            "INSERT INTO hardware_catalog_products VALUES (?, ?, ?, ?)",
            ("hw-synthetic-001", "ExampleSilicon", "SynthCPU-9000", "unknown"),
        )
        cur.execute(
            "INSERT INTO software_catalog_packages VALUES (?, ?, ?, ?)",
            ("sw-synthetic-001", "ExampleOrg", "SynthClient", "1.0.0-synthetic"),
        )
        conn.commit()
    finally:
        conn.close()


def _snapshot_metrics(db_path: Path) -> dict:
    conn = sqlite3.connect(db_path)
    try:
        cur = conn.cursor()
        versions = dict(cur.execute("SELECT schema_name, version FROM schema_versions").fetchall())
        counters = {
            "user_data_observations": cur.execute("SELECT COUNT(*) FROM user_data_observations").fetchone()[0],
            "hardware_catalog_products": cur.execute("SELECT COUNT(*) FROM hardware_catalog_products").fetchone()[0],
            "software_catalog_packages": cur.execute("SELECT COUNT(*) FROM software_catalog_packages").fetchone()[0],
        }
        obs_rows = cur.execute(
            "SELECT observation_id, source_id, source_record_id, raw_value, unverified_fields, "
            "passive_discovery_only, compute_opt_in FROM user_data_observations ORDER BY observation_id"
        ).fetchall()
        hw_cols = [row[1] for row in cur.execute("PRAGMA table_info(hardware_catalog_products)").fetchall()]
        sw_cols = [row[1] for row in cur.execute("PRAGMA table_info(software_catalog_packages)").fetchall()]
        return {
            "schema_versions": versions,
            "counters": counters,
            "obs_rows": obs_rows,
            "hw_cols": hw_cols,
            "sw_cols": sw_cols,
        }
    finally:
        conn.close()


def _apply_incompatible_staging_upgrade(db_path: Path) -> None:
    """Simulate an incompatible 2.0.0 contract upgrade that mutates schemas and rows."""
    conn = sqlite3.connect(db_path)
    try:
        cur = conn.cursor()
        cur.execute("UPDATE schema_versions SET version = '2.0.0'")
        cur.execute("DELETE FROM user_data_observations WHERE observation_id = 'obs-synthetic-002'")
        cur.execute("INSERT INTO hardware_catalog_products VALUES ('hw-bad-v2', 'Example', 'BadModel', 'r2')")
        conn.commit()
    finally:
        conn.close()


def _restore_disposable_backup(
    *,
    backup_bytes: bytes,
    expected_backup_digest: str,
    restore_target: Path,
    scenario: dict,
) -> dict:
    """Run decision gate first; fail closed on block or digest mismatch, else restore."""
    decision = evaluate_rollback_decision(scenario)
    if decision["decision"] != "app_rollback_and_db_restore":
        raise RollbackGateError(f"blocked by decision tree: {decision['decision']}")

    actual_digest = sha256_of_bytes(backup_bytes)
    if actual_digest != expected_backup_digest:
        raise RollbackGateError(f"backup digest mismatch: {actual_digest} != {expected_backup_digest}")

    restore_target.write_bytes(backup_bytes)
    return {
        "decision": decision["decision"],
        "restored_app_digest": scenario["last_compatible_digest"],
        "restored_backup_digest": actual_digest,
        "metrics": _snapshot_metrics(restore_target),
    }


# ---------------------------------------------------------------------------
# Contract tests
# ---------------------------------------------------------------------------

def test_receipt_metadata_ownership_and_no_operational_approval() -> None:
    assert RECEIPT["work_item"] == "UAD-E20-WP11-T01"
    assert RECEIPT["subtasks"] == ["UAD-E20-WP11-T01-ST01", "UAD-E20-WP11-T01-ST02"]
    assert RECEIPT["owner"] == "RELEASE_MANAGER"
    assert RECEIPT["environment"] == "staging_disposable"
    assert RECEIPT["operational_approval_granted"] is False
    assert RECEIPT["implicit_approval_allowed"] is False
    assert COMMIT_SHA_RE.fullmatch(RECEIPT["source"]["commit_sha"])
    assert RECEIPT["overall_decision"] == "synthetic_rollback_evidence_recorded_no_operational_approval"


def test_receipt_validates_cleanly_including_pinned_repo_digests() -> None:
    assert validate_rollback_receipt(copy.deepcopy(RECEIPT)) == []


def test_runbook_documents_all_dispositions_decisions_and_three_schemas() -> None:
    text = RUNBOOK_PATH.read_text(encoding="utf-8")
    for disposition in DISPOSITIONS:
        assert disposition in text, disposition
    for decision in DECISION_NAMES:
        assert decision in text, decision
    for schema_name in THREE_SCHEMAS:
        assert schema_name in text, schema_name
    assert "tests/fixtures/release/e20-wp11/receipt.json" in text
    assert "operational_approval_granted: false" in text


def test_independent_decision_comparison_against_receipt_including_unknown_and_rejected() -> None:
    by_id = {check["id"]: check for check in RECEIPT["checks"]}

    for check_id, check in by_id.items():
        scenario = check["input_scenario"]
        if scenario is None:
            assert check["actual_disposition"] == "not_run"
            continue
        evaluated = evaluate_rollback_decision(scenario)
        assert evaluated["decision"] == check["expected_decision"], check_id
        assert evaluated["decision"] == check["observed_decision"], check_id
        assert evaluated["disposition_class"] == check["actual_disposition"], check_id
        assert evaluated["operational_approval_granted"] is False

    # Specifically verify unknown compatibility and rejected/out-of-scope cases.
    assert by_id["neg-unknown-compatibility-rejected"]["observed_decision"] == "block_unknown_compatibility"
    assert by_id["neg-unknown-compatibility-rejected"]["actual_disposition"] == "expected_fail_blocked"
    assert by_id["not-supported-prod-live-telemetry-rollback"]["observed_decision"] == "block_out_of_scope"
    assert by_id["not-supported-prod-live-telemetry-rollback"]["actual_disposition"] == "not_supported"
    assert by_id["not-run-live-postgres-ha-failover"]["actual_disposition"] == "not_run"


def test_failed_negative_control_or_tampered_digest_blocks_receipt() -> None:
    bad_neg = copy.deepcopy(RECEIPT)
    bad_neg["checks"][3]["actual_disposition"] = "observed_pass"
    problems = validate_rollback_receipt(bad_neg)
    assert any(p.startswith("negative_control_failed_to_block:") for p in problems)

    bad_digest = copy.deepcopy(RECEIPT)
    bad_digest["input_digests"]["schemas/observations/v1.json"] = "sha256:" + "ab" * 32
    problems = validate_rollback_receipt(bad_digest)
    assert "input_digest_mismatch:schemas/observations/v1.json" in problems


def test_decision_tree_boundary_cases() -> None:
    base = copy.deepcopy(RECEIPT["checks"][2]["input_scenario"])

    # Healthy smoke check with compatible schema needs no rollback.
    healthy = {**base, "smoke_check_passed": True, "schema_compatibility": "compatible"}
    assert evaluate_rollback_decision(healthy)["decision"] == "no_action_healthy"

    # Healthy smoke check still does not mask an incompatible_contract state.
    incompat_healthy = {**base, "smoke_check_passed": True, "schema_compatibility": "incompatible_contract"}
    assert evaluate_rollback_decision(incompat_healthy)["decision"] == "app_rollback_and_db_restore"

    # Compatible change rolls back app only.
    compat = {**base, "schema_compatibility": "compatible"}
    assert evaluate_rollback_decision(compat)["decision"] == "app_rollback_only"

    # Self-approval (operator == approver) must fail closed for destructive reversal.
    self_approved = {
        **base,
        "human_approval": {
            "approved": True,
            "approver_role": "DEVOPS_ENGINEER",
            "operator_role": "DEVOPS_ENGINEER",
        },
    }
    assert evaluate_rollback_decision(self_approved)["decision"] == "block_awaiting_human_approval"

    # Roll-forward available but unverified falls back to restore/approval path (never db_roll_forward).
    unverified_rf = {**base, "roll_forward_available": True, "roll_forward_verified": False}
    assert evaluate_rollback_decision(unverified_rf)["decision"] == "app_rollback_and_db_restore"

    # Destructive roll-forward without human approval also blocks.
    destructive_rf = {
        **base,
        "roll_forward_available": True,
        "roll_forward_verified": True,
        "destructive_reversal_required": True,
        "human_approval": {"approved": False, "approver_role": "", "operator_role": "DEVOPS_ENGINEER"},
    }
    assert evaluate_rollback_decision(destructive_rf)["decision"] == "block_awaiting_human_approval"

    # Malformed last_compatible_digest fails closed.
    bad_compat_digest = {**base, "last_compatible_digest": "not-a-sha256"}
    assert evaluate_rollback_decision(bad_compat_digest)["decision"] == "block_invalid_input"

    # Unrecognized compatibility string fails closed as unknown.
    weird_compat = {**base, "schema_compatibility": "mystery_state"}
    assert evaluate_rollback_decision(weird_compat)["decision"] == "block_unknown_compatibility"


def test_forced_smoke_check_failure_restore_reconciles_counters_and_schema_versions(tmp_path: Path) -> None:
    live_staging = tmp_path / "uad_rollback_test_staging_live.sqlite"
    restored_target = tmp_path / "uad_rollback_test_staging_restored.sqlite"
    _init_disposable_staging_db(live_staging)

    pre_upgrade = _snapshot_metrics(live_staging)
    assert pre_upgrade["schema_versions"] == {
        "user_data": "1.2.0",
        "hardware_catalog": "1.1.0",
        "software_catalog": "1.1.0",
    }
    assert pre_upgrade["counters"] == {
        "user_data_observations": 2,
        "hardware_catalog_products": 1,
        "software_catalog_packages": 1,
    }

    backup_bytes = live_staging.read_bytes()
    backup_digest = sha256_of_bytes(backup_bytes)
    last_compatible_digest = RECEIPT["rollback_anchor"]["last_compatible_digest"]

    # Upgrade staging to incompatible v2.0.0 and force a failed smoke check.
    _apply_incompatible_staging_upgrade(live_staging)
    upgraded = _snapshot_metrics(live_staging)
    assert upgraded["schema_versions"] == {
        "user_data": "2.0.0",
        "hardware_catalog": "2.0.0",
        "software_catalog": "2.0.0",
    }
    assert upgraded["counters"]["user_data_observations"] == 1
    assert upgraded["counters"]["hardware_catalog_products"] == 2

    forced_smoke_scenario = {
        "environment": "staging_disposable",
        "smoke_check_passed": False,
        "failure_reason": "FORCED_SMOKE_CHECK_FAILURE_SCHEMA_READER_INCOMPATIBLE",
        "schema_compatibility": "incompatible_contract",
        "last_compatible_digest": last_compatible_digest,
        "roll_forward_available": False,
        "roll_forward_verified": False,
        "destructive_reversal_required": True,
        "human_approval": {
            "approved": True,
            "approver_role": "RELEASE_MANAGER",
            "operator_role": "DEVOPS_ENGINEER",
        },
        "backup_verified": True,
        "backup_digest": backup_digest,
        "recovery_point_verified": True,
        "input_digests_verified": True,
    }

    # Negative control 1: absent human approval blocks restore.
    no_approval = {
        **forced_smoke_scenario,
        "human_approval": {"approved": False, "approver_role": "", "operator_role": "DEVOPS_ENGINEER"},
    }
    with pytest.raises(RollbackGateError, match="block_awaiting_human_approval"):
        _restore_disposable_backup(
            backup_bytes=backup_bytes,
            expected_backup_digest=backup_digest,
            restore_target=restored_target,
            scenario=no_approval,
        )
    assert not restored_target.exists()

    # Negative control 2: tampered backup bytes block restore.
    with pytest.raises(RollbackGateError, match="backup digest mismatch"):
        _restore_disposable_backup(
            backup_bytes=backup_bytes + b"tampered",
            expected_backup_digest=backup_digest,
            restore_target=restored_target,
            scenario=forced_smoke_scenario,
        )
    assert not restored_target.exists()

    # Positive path: verified restore reconciles counters, schema versions, and invariants.
    outcome = _restore_disposable_backup(
        backup_bytes=backup_bytes,
        expected_backup_digest=backup_digest,
        restore_target=restored_target,
        scenario=forced_smoke_scenario,
    )
    assert outcome["decision"] == "app_rollback_and_db_restore"
    assert outcome["restored_app_digest"] == last_compatible_digest
    assert outcome["restored_backup_digest"] == backup_digest

    post_restore = outcome["metrics"]
    assert post_restore["schema_versions"] == pre_upgrade["schema_versions"]
    assert post_restore["counters"] == pre_upgrade["counters"]
    assert post_restore["obs_rows"] == pre_upgrade["obs_rows"]

    # Three-schema isolation, lineage, unverified fields, and passive discovery opt-in.
    assert "device_id" not in post_restore["hw_cols"]
    assert "device_id" not in post_restore["sw_cols"]
    for obs_id, source_id, source_record_id, raw_value, unverified_fields, passive_only, compute_opt_in in post_restore["obs_rows"]:
        assert obs_id and source_id and source_record_id and raw_value
        assert json.loads(unverified_fields)
        assert passive_only == 1
        assert compute_opt_in == 0

    # Reconciled values match what receipt.json records.
    assert post_restore["schema_versions"] == RECEIPT["reconciliation"]["post_restore_schema_versions"]
    assert post_restore["counters"] == RECEIPT["reconciliation"]["post_restore_counters"]
