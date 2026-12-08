"""Offline stdlib-only ST02 contract verification suite for UAD-E20-WP11-T01-ST02 (#1506).

Executes the named synthetic rollback procedure controls and verifies expected
vs actual dispositions, pinned artifact SHA-256 hashes, disposable staging
upgrade + forced smoke-check failure + verified backup restore + counter/schema
reconciliation, and fail-closed negative controls across:
  - ``tests/fixtures/release/e20-wp11/receipt.json`` (pinned synthetic receipt)
  - ``docs/release/rollback.md`` (rollback decision tree & evidence runbook)
  - ``prompts/work-items/UAD-E20-WP11-T01-ST02.md`` (ST02 work-item spec)
  - ``schemas/observations/v1.json`` & ``tests/fixtures/observations/dual-source.json``
  - ``docs/architecture/three-collections.md`` & ``docs/release/automation.md``
  - ``tests/contracts/test_e20_wp11_and_verify_rollback_decision_tree_and_evidence.py`` (parent T01)
  - ``tests/contracts/test_e20_wp11_st01_rollback_decision_tree_and_evidence.py`` (sibling ST01)

Package-specific invariants verified:
  - Forced failed smoke check after an incompatible staging upgrade (2.0.0)
    restores from a verified disposable backup only when independent human
    approval is present and backup SHA-256 checksum matches, reconciling
    counters and schema versions back to pre-upgrade baselines.
  - A failed negative control, missing/mismatched pinned digest, unverified
    recovery point, self-approved destructive reversal, or non-false
    operational approval blocks the receipt fail-closed without mutating state.
  - Three-collection PostgreSQL separation (``user_data``, ``hardware_catalog``,
    ``software_catalog``), source payload lineage with explicit unverified
    fields (``catalog_id: null``, ``match_confidence: null``), and passive-first
    discovery defaults (``passive_discovery_only: true``, ``compute_opt_in: 0``,
    ``operational_approval_granted: false``) remain intact.

Python 3.12+ standard library only (plus pytest runner), 100% offline, zero
network/external DB/subprocess I/O, synthetic data only. Reports explicit
unexercised capabilities (``not_run``, ``unknown``, ``not_supported``) without
mutating receipts, fixtures, or docs.
"""
from __future__ import annotations

import ast
import copy
import hashlib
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
assert (ROOT / "packages").is_dir(), "repo root marker missing"

WORK_ITEM_ID = "UAD-E20-WP11-T01-ST02"
ISSUE_NUMBER = 1506
PARENT_WORK_ITEM_ID = "UAD-E20-WP11-T01"
PARENT_ISSUE_NUMBER = 1478
SIBLING_WORK_ITEM_ID = "UAD-E20-WP11-T01-ST01"
SIBLING_ISSUE_NUMBER = 1505
WP_ID = "UAD-E20-WP11"
WP_ISSUE_NUMBER = 1461

RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp11" / "receipt.json"
RUNBOOK_PATH = ROOT / "docs" / "release" / "rollback.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E20-WP11-T01-ST02.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
DUAL_SOURCE_PATH = ROOT / "tests" / "fixtures" / "observations" / "dual-source.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
AUTOMATION_PATH = ROOT / "docs" / "release" / "automation.md"
PARENT_T01_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "test_e20_wp11_and_verify_rollback_decision_tree_and_evidence.py"
)
SIBLING_ST01_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "test_e20_wp11_st01_rollback_decision_tree_and_evidence.py"
)

MOD_KEY_PARENT_T01 = "uad_e20_wp11_st02_parent_t01"
MOD_KEY_SIBLING_ST01 = "uad_e20_wp11_st02_sibling_st01"

VALID_DISPOSITIONS: frozenset[str] = frozenset(
    {"observed_pass", "expected_fail_blocked", "not_run", "not_supported"}
)

REQUIRED_POSITIVE_IDS: tuple[str, ...] = (
    "pos-app-rollback-compatible",
    "pos-db-roll-forward-incompatible",
    "pos-forced-smoke-fail-restore-and-reconcile",
)

REQUIRED_NEGATIVE_CONTROLS: tuple[str, ...] = (
    "neg-destructive-reversal-without-approval",
    "neg-unverified-backup-or-recovery-point",
    "neg-unknown-compatibility-rejected",
    "neg-input-digest-mismatch",
)

REQUIRED_DEFERRED_IDS: tuple[str, ...] = ("not-run-live-postgres-ha-failover",)
REQUIRED_OUT_OF_SCOPE_IDS: tuple[str, ...] = ("not-supported-prod-live-telemetry-rollback",)

ALLOWED_TEST_IMPORTS: frozenset[str] = frozenset(
    {
        "__future__",
        "ast",
        "copy",
        "hashlib",
        "importlib",
        "json",
        "pathlib",
        "pytest",
        "re",
        "socket",
        "subprocess",
        "sys",
        "typing",
        "unittest",
    }
)

FORBIDDEN_RUNTIME_IMPORTS: frozenset[str] = frozenset(
    {
        "aiohttp",
        "asyncpg",
        "ftplib",
        "http",
        "httpx",
        "os",
        "psycopg",
        "psycopg2",
        "requests",
        "smtplib",
        "sqlalchemy",
        "ssl",
        "urllib",
        "urllib3",
    }
)

SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, Any], ...] = (
    {
        "capability_id": "UNEXERCISED-LIVE-POSTGRES-HA-FAILOVER",
        "area": "multi_region_postgres_ha_failover_drill",
        "status": "not_run",
        "operational_approval_granted": False,
        "detail": (
            "Multi-region PostgreSQL physical streaming replication and HA failover "
            "drill is deferred pending M6 live environment verification."
        ),
        "evidence_ref": "tests/fixtures/release/e20-wp11/receipt.json",
        "contract_keyword": "not-run-live-postgres-ha-failover",
    },
    {
        "capability_id": "UNEXERCISED-PRODUCTION-CLUSTER-ROLLBACK",
        "area": "production_cluster_and_live_database_rollback",
        "status": "not_supported",
        "operational_approval_granted": False,
        "detail": (
            "Live production cluster deployment and production database failover "
            "remain explicitly unsupported per 1A/2A and offline ST02 scope."
        ),
        "evidence_ref": "docs/release/rollback.md",
        "contract_keyword": "Live production cluster deployment",
    },
    {
        "capability_id": "UNEXERCISED-REAL-USER-ENROLLED-DEVICE-TELEMETRY",
        "area": "real_accounts_enrolled_devices_and_byod_telemetry",
        "status": "not_supported",
        "operational_approval_granted": False,
        "detail": (
            "Real user accounts, physical enrolled devices, and BYOD telemetry "
            "rollback remain out of scope per 1A/2A; only synthetic fixtures run."
        ),
        "evidence_ref": "docs/release/rollback.md",
        "contract_keyword": "Real user accounts, enrolled physical devices",
    },
    {
        "capability_id": "UNEXERCISED-COMPUTE-PARTICIPATION-OPT-IN",
        "area": "compute_workload_execution_opt_in",
        "status": "not_supported",
        "operational_approval_granted": False,
        "detail": (
            "Compute participation (BOINC / Folding@home) remains disabled unless "
            "a separate explicit opt-in record exists in user_data."
        ),
        "evidence_ref": "docs/release/rollback.md",
        "contract_keyword": "BOINC / Folding@home",
    },
    {
        "capability_id": "UNEXERCISED-PROD-RESTORE-RTO-RPO-LATENCY",
        "area": "production_restore_rto_rpo_and_wal_replay_metrics",
        "status": "unknown",
        "operational_approval_granted": False,
        "detail": (
            "Measured production backup restore RTO/RPO duration and WAL replay "
            "latency distributions remain explicitly unknown in offline synthetic checks."
        ),
        "evidence_ref": "docs/release/rollback.md",
        "contract_keyword": "disposable synthetic evidence only",
    },
)


def _load_unique_module(unique_name: str, path: Path) -> Any:
    """Load a module using a unique sys.modules key registered before exec_module."""
    existing = sys.modules.get(unique_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(unique_name, path)
    assert spec is not None and spec.loader is not None, f"Unable to load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT_T01 = _load_unique_module(MOD_KEY_PARENT_T01, PARENT_T01_PATH)
SIBLING_ST01 = _load_unique_module(MOD_KEY_SIBLING_ST01, SIBLING_ST01_PATH)

RECEIPT: dict[str, Any] = json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))
RUNBOOK: str = RUNBOOK_PATH.read_text(encoding="utf-8")
OBS_SCHEMA: dict[str, Any] = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
DUAL_SOURCE: list[dict[str, Any]] = json.loads(DUAL_SOURCE_PATH.read_text(encoding="utf-8"))


def _sha256_prefixed(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def _top_level_imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    imports: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            imports.add(node.module.split(".", 1)[0])
    return imports


def _evaluate_decision_offline(scenario: Any) -> dict[str, Any]:
    """Run parent T01 decision evaluator with network and subprocess calls blocked."""
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract test: no network"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "run",
            side_effect=AssertionError("offline contract test: no subprocess"),
        ),
    ):
        return PARENT_T01.evaluate_rollback_decision(scenario)


def _validate_receipt_offline(receipt: Any, *, root: Path = ROOT) -> list[str]:
    """Run parent T01 receipt validator with network and subprocess calls blocked."""
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract test: no network"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "run",
            side_effect=AssertionError("offline contract test: no subprocess"),
        ),
    ):
        return PARENT_T01.validate_rollback_receipt(receipt, root=root)


def _execute_named_control(
    recorded: dict[str, Any], *, tmp_dir: Path | None = None
) -> dict[str, Any]:
    """Execute one named synthetic control from receipt.json offline without mutating repo files."""
    cid = recorded["id"]
    scenario = recorded["input_scenario"]

    if scenario is None:
        return {
            "id": cid,
            "disposition": "not_run",
            "decision": None,
            "operational_approval_granted": False,
            "state_mutated": False,
        }

    eval_res = _evaluate_decision_offline(copy.deepcopy(scenario))
    result: dict[str, Any] = {
        "id": cid,
        "disposition": eval_res["disposition_class"],
        "decision": eval_res["decision"],
        "rule": eval_res["rule"],
        "violations": eval_res["violations"],
        "operational_approval_granted": eval_res["operational_approval_granted"],
        "state_mutated": False,
    }

    if cid == "pos-forced-smoke-fail-restore-and-reconcile" and tmp_dir is not None:
        staging_db = tmp_dir / "st02_staging_synthetic.sqlite"
        restored_db = tmp_dir / "st02_restored_synthetic.sqlite"
        PARENT_T01._init_disposable_staging_db(staging_db)
        pre_metrics = PARENT_T01._snapshot_metrics(staging_db)
        backup_bytes = staging_db.read_bytes()
        backup_digest = PARENT_T01.sha256_of_bytes(backup_bytes)

        PARENT_T01._apply_incompatible_staging_upgrade(staging_db)
        upgraded_metrics = PARENT_T01._snapshot_metrics(staging_db)

        restore_scenario = copy.deepcopy(scenario)
        restore_scenario["backup_digest"] = backup_digest
        outcome = PARENT_T01._restore_disposable_backup(
            backup_bytes=backup_bytes,
            expected_backup_digest=backup_digest,
            restore_target=restored_db,
            scenario=restore_scenario,
        )
        result["reconciliation_verified"] = (
            upgraded_metrics["schema_versions"]
            == RECEIPT["reconciliation"]["upgraded_incompatible_schema_versions"]
            and outcome["metrics"]["schema_versions"]
            == pre_metrics["schema_versions"]
            == RECEIPT["reconciliation"]["post_restore_schema_versions"]
            and outcome["metrics"]["counters"]
            == pre_metrics["counters"]
            == RECEIPT["reconciliation"]["post_restore_counters"]
            and outcome["metrics"]["obs_rows"] == pre_metrics["obs_rows"]
        )

    return result


# --- 1. Suite isolation, stdlib-only hygiene & pinned artifacts ----------------


def test_suite_is_stdlib_only_offline_and_free_of_secrets() -> None:
    self_path = Path(__file__).resolve()
    imports = _top_level_imports(self_path)
    assert imports <= ALLOWED_TEST_IMPORTS, sorted(imports - ALLOWED_TEST_IMPORTS)
    assert not (imports & FORBIDDEN_RUNTIME_IMPORTS), sorted(
        imports & FORBIDDEN_RUNTIME_IMPORTS
    )

    for unique_key in (MOD_KEY_PARENT_T01, MOD_KEY_SIBLING_ST01):
        assert unique_key in sys.modules

    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()

    combined = "\n".join(
        [
            self_path.read_text(encoding="utf-8"),
            RECEIPT_PATH.read_text(encoding="utf-8"),
            RUNBOOK,
        ]
    )
    for pattern in SECRET_PATTERNS:
        assert not pattern.search(combined), pattern.pattern


def test_st02_deliverable_metadata_and_pinned_hashes_match_repo() -> None:
    for path in (
        RECEIPT_PATH,
        RUNBOOK_PATH,
        ST02_PROMPT_PATH,
        OBS_SCHEMA_PATH,
        DUAL_SOURCE_PATH,
        THREE_COLLECTIONS_PATH,
        AUTOMATION_PATH,
        PARENT_T01_PATH,
        SIBLING_ST01_PATH,
    ):
        assert path.is_file(), path

    prompt_text = ST02_PROMPT_PATH.read_text(encoding="utf-8")
    assert "#1506" in prompt_text or "issues/1506" in prompt_text
    assert "tests/fixtures/release/e20-wp11/receipt.json" in prompt_text
    assert "RELEASE_MANAGER" in prompt_text
    assert "failed negative control blocks the receipt" in prompt_text

    assert RECEIPT["work_item"] == PARENT_WORK_ITEM_ID
    assert WORK_ITEM_ID in RECEIPT["subtasks"]
    assert SIBLING_WORK_ITEM_ID in RECEIPT["subtasks"]
    assert RECEIPT["dry_run_id"] == "e20-wp11-synthetic-rollback-001"
    assert RECEIPT["version"] == "0.1.0-alpha.0+synthetic"
    assert RECEIPT["candidate_version"] == "0.2.0-rc.1+synthetic"
    assert RECEIPT["owner"] == "RELEASE_MANAGER"
    assert RECEIPT["environment"] == "staging_disposable"
    assert RECEIPT["runbook_ref"] == "docs/release/rollback.md"
    assert RECEIPT["operational_approval_granted"] is False
    assert RECEIPT["implicit_approval_allowed"] is False
    assert (
        RECEIPT["overall_decision"]
        == "synthetic_rollback_evidence_recorded_no_operational_approval"
    )
    assert PARENT_T01.COMMIT_SHA_RE.fullmatch(RECEIPT["source"]["commit_sha"])

    for rel_path in PARENT_T01.REQUIRED_INPUT_PATHS:
        assert rel_path in RECEIPT["input_digests"], rel_path
    for rel_path, expected_sha in RECEIPT["input_digests"].items():
        target = ROOT / rel_path
        assert target.is_file(), rel_path
        assert PARENT_T01.SHA256_RE.fullmatch(expected_sha), rel_path
        assert _sha256_prefixed(target) == expected_sha, rel_path

    anchor = RECEIPT["rollback_anchor"]
    assert anchor["last_compatible_version"] == RECEIPT["version"]
    assert PARENT_T01.SHA256_RE.fullmatch(anchor["last_compatible_digest"])
    assert PARENT_T01.SHA256_RE.fullmatch(anchor["candidate_digest"])
    assert anchor["last_compatible_digest"] != anchor["candidate_digest"]
    assert anchor["backup"]["verified"] is True
    assert anchor["backup"]["disposable"] is True
    assert PARENT_T01.SHA256_RE.fullmatch(anchor["backup"]["backup_digest"])
    assert anchor["recovery_point"]["recovery_point_id"] == "rp-staging-synthetic-001"
    assert anchor["recovery_point"]["lsn"] == "0/16B4A80"
    assert anchor["recovery_point"]["verified"] is True

    approval = RECEIPT["destructive_reversal_approval"]
    assert approval["required"] is True
    assert approval["approved"] is True
    assert approval["approver_role"] == "RELEASE_MANAGER"
    assert approval["operator_role"] == "DEVOPS_ENGINEER"
    assert approval["approver_role"] != approval["operator_role"]
    assert approval["separate_from_operator"] is True
    assert approval["operational_approval_granted"] is False

    assert _validate_receipt_offline(copy.deepcopy(RECEIPT)) == []


# --- 2. Execute every named synthetic control & forced smoke-check drill ------


@pytest.mark.parametrize(
    "recorded",
    RECEIPT["checks"],
    ids=lambda c: c["id"],
)
def test_named_synthetic_control_execution_matches_receipt(
    recorded: dict[str, Any], tmp_path: Path
) -> None:
    cid = recorded["id"]
    assert recorded["expected_disposition"] in VALID_DISPOSITIONS
    assert recorded["actual_disposition"] in VALID_DISPOSITIONS
    assert recorded["expected_disposition"] == recorded["actual_disposition"], cid
    assert recorded["expected_decision"] == recorded["observed_decision"], cid
    assert recorded["operational_approval_granted"] is False, cid

    observed = _execute_named_control(recorded, tmp_dir=tmp_path)
    assert observed["disposition"] == recorded["expected_disposition"], cid
    assert observed["disposition"] == recorded["actual_disposition"], cid
    assert observed["decision"] == recorded["expected_decision"], cid
    assert observed["decision"] == recorded["observed_decision"], cid
    assert observed["operational_approval_granted"] is False, cid
    assert observed["state_mutated"] is False, cid

    if recorded["kind"] == "positive":
        assert observed["disposition"] == "observed_pass", cid
    elif recorded["kind"] == "negative_control":
        assert observed["disposition"] == "expected_fail_blocked", cid
        assert recorded["failure_reason"], cid
        assert observed["violations"], cid
    elif recorded["kind"] == "deferred":
        assert observed["disposition"] == "not_run", cid
        assert observed["decision"] is None, cid
    elif recorded["kind"] == "out_of_scope":
        assert observed["disposition"] == "not_supported", cid
        assert observed["decision"] == "block_out_of_scope", cid

    if cid == "pos-forced-smoke-fail-restore-and-reconcile":
        assert observed["reconciliation_verified"] is True


def test_all_required_positive_negative_deferred_and_out_of_scope_controls_present() -> None:
    by_id = {chk["id"]: chk for chk in RECEIPT["checks"]}
    expected_all = (
        set(REQUIRED_POSITIVE_IDS)
        | set(REQUIRED_NEGATIVE_CONTROLS)
        | set(REQUIRED_DEFERRED_IDS)
        | set(REQUIRED_OUT_OF_SCOPE_IDS)
    )
    assert set(by_id) == expected_all
    assert len(RECEIPT["checks"]) == len(expected_all) == 9


def test_forced_smoke_check_failure_restore_reconciles_counters_and_versions(
    tmp_path: Path,
) -> None:
    recon = RECEIPT["reconciliation"]
    assert recon["target_database"] == "uad_rollback_test_staging_synthetic"
    assert recon["smoke_check"] == {
        "status": "failed_forced",
        "failure_reason": "FORCED_SMOKE_CHECK_FAILURE_SCHEMA_READER_INCOMPATIBLE",
    }
    assert recon["smoke_check"]["failure_reason"] in RUNBOOK
    assert recon["reconciled"] is True

    staging_db = tmp_path / "st02_staging_live.sqlite"
    restored_db = tmp_path / "st02_staging_restored.sqlite"
    PARENT_T01._init_disposable_staging_db(staging_db)

    pre_metrics = PARENT_T01._snapshot_metrics(staging_db)
    assert pre_metrics["schema_versions"] == recon["pre_upgrade_schema_versions"] == {
        "user_data": "1.2.0",
        "hardware_catalog": "1.1.0",
        "software_catalog": "1.1.0",
    }
    assert pre_metrics["counters"] == recon["pre_upgrade_counters"] == {
        "user_data_observations": 2,
        "hardware_catalog_products": 1,
        "software_catalog_packages": 1,
    }

    backup_bytes = staging_db.read_bytes()
    backup_digest = PARENT_T01.sha256_of_bytes(backup_bytes)

    # Apply incompatible 2.0.0 upgrade and force smoke check failure.
    PARENT_T01._apply_incompatible_staging_upgrade(staging_db)
    upgraded = PARENT_T01._snapshot_metrics(staging_db)
    assert upgraded["schema_versions"] == recon["upgraded_incompatible_schema_versions"] == {
        "user_data": "2.0.0",
        "hardware_catalog": "2.0.0",
        "software_catalog": "2.0.0",
    }
    assert upgraded["counters"]["user_data_observations"] == 1
    assert upgraded["counters"]["hardware_catalog_products"] == 2

    restore_scenario = copy.deepcopy(RECEIPT["checks"][2]["input_scenario"])
    restore_scenario["backup_digest"] = backup_digest

    # Negative gate 1: unapproved destructive reversal blocks restore without writing target.
    unapproved = {
        **restore_scenario,
        "human_approval": {
            "approved": False,
            "approver_role": "",
            "operator_role": "DEVOPS_ENGINEER",
        },
    }
    with pytest.raises(PARENT_T01.RollbackGateError, match="block_awaiting_human_approval"):
        PARENT_T01._restore_disposable_backup(
            backup_bytes=backup_bytes,
            expected_backup_digest=backup_digest,
            restore_target=restored_db,
            scenario=unapproved,
        )
    assert not restored_db.exists()

    # Negative gate 2: corrupted backup bytes fail checksum verification before write.
    with pytest.raises(PARENT_T01.RollbackGateError, match="backup digest mismatch"):
        PARENT_T01._restore_disposable_backup(
            backup_bytes=backup_bytes + b"-tampered",
            expected_backup_digest=backup_digest,
            restore_target=restored_db,
            scenario=restore_scenario,
        )
    assert not restored_db.exists()

    # Positive path: verified restore reverts app artifact and reconciles DB state.
    outcome = PARENT_T01._restore_disposable_backup(
        backup_bytes=backup_bytes,
        expected_backup_digest=backup_digest,
        restore_target=restored_db,
        scenario=restore_scenario,
    )
    assert outcome["decision"] == "app_rollback_and_db_restore"
    assert outcome["restored_app_digest"] == RECEIPT["rollback_anchor"]["last_compatible_digest"]
    assert outcome["restored_backup_digest"] == backup_digest

    post_metrics = outcome["metrics"]
    assert post_metrics["schema_versions"] == pre_metrics["schema_versions"] == recon["post_restore_schema_versions"]
    assert post_metrics["counters"] == pre_metrics["counters"] == recon["post_restore_counters"]
    assert post_metrics["obs_rows"] == pre_metrics["obs_rows"]


# --- 3. Acceptance criterion: failed negative control blocks receipt -----------


@pytest.mark.parametrize("neg_id", REQUIRED_NEGATIVE_CONTROLS)
def test_failed_negative_control_or_tampering_blocks_receipt(neg_id: str) -> None:
    idx = next(i for i, chk in enumerate(RECEIPT["checks"]) if chk["id"] == neg_id)

    # 1) Negative control unexpectedly recorded as observed_pass blocks receipt.
    passed_neg = copy.deepcopy(RECEIPT)
    passed_neg["checks"][idx]["actual_disposition"] = "observed_pass"
    problems_pass = _validate_receipt_offline(passed_neg)
    assert f"negative_control_failed_to_block:{neg_id}" in problems_pass

    # 2) Negative control observed_decision tampered to a passing decision blocks receipt.
    bad_decision = copy.deepcopy(RECEIPT)
    bad_decision["checks"][idx]["observed_decision"] = "app_rollback_only"
    problems_dec = _validate_receipt_offline(bad_decision)
    assert any(p.startswith(f"decision_mismatch:{neg_id}:") for p in problems_dec)

    # 3) Negative control claiming operational_approval_granted=True blocks receipt.
    granted = copy.deepcopy(RECEIPT)
    granted["checks"][idx]["operational_approval_granted"] = True
    problems_grant = _validate_receipt_offline(granted)
    assert f"check_granted_operational_approval:{neg_id}" in problems_grant


@pytest.mark.parametrize("rel_path", PARENT_T01.REQUIRED_INPUT_PATHS)
def test_tampered_pinned_input_digest_blocks_receipt(rel_path: str) -> None:
    tampered = copy.deepcopy(RECEIPT)
    tampered["input_digests"][rel_path] = "sha256:" + ("ef" * 32)
    problems = _validate_receipt_offline(tampered)
    assert f"input_digest_mismatch:{rel_path}" in problems


@pytest.mark.parametrize(
    ("bad_compat", "expected_decision"),
    [
        ("unknown", "block_unknown_compatibility"),
        ("unrecognized_contract", "block_unknown_compatibility"),
        ("", "block_unknown_compatibility"),
        (None, "block_unknown_compatibility"),
    ],
)
def test_unknown_compatibility_fails_closed(
    bad_compat: Any, expected_decision: str
) -> None:
    scenario = copy.deepcopy(RECEIPT["checks"][0]["input_scenario"])
    scenario["schema_compatibility"] = bad_compat
    res = _evaluate_decision_offline(scenario)
    assert res["decision"] == expected_decision
    assert res["disposition_class"] == "expected_fail_blocked"
    assert res["operational_approval_granted"] is False


# --- 4. Architectural & package-specific invariants --------------------------


def test_three_collections_lineage_unverified_fields_and_passive_discovery_invariants() -> None:
    recon = RECEIPT["reconciliation"]
    assert tuple(recon["pre_upgrade_schema_versions"]) == PARENT_T01.THREE_SCHEMAS
    assert tuple(recon["post_restore_schema_versions"]) == PARENT_T01.THREE_SCHEMAS
    assert recon["invariants"] == {
        "unit_records_isolated_in_user_data": True,
        "source_payload_lineage_preserved": True,
        "unverified_fields_explicit": True,
        "passive_discovery_opt_in_preserved": True,
    }

    # Observation contract schema keeps source lineage and explicit null for unverified fields.
    required_obs = set(OBS_SCHEMA["required"])
    assert {
        "source_id",
        "source_record_id",
        "device_id",
        "observation_id",
        "observed_at",
        "ingested_at",
        "collector_version",
        "schema_version",
        "raw_value",
        "normalized_value",
        "catalog_id",
        "match_confidence",
    } <= required_obs
    assert OBS_SCHEMA["if"] == {"properties": {"catalog_id": {"type": "null"}}}
    assert OBS_SCHEMA["then"] == {"properties": {"match_confidence": {"type": "null"}}}

    # Dual-source synthetic fixture demonstrates explicit unverified catalog matches.
    assert len(DUAL_SOURCE) == 2
    for obs in DUAL_SOURCE:
        assert obs["source_id"] and obs["source_record_id"] and obs["raw_value"]
        assert obs["catalog_id"] is None
        assert obs["match_confidence"] is None
        assert obs["quality"]["state"] == "partial"

    # Runbook and sibling ST01 confirm passive-first defaults and three-collection separation.
    for token in (
        "user_data",
        "hardware_catalog",
        "software_catalog",
        "passive_discovery_only",
        "operational_approval_granted: false",
        "implicit_approval_allowed: false",
    ):
        assert token in RUNBOOK

    assert SIBLING_ST01.EXPECTED_MATRIX_ROWS
    assert len(SIBLING_ST01.EXPECTED_MATRIX_ROWS) == 9


# --- 5. Scoped verification report & unexercised-capability reporting --------


def collect_unexercised_capabilities() -> list[dict[str, Any]]:
    """Return explicit unexercised capability records for offline ST02 verification."""
    return [dict(item) for item in UNEXERCISED_CAPABILITIES]


def build_st02_verification_report(tmp_dir: Path) -> dict[str, Any]:
    """Execute all named ST02 controls offline without mutating any pinned files."""
    pinned_paths = {
        "receipt": RECEIPT_PATH,
        "runbook": RUNBOOK_PATH,
        "st02_prompt": ST02_PROMPT_PATH,
        "observation_schema": OBS_SCHEMA_PATH,
        "dual_source_fixture": DUAL_SOURCE_PATH,
        "three_collections_doc": THREE_COLLECTIONS_PATH,
        "automation_doc": AUTOMATION_PATH,
        "parent_t01": PARENT_T01_PATH,
        "sibling_st01": SIBLING_ST01_PATH,
    }
    pre_hashes = {name: _sha256_prefixed(path) for name, path in pinned_paths.items()}

    problems = _validate_receipt_offline(copy.deepcopy(RECEIPT))
    control_results: list[dict[str, Any]] = []
    for recorded in RECEIPT["checks"]:
        observed = _execute_named_control(recorded, tmp_dir=tmp_dir)
        matched = (
            observed["disposition"] == recorded["expected_disposition"]
            and observed["disposition"] == recorded["actual_disposition"]
            and observed["decision"] == recorded["expected_decision"]
            and observed["decision"] == recorded["observed_decision"]
            and observed["operational_approval_granted"] is False
            and observed["state_mutated"] is False
        )
        if recorded["id"] == "pos-forced-smoke-fail-restore-and-reconcile":
            matched = matched and observed.get("reconciliation_verified") is True
        control_results.append(
            {
                "id": recorded["id"],
                "kind": recorded["kind"],
                "disposition": observed["disposition"],
                "decision": observed["decision"],
                "matched": matched,
                "state_mutated": observed["state_mutated"],
            }
        )

    post_hashes = {name: _sha256_prefixed(path) for name, path in pinned_paths.items()}

    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "work_package": WP_ID,
        "work_package_issue": WP_ISSUE_NUMBER,
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "passive_discovery_only": RECEIPT["reconciliation"]["invariants"][
            "passive_discovery_opt_in_preserved"
        ],
        "operational_approval_granted": RECEIPT["operational_approval_granted"],
        "implicit_approval_allowed": RECEIPT["implicit_approval_allowed"],
        "overall_decision": RECEIPT["overall_decision"],
        "receipt_validation_problems": problems,
        "pinned_artifacts_unmutated": pre_hashes == post_hashes,
        "all_controls_matched": problems == [] and all(item["matched"] for item in control_results),
        "exercised": {
            "total_checks": len(control_results),
            "positive_checks": sum(1 for c in control_results if c["kind"] == "positive"),
            "negative_controls": sum(
                1 for c in control_results if c["kind"] == "negative_control"
            ),
            "deferred_checks": sum(1 for c in control_results if c["kind"] == "deferred"),
            "out_of_scope_checks": sum(
                1 for c in control_results if c["kind"] == "out_of_scope"
            ),
        },
        "unexercised_capabilities": collect_unexercised_capabilities(),
    }


def test_st02_verification_report_and_unexercised_capabilities(tmp_path: Path) -> None:
    report = build_st02_verification_report(tmp_path)
    assert report["work_item"] == WORK_ITEM_ID
    assert report["issue"] == ISSUE_NUMBER
    assert report["parent_work_item"] == PARENT_WORK_ITEM_ID
    assert report["parent_issue"] == PARENT_ISSUE_NUMBER
    assert report["sibling_work_item"] == SIBLING_WORK_ITEM_ID
    assert report["sibling_issue"] == SIBLING_ISSUE_NUMBER
    assert report["work_package"] == WP_ID
    assert report["work_package_issue"] == WP_ISSUE_NUMBER
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["passive_discovery_only"] is True
    assert report["operational_approval_granted"] is False
    assert report["implicit_approval_allowed"] is False
    assert (
        report["overall_decision"]
        == "synthetic_rollback_evidence_recorded_no_operational_approval"
    )
    assert report["receipt_validation_problems"] == []
    assert report["pinned_artifacts_unmutated"] is True
    assert report["all_controls_matched"] is True
    assert report["exercised"] == {
        "total_checks": 9,
        "positive_checks": 3,
        "negative_controls": 4,
        "deferred_checks": 1,
        "out_of_scope_checks": 1,
    }

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES) == 5
    assert {item["status"] for item in unexercised} == {
        "not_run",
        "unknown",
        "not_supported",
    }

    seen_ids: set[str] = set()
    for item in unexercised:
        cid = item["capability_id"]
        assert cid.startswith("UNEXERCISED-")
        assert cid not in seen_ids
        seen_ids.add(cid)
        assert item["operational_approval_granted"] is False
        assert item["area"]
        assert item["detail"]
        evidence_path = ROOT / item["evidence_ref"]
        assert evidence_path.is_file(), item["evidence_ref"]
        assert item["contract_keyword"] in evidence_path.read_text(encoding="utf-8"), cid
