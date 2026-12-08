"""Offline stdlib-only ST02 contract verification suite for UAD-E20-WP14-T01-ST02 (#1512).

Executes the named synthetic incident management controls and verifies expected
versus actual dispositions, pinned input/artifact digests, tabletop stale
collector (>3600s) and backup-restore invariants, lifecycle gate ownership and
UTC timestamp ordering, and fail-closed negative controls across:
  - ``tests/fixtures/release/e20-wp14/receipt.json`` (pinned synthetic receipt)
  - ``docs/release/incident-management.md`` (incident management runbook)
  - ``tests/contracts/e20_wp14_and_verify_operational_incident_tabletop_evidenc.py``
  - ``tests/contracts/test_e20_wp14_and_verify_operational_incident_tabletop_evidenc.py`` (parent T01)
  - ``tests/contracts/test_e20_wp14_st01_operational_incident_tabletop_evidence.py`` (sibling ST01)
  - ``schemas/observations/v1.json`` and ``tests/fixtures/observations/dual-source.json``

Package-specific invariants verified:
  - Positive tabletop controls (stale collector >3600s + backup restore,
    privacy exposure containment, data-loss/regression rollback) pass only with
    explicit owners across all 5 lifecycle gates, causal UTC timestamps,
    independent human authorization (``approver_role != operator_role``),
    verified backup SHA-256 digest, redacted communications, and satisfied
    stop criteria without live traffic.
  - A failed negative control, unknown disposition/incident-class/severity,
    tampered backup or input digest, or non-false operational approval blocks
    the receipt fail-closed without mutating state.
  - PostgreSQL three-collection separation (``user_data``, ``hardware_catalog``,
    ``software_catalog``), source payload lineage with explicit unverified
    fields (``catalog_id: null``, ``match_confidence: null``), and passive-first
    discovery (``passive_discovery_only: true``, ``compute_opt_in_default: false``,
    ``operational_approval_granted: false``) remain intact.

Python 3.12+ standard library only (plus pytest runner), 100% offline, zero
network/subprocess I/O, synthetic data only. Reports explicit unexercised
capabilities (``not_run``, ``unknown``, ``not_supported``) without mutating
receipts, fixtures, or docs.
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
import sqlite3
import subprocess
import sys
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

WORK_ITEM_ID = "UAD-E20-WP14-T01-ST02"
ISSUE_NUMBER = 1512
PARENT_WORK_ITEM_ID = "UAD-E20-WP14-T01"
PARENT_ISSUE_NUMBER = 1481
SIBLING_WORK_ITEM_ID = "UAD-E20-WP14-T01-ST01"
SIBLING_ISSUE_NUMBER = 1511
WP_ID = "UAD-E20-WP14"
WP_ISSUE_NUMBER = 1464

RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp14" / "receipt.json"
RUNBOOK_PATH = ROOT / "docs" / "release" / "incident-management.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E20-WP14-T01-ST02.md"
EVALUATOR_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "e20_wp14_and_verify_operational_incident_tabletop_evidenc.py"
)
PARENT_T01_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "test_e20_wp14_and_verify_operational_incident_tabletop_evidenc.py"
)
SIBLING_ST01_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "test_e20_wp14_st01_operational_incident_tabletop_evidence.py"
)
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
DUAL_SOURCE_PATH = ROOT / "tests" / "fixtures" / "observations" / "dual-source.json"

MOD_KEY_EVAL = "uad_e20_wp14_st02_evaluator"
MOD_KEY_PARENT_T01 = "uad_e20_wp14_st02_parent_t01"
MOD_KEY_SIBLING_ST01 = "uad_e20_wp14_st02_sibling_st01"

VALID_DISPOSITIONS: frozenset[str] = frozenset(
    {"observed_pass", "expected_fail_blocked", "not_run", "not_supported"}
)

REQUIRED_POSITIVE_IDS: tuple[str, ...] = (
    "pos-stale-collector-and-restore-tabletop",
    "pos-privacy-exposure-containment-tabletop",
    "pos-release-regression-containment-tabletop",
)

REQUIRED_NEGATIVE_CONTROLS: tuple[str, ...] = (
    "neg-missing-human-authorization-blocks-restore",
    "neg-missing-custody-or-owner-timestamp-blocked",
    "neg-unverified-backup-digest-blocks-restore",
    "neg-unapproved-or-sensitive-comms-blocked",
    "neg-architectural-boundary-violation-blocked",
    "neg-unknown-incident-class-rejected",
    "neg-stop-criteria-unmet-halts-recovery",
)

REQUIRED_DEFERRED_IDS: tuple[str, ...] = (
    "live-pager-oncall-routing-integration",
)

REQUIRED_OUT_OF_SCOPE_IDS: tuple[str, ...] = (
    "live-production-traffic-and-device-incident",
)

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
        "sqlite3",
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
        "capability_id": "UNEXERCISED-LIVE-PAGER-ONCALL-ROUTING",
        "area": "live_oncall_paging_and_alert_routing",
        "status": "not_run",
        "operational_approval_granted": False,
        "detail": (
            "Live on-call paging webhooks and external alert routing integrations "
            "are deferred to M6 live operations integration and do not run offline."
        ),
        "evidence_ref": "tests/fixtures/release/e20-wp14/receipt.json",
        "contract_keyword": "live-pager-oncall-routing-integration",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-PRODUCTION-TRAFFIC-AND-DEVICES",
        "area": "production_traffic_and_real_device_telemetry",
        "status": "not_supported",
        "operational_approval_granted": False,
        "detail": (
            "Live production traffic, real user accounts, and physical device "
            "telemetry are prohibited by scope and architectural boundaries."
        ),
        "evidence_ref": "tests/fixtures/release/e20-wp14/receipt.json",
        "contract_keyword": "live-production-traffic-and-device-incident",
    },
    {
        "capability_id": "UNEXERCISED-UNAPPROVED-AUTOMATED-FAILOVER",
        "area": "automated_production_failover_or_destructive_reversal",
        "status": "not_supported",
        "operational_approval_granted": False,
        "detail": (
            "Automated production failover or unapproved destructive database "
            "reversal is unsupported; independent human authorization is mandatory."
        ),
        "evidence_ref": "docs/release/incident-management.md",
        "contract_keyword": "Automated production failover or unapproved destructive database reversal",
    },
    {
        "capability_id": "UNEXERCISED-COMPUTE-PARTICIPATION-OPT-IN",
        "area": "compute_workload_execution_opt_in",
        "status": "not_supported",
        "operational_approval_granted": False,
        "detail": (
            "Containment and backup-restore keep compute_opt_in false; compute "
            "participation never resumes without a separate explicit opt-in grant."
        ),
        "evidence_ref": "docs/release/incident-management.md",
        "contract_keyword": "compute_opt_in: false",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-RESTORE-DURATION-AND-PAGER-LATENCY",
        "area": "production_restore_rto_and_live_ack_latency",
        "status": "unknown",
        "operational_approval_granted": False,
        "detail": (
            "Actual production restore wall-clock duration and live on-call "
            "acknowledgement latency remain explicitly unknown in disposable "
            "synthetic tabletop verification."
        ),
        "evidence_ref": "docs/release/incident-management.md",
        "contract_keyword": "disposable synthetic evidence only",
    },
)


def _load_unique_module(unique_name: str, path: Path) -> Any:
    """Load a module using a unique sys.modules key registered before exec_module."""
    if unique_name in sys.modules:
        return sys.modules[unique_name]
    spec = importlib.util.spec_from_file_location(unique_name, path)
    assert spec is not None and spec.loader is not None, f"Unable to load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


EVALUATOR = _load_unique_module(MOD_KEY_EVAL, EVALUATOR_PATH)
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


def _evaluate_scenario_offline(scenario: Any) -> dict[str, Any]:
    """Run parent T01 evaluator with socket and subprocess blocked."""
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
        return EVALUATOR.evaluate_incident_tabletop(scenario)


def _validate_receipt_offline(receipt: Any, *, root: Path = ROOT) -> dict[str, Any]:
    """Run parent T01 receipt validator with socket and subprocess blocked."""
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
        return EVALUATOR.validate_incident_receipt(receipt, root=root)


def _simulate_tabletop_offline(tmp_dir: Path, **kwargs: Any) -> dict[str, Any]:
    """Run offline stale-collector and restore tabletop simulation without network/subprocess."""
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
        return EVALUATOR.simulate_stale_collector_and_restore_tabletop(tmp_dir, **kwargs)


def _execute_named_control(recorded: dict[str, Any]) -> dict[str, Any]:
    """Execute one named synthetic control from receipt.json offline without mutating state."""
    cid = recorded["id"]
    kind = recorded["kind"]

    if kind in ("positive", "negative_control"):
        outcome = _evaluate_scenario_offline(copy.deepcopy(recorded["input_scenario"]))
        return {
            "id": cid,
            "kind": kind,
            "disposition": outcome["disposition_class"],
            "decision": outcome["decision"],
            "operational_approval_granted": outcome["operational_approval_granted"],
            "compute_opt_in": outcome["compute_opt_in"],
            "stop_criteria_met": outcome["stop_criteria_met"],
            "violations": list(outcome["violations"]),
            "state_mutated": False,
        }

    if cid == "live-pager-oncall-routing-integration":
        non_cov = RECEIPT["non_covered_cases"][cid]
        return {
            "id": cid,
            "kind": kind,
            "disposition": non_cov["disposition"],
            "decision": None,
            "operational_approval_granted": False,
            "compute_opt_in": False,
            "stop_criteria_met": False,
            "violations": [],
            "state_mutated": False,
        }

    if cid == "live-production-traffic-and-device-incident":
        live_probe = copy.deepcopy(RECEIPT["checks"][0]["input_scenario"])
        live_probe["environment"] = "production"
        live_probe["live_traffic_used"] = True
        live_probe["targets_live_user_or_device"] = True
        outcome = _evaluate_scenario_offline(live_probe)
        return {
            "id": cid,
            "kind": kind,
            "disposition": outcome["disposition_class"],
            "decision": outcome["decision"],
            "operational_approval_granted": outcome["operational_approval_granted"],
            "compute_opt_in": outcome["compute_opt_in"],
            "stop_criteria_met": outcome["stop_criteria_met"],
            "violations": list(outcome["violations"]),
            "state_mutated": False,
        }

    raise AssertionError(f"Unhandled check_id: {cid}")


# --- 1. Suite isolation, stdlib-only hygiene & pinned artifacts ----------------


def test_suite_is_stdlib_only_offline_and_free_of_secrets() -> None:
    self_path = Path(__file__).resolve()
    imports = _top_level_imports(self_path)
    assert imports <= ALLOWED_TEST_IMPORTS, sorted(imports - ALLOWED_TEST_IMPORTS)
    assert not (imports & FORBIDDEN_RUNTIME_IMPORTS), sorted(imports & FORBIDDEN_RUNTIME_IMPORTS)

    for unique_key in (MOD_KEY_EVAL, MOD_KEY_PARENT_T01, MOD_KEY_SIBLING_ST01):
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
        EVALUATOR_PATH,
        PARENT_T01_PATH,
        SIBLING_ST01_PATH,
        OBS_SCHEMA_PATH,
        DUAL_SOURCE_PATH,
    ):
        assert path.is_file(), path

    prompt_text = ST02_PROMPT_PATH.read_text(encoding="utf-8")
    assert "#1512" in prompt_text or "issues/1512" in prompt_text
    assert "tests/fixtures/release/e20-wp14/receipt.json" in prompt_text
    assert "RELEASE_MANAGER" in prompt_text

    assert RECEIPT["work_item"] == PARENT_WORK_ITEM_ID
    assert RECEIPT["parent"] == WP_ID
    assert WORK_ITEM_ID in RECEIPT["subtasks"]
    assert SIBLING_WORK_ITEM_ID in RECEIPT["subtasks"]
    assert RECEIPT["owner"] == "RELEASE_MANAGER"
    assert RECEIPT["environment"] == "staging_disposable"
    assert RECEIPT["runbook_ref"] == "docs/release/incident-management.md"
    assert RECEIPT["operational_approval_granted"] is False
    assert RECEIPT["implicit_approval_allowed"] is False
    assert RECEIPT["passive_discovery_only"] is True
    assert RECEIPT["compute_opt_in_required"] is True
    assert (
        RECEIPT["overall_decision"]
        == "synthetic_incident_tabletop_verified_no_operational_approval"
    )
    assert "synthetic" in RECEIPT["version"]
    assert "synthetic" in RECEIPT["decision_id"]

    # Every pinned input digest and artifact hash matches disk exactly.
    for rel_path, expected_sha in RECEIPT["input_digests"].items():
        target = ROOT / rel_path
        assert target.is_file(), rel_path
        assert _sha256_prefixed(target) == expected_sha, rel_path

    for rel_path, expected_val in RECEIPT["artifact_hashes"].items():
        if rel_path.startswith("synthetic_"):
            continue
        target = ROOT / rel_path
        assert target.is_file(), rel_path
        assert _sha256_prefixed(target) == expected_val, rel_path

    assert (
        RECEIPT["artifact_hashes"]["synthetic_tabletop_bundle_digest"]
        == "sha256:" + ("0" * 64)
    )

    assert SIBLING_ST01._compare_runbook_with_receipt(RUNBOOK, RECEIPT) == []
    receipt_res = _validate_receipt_offline(copy.deepcopy(RECEIPT), root=ROOT)
    assert receipt_res["valid"] is True, receipt_res["violations"]
    assert receipt_res["operational_approval_granted"] is False


# --- 2. Execute every named synthetic control --------------------------------


@pytest.mark.parametrize(
    "recorded",
    RECEIPT["checks"],
    ids=lambda c: c["id"],
)
def test_named_synthetic_control_execution_matches_receipt(recorded: dict[str, Any]) -> None:
    cid = recorded["id"]
    assert recorded["expected_disposition"] in VALID_DISPOSITIONS
    assert recorded["actual_disposition"] in VALID_DISPOSITIONS
    assert recorded["expected_disposition"] == recorded["actual_disposition"]
    assert recorded["operational_approval_granted"] is False

    observed = _execute_named_control(recorded)
    assert observed["disposition"] == recorded["expected_disposition"], cid
    assert observed["disposition"] == recorded["actual_disposition"], cid
    assert observed["operational_approval_granted"] is False, cid
    assert observed["compute_opt_in"] is False, cid
    assert observed["state_mutated"] is False, cid

    if recorded["kind"] in ("positive", "negative_control"):
        assert observed["decision"] == recorded["expected_decision"], cid
        assert observed["decision"] == recorded["observed_decision"], cid
        if recorded["kind"] == "positive":
            assert observed["stop_criteria_met"] is True, cid
            assert observed["violations"] == [], cid
        else:
            assert observed["violations"], cid
    elif recorded["kind"] == "deferred":
        assert observed["disposition"] == "not_run"
        assert RECEIPT["non_covered_cases"][cid]["disposition"] == "not_run"
    elif recorded["kind"] == "out_of_scope":
        assert observed["disposition"] == "not_supported"
        assert observed["decision"] == "block_out_of_scope"
        assert RECEIPT["non_covered_cases"][cid]["disposition"] == "not_supported"
    else:
        pytest.fail(f"Unexpected check kind {recorded['kind']!r} in {cid}")


def test_all_required_positive_negative_and_non_covered_controls_are_present() -> None:
    check_ids = {c["id"] for c in RECEIPT["checks"]}
    assert set(REQUIRED_POSITIVE_IDS) <= check_ids
    assert set(REQUIRED_NEGATIVE_CONTROLS) <= check_ids
    assert set(REQUIRED_DEFERRED_IDS) <= check_ids
    assert set(REQUIRED_OUT_OF_SCOPE_IDS) <= check_ids
    assert set(RECEIPT["non_covered_cases"]) == set(
        REQUIRED_DEFERRED_IDS + REQUIRED_OUT_OF_SCOPE_IDS
    )


# --- 3. Stale collector & backup-restore tabletop drill & invariants ---------


def test_stale_collector_and_restore_tabletop_reconciles_sqlite_state(
    tmp_path: Path,
) -> None:
    pass_dir = tmp_path / "stale_pass"
    passed = _simulate_tabletop_offline(pass_dir, staleness_seconds=5400)
    assert passed["decision"] == "contain_restore_and_verify_tabletop"
    assert passed["disposition_class"] == "observed_pass"
    assert passed["stop_criteria_met"] is True
    assert passed["operational_approval_granted"] is False
    assert passed["compute_opt_in"] is False
    assert passed["restored_db_created"] is True
    assert passed["degraded"]["row_counts"]["user_data"] == 0
    assert passed["degraded"]["schema_versions"]["user_data"] == "2.0.0-broken"
    assert passed["restored"] == passed["baseline"]
    assert passed["restored"]["row_counts"] == {
        "user_data": 1,
        "hardware_catalog": 1,
        "software_catalog": 1,
    }

    # Inspect the restored SQLite artifact read-only to confirm lineage, null
    # unverified catalog match, explicit unverified_fields, and compute_opt_in == 0.
    restored_sqlite = pass_dir / "staging_restored.sqlite"
    assert restored_sqlite.is_file()
    conn = sqlite3.connect(f"file:{restored_sqlite}?mode=ro", uri=True)
    try:
        obs = conn.execute(
            """
            SELECT source_id, source_record_id, catalog_id, match_confidence,
                   unverified_fields, compute_opt_in
            FROM user_data_observations
            """
        ).fetchone()
        hw = conn.execute(
            "SELECT catalog_id, manufacturer, model FROM hardware_catalog_products"
        ).fetchall()
        sw = conn.execute(
            "SELECT catalog_id, publisher, product FROM software_catalog_releases"
        ).fetchall()
    finally:
        conn.close()

    assert obs is not None
    assert EVALUATOR.UUID_RE.fullmatch(obs[0]) is not None
    assert obs[1] == "synthetic-boinc-stale-001"
    assert obs[2] is None
    assert obs[3] is None
    assert json.loads(obs[4]) == ["board_stepping_unverified"]
    assert obs[5] == 0
    assert hw == [("hw-synth-001", "SyntheticVendor", "ComputeNode-X")]
    assert sw == [("sw-synth-001", "SyntheticOSS", "boinc-client")]


def test_stale_collector_threshold_and_fail_closed_restore_blocks(
    tmp_path: Path,
) -> None:
    at_threshold = _simulate_tabletop_offline(
        tmp_path / "at_threshold",
        staleness_seconds=EVALUATOR.STALE_COLLECTOR_THRESHOLD_SECONDS,
    )
    assert at_threshold["decision"] == "block_stop_criteria_unmet"
    assert at_threshold["disposition_class"] == "expected_fail_blocked"
    assert "stop_criterion_unmet:stale_collector_fenced" in at_threshold["violations"]
    assert at_threshold["operational_approval_granted"] is False

    just_above = _simulate_tabletop_offline(
        tmp_path / "just_above",
        staleness_seconds=EVALUATOR.STALE_COLLECTOR_THRESHOLD_SECONDS + 1,
    )
    assert just_above["decision"] == "contain_restore_and_verify_tabletop"
    assert just_above["disposition_class"] == "observed_pass"

    no_auth = _simulate_tabletop_offline(
        tmp_path / "no_auth",
        omit_human_auth=True,
    )
    assert no_auth["decision"] == "block_missing_human_authorization"
    assert no_auth["disposition_class"] == "expected_fail_blocked"
    assert no_auth["restored_db_created"] is False

    tampered = _simulate_tabletop_offline(
        tmp_path / "tampered",
        tamper_backup=True,
    )
    assert tampered["decision"] == "block_unverified_restore_evidence"
    assert tampered["disposition_class"] == "expected_fail_blocked"
    assert "backup_digest_mismatch" in tampered["violations"]
    assert tampered["restored_db_created"] is False

    live = _simulate_tabletop_offline(
        tmp_path / "live",
        live_traffic_used=True,
    )
    assert live["decision"] == "block_out_of_scope"
    assert live["disposition_class"] == "not_supported"
    assert "live_traffic_forbidden" in live["violations"]


def test_three_collections_lineage_passive_discovery_and_role_matrix_invariants() -> None:
    boundary = RECEIPT["collections_boundary"]
    assert boundary == {
        "separated_schemas": ["user_data", "hardware_catalog", "software_catalog"],
        "unit_records_confined_to": "user_data",
        "preserve_source_payload_lineage": True,
        "explicit_unverified_fields": True,
        "passive_discovery_only": True,
        "compute_opt_in_default": False,
    }
    assert tuple(boundary["separated_schemas"]) == EVALUATOR.THREE_SCHEMAS

    # Observation schema & dual-source fixture preserve source lineage and explicit nulls.
    required_obs_fields = set(OBS_SCHEMA["required"])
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
    } <= required_obs_fields
    assert OBS_SCHEMA["if"] == {"properties": {"catalog_id": {"type": "null"}}}
    assert OBS_SCHEMA["then"] == {"properties": {"match_confidence": {"type": "null"}}}
    assert len(DUAL_SOURCE) >= 2
    for record in DUAL_SOURCE:
        assert required_obs_fields <= set(record)
        assert record["catalog_id"] is None
        assert record["match_confidence"] is None

    # Severity & role matrix matches evaluator canonical definitions and SLA orderings.
    assert set(RECEIPT["severity_and_roles"]) == set(EVALUATOR.INCIDENT_CLASSES)
    for iclass, matrix in RECEIPT["severity_and_roles"].items():
        assert matrix == EVALUATOR.INCIDENT_CLASS_MATRIX[iclass]
        assert matrix["default_severity"] in EVALUATOR.SEVERITY_LEVELS
        assert matrix["escalates_to_on_restore_or_staleness"] == "sev1_critical"
        for role_key in (
            "containment_owner",
            "human_authorization_owner",
            "evidence_custody_owner",
            "communications_owner",
            "recovery_validation_owner",
        ):
            assert matrix[role_key] in EVALUATOR.ALLOWED_RESPONSE_ROLES


@pytest.mark.parametrize(
    ("mutator", "expected_decision", "expected_violation"),
    [
        (
            lambda s: s.__setitem__("environment", "production"),
            "block_out_of_scope",
            "unsupported_environment:production",
        ),
        (
            lambda s: s.__setitem__("live_traffic_used", True),
            "block_out_of_scope",
            "live_traffic_forbidden",
        ),
        (
            lambda s: s.__setitem__("targets_live_user_or_device", True),
            "block_out_of_scope",
            "live_user_or_device_forbidden",
        ),
        (
            lambda s: s.__setitem__("input_digests_verified", False),
            "block_invalid_input",
            "input_digests_not_verified",
        ),
        (
            lambda s: s.__setitem__("incident_class", "unknown_class"),
            "block_unknown_incident_or_severity",
            "unknown_incident_class:unknown_class",
        ),
        (
            lambda s: s.__setitem__("severity", "sev9_unknown"),
            "block_unknown_incident_or_severity",
            "unknown_severity:sev9_unknown",
        ),
        (
            lambda s: s.__setitem__("recovery_action", "unapproved_wipe"),
            "block_unknown_incident_or_severity",
            "unknown_recovery_action:unapproved_wipe",
        ),
        (
            lambda s: s.__setitem__("target_collection", "hardware_catalog"),
            "block_architectural_or_privacy_violation",
            "incident_records_must_reside_in_user_data",
        ),
        (
            lambda s: s.__setitem__("compute_opt_in", True),
            "block_architectural_or_privacy_violation",
            "compute_opt_in_must_be_false",
        ),
        (
            lambda s: s.__setitem__("passive_discovery_only", False),
            "block_architectural_or_privacy_violation",
            "passive_discovery_only_must_be_true",
        ),
        (
            lambda s: s.__setitem__("unredacted_secrets_or_serials_present", True),
            "block_architectural_or_privacy_violation",
            "unredacted_secrets_or_serials_forbidden",
        ),
        (
            lambda s: s["lifecycle_gates"].pop("evidence_custody"),
            "block_incomplete_ownership_or_timestamps",
            "missing_gate:evidence_custody",
        ),
        (
            lambda s: s["lifecycle_gates"]["containment"].__setitem__("timestamp", "2026-12-06T20:59:59Z"),
            "block_incomplete_ownership_or_timestamps",
            "gate_timestamp_before_detected_at:containment",
        ),
        (
            lambda s: s["lifecycle_gates"]["human_authorization"].__setitem__(
                "approver_role", "RELEASE_MANAGER"
            ),
            "block_missing_human_authorization",
            "self_approval_forbidden",
        ),
        (
            lambda s: s.__setitem__("backup_digest_matches", False),
            "block_unverified_restore_evidence",
            "backup_digest_mismatch",
        ),
        (
            lambda s: s["lifecycle_gates"]["communications_decision"].__setitem__(
                "channel", "public_issue_tracker"
            ),
            "block_unapproved_or_sensitive_communication",
            "external_disclosure_not_approved",
        ),
        (
            lambda s: s["stop_criteria"].__setitem__("post_restore_reconciled", False),
            "block_stop_criteria_unmet",
            "stop_criterion_unmet:post_restore_reconciled",
        ),
    ],
)
def test_evaluator_fails_closed_across_all_gate_boundaries(
    mutator: Any, expected_decision: str, expected_violation: str
) -> None:
    scenario = copy.deepcopy(RECEIPT["checks"][0]["input_scenario"])
    mutator(scenario)
    res = _evaluate_scenario_offline(scenario)
    assert res["decision"] == expected_decision
    assert expected_violation in res["violations"]
    assert res["operational_approval_granted"] is False
    assert res["compute_opt_in"] is False
    if expected_decision == "block_out_of_scope":
        assert res["disposition_class"] == "not_supported"
    else:
        assert res["disposition_class"] == "expected_fail_blocked"


# --- 4. Acceptance criterion: failed negative control & tamper block receipt --


@pytest.mark.parametrize("neg_id", REQUIRED_NEGATIVE_CONTROLS)
def test_every_failed_or_mutated_negative_control_blocks_receipt(neg_id: str) -> None:
    idx = next(i for i, c in enumerate(RECEIPT["checks"]) if c["id"] == neg_id)

    # 1) Negative control unexpectedly passing blocks the receipt.
    passed_neg = copy.deepcopy(RECEIPT)
    passed_neg["checks"][idx]["actual_disposition"] = "observed_pass"
    res_pass = _validate_receipt_offline(passed_neg, root=ROOT)
    assert res_pass["valid"] is False
    assert res_pass["operational_approval_granted"] is False
    assert f"failed_negative_control_blocks_receipt:{neg_id}" in res_pass["violations"]

    # 2) Unknown disposition on negative control is rejected fail-closed.
    unknown_neg = copy.deepcopy(RECEIPT)
    unknown_neg["checks"][idx]["actual_disposition"] = "unknown"
    res_unknown = _validate_receipt_offline(unknown_neg, root=ROOT)
    assert res_unknown["valid"] is False
    assert f"UNKNOWN_DISPOSITION_REJECTED:{neg_id}" in res_unknown["violations"]

    # 3) Missing input_scenario on negative control blocks the receipt.
    no_scenario = copy.deepcopy(RECEIPT)
    no_scenario["checks"][idx].pop("input_scenario")
    res_missing = _validate_receipt_offline(no_scenario, root=ROOT)
    assert res_missing["valid"] is False
    assert f"missing_input_scenario:{neg_id}" in res_missing["violations"]


@pytest.mark.parametrize(
    ("mutator", "expected_violation"),
    [
        (
            lambda r: r.__setitem__("operational_approval_granted", True),
            "operational_approval_must_be_false",
        ),
        (
            lambda r: r.__setitem__("implicit_approval_allowed", True),
            "implicit_approval_must_be_false",
        ),
        (
            lambda r: r.__setitem__("passive_discovery_only", False),
            "passive_discovery_only_must_be_true",
        ),
        (
            lambda r: r.__setitem__("compute_opt_in_required", False),
            "compute_opt_in_required_must_be_true",
        ),
        (
            lambda r: r.__setitem__("overall_decision", "approved_for_production"),
            "unexpected_overall_decision",
        ),
        (
            lambda r: r["collections_boundary"].__setitem__(
                "unit_records_confined_to", "hardware_catalog"
            ),
            "unit_records_must_stay_in_user_data",
        ),
        (
            lambda r: r["collections_boundary"].__setitem__("compute_opt_in_default", True),
            "compute_opt_in_default_must_be_false",
        ),
        (
            lambda r: r["input_digests"].__setitem__(
                "schemas/observations/v1.json", "sha256:" + ("0" * 64)
            ),
            "input_digest_mismatch:schemas/observations/v1.json",
        ),
        (
            lambda r: r["artifact_hashes"].__setitem__(
                "docs/release/incident-management.md", "sha256:" + ("0" * 64)
            ),
            "artifact_hash_mismatch:docs/release/incident-management.md",
        ),
        (
            lambda r: r["checks"][0].__setitem__(
                "observed_decision", "unexpected_override_decision"
            ),
            "observed_decision_mismatch:pos-stale-collector-and-restore-tabletop",
        ),
        (
            lambda r: r["checks"][10].__setitem__("actual_disposition", "observed_pass"),
            "disposition_mismatch:live-pager-oncall-routing-integration:not_run!=observed_pass",
        ),
        (
            lambda r: r["checks"][11].__setitem__("actual_disposition", "observed_pass"),
            "disposition_mismatch:live-production-traffic-and-device-incident:not_supported!=observed_pass",
        ),
        (
            lambda r: r["non_covered_cases"].pop("live-pager-oncall-routing-integration"),
            "undocumented_non_covered_case:live-pager-oncall-routing-integration",
        ),
        (
            lambda r: r.__setitem__(
                "checks", [c for c in r["checks"] if c["kind"] != "negative_control"]
            ),
            "missing_unknown_or_rejected_control",
        ),
    ],
)
def test_receipt_validator_blocks_tamper_conflation_and_approval_bypass(
    mutator: Any, expected_violation: str
) -> None:
    tampered = copy.deepcopy(RECEIPT)
    mutator(tampered)
    res = _validate_receipt_offline(tampered, root=ROOT)
    assert res["valid"] is False
    assert res["operational_approval_granted"] is False
    assert expected_violation in res["violations"], res["violations"]


# --- 5. Scoped verification report & unexercised-capability reporting --------


def collect_unexercised_capabilities() -> list[dict[str, Any]]:
    """Return explicit unexercised capability records for offline ST02 verification."""
    return [dict(item) for item in UNEXERCISED_CAPABILITIES]


def build_st02_verification_report(tmp_dir: Path) -> dict[str, Any]:
    """Execute all named ST02 controls offline without mutating any pinned files."""
    pinned_paths: dict[str, Path] = {
        "receipt": RECEIPT_PATH,
        "runbook": RUNBOOK_PATH,
        "st02_prompt": ST02_PROMPT_PATH,
        "evaluator": EVALUATOR_PATH,
        "parent_t01": PARENT_T01_PATH,
        "sibling_st01": SIBLING_ST01_PATH,
        "observation_schema": OBS_SCHEMA_PATH,
        "dual_source": DUAL_SOURCE_PATH,
    }
    for rel_path in RECEIPT["input_digests"]:
        pinned_paths[f"input:{rel_path}"] = ROOT / rel_path

    pre_hashes = {name: _sha256_prefixed(path) for name, path in pinned_paths.items()}

    receipt_result = _validate_receipt_offline(copy.deepcopy(RECEIPT), root=ROOT)
    tabletop_drill = _simulate_tabletop_offline(
        tmp_dir / "report_drill", staleness_seconds=5400
    )

    control_results: list[dict[str, Any]] = []
    for recorded in RECEIPT["checks"]:
        observed = _execute_named_control(recorded)
        matched = (
            observed["disposition"] == recorded["expected_disposition"]
            and observed["disposition"] == recorded["actual_disposition"]
            and observed["operational_approval_granted"] is False
            and observed["state_mutated"] is False
        )
        if recorded["kind"] in ("positive", "negative_control"):
            matched = matched and (
                observed["decision"] == recorded["expected_decision"]
                and observed["decision"] == recorded["observed_decision"]
            )
        control_results.append(
            {
                "id": recorded["id"],
                "kind": recorded["kind"],
                "disposition": observed["disposition"],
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
        "live_traffic_used": False,
        "passive_discovery_only": RECEIPT["passive_discovery_only"],
        "operational_approval_granted": receipt_result["operational_approval_granted"],
        "implicit_approval_allowed": RECEIPT["implicit_approval_allowed"],
        "receipt_valid": receipt_result["valid"],
        "overall_decision": RECEIPT["overall_decision"],
        "tabletop_drill_decision": tabletop_drill["decision"],
        "pinned_artifacts_unmutated": pre_hashes == post_hashes,
        "all_controls_matched": (
            receipt_result["violations"] == []
            and tabletop_drill["decision"] == "contain_restore_and_verify_tabletop"
            and all(item["matched"] for item in control_results)
        ),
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
    assert report["live_traffic_used"] is False
    assert report["passive_discovery_only"] is True
    assert report["operational_approval_granted"] is False
    assert report["implicit_approval_allowed"] is False
    assert report["receipt_valid"] is True
    assert (
        report["overall_decision"]
        == "synthetic_incident_tabletop_verified_no_operational_approval"
    )
    assert report["tabletop_drill_decision"] == "contain_restore_and_verify_tabletop"
    assert report["pinned_artifacts_unmutated"] is True
    assert report["all_controls_matched"] is True
    assert report["exercised"] == {
        "total_checks": 12,
        "positive_checks": 3,
        "negative_controls": 7,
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
