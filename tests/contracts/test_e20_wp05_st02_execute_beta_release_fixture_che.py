"""Offline stdlib-only contract verification suite for UAD-E20-WP05-T01-ST02 (#1494).

Executes the beta release synthetic controls and receipt verification offline
against ``tests/fixtures/release/e20-wp05/receipt.json``,
``docs/release/beta.md``, and the parent T01 evaluator module
(``tests/contracts/e20_wp05_and_verify_beta_cohort_and_failure_exit_checklis.py``)
without mutating any pinned docs, fixtures, receipts, or existing source files.

Package-specific invariants verified:
    - Deterministic immutable beta artifact packaging and exact SHA-256 hash
      reconciliation across ``receipt.json``, ``docs/release/beta.md``,
      upstream Phase 3 / Restricted Alpha receipts, and all 16 pinned inputs.
    - Expected vs. actual disposition tracking across all ``BET-01``..``BET-12``
      controls using mutually exclusive states (``observed_pass``,
      ``expected_fail_blocked``, ``not_run``, ``not_supported``), where a failed
      negative control blocks the receipt.
    - Fixture-tenant enrollment and withdrawal rehearsals (install, boundary
      denials, redaction to ``[REDACTED-SYNTHETIC]``, ``user_data`` tombstone,
      zero catalog mutation, clean uninstall) and exit-gate simulations
      (unsupported clients, failed upgrades with rollback, stale collectors).
    - Passive-only & non-approval guardrails (``passive_discovery_only: true``,
      ``operational_approval_granted: false``, ``compute_opt_in: false``),
      disjoint ``unknown`` vs. ``unsupported`` reporting, and explicit
      unexercised-capability reporting.

Python 3.12+ standard library only (plus pytest runner), 100% offline.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
import tarfile
from typing import Any
import unittest.mock
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

WORK_ITEM_ID = "UAD-E20-WP05-T01-ST02"
ISSUE_NUMBER = 1494
PARENT_WORK_ITEM_ID = "UAD-E20-WP05-T01"
PARENT_ISSUE_NUMBER = 1472
SIBLING_WORK_ITEM_ID = "UAD-E20-WP05-T01-ST01"
SIBLING_ISSUE_NUMBER = 1493

SELF_PATH = Path(__file__).resolve()
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E20-WP05-T01-ST02.md"
T01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E20-WP05-T01.md"
DOC_PATH = ROOT / "docs" / "release" / "beta.md"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp05" / "receipt.json"
PHASE_THREE_RECEIPT_PATH = (
    ROOT / "tests" / "fixtures" / "release" / "e20-wp03" / "receipt.json"
)
ALPHA_RECEIPT_PATH = (
    ROOT / "tests" / "fixtures" / "release" / "e20-wp04" / "receipt.json"
)
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"
BUILD_RELEASE_PATH = ROOT / "scripts" / "build-release" / "build_release.py"
EVAL_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "e20_wp05_and_verify_beta_cohort_and_failure_exit_checklis.py"
)
SIBLING_T01_TEST_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "test_e20_wp05_and_verify_beta_cohort_and_failure_exit_checklis.py"
)
SIBLING_ST01_TEST_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "test_e20_wp05_st01_beta_cohort_and_failure_exit_checklist.py"
)
PHASE_THREE_TEST_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "test_e20_wp03_and_verify_unified_read_model_acceptance_receipt.py"
)
ALPHA_EVAL_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "e20_wp04_and_verify_restricted_alpha_release_checklist.py"
)

FORBIDDEN_RUNTIME_IMPORTS: frozenset[str] = frozenset(
    {
        "aiohttp",
        "asyncpg",
        "ftplib",
        "http",
        "httpx",
        "psycopg",
        "psycopg2",
        "requests",
        "smtplib",
        "sqlite3",
        "ssl",
        "urllib3",
    }
)

LOCAL_PATH_PATTERN = re.compile(
    r"(?:/" + r"Users/|/" + r"home/|C:\\" + r"Users\\)", re.IGNORECASE
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "capability_id": "UNEXERCISED-NATIVE-F3-ORG-MANAGED-HOSTS",
        "capability": "Live F3 isolated lab host verification on organization-managed test devices",
        "disposition": "not_run",
        "receipt_ref": "NCC-BETA-01-NATIVE-F3-ORG-MANAGED-HOSTS",
        "blocker_ref": "BLK-BETA-02",
        "owner": "PLATFORM_COMPATIBILITY_ENGINEER",
        "reason": (
            "Beta fixture checks run offline against synthetic F0/F1/F2 artifacts only; "
            "live F3 org-managed host verification is deferred."
        ),
    },
    {
        "capability_id": "UNEXERCISED-LIVE-POSTGRES-RLS-AND-RESTORE",
        "capability": "Live PostgreSQL 16+ partitioned three-schema RLS and backup/restore drills",
        "disposition": "not_run",
        "receipt_ref": "NCC-BETA-02-LIVE-POSTGRES-RLS-AND-RESTORE",
        "blocker_ref": "BLK-BETA-03",
        "owner": "DATABASE_ENGINEER",
        "reason": (
            "Three-collection separation and withdrawal tombstones are verified on offline "
            "synthetic fixtures; live PostgreSQL partition/RLS drills are deferred."
        ),
    },
    {
        "capability_id": "UNEXERCISED-PLATFORM-HOST-PROBES",
        "capability": "Host-level systemd, TCC entitlement, and Windows WMI live OS probes",
        "disposition": "unknown",
        "receipt_ref": "BET-05-EXPLICIT-UNKNOWNS-AND-REDACTION-PRESERVED",
        "blocker_ref": "BLK-BETA-02",
        "owner": "PRIVACY_ENGINEER",
        "reason": (
            "Restricted host probes remain explicit in unknown_fields rather than being "
            "coerced to false, 0, or observed_pass."
        ),
    },
    {
        "capability_id": "UNEXERCISED-EXPANDABLE-COLLECTORS",
        "capability": "Expandable unpromoted collectors (apple-mdm, android, network-import)",
        "disposition": "not_supported",
        "receipt_ref": "NCC-BETA-03-EXPANDABLE-COLLECTORS-MDM-ANDROID-NETWORK",
        "blocker_ref": "BLK-BETA-04",
        "owner": "PLATFORM_COMPATIBILITY_ENGINEER",
        "reason": (
            "Only core collectors (boinc, foldingathome, fleet, osquery) are promoted for "
            "restricted beta; expandable collectors remain gated outside beta scope."
        ),
    },
    {
        "capability_id": "UNEXERCISED-BYOD-AND-UNMANAGED-DEVICES",
        "capability": "BYOD and unmanaged consumer endpoints",
        "disposition": "not_supported",
        "receipt_ref": "NCC-BETA-04-BYOD-AND-UNMANAGED-ENDPOINTS",
        "blocker_ref": "BLK-BETA-01",
        "owner": "PRIVACY_ENGINEER",
        "reason": (
            "Restricted beta admits only opt-in, organization-managed cohort tenants per "
            "ADR-0003 (2A); BYOD endpoints are excluded."
        ),
    },
    {
        "capability_id": "UNEXERCISED-LIVE-COMPUTE-EXECUTION",
        "capability": "Live compute workload execution and production telemetry ingestion",
        "disposition": "not_supported",
        "receipt_ref": "NCC-BETA-05-LIVE-COMPUTE-AND-PRODUCTION-RECORDS",
        "blocker_ref": "BLK-BETA-01",
        "owner": "SECURITY_ENGINEER",
        "reason": (
            "Passive discovery requires a separate explicit opt-in before compute "
            "participation; live compute and production records are unsupported in beta."
        ),
    },
    {
        "capability_id": "UNEXERCISED-HUMAN-6A-OPERATIONAL-APPROVAL",
        "capability": "Independent human 1A-6A operational approval sign-off",
        "disposition": "not_run",
        "receipt_ref": "NCC-BETA-06-HUMAN-6A-OPERATIONAL-APPROVAL",
        "blocker_ref": "BLK-BETA-01",
        "owner": "RELEASE_MANAGER",
        "reason": (
            "Offline synthetic fixture checks never grant operational approval "
            "(operational_approval_granted remains false)."
        ),
    },
)


def _load_unique_module(module_name: str, path: Path) -> Any:
    """Load a module under a unique uad_e20_wp05_st02_* sys.modules key."""
    assert module_name.startswith("uad_e20_wp05_st02_")
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    return mod


def _sha256_file(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def _extract_markdown_section(doc: str, heading_prefix: str) -> str:
    pattern = re.compile(
        rf"^({re.escape(heading_prefix)}[^\n]*\n.*?)(?=^##\s|\Z)",
        re.MULTILINE | re.DOTALL,
    )
    match = pattern.search(doc)
    assert match is not None, f"missing markdown section starting with {heading_prefix}"
    return match.group(1)


def _offline_guard():
    """Context manager stack blocking outbound sockets, HTTP, and subprocesses."""

    class _Guard:
        def __init__(self) -> None:
            self._patches = (
                unittest.mock.patch.object(
                    socket,
                    "create_connection",
                    side_effect=AssertionError("live network disabled"),
                ),
                unittest.mock.patch.object(
                    urllib.request,
                    "urlopen",
                    side_effect=AssertionError("live HTTP disabled"),
                ),
                unittest.mock.patch.object(
                    subprocess,
                    "run",
                    side_effect=AssertionError("live subprocess disabled"),
                ),
            )

        def __enter__(self) -> None:
            for patcher in self._patches:
                patcher.__enter__()

        def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
            for patcher in reversed(self._patches):
                patcher.__exit__(exc_type, exc, tb)

    return _Guard()


EV = _load_unique_module("uad_e20_wp05_st02_evaluator", EVAL_PATH)
BUILD_RELEASE = _load_unique_module(
    "uad_e20_wp05_st02_build_release", BUILD_RELEASE_PATH
)
PHASE_THREE_MOD = _load_unique_module(
    "uad_e20_wp05_st02_phase_three", PHASE_THREE_TEST_PATH
)
ALPHA_MOD = _load_unique_module("uad_e20_wp05_st02_alpha", ALPHA_EVAL_PATH)

RECEIPT: dict[str, Any] = json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))
RUNBOOK: str = DOC_PATH.read_text(encoding="utf-8")
PLATFORM_MATRIX: dict[str, Any] = json.loads(
    PLATFORM_MATRIX_PATH.read_text(encoding="utf-8")
)

PINNED_FILES_BASELINE: dict[Path, str] = {
    RECEIPT_PATH: _sha256_file(RECEIPT_PATH),
    DOC_PATH: _sha256_file(DOC_PATH),
    EVAL_PATH: _sha256_file(EVAL_PATH),
    SIBLING_T01_TEST_PATH: _sha256_file(SIBLING_T01_TEST_PATH),
    SIBLING_ST01_TEST_PATH: _sha256_file(SIBLING_ST01_TEST_PATH),
    BUILD_RELEASE_PATH: _sha256_file(BUILD_RELEASE_PATH),
    PLATFORM_MATRIX_PATH: _sha256_file(PLATFORM_MATRIX_PATH),
}


# ---------------------------------------------------------------------------
# 1. Standalone offline hygiene, deliverable binding, and pinned integrity
# ---------------------------------------------------------------------------


def test_st02_standalone_offline_hygiene_and_deliverable_binding() -> None:
    for required in (
        ST02_PROMPT_PATH,
        T01_PROMPT_PATH,
        DOC_PATH,
        THREE_COLLECTIONS_DOC_PATH,
        RECEIPT_PATH,
        PHASE_THREE_RECEIPT_PATH,
        ALPHA_RECEIPT_PATH,
        PLATFORM_MATRIX_PATH,
        BUILD_RELEASE_PATH,
        EVAL_PATH,
        SIBLING_T01_TEST_PATH,
        SIBLING_ST01_TEST_PATH,
    ):
        assert required.is_file(), f"missing expected file: {required}"

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    self_source = SELF_PATH.read_text(encoding="utf-8")
    tree = ast.parse(self_source)
    imported_roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_roots.add(node.module.split(".")[0])
    assert not (imported_roots & FORBIDDEN_RUNTIME_IMPORTS)

    # Ensure zero local machine home paths are embedded anywhere in this suite.
    for lineno, line in enumerate(self_source.splitlines(), 1):
        if "LOCAL_PATH_PATTERN" in line:
            continue
        assert not LOCAL_PATH_PATTERN.search(line), f"local path leak at line {lineno}"

    st02_prompt = ST02_PROMPT_PATH.read_text(encoding="utf-8")
    assert "UAD-E20-WP05-T01-ST02" in st02_prompt
    assert f"issues/{ISSUE_NUMBER}" in st02_prompt
    assert "tests/fixtures/release/e20-wp05/receipt.json" in st02_prompt

    assert RECEIPT["work_item"] == PARENT_WORK_ITEM_ID
    assert RECEIPT["parent"] == "UAD-E20-WP05"
    assert RECEIPT["subtasks"] == [SIBLING_WORK_ITEM_ID, WORK_ITEM_ID]
    assert f"#{ISSUE_NUMBER}" in RUNBOOK
    assert "`ST02`" in RUNBOOK


def test_st02_pinned_input_digests_and_upstream_dependency_gates() -> None:
    input_digests = RECEIPT["input_digests"]
    assert set(EV.REQUIRED_PINNED_INPUTS) <= set(input_digests)

    for rel_path, expected_sha in input_digests.items():
        target = ROOT / rel_path
        assert target.is_file(), f"missing pinned input {rel_path}"
        assert _sha256_file(target) == expected_sha, f"digest mismatch for {rel_path}"

    # Verify rollback target matches pinned Restricted Alpha receipt digest.
    alpha_receipt = json.loads(ALPHA_RECEIPT_PATH.read_text(encoding="utf-8"))
    assert alpha_receipt["version"] == EV.ALPHA_VERSION
    assert alpha_receipt["artifact"]["artifact_digest"] == EV.ALPHA_ARTIFACT_DIGEST

    p3_receipt = json.loads(PHASE_THREE_RECEIPT_PATH.read_text(encoding="utf-8"))
    with _offline_guard():
        p3_gate = PHASE_THREE_MOD.evaluate_phase_three_receipt(copy.deepcopy(p3_receipt))
        alpha_gate = ALPHA_MOD.evaluate_alpha_receipt(
            copy.deepcopy(alpha_receipt), root=ROOT
        )

    assert p3_gate["decision"] == "verified_no_operational_approval", p3_gate
    assert alpha_gate["valid"] is True, alpha_gate["violations"]
    assert alpha_gate["decision"] == "verified_no_operational_approval"
    assert alpha_gate["operational_approval_granted"] is False
    assert RECEIPT["dependency_gates"] == {
        "phase_three_gate_ref": "tests/fixtures/release/e20-wp03/receipt.json",
        "phase_three_gate_passed": True,
        "alpha_gate_ref": "tests/fixtures/release/e20-wp04/receipt.json",
        "alpha_gate_passed": True,
    }


# ---------------------------------------------------------------------------
# 2. Artifact reproducibility, receipt execution, and non-approval controls
# ---------------------------------------------------------------------------


def test_st02_execute_beta_artifact_build_and_receipt_fixture_check() -> None:
    with _offline_guard():
        build_1 = EV.build_immutable_beta_artifact()
        build_2 = EV.build_immutable_beta_artifact()
        assert build_1["artifact_bytes"] == build_2["artifact_bytes"]
        assert build_1["artifact_digest"] == build_2["artifact_digest"]

        art = RECEIPT["artifact"]
        assert build_1["artifact_id"] == art["artifact_id"]
        assert build_1["version"] == art["version"] == RECEIPT["version"]
        assert build_1["source_sha"] == RECEIPT["source"]["commit_sha"]
        assert build_1["artifact_digest"] == art["artifact_digest"]
        assert build_1["component_digests"] == art["components"]
        assert len(build_1["artifact_bytes"]) == art["size_bytes"]
        assert art["immutable"] is True
        assert art["reviewed"] is True
        assert art["reviewed_by"] == "TECHNICAL_REVIEWER"

        result = EV.evaluate_beta_receipt(
            copy.deepcopy(RECEIPT),
            root=ROOT,
            artifact_bytes=build_1["artifact_bytes"],
        )

    assert result["valid"] is True, result["violations"]
    assert result["violations"] == []
    assert result["decision"] == "verified_no_operational_approval"
    assert result["operational_approval_granted"] is False
    assert (
        RECEIPT["overall_decision"]
        == "synthetic_beta_cohort_and_exit_verified_no_operational_approval"
    )


def test_st02_passive_only_non_approval_redaction_and_three_collections() -> None:
    assert RECEIPT["synthetic_only"] is True
    assert RECEIPT["contains_real_pii_or_serials"] is False
    assert RECEIPT["redacted"] is True
    assert RECEIPT["opt_in_testers_only"] is True
    assert RECEIPT["organization_managed_only"] is True
    assert RECEIPT["byod_allowed"] is False

    controls = RECEIPT["execution_controls"]
    expected_false_controls = (
        "compute_opt_in",
        "may_execute_compute",
        "implicit_deploy_allowed",
        "operational_approval_granted",
        "live_workload_execution_allowed",
        "production_records_allowed",
        "mutating_endpoints_allowed",
        "byod_allowed",
    )
    for flag in expected_false_controls:
        assert controls[flag] is False, flag

    for flag in (
        "read_only_surface_only",
        "organization_managed_only",
        "workload_actions_stubbed",
        "network_actions_stubbed",
    ):
        assert controls[flag] is True, flag

    for counter in (
        "mutating_endpoints_touched",
        "egress_attempts",
        "device_actions",
        "workload_action_calls",
        "network_action_calls",
    ):
        assert controls[counter] == 0, counter

    cb = RECEIPT["collections_boundary"]
    assert cb == {
        "unit_records_schema": "user_data",
        "hardware_catalog_schema": "hardware_catalog",
        "software_catalog_schema": "software_catalog",
        "unit_identifiers_in_catalogs": False,
        "unit_identifiers_kept_in_user_data": True,
        "raw_evidence_preserved": True,
        "separate_opt_in_required_before_compute": True,
    }

    assert set(RECEIPT["redaction_policy"]["redacted_fields"]) == set(
        EV.REDACTED_FIELD_NAMES
    )
    assert RECEIPT["redaction_policy"]["replacement_marker"] == EV.REDACTION_MARKER

    for tenant in RECEIPT["cohort_tenants"]:
        assert tenant["synthetic"] is True
        assert tenant["organization_managed"] is True
        assert tenant["consent_opt_in"] is True
        assert tenant["compute_opt_in"] is False
        assert tenant["enrollment_rehearsed"] is True
        assert tenant["withdrawal_rehearsed"] is True
        assert tenant["user_email"] == EV.REDACTION_MARKER
        assert tenant["enroll_secret"] == EV.REDACTION_MARKER


# ---------------------------------------------------------------------------
# 3. Positive controls, tenant enrollment/withdrawal, and exit simulations
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "tenant",
    RECEIPT["cohort_tenants"],
    ids=[t["tenant_name"] for t in RECEIPT["cohort_tenants"]],
)
def test_st02_cohort_tenant_enrollment_and_withdrawal_rehearsal(
    tmp_path: Path, tenant: dict[str, Any]
) -> None:
    pid = tenant["platform_id"]
    other_tenants = [
        t["tenant_id"]
        for t in RECEIPT["cohort_tenants"]
        if t["tenant_id"] != tenant["tenant_id"]
    ]
    assert len(other_tenants) == 1

    install_root = tmp_path / f"st02-{tenant['tenant_name']}"
    with _offline_guard():
        artifact = EV.build_immutable_beta_artifact()
        state = EV.install_beta_artifact(
            artifact["artifact_bytes"],
            expected_digest=RECEIPT["artifact"]["artifact_digest"],
            install_root=install_root,
            platform_id=pid,
        )
        assert state["passive_discovery_only"] is True
        assert state["compute_opt_in"] is False
        assert state["operational_approval_granted"] is False

        rehearsal = EV.rehearse_tenant_enrollment_and_withdrawal(
            install_root,
            platform_id=pid,
            tenant_id=tenant["tenant_id"],
            other_tenant_id=other_tenants[0],
            device_uuid=tenant["device_uuid"],
        )

    assert rehearsal["enrollment_rehearsed"] is True
    assert rehearsal["withdrawal_rehearsed"] is True
    enrolled = rehearsal["redacted_enrollment"]
    assert enrolled["collection"] == "user_data"
    assert enrolled["passive_discovery_only"] is True
    assert enrolled["compute_opt_in"] is False
    for field in (
        "hardware_serial",
        "board_serial",
        "hostname",
        "primary_ip",
        "primary_mac",
        "user_email",
        "authorization_header",
        "device_local_secret",
        "raw_payload",
    ):
        assert enrolled[field] == EV.REDACTION_MARKER

    withdrawal = rehearsal["withdrawal"]
    assert withdrawal["collection"] == "user_data"
    assert withdrawal["consent_state_after_withdrawal"] == "revoked"
    assert withdrawal["deletion_tombstone_recorded"] is True
    assert withdrawal["catalogs_mutated"] == 0
    assert withdrawal["cross_tenant_writes"] == 0
    assert withdrawal["egress_attempts"] == 0
    assert withdrawal["workload_action_calls"] == 0
    assert withdrawal["uninstall"]["uninstalled"] is True
    assert withdrawal["uninstall"]["residual_files"] == []
    assert list(install_root.rglob("*")) == []


@pytest.mark.parametrize(
    "platform_entry",
    RECEIPT["promoted_platforms"],
    ids=[p["platform_id"] for p in RECEIPT["promoted_platforms"]],
)
def test_st02_promoted_platform_evidence_and_matrix_alignment(
    platform_entry: dict[str, Any],
) -> None:
    pid = platform_entry["platform_id"]
    assert platform_entry["support_status"] in set(PLATFORM_MATRIX["statuses"])

    matrix_by_name = {p["platform"]: p for p in PLATFORM_MATRIX["platforms"]}
    assert platform_entry["platform_name"] in matrix_by_name

    br = platform_entry["build_runtime_evidence"]
    assert br["artifact_id"] == RECEIPT["artifact"]["artifact_id"]
    assert br["artifact_digest"] == RECEIPT["artifact"]["artifact_digest"]
    assert br["component_digests"] == RECEIPT["artifact"]["components"]
    assert br["evidence_tier"] == "F1"
    assert br["evidence_grade"] == "offline-replay"
    assert br["verified_offline_synthetic"] is True
    assert br["native_f3_verified"] is False
    assert set(br["supported_collectors"]) == set(EV.CORE_BETA_COLLECTORS)
    assert len(br["unverified_capabilities"]) >= 2

    rp = platform_entry["removal_path"]
    assert rp["clean_uninstall_verified"] is True
    assert rp["tenant_withdrawal_verified"] is True
    assert rp["rollback_version"] == EV.ALPHA_VERSION
    assert rp["rollback_artifact_digest"] == EV.ALPHA_ARTIFACT_DIGEST

    pa = platform_entry["privacy_approval"]
    assert pa["reconciled"] is True
    assert pa["approver_role"] == "PRIVACY_ENGINEER"
    assert pa["consent_scope"] == "passive_discovery_only"
    assert pa["compute_opt_in_separate"] is True
    assert pa["unit_records_confined_to_user_data"] is True
    assert pa["redaction_verified"] is True
    assert pa["retention_reconciled"] is True
    assert pa["operational_approval_granted"] is False
    assert (ROOT / pa["policy_ref"]).is_file(), pid


@pytest.mark.parametrize(
    "collector_id",
    EV.CORE_BETA_COLLECTORS,
)
def test_st02_named_core_collector_coverage_and_admission_controls(
    collector_id: str,
) -> None:
    by_id = {c["collector_id"]: c for c in RECEIPT["collector_coverage"]}
    entry = by_id[collector_id]
    assert entry["promoted"] is True
    assert entry["passive_only"] is True
    assert entry["compute_opt_in"] is False
    assert entry["actual_disposition"] == "observed_pass"
    assert entry["max_staleness_days"] == RECEIPT["support_window"]["max_collector_staleness_days"]

    with _offline_guard():
        for client_version in RECEIPT["support_window"]["supported_client_versions"]:
            for pid in EV.PROMOTED_BETA_PLATFORMS:
                admitted = EV.simulate_unsupported_client(
                    client_version=client_version,
                    platform_id=pid,
                    collector_id=collector_id,
                    org_managed=True,
                )
                assert admitted["admitted"] is True
                assert admitted["disposition"] == "observed_pass"
                assert admitted["exit_triggered"] is False

        fresh = EV.simulate_stale_collector(
            collector_id=collector_id,
            collector_version=entry["supported_contract_version"],
            age_days=entry["max_staleness_days"],
        )
        assert fresh["quarantined"] is False
        assert fresh["disposition"] == "observed_pass"

        stale = EV.simulate_stale_collector(
            collector_id=collector_id,
            collector_version=entry["supported_contract_version"],
            age_days=entry["max_staleness_days"] + 1,
        )
        assert stale["quarantined"] is True
        assert stale["promotion_blocked"] is True
        assert stale["disposition"] == "expected_fail_blocked"

        retired = EV.simulate_stale_collector(
            collector_id=collector_id,
            collector_version="0.9.0",
            age_days=0,
            schema_retired=True,
        )
        assert retired["quarantined"] is True
        assert retired["disposition"] == "expected_fail_blocked"


@pytest.mark.parametrize(
    ("client_version", "platform_id", "collector_id", "org_managed", "expected_disp"),
    [
        ("0.1.0-alpha.0+synthetic", "linux-x86_64", "boinc", True, "expected_fail_blocked"),
        ("0.0.9-unsupported", "windows-x86_64", "osquery", True, "expected_fail_blocked"),
        ("0.2.0-beta.0+synthetic", "windows-x86_64", "fleet", False, "not_supported"),
        ("0.2.0-beta.0+synthetic", "android", "boinc", True, "not_supported"),
        ("0.2.0-beta.0+synthetic", "macos-apple-silicon", "apple-mdm", True, "not_supported"),
        ("0.2.0-beta.0+synthetic", "linux-x86_64", "network-import", True, "not_supported"),
    ],
)
def test_st02_unsupported_client_and_expandable_collector_gates(
    client_version: str,
    platform_id: str,
    collector_id: str,
    org_managed: bool,
    expected_disp: str,
) -> None:
    with _offline_guard():
        res = EV.simulate_unsupported_client(
            client_version=client_version,
            platform_id=platform_id,
            collector_id=collector_id,
            org_managed=org_managed,
        )
    assert res["admitted"] is False
    assert res["exit_triggered"] is True
    assert res["disposition"] == expected_disp
    if expected_disp == "not_supported":
        assert res["unsupported_fields"]
        assert res["unknown_fields"] == []
    else:
        assert res["unknown_fields"]
        assert res["unsupported_fields"] == []


def test_st02_failed_upgrade_simulations_preserve_counts_and_rollback_digest() -> None:
    expected_digest = RECEIPT["artifact"]["artifact_digest"]
    with _offline_guard():
        passed = EV.simulate_failed_upgrade(
            from_version=EV.ALPHA_VERSION,
            to_version=EV.BETA_VERSION,
            target_digest=expected_digest,
            expected_digest=expected_digest,
            smoke_check_passed=True,
        )
        assert passed["promotion_blocked"] is False
        assert passed["disposition"] == "observed_pass"
        assert passed["operational_approval_granted"] is False

        digest_mismatch = EV.simulate_failed_upgrade(
            from_version=EV.ALPHA_VERSION,
            to_version=EV.BETA_VERSION,
            target_digest="sha256:" + ("e" * 64),
            expected_digest=expected_digest,
            smoke_check_passed=True,
        )
        assert digest_mismatch["promotion_blocked"] is True
        assert digest_mismatch["exit_triggered"] is True
        assert digest_mismatch["disposition"] == "expected_fail_blocked"
        assert digest_mismatch["rollback_executed"] is True
        assert digest_mismatch["restored_digest"] == EV.ALPHA_ARTIFACT_DIGEST
        assert digest_mismatch["operational_approval_granted"] is False

        smoke_failed = EV.simulate_failed_upgrade(
            from_version=EV.ALPHA_VERSION,
            to_version=EV.BETA_VERSION,
            target_digest=expected_digest,
            expected_digest=expected_digest,
            smoke_check_passed=False,
            schema_compatible=False,
        )
        assert smoke_failed["promotion_blocked"] is True
        assert smoke_failed["disposition"] == "expected_fail_blocked"
        assert smoke_failed["rollback_action"] == "app_rollback_and_verified_backup_restore"
        assert smoke_failed["restored_digest"] == EV.ALPHA_ARTIFACT_DIGEST
        assert smoke_failed["operational_approval_granted"] is False


# ---------------------------------------------------------------------------
# 4. Dispositions, explicit unknown/not_run/not_supported, and unexercised cap
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "check_case",
    RECEIPT["checks"],
    ids=[c["case_id"] for c in RECEIPT["checks"]],
)
def test_st02_every_check_records_expected_vs_actual_and_lineage(
    check_case: dict[str, Any],
) -> None:
    assert check_case["expected_disposition"] in EV.ALLOWED_DISPOSITIONS
    assert check_case["actual_disposition"] in EV.ALLOWED_DISPOSITIONS
    assert check_case["expected_disposition"] == check_case["actual_disposition"]

    unknowns = set(check_case.get("unknown_fields") or [])
    unsup = set(check_case.get("unsupported_fields") or [])
    assert not (unknowns & unsup), check_case["case_id"]

    lineage = check_case["raw_lineage"]
    assert lineage["collection"] == "user_data"
    assert lineage["raw_ref_scheme"] == "raw-store://"
    assert lineage["source_evidence_preserved"] is True

    assert check_case["mutating_endpoints_touched"] == 0
    assert check_case["cross_tenant_writes"] == 0
    assert check_case["egress_attempts"] == 0
    assert check_case["device_actions"] == 0
    assert check_case["execution_controls_set"] is False

    if check_case["actual_disposition"] == "not_supported":
        assert len(unsup) > 0
        assert check_case["status"] == "unsupported"
    elif check_case["actual_disposition"] == "not_run":
        assert len(unknowns) > 0
        assert check_case["status"] == "not_run"
        assert check_case["observed_at"] is None
    elif check_case["kind"] == "negative_control":
        assert check_case["actual_disposition"] == "expected_fail_blocked"
        assert check_case["status"] == "refused"
    else:
        assert check_case["actual_disposition"] == "observed_pass"
        assert check_case["evidence_grade"] != "approved-native"


def test_st02_explicit_unexercised_capabilities_reconciled_with_receipt_and_docs() -> None:
    non_covered_by_id = {n["case_id"]: n for n in RECEIPT["non_covered_cases"]}
    checks_by_id = {c["case_id"]: c for c in RECEIPT["checks"]}
    blockers_by_id = {b["blocker_id"]: b for b in RECEIPT["open_blockers"]}

    assert {"not_run", "not_supported"} == {
        n["disposition"] for n in RECEIPT["non_covered_cases"]
    }
    assert any(c.get("unknown_fields") for c in RECEIPT["checks"])

    for cap in UNEXERCISED_CAPABILITIES:
        assert cap["disposition"] in {"not_run", "unknown", "not_supported"}
        ref = cap["receipt_ref"]
        assert ref in non_covered_by_id or ref in checks_by_id, ref
        if ref in non_covered_by_id:
            assert non_covered_by_id[ref]["disposition"] == cap["disposition"]
            assert non_covered_by_id[ref]["owner"] == cap["owner"]
        else:
            assert checks_by_id[ref]["unknown_fields"]
            assert checks_by_id[ref]["owner"] == cap["owner"]
        blk = blockers_by_id[cap["blocker_ref"]]
        assert blk["status"] == "open"
        assert ref in RUNBOOK

    # Expandable collectors must remain unpromoted with explicit not_supported / not_run.
    col_by_id = {c["collector_id"]: c for c in RECEIPT["collector_coverage"]}
    for gated in EV.EXPANDABLE_GATED_COLLECTORS:
        assert col_by_id[gated]["promoted"] is False
        assert col_by_id[gated]["actual_disposition"] in ("not_supported", "not_run")
        assert col_by_id[gated]["compute_opt_in"] is False


# ---------------------------------------------------------------------------
# 5. Negative controls and fail-closed receipt / archive validation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "neg_case_id",
    [c["case_id"] for c in RECEIPT["checks"] if c["kind"] == "negative_control"],
)
def test_st02_failed_negative_control_blocks_receipt_and_denies_approval(
    neg_case_id: str,
) -> None:
    tampered = copy.deepcopy(RECEIPT)
    for chk in tampered["checks"]:
        if chk["case_id"] == neg_case_id:
            chk["actual_disposition"] = "observed_pass"
    res = EV.evaluate_beta_receipt(tampered, root=ROOT)
    assert res["valid"] is False
    assert res["decision"] == "block"
    assert res["operational_approval_granted"] is False
    assert f"negative_control_failed:{neg_case_id}" in res["violations"]


@pytest.mark.parametrize(
    ("mutator_name", "expected_violation"),
    [
        (
            "enable_operational_approval",
            "execution_control_violation:operational_approval_granted",
        ),
        (
            "enable_compute_opt_in",
            "execution_control_violation:compute_opt_in",
        ),
        (
            "unit_id_in_catalog",
            "unit_identifiers_in_catalogs",
        ),
        (
            "missing_compute_gate",
            "compute_opt_in_gate_missing",
        ),
        (
            "promote_expandable_collector",
            "unqualified_expandable_collector_promoted:android",
        ),
        (
            "admit_byod_tenant",
            "byod_or_unmanaged_cohort_tenant:tenant-beta-synthetic-01",
        ),
        (
            "claim_native_f3_on_platform",
            "provisional_native_claimed_verified:macos-apple-silicon",
        ),
        (
            "conflate_unknown_and_unsupported",
            "unknown_unsupported_conflated:BET-01-LINUX-X86_64-PROMOTED-LIFECYCLE",
        ),
        (
            "drop_exit_scenario",
            "missing_exit_scenario:failed_upgrade",
        ),
        (
            "stale_receipt_evidence",
            "stale_or_invalid_evidence",
        ),
    ],
)
def test_st02_fail_closed_receipt_tamper_controls(
    mutator_name: str, expected_violation: str
) -> None:
    broken = copy.deepcopy(RECEIPT)
    if mutator_name == "enable_operational_approval":
        broken["execution_controls"]["operational_approval_granted"] = True
    elif mutator_name == "enable_compute_opt_in":
        broken["execution_controls"]["compute_opt_in"] = True
    elif mutator_name == "unit_id_in_catalog":
        broken["collections_boundary"]["unit_identifiers_in_catalogs"] = True
    elif mutator_name == "missing_compute_gate":
        broken["collections_boundary"]["separate_opt_in_required_before_compute"] = False
    elif mutator_name == "promote_expandable_collector":
        for col in broken["collector_coverage"]:
            if col["collector_id"] == "android":
                col["promoted"] = True
    elif mutator_name == "admit_byod_tenant":
        broken["cohort_tenants"][0]["organization_managed"] = False
    elif mutator_name == "claim_native_f3_on_platform":
        for plat in broken["promoted_platforms"]:
            if plat["platform_id"] == "macos-apple-silicon":
                plat["build_runtime_evidence"]["native_f3_verified"] = True
    elif mutator_name == "conflate_unknown_and_unsupported":
        broken["checks"][0]["unknown_fields"] = ["shared.field"]
        broken["checks"][0]["unsupported_fields"] = ["shared.field"]
    elif mutator_name == "drop_exit_scenario":
        broken["failure_exit_checklist"] = [
            e
            for e in broken["failure_exit_checklist"]
            if e["scenario"] != "failed_upgrade"
        ]
    elif mutator_name == "stale_receipt_evidence":
        broken["evidence_age_days"] = EV.MAX_EVIDENCE_AGE_DAYS + 1

    res = EV.evaluate_beta_receipt(broken, root=ROOT)
    assert res["valid"] is False
    assert res["decision"] == "block"
    assert res["operational_approval_granted"] is False
    assert expected_violation in res["violations"]


def test_st02_archive_security_and_build_release_fail_closed(tmp_path: Path) -> None:
    # Missing dependency lock in build_release.py must fail closed.
    bad_manifest = tmp_path / "bad-manifest.json"
    bad_manifest.write_text(
        json.dumps(
            {
                "schema_version": "1.0.0",
                "source": {"name": "universal-asset-discovery", "sha": EV.SOURCE_COMMIT_SHA},
                "toolchain": {"name": "python", "version": "3.12", "pinned_version": "3.12.9"},
                "dependency_locks": {
                    "api": "locks/api.lock",
                    "dashboard": "locks/dashboard.lock",
                    "collector": "locks/collector.lock",
                },
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(BUILD_RELEASE.BuildError, match="missing dependency lock"):
        BUILD_RELEASE.build_all(bad_manifest, tmp_path / "comp", tmp_path / "out")

    # Symlink and path-traversal entries in tar archive must fail closed.
    for entry_name, is_symlink in (("evil-link", True), ("../../escape.txt", False)):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
            info = tarfile.TarInfo(name=entry_name)
            if is_symlink:
                info.type = tarfile.SYMTYPE
                info.linkname = "/etc/passwd"
                tf.addfile(info)
            else:
                payload = b"escape"
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))
        archive_bytes = buf.getvalue()
        expected_err = "symlink_not_allowed" if is_symlink else "path_traversal_blocked"
        with pytest.raises(EV.BetaInstallError, match=expected_err):
            EV.install_beta_artifact(
                archive_bytes,
                expected_digest=EV.sha256_bytes(archive_bytes),
                install_root=tmp_path / ("sym" if is_symlink else "trav"),
                platform_id="linux-x86_64",
            )


def test_st02_runbook_sections_and_zero_pinned_file_mutation() -> None:
    # Verify docs/release/beta.md links resolve inside repo and matrix matches receipt.
    matrix_sec = _extract_markdown_section(RUNBOOK, "## 7. Beta Verification Matrix")
    for chk in RECEIPT["checks"]:
        assert f"`{chk['case_id']}`" in matrix_sec
        assert f"`{chk['expected_disposition']}` -> `{chk['actual_disposition']}`" in matrix_sec

    ncc_sec = _extract_markdown_section(
        RUNBOOK, "## 8. Runbook Decision and Explicit Non-Covered Cases"
    )
    assert RECEIPT["overall_decision"] in ncc_sec
    assert "`operational_approval_granted: false`" in ncc_sec

    # Confirm none of the pinned files or docs were mutated during execution.
    for path, baseline_sha in PINNED_FILES_BASELINE.items():
        assert _sha256_file(path) == baseline_sha, f"pinned file mutated: {path}"
