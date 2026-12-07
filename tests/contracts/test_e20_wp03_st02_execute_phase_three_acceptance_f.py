"""Offline stdlib-only ST02 contract verification suite for UAD-E20-WP03-T01-ST02 (#1490).

Executes the Phase 3 unified read-model synthetic controls and verifies exact
receipt outputs, pinned SHA-256 input digests, architectural boundaries, and
fail-closed negative-control blocking without mutating any tracked receipt,
fixture, or documentation file:
  - ``tests/fixtures/release/e20-wp03/receipt.json`` (pinned Phase 3 receipt)
  - ``docs/release/phase-three.md`` (Phase 3 runbook & disposition matrix)
  - ``tests/contracts/test_e20_wp03_and_verify_unified_read_model_acceptance_receipt.py``
    (parent T01 contract evaluator & suite)
  - ``tests/contracts/test_e20_wp03_st01_unified_read_model_acceptance_receipt.py``
    (sibling ST01 contract suite)
  - Underlying identity, hardware/software matching, conflict resolution,
    attribution, as-of history, monthly partition, consistency, observability
    metrics, and Phase 2 gate modules.

Package-specific invariants verified:
  - Zero pinned-file mutations: ``receipt.json`` and ``docs/release/phase-three.md``
    retain identical SHA-256 digests before and after replay, and all 17
    ``input_digests`` match both disk files and the runbook table.
  - Evidence-backed three-source linking (``boinc``, ``foldingathome``,
    ``fleet_osquery``) via tenant-scoped HMAC bindings; insufficient evidence,
    reinstalls, and cross-tenant lookups never auto-merge or auto-link.
  - Three-collections boundary (``user_data``, ``hardware_catalog``,
    ``software_catalog``): unit/tenant identifiers never enter catalog queries,
    ambiguous hardware/software matches keep ``catalog_id: null`` /
    ``product_id: null``, and raw lineage stays in ``user_data``.
  - Divergent claims stay attributable and reversible (``all_claim_ids``,
    explicit ``tie: true`` / ``decided_by: "tie_break"``), while two-tenant
    histories preserve UTC ``observed_at``/``ingested_at``, ``unknown_observed_time``,
    ``later_evidence``, ``changed_since_valid_at``, and monthly ``RANGE (ingested_at)``
    partition placement with explicit ``late`` flags.
  - Execution controls remain locked (``operational_approval_granted: false``,
    ``implicit_deploy_allowed: false``, ``compute_opt_in: false``,
    ``may_execute_compute: false``, ``read_only_surface_only: true``, zero
    mutating/egress/action calls) and explicit ``unknown``, ``not_run``, and
    ``not_supported`` dispositions are never conflated or promoted to passes.

Python 3.12+ standard library + pytest only; 100% offline; synthetic data only.
"""
from __future__ import annotations

import ast
import copy
from datetime import datetime, timezone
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

WORK_ITEM_ID = "UAD-E20-WP03-T01-ST02"
ISSUE_NUMBER = 1490
PARENT_WORK_ITEM_ID = "UAD-E20-WP03-T01"
PARENT_ISSUE_NUMBER = 1470
SIBLING_WORK_ITEM_ID = "UAD-E20-WP03-T01-ST01"
SIBLING_ISSUE_NUMBER = 1489
WP_ID = "UAD-E20-WP03"
WP_ISSUE_NUMBER = 1453

THIS_TEST_PATH = Path(__file__).resolve()
RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp03" / "receipt.json"
RUNBOOK_PATH = ROOT / "docs" / "release" / "phase-three.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E20-WP03-T01-ST02.md"
T01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E20-WP03-T01.md"
PARENT_T01_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "test_e20_wp03_and_verify_unified_read_model_acceptance_receipt.py"
)
SIBLING_ST01_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "test_e20_wp03_st01_unified_read_model_acceptance_receipt.py"
)
PHASE_TWO_RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp02" / "receipt.json"

TENANT_A = "a1111111-1111-4111-8111-111111111111"
TENANT_B = "b2222222-2222-4222-8222-222222222222"
SRC_BOINC = "b418a908-a91a-4e19-aea9-6313375a8a53"
SRC_FAH = "cd62f310-20d0-4ade-8835-5ad9a3d13a7e"
SRC_FLEET = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"

SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")

EXPECTED_QUALIFIED_SOURCES = ("boinc", "foldingathome", "fleet_osquery")
EXPECTED_DISPOSITIONS = frozenset(
    {"observed_pass", "expected_fail_blocked", "not_run", "not_supported"}
)
EXPECTED_REDACTED_FIELDS = frozenset(
    {
        "authorization_header",
        "device_local_secret",
        "hardware_serial",
        "board_serial",
        "hostname",
        "primary_ip",
        "primary_mac",
        "raw_payload",
        "user_email",
    }
)
EXPECTED_NON_COVERED_CASES = (
    ("NCC-P3-01-LIVE-POSTGRES-PARTITION-AND-CONSISTENCY", "not_run", "DATABASE_ENGINEER"),
    ("NCC-P3-02-LIVE-INGEST-TO-READ-API-SERVER", "not_run", "API_BACKEND_ENGINEER"),
    ("NCC-P3-03-NATIVE-THREE-SOURCE-LAB-HOSTS", "not_run", "PLATFORM_COMPATIBILITY_ENGINEER"),
    ("NCC-P3-04-FOURTH-PLUS-COLLECTOR-SOURCES", "not_supported", "PLATFORM_COMPATIBILITY_ENGINEER"),
    ("NCC-P3-05-HARDWARE-FINGERPRINT-AUTO-LINKING", "not_supported", "PRIVACY_ENGINEER"),
    ("NCC-P3-06-COMPUTE-PARTICIPATION-AND-LIVE-TELEMETRY", "not_supported", "RELEASE_MANAGER"),
)


def _load_unique_module(unique_name: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules first."""
    existing = sys.modules.get(unique_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(unique_name, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module at {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_PARENT_T01 = _load_unique_module("uad_e20_wp03_st02_parent_t01", PARENT_T01_PATH)
_IDENTITY = _load_unique_module(
    "uad_e20_wp03_st02_device_identity",
    ROOT / "packages" / "uad_identity" / "device_identity.py",
)
_HW_MATCH = _load_unique_module(
    "uad_e20_wp03_st02_hw_match",
    ROOT / "services" / "ingest" / "matching" / "hardware" / "matching_hardware.py",
)
_SW_MATCH = _load_unique_module(
    "uad_e20_wp03_st02_sw_match",
    ROOT / "services" / "ingest" / "matching" / "software" / "matching_software.py",
)
_CONFLICTS = _load_unique_module(
    "uad_e20_wp03_st02_conflicts",
    ROOT / "services" / "ingest" / "matching" / "conflicts" / "matching_conflicts.py",
)
_HISTORY = _load_unique_module(
    "uad_e20_wp03_st02_history",
    ROOT / "services" / "api" / "history" / "as-of" / "history_as_of.py",
)
_ATTRIBUTION = _load_unique_module(
    "uad_e20_wp03_st02_attribution",
    ROOT / "services" / "api" / "evidence" / "attribution" / "evidence_attribution.py",
)
_CONSISTENCY = _load_unique_module(
    "uad_e20_wp03_st02_consistency",
    ROOT / "database" / "testing" / "consistency" / "verify_db_testing_consistency.py",
)
_PARTITION = _load_unique_module(
    "uad_e20_wp03_st02_partition",
    ROOT / "database" / "partition" / "observations" / "verify_db_partition_observations.py",
)
_METRICS = _load_unique_module(
    "uad_e20_wp03_st02_metrics",
    ROOT / "services" / "ingest" / "observability" / "metrics" / "ingest_metrics.py",
)
_P2_GATE = _load_unique_module(
    "uad_e20_wp03_st02_p2_gate",
    ROOT / "tests" / "contracts" / "test_e20_wp02_and_verify_fleet_capability_and_ingestion_gate.py",
)

_API_CTX = _HISTORY.request_context
_BOUNDARIES = _HISTORY.boundaries


def _sha256_of(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


_INITIAL_RECEIPT_DIGEST = _sha256_of(RECEIPT_PATH)
_INITIAL_RUNBOOK_DIGEST = _sha256_of(RUNBOOK_PATH)
RECEIPT: dict[str, Any] = json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))
RUNBOOK_TEXT: str = RUNBOOK_PATH.read_text(encoding="utf-8")


def _forbid_live_io(*args: Any, **kwargs: Any) -> None:
    raise AssertionError(f"forbidden offline boundary call: {args!r} {kwargs!r}")


def _offline_guard():
    return (
        unittest.mock.patch.object(socket, "socket", side_effect=_forbid_live_io),
        unittest.mock.patch.object(socket, "create_connection", side_effect=_forbid_live_io),
        unittest.mock.patch.object(subprocess, "Popen", side_effect=_forbid_live_io),
        unittest.mock.patch.object(subprocess, "run", side_effect=_forbid_live_io),
    )


def _parse_runbook_matrix(doc: str) -> dict[str, dict[str, str]]:
    """Parse Section 4 acceptance matrix rows from docs/release/phase-three.md."""
    rows: dict[str, dict[str, str]] = {}
    row_re = re.compile(
        r"^\|\s*`(P3U-\d{2}-[A-Z0-9-]+)`\s*\|\s*`([^`]+)`\s*\|\s*"
        r"`([^`]+)`\s*->\s*`([^`]+)`\s*\|\s*([^|]+?)\s*\|\s*`([^`]+)`\s*\|$",
        re.MULTILINE,
    )
    for match in row_re.finditer(doc):
        case_id, surface, exp_disp, act_disp, status_cell, owner = match.groups()
        rows[case_id] = {
            "surface": surface,
            "expected_disposition": exp_disp,
            "actual_disposition": act_disp,
            "status_cell": status_cell,
            "owner": owner,
        }
    return rows


def _parse_runbook_non_covered(doc: str) -> dict[str, dict[str, str]]:
    """Parse Section 6 non_covered_cases rows from docs/release/phase-three.md."""
    rows: dict[str, dict[str, str]] = {}
    row_re = re.compile(
        r"^\|\s*`(NCC-P3-\d{2}-[A-Z0-9-]+)`\s*\|\s*`([^`]+)`\s*\|\s*"
        r"`([^`]+)`\s*\|\s*([^|]+?)\s*\|$",
        re.MULTILINE,
    )
    for match in row_re.finditer(doc):
        case_id, disp, owner, reason_cell = match.groups()
        rows[case_id] = {
            "disposition": disp,
            "owner": owner,
            "reason_cell": reason_cell,
        }
    return rows


# ---------------------------------------------------------------------------
# 1. Standalone suite hygiene, repo constraints & ST02 artifact alignment
# ---------------------------------------------------------------------------


def test_st02_suite_is_stdlib_only_offline_and_repo_compliant() -> None:
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "db").exists()
    for p in (
        RECEIPT_PATH,
        RUNBOOK_PATH,
        THREE_COLLECTIONS_PATH,
        ST02_PROMPT_PATH,
        T01_PROMPT_PATH,
        PARENT_T01_PATH,
        SIBLING_ST01_PATH,
        PHASE_TWO_RECEIPT_PATH,
    ):
        assert p.is_file(), f"missing required repo artifact: {p.relative_to(ROOT)}"

    tree = ast.parse(THIS_TEST_PATH.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])

    allowed = set(sys.stdlib_module_names) | {"pytest"}
    assert imported <= allowed, f"non-stdlib imports detected: {sorted(imported - allowed)}"


def test_st02_work_item_metadata_and_redaction_hygiene() -> None:
    st02_doc = ST02_PROMPT_PATH.read_text(encoding="utf-8")
    assert WORK_ITEM_ID in st02_doc
    assert "tests/fixtures/release/e20-wp03/receipt.json" in st02_doc
    assert f"#{ISSUE_NUMBER}" in RUNBOOK_TEXT
    assert "`ST02`" in RUNBOOK_TEXT
    assert f"#{SIBLING_ISSUE_NUMBER}" in RUNBOOK_TEXT
    assert f"#{PARENT_ISSUE_NUMBER}" in RUNBOOK_TEXT
    assert f"#{WP_ISSUE_NUMBER}" in RUNBOOK_TEXT

    assert RECEIPT["work_item"] == PARENT_WORK_ITEM_ID
    assert RECEIPT["parent"] == WP_ID
    assert RECEIPT["subtasks"] == [SIBLING_WORK_ITEM_ID, WORK_ITEM_ID]
    assert RECEIPT["dependencies"] == [
        "UAD-E20-WP02-T01",
        "UAD-E14-WP18-T01",
        "UAD-E12-WP19-T01",
    ]
    assert RECEIPT["qualified_sources"] == list(EXPECTED_QUALIFIED_SOURCES)
    assert RECEIPT["synthetic_only"] is True
    assert RECEIPT["contains_real_pii_or_serials"] is False
    assert RECEIPT["redacted"] is True
    assert set(RECEIPT["redaction_policy"]["redacted_fields"]) == EXPECTED_REDACTED_FIELDS
    assert RECEIPT["redaction_policy"]["replacement_marker"] == "[REDACTED-SYNTHETIC]"

    raw_bundle = json.dumps(RECEIPT) + "\n" + RUNBOOK_TEXT
    for secret_marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_", "AKIA", "xoxb-"):
        assert secret_marker not in raw_bundle


# ---------------------------------------------------------------------------
# 2. Pinned input digests, execution controls, & runbook/receipt reconciliation
# ---------------------------------------------------------------------------


def test_pinned_input_digests_and_execution_controls_locked() -> None:
    controls = RECEIPT["execution_controls"]
    assert controls["operational_approval_granted"] is False
    assert controls["implicit_deploy_allowed"] is False
    assert controls["compute_opt_in"] is False
    assert controls["may_execute_compute"] is False
    assert controls["read_only_surface_only"] is True
    assert controls["mutating_endpoints_allowed"] is False
    assert controls["mutating_endpoints_touched"] == 0
    assert controls["egress_attempts"] == 0
    assert controls["device_actions"] == 0
    assert controls["workload_actions_stubbed"] is True
    assert controls["network_actions_stubbed"] is True
    assert controls["workload_action_calls"] == 0
    assert controls["network_action_calls"] == 0

    boundary = RECEIPT["collections_boundary"]
    assert boundary["unit_records_schema"] == "user_data"
    assert boundary["hardware_catalog_schema"] == "hardware_catalog"
    assert boundary["software_catalog_schema"] == "software_catalog"
    assert boundary["unit_identifiers_in_catalogs"] is False
    assert boundary["unit_identifiers_kept_in_user_data"] is True
    assert boundary["raw_evidence_preserved"] is True
    assert boundary["separate_opt_in_required_before_compute"] is True

    digest_rows = re.findall(
        r"^\|\s*\[([^\]]+)\]\([^)]+\)\s*\|\s*`(sha256:[0-9a-f]{64})`\s*\|$",
        RUNBOOK_TEXT,
        flags=re.MULTILINE,
    )
    doc_digests = dict(digest_rows)
    assert len(digest_rows) == len(doc_digests)
    assert set(doc_digests) == set(RECEIPT["input_digests"])
    assert set(_PARENT_T01.REQUIRED_PINNED_INPUTS) <= set(doc_digests)
    for rel_path, expected_sha in RECEIPT["input_digests"].items():
        assert SHA256_RE.fullmatch(expected_sha), rel_path
        assert doc_digests[rel_path] == expected_sha, rel_path
        assert _sha256_of(ROOT / rel_path) == expected_sha, rel_path

    # Parent evaluator accepts the unmodified receipt without granting approval.
    gate_result = _PARENT_T01.evaluate_phase_three_receipt(copy.deepcopy(RECEIPT))
    assert gate_result["decision"] == "verified_no_operational_approval"
    assert gate_result["violations"] == []
    assert gate_result["operational_approval_granted"] is False


def test_runbook_matrix_and_non_covered_cases_match_receipt_exact() -> None:
    matrix_rows = _parse_runbook_matrix(RUNBOOK_TEXT)
    receipt_checks = {c["case_id"]: c for c in RECEIPT["checks"]}
    assert list(matrix_rows) == list(_PARENT_T01.REQUIRED_CASE_IDS)
    assert list(receipt_checks) == list(_PARENT_T01.REQUIRED_CASE_IDS)

    for case_id, check in receipt_checks.items():
        row = matrix_rows[case_id]
        assert row["surface"] == check["surface"]
        assert row["expected_disposition"] == check["expected_disposition"]
        assert row["actual_disposition"] == check["actual_disposition"]
        assert check["status"] in row["status_cell"]
        assert check["reason"] in row["status_cell"]
        assert row["owner"] == check["owner"]
        assert check["actual_disposition"] in EXPECTED_DISPOSITIONS

    # Dispositions & unknown vs unsupported separation.
    assert {c["actual_disposition"] for c in RECEIPT["checks"]} == EXPECTED_DISPOSITIONS
    assert receipt_checks["P3U-03-AMBIGUOUS-UNRESOLVED-MATCHES-VISIBLE"]["unknown_fields"] == [
        "hardware.board_revision",
        "software.ecosystem_disambiguation",
    ]
    assert receipt_checks["P3U-03-AMBIGUOUS-UNRESOLVED-MATCHES-VISIBLE"]["unsupported_fields"] == []
    assert receipt_checks["P3U-05-TWO-TENANT-HISTORIES-TIMESTAMPS-AND-PARTITIONS"][
        "unknown_fields"
    ] == ["observation.observed_at"]
    assert receipt_checks["P3U-07-UNSUPPORTED-FOURTH-SOURCE-AND-AUTOCONNECT-SEPARATE"][
        "actual_disposition"
    ] == "not_supported"
    assert receipt_checks["P3U-07-UNSUPPORTED-FOURTH-SOURCE-AND-AUTOCONNECT-SEPARATE"][
        "status"
    ] == "unsupported"
    assert receipt_checks["P3U-07-UNSUPPORTED-FOURTH-SOURCE-AND-AUTOCONNECT-SEPARATE"][
        "unknown_fields"
    ] == []
    assert receipt_checks["P3U-07-UNSUPPORTED-FOURTH-SOURCE-AND-AUTOCONNECT-SEPARATE"][
        "unsupported_fields"
    ] == [
        "collector.fourth_source_mdm_android",
        "identity.hardware_fingerprint_auto_link",
    ]
    assert receipt_checks["P3U-11-LIVE-POSTGRES-PARTITION-AND-API-DEFERRED"][
        "actual_disposition"
    ] == "not_run"
    assert receipt_checks["P3U-11-LIVE-POSTGRES-PARTITION-AND-API-DEFERRED"]["status"] == "not_run"

    nc_rows = _parse_runbook_non_covered(RUNBOOK_TEXT)
    assert [(item["case_id"], item["disposition"], item["owner"]) for item in RECEIPT["non_covered_cases"]] == list(
        EXPECTED_NON_COVERED_CASES
    )
    assert list(nc_rows) == [item["case_id"] for item in RECEIPT["non_covered_cases"]]
    for item in RECEIPT["non_covered_cases"]:
        cid = item["case_id"]
        assert nc_rows[cid]["disposition"] == item["disposition"]
        assert nc_rows[cid]["owner"] == item["owner"]
        assert item["reason"]
        assert item["next_action"]


# ---------------------------------------------------------------------------
# 3. Synthetic control replay across the first three sources & two tenants
# ---------------------------------------------------------------------------


def test_replay_p3u01_p3u07_p3u08_three_source_identity_and_refusals() -> None:
    guards = _offline_guard()
    with guards[0], guards[1], guards[2], guards[3]:
        registry = _IDENTITY.DeviceRegistry(b"synthetic-test-hmac-key-for-e20-wp03-st02")
        dev_a = registry.enroll(TENANT_A, "enroll-st02-a", "2026-03-01T10:00:00Z")

        # P3U-01: overlapping observations from BOINC, Folding@home, Fleet/osquery bind to one UUID.
        for src, local_id, ts in (
            (SRC_BOINC, "boinc-st02-host-01", "2026-03-01T10:00:01Z"),
            (SRC_FAH, "fah-st02-host-01", "2026-03-01T10:00:02Z"),
            (SRC_FLEET, "fleet-st02-host-01", "2026-03-01T10:00:03Z"),
        ):
            token = registry.bind_source(TENANT_A, dev_a, src, local_id, ts)
            assert token != local_id
            assert registry.resolve(TENANT_A, src, local_id) == dev_a

        # P3U-08 negative control: unbound source, cross-tenant lookup, and reinstall never auto-link.
        assert registry.resolve(TENANT_A, SRC_FLEET, "unbound-st02-host") is None
        assert registry.resolve(TENANT_B, SRC_BOINC, "boinc-st02-host-01") is None
        assert registry.scoped_token(TENANT_A, SRC_BOINC, "boinc-st02-host-01") != (
            registry.scoped_token(TENANT_B, SRC_BOINC, "boinc-st02-host-01")
        )

        with pytest.raises(_IDENTITY.UnknownDevice):
            registry.lookup(TENANT_B, dev_a)

        dev_b = registry.enroll(TENANT_B, "enroll-st02-b", "2026-03-01T10:00:04Z")
        registry.bind_source(TENANT_B, dev_b, SRC_BOINC, "boinc-st02-host-01", "2026-03-01T10:00:05Z")
        assert dev_b != dev_a
        assert registry.resolve(TENANT_B, SRC_BOINC, "boinc-st02-host-01") == dev_b

        reinstall_id, candidate = registry.reinstall(
            TENANT_A,
            "enroll-st02-reinstall",
            "2026-03-01T11:00:00Z",
            SRC_FLEET,
            "fleet-st02-host-01",
        )
        assert reinstall_id != dev_a
        assert candidate == dev_a
        assert registry.resolve(TENANT_A, SRC_FLEET, "fleet-st02-host-01") == dev_a

        with pytest.raises(_IDENTITY.IdentityError):
            registry.merge(TENANT_A, dev_a, reinstall_id, "2026-03-01T11:05:00Z", "", {})

        # P3U-07 unsupported capability check: no hardware-fingerprint auto-linking API exists.
        assert not hasattr(registry, "link_by_hardware_fingerprint")
        assert not hasattr(registry, "auto_merge")


def test_replay_p3u02_p3u03_p3u09_hardware_software_two_tenants_and_boundary() -> None:
    guards = _offline_guard()
    with guards[0], guards[1], guards[2], guards[3]:
        hw_fixture = _HW_MATCH.load_fixture(
            ROOT / "services" / "ingest" / "matching" / "hardware" / "matching-hardware-fixtures.json"
        )
        hw_cases = {c["name"]: c for c in hw_fixture["cases"]}
        hw_matcher = _HW_MATCH.build_from_fixture(hw_fixture)

        sw_fixture = _SW_MATCH.load_fixture(
            ROOT / "services" / "ingest" / "matching" / "software" / "matching-software-fixtures.json"
        )
        sw_cases = {c["case_id"]: c for c in sw_fixture["cases"]}
        sw_matcher = _SW_MATCH.build_from_fixture(sw_fixture)

        # P3U-02: known hardware & software matches across two tenants.
        known_hw_a = copy.deepcopy(hw_cases["board-revision-1-0-selects-r1"]["observation"])
        known_hw_a["tenant_id"] = TENANT_A
        res_hw_a = hw_matcher.match(known_hw_a)
        assert res_hw_a["catalog_id"] == "a0000001-0000-4000-8000-000000000201"
        assert res_hw_a["match_confidence"] == 1.0
        assert res_hw_a["quality_state"] == "observed"

        known_hw_b = copy.deepcopy(hw_cases["board-revision-1-1-selects-r2"]["observation"])
        known_hw_b["tenant_id"] = TENANT_B
        res_hw_b = hw_matcher.match(known_hw_b)
        assert res_hw_b["catalog_id"] == "a0000002-0000-4000-8000-000000000202"
        assert res_hw_b["match_confidence"] == 1.0
        assert res_hw_b["quality_state"] == "observed"

        for case_id, tid, expected_prod in (
            ("flatpak_record", TENANT_A, "p-flatpak"),
            ("debian_record", TENANT_B, "p-deb"),
            ("windows_record", TENANT_B, "p-msi"),
        ):
            obs = copy.deepcopy(sw_cases[case_id]["observation"])
            obs["tenant_id"] = tid
            res = sw_matcher.match(obs)
            assert res["product_id"] == expected_prod
            assert res["conflict"] is False
            assert res["tenant_id"] == tid

        # P3U-03: ambiguous & unresolved hardware/software matches stay explicitly visible.
        amb_hw = copy.deepcopy(hw_cases["no-board-revision-stays-ambiguous"]["observation"])
        amb_hw["tenant_id"] = TENANT_B
        amb_hw_res = hw_matcher.match(amb_hw)
        assert amb_hw_res["catalog_id"] is None
        assert amb_hw_res["match_confidence"] is None
        assert amb_hw_res["quality_state"] == "partial"
        assert amb_hw_res["quality_reasons"] == ["ambiguous_revision"]
        assert amb_hw_res["match"]["candidates"]

        amb_sw = copy.deepcopy(sw_cases["same_display_name_alias_conflict"]["observation"])
        amb_sw["tenant_id"] = TENANT_A
        amb_sw_res = sw_matcher.match(amb_sw)
        assert amb_sw_res["product_id"] is None
        assert amb_sw_res["conflict"] is True
        assert amb_sw_res["candidate_products"] == ["p-deb", "p-flatpak", "p-msi"]

        # P3U-09 negative control: unit identifier in product field is blocked before catalog query.
        leak_hw = copy.deepcopy(hw_cases["unit-hostname-in-product-name"]["observation"])
        leak_hw["tenant_id"] = TENANT_A
        before_queries = len(hw_matcher.queries)
        leak_hw_res = hw_matcher.match(leak_hw)
        assert len(hw_matcher.queries) == before_queries
        assert leak_hw_res["catalog_id"] is None
        assert leak_hw_res["quality_reasons"] == ["unit_identifier_in_product_field"]

        bad_sw = copy.deepcopy(sw_cases["flatpak_record"]["observation"])
        bad_sw["tenant_id"] = ""
        with pytest.raises(_SW_MATCH.ObservationRefused):
            sw_matcher.match(bad_sw)

        guarded_sw = copy.deepcopy(sw_cases["debian_record"]["observation"])
        guarded_sw["tenant_id"] = TENANT_B
        guarded_sw["product"]["serial_number"] = "SYNTHETIC-UNIT-SERIAL-ST02"
        guarded_sw["product"]["hostname"] = "synthetic-host-st02"
        sw_matcher.match(guarded_sw)

        catalog_queries_json = json.dumps(hw_matcher.queries + sw_matcher.queries).casefold()
        assert TENANT_A not in catalog_queries_json
        assert TENANT_B not in catalog_queries_json
        assert "synthetic-unit-serial-st02" not in catalog_queries_json
        assert "synthetic-host-st02" not in catalog_queries_json


def test_replay_p3u04_p3u05_p3u06_conflicts_histories_partitions_and_dependencies() -> None:
    guards = _offline_guard()
    with guards[0], guards[1], guards[2], guards[3]:
        # P3U-04: divergent claims across 3 sources remain attributable and reversible.
        claims = [
            {
                "claim_id": "c-st02-boinc",
                "value": "Example GPU G7",
                "source_id": SRC_BOINC,
                "source_kind": "boinc",
                "source_type": "boinc",
                "confidence_tier": "evidence_backed",
                "precision": "exact",
                "observed_at": "2026-03-01T12:00:00+00:00",
                "ingested_at": "2026-03-01T12:00:05+00:00",
                "recorded_at": "2026-03-01T12:00:05Z",
                "serial_number": "SYNTHETIC-SERIAL-ST02",
                "tenant_id": TENANT_B,
            },
            {
                "claim_id": "c-st02-fah",
                "value": "Example GPU G7-RevB",
                "source_id": SRC_FAH,
                "source_kind": "fah",
                "source_type": "foldingathome",
                "confidence_tier": "evidence_backed",
                "precision": "exact",
                "observed_at": "2026-03-01T12:00:00+00:00",
                "ingested_at": "2026-03-01T12:00:06+00:00",
                "recorded_at": "2026-03-01T12:00:06Z",
            },
            {
                "claim_id": "c-st02-fleet",
                "value": "Example GPU G7-Alt",
                "source_id": SRC_FLEET,
                "source_kind": "fleet",
                "source_type": "fleet_osquery",
                "confidence_tier": "public_spec",
                "precision": "exact",
                "observed_at": "2026-03-01T12:00:00+00:00",
                "ingested_at": "2026-03-01T12:00:07+00:00",
                "recorded_at": "2026-03-01T12:00:07Z",
            },
        ]
        resolved = _CONFLICTS.resolve_matching_conflict(claims)
        assert resolved.preferred_claim_id == "c-st02-fleet"
        assert resolved.decided_by == "confidence_tier"
        assert resolved.tie is False
        assert resolved.all_claim_ids == ("c-st02-boinc", "c-st02-fah", "c-st02-fleet")

        revoked = _CONFLICTS.resolve_matching_conflict(
            claims, revoked_sources=frozenset({"fleet"})
        )
        assert revoked.preferred_claim_id == "c-st02-boinc"
        assert revoked.tie is True
        assert revoked.decided_by == "tie_break"
        assert revoked.revoked_claim_ids == ("c-st02-fleet",)
        assert revoked.all_claim_ids == ("c-st02-boinc", "c-st02-fah", "c-st02-fleet")

        attribution = _ATTRIBUTION.build_attribution("gpu.model", claims, now=1000)
        assert len(attribution["sources"]) == 3
        assert set(attribution["withheld_fields"]) == {"serial_number", "tenant_id"}
        assert "SYNTHETIC-SERIAL-ST02" not in json.dumps(attribution)

        # P3U-05: replay across two tenants asserting histories, timestamps, and partitions.
        dev_a = "d1a00002-1111-4111-8111-111111111111"
        dev_b = "d2b00002-2222-4222-8222-222222222222"
        rows = [
            {
                "tenant_id": TENANT_A,
                "history_id": "st02-ha-1",
                "device_id": dev_a,
                "attribute": "hw.board_model",
                "source_id": SRC_FLEET,
                "source_record_id": "rec-st02-a-1",
                "revision": 1,
                "observed_at": "2026-02-28T23:30:00Z",
                "ingested_at": "2026-02-28T23:30:01Z",
                "value": "Example Board X200 rev 1.0",
            },
            {
                "tenant_id": TENANT_A,
                "history_id": "st02-ha-2",
                "device_id": dev_a,
                "attribute": "sw.package",
                "source_id": SRC_FLEET,
                "source_record_id": "rec-st02-a-sw",
                "revision": 1,
                "observed_at": "2026-03-01T10:00:00Z",
                "ingested_at": "2026-03-01T10:00:05Z",
                "value": {"product": "Example App", "ecosystem": "flatpak", "version": "1.0.0"},
            },
            {
                "tenant_id": TENANT_A,
                "history_id": "st02-ha-2b",
                "device_id": dev_a,
                "attribute": "sw.package",
                "source_id": SRC_FLEET,
                "source_record_id": "rec-st02-a-sw",
                "revision": 2,
                "observed_at": "2026-03-01T10:00:00Z",
                "ingested_at": "2026-03-10T08:00:00Z",
                "value": {"product": "Example App", "ecosystem": "flatpak", "version": "1.0.1"},
            },
            {
                "tenant_id": TENANT_A,
                "history_id": "st02-ha-null",
                "device_id": dev_a,
                "attribute": "gpu.vram_bytes",
                "source_id": SRC_BOINC,
                "source_record_id": "rec-st02-a-null",
                "revision": 1,
                "observed_at": None,
                "ingested_at": "2026-03-01T11:00:00Z",
                "value": None,
            },
            {
                "tenant_id": TENANT_B,
                "history_id": "st02-hb-1",
                "device_id": dev_b,
                "attribute": "gpu.model",
                "source_id": SRC_BOINC,
                "source_record_id": "rec-st02-b-1",
                "revision": 1,
                "observed_at": "2026-03-01T12:00:00Z",
                "ingested_at": "2026-03-01T12:00:02Z",
                "value": "Example GPU G7",
            },
            {
                "tenant_id": TENANT_B,
                "history_id": "st02-hb-2",
                "device_id": dev_b,
                "attribute": "gpu.model",
                "source_id": SRC_FAH,
                "source_record_id": "rec-st02-b-2",
                "revision": 1,
                "observed_at": "2026-03-01T12:00:00Z",
                "ingested_at": "2026-03-12T09:00:00Z",
                "value": "Example GPU G7-Alt",
            },
        ]

        reader = _HISTORY.HistoryReader(
            rows,
            {dev_a: TENANT_A, dev_b: TENANT_B},
            lambda: datetime(2026, 3, 20, 0, 0, 0, tzinfo=timezone.utc),
        )
        ctx_a = _API_CTX.RequestContext(
            request_id="req-st02-a",
            plane=_API_CTX.Plane.PRIVATE_USER_DEVICE,
            tenant_id=TENANT_A,
        )
        ctx_b = _API_CTX.RequestContext(
            request_id="req-st02-b",
            plane=_API_CTX.Plane.PRIVATE_USER_DEVICE,
            tenant_id=TENANT_B,
        )
        interactive = _BOUNDARIES.PrincipalKind.INTERACTIVE_USER

        as_of_a = reader.as_of(
            context=ctx_a,
            principal_kind=interactive,
            scopes={"tenant:read"},
            principal_tenant_id=TENANT_A,
            device_id=dev_a,
            valid_at="2026-03-01T12:00:00Z",
        )
        assert as_of_a.http_status == 200
        assert as_of_a.document["known_at_defaulted"] is True
        assert as_of_a.document["unknown_observed_time"] == 1
        assert [e["history_id"] for e in as_of_a.document["later_evidence"]] == ["st02-ha-2b"]

        as_of_a_later = reader.as_of(
            context=ctx_a,
            principal_kind=interactive,
            scopes={"tenant:read"},
            principal_tenant_id=TENANT_A,
            device_id=dev_a,
            valid_at="2026-03-01T12:00:00Z",
            known_at="2026-03-15T00:00:00Z",
        )
        sw_later = next(
            a for a in as_of_a_later.document["attributes"] if a["attribute"] == "sw.package"
        )
        assert sw_later["changed_since_valid_at"] is True
        assert sw_later["current"]["value"]["version"] == "1.0.1"
        assert [c["history_id"] for c in sw_later["changed_by"]] == ["st02-ha-2b"]

        as_of_b = reader.as_of(
            context=ctx_b,
            principal_kind=interactive,
            scopes={"tenant:read"},
            principal_tenant_id=TENANT_B,
            device_id=dev_b,
            valid_at="2026-03-01T12:00:00Z",
            known_at="2026-03-15T00:00:00Z",
        )
        assert as_of_b.http_status == 200
        gpu_b = next(a for a in as_of_b.document["attributes"] if a["attribute"] == "gpu.model")
        assert len(gpu_b["same_instant_disagreement"]) == 1

        # Cross-tenant isolation and partition checks.
        cross = reader.as_of(
            context=ctx_b,
            principal_kind=interactive,
            scopes={"tenant:read"},
            principal_tenant_id=TENANT_B,
            device_id=dev_a,
            valid_at="2026-03-01T12:00:00Z",
        )
        assert cross.http_status == 404
        assert cross.document["code"] == "UAD_RESOURCE_NOT_FOUND"

        part_sql = _PARTITION.FORWARD.read_text(encoding="utf-8")
        part_rollback = _PARTITION.ROLLBACK.read_text(encoding="utf-8")
        part_scenario = _PARTITION.load()
        assert _PARTITION.check_static(part_sql, part_rollback, part_scenario) == []

        assert _PARENT_T01._compute_partition_and_late(
            rows[0]["observed_at"], rows[0]["ingested_at"]
        ) == ("observation_history_m2026_02", False)
        assert _PARENT_T01._compute_partition_and_late(
            rows[3]["observed_at"], rows[3]["ingested_at"]
        ) == ("observation_history_m2026_03", True)
        assert _PARENT_T01._compute_partition_and_late(
            rows[5]["observed_at"], rows[5]["ingested_at"]
        ) == ("observation_history_m2026_03", True)

        # P3U-06: upstream Phase 2 gate, E14-18 consistency, and E12-19 observability metrics.
        p2_receipt = json.loads(PHASE_TWO_RECEIPT_PATH.read_text(encoding="utf-8"))
        p2_gate = _P2_GATE.evaluate_phase_two_receipt(copy.deepcopy(p2_receipt))
        assert p2_gate["decision"] == "verified_no_operational_approval", p2_gate["violations"]

        c_fixture = _CONSISTENCY.load()
        c_src = (
            ROOT / "database" / "testing" / "consistency" / "verify_db_testing_consistency.py"
        ).read_text(encoding="utf-8")
        c_contract = _CONSISTENCY.CONTRACT_PATH.read_text(encoding="utf-8")
        assert _CONSISTENCY.check_static(c_fixture, c_src, c_contract) == []

        assert (
            _METRICS.run_fixture(
                ROOT
                / "services"
                / "ingest"
                / "observability"
                / "metrics"
                / "observability-metrics-fixtures.json"
            )
            == []
        )


# ---------------------------------------------------------------------------
# 4. P3U-10 fail-closed negative controls & zero pinned-file mutation check
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "neg_case_id",
    [
        "P3U-08-NEG-INSUFFICIENT-EVIDENCE-NO-AUTO-LINK",
        "P3U-09-NEG-CATALOG-BOUNDARY-AND-TENANT-LEAK-BLOCKED",
        "P3U-10-NEG-COMPUTE-OPT-IN-AND-DIGEST-MISMATCH-BLOCKED",
    ],
)
def test_p3u10_failed_negative_control_blocks_receipt(neg_case_id: str) -> None:
    tampered = copy.deepcopy(RECEIPT)
    for check in tampered["checks"]:
        if check["case_id"] == neg_case_id:
            check["actual_disposition"] = "observed_pass"
    result = _PARENT_T01.evaluate_phase_three_receipt(tampered)
    assert result["decision"] == "block"
    assert f"negative_control_failed:{neg_case_id}" in result["violations"]
    assert result["operational_approval_granted"] is False


def test_p3u10_execution_controls_digest_stale_and_conflation_block_receipt() -> None:
    for flag in (
        "compute_opt_in",
        "may_execute_compute",
        "implicit_deploy_allowed",
        "operational_approval_granted",
        "mutating_endpoints_allowed",
    ):
        tampered = copy.deepcopy(RECEIPT)
        tampered["execution_controls"][flag] = True
        res = _PARENT_T01.evaluate_phase_three_receipt(tampered)
        assert res["decision"] == "block"
        assert f"execution_control_violation:{flag}" in res["violations"]

    for counter in (
        "mutating_endpoints_touched",
        "egress_attempts",
        "device_actions",
        "workload_action_calls",
        "network_action_calls",
    ):
        tampered = copy.deepcopy(RECEIPT)
        tampered["execution_controls"][counter] = 1
        res = _PARENT_T01.evaluate_phase_three_receipt(tampered)
        assert res["decision"] == "block"
        assert f"stub_or_mutating_counter_nonzero:{counter}" in res["violations"]

    digest_tamper = copy.deepcopy(RECEIPT)
    digest_tamper["input_digests"]["docs/architecture/three-collections.md"] = "sha256:" + "00" * 32
    res_digest = _PARENT_T01.evaluate_phase_three_receipt(digest_tamper)
    assert res_digest["decision"] == "block"
    assert "digest_mismatch:docs/architecture/three-collections.md" in res_digest["violations"]

    stale = copy.deepcopy(RECEIPT)
    stale["evidence_age_days"] = 31
    res_stale = _PARENT_T01.evaluate_phase_three_receipt(stale)
    assert res_stale["decision"] == "block"
    assert "stale_or_invalid_evidence" in res_stale["violations"]

    promoted_not_run = copy.deepcopy(RECEIPT)
    promoted_not_run["checks"][10]["actual_disposition"] = "observed_pass"
    res_promoted = _PARENT_T01.evaluate_phase_three_receipt(promoted_not_run)
    assert res_promoted["decision"] == "block"
    assert (
        "disposition_mismatch:P3U-11-LIVE-POSTGRES-PARTITION-AND-API-DEFERRED"
        in res_promoted["violations"]
    )

    conflated = copy.deepcopy(RECEIPT)
    conflated["checks"][6]["unknown_fields"] = ["collector.fourth_source_mdm_android"]
    res_conflated = _PARENT_T01.evaluate_phase_three_receipt(conflated)
    assert res_conflated["decision"] == "block"
    assert (
        "unknown_unsupported_conflated:P3U-07-UNSUPPORTED-FOURTH-SOURCE-AND-AUTOCONNECT-SEPARATE"
        in res_conflated["violations"]
    )


def test_pinned_receipt_and_runbook_are_never_mutated() -> None:
    assert _sha256_of(RECEIPT_PATH) == _INITIAL_RECEIPT_DIGEST
    assert _sha256_of(RUNBOOK_PATH) == _INITIAL_RUNBOOK_DIGEST
