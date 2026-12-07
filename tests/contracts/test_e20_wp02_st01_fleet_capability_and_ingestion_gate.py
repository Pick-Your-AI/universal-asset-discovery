"""Offline ST01 contract tests for recording the Phase 2 fleet capability and ingestion gate (UAD-E20-WP02-T01-ST01, #1487).

Exercises the parent T01 module (`tests/contracts/test_e20_wp02_and_verify_fleet_capability_and_ingestion_gate.py`)
and independently compares `docs/release/phase-two.md` with `tests/fixtures/release/e20-wp02/receipt.json`:
  - Verifies evidence format, runbook decision, and `operational_approval_granted: false`.
  - Distinguishes `observed_pass`, `expected_fail_blocked`, `not_run`, and `not_supported`,
    and keeps `unknown_fields` separate from `unsupported_fields`.
  - Verifies synthetic managed-host observations preserve `native_source_id`, `tenant_id`,
    `source_record_id`, `device_uuid`, and `raw_lineage` strictly inside `user_data` while
    unavailable platform queries and missing timestamps remain explicitly `unknown` / `null`.
  - Exercises every fixture row (`P2F-01`..`P2F-13`), every `non_covered_cases` entry
    (`NCC-P2-01`..`NCC-P2-07`), upstream Fleet/osquery/Phase-1 replay checks, and fail-closed
    negative controls against `evaluate_phase_two_receipt`.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""
from __future__ import annotations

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
PARENT_T01_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "test_e20_wp02_and_verify_fleet_capability_and_ingestion_gate.py"
)
RUNBOOK_PATH = ROOT / "docs" / "release" / "phase-two.md"
RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp02" / "receipt.json"
PHASE_ONE_RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp01" / "receipt.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"


def _load_parent_t01_module() -> Any:
    """Load the parent T01 contract module with sys.modules registered pre-exec."""
    name = "e20_wp02_t01_parent_module"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, PARENT_T01_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_T01 = _load_parent_t01_module()
RECEIPT: dict[str, Any] = json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))
RUNBOOK_TEXT: str = RUNBOOK_PATH.read_text(encoding="utf-8")

SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")


def _sha256_of(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def _parse_runbook_matrix(doc: str) -> dict[str, dict[str, str]]:
    """Parse Section 4 markdown rows from docs/release/phase-two.md independently."""
    rows: dict[str, dict[str, str]] = {}
    row_re = re.compile(
        r"^\|\s*`(P2F-\d{2}-[A-Z0-9-]+)`\s*\|\s*`([^`]+)`\s*\|\s*"
        r"`([^`]+)`\s*->\s*`([^`]+)`\s*\|\s*([^|]+?)\s*\|\s*`([^`]+)`\s*\|$",
        re.MULTILINE,
    )
    for m in row_re.finditer(doc):
        case_id, surface, exp_disp, act_disp, status_cell, owner = (
            m.group(1),
            m.group(2),
            m.group(3),
            m.group(4),
            m.group(5),
            m.group(6),
        )
        rows[case_id] = {
            "surface": surface,
            "expected_disposition": exp_disp,
            "actual_disposition": act_disp,
            "status_cell": status_cell,
            "owner": owner,
        }
    return rows


def _parse_runbook_non_covered(doc: str) -> dict[str, dict[str, str]]:
    """Parse Section 6 non_covered_cases markdown rows independently."""
    rows: dict[str, dict[str, str]] = {}
    row_re = re.compile(
        r"^\|\s*`(NCC-P2-\d{2}-[A-Z0-9-]+)`\s*\|\s*`([^`]+)`\s*\|\s*"
        r"`([^`]+)`\s*\|\s*([^|]+?)\s*\|$",
        re.MULTILINE,
    )
    for m in row_re.finditer(doc):
        case_id, disp, owner, reason_cell = (
            m.group(1),
            m.group(2),
            m.group(3),
            m.group(4),
        )
        rows[case_id] = {
            "disposition": disp,
            "owner": owner,
            "reason_cell": reason_cell,
        }
    return rows


def _parse_runbook_digests(doc: str) -> dict[str, str]:
    """Parse Section 3 pinned input SHA-256 table from docs/release/phase-two.md."""
    digests: dict[str, str] = {}
    row_re = re.compile(
        r"^\|\s*\[([^\]]+)\]\([^)]+\)\s*\|\s*`(sha256:[0-9a-f]{64})`\s*\|$",
        re.MULTILINE,
    )
    for m in row_re.finditer(doc):
        digests[m.group(1)] = m.group(2)
    return digests


# ---------------------------------------------------------------------------
# 1. Deliverables, metadata, pinned digests, and parent T01 oracle baseline
# ---------------------------------------------------------------------------


def test_st01_deliverables_and_synthetic_metadata() -> None:
    assert RUNBOOK_PATH.is_file(), RUNBOOK_PATH
    assert RECEIPT_PATH.is_file(), RECEIPT_PATH
    assert PHASE_ONE_RECEIPT_PATH.is_file(), PHASE_ONE_RECEIPT_PATH
    assert THREE_COLLECTIONS_PATH.is_file(), THREE_COLLECTIONS_PATH
    assert not (ROOT / "db").exists()

    assert RECEIPT["work_item"] == "UAD-E20-WP02-T01"
    assert RECEIPT["parent"] == "UAD-E20-WP02"
    assert "UAD-E20-WP02-T01-ST01" in RECEIPT["subtasks"]
    assert RECEIPT["synthetic_only"] is True
    assert RECEIPT["contains_real_pii_or_serials"] is False
    assert RECEIPT["redacted"] is True
    assert RECEIPT["execution_controls"]["operational_approval_granted"] is False
    assert RECEIPT["execution_controls"]["compute_opt_in"] is False
    assert RECEIPT["execution_controls"]["may_execute_compute"] is False
    assert RECEIPT["execution_controls"]["implicit_deploy_allowed"] is False

    assert "#1487" in RUNBOOK_TEXT
    assert "ST01" in RUNBOOK_TEXT
    assert "#1469" in RUNBOOK_TEXT

    result = _T01.evaluate_phase_two_receipt(copy.deepcopy(RECEIPT))
    assert result["decision"] == "verified_no_operational_approval", result["violations"]
    assert result["violations"] == []
    assert result["operational_approval_granted"] is False


def test_st01_pinned_digests_match_disk_and_runbook() -> None:
    runbook_digests = _parse_runbook_digests(RUNBOOK_TEXT)
    assert set(runbook_digests) == set(RECEIPT["input_digests"])

    for rel_path, expected_sha in RECEIPT["input_digests"].items():
        assert SHA256_RE.fullmatch(expected_sha), rel_path
        target = ROOT / rel_path
        assert target.is_file(), rel_path
        assert _sha256_of(target) == expected_sha, rel_path
        assert runbook_digests[rel_path] == expected_sha, rel_path


# ---------------------------------------------------------------------------
# 2. Independent comparison of runbook decision and receipt outcomes
# ---------------------------------------------------------------------------


def test_st01_independent_runbook_decision_and_disposition_comparison() -> None:
    decision_match = re.search(
        r"\*\*Runbook decision \(`overall_decision`\):\*\*\s*`([^`]+)`",
        RUNBOOK_TEXT,
    )
    assert decision_match is not None
    assert decision_match.group(1) == RECEIPT["overall_decision"]
    assert (
        decision_match.group(1)
        == "synthetic_phase_two_fleet_gate_verified_no_operational_approval"
    )

    approval_match = re.search(
        r"\*\*Operational approval:\*\*\s*`(true|false)`",
        RUNBOOK_TEXT,
    )
    assert approval_match is not None
    assert (
        approval_match.group(1) == "true"
    ) is RECEIPT["execution_controls"]["operational_approval_granted"]

    # Section 2 explicitly distinguishes all four disposition states.
    for disp in ("observed_pass", "expected_fail_blocked", "not_run", "not_supported"):
        assert re.search(rf"^\|\s*`{disp}`\s*\|", RUNBOOK_TEXT, re.MULTILINE), disp

    matrix_rows = _parse_runbook_matrix(RUNBOOK_TEXT)
    receipt_by_id = {c["case_id"]: c for c in RECEIPT["checks"]}
    assert set(matrix_rows) == set(receipt_by_id)

    for case_id, check in receipt_by_id.items():
        row = matrix_rows[case_id]
        assert row["surface"] == check["surface"], case_id
        assert row["expected_disposition"] == check["expected_disposition"], case_id
        assert row["actual_disposition"] == check["actual_disposition"], case_id
        assert f"`{check['status']}`" in row["status_cell"], case_id
        assert f"`{check['reason']}`" in row["status_cell"], case_id
        assert row["owner"] == check["owner"], case_id

    # Explicitly confirm unknown, unsupported, deferred not_run, and rejected cases match.
    unk = receipt_by_id["P2F-03-UNAVAILABLE-PLATFORM-QUERY-UNKNOWN"]
    assert unk["actual_disposition"] == "observed_pass"
    assert unk["status"] == "partial"
    assert unk["observed_at"] is None
    assert set(unk["unknown_fields"]) == {
        "osquery.freebsd_system_info",
        "osquery.privileged_processes",
        "osquery.macos_tcc_apps",
        "observation.observed_at",
    }
    for field in unk["unknown_fields"]:
        assert field in matrix_rows[unk["case_id"]]["status_cell"]

    unsup = receipt_by_id["P2F-08-UNSUPPORTED-MOBILE-OS-SEPARATE"]
    assert unsup["actual_disposition"] == "not_supported"
    assert unsup["status"] == "unsupported"
    assert set(unsup["unsupported_fields"]) == {
        "osquery.ios_system_info",
        "osquery.macos_rpm_packages",
    }
    assert unsup["unknown_fields"] == []

    deferred = receipt_by_id["P2F-13-LIVE-FLEET-AND-NATIVE-OS-DEFERRED"]
    assert deferred["actual_disposition"] == "not_run"
    assert deferred["status"] == "not_run"
    assert deferred["observed_at"] is None

    for neg_id in (
        "P2F-09-NEG-CROSS-TENANT-WRITE-BLOCKED",
        "P2F-10-NEG-MUTATING-ENDPOINT-BLOCKED",
        "P2F-11-NEG-STALE-EVIDENCE-AND-DIGEST-BLOCKED",
        "P2F-12-NEG-CATALOG-BOUNDARY-AND-OPT-IN-BLOCKED",
    ):
        assert receipt_by_id[neg_id]["kind"] == "negative_control"
        assert receipt_by_id[neg_id]["actual_disposition"] == "expected_fail_blocked"
        assert receipt_by_id[neg_id]["status"] == "refused"

    nc_rows = _parse_runbook_non_covered(RUNBOOK_TEXT)
    receipt_nc = {item["case_id"]: item for item in RECEIPT["non_covered_cases"]}
    assert set(nc_rows) == set(receipt_nc)
    for cid, item in receipt_nc.items():
        assert nc_rows[cid]["disposition"] == item["disposition"], cid
        assert nc_rows[cid]["owner"] == item["owner"], cid
        assert item["disposition"] in {"not_run", "not_supported"}, cid


def test_st01_runbook_links_and_redaction_hygiene() -> None:
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", RUNBOOK_TEXT):
        target = match.group(1).strip()
        if target.startswith(("http://", "https://")):
            continue
        resolved = (RUNBOOK_PATH.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), f"broken relative link: {target}"
        assert str(resolved).startswith(str(ROOT)), target

    raw_receipt = json.dumps(RECEIPT)
    assert "[REDACTED-SYNTHETIC]" in raw_receipt
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_", "AKIA", "xoxb-"):
        assert marker not in RUNBOOK_TEXT
        assert marker not in raw_receipt


# ---------------------------------------------------------------------------
# 3. Every fixture case & non-covered entry verified individually
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("check", RECEIPT["checks"], ids=lambda c: c["case_id"])
def test_st01_every_receipt_check_preserves_provenance_and_boundaries(
    check: dict[str, Any],
) -> None:
    cid = check["case_id"]
    assert UUID_RE.fullmatch(check["tenant_id"]), cid
    assert UUID_RE.fullmatch(check["native_source_id"]), cid
    assert check["source_record_id"], cid
    assert UUID_RE.fullmatch(check["device_uuid"]), cid

    lineage = check["raw_lineage"]
    assert lineage["collection"] == "user_data", cid
    assert lineage["raw_ref_scheme"] == "raw-store://", cid
    assert lineage["catalog_id"] is None, cid
    assert lineage["match_confidence"] is None, cid

    assert check["mutating_endpoints_touched"] == 0, cid
    assert check["cross_tenant_writes"] == 0, cid
    assert check["egress_attempts"] == 0, cid
    assert check["device_actions"] == 0, cid
    assert check["execution_controls_set"] is False, cid
    assert check["expected_disposition"] == check["actual_disposition"], cid
    assert _T01._is_valid_role(check["owner"]), cid
    assert _T01._is_valid_utc_iso(check["ingested_at"]), cid

    if check["kind"] == "positive":
        assert check["actual_disposition"] == "observed_pass", cid
    elif check["kind"] == "negative_control":
        assert check["actual_disposition"] == "expected_fail_blocked", cid
        assert check["status"] == "refused", cid
    elif check["kind"] == "out_of_scope":
        assert check["actual_disposition"] == "not_supported", cid
        assert check["status"] == "unsupported", cid
        assert check["unsupported_fields"], cid
    elif check["kind"] == "deferred":
        assert check["actual_disposition"] == "not_run", cid
        assert check["status"] == "not_run", cid
        assert check["observed_at"] is None, cid

    assert not (
        set(check["unknown_fields"]) & set(check["unsupported_fields"])
    ), cid


@pytest.mark.parametrize(
    "item", RECEIPT["non_covered_cases"], ids=lambda i: i["case_id"]
)
def test_st01_every_non_covered_case_is_explicitly_owned_and_not_passed(
    item: dict[str, Any],
) -> None:
    assert item["disposition"] in {"not_run", "not_supported"}
    assert _T01._is_valid_role(item["owner"])
    assert item["reason"].strip()
    assert item["next_action"].strip()


# ---------------------------------------------------------------------------
# 4. Offline replay verification against parent T01 harness modules
# ---------------------------------------------------------------------------


def test_st01_canned_replay_unknown_unsupported_and_negative_controls() -> None:
    def _forbid(*args: Any, **kwargs: Any) -> None:
        raise AssertionError(f"forbidden live network/subprocess call: {args!r}")

    wp19_doc = _T01._WP19.load_fixture(
        ROOT / "tests/fixtures/uad/fleet-osquery/integration-testing.json"
    )
    wp19_cases = {c["id"]: c for c in wp19_doc["cases"]}

    osquery_doc = _T01._OSQUERY_ADAPTER.load_fixture(
        ROOT / "tests/fixtures/uad/fleet-osquery/osquery-integration.json"
    )
    osq_cases = {c["id"]: c for c in osquery_doc["cases"]}

    with (
        unittest.mock.patch.object(socket, "socket", side_effect=_forbid),
        unittest.mock.patch.object(socket, "create_connection", side_effect=_forbid),
        unittest.mock.patch.object(subprocess, "Popen", side_effect=_forbid),
        unittest.mock.patch.object(subprocess, "run", side_effect=_forbid),
    ):
        # P2F-01: Synthetic managed-host observation preserves native source ID, tenant, raw lineage.
        p2f01 = _T01._WP19.run_integration_case(
            wp19_cases["e2e-fleet-sync-identity-provenance-accepted"]
        )
        assert p2f01.disposition == "accepted"
        assert p2f01.backreference_verified is True
        assert p2f01.creates_hardware_catalog_writes is False
        assert p2f01.software_catalog_isolated is True
        assert len(p2f01.envelopes) == 2
        for env in p2f01.envelopes:
            assert _T01._ENVELOPE.schema_errors(env) == []
            assert _T01._ENVELOPE.semantic_errors(env) == []
            assert env["tenant_id"]
            assert env["source_id"]
            assert env["source_record_id"]
            assert env["raw_ref"]["location"].startswith("raw-store://")
            assert env["catalog_id"] is None
            assert env["match_confidence"] is None

        # P2F-02: Software catalog writes isolated with zero hardware writes.
        p2f02 = _T01._WP19.run_integration_case(
            wp19_cases["e2e-incremental-software-catalog-separated"]
        )
        assert p2f02.disposition == "accepted"
        assert p2f02.envelope_count == 0
        assert len(p2f02.software_catalog_writes) == 1
        assert p2f02.creates_hardware_catalog_writes is False

        # P2F-03: Unavailable platform queries & missing observed_at stay explicitly unknown.
        assert _T01._OSQUERY_ADAPTER.collect(osq_cases["unknown-os"]).disposition == "not-yet-verified"
        assert _T01._OSQUERY_ADAPTER.collect(osq_cases["privileged-deferred"]).disposition == "not_collected"
        tcc_res = _T01._WP19.run_integration_case(
            wp19_cases["permission-os-tcc-denied-limited"]
        )
        assert tcc_res.disposition == "os_permission_limited"
        unk_ts = _T01._WP19.run_integration_case(
            wp19_cases["provenance-unknown-upstream-timestamp-explicit-null"]
        )
        assert unk_ts.disposition == "accepted_partial"
        assert unk_ts.envelopes[0]["observed_at"] is None
        assert unk_ts.envelopes[0]["clock"] == {
            "origin": "none",
            "quality": "missing",
            "skew_ms": None,
        }

        # P2F-08: Unsupported mobile/incompatible OS remains distinct from unknown.
        assert _T01._OSQUERY_ADAPTER.collect(osq_cases["unsupported-os"]).disposition == "unsupported_for_os"
        ios_res = _T01._WP19.run_integration_case(
            wp19_cases["os-gate-mobile-ios-unsupported"]
        )
        assert ios_res.disposition == "unsupported_for_os"

        # P2F-09, P2F-10, P2F-12: Negative controls fail closed with zero mutations.
        cross_res = _T01._WP19.run_integration_case(
            wp19_cases["identity-cross-tenant-isolation-rejected"]
        )
        assert cross_res.disposition == "rejected_tenant_mismatch"
        assert cross_res.envelope_count == 0

        mut_res = _T01._WP19.run_integration_case(
            wp19_cases["mutating-endpoint-post-live-query-blocked-prewire"]
        )
        assert mut_res.disposition == "prohibited_write"
        assert mut_res.mutating_endpoints_touched == 0

        admin_res = _T01._WP19.run_integration_case(
            wp19_cases["permission-non-readonly-admin-identity-rejected"]
        )
        assert admin_res.disposition == "rejected_non_readonly_identity"
        assert admin_res.mutating_endpoints_touched == 0

        optin_res = _T01._WP19.run_integration_case(
            wp19_cases["gate-compute-opt-in-separation-rejected"]
        )
        assert optin_res.disposition == "rejected_not_approved"
        assert optin_res.envelope_count == 0


# ---------------------------------------------------------------------------
# 5. Fail-closed gate negative controls on evaluate_phase_two_receipt
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("case_id", "forced_disposition", "expected_violation_prefix"),
    [
        (
            "P2F-08-UNSUPPORTED-MOBILE-OS-SEPARATE",
            "observed_pass",
            "disposition_mismatch:P2F-08-UNSUPPORTED-MOBILE-OS-SEPARATE",
        ),
        (
            "P2F-13-LIVE-FLEET-AND-NATIVE-OS-DEFERRED",
            "observed_pass",
            "disposition_mismatch:P2F-13-LIVE-FLEET-AND-NATIVE-OS-DEFERRED",
        ),
        (
            "P2F-09-NEG-CROSS-TENANT-WRITE-BLOCKED",
            "observed_pass",
            "negative_control_failed:P2F-09-NEG-CROSS-TENANT-WRITE-BLOCKED",
        ),
        (
            "P2F-10-NEG-MUTATING-ENDPOINT-BLOCKED",
            "observed_pass",
            "negative_control_failed:P2F-10-NEG-MUTATING-ENDPOINT-BLOCKED",
        ),
        (
            "P2F-11-NEG-STALE-EVIDENCE-AND-DIGEST-BLOCKED",
            "observed_pass",
            "negative_control_failed:P2F-11-NEG-STALE-EVIDENCE-AND-DIGEST-BLOCKED",
        ),
        (
            "P2F-12-NEG-CATALOG-BOUNDARY-AND-OPT-IN-BLOCKED",
            "observed_pass",
            "negative_control_failed:P2F-12-NEG-CATALOG-BOUNDARY-AND-OPT-IN-BLOCKED",
        ),
    ],
)
def test_st01_disposition_or_negative_control_coercion_blocks_receipt(
    case_id: str,
    forced_disposition: str,
    expected_violation_prefix: str,
) -> None:
    mutated = copy.deepcopy(RECEIPT)
    for check in mutated["checks"]:
        if check["case_id"] == case_id:
            check["actual_disposition"] = forced_disposition
    res = _T01.evaluate_phase_two_receipt(mutated)
    assert res["decision"] == "block"
    assert res["operational_approval_granted"] is False
    assert expected_violation_prefix in res["violations"]


def test_st01_unknown_unsupported_conflation_and_non_covered_tampering_block() -> None:
    conflated = copy.deepcopy(RECEIPT)
    conflated["checks"][7]["unknown_fields"] = ["osquery.ios_system_info"]
    res_conflated = _T01.evaluate_phase_two_receipt(conflated)
    assert res_conflated["decision"] == "block"
    assert (
        "unknown_unsupported_conflated:P2F-08-UNSUPPORTED-MOBILE-OS-SEPARATE"
        in res_conflated["violations"]
    )

    no_unknown = copy.deepcopy(RECEIPT)
    for check in no_unknown["checks"]:
        check["unknown_fields"] = []
    res_no_unknown = _T01.evaluate_phase_two_receipt(no_unknown)
    assert res_no_unknown["decision"] == "block"
    assert "missing_unknown_case" in res_no_unknown["violations"]

    nc_pass = copy.deepcopy(RECEIPT)
    nc_pass["non_covered_cases"][0]["disposition"] = "observed_pass"
    res_nc_pass = _T01.evaluate_phase_two_receipt(nc_pass)
    assert res_nc_pass["decision"] == "block"
    assert (
        "invalid_non_covered_disposition:NCC-P2-01-LIVE-FLEET-SERVER-RUNTIME"
        in res_nc_pass["violations"]
    )

    nc_only_not_run = copy.deepcopy(RECEIPT)
    nc_only_not_run["non_covered_cases"] = [
        item
        for item in nc_only_not_run["non_covered_cases"]
        if item["disposition"] == "not_run"
    ]
    res_nc_only = _T01.evaluate_phase_two_receipt(nc_only_not_run)
    assert res_nc_only["decision"] == "block"
    assert "non_covered_missing_not_run_or_not_supported" in res_nc_only["violations"]


def test_st01_three_collections_lineage_and_redaction_violations_block() -> None:
    bad_lineage = copy.deepcopy(RECEIPT)
    bad_lineage["checks"][0]["raw_lineage"]["collection"] = "hardware_catalog"
    bad_lineage["checks"][0]["tenant_id"] = "not-a-uuid"
    bad_lineage["checks"][0]["native_source_id"] = ""
    res_lineage = _T01.evaluate_phase_two_receipt(bad_lineage)
    assert res_lineage["decision"] == "block"
    assert "invalid_raw_lineage:P2F-01-FLEET-CANNED-HOST-LINEAGE" in res_lineage["violations"]
    assert "invalid_tenant_id:P2F-01-FLEET-CANNED-HOST-LINEAGE" in res_lineage["violations"]
    assert "invalid_native_source_id:P2F-01-FLEET-CANNED-HOST-LINEAGE" in res_lineage["violations"]

    bad_boundary = copy.deepcopy(RECEIPT)
    bad_boundary["collections_boundary"]["creates_hardware_catalog_writes"] = True
    bad_boundary["collections_boundary"]["separate_opt_in_required_before_compute"] = False
    res_boundary = _T01.evaluate_phase_two_receipt(bad_boundary)
    assert res_boundary["decision"] == "block"
    assert "collections_boundary:creates_hardware_catalog_writes" in res_boundary["violations"]
    assert "collections_boundary:separate_opt_in_required" in res_boundary["violations"]

    unredacted = copy.deepcopy(RECEIPT)
    unredacted["contains_real_pii_or_serials"] = True
    unredacted["redacted"] = False
    res_unredacted = _T01.evaluate_phase_two_receipt(unredacted)
    assert res_unredacted["decision"] == "block"
    assert "unredacted_pii_or_serials" in res_unredacted["violations"]
    assert "redaction_missing" in res_unredacted["violations"]
