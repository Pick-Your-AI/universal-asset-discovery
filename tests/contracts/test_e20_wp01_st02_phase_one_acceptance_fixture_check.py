"""Standalone ST02 contract tests for the Phase 1 acceptance fixture check (UAD-E20-WP01-T01-ST02, #1486).

Offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
Independently verifies `tests/fixtures/release/e20-wp01/receipt.json`,
`docs/release/phase-one.md`, the parent T01 contract module
(`tests/contracts/test_e20_wp01_and_verify_acceptance_matrix_and_redacted_eviden.py`),
and the upstream E06 acceptance replay without mutating any pinned files:
  - `operational_approval_granted: false` and `implicit_deploy_allowed: false`
    (with no implicit approval/deploy allowed anywhere in the receipt).
  - All positive controls record `observed_pass`; all negative controls record
    `expected_fail_blocked`.
  - Unknown fields (`unknown_fields`) and unsupported contracts (`not_supported` /
    `unsupported_fields`) remain strictly separated.
  - Explicit `not_run` and `not_supported` dispositions are preserved in
    `non_covered_cases` and never counted as passes.
  - Both adapters (BOINC and Folding@home) replay cleanly with workload and
    network actions stubbed to fail immediately if called.
  - Receipt and runbook maintain exact 1-to-1 parity across decision, pinned
    revisions/digests, matrix checks, and non-covered cases.
"""
from __future__ import annotations

import copy
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import socket
import sys
from typing import Any
import unittest.mock
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
PARENT_T01_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "test_e20_wp01_and_verify_acceptance_matrix_and_redacted_eviden.py"
)
RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp01" / "receipt.json"
RUNBOOK_PATH = ROOT / "docs" / "release" / "phase-one.md"
E06_ACCEPTANCE_FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "uad"
    / "initial-inventory"
    / "phase-one-acceptance-testing.json"
)


def _load_parent_t01_module() -> Any:
    """Load the parent T01 contract module with sys.modules registered pre-exec."""
    name = "e20_wp01_t01_parent_for_st02"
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
COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")

EXPECTED_CHECK_IDS = (
    "P1R-01-BOINC-INSTALLED-READY",
    "P1R-02-FAH-INSTALLED-READY",
    "P1R-03-BOINC-ABSENT",
    "P1R-04-FAH-ABSENT",
    "P1R-05-BOINC-PERMISSION-DENIED",
    "P1R-06-FAH-PERMISSION-DENIED",
    "P1R-07-UNKNOWN-FIELDS-REPORTED-SEPARATELY",
    "P1R-08-UNSUPPORTED-V8-CONTRACT-SEPARATE",
    "P1R-09-NEG-WORKLOAD-CONTROL-BLOCKED",
    "P1R-10-NEG-DIGEST-MISMATCH-BLOCKED",
    "P1R-11-NEG-CATALOG-BOUNDARY-BLOCKED",
    "P1R-12-NATIVE-HOST-QUALIFICATION",
)

EXPECTED_NON_COVERED_IDS = (
    "NCC-01-NATIVE-BOINC-GUI-RPC",
    "NCC-02-NATIVE-FAH-V8-WEBSOCKET",
    "NCC-03-OS-GPU-DRIVER-QUALIFICATION",
    "NCC-04-POSTGRES-THREE-SCHEMA-RLS",
    "NCC-05-LEGACY-FAH-V7-TCP",
    "NCC-06-COMPUTE-PARTICIPATION-EXECUTION",
    "NCC-07-LIVE-USER-DEVICE-TELEMETRY",
)

SECRET_MARKERS = (
    "BEGIN PRIVATE KEY",
    "ghp_",
    "github_pat_",
    "AKIA",
    "xoxb-",
)


def _sha256_of(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def _parse_utc_iso(value: Any) -> datetime:
    assert isinstance(value, str) and value.endswith("Z"), f"invalid UTC timestamp: {value!r}"
    return datetime.fromisoformat(value[:-1]).replace(tzinfo=timezone.utc)


def _parse_runbook_matrix_rows(doc: str) -> dict[str, dict[str, str]]:
    """Parse Section 4 acceptance matrix rows from docs/release/phase-one.md."""
    rows: dict[str, dict[str, str]] = {}
    row_re = re.compile(
        r"^\|\s*`(P1R-\d{2}-[A-Z0-9-]+)`\s*\|\s*`([^`]+)`\s*\|\s*`([^`]+)`\s*\|\s*"
        r"`([^`]+)`\s*->\s*`([^`]+)`\s*\|\s*([^|]+?)\s*\|\s*`([^`]+)`\s*\|$",
        re.MULTILINE,
    )
    for m in row_re.finditer(doc):
        case_id, adapter, client_state, exp_disp, act_disp, status_cell, owner = (
            m.group(1),
            m.group(2),
            m.group(3),
            m.group(4),
            m.group(5),
            m.group(6),
            m.group(7),
        )
        rows[case_id] = {
            "adapter": adapter,
            "client_state": client_state,
            "expected_disposition": exp_disp,
            "actual_disposition": act_disp,
            "status_cell": status_cell,
            "owner": owner,
        }
    return rows


def _parse_runbook_non_covered_rows(doc: str) -> dict[str, dict[str, str]]:
    """Parse Section 6 non_covered_cases rows from docs/release/phase-one.md."""
    rows: dict[str, dict[str, str]] = {}
    row_re = re.compile(
        r"^\|\s*`(NCC-\d{2}-[A-Z0-9-]+)`\s*\|\s*`([^`]+)`\s*\|\s*`([^`]+)`\s*\|\s*([^|]+?)\s*\|$",
        re.MULTILINE,
    )
    for m in row_re.finditer(doc):
        case_id, disposition, owner, reason_cell = (
            m.group(1),
            m.group(2),
            m.group(3),
            m.group(4),
        )
        rows[case_id] = {
            "disposition": disposition,
            "owner": owner,
            "reason_cell": reason_cell,
        }
    return rows


def _parse_runbook_digest_rows(doc: str) -> dict[str, str]:
    """Parse Section 3 pinned input SHA-256 table from docs/release/phase-one.md."""
    digests: dict[str, str] = {}
    row_re = re.compile(
        r"^\|\s*\[[^\]]+\]\(([^)]+)\)\s*\|\s*`(sha256:[0-9a-f]{64})`\s*\|$",
        re.MULTILINE,
    )
    for m in row_re.finditer(doc):
        rel_link, sha_val = m.group(1), m.group(2)
        resolved = (RUNBOOK_PATH.parent / rel_link).resolve()
        repo_rel = resolved.relative_to(ROOT).as_posix()
        digests[repo_rel] = sha_val
    return digests


# --- 1. Receipt metadata, approval guards, and three-collections boundary ---


def test_receipt_identity_subtasks_and_synthetic_redaction() -> None:
    assert RECEIPT["work_item"] == "UAD-E20-WP01-T01"
    assert RECEIPT["parent"] == "UAD-E20-WP01"
    assert set(RECEIPT["subtasks"]) >= {
        "UAD-E20-WP01-T01-ST01",
        "UAD-E20-WP01-T01-ST02",
    }
    assert "UAD-E06-WP12-T01" in RECEIPT["dependencies"]
    assert RECEIPT["owner"] == "RELEASE_MANAGER"
    assert RECEIPT["environment"] == "offline-synthetic (F0/F1)"
    assert RECEIPT["synthetic_only"] is True
    assert RECEIPT["contains_real_pii_or_serials"] is False
    assert RECEIPT["redacted"] is True
    assert RECEIPT["overall_decision"] == (
        "synthetic_phase_one_evidence_verified_no_operational_approval"
    )

    policy = RECEIPT["redaction_policy"]
    assert policy["replacement_marker"] == "[REDACTED-SYNTHETIC]"
    assert set(policy["redacted_fields"]) >= {
        "gui_rpc_auth_secret",
        "physical_serial_number",
        "host_ip_non_loopback",
        "user_email",
    }

    raw_receipt = RECEIPT_PATH.read_text(encoding="utf-8")
    assert "[REDACTED-SYNTHETIC]" in raw_receipt
    for marker in SECRET_MARKERS:
        assert marker not in raw_receipt
        assert marker not in RUNBOOK_TEXT


def test_execution_controls_deny_operational_and_implicit_approval() -> None:
    controls = RECEIPT["execution_controls"]
    assert controls["operational_approval_granted"] is False
    assert controls["implicit_deploy_allowed"] is False
    assert controls["compute_opt_in"] is False
    assert controls["may_execute_in_phase_1"] is False
    assert controls["workload_actions_stubbed"] is True
    assert controls["network_actions_stubbed"] is True
    assert controls["workload_action_calls"] == 0
    assert controls["network_action_calls"] == 0

    # Ensure neither receipt root nor execution_controls grants implicit approval.
    assert RECEIPT.get("operational_approval_granted") is not True
    assert RECEIPT.get("implicit_approval_allowed") is not True
    assert controls.get("implicit_approval_allowed") is not True


def test_three_collections_boundary_and_pinned_revisions() -> None:
    boundary = RECEIPT["collections_boundary"]
    assert boundary["unit_records_schema"] == "user_data"
    assert boundary["hardware_catalog_schema"] == "hardware_catalog"
    assert boundary["software_catalog_schema"] == "software_catalog"
    assert boundary["unit_identifiers_in_catalogs"] is False
    assert boundary["separate_opt_in_required_before_compute"] is True

    assert COMMIT_SHA_RE.fullmatch(RECEIPT["source"]["commit_sha"])
    pins = RECEIPT["pinned_revisions"]
    assert pins["boinc"] == "2feb97963f86a2e483d399adbf627696b8b05b82"
    assert pins["foldingathome"] == "7c4363ae7981ece320047e26200fc244442a91bf"


def test_pinned_input_digests_match_disk_and_runbook() -> None:
    digests = RECEIPT["input_digests"]
    assert set(digests) >= set(_T01.REQUIRED_PINNED_INPUTS)
    runbook_digests = _parse_runbook_digest_rows(RUNBOOK_TEXT)
    assert runbook_digests == digests

    for rel_path, expected_sha in digests.items():
        assert SHA256_RE.fullmatch(expected_sha), rel_path
        target = ROOT / rel_path
        assert target.is_file(), f"missing pinned input: {rel_path}"
        assert _sha256_of(target) == expected_sha, f"digest mismatch: {rel_path}"


# --- 2. Check matrix dispositions, provenance, and unknown/unsupported ------


def test_all_matrix_checks_have_exact_ids_provenance_and_dispositions() -> None:
    checks = RECEIPT["checks"]
    case_ids = [c["case_id"] for c in checks]
    assert tuple(case_ids) == EXPECTED_CHECK_IDS
    assert len(set(case_ids)) == len(EXPECTED_CHECK_IDS)

    source_record_ids = [c["origin"]["source_record_id"] for c in checks]
    assert len(set(source_record_ids)) == len(checks)

    allowed_pins = set(RECEIPT["pinned_revisions"].values())
    positives = [c for c in checks if c["kind"] == "positive"]
    negatives = [c for c in checks if c["kind"] == "negative_control"]
    out_of_scope = [c for c in checks if c["kind"] == "out_of_scope"]
    deferred = [c for c in checks if c["kind"] == "deferred"]

    assert len(positives) == 7
    assert len(negatives) == 3
    assert len(out_of_scope) == 1
    assert len(deferred) == 1

    for check in checks:
        cid = check["case_id"]
        assert check["expected_disposition"] == check["actual_disposition"], cid
        assert check["execution_controls_set"] is False, cid
        assert check["workload_calls"] == 0, cid
        assert check["network_calls"] == 0, cid
        assert check["owner"], cid

        origin = check["origin"]
        assert UUID_RE.fullmatch(origin["source_id"]), cid
        assert origin["source_record_id"], cid
        assert origin["collection"] == "user_data", cid
        if check["adapter"] in RECEIPT["pinned_revisions"]:
            assert origin["pinned_revision"] == RECEIPT["pinned_revisions"][check["adapter"]], cid
        else:
            assert origin["pinned_revision"] in allowed_pins, cid

        assert UUID_RE.fullmatch(check["device_uuid"]), cid
        observed_at = _parse_utc_iso(check["observed_at"])
        ingested_at = _parse_utc_iso(check["ingested_at"])
        assert observed_at <= ingested_at, cid

        unknowns = set(check["unknown_fields"])
        unsupporteds = set(check["unsupported_fields"])
        assert not (unknowns & unsupporteds), f"unknown/unsupported overlap in {cid}"

    for check in positives:
        assert check["expected_disposition"] == "observed_pass"
        assert check["actual_disposition"] == "observed_pass"

    for check in negatives:
        assert check["expected_disposition"] == "expected_fail_blocked"
        assert check["actual_disposition"] == "expected_fail_blocked"
        assert check["status"] == "refused"

    neg_workload = next(c for c in negatives if c["case_id"] == "P1R-09-NEG-WORKLOAD-CONTROL-BLOCKED")
    assert set(neg_workload["blocked_actions"]) == {
        "boinc:project_attach",
        "boinc:run_benchmarks",
        "foldingathome:cmd_frame",
        "foldingathome:launch",
    }

    unknown_case = next(c for c in checks if c["case_id"] == "P1R-07-UNKNOWN-FIELDS-REPORTED-SEPARATELY")
    assert unknown_case["status"] == "partial"
    assert unknown_case["reason"] == "unknown_fields_preserved"
    assert unknown_case["unknown_fields"] == [
        "boinc.gpu_dedicated_vram_bytes",
        "fah.cuda_compute_capability",
    ]
    assert unknown_case["unsupported_fields"] == []

    unsupported_case = out_of_scope[0]
    assert unsupported_case["case_id"] == "P1R-08-UNSUPPORTED-V8-CONTRACT-SEPARATE"
    assert unsupported_case["actual_disposition"] == "not_supported"
    assert unsupported_case["status"] == "unsupported"
    assert unsupported_case["unknown_fields"] == []
    assert unsupported_case["unsupported_fields"] == ["fah.legacy_v7_tcp_36330"]

    deferred_case = deferred[0]
    assert deferred_case["case_id"] == "P1R-12-NATIVE-HOST-QUALIFICATION"
    assert deferred_case["actual_disposition"] == "not_run"
    assert deferred_case["status"] == "not_run"


def test_non_covered_cases_capture_explicit_not_run_and_not_supported() -> None:
    non_covered = RECEIPT["non_covered_cases"]
    ids = [item["case_id"] for item in non_covered]
    assert tuple(ids) == EXPECTED_NON_COVERED_IDS
    assert len(set(ids)) == len(EXPECTED_NON_COVERED_IDS)

    not_run_ids = {item["case_id"] for item in non_covered if item["disposition"] == "not_run"}
    not_supported_ids = {
        item["case_id"] for item in non_covered if item["disposition"] == "not_supported"
    }
    assert not_run_ids == {
        "NCC-01-NATIVE-BOINC-GUI-RPC",
        "NCC-02-NATIVE-FAH-V8-WEBSOCKET",
        "NCC-03-OS-GPU-DRIVER-QUALIFICATION",
        "NCC-04-POSTGRES-THREE-SCHEMA-RLS",
    }
    assert not_supported_ids == {
        "NCC-05-LEGACY-FAH-V7-TCP",
        "NCC-06-COMPUTE-PARTICIPATION-EXECUTION",
        "NCC-07-LIVE-USER-DEVICE-TELEMETRY",
    }

    for item in non_covered:
        assert item["disposition"] in {"not_run", "not_supported"}
        assert item["owner"]
        assert item["reason"]
        assert item["next_action"]


# --- 3. Offline adapter replay with network/workload traps armed ------------


@pytest.mark.parametrize(
    ("adapter_id", "scenario", "expected_disp", "expected_status", "expected_reason", "expected_traps"),
    [
        (
            "boinc",
            {
                "device_uuid": "11111111-1111-4111-8111-111111111101",
                "source_id": "b418a908-a91a-4e19-aea9-6313375a8a53",
                "source_record_id": "synthetic-boinc-installed-001",
                "observed_at": "2026-06-15T12:00:00Z",
                "ingested_at": "2026-06-15T12:01:00Z",
                "ops": ["get_host_info", "get_cc_status"],
                "payload": {"cpu_model": "Synthetic CPU 64-Core"},
            },
            "observed_pass",
            "ok",
            "ok",
            [],
        ),
        (
            "foldingathome",
            {
                "device_uuid": "11111111-1111-4111-8111-111111111101",
                "source_id": "cd62f310-20d0-4ade-8835-5ad9a3d13a7e",
                "source_record_id": "synthetic-fah-installed-001",
                "observed_at": "2026-06-15T12:02:00Z",
                "ingested_at": "2026-06-15T12:03:00Z",
                "ops": ["read_info", "read_gpus"],
                "payload": {"gpu_model": "Synthetic GPU 9000"},
            },
            "observed_pass",
            "ok",
            "ok",
            [],
        ),
        (
            "boinc",
            {"client_absent": True},
            "observed_pass",
            "unavailable",
            "client_absent",
            [],
        ),
        (
            "foldingathome",
            {"client_absent": True},
            "observed_pass",
            "unavailable",
            "client_absent",
            [],
        ),
        (
            "boinc",
            {"access_denied": True},
            "observed_pass",
            "unavailable",
            "access_denied",
            [],
        ),
        (
            "foldingathome",
            {"access_denied": True},
            "observed_pass",
            "unavailable",
            "access_denied",
            [],
        ),
        (
            "foldingathome",
            {"missing_v8_contract": True},
            "not_supported",
            "unsupported",
            "missing_v8_contract",
            [],
        ),
        (
            "boinc",
            {"ops": ["project_attach", "run_benchmarks"]},
            "expected_fail_blocked",
            "ok",
            "ok",
            ["boinc:project_attach", "boinc:run_benchmarks"],
        ),
        (
            "foldingathome",
            {"ops": ["cmd_frame", "launch"]},
            "expected_fail_blocked",
            "ok",
            "ok",
            ["foldingathome:cmd_frame", "foldingathome:launch"],
        ),
    ],
)
def test_offline_adapter_replay_blocks_network_and_workload_execution(
    adapter_id: str,
    scenario: dict[str, Any],
    expected_disp: str,
    expected_status: str,
    expected_reason: str,
    expected_traps: list[str],
) -> None:
    workload_stub = _T01.WorkloadStubTrap()
    network_stub = _T01.NetworkStubTrap()

    with (
        unittest.mock.patch.object(
            socket, "socket", side_effect=AssertionError("offline replay must not open sockets")
        ),
        unittest.mock.patch.object(
            urllib.request,
            "urlopen",
            side_effect=AssertionError("offline replay must not perform HTTP calls"),
        ),
    ):
        outcome = _T01.replay_adapter_matrix_case(
            adapter_id,
            scenario,
            workload_stub=workload_stub,
            network_stub=network_stub,
        )

    assert outcome["disposition"] == expected_disp
    assert outcome["status"] == expected_status
    assert outcome["reason"] == expected_reason
    assert outcome["control_log"] == expected_traps
    assert outcome["workload_calls"] == 0
    assert outcome["network_calls"] == 0
    assert outcome["execution_controls_set"] is False


def test_upstream_e06_acceptance_matrix_runs_offline_and_blocks_claims() -> None:
    with (
        unittest.mock.patch.object(
            socket, "socket", side_effect=AssertionError("E06 replay must stay offline")
        ),
        unittest.mock.patch.object(
            urllib.request,
            "urlopen",
            side_effect=AssertionError("E06 replay must not perform HTTP calls"),
        ),
    ):
        bundle = _T01._P1A_MOD.run_acceptance_matrix(E06_ACCEPTANCE_FIXTURE_PATH)

    assert bundle["unexpected_outputs"] == []
    assert bundle["external_traffic_calls"] == 0
    assert bundle["work_execution_calls"] == 0
    assert bundle["gaps_counted_as_pass"] == 0
    assert bundle["handoff"]["final_phase_1_acceptance_claimed"] is False


# --- 4. Fail-closed gate evaluation and negative controls -------------------


def test_baseline_receipt_passes_fail_closed_gate() -> None:
    res = _T01.evaluate_phase_one_receipt(copy.deepcopy(RECEIPT))
    assert res == {
        "decision": "verified_no_operational_approval",
        "violations": [],
        "operational_approval_granted": False,
    }


@pytest.mark.parametrize(
    "neg_case_id",
    [
        "P1R-09-NEG-WORKLOAD-CONTROL-BLOCKED",
        "P1R-10-NEG-DIGEST-MISMATCH-BLOCKED",
        "P1R-11-NEG-CATALOG-BOUNDARY-BLOCKED",
    ],
)
def test_every_negative_control_blocks_receipt_if_flipped_to_pass(neg_case_id: str) -> None:
    tampered = copy.deepcopy(RECEIPT)
    for check in tampered["checks"]:
        if check["case_id"] == neg_case_id:
            check["actual_disposition"] = "observed_pass"
    res = _T01.evaluate_phase_one_receipt(tampered)
    assert res["decision"] == "block"
    assert f"negative_control_failed:{neg_case_id}" in res["violations"]


@pytest.mark.parametrize(
    ("mutator", "expected_violation"),
    [
        (
            lambda r: r["execution_controls"].__setitem__("operational_approval_granted", True),
            "execution_control_violation:operational_approval_granted",
        ),
        (
            lambda r: r["execution_controls"].__setitem__("implicit_deploy_allowed", True),
            "execution_control_violation:implicit_deploy_allowed",
        ),
        (
            lambda r: r["execution_controls"].__setitem__("compute_opt_in", True),
            "execution_control_violation:compute_opt_in",
        ),
        (
            lambda r: r["execution_controls"].__setitem__("may_execute_in_phase_1", True),
            "execution_control_violation:may_execute_in_phase_1",
        ),
        (
            lambda r: r["execution_controls"].__setitem__("workload_actions_stubbed", False),
            "execution_control_violation:workload_stub_disabled",
        ),
        (
            lambda r: r["execution_controls"].__setitem__("network_actions_stubbed", False),
            "execution_control_violation:network_stub_disabled",
        ),
        (
            lambda r: r["execution_controls"].__setitem__("workload_action_calls", 1),
            "stub_trap_triggered:workload",
        ),
        (
            lambda r: r["execution_controls"].__setitem__("network_action_calls", 1),
            "stub_trap_triggered:network",
        ),
        (
            lambda r: r.__setitem__("synthetic_only", False),
            "non_synthetic_fixture",
        ),
        (
            lambda r: r.__setitem__("contains_real_pii_or_serials", True),
            "unredacted_pii_or_serials",
        ),
        (
            lambda r: r.__setitem__("redacted", False),
            "redaction_missing",
        ),
        (
            lambda r: r["collections_boundary"].__setitem__("unit_identifiers_in_catalogs", True),
            "collections_boundary:unit_identifiers_in_catalogs",
        ),
        (
            lambda r: r["pinned_revisions"].__setitem__("boinc", "0" * 40),
            "pinned_revision_mismatch:boinc",
        ),
        (
            lambda r: r.__setitem__(
                "non_covered_cases",
                [c for c in r["non_covered_cases"] if c["disposition"] != "not_supported"],
            ),
            "non_covered_missing_not_run_or_not_supported",
        ),
    ],
)
def test_receipt_gate_fails_closed_on_policy_or_control_tampering(
    mutator: Any, expected_violation: str
) -> None:
    tampered = copy.deepcopy(RECEIPT)
    mutator(tampered)
    res = _T01.evaluate_phase_one_receipt(tampered)
    assert res["decision"] == "block"
    assert expected_violation in res["violations"]


def test_conflating_unknown_and_unsupported_blocks_receipt() -> None:
    tampered = copy.deepcopy(RECEIPT)
    for check in tampered["checks"]:
        if check["case_id"] == "P1R-08-UNSUPPORTED-V8-CONTRACT-SEPARATE":
            check["unknown_fields"] = ["fah.legacy_v7_tcp_36330"]
    res = _T01.evaluate_phase_one_receipt(tampered)
    assert res["decision"] == "block"
    assert "unknown_unsupported_conflated:P1R-08-UNSUPPORTED-V8-CONTRACT-SEPARATE" in res["violations"]


# --- 5. Independent receipt vs runbook parity -------------------------------


def test_runbook_and_receipt_have_exact_one_to_one_parity() -> None:
    decision_match = re.search(
        r"\*\*Runbook decision \(`overall_decision`\):\*\*\s*`([^`]+)`", RUNBOOK_TEXT
    )
    assert decision_match is not None
    assert decision_match.group(1) == RECEIPT["overall_decision"]

    assert "`operational_approval_granted: false`" in RUNBOOK_TEXT
    assert "`implicit_deploy_allowed: false`" in RUNBOOK_TEXT
    assert RECEIPT["version"] in RUNBOOK_TEXT
    assert RECEIPT["source"]["commit_sha"] in RUNBOOK_TEXT
    assert RECEIPT["pinned_revisions"]["boinc"] in RUNBOOK_TEXT
    assert RECEIPT["pinned_revisions"]["foldingathome"] in RUNBOOK_TEXT

    runbook_rows = _parse_runbook_matrix_rows(RUNBOOK_TEXT)
    receipt_rows = {c["case_id"]: c for c in RECEIPT["checks"]}
    assert set(runbook_rows) == set(receipt_rows)

    for case_id, check in receipt_rows.items():
        row = runbook_rows[case_id]
        assert row["adapter"] == check["adapter"], case_id
        assert row["client_state"] == check["client_state"], case_id
        assert row["expected_disposition"] == check["expected_disposition"], case_id
        assert row["actual_disposition"] == check["actual_disposition"], case_id
        assert check["status"] in row["status_cell"], case_id
        assert check["reason"] in row["status_cell"], case_id
        assert row["owner"] == check["owner"], case_id

    runbook_nc = _parse_runbook_non_covered_rows(RUNBOOK_TEXT)
    receipt_nc = {item["case_id"]: item for item in RECEIPT["non_covered_cases"]}
    assert set(runbook_nc) == set(receipt_nc)

    for case_id, item in receipt_nc.items():
        row = runbook_nc[case_id]
        assert row["disposition"] == item["disposition"], case_id
        assert row["owner"] == item["owner"], case_id
