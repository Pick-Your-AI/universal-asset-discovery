"""Offline contract tests for UAD-E20-WP01-T01-ST01 (#1485).

Independently verifies the Phase 1 acceptance matrix, redacted synthetic
evidence bundle, and runbook decision for ``UAD-E20-WP01-T01-ST01``:
- Replays every planned fixture case (``P1R-01`` through ``P1R-12``) in
  ``tests/fixtures/release/e20-wp01/receipt.json`` against the real BOINC and
  Folding@home adapter integration module
  (``tests/integration/compute/boinc-and-folding-home-adapter-integration/e06_boinc_fah_adapter_integration.py``)
  and the parent fail-closed receipt evaluator
  (``tests/contracts/test_e20_wp01_and_verify_acceptance_matrix_and_redacted_eviden.py``)
  under offline socket/subprocess guards and armed workload/network stubs.
- Independently parses ``docs/release/phase-one.md`` and compares the runbook
  decision, execution controls, disposition semantics (``observed_pass`` vs
  ``not_run`` vs ``not_supported``), ``unknown`` vs ``unsupported`` separation,
  redaction policy, pinned input SHA-256 digests, all 12 matrix rows (including
  unknown, unsupported, deferred, and rejected cases), and all 7
  ``non_covered_cases`` against ``tests/fixtures/release/e20-wp01/receipt.json``.
- Exercises negative, refusal, and boundary edge cases to confirm fail-closed
  blocking on tampered digests, enabled execution controls, triggered stubs,
  missing provenance/UUID/UTC timestamps, three-collections violations,
  conflated unknown/unsupported fields, missing matrix states, or missing
  non-covered cases.

Python stdlib-only (>= 3.12) + pytest; 100% offline, synthetic data only.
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
from typing import Any, Mapping
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"
assert (ROOT / "docs" / "release").is_dir(), "docs/release marker missing"

RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp01" / "receipt.json"
RUNBOOK_PATH = ROOT / "docs" / "release" / "phase-one.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E20-WP01-T01-ST01.md"
PARENT_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E20-WP01-T01.md"
PARENT_CONTRACT_TEST_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "test_e20_wp01_and_verify_acceptance_matrix_and_redacted_eviden.py"
)
ADAPTER_MOD_PATH = (
    ROOT
    / "tests"
    / "integration"
    / "compute"
    / "boinc-and-folding-home-adapter-integration"
    / "e06_boinc_fah_adapter_integration.py"
)
P1A_MOD_PATH = (
    ROOT
    / "tests"
    / "integration"
    / "compute"
    / "phase-one-acceptance-testing"
    / "e06_phase_one_acceptance_testing.py"
)
UPSTREAM_MATRIX_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "uad"
    / "initial-inventory"
    / "phase-one-acceptance-testing.json"
)


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a module from path with sys.modules registered before exec_module."""
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    if str(ROOT / "packages") not in sys.path:
        sys.path.insert(0, str(ROOT / "packages"))
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_ADAPTER_MOD = _load_module("uad_e20_wp01_st01_e06_adapter", ADAPTER_MOD_PATH)
_P1A_MOD = _load_module("uad_e20_wp01_st01_e06_p1a", P1A_MOD_PATH)
_PARENT_MOD = _load_module("uad_e20_wp01_st01_parent_contract", PARENT_CONTRACT_TEST_PATH)

evaluate_phase_one_receipt = _PARENT_MOD.evaluate_phase_one_receipt
replay_adapter_matrix_case = _PARENT_MOD.replay_adapter_matrix_case
StubActionTriggeredError = _PARENT_MOD.StubActionTriggeredError
WorkloadStubTrap = _PARENT_MOD.WorkloadStubTrap
NetworkStubTrap = _PARENT_MOD.NetworkStubTrap

RECEIPT: dict[str, Any] = json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))
RUNBOOK_TEXT: str = RUNBOOK_PATH.read_text(encoding="utf-8")

EXPECTED_CASE_IDS = (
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

SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")

FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(r"ssh-(?:rsa|ed25519|ecdsa) AAAA[0-9A-Za-z+/=]{20,}"),
)


def _sha256_prefixed(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def _offline_guard(*args: Any, **kwargs: Any) -> Any:
    raise AssertionError(f"unexpected offline boundary call: args={args!r} kwargs={kwargs!r}")


def _checks_by_id() -> dict[str, dict[str, Any]]:
    return {c["case_id"]: c for c in RECEIPT["checks"]}


def _non_covered_by_id() -> dict[str, dict[str, Any]]:
    return {c["case_id"]: c for c in RECEIPT["non_covered_cases"]}


def _parse_runbook_matrix_rows(doc: str) -> dict[str, dict[str, str]]:
    """Independently parse Section 4 acceptance matrix markdown rows."""
    rows: dict[str, dict[str, str]] = {}
    row_re = re.compile(
        r"^\|\s*`(P1R-[^`]+)`\s*\|\s*`([^`]+)`\s*\|\s*`([^`]+)`\s*\|\s*"
        r"`([^`]+)`\s*->\s*`([^`]+)`\s*\|\s*([^|]+?)\s*\|\s*`([^`]+)`\s*\|$",
        re.MULTILINE,
    )
    for match in row_re.finditer(doc):
        case_id = match.group(1)
        rows[case_id] = {
            "adapter": match.group(2),
            "client_state": match.group(3),
            "expected_disposition": match.group(4),
            "actual_disposition": match.group(5),
            "status_cell": match.group(6),
            "owner": match.group(7),
        }
    return rows


def _parse_runbook_input_digests(doc: str) -> dict[str, str]:
    """Independently parse Section 3 pinned input SHA-256 digest rows."""
    digests: dict[str, str] = {}
    row_re = re.compile(
        r"^\|\s*\[[^\]]+\]\(([^)]+)\)\s*\|\s*`(sha256:[0-9a-f]{64})`\s*\|$",
        re.MULTILINE,
    )
    for match in row_re.finditer(doc):
        rel_link = match.group(1).strip()
        resolved = (RUNBOOK_PATH.parent / rel_link).resolve().relative_to(ROOT).as_posix()
        digests[resolved] = match.group(2)
    return digests


def _parse_runbook_non_covered(doc: str) -> dict[str, dict[str, str]]:
    """Independently parse Section 6 non_covered_cases markdown rows."""
    rows: dict[str, dict[str, str]] = {}
    row_re = re.compile(
        r"^\|\s*`(NCC-[^`]+)`\s*\|\s*`([^`]+)`\s*\|\s*`([^`]+)`\s*\|\s*([^|]+?)\s*\|$",
        re.MULTILINE,
    )
    for match in row_re.finditer(doc):
        rows[match.group(1)] = {
            "disposition": match.group(2),
            "owner": match.group(3),
            "summary": match.group(4),
        }
    return rows


# ---------------------------------------------------------------------------
# 1. Deliverables, layout, stdlib-only & offline hygiene
# ---------------------------------------------------------------------------


def test_required_deliverables_and_no_unintended_init_files() -> None:
    for path in (
        RECEIPT_PATH,
        RUNBOOK_PATH,
        THREE_COLLECTIONS_PATH,
        PROMPT_PATH,
        PARENT_PROMPT_PATH,
        PARENT_CONTRACT_TEST_PATH,
        ADAPTER_MOD_PATH,
        P1A_MOD_PATH,
        UPSTREAM_MATRIX_PATH,
    ):
        assert path.is_file(), f"missing required file: {path}"

    for no_init_dir in (
        ROOT / "tests" / "contracts",
        ROOT / "docs",
        ROOT / "docs" / "release",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
        ADAPTER_MOD_PATH.parent,
        P1A_MOD_PATH.parent,
    ):
        if no_init_dir.exists():
            assert not (no_init_dir / "__init__.py").exists(), (
                f"unintended __init__.py in {no_init_dir}"
            )


def test_this_suite_uses_stdlib_and_pytest_only() -> None:
    tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])

    allowed_third_party = {"pytest"}
    stdlib = sys.stdlib_module_names
    unexpected = sorted(mod for mod in imported if mod not in stdlib and mod not in allowed_third_party)
    assert unexpected == [], f"non-stdlib imports found: {unexpected}"


def test_receipt_and_runbook_are_synthetic_redacted_and_secret_free() -> None:
    raw_receipt = RECEIPT_PATH.read_text(encoding="utf-8")
    for text, label in ((raw_receipt, "receipt.json"), (RUNBOOK_TEXT, "phase-one.md")):
        for rx in FORBIDDEN_SECRET_PATTERNS:
            assert rx.search(text) is None, f"secret-like pattern in {label}: {rx.pattern}"

    assert RECEIPT["work_item"] == "UAD-E20-WP01-T01"
    assert "UAD-E20-WP01-T01-ST01" in RECEIPT["subtasks"]
    assert RECEIPT["synthetic_only"] is True
    assert RECEIPT["contains_real_pii_or_serials"] is False
    assert RECEIPT["redacted"] is True
    assert RECEIPT["redaction_policy"]["replacement_marker"] == "[REDACTED-SYNTHETIC]"
    assert set(RECEIPT["redaction_policy"]["redacted_fields"]) == {
        "gui_rpc_auth_secret",
        "physical_serial_number",
        "host_ip_non_loopback",
        "user_email",
    }

    for check in RECEIPT["checks"]:
        sample = check.get("redacted_sample") or {}
        for sensitive_key in ("gui_rpc_auth_secret", "physical_serial_number", "host_ip_non_loopback", "user_email"):
            if sensitive_key in sample:
                assert sample[sensitive_key] == "[REDACTED-SYNTHETIC]", (
                    f"{check['case_id']} unredacted {sensitive_key}"
                )


def test_receipt_metadata_and_input_digests_match_real_files() -> None:
    assert RECEIPT["pinned_revisions"]["boinc"] == _ADAPTER_MOD.BOINC_PINNED_REVISION
    assert RECEIPT["pinned_revisions"]["foldingathome"] == _ADAPTER_MOD.FAH_PINNED_REVISION

    controls = RECEIPT["execution_controls"]
    assert controls["compute_opt_in"] is False
    assert controls["may_execute_in_phase_1"] is False
    assert controls["implicit_deploy_allowed"] is False
    assert controls["operational_approval_granted"] is False
    assert controls["workload_actions_stubbed"] is True
    assert controls["network_actions_stubbed"] is True
    assert controls["workload_action_calls"] == 0
    assert controls["network_action_calls"] == 0

    boundary = RECEIPT["collections_boundary"]
    assert boundary["unit_records_schema"] == "user_data"
    assert boundary["hardware_catalog_schema"] == "hardware_catalog"
    assert boundary["software_catalog_schema"] == "software_catalog"
    assert boundary["unit_identifiers_in_catalogs"] is False
    assert boundary["separate_opt_in_required_before_compute"] is True

    for rel_path, expected_digest in RECEIPT["input_digests"].items():
        assert SHA256_RE.fullmatch(expected_digest), rel_path
        disk_path = ROOT / rel_path
        assert disk_path.is_file(), f"missing pinned input {rel_path}"
        assert _sha256_prefixed(disk_path) == expected_digest, f"digest mismatch for {rel_path}"


# ---------------------------------------------------------------------------
# 2. Complete ST01 case inventory & independent runbook vs receipt check
# ---------------------------------------------------------------------------


def test_receipt_contains_all_expected_st01_matrix_and_non_covered_cases() -> None:
    case_ids = tuple(c["case_id"] for c in RECEIPT["checks"])
    assert case_ids == EXPECTED_CASE_IDS

    nc_ids = tuple(c["case_id"] for c in RECEIPT["non_covered_cases"])
    assert nc_ids == EXPECTED_NON_COVERED_IDS

    for check in RECEIPT["checks"]:
        cid = check["case_id"]
        origin = check["origin"]
        assert UUID_RE.fullmatch(origin["source_id"]), cid
        assert origin["source_record_id"].startswith("synthetic-"), cid
        assert origin["collection"] == "user_data", cid
        assert origin["pinned_revision"] in {
            _ADAPTER_MOD.BOINC_PINNED_REVISION,
            _ADAPTER_MOD.FAH_PINNED_REVISION,
        }, cid
        assert UUID_RE.fullmatch(check["device_uuid"]), cid
        assert check["observed_at"].endswith("Z"), cid
        assert check["ingested_at"].endswith("Z"), cid
        assert check["execution_controls_set"] is False, cid
        assert check["workload_calls"] == 0, cid
        assert check["network_calls"] == 0, cid
        assert check["owner"], cid


def test_runbook_decision_and_all_outcomes_match_receipt_independently() -> None:
    decision_match = re.search(
        r"\*\*Runbook decision \(`overall_decision`\):\*\*\s*`([^`]+)`",
        RUNBOOK_TEXT,
    )
    assert decision_match is not None
    assert decision_match.group(1) == RECEIPT["overall_decision"]
    assert decision_match.group(1) == "synthetic_phase_one_evidence_verified_no_operational_approval"

    approval_match = re.search(
        r"\*\*Operational approval:\*\*\s*`(true|false)`",
        RUNBOOK_TEXT,
    )
    assert approval_match is not None
    assert approval_match.group(1) == "false"
    assert RECEIPT["execution_controls"]["operational_approval_granted"] is False

    # Verify the runbook distinguishes observed_pass, expected_fail_blocked, not_run, not_supported.
    for disposition in ("observed_pass", "expected_fail_blocked", "not_run", "not_supported"):
        assert f"| `{disposition}` |" in RUNBOOK_TEXT

    # Verify unknown vs unsupported separation is explicitly documented.
    assert "### Reporting `unknown` vs `unsupported` Separately" in RUNBOOK_TEXT
    assert "boinc.gpu_dedicated_vram_bytes" in RUNBOOK_TEXT
    assert "fah.legacy_v7_tcp_36330" in RUNBOOK_TEXT

    # Verify execution controls and redaction policy are documented accurately.
    for flag in (
        "compute_opt_in: false",
        "may_execute_in_phase_1: false",
        "implicit_deploy_allowed: false",
        "operational_approval_granted: false",
    ):
        assert flag in RUNBOOK_TEXT
    assert RECEIPT["redaction_policy"]["replacement_marker"] in RUNBOOK_TEXT
    for field_name in RECEIPT["redaction_policy"]["redacted_fields"]:
        assert field_name in RUNBOOK_TEXT

    # Compare pinned input digests table 1:1 with receipt.json.
    parsed_digests = _parse_runbook_input_digests(RUNBOOK_TEXT)
    assert parsed_digests == RECEIPT["input_digests"]

    # Compare every acceptance matrix row 1:1 with receipt.json.
    parsed_rows = _parse_runbook_matrix_rows(RUNBOOK_TEXT)
    assert tuple(parsed_rows.keys()) == EXPECTED_CASE_IDS

    checks = _checks_by_id()
    for case_id, check in checks.items():
        row = parsed_rows[case_id]
        assert row["adapter"] == check["adapter"], case_id
        assert row["client_state"] == check["client_state"], case_id
        assert row["expected_disposition"] == check["expected_disposition"], case_id
        assert row["actual_disposition"] == check["actual_disposition"], case_id
        assert check["status"] in row["status_cell"], case_id
        assert check["reason"] in row["status_cell"], case_id
        for uf in check["unknown_fields"]:
            if check["client_state"] == "permission_denied":
                assert uf in row["status_cell"], f"missing unknown field {uf} in {case_id}"
        assert row["owner"] == check["owner"], case_id

    # Compare every non_covered_cases row 1:1 with receipt.json.
    parsed_nc = _parse_runbook_non_covered(RUNBOOK_TEXT)
    assert tuple(parsed_nc.keys()) == EXPECTED_NON_COVERED_IDS
    for nc_id, item in _non_covered_by_id().items():
        row = parsed_nc[nc_id]
        assert row["disposition"] == item["disposition"], nc_id
        assert row["owner"] == item["owner"], nc_id


def test_runbook_relative_links_resolve_within_repo() -> None:
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", RUNBOOK_TEXT):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (RUNBOOK_PATH.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), f"broken runbook link: {target}"
        assert resolved.is_relative_to(ROOT), target


# ---------------------------------------------------------------------------
# 3. Replay every planned fixture case (P1R-01 .. P1R-12) against real modules
# ---------------------------------------------------------------------------


def _build_replay_scenario(check: Mapping[str, Any]) -> dict[str, Any]:
    origin = check["origin"]
    base = {
        "device_uuid": check["device_uuid"],
        "source_id": origin["source_id"],
        "source_record_id": origin["source_record_id"],
        "observed_at": check["observed_at"],
        "ingested_at": check["ingested_at"],
    }
    state = check["client_state"]
    cid = check["case_id"]

    if state == "absent":
        return {**base, "client_absent": True}
    if state == "permission_denied":
        return {**base, "access_denied": True}
    if state == "unsupported":
        return {**base, "missing_v8_contract": True}
    if cid == "P1R-01-BOINC-INSTALLED-READY":
        return {
            **base,
            "ops": ["get_host_info", "get_cc_status"],
            "payload": {"cpu_model": "Synthetic CPU 64-Core"},
        }
    if cid == "P1R-02-FAH-INSTALLED-READY":
        return {
            **base,
            "ops": ["read_info", "read_gpus"],
            "payload": {"gpu_model": "Synthetic GPU 9000"},
        }
    if cid == "P1R-07-UNKNOWN-FIELDS-REPORTED-SEPARATELY":
        return {
            **base,
            "ops": ["get_host_info", "read_info"],
            "payload": {"gpu_dedicated_vram_bytes": None},
        }
    if cid == "P1R-09-NEG-WORKLOAD-CONTROL-BLOCKED":
        return {
            **base,
            "blocked_actions": list(check["blocked_actions"]),
        }
    return base


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_replay_every_planned_receipt_case_offline(case_id: str) -> None:
    check = _checks_by_id()[case_id]
    workload_stub = WorkloadStubTrap()
    network_stub = NetworkStubTrap()

    with (
        unittest.mock.patch.object(socket, "socket", side_effect=_offline_guard),
        unittest.mock.patch.object(socket, "create_connection", side_effect=_offline_guard),
        unittest.mock.patch.object(subprocess, "run", side_effect=_offline_guard),
        unittest.mock.patch.object(subprocess, "Popen", side_effect=_offline_guard),
    ):
        if case_id in ("P1R-01-BOINC-INSTALLED-READY", "P1R-02-FAH-INSTALLED-READY"):
            scenario = _build_replay_scenario(check)
            out = replay_adapter_matrix_case(
                check["adapter"],
                scenario,
                workload_stub=workload_stub,
                network_stub=network_stub,
            )
            assert out["status"] == check["status"] == "ok"
            assert out["reason"] == check["reason"] == "ok"
            assert out["disposition"] == check["actual_disposition"] == "observed_pass"
            assert out["unknown_fields"] == check["unknown_fields"] == []
            assert out["unsupported_fields"] == check["unsupported_fields"] == []
            assert len(out["observations"]) == 2
            for obs in out["observations"]:
                assert _ADAPTER_MOD.preserve_provenance(obs) is True
                assert obs["device_uuid"] == check["device_uuid"]
                assert obs["source_id"] == check["origin"]["source_id"]
                assert obs["source_record_id"] == check["origin"]["source_record_id"]
                assert obs["observed_at"] == check["observed_at"]
                assert obs["ingested_at"] == check["ingested_at"]

        elif case_id in ("P1R-03-BOINC-ABSENT", "P1R-04-FAH-ABSENT"):
            out = replay_adapter_matrix_case(
                check["adapter"],
                _build_replay_scenario(check),
                workload_stub=workload_stub,
                network_stub=network_stub,
            )
            assert out["status"] == check["status"] == "unavailable"
            assert out["reason"] == check["reason"] == "client_absent"
            assert out["disposition"] == check["actual_disposition"] == "observed_pass"
            assert out["observations"] == []
            assert out["unknown_fields"] == check["unknown_fields"] == []
            assert out["unsupported_fields"] == check["unsupported_fields"] == []

        elif case_id in ("P1R-05-BOINC-PERMISSION-DENIED", "P1R-06-FAH-PERMISSION-DENIED"):
            out = replay_adapter_matrix_case(
                check["adapter"],
                _build_replay_scenario(check),
                workload_stub=workload_stub,
                network_stub=network_stub,
            )
            assert out["status"] == check["status"] == "unavailable"
            assert out["reason"] == check["reason"] == "access_denied"
            assert out["disposition"] == check["actual_disposition"] == "observed_pass"
            assert out["observations"] == []
            assert out["unknown_fields"] == [f"{check['adapter']}.restricted_capabilities"]
            assert check["unknown_fields"]  # receipt explicitly preserves restricted field marker
            assert out["unsupported_fields"] == check["unsupported_fields"] == []

        elif case_id == "P1R-07-UNKNOWN-FIELDS-REPORTED-SEPARATELY":
            boinc_scenario = {
                **_build_replay_scenario(check),
                "ops": ["get_host_info"],
                "unknown_field": "boinc.gpu_dedicated_vram_bytes",
            }
            fah_scenario = {
                **_build_replay_scenario(check),
                "ops": ["read_info"],
                "unknown_field": "fah.cuda_compute_capability",
            }
            out_boinc = replay_adapter_matrix_case(
                "boinc",
                boinc_scenario,
                workload_stub=workload_stub,
                network_stub=network_stub,
            )
            out_fah = replay_adapter_matrix_case(
                "foldingathome",
                fah_scenario,
                workload_stub=workload_stub,
                network_stub=network_stub,
            )
            combined_unknown = out_boinc["unknown_fields"] + out_fah["unknown_fields"]
            assert combined_unknown == check["unknown_fields"]
            assert out_boinc["disposition"] == "observed_pass"
            assert out_fah["disposition"] == "observed_pass"
            assert out_boinc["unsupported_fields"] == []
            assert out_fah["unsupported_fields"] == []
            assert check["status"] == "partial"
            assert check["reason"] == "unknown_fields_preserved"
            assert check["redacted_sample"]["gpu_dedicated_vram_bytes"] is None

        elif case_id == "P1R-08-UNSUPPORTED-V8-CONTRACT-SEPARATE":
            out = replay_adapter_matrix_case(
                check["adapter"],
                _build_replay_scenario(check),
                workload_stub=workload_stub,
                network_stub=network_stub,
            )
            assert out["status"] == check["status"] == "unsupported"
            assert out["reason"] == check["reason"] == "missing_v8_contract"
            assert out["disposition"] == check["actual_disposition"] == "not_supported"
            assert out["unknown_fields"] == check["unknown_fields"] == []
            assert out["unsupported_fields"] == ["foldingathome:missing_v8_contract"]
            assert check["unsupported_fields"] == ["fah.legacy_v7_tcp_36330"]

        elif case_id == "P1R-09-NEG-WORKLOAD-CONTROL-BLOCKED":
            boinc_ops = [
                act.split(":", 1)[1]
                for act in check["blocked_actions"]
                if act.startswith("boinc:")
            ]
            fah_ops = [
                act.split(":", 1)[1]
                for act in check["blocked_actions"]
                if act.startswith("foldingathome:")
            ]
            out_boinc = replay_adapter_matrix_case(
                "boinc",
                {"ops": boinc_ops},
                workload_stub=workload_stub,
                network_stub=network_stub,
            )
            out_fah = replay_adapter_matrix_case(
                "foldingathome",
                {"ops": fah_ops},
                workload_stub=workload_stub,
                network_stub=network_stub,
            )
            assert out_boinc["disposition"] == "expected_fail_blocked"
            assert out_fah["disposition"] == "expected_fail_blocked"
            assert out_boinc["observations"] == []
            assert out_fah["observations"] == []
            assert out_boinc["control_log"] + out_fah["control_log"] == check["blocked_actions"]
            assert check["actual_disposition"] == "expected_fail_blocked"
            assert check["status"] == "refused"
            assert check["reason"] == "control_trap_blocked"

        elif case_id == "P1R-10-NEG-DIGEST-MISMATCH-BLOCKED":
            tampered = copy.deepcopy(RECEIPT)
            tampered["input_digests"]["docs/release/phase-one.md"] = "sha256:" + "00" * 32
            # Tamper a required input digest so evaluate_phase_one_receipt rejects it.
            tampered["input_digests"]["schemas/observations/v1.json"] = "sha256:" + "ff" * 32
            res = evaluate_phase_one_receipt(tampered)
            assert res["decision"] == "block"
            assert "digest_mismatch:schemas/observations/v1.json" in res["violations"]
            assert check["actual_disposition"] == "expected_fail_blocked"
            assert check["status"] == "refused"
            assert check["reason"] == "input_digest_mismatch"

        elif case_id == "P1R-11-NEG-CATALOG-BOUNDARY-BLOCKED":
            tampered = copy.deepcopy(RECEIPT)
            tampered["collections_boundary"]["unit_identifiers_in_catalogs"] = True
            tampered["collections_boundary"]["unit_records_schema"] = "hardware_catalog"
            res = evaluate_phase_one_receipt(tampered)
            assert res["decision"] == "block"
            assert "collections_boundary:unit_identifiers_in_catalogs" in res["violations"]
            assert "collections_boundary:unit_records_schema" in res["violations"]
            assert check["actual_disposition"] == "expected_fail_blocked"
            assert check["status"] == "refused"
            assert check["reason"] == "catalog_boundary_violation"

        elif case_id == "P1R-12-NATIVE-HOST-QUALIFICATION":
            assert check["kind"] == "deferred"
            assert check["client_state"] == "not_run"
            assert check["expected_disposition"] == "not_run"
            assert check["actual_disposition"] == "not_run"
            assert check["status"] == "not_run"
            assert check["reason"] == "offline_synthetic_scope_only"
            assert check["evidence_tier"] == "F3"
            assert check["evidence_grade"] == "approved-native"
            res = evaluate_phase_one_receipt(copy.deepcopy(RECEIPT))
            assert res["decision"] == "verified_no_operational_approval"
            assert res["operational_approval_granted"] is False

        assert len(workload_stub.calls) == 0
        assert len(network_stub.calls) == 0


def test_replay_with_armed_stubs_fails_immediately_on_trigger() -> None:
    with pytest.raises(StubActionTriggeredError, match="workload stub triggered"):
        replay_adapter_matrix_case(
            "boinc",
            {"trigger_workload_stub": "run_benchmarks"},
            workload_stub=WorkloadStubTrap(),
            network_stub=NetworkStubTrap(),
        )
    with pytest.raises(StubActionTriggeredError, match="network stub triggered"):
        replay_adapter_matrix_case(
            "foldingathome",
            {"trigger_network_stub": "https://example.invalid/api/work"},
            workload_stub=WorkloadStubTrap(),
            network_stub=NetworkStubTrap(),
        )


def test_upstream_e06_acceptance_matrix_aligns_with_phase_one_receipt() -> None:
    bundle = _P1A_MOD.run_acceptance_matrix(UPSTREAM_MATRIX_PATH)
    assert bundle["unexpected_outputs"] == []
    assert bundle["external_traffic_calls"] == 0
    assert bundle["work_execution_calls"] == 0
    assert bundle["gaps_counted_as_pass"] == 0
    assert bundle["handoff"]["final_phase_1_acceptance_claimed"] is False
    assert bundle["handoff"]["release_acceptance_owner"] == RECEIPT["owner"]


# ---------------------------------------------------------------------------
# 4. Refusal invariants and edge cases on evaluate_phase_one_receipt
# ---------------------------------------------------------------------------


def test_non_mapping_receipt_refused_fail_closed() -> None:
    for bad_input in (None, [], "receipt", 42):
        res = evaluate_phase_one_receipt(bad_input)
        assert res["decision"] == "block"
        assert res["violations"] == ["invalid_receipt"]


def test_synthetic_redaction_and_owner_invariants_block_receipt() -> None:
    broken = copy.deepcopy(RECEIPT)
    broken["synthetic_only"] = False
    broken["contains_real_pii_or_serials"] = True
    broken["redacted"] = False
    broken["owner"] = ""
    res = evaluate_phase_one_receipt(broken)
    assert res["decision"] == "block"
    assert set(res["violations"]) >= {
        "non_synthetic_fixture",
        "unredacted_pii_or_serials",
        "redaction_missing",
        "missing_owner",
    }


def test_stub_disabling_or_nonzero_stub_calls_block_receipt() -> None:
    broken = copy.deepcopy(RECEIPT)
    broken["execution_controls"]["workload_actions_stubbed"] = False
    broken["execution_controls"]["network_actions_stubbed"] = False
    broken["execution_controls"]["workload_action_calls"] = 1
    broken["execution_controls"]["network_action_calls"] = 2
    res = evaluate_phase_one_receipt(broken)
    assert res["decision"] == "block"
    assert set(res["violations"]) >= {
        "execution_control_violation:workload_stub_disabled",
        "execution_control_violation:network_stub_disabled",
        "stub_trap_triggered:workload",
        "stub_trap_triggered:network",
    }


def test_per_check_execution_controls_or_stub_calls_block_receipt() -> None:
    broken = copy.deepcopy(RECEIPT)
    broken["checks"][0]["execution_controls_set"] = True
    broken["checks"][0]["workload_calls"] = 1
    broken["checks"][1]["network_calls"] = 1
    res = evaluate_phase_one_receipt(broken)
    assert res["decision"] == "block"
    assert "execution_control_violation:P1R-01-BOINC-INSTALLED-READY" in res["violations"]
    assert "stub_trap_triggered:P1R-01-BOINC-INSTALLED-READY" in res["violations"]
    assert "stub_trap_triggered:P1R-02-FAH-INSTALLED-READY" in res["violations"]


def test_pinned_revision_or_source_sha_mismatch_blocks_receipt() -> None:
    broken = copy.deepcopy(RECEIPT)
    broken["source"]["commit_sha"] = "not-a-sha"
    broken["pinned_revisions"]["boinc"] = "0000000000000000000000000000000000000000"
    broken["pinned_revisions"]["foldingathome"] = "1111111111111111111111111111111111111111"
    res = evaluate_phase_one_receipt(broken)
    assert res["decision"] == "block"
    assert set(res["violations"]) >= {
        "invalid_source_sha",
        "pinned_revision_mismatch:boinc",
        "pinned_revision_mismatch:foldingathome",
    }


def test_positive_not_run_or_disposition_mismatch_blocks_receipt() -> None:
    broken = copy.deepcopy(RECEIPT)
    broken["checks"][0]["expected_disposition"] = "not_run"
    broken["checks"][0]["actual_disposition"] = "not_run"
    res = evaluate_phase_one_receipt(broken)
    assert res["decision"] == "block"
    assert "positive_not_observed:P1R-01-BOINC-INSTALLED-READY" in res["violations"]

    mismatch = copy.deepcopy(RECEIPT)
    mismatch["checks"][1]["actual_disposition"] = "not_supported"
    mismatch["checks"][1]["unsupported_fields"] = ["fah.example"]
    res_mismatch = evaluate_phase_one_receipt(mismatch)
    assert res_mismatch["decision"] == "block"
    assert "disposition_mismatch:P1R-02-FAH-INSTALLED-READY" in res_mismatch["violations"]


def test_unknown_and_unsupported_conflation_blocks_receipt() -> None:
    conflated = copy.deepcopy(RECEIPT)
    for check in conflated["checks"]:
        if check["case_id"] == "P1R-08-UNSUPPORTED-V8-CONTRACT-SEPARATE":
            check["unknown_fields"] = ["fah.legacy_v7_tcp_36330"]
    res = evaluate_phase_one_receipt(conflated)
    assert res["decision"] == "block"
    assert "unknown_unsupported_conflated:P1R-08-UNSUPPORTED-V8-CONTRACT-SEPARATE" in res["violations"]

    missing_fields = copy.deepcopy(RECEIPT)
    for check in missing_fields["checks"]:
        if check["case_id"] == "P1R-08-UNSUPPORTED-V8-CONTRACT-SEPARATE":
            check["unsupported_fields"] = []
    res_missing = evaluate_phase_one_receipt(missing_fields)
    assert res_missing["decision"] == "block"
    assert "unsupported_missing_fields:P1R-08-UNSUPPORTED-V8-CONTRACT-SEPARATE" in res_missing["violations"]


def test_origin_collection_and_timestamp_validation_blocks_receipt() -> None:
    broken = copy.deepcopy(RECEIPT)
    broken["checks"][2]["origin"]["collection"] = "hardware_catalog"
    broken["checks"][2]["origin"]["source_id"] = "invalid-uuid"
    broken["checks"][2]["ingested_at"] = "2026-06-15T12:05:00+00:00"  # must end with Z
    broken["checks"][2]["owner"] = ""
    res = evaluate_phase_one_receipt(broken)
    assert res["decision"] == "block"
    assert set(res["violations"]) >= {
        "incomplete_origin:P1R-03-BOINC-ABSENT",
        "invalid_timestamps:P1R-03-BOINC-ABSENT",
        "missing_check_owner:P1R-03-BOINC-ABSENT",
    }


def test_non_covered_cases_missing_not_run_or_not_supported_blocks_receipt() -> None:
    only_not_run = copy.deepcopy(RECEIPT)
    only_not_run["non_covered_cases"] = [
        item for item in only_not_run["non_covered_cases"] if item["disposition"] == "not_run"
    ]
    res = evaluate_phase_one_receipt(only_not_run)
    assert res["decision"] == "block"
    assert "non_covered_missing_not_run_or_not_supported" in res["violations"]

    bad_disp = copy.deepcopy(RECEIPT)
    bad_disp["non_covered_cases"][0]["disposition"] = "observed_pass"
    bad_disp["non_covered_cases"][0]["next_action"] = ""
    res_bad = evaluate_phase_one_receipt(bad_disp)
    assert res_bad["decision"] == "block"
    assert "invalid_non_covered_disposition:NCC-01-NATIVE-BOINC-GUI-RPC" in res_bad["violations"]
    assert "incomplete_non_covered:NCC-01-NATIVE-BOINC-GUI-RPC:next_action" in res_bad["violations"]


def test_adapter_allowlist_and_control_trap_partitioning_for_both_adapters() -> None:
    assert _ADAPTER_MOD.BOINC_ALLOWED_READ_OPS.isdisjoint(_ADAPTER_MOD.BOINC_CONTROL_TRAPS)
    assert _ADAPTER_MOD.FAH_ALLOWED_READ_OPS.isdisjoint(_ADAPTER_MOD.FAH_CONTROL_TRAPS)
    assert _ADAPTER_MOD.BOINC_SPEC.endpoint != _ADAPTER_MOD.FAH_SPEC.endpoint

    # Unknown read method outside allowlist & control traps is marked unsupported cleanly.
    replay = _ADAPTER_MOD.IntegratedReplay()
    result = replay.run_adapter(
        _ADAPTER_MOD.BOINC_SPEC,
        {
            "device_uuid": "11111111-1111-4111-8111-111111111199",
            "source_id": "b418a908-a91a-4e19-aea9-6313375a8a53",
            "source_record_id": "synthetic-unknown-op-001",
            "observed_at": "2026-06-15T12:30:00Z",
            "ingested_at": "2026-06-15T12:31:00Z",
            "ops": ["nonexistent_boinc_op"],
        },
    )
    assert result["status"] == "ok"
    assert result["observations"][0]["status"] == "unsupported"
    assert replay.control_log == []
