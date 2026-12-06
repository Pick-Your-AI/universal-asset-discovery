"""Contract tests for the Folding@home v8.5 upstream review (`UAD-E05-WP01-T01` / `#380`).

Pure standard-library pytest. The fixture under ``tests/fixtures/planning/e05/upstream.json``
is the versioned contract: the documented read-only WebSocket snapshot surface, the
deny-by-default write command set, the Origin-header rejection rule, and the
unselected legacy v7 transport. Every assertion below pins one boundary of that
contract so an accidental drift in the fixture or the planning document fails here.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e05" / "upstream.json"
PLANNING_DOC_PATH = ROOT / "docs" / "planning" / "e05" / "upstream.md"

PINNED_BASTET = "7c4363ae7981ece320047e26200fc244442a91bf"
PINNED_CBANG = "8c9468c1ed451bfc6d55499879646ac34090a711"
DENIED_COMMAND_SET = {"state", "config", "link", "dump", "reset", "viz", "log"}
SHA_RE = re.compile(r"^[0-9a-f]{40}$")


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _info_fields(fixture: dict[str, Any]) -> set[str]:
    for surface in fixture["allowlisted_read_surfaces"]:
        if surface["surface"] == "info":
            return set(surface["fields"])
    return set()


def test_pinned_revisions_match_e05_plan() -> None:
    fixture = _load_fixture()
    pins = fixture["pinned_revisions"]
    assert pins["fah_client_bastet"] == PINNED_BASTET
    assert pins["cbang"] == PINNED_CBANG
    for component, sha in pins.items():
        assert SHA_RE.fullmatch(sha), f"{component} pin is not a 40-hex SHA: {sha}"
    doc = PLANNING_DOC_PATH.read_text(encoding="utf-8")
    assert PINNED_BASTET in doc
    assert PINNED_CBANG in doc


def test_read_surfaces_are_allowlisted_passive_reads_only() -> None:
    fixture = _load_fixture()
    surfaces = fixture["allowlisted_read_surfaces"]
    assert surfaces, "allowlisted read surfaces must not be empty"
    seen: set[str] = set()
    for surface in surfaces:
        assert surface["policy"] == "ALLOW_PASSIVE_READ", surface["surface"]
        assert surface["surface"] not in seen, f"duplicate surface {surface['surface']}"
        seen.add(surface["surface"])
    expected = {"initial_websocket_snapshot", "info", "gpus", "groups", "config", "units"}
    assert seen == expected, f"allowlist drift: {seen ^ expected}"
    transport = fixture["documented_transport"]
    assert transport["protocol"] == "websocket"
    assert transport["endpoint"] == "ws://127.0.0.1:7396/api/websocket"
    assert transport["mode"] == "read_initial_state_snapshot_then_close"


def test_state_snapshot_fields_are_subset_of_allowlisted_info_fields() -> None:
    fixture = _load_fixture()
    allowed = _info_fields(fixture)
    assert allowed == {"version", "os", "os_version", "cpu", "cpu_brand", "cpus", "gpus"}
    snapshot_info = fixture["synthetic_state_snapshot"]["info"]
    assert set(snapshot_info) <= allowed, f"unallowlisted snapshot fields: {set(snapshot_info) - allowed}"
    # The synthetic GPU object is deliberately empty: unknown acceleration must stay unknown.
    assert snapshot_info["gpus"] == {"gpu": {}}


def test_forbidden_write_commands_are_denied_by_default() -> None:
    fixture = _load_fixture()
    denied = fixture["denied_commands"]
    commands = {entry["cmd"] for entry in denied}
    assert commands == DENIED_COMMAND_SET, f"denied set drift: {commands ^ DENIED_COMMAND_SET}"
    for entry in denied:
        assert entry["policy"] == "DENY_BY_DEFAULT", entry["cmd"]
        assert entry["reason"], entry["cmd"]
    # `config` legitimately appears on the allowlist as a read branch and here as a
    # write command: the read side is ALLOW_PASSIVE_READ, the write side DENY_BY_DEFAULT.
    # The allowlist itself must never carry a write policy.
    for surface in fixture["allowlisted_read_surfaces"]:
        assert surface["policy"] == "ALLOW_PASSIVE_READ"


def test_origin_rejection_fails_closed_on_403() -> None:
    fixture = _load_fixture()
    guard = fixture["documented_transport"]["origin_guard"]
    assert guard["upgrade_rejection_http"] == 403
    assert guard["fail_closed"] is True
    assert guard["upgrade_rejection_outcome"] == "PERMISSION_DENIED"
    assert guard["config_edit_bypass_forbidden"] is True
    origin_case = next(
        case for case in fixture["failure_cases"] if case["case_id"] == "bastet_origin_rejected"
    )
    assert "PERMISSION_DENIED" in origin_case["expected_behavior"]
    assert "never modify config.xml" in origin_case["expected_behavior"]
    doc = PLANNING_DOC_PATH.read_text(encoding="utf-8")
    assert "ORIGIN_REJECTED" in doc
    assert "allowed-origin-exprs" in doc


def test_legacy_v7_is_unverified_and_unselected() -> None:
    fixture = _load_fixture()
    transport = fixture["documented_transport"]
    assert transport["legacy_v7_compatibility"] == "unverified"
    assert transport["unselected_transports"] == ["legacy_v7_tcp_36330"]
    offline_case = next(
        case for case in fixture["failure_cases"]
        if case["case_id"] == "bastet_offline_no_legacy_fallback"
    )
    assert "do not probe legacy port 36330" in offline_case["expected_behavior"]
    doc = PLANNING_DOC_PATH.read_text(encoding="utf-8")
    assert "UNSUPPORTED_TRANSPORT" in doc
    assert "unverified" in doc


def test_failure_cases_cover_offline_origin_and_gpu_unknown() -> None:
    fixture = _load_fixture()
    case_ids = {case["case_id"] for case in fixture["failure_cases"]}
    assert case_ids == {
        "bastet_offline_no_legacy_fallback",
        "bastet_origin_rejected",
        "bastet_gpu_unknown",
    }
    gpu_case = next(case for case in fixture["failure_cases"] if case["case_id"] == "bastet_gpu_unknown")
    assert "never infer CUDA/OpenCL/HIP" in gpu_case["expected_behavior"]
