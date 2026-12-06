"""Offline contract tests for the BOINC GUI RPC upstream review (UAD-E04-WP01-T01 / #348).

These tests verify the deny-by-default RPC mapping and the candidate field trace
recorded in ``docs/planning/e04/upstream.md`` against the synthetic fixture
``tests/fixtures/planning/e04/upstream.json``. They use only the Python standard
library (``json`` + ``pathlib``) so they run under pytest on a clean 3.12 tree.
"""

from __future__ import annotations

import json
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "planning" / "e04" / "upstream.json"

PINNED_REVISION = "2feb97963f86a2e483d399adbf627696b8b05b82"

# Ground-truth allow/deny sets from the BOINC GUI RPC wiki and the source
# dispatcher (client/gui_rpc_server_ops.cpp) at the pinned revision, as recorded
# in docs/planning/e04/upstream.md. Every RPC is denied unless listed here.
ALLOWED_PASSIVE_READ_RPCS = frozenset(
    {
        "get_host_info",
        "get_cc_status",
        "get_simple_gui_info",
        "get_project_status",
        "get_disk_usage",
        "get_state",
        "get_results",
        "get_file_transfers",
    }
)
DENIED_BY_DEFAULT_RPCS = frozenset(
    {
        "get_messages",
        "project_attach",
        "project_attach_poll",
        "project_op",
        "run_benchmarks",
        "set_run_mode",
        "set_gpu_mode",
        "set_network_mode",
        "set_host_info",
        "set_global_prefs_override",
        "read_cc_config",
        "result_op",
        "file_transfer_op",
        "acct_mgr_rpc",
        "quit",
    }
)

HOST_INFO_MINIMUM_TRACED_FIELDS = {
    "os_name",
    "os_version",
    "p_vendor",
    "p_model",
    "p_ncpus",
    "p_fpops",
    "m_nbytes",
    "coprocs",
}
CC_STATUS_MINIMUM_TRACED_FIELDS = {
    "task_mode",
    "gpu_mode",
    "network_mode",
    "task_suspend_reason",
}
FAILURE_CASE_IDS = {
    "boinc_daemon_offline",
    "boinc_auth_denied",
    "boinc_truncated_reply",
}


def _load_fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def test_fixture_pins_the_reviewed_revision_and_protocol() -> None:
    fixture = _load_fixture()
    assert fixture["source"] == "boinc"
    assert fixture["repository"] == "https://github.com/BOINC/boinc"
    assert fixture["pinned_revision"] == PINNED_REVISION
    protocol = fixture["protocol"]
    assert protocol["transport"] == "tcp"
    assert protocol["default_host"] == "127.0.0.1"
    assert protocol["default_port"] == 31416
    assert protocol["frame_delimiter_hex"] == "0x03"


def test_passive_read_allowlist_matches_contract() -> None:
    fixture = _load_fixture()
    allowed = {entry["rpc"] for entry in fixture["allowlisted_rpcs"]}
    assert allowed == ALLOWED_PASSIVE_READ_RPCS
    for entry in fixture["allowlisted_rpcs"]:
        assert entry["policy"] == "ALLOW_PASSIVE_READ", entry
        assert entry["target_collection"] == "user_data", entry
        assert entry["traced_fields"], entry


def test_host_info_field_trace_is_synthetic_and_grounded() -> None:
    fixture = _load_fixture()
    entry = next(e for e in fixture["allowlisted_rpcs"] if e["rpc"] == "get_host_info")
    assert HOST_INFO_MINIMUM_TRACED_FIELDS <= set(entry["traced_fields"])
    assert entry["synthetic_request"].endswith("\x03")
    assert entry["synthetic_reply_excerpt"].endswith("\x03")
    for field in ("os_name", "os_version", "p_ncpus", "p_vendor", "p_model", "p_fpops", "m_nbytes"):
        assert f"<{field}>" in entry["synthetic_reply_excerpt"], field


def test_cc_status_field_trace_is_synthetic_and_grounded() -> None:
    fixture = _load_fixture()
    entry = next(e for e in fixture["allowlisted_rpcs"] if e["rpc"] == "get_cc_status")
    assert CC_STATUS_MINIMUM_TRACED_FIELDS <= set(entry["traced_fields"])
    assert entry["synthetic_request"].endswith("\x03")
    assert entry["synthetic_reply_excerpt"].endswith("\x03")
    for field in ("task_mode", "gpu_mode", "network_mode", "task_suspend_reason"):
        assert f"<{field}>" in entry["synthetic_reply_excerpt"], field


def test_forbidden_writes_are_denied_by_default() -> None:
    fixture = _load_fixture()
    denied = {entry["rpc"] for entry in fixture["denied_by_default_rpcs"]}
    assert denied == DENIED_BY_DEFAULT_RPCS
    for entry in fixture["denied_by_default_rpcs"]:
        assert entry["policy"] == "DENY_BY_DEFAULT", entry
        assert entry["expected_outcome"] == "REJECTED_BEFORE_WIRE", entry
        assert entry["reason"], entry


def test_deny_by_default_rejects_synthetic_write_traffic_pre_wire() -> None:
    fixture = _load_fixture()
    for entry in fixture["denied_by_default_rpcs"]:
        request = entry["synthetic_blocked_request"]
        assert entry["rpc"] in request, entry
        assert request.endswith("\x03"), entry


def test_failure_cases_document_offline_auth_denied_and_malformed_frames() -> None:
    fixture = _load_fixture()
    case_ids = {case["case_id"] for case in fixture["failure_cases"]}
    assert FAILURE_CASE_IDS <= case_ids
    for case in fixture["failure_cases"]:
        assert case["condition"], case
        assert case["expected_behavior"], case
