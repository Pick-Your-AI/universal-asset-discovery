"""Offline tests for the Folding@home v8.5 Bastet client architecture contract (#384)."""

from __future__ import annotations

import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from client import (  # noqa: E402
    ALLOWED_READ_BRANCHES,
    FORBIDDEN_COMMANDS,
    FORBIDDEN_STATE_ACTIONS,
    LICENSE_BOUNDARY,
    BoundaryError,
    DiscoveryState,
    Policy,
    assert_passive_frame,
    assess_client,
    classify_cmd,
    is_forbidden_state_action,
    validate_state_snapshot,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "planning" / "e05" / "client.json"


def _load_fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def test_fixture_metadata_matches_contract() -> None:
    fixture = _load_fixture()
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["source"] == "foldingathome"
    assert fixture["client_family"] == "bastet-v8.5"
    assert fixture["endpoint"] == "ws://127.0.0.1:7396/api/websocket"
    assert fixture["legacy_v7_port"] == 36330
    assert FORBIDDEN_COMMANDS == set(fixture["forbidden_commands"])
    assert FORBIDDEN_STATE_ACTIONS == set(fixture["forbidden_state_actions"])
    assert ALLOWED_READ_BRANCHES == set(fixture["allowed_read_branches"])
    assert LICENSE_BOUNDARY == fixture["license_boundary"]


def test_each_fixture_case_reaches_expected_state_with_zero_side_effects() -> None:
    fixture = _load_fixture()
    for case in fixture["cases"]:
        decision = assess_client(case["evidence"])
        assert decision.state.value == case["expected_state"], case["case_id"]
        assert decision.side_effects == (), case["case_id"]
        assert decision.reason, case["case_id"]


def test_pause_finish_fold_are_forbidden() -> None:
    for cmd in ("state", "config", "link", "dump", "reset", "viz", "log"):
        assert classify_cmd(cmd) is Policy.DENY_BY_DEFAULT, cmd
    for action in ("fold", "pause", "finish"):
        assert is_forbidden_state_action(action), action
    # Any unlisted command is also denied by default.
    assert classify_cmd("undocumented") is Policy.DENY_BY_DEFAULT


def test_passive_frame_rejects_command_frames() -> None:
    for frame in ({"cmd": "state"}, {"cmd": "config"}, {"cmd": "link"}):
        try:
            assert_passive_frame(frame)
        except BoundaryError:
            pass
        else:
            raise AssertionError(f"frame {frame!r} must be rejected")


def test_validate_state_snapshot_fails_closed_on_malformed_input() -> None:
    fixture = _load_fixture()
    for case in fixture["malformed_snapshots"]:
        try:
            validate_state_snapshot(case["snapshot"])
        except BoundaryError:
            pass
        else:
            raise AssertionError(f"{case['case_id']} must fail closed")


def test_validate_state_snapshot_accepts_synthetic_snapshot() -> None:
    fixture = _load_fixture()
    result = validate_state_snapshot(fixture["synthetic_state_snapshot"])
    assert result["info"]["version"] == "8.5.7"
    assert result["info"]["cpus"] == 16


def test_license_boundary_is_api_reference_only() -> None:
    assert LICENSE_BOUNDARY["bastet"] == "GPL-3.0-only"
    assert LICENSE_BOUNDARY["cbang"] == "LGPL-2.1-only"
    assert LICENSE_BOUNDARY["usage_mode"] == "api_reference_only"
    assert LICENSE_BOUNDARY["link_or_vendor"] is False
