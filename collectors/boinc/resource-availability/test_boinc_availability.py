"""Offline tests for the BOINC resource availability contract (#366)."""

from __future__ import annotations

from dataclasses import fields
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from boinc_availability import (  # noqa: E402
    FORBIDDEN_RPCS,
    PRIVACY_GATED_FIELDS,
    RUN_MODE_LABELS,
    ResourceAvailability,
    collect_availability,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "planning" / "e04" / "availability.json"


def _load_fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def test_fixture_metadata_matches_contract() -> None:
    fixture = _load_fixture()
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["source"] == "boinc"
    assert fixture["rpc"] == "get_cc_status"
    assert RUN_MODE_LABELS == fixture["run_mode_labels"]
    assert FORBIDDEN_RPCS == set(fixture["forbidden_rpcs"])
    assert PRIVACY_GATED_FIELDS == set(fixture["privacy_gated_fields"])


def test_each_fixture_case() -> None:
    fixture = _load_fixture()
    now = fixture["now"]
    for case in fixture["cases"]:
        result = collect_availability(case["host_info"], now=now)
        expected = case["expected"]

        assert result.task_mode == expected["task_mode"], case["case_id"]
        assert result.gpu_mode == expected["gpu_mode"], case["case_id"]
        assert result.network_mode == expected["network_mode"], case["case_id"]
        assert result.suspend_state == expected["suspend_state"], case["case_id"]
        assert result.suspend_reason == expected["suspend_reason"], case["case_id"]
        assert result.disk_available_bytes == expected["disk_available_bytes"], case["case_id"]
        assert result.disk_total_bytes == expected["disk_total_bytes"], case["case_id"]
        assert result.transition_requested is expected["transition_requested"], case["case_id"]


def test_observed_time_and_unknown_reasons() -> None:
    now = 1735689600.0
    result = collect_availability(
        "<host_info><cc_status><task_mode>2</task_mode><gpu_mode>2</gpu_mode>"
        "<network_mode>2</network_mode><task_suspend_reason>0</task_suspend_reason></cc_status></host_info>",
        now=now,
    )
    assert result.observed_at == now
    assert "d_total" in result.unknown_fields
    assert "d_free" in result.unknown_fields


def test_omits_project_and_task_details() -> None:
    result_fields = {f.name for f in fields(ResourceAvailability)}
    assert result_fields.isdisjoint({"projects", "tasks", "project_name", "task_name", "workunit"})


def test_no_transition_requests() -> None:
    result = collect_availability(
        "<host_info><cc_status><task_mode>2</task_mode><gpu_mode>2</gpu_mode>"
        "<network_mode>2</network_mode><task_suspend_reason>0</task_suspend_reason></cc_status></host_info>",
        now=0.0,
    )
    assert result.transition_requested is False
    assert result.unverified is True


def test_no_privacy_gated_identifier_leaks() -> None:
    result_fields = {f.name for f in fields(ResourceAvailability)}
    assert result_fields.isdisjoint(PRIVACY_GATED_FIELDS)


def test_never_mutates_preferences() -> None:
    assert "set_run_mode" in FORBIDDEN_RPCS
    assert "set_gpu_mode" in FORBIDDEN_RPCS
    assert "set_network_mode" in FORBIDDEN_RPCS


def test_missing_host_info_raises() -> None:
    try:
        collect_availability("<boinc_gui_rpc_reply></boinc_gui_rpc_reply>")
    except ValueError:
        pass
    else:
        raise AssertionError("missing <host_info> must raise ValueError")
