"""Failure and boundary contract replay suite for UAD-E00-WP06-T02-ST01 (#198).

Replays every negative and boundary workflow case in
``tests/fixtures/planning/e00/workflows.json`` against the parent workflow
replay engine in ``docs/planning/e00/test_e00_workflows.py`` and the contract
in ``docs/planning/e00/workflows.md``.

Verifies:
- Separate recording of fixture input/preconditions, expected outcomes,
  failure state, and observed outcomes.
- Explicit synthetic/offline posture (``synthetic_only=True``,
  ``live_pass=False``) and unsupported platform/permission identification.
- Duplicate event idempotency (identical and differing-payload retries, plus
  retry isolation after refused/manual outcomes).
- Invalid transition and stale-state refusals without state mutation.
- Already-closed terminal ``status::done`` refusal across all transitions.
- Owner-only permission gates, automation self-write refusal, missing evidence
  refusal, and manual fallback without silent status mutation.

Python 3.12+ stdlib + pytest only, 100% offline, synthetic data only.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

PARENT_MODULE_PATH = ROOT / "docs" / "planning" / "e00" / "test_e00_workflows.py"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e00" / "workflows.json"
WORKFLOWS_DOC_PATH = ROOT / "docs" / "planning" / "e00" / "workflows.md"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

MODULE_KEY = "uad_e00_wp06_t02_st01_workflows"


def _load_workflows_module(module_key: str, module_path: Path) -> Any:
    """Load target module using a unique sys.modules key before exec_module."""
    assert module_key.startswith("uad_e00_wp06_t02_st01_")
    if module_key in sys.modules:
        return sys.modules[module_key]
    spec = importlib.util.spec_from_file_location(module_key, module_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load workflow module: {module_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


WORKFLOWS_MOD = _load_workflows_module(MODULE_KEY, PARENT_MODULE_PATH)

NEGATIVE_AND_BOUNDARY_CASE_IDS = (
    "wf-03-terminal-done-then-already-closed",
    "wf-04-owner-only-decisions",
    "wf-05-duplicate-event",
    "wf-06-invalid-transition",
    "wf-07-automation-self-write",
    "wf-08-manual-fallback",
    "wf-09-evidence-missing",
    "wf-12-already-closed-precondition",
    "wf-13-stale-state-transition",
    "wf-14-terminal-non-owner-refused",
    "wf-15-duplicate-event-different-payload-ignored",
)

EXPECTED_FAILURE_AND_BOUNDARY_OUTCOMES = frozenset(
    {
        "duplicate_ignored",
        "invalid_transition",
        "already_closed",
        "stale_state",
        "actor_not_allowed",
        "evidence_missing",
        "automation_self_write",
        "manual_fallback",
    }
)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _case_by_id(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    for case in fixture["cases"]:
        if case["case_id"] == case_id:
            return case
    raise AssertionError(f"Missing case_id: {case_id}")


def _build_replay_record(
    fixture: dict[str, Any], case: dict[str, Any]
) -> dict[str, Any]:
    """Replay one case and separate input, expected, failure_state, and observed."""
    case_copy = copy.deepcopy(case)
    state, outcomes = WORKFLOWS_MOD._replay(case_copy)
    return {
        "case_id": case["case_id"],
        "kind": case["kind"],
        "synthetic_only": bool(fixture["synthetic_only"]),
        "live_pass": bool(fixture["live_operations"]),
        "input": {
            "preconditions": copy.deepcopy(case["preconditions"]),
            "initial_status": case["initial_status"],
            "events": copy.deepcopy(case["events"]),
        },
        "expected": copy.deepcopy(case["expected"]),
        "failure_state": copy.deepcopy(case["failure_state"]),
        "observed": {
            "fixture_observed": copy.deepcopy(case["observed"]),
            "replayed_outcomes": outcomes,
            "replayed_final_status": state.status,
            "replayed_applied_event_ids": sorted(state.applied_ids),
            "replayed_manual_tasks": list(state.manual_tasks),
        },
    }


def test_module_loaded_under_unique_sys_modules_key() -> None:
    assert MODULE_KEY in sys.modules
    assert sys.modules[MODULE_KEY] is WORKFLOWS_MOD
    for attr in (
        "STATUSES",
        "TERMINAL",
        "ACTORS",
        "TRANSITION_MATRIX",
        "WorkflowEvent",
        "WorkflowState",
        "apply_event",
        "_replay",
    ):
        assert hasattr(WORKFLOWS_MOD, attr), f"missing attribute {attr}"


def test_fixture_synthetic_boundaries_and_non_live_pass() -> None:
    fixture = _load_fixture()
    synthetic_only = fixture["synthetic_only"]
    live_pass = fixture["live_operations"]

    assert fixture["schema_version"] == "1.0.0"
    assert fixture["fixture_id"] == "workflows.v1"
    assert "#198" in fixture["issue_refs"]
    assert "#161" in fixture["issue_refs"]
    assert "#160" in fixture["issue_refs"]
    assert synthetic_only is True
    assert live_pass is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["collection_boundary"] == "project_metadata_only"

    unsupported = fixture["unsupported_platforms_and_permissions"]
    assert unsupported == {
        "project_v2_automation_unsupported": "manual_fallback",
        "non_owner_intake_or_terminal_decision": "actor_not_allowed",
        "live_github_api_mutations": "out_of_scope_offline_replay_only",
    }

    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for marker in (
        "BEGIN PRIVATE KEY",
        "ghp_",
        "github_pat_",
        "AKIA",
        "AIza",
        "xoxb-",
        "sk_live_",
        "password",
        "client_secret",
        "token:",
    ):
        assert marker not in raw, f"secret-like marker present: {marker}"
    assert not re.search(
        r"\b[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}\b", raw, re.IGNORECASE
    )


def test_all_negative_and_boundary_cases_present_with_separate_records() -> None:
    fixture = _load_fixture()
    neg_or_boundary = [
        case for case in fixture["cases"] if case["kind"] in {"negative", "boundary"}
    ]
    actual_ids = tuple(case["case_id"] for case in neg_or_boundary)
    assert actual_ids == NEGATIVE_AND_BOUNDARY_CASE_IDS

    seen_refused: set[str] = set()
    for case in neg_or_boundary:
        cid = case["case_id"]
        assert case["expected"] is not case["observed"], cid
        assert isinstance(case["preconditions"], dict), cid
        assert isinstance(case["events"], list) and case["events"], cid
        assert isinstance(case["failure_state"], dict), cid
        assert case["observed"]["status"] != "observed_pass", cid
        seen_refused.update(case["failure_state"]["refused_outcomes"])

    assert seen_refused == EXPECTED_FAILURE_AND_BOUNDARY_OUTCOMES


@pytest.mark.parametrize("case_id", NEGATIVE_AND_BOUNDARY_CASE_IDS)
def test_negative_and_boundary_case_replay(case_id: str) -> None:
    fixture = _load_fixture()
    unsupported = fixture["unsupported_platforms_and_permissions"]
    case = _case_by_id(fixture, case_id)
    record = _build_replay_record(fixture, case)

    assert record["synthetic_only"] is True
    assert record["live_pass"] is False
    assert record["input"]["preconditions"]["initial_status"] == record["input"]["initial_status"]
    assert record["input"]["preconditions"].get("note")

    expected = record["expected"]
    failure_state = record["failure_state"]
    obs_wrapper = record["observed"]
    fixture_observed = obs_wrapper["fixture_observed"]

    assert obs_wrapper["replayed_outcomes"] == expected["outcomes"] == fixture_observed["outcomes"]
    assert (
        obs_wrapper["replayed_final_status"]
        == expected["final_status"]
        == fixture_observed["final_status"]
        == failure_state["status_preserved"]
    )
    assert obs_wrapper["replayed_applied_event_ids"] == sorted(
        fixture_observed["applied_event_ids"]
    )
    assert len(obs_wrapper["replayed_manual_tasks"]) == fixture_observed["manual_task_count"]

    if "manual_task_count" in expected:
        assert len(obs_wrapper["replayed_manual_tasks"]) == expected["manual_task_count"]
    if "manual_tasks" in failure_state:
        assert [
            task["owner_task"] for task in obs_wrapper["replayed_manual_tasks"]
        ] == failure_state["manual_tasks"]

    for refused_outcome in failure_state["refused_outcomes"]:
        assert refused_outcome in obs_wrapper["replayed_outcomes"]
        assert refused_outcome != "applied"

    expected_obs_status = (
        "expected_boundary_observed"
        if record["kind"] == "boundary"
        else "expected_failure_observed"
    )
    assert fixture_observed["status"] == expected_obs_status
    assert fixture_observed["status"] != "observed_pass"

    if "unsupported_platform_or_permission" in fixture_observed:
        key = fixture_observed["unsupported_platform_or_permission"]
        assert key in unsupported
        assert unsupported[key] in obs_wrapper["replayed_outcomes"]


def test_duplicate_event_boundary_idempotency_and_payload_drift() -> None:
    fixture = _load_fixture()
    for cid in ("wf-05-duplicate-event", "wf-15-duplicate-event-different-payload-ignored"):
        case = _case_by_id(fixture, cid)
        state, outcomes = WORKFLOWS_MOD._replay(copy.deepcopy(case))
        assert outcomes == ["applied", "duplicate_ignored"], cid
        assert state.status == "status::ready", cid
        assert state.applied_ids == {"ev-7" if cid == "wf-05-duplicate-event" else "ev-17"}, cid

    # A refused or manual_fallback event must never enter applied_ids.
    state = WORKFLOWS_MOD.WorkflowState(status="status::ready")
    manual_ev = WORKFLOWS_MOD.WorkflowEvent(
        event_id="ev-manual-retry",
        from_status="status::ready",
        to_status="status::in_progress",
        actor="automation",
        emitted_by="owner",
        evidence=("work_assignment",),
        automation_supported=False,
    )
    assert WORKFLOWS_MOD.apply_event(state, manual_ev) == "manual_fallback"
    assert state.status == "status::ready"
    assert "ev-manual-retry" not in state.applied_ids
    assert len(state.manual_tasks) == 1

    supported_ev = WORKFLOWS_MOD.WorkflowEvent(
        event_id="ev-manual-retry",
        from_status="status::ready",
        to_status="status::in_progress",
        actor="automation",
        emitted_by="owner",
        evidence=("work_assignment",),
        automation_supported=True,
    )
    assert WORKFLOWS_MOD.apply_event(state, supported_ev) == "applied"
    assert state.status == "status::in_progress"
    assert WORKFLOWS_MOD.apply_event(state, supported_ev) == "duplicate_ignored"


def test_invalid_transition_and_stale_state_refusal_boundaries() -> None:
    fixture = _load_fixture()

    invalid_case = _case_by_id(fixture, "wf-06-invalid-transition")
    s_inv, o_inv = WORKFLOWS_MOD._replay(copy.deepcopy(invalid_case))
    assert o_inv == ["invalid_transition"]
    assert s_inv.status == "status::blocked"
    assert s_inv.applied_ids == set()

    stale_case = _case_by_id(fixture, "wf-13-stale-state-transition")
    s_stale, o_stale = WORKFLOWS_MOD._replay(copy.deepcopy(stale_case))
    assert o_stale == ["stale_state"]
    assert s_stale.status == "status::todo"
    assert s_stale.applied_ids == set()

    # Precedence check: pair absent from TRANSITION_MATRIX is invalid_transition
    # even when from_status also mismatches state.status.
    probe_state = WORKFLOWS_MOD.WorkflowState(status="status::todo")
    probe_ev = WORKFLOWS_MOD.WorkflowEvent(
        event_id="ev-invalid-over-stale",
        from_status="status::blocked",
        to_status="status::done",
        actor="owner",
        emitted_by="owner",
        evidence=("verification_record",),
        automation_supported=True,
    )
    assert WORKFLOWS_MOD.apply_event(probe_state, probe_ev) == "invalid_transition"
    assert probe_state.status == "status::todo"
    assert probe_state.applied_ids == set()


def test_already_closed_terminal_boundary() -> None:
    fixture = _load_fixture()

    c_seq = _case_by_id(fixture, "wf-03-terminal-done-then-already-closed")
    s_seq, o_seq = WORKFLOWS_MOD._replay(copy.deepcopy(c_seq))
    assert o_seq == ["applied", "already_closed"]
    assert s_seq.status == "status::done"
    assert s_seq.applied_ids == {"ev-4"}

    c_pre = _case_by_id(fixture, "wf-12-already-closed-precondition")
    s_pre, o_pre = WORKFLOWS_MOD._replay(copy.deepcopy(c_pre))
    assert o_pre == ["already_closed"]
    assert s_pre.status == "status::done"
    assert s_pre.applied_ids == set()

    for target in WORKFLOWS_MOD.STATUSES:
        for actor in WORKFLOWS_MOD.ACTORS:
            closed = WORKFLOWS_MOD.WorkflowState(status=WORKFLOWS_MOD.TERMINAL)
            ev = WORKFLOWS_MOD.WorkflowEvent(
                event_id=f"ev-closed-boundary-{actor}-{target}",
                from_status=WORKFLOWS_MOD.TERMINAL,
                to_status=target,
                actor=actor,
                emitted_by="owner",
                evidence=("owner_approval", "verification_record"),
                automation_supported=True,
            )
            assert WORKFLOWS_MOD.apply_event(closed, ev) == "already_closed"
            assert closed.status == WORKFLOWS_MOD.TERMINAL
            assert closed.applied_ids == set()


def test_unsupported_platforms_permissions_and_non_mutation() -> None:
    fixture = _load_fixture()
    unsupported = fixture["unsupported_platforms_and_permissions"]

    for cid, expected_outcome, expected_status, unsupported_key in (
        ("wf-04-owner-only-decisions", "actor_not_allowed", "status::todo", "non_owner_intake_or_terminal_decision"),
        ("wf-14-terminal-non-owner-refused", "actor_not_allowed", "status::in_progress", "non_owner_intake_or_terminal_decision"),
        ("wf-07-automation-self-write", "automation_self_write", "status::ready", None),
        ("wf-08-manual-fallback", "manual_fallback", "status::ready", "project_v2_automation_unsupported"),
        ("wf-09-evidence-missing", "evidence_missing", "status::todo", None),
    ):
        case = _case_by_id(fixture, cid)
        state, outcomes = WORKFLOWS_MOD._replay(copy.deepcopy(case))
        assert outcomes == [expected_outcome], cid
        assert state.status == expected_status, cid
        assert state.applied_ids == set(), cid
        if unsupported_key is not None:
            assert case["observed"]["unsupported_platform_or_permission"] == unsupported_key, cid
            assert unsupported[unsupported_key] == expected_outcome, cid


def test_replay_determinism_and_doc_contract_alignment() -> None:
    fixture = _load_fixture()
    first_records = [
        _build_replay_record(fixture, _case_by_id(fixture, cid))
        for cid in NEGATIVE_AND_BOUNDARY_CASE_IDS
    ]
    second_records = [
        _build_replay_record(fixture, _case_by_id(fixture, cid))
        for cid in NEGATIVE_AND_BOUNDARY_CASE_IDS
    ]
    assert first_records == second_records

    wf_doc = WORKFLOWS_DOC_PATH.read_text(encoding="utf-8")
    tc_doc = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8")
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in wf_doc
        assert schema_name in tc_doc
    for outcome in EXPECTED_FAILURE_AND_BOUNDARY_OUTCOMES:
        assert outcome in wf_doc, f"missing outcome in workflows.md: {outcome}"
