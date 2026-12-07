"""Synthetic acceptance evidence contract suite for UAD-E00-WP06-T02 (#161, ST01 #198).

Validates tests/fixtures/planning/e00/workflows.json against the parent T01
workflow replay engine in docs/planning/e00/test_e00_workflows.py and the
contract in docs/planning/e00/workflows.md:
- Separate recording of fixture inputs/preconditions, expected outputs,
  failure states, and observed outcomes.
- Duplicate events ignored idempotently (including differing payload retries),
  while refused/manual events do not poison applied_ids.
- Invalid transitions and stale-state transitions refused without state drift.
- Already-closed issues (status::done) refuse every outgoing transition.
- Owner-only intake/terminal gates, automation self-write refusal, human-emitted
  automation application, and manual fallback with unsupported platform/permission
  identification.
- Complete coverage of TRANSITION_MATRIX pairs and all 9 workflow outcomes.
- Pure Python stdlib (>= 3.12), 100% offline, synthetic data only.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

PARENT_MODULE_PATH = ROOT / "docs" / "planning" / "e00" / "test_e00_workflows.py"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e00" / "workflows.json"
WORKFLOWS_DOC_PATH = ROOT / "docs" / "planning" / "e00" / "workflows.md"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"


def _load_parent_module() -> Any:
    module_name = "e00_wp06_t01_workflows_parent"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, PARENT_MODULE_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load parent module: {PARENT_MODULE_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT = _load_parent_module()

EXPECTED_ALL_OUTCOMES = frozenset(
    {
        "applied",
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

ORIGINAL_T01_CASE_IDS = (
    "wf-01-intake-approval",
    "wf-02-blocked-unblocked",
    "wf-03-terminal-done-then-already-closed",
    "wf-04-owner-only-decisions",
    "wf-05-duplicate-event",
    "wf-06-invalid-transition",
    "wf-07-automation-self-write",
    "wf-08-manual-fallback",
    "wf-09-evidence-missing",
)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _case_by_id(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    for case in fixture["cases"]:
        if case["case_id"] == case_id:
            return case
    raise AssertionError(f"Missing case_id: {case_id}")


def test_fixture_metadata_and_synthetic_boundaries() -> None:
    fixture = _load_fixture()
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["fixture_id"] == "workflows.v1"
    assert "#160" in fixture["issue_refs"]
    assert "#161" in fixture["issue_refs"]
    assert "#198" in fixture["issue_refs"]
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["live_operations"] is False
    assert fixture["collection_boundary"] == "project_metadata_only"

    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for forbidden in (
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
        assert forbidden not in raw, f"forbidden secret-like marker found: {forbidden}"

    # Verify zero UUID/telemetry leakage in workflow fixture.
    assert not re.search(
        r"\b[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}\b", raw, re.IGNORECASE
    )


def test_preserves_all_original_t01_cases() -> None:
    fixture = _load_fixture()
    case_ids = [case["case_id"] for case in fixture["cases"]]
    assert len(case_ids) == len(set(case_ids)), "duplicate case_id in workflows.json"
    for original_id in ORIGINAL_T01_CASE_IDS:
        assert original_id in case_ids, f"missing T01 case: {original_id}"


def test_all_cases_record_preconditions_expected_failure_and_observed_separately() -> None:
    fixture = _load_fixture()
    unsupported_keys = set(fixture["unsupported_platforms_and_permissions"].keys())
    assert unsupported_keys == {
        "project_v2_automation_unsupported",
        "non_owner_intake_or_terminal_decision",
        "live_github_api_mutations",
    }

    for case in fixture["cases"]:
        cid = case["case_id"]
        assert case["kind"] in {"positive", "negative", "boundary"}, cid
        assert isinstance(case["preconditions"], dict), cid
        assert case["preconditions"]["initial_status"] == case["initial_status"], cid
        assert case["preconditions"].get("note"), cid
        assert case["initial_status"] in PARENT.STATUSES, cid
        assert isinstance(case["events"], list) and case["events"], cid

        expected = case["expected"]
        observed = case["observed"]
        assert expected["outcomes"] == observed["outcomes"], cid
        assert expected["final_status"] == observed["final_status"], cid

        state, outcomes = PARENT._replay(case)
        assert outcomes == expected["outcomes"], cid
        assert outcomes == observed["outcomes"], cid
        assert state.status == expected["final_status"], cid
        assert state.status == observed["final_status"], cid
        assert sorted(state.applied_ids) == sorted(observed["applied_event_ids"]), cid
        assert len(state.manual_tasks) == observed["manual_task_count"], cid
        if "manual_task_count" in expected:
            assert len(state.manual_tasks) == expected["manual_task_count"], cid

        if case["kind"] == "positive":
            assert case["failure_state"] is None, cid
            assert observed["status"] == "observed_pass", cid
        else:
            failure = case["failure_state"]
            assert isinstance(failure, dict), cid
            assert failure["refused_outcomes"], cid
            assert failure["status_preserved"] == expected["final_status"], cid
            assert failure.get("reason"), cid
            expected_status = (
                "expected_boundary_observed"
                if case["kind"] == "boundary"
                else "expected_failure_observed"
            )
            assert observed["status"] == expected_status, cid
            if "unsupported_platform_or_permission" in observed:
                assert observed["unsupported_platform_or_permission"] in unsupported_keys, cid


def test_transition_matrix_and_outcomes_fully_covered_by_fixture() -> None:
    fixture = _load_fixture()
    applied_pairs: set[tuple[str, str]] = set()
    observed_outcomes: set[str] = set()

    for case in fixture["cases"]:
        for event, outcome in zip(case["events"], case["observed"]["outcomes"], strict=True):
            observed_outcomes.add(outcome)
            if outcome == "applied":
                applied_pairs.add((event["from_status"], event["to_status"]))

    assert applied_pairs == set(PARENT.TRANSITION_MATRIX.keys())
    assert observed_outcomes == EXPECTED_ALL_OUTCOMES


def test_duplicate_event_acceptance_cases_and_retry_isolation() -> None:
    fixture = _load_fixture()
    for cid in ("wf-05-duplicate-event", "wf-15-duplicate-event-different-payload-ignored"):
        case = _case_by_id(fixture, cid)
        state, outcomes = PARENT._replay(case)
        assert outcomes == ["applied", "duplicate_ignored"], cid
        assert state.status == "status::ready", cid
        assert len(state.applied_ids) == 1, cid

    # A refused or manual_fallback event is NOT added to applied_ids, so retrying
    # with the same event_id after fixing preconditions succeeds cleanly.
    state = PARENT.WorkflowState(status="status::todo")
    bad_ev = PARENT.WorkflowEvent(
        event_id="ev-retry-1",
        from_status="status::todo",
        to_status="status::ready",
        actor="owner",
        emitted_by="owner",
        evidence=(),
        automation_supported=True,
    )
    assert PARENT.apply_event(state, bad_ev) == "evidence_missing"
    assert "ev-retry-1" not in state.applied_ids
    fixed_ev = PARENT.WorkflowEvent(
        event_id="ev-retry-1",
        from_status="status::todo",
        to_status="status::ready",
        actor="owner",
        emitted_by="owner",
        evidence=("owner_approval",),
        automation_supported=True,
    )
    assert PARENT.apply_event(state, fixed_ev) == "applied"
    assert state.status == "status::ready"
    assert PARENT.apply_event(state, fixed_ev) == "duplicate_ignored"


def test_invalid_transition_and_stale_state_refused_without_mutation() -> None:
    fixture = _load_fixture()
    invalid_case = _case_by_id(fixture, "wf-06-invalid-transition")
    state, outcomes = PARENT._replay(invalid_case)
    assert outcomes == ["invalid_transition"]
    assert state.status == "status::blocked"
    assert state.applied_ids == set()

    stale_case = _case_by_id(fixture, "wf-13-stale-state-transition")
    state_stale, outcomes_stale = PARENT._replay(stale_case)
    assert outcomes_stale == ["stale_state"]
    assert state_stale.status == "status::todo"
    assert state_stale.applied_ids == set()

    # Every non-terminal pair absent from TRANSITION_MATRIX is refused as invalid_transition.
    for from_status in PARENT.STATUSES:
        if from_status == PARENT.TERMINAL:
            continue
        for to_status in PARENT.STATUSES:
            if (from_status, to_status) in PARENT.TRANSITION_MATRIX:
                continue
            probe_state = PARENT.WorkflowState(status=from_status)
            probe_ev = PARENT.WorkflowEvent(
                event_id="ev-invalid-probe",
                from_status=from_status,
                to_status=to_status,
                actor="owner",
                emitted_by="owner",
                evidence=("owner_approval", "verification_record"),
                automation_supported=True,
            )
            assert PARENT.apply_event(probe_state, probe_ev) == "invalid_transition"
            assert probe_state.status == from_status


def test_already_closed_issue_refuses_all_transitions() -> None:
    fixture = _load_fixture()
    c1 = _case_by_id(fixture, "wf-03-terminal-done-then-already-closed")
    s1, o1 = PARENT._replay(c1)
    assert o1 == ["applied", "already_closed"]
    assert s1.status == "status::done"

    c2 = _case_by_id(fixture, "wf-12-already-closed-precondition")
    s2, o2 = PARENT._replay(c2)
    assert o2 == ["already_closed"]
    assert s2.status == "status::done"
    assert s2.applied_ids == set()

    for target in PARENT.STATUSES:
        for actor in PARENT.ACTORS:
            closed = PARENT.WorkflowState(status=PARENT.TERMINAL)
            ev = PARENT.WorkflowEvent(
                event_id=f"ev-closed-{actor}-{target}",
                from_status=PARENT.TERMINAL,
                to_status=target,
                actor=actor,
                emitted_by="owner",
                evidence=("owner_approval", "verification_record"),
                automation_supported=True,
            )
            assert PARENT.apply_event(closed, ev) == "already_closed"
            assert closed.status == PARENT.TERMINAL


def test_owner_gates_automation_rules_and_manual_fallback() -> None:
    fixture = _load_fixture()

    non_owner_intake = _case_by_id(fixture, "wf-04-owner-only-decisions")
    s_intake, o_intake = PARENT._replay(non_owner_intake)
    assert o_intake == ["actor_not_allowed"]
    assert s_intake.status == "status::todo"

    non_owner_terminal = _case_by_id(fixture, "wf-14-terminal-non-owner-refused")
    s_term, o_term = PARENT._replay(non_owner_terminal)
    assert o_term == ["actor_not_allowed"]
    assert s_term.status == "status::in_progress"

    self_write = _case_by_id(fixture, "wf-07-automation-self-write")
    s_self, o_self = PARENT._replay(self_write)
    assert o_self == ["automation_self_write"]
    assert s_self.status == "status::ready"

    human_emitted_auto = _case_by_id(fixture, "wf-10-ready-to-in-progress-automation")
    s_auto, o_auto = PARENT._replay(human_emitted_auto)
    assert o_auto == ["applied"]
    assert s_auto.status == "status::in_progress"

    manual_case = _case_by_id(fixture, "wf-08-manual-fallback")
    s_man, o_man = PARENT._replay(manual_case)
    assert o_man == ["manual_fallback"]
    assert s_man.status == "status::ready"
    assert len(s_man.manual_tasks) == 1
    assert s_man.applied_ids == set()
    assert manual_case["observed"]["unsupported_platform_or_permission"] == "project_v2_automation_unsupported"


def test_docs_and_three_collections_boundary_consistent() -> None:
    wf_doc = WORKFLOWS_DOC_PATH.read_text(encoding="utf-8")
    tc_doc = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8")
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in wf_doc
        assert schema_name in tc_doc
    for outcome in EXPECTED_ALL_OUTCOMES:
        assert outcome in wf_doc, f"outcome missing from workflows.md: {outcome}"
