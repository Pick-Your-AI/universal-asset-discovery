"""Offline workflow validation for docs/planning/e00/workflows.md (#160).

Replays the project status workflow against a synthetic in-memory transition
engine and verifies the hard rules: explicit intake/blocked/unblocked/
terminal transitions with owner-only decisions, the transition matrix with
allowed actors and required evidence, automation never writing back to
itself, duplicate events ignored idempotently, invalid transitions refused,
already-closed issues terminal, and manual fallback for unsupported
Project V2 automation. Standard library only (Python 3.12+); no network
calls, no tokens.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]  # docs/planning/e00 -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

WORKFLOWS_DOC = ROOT / "docs" / "planning" / "e00" / "workflows.md"
PROJECT_FIELDS_DOC = ROOT / "docs" / "planning" / "e00" / "project-fields.md"
FIXTURE = ROOT / "tests" / "fixtures" / "planning" / "e00" / "workflows.json"

STATUSES = (
    "status::todo",
    "status::ready",
    "status::in_progress",
    "status::blocked",
    "status::done",
)
TERMINAL = "status::done"
ACTORS = ("owner", "central_writer", "automation")

#: (from, to) -> {actors: frozenset, evidence: frozenset}
TRANSITION_MATRIX = {
    ("status::todo", "status::ready"): (frozenset({"owner"}), frozenset({"owner_approval"})),
    ("status::ready", "status::in_progress"): (frozenset({"owner", "central_writer", "automation"}), frozenset({"work_assignment"})),
    ("status::in_progress", "status::blocked"): (frozenset({"owner", "central_writer"}), frozenset({"dependency_record"})),
    ("status::blocked", "status::in_progress"): (frozenset({"owner", "central_writer"}), frozenset({"dependency_resolved"})),
    ("status::ready", "status::done"): (frozenset({"owner"}), frozenset({"verification_record"})),
    ("status::in_progress", "status::done"): (frozenset({"owner"}), frozenset({"verification_record"})),
}


@dataclass(frozen=True)
class WorkflowEvent:
    event_id: str
    from_status: str
    to_status: str
    actor: str
    emitted_by: str
    evidence: tuple[str, ...] = ()
    automation_supported: bool = True


@dataclass
class WorkflowState:
    status: str
    applied_ids: set[str] = field(default_factory=set)
    manual_tasks: list[dict] = field(default_factory=list)


def apply_event(state: WorkflowState, event: WorkflowEvent) -> str:
    """Apply one event; returns the outcome, mutating state only on applied."""
    if event.event_id in state.applied_ids:
        return "duplicate_ignored"
    if state.status == TERMINAL:
        return "already_closed"
    rule = TRANSITION_MATRIX.get((event.from_status, event.to_status))
    if rule is None:
        return "invalid_transition"
    if event.from_status != state.status:
        return "stale_state"
    allowed_actors, required_evidence = rule
    if event.actor not in allowed_actors:
        return "actor_not_allowed"
    missing = sorted(required_evidence - set(event.evidence))
    if missing:
        return "evidence_missing"
    if event.actor == "automation" and event.emitted_by == "automation":
        return "automation_self_write"
    if not event.automation_supported:
        state.manual_tasks.append(
            {"event_id": event.event_id, "owner_task": f"apply {event.from_status} -> {event.to_status} manually"}
        )
        return "manual_fallback"
    state.applied_ids.add(event.event_id)
    state.status = event.to_status
    return "applied"


# ----------------------------------------------------------------- tests

def _cases() -> list[dict]:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))["cases"]


def _replay(case: dict) -> tuple[WorkflowState, list[str]]:
    state = WorkflowState(status=case["initial_status"])
    outcomes = [
        apply_event(
            state,
            WorkflowEvent(
                event_id=event["event_id"],
                from_status=event["from_status"],
                to_status=event["to_status"],
                actor=event["actor"],
                emitted_by=event["emitted_by"],
                evidence=tuple(event.get("evidence", ())),
                automation_supported=event.get("automation_supported", True),
            ),
        )
        for event in case["events"]
    ]
    return state, outcomes


def test_fixture_cases_replay_against_matrix() -> None:
    for case in _cases():
        state, outcomes = _replay(case)
        expected = case["expected"]
        assert outcomes == expected["outcomes"], case["case_id"]
        assert state.status == expected["final_status"], case["case_id"]
        if "manual_task_count" in expected:
            assert len(state.manual_tasks) == expected["manual_task_count"], case["case_id"]


def test_duplicate_event_is_ignored_idempotently() -> None:
    case = next(c for c in _cases() if c["case_id"] == "wf-05-duplicate-event")
    state, outcomes = _replay(case)
    assert outcomes == ["applied", "duplicate_ignored"]
    assert len(state.applied_ids) == 1  # applied exactly once


def test_invalid_transition_is_refused() -> None:
    case = next(c for c in _cases() if c["case_id"] == "wf-06-invalid-transition")
    state, outcomes = _replay(case)
    assert outcomes == ["invalid_transition"]
    assert state.status == "status::blocked"


def test_already_closed_issue_accepts_no_transition() -> None:
    case = next(c for c in _cases() if c["case_id"] == "wf-03-terminal-done-then-already-closed")
    state, outcomes = _replay(case)
    assert outcomes == ["applied", "already_closed"]
    assert state.status == "status::done"
    # Any transition out of done is already-closed, even a valid-looking one.
    state2 = WorkflowState(status="status::done")
    assert apply_event(
        state2,
        WorkflowEvent("ev-x", "status::done", "status::in_progress", "owner", "owner", ("owner_approval",), True),
    ) == "already_closed"


def test_owner_only_decisions_are_enforced() -> None:
    case = next(c for c in _cases() if c["case_id"] == "wf-04-owner-only-decisions")
    state, outcomes = _replay(case)
    assert outcomes == ["actor_not_allowed"]
    assert state.status == "status::todo"
    # Terminal decisions are owner-only too.
    state2 = WorkflowState(status="status::in_progress")
    assert apply_event(
        state2,
        WorkflowEvent("ev-y", "status::in_progress", "status::done", "central_writer", "central_writer", ("verification_record",), True),
    ) == "actor_not_allowed"


def test_automation_never_writes_back_to_itself() -> None:
    case = next(c for c in _cases() if c["case_id"] == "wf-07-automation-self-write")
    state, outcomes = _replay(case)
    assert outcomes == ["automation_self_write"]
    assert state.status == "status::ready"


def test_manual_fallback_for_unsupported_automation() -> None:
    case = next(c for c in _cases() if c["case_id"] == "wf-08-manual-fallback")
    state, outcomes = _replay(case)
    assert outcomes == ["manual_fallback"]
    assert state.status == "status::ready"  # status never changes silently
    assert state.manual_tasks[0]["owner_task"]


def test_evidence_is_required_for_every_transition() -> None:
    case = next(c for c in _cases() if c["case_id"] == "wf-09-evidence-missing")
    state, outcomes = _replay(case)
    assert outcomes == ["evidence_missing"]
    assert state.status == "status::todo"


def test_matrix_covers_intake_blocked_and_terminal_explicitly() -> None:
    assert ("status::todo", "status::ready") in TRANSITION_MATRIX
    assert ("status::in_progress", "status::blocked") in TRANSITION_MATRIX
    assert ("status::blocked", "status::in_progress") in TRANSITION_MATRIX
    assert ("status::ready", "status::done") in TRANSITION_MATRIX
    assert ("status::in_progress", "status::done") in TRANSITION_MATRIX
    for (from_status, to_status), (actors, evidence) in TRANSITION_MATRIX.items():
        assert from_status in STATUSES and to_status in STATUSES
        assert actors and actors <= set(ACTORS)
        assert evidence


# ------------------------------------------------------------ doc checks

def _doc() -> str:
    return WORKFLOWS_DOC.read_text(encoding="utf-8")


def test_doc_has_required_sections() -> None:
    doc = _doc()
    for section in (
        "## 1. Purpose",
        "## 2. Transition matrix",
        "## 3. Hard rules",
        "## 4. Event and outcome shapes",
        "## 5. Relation to the three collections",
        "## 6. Verification",
    ):
        assert section in doc, section


def test_doc_uses_project_fields_status_keys() -> None:
    doc = _doc()
    fields_doc = PROJECT_FIELDS_DOC.read_text(encoding="utf-8")
    for status in STATUSES:
        assert status in fields_doc, status
        assert status in doc, status


def test_doc_transition_matrix_rows_are_present() -> None:
    doc = _doc()
    for from_status, to_status in TRANSITION_MATRIX:
        assert f"| `{from_status}` | `{to_status}` |" in doc, (from_status, to_status)


def test_doc_hard_rules_are_stated() -> None:
    doc = _doc()
    for rule in ("owner-only decisions", "never writes back to itself", "duplicate_ignored", "already_closed", "manual_fallback"):
        assert rule in doc, rule


def test_doc_links_resolve() -> None:
    doc = _doc()
    for target in re.findall(r"\]\(([^)]+)\)", doc):
        if target.startswith(("http", "#")):
            continue
        resolved = (WORKFLOWS_DOC.parent / target).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target


def test_doc_and_fixture_commit_no_secrets() -> None:
    doc = _doc()
    fixture = FIXTURE.read_text(encoding="utf-8")
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_", "token:", "password", "client_secret"):
        assert marker not in doc, marker
        assert marker not in fixture, marker
