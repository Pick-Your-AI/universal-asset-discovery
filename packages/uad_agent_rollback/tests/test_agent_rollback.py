"""Tests for packages/uad_agent_rollback/.

Covers UAD-E03-WP14-T01: journaled rollback transaction, quarantine of
incompatible records instead of deletion, provenance/consent preservation,
and crash-after-install-before-commit recovery without duplicate send.
Table-driven over tests/fixtures/planning/e03/agent-rollback.json.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from uad_agent_rollback import (
    AgentRollbackError,
    MockTransport,
    QueueRecord,
    RollbackJournal,
    RollbackManager,
    is_compatible,
)

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "agent-rollback.json"
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CASES = FIXTURE["cases"]


def _records(case: dict) -> list[QueueRecord]:
    return [
        QueueRecord(
            record_id=entry["record_id"],
            produced_by=entry["produced_by"],
            payload=entry["payload"],
            provenance=tuple(entry.get("provenance", ())),
            consent_event_id=entry.get("consent_event_id"),
        )
        for entry in case["records"]
    ]


def _manager(case: dict) -> RollbackManager:
    journal = RollbackJournal(state="stable", active_version=case["active_version"])
    return RollbackManager(MockTransport(), journal)


def test_happy_path_commit_and_drain() -> None:
    case = next(c for c in CASES if c["case_id"] == "rb-01-happy-path")
    manager = _manager(case)
    manager.install(case["candidate_version"])
    for record in _records(case):
        manager.enqueue(record)
    manager.commit()
    outcomes = manager.drain()
    expected = case["expected"]
    assert [outcome.kind for outcome in outcomes] == expected["outcomes"]
    assert manager.journal().state == expected["state"]
    assert manager.journal().active_version == expected["active"]
    assert manager._transport.sent == expected["sent"]
    assert manager.journal().quarantine == []


def test_crash_after_install_before_commit_recovers_without_duplicate_send() -> None:
    case = next(c for c in CASES if c["case_id"] == "rb-02-crash-recovery-no-duplicate-send")
    expected = case["expected"]
    manager = _manager(case)
    transport = manager._transport
    manager.install(case["candidate_version"])
    records = _records(case)
    for record in records:
        manager.enqueue(record)

    # Pre-commit drain: r1 acks, r2 hits an injected transient failure,
    # and ordered drain stops there — r3 stays queued.
    transport.transient_on = {"r2"}
    pre_crash = manager.drain()
    assert [outcome.kind for outcome in pre_crash] == expected["pre_crash_outcomes"]
    journal_dict = manager.journal().to_dict()

    # Crash: rebuild from the persisted journal; no commit ever happened.
    recovered = RollbackManager.recover(MockTransport(), journal_dict)
    assert recovered.journal().state == expected["post_recover_state"]
    assert recovered.journal().active_version == expected["post_recover_active"]
    assert [entry.record.record_id for entry in recovered.journal().quarantine] == expected["quarantined_ids"]
    assert recovered.journal().quarantine[0].reason == expected["quarantine_reason"]

    resume = recovered.drain()
    assert [outcome.kind for outcome in resume] == expected["resume_outcomes"]
    # The recovered manager drives a fresh transport: r1 is remembered as
    # already acked (sent_ids preserved) and is never sent again.
    assert recovered._transport.sent == expected["final_sent"]
    assert "r1" in recovered.journal().sent_ids
    assert "r1" not in recovered._transport.sent
    assert len(set(recovered._transport.sent)) == len(recovered._transport.sent)  # no duplicate send


def test_quarantine_preserves_provenance_and_consent_instead_of_deleting() -> None:
    case = next(c for c in CASES if c["case_id"] == "rb-03-quarantine-preserves-provenance-and-consent")
    expected = case["expected"]
    manager = _manager(case)
    manager.install(case["candidate_version"])
    for record in _records(case):
        manager.enqueue(record)
    manager.commit()
    manager.drain()  # r4 produced by 2.1.0 is incompatible with 2.0.0

    quarantine = manager.journal().quarantine
    assert [entry.record.record_id for entry in quarantine] == expected["quarantined_ids"]
    entry = quarantine[0]
    assert entry.record.provenance == tuple(expected["quarantine_provenance"])
    assert entry.record.consent_event_id == expected["quarantine_consent"]
    # Conservation: the record still exists (quarantined), never deleted.
    assert entry.record.payload == {"gpu": "synthetic"}
    assert manager.journal().queued == []
    assert manager._transport.sent == []


def test_fail_closed_transaction_guards() -> None:
    case = next(c for c in CASES if c["case_id"] == "rb-04-fail-closed-guards")
    manager = _manager(case)
    with pytest.raises(AgentRollbackError, match="unknown"):
        manager.install("unknown")
    with pytest.raises(AgentRollbackError, match="cannot commit"):
        manager.commit()
    manager.install(case["candidate_version"])
    with pytest.raises(AgentRollbackError, match="cannot install from state"):
        manager.install(case["active_version"])  # installing state guards first
    # Same-version guard from stable state:
    fresh = RollbackManager(MockTransport(), RollbackJournal(state="stable", active_version="1.5.0"))
    with pytest.raises(AgentRollbackError, match="equals the active version"):
        fresh.install("1.5.0")
    # Missing last known signed agent:
    empty = RollbackManager(MockTransport(), RollbackJournal(state="stable"))
    with pytest.raises(AgentRollbackError, match="no last known signed agent"):
        empty.install("2.0.0")


def test_journal_round_trip_is_lossless() -> None:
    case = next(c for c in CASES if c["case_id"] == "rb-02-crash-recovery-no-duplicate-send")
    manager = _manager(case)
    manager.install(case["candidate_version"])
    for record in _records(case):
        manager.enqueue(record)
    payload = manager.journal().to_dict()
    rebuilt = RollbackJournal.from_dict(payload)
    assert rebuilt.state == manager.journal().state
    assert rebuilt.active_version == manager.journal().active_version
    assert rebuilt.candidate_version == manager.journal().candidate_version
    assert [record.record_id for record in rebuilt.queued] == [
        record.record_id for record in manager.journal().queued
    ]
    assert rebuilt.sent_ids == manager.journal().sent_ids
    assert rebuilt.quarantine == manager.journal().quarantine


def test_compatibility_rule() -> None:
    assert is_compatible("1.5.0", "1.4.0") is True
    assert is_compatible("1.5.0", "1.5.0") is True
    assert is_compatible("1.5.0", "1.6.0") is False  # newer minor from same major
    assert is_compatible("1.5.0", "2.0.0") is False  # different major
    assert is_compatible("1.5.0", "unknown") is False


def test_malformed_journal_fails_closed() -> None:
    with pytest.raises(AgentRollbackError, match="journal must be an object"):
        RollbackJournal.from_dict("not-a-journal")
    with pytest.raises(AgentRollbackError, match="state must be one of"):
        RollbackJournal.from_dict({"state": "bogus"})
    manager = _manager(CASES[0])
    with pytest.raises(AgentRollbackError, match="must be a QueueRecord"):
        manager.enqueue("not-a-record")
    with pytest.raises(AgentRollbackError, match="cannot roll back"):
        manager.rollback()  # stable state
