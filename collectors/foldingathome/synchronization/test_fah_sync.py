"""Tests for collectors/foldingathome/synchronization/fah_sync.py.

Covers UAD-E05-WP16-T01: ordered passive ingestion replay with immutable
IDs, consent checks, duplicate-ACK handling, out-of-order buffering,
reconnect checkpoints, quarantine and bounded backoff — talking only to the
injected mock server, never to Folding@home work servers. Table-driven over
tests/fixtures/planning/e05/fah-sync.json.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path
import sys

import pytest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE))

from fah_sync import (  # noqa: E402
    Envelope,
    MockSyncServer,
    SyncEngine,
    backoff_seconds,
)

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e05" / "fah-sync.json"
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CASES = FIXTURE["cases"]


def _server(case: dict) -> MockSyncServer:
    server = MockSyncServer()
    config = case.get("server", {})
    server.transient_failures_remaining = config.get("transient_failures", 0)
    return server


def _envelopes(case: dict) -> list[Envelope]:
    return [
        Envelope(
            sequence=entry["sequence"],
            envelope_id=entry["envelope_id"],
            consent_event_id=entry["consent_event_id"],
        )
        for entry in case["envelopes"]
    ]


def test_happy_path_and_checkpoint() -> None:
    case = next(c for c in CASES if c["case_id"] == "sync-01-happy-path")
    engine = SyncEngine(_server(case), case["consent"])
    outcomes = [engine.submit(envelope) for envelope in _envelopes(case)]
    assert [outcome.kind for outcome in outcomes] == case["expected_outcomes"]
    assert engine.checkpoint() == case["expected_checkpoint"]


def test_dropped_ack_retry_resolves_duplicate_ack() -> None:
    case = next(c for c in CASES if c["case_id"] == "sync-02-dropped-ack-retry")
    server = _server(case)
    server.drop_next_ack = True
    engine = SyncEngine(server, case["consent"])
    first = engine.submit(_envelopes(case)[0])
    assert first.kind == case["expected_first_outcome"]
    assert engine.checkpoint() == {"last_acked_sequence": 0}  # nothing acked yet

    retries = engine.retry_pending()
    assert len(retries) == 1
    assert retries[0].kind == case["expected_retry_outcome"]
    assert retries[0].reason == "server_already_has_record"
    assert engine.checkpoint() == case["expected_checkpoint"]
    assert len(server.records) == case["expected_server_records"]


def test_revoked_consent_quarantines_and_never_reaches_server() -> None:
    case = next(c for c in CASES if c["case_id"] == "sync-03-revoked-consent")
    server = _server(case)
    engine = SyncEngine(server, case["consent"])
    outcomes = [engine.submit(envelope) for envelope in _envelopes(case)]
    assert [outcome.kind for outcome in outcomes] == case["expected_outcomes"]
    assert outcomes[1].reason == case["expected_quarantine_reason"]
    assert engine.checkpoint() == case["expected_checkpoint"]
    assert len(server.records) == case["expected_server_records"]


def test_out_of_order_envelopes_are_buffered_then_flushed_in_order() -> None:
    case = next(c for c in CASES if c["case_id"] == "sync-04-out-of-order")
    server = _server(case)
    engine = SyncEngine(server, case["consent"])
    outcomes = [engine.submit(envelope) for envelope in _envelopes(case)]
    assert [outcome.kind for outcome in outcomes] == case["expected_outcomes"]
    # Submitting sequence 2 fills the gap, which flushes the buffered
    # sequence 3 through the engine automatically.
    assert outcomes[2].envelope_id == "env-2"
    assert engine.checkpoint() == case["expected_checkpoint"]
    assert set(server.records) == {"env-1", "env-2", "env-3"}


def test_reconnect_checkpoint_resumes_after_last_acked() -> None:
    case = next(c for c in CASES if c["case_id"] == "sync-05-reconnect-checkpoint")
    server = _server(case)
    engine = SyncEngine(server, case["consent"])
    for envelope in _envelopes(case):
        assert engine.submit(envelope).kind == "acked"
    assert engine.checkpoint() == case["expected_checkpoint_after_two"]

    resumed = SyncEngine.reconnect(server, case["consent"], engine.checkpoint())
    outcome = resumed.submit(
        Envelope(
            sequence=case["resume_envelope"]["sequence"],
            envelope_id=case["resume_envelope"]["envelope_id"],
            consent_event_id=case["resume_envelope"]["consent_event_id"],
        )
    )
    assert outcome.kind == case["expected_resume_outcome"]
    assert resumed.checkpoint() == case["expected_final_checkpoint"]
    # The old engine's already-acked sequence is a duplicate on the resumed one.
    duplicate = resumed.submit(_envelopes(case)[0])
    assert duplicate.kind == "duplicate_ack"


def test_transient_backoff_then_success() -> None:
    case = next(c for c in CASES if c["case_id"] == "sync-06-transient-backoff")
    server = _server(case)
    engine = SyncEngine(server, case["consent"])
    first = engine.submit(_envelopes(case)[0])
    assert first.kind == case["expected_first_outcome"]
    assert first.delay_seconds == case["expected_first_delay"]

    retries = engine.retry_pending()
    assert retries[0].kind == case["expected_retry_outcome"]
    assert retries[0].delay_seconds == case["expected_second_delay"]

    final = engine.retry_pending()
    assert final[0].kind == case["expected_final_outcome"]
    assert engine.checkpoint() == {"last_acked_sequence": 1}


def test_max_attempts_quarantines() -> None:
    case = next(c for c in CASES if c["case_id"] == "sync-07-max-attempts-quarantine")
    server = _server(case)
    engine = SyncEngine(server, case["consent"])
    first = engine.submit(_envelopes(case)[0])
    assert first.kind == "retry_wait"
    for _ in range(3):
        outcomes = engine.retry_pending()
        assert outcomes and outcomes[0].kind == "retry_wait"
    outcomes = engine.retry_pending()
    assert outcomes and outcomes[0].kind == case["expected_final_outcome"]
    assert outcomes[0].reason == case["expected_quarantine_reason"]
    assert engine.checkpoint() == {"last_acked_sequence": 0}
    assert len(server.records) == case["expected_server_records"]
    assert engine.retry_pending() == []  # quarantined envelopes are not retried


def test_backoff_is_capped_exponential() -> None:
    assert [backoff_seconds(n, cap=8.0) for n in (1, 2, 3, 4, 5, 6)] == [1.0, 2.0, 4.0, 8.0, 8.0, 8.0]


def test_engine_never_contacts_fah_work_servers() -> None:
    import re

    source = (HERE / "fah_sync.py").read_text(encoding="utf-8")
    assert not re.search(
        r"^\s*(?:import|from)\s+(socket|urllib|requests|aiohttp|websocket|http)\b",
        source,
        re.M,
    )
    assert "MockSyncServer" in source


def test_malformed_inputs_fail_closed() -> None:
    case = next(c for c in CASES if c["case_id"] == "sync-01-happy-path")
    engine = SyncEngine(_server(case), case["consent"])
    from fah_sync import SyncError

    with pytest.raises(SyncError, match="sequence must be positive"):
        engine.submit(Envelope(0, "env-x", "consent-1"))
    with pytest.raises(SyncError, match="envelope_id must be non-empty"):
        engine.submit(Envelope(1, "", "consent-1"))
    with pytest.raises(SyncError, match="checkpoint must carry"):
        SyncEngine.reconnect(_server(case), case["consent"], {"bogus": True})
