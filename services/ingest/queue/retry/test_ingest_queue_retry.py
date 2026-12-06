"""Tests for services/ingest/queue/retry/ingest_retry.py.

Covers UAD-E12-WP13-T01: retryable transients vs permanent
validation/policy/digest-conflict classification, capped exponential backoff
with bounded jitter, budget exhaustion to the dead-letter queue with full
tenant/device/namespace/error metadata, zero silent drops, no busy loop, a
deterministic fake clock, and no extra normalized rows from retries.
"""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import sys

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from ingest_retry import (  # noqa: E402
    DEAD_LETTER,
    DELIVER,
    RETRY,
    DeliveryMessage,
    Failure,
    RetryDecision,
    RetryPolicy,
    RetryPolicyError,
    backoff_seconds,
    classify_error,
    classify_failure,
    decide,
    make_failure,
    run_delivery,
)


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        self.now += 1.0
        return self.now


def _message() -> DeliveryMessage:
    return DeliveryMessage(
        message_id="msg-0001",
        tenant_id="0d1a5d43-6c4e-4f41-9a55-1f6f0e5a0001",
        device_id="15941709-aeca-49bd-bad5-7bda6f21a620",
        source_id="b418a908-a91a-4e19-aea9-6313375a8a53",
        source_record_id="synthetic-record-1",
    )


def _no_jitter(low: float, high: float) -> float:
    return (low + high) / 2.0


def test_classification_retryable_vs_permanent() -> None:
    for code in ("temporary_unavailable", "timeout", "connection_error", "lease_lost",
                 "store_unavailable", "queue_unavailable", "too_many_requests"):
        assert classify_failure(code) == "retryable", code
    for code in ("validation_error", "invalid_envelope", "passive_phase1_violation",
                 "policy_violation", "digest_mismatch", "provenance_conflict",
                 "delivery_rejected", "secret_present"):
        assert classify_failure(code) == "permanent", code
    assert classify_failure("some_new_transient") == "retryable"  # default: never dropped


def test_exception_classification() -> None:
    assert classify_error(TimeoutError("slow")) == "retryable"
    assert classify_error(ConnectionError("down")) == "retryable"
    assert classify_error(OSError("disk")) == "retryable"
    assert classify_error(ValueError("bad")) == "permanent"
    assert classify_error(KeyError("missing")) == "permanent"


def test_backoff_is_capped_exponential_with_bounded_jitter() -> None:
    policy = RetryPolicy(base_seconds=1.0, max_backoff_seconds=8.0, jitter_fraction=0.25)
    # Deterministic midpoint jitter.
    delays = [backoff_seconds(attempt, policy=policy, random_fn=_no_jitter) for attempt in (1, 2, 3, 4, 5, 6)]
    # raw doubles 1,2,4,8 then caps at 8; midpoint jitter at the cap is
    # clamped into [6, 8] -> 7.0.
    assert delays == [1.0, 2.0, 4.0, 7.0, 7.0, 7.0]
    # Jitter stays inside [raw*(1-f), raw*(1+f)] clamped to [0, cap].
    for attempt in range(1, 9):
        raw = min(8.0, 2 ** (attempt - 1))
        for _ in range(50):
            delay = backoff_seconds(attempt, policy=policy, random_fn=lambda low, high: low)
            assert delay >= max(0.0, raw * 0.75)
            delay = backoff_seconds(attempt, policy=policy, random_fn=lambda low, high: high)
            assert delay <= min(8.0, raw * 1.25)
    # Zero jitter disables randomness; every delay stays positive (no busy loop).
    exact = RetryPolicy(base_seconds=1.0, max_backoff_seconds=60.0, jitter_fraction=0.0)
    for attempt in range(1, 10):
        assert backoff_seconds(attempt, policy=exact) == min(60.0, 2 ** (attempt - 1)) > 0


def test_invalid_policy_configuration_is_rejected() -> None:
    with pytest.raises(RetryPolicyError):
        RetryPolicy(max_attempts=0)
    with pytest.raises(RetryPolicyError):
        RetryPolicy(base_seconds=0)
    with pytest.raises(RetryPolicyError):
        RetryPolicy(max_backoff_seconds=0.5, base_seconds=1.0)
    with pytest.raises(RetryPolicyError):
        RetryPolicy(jitter_fraction=2.0)


def test_permanent_failure_dead_letters_immediately_with_metadata() -> None:
    clock = FakeClock()
    message = replace(_message(), attempts=1, last_error=make_failure("validation_error", "bad envelope"))
    decision = decide(message, message.last_error, clock=clock, random_fn=_no_jitter)
    assert decision.action == DEAD_LETTER
    assert decision.dead_letter is not None
    assert decision.dead_letter.reason == "permanent_failure"
    assert decision.dead_letter.attempts_used == 1
    assert decision.dead_letter.tenant_id == message.tenant_id
    assert decision.dead_letter.device_id == message.device_id
    assert decision.dead_letter.source_id == message.source_id
    assert decision.dead_letter.source_record_id == message.source_record_id
    assert decision.dead_letter.last_error.code == "validation_error"
    assert decision.dead_letter.dead_lettered_at == clock.now


def test_transient_failure_schedules_bounded_retry() -> None:
    message = replace(_message(), attempts=1, last_error=make_failure("timeout", "slow"))
    decision = decide(message, message.last_error, random_fn=_no_jitter)
    assert decision.action == RETRY
    assert decision.dead_letter is None
    assert 0.0 < decision.delay_seconds <= 2.0  # attempt 2 -> base*2


def test_budget_exhaustion_dead_letters_with_attempts_and_error() -> None:
    clock = FakeClock()
    message = replace(_message(), attempts=5, last_error=make_failure("temporary_unavailable", "down"))
    decision = decide(message, message.last_error, clock=clock, random_fn=_no_jitter)
    assert decision.action == DEAD_LETTER
    assert decision.dead_letter is not None
    assert decision.dead_letter.reason == "budget_exhausted"
    assert decision.dead_letter.attempts_used == 5
    assert decision.dead_letter.last_error.code == "temporary_unavailable"
    assert decision.dead_letter.tenant_id == message.tenant_id


def test_success_decision_after_null_failure() -> None:
    message = replace(_message(), attempts=2, last_error=None)
    decision = decide(message, None, random_fn=_no_jitter)
    assert decision.action == DELIVER
    assert decision.dead_letter is None


def test_run_delivery_recovers_after_transients_without_extra_normalized_rows() -> None:
    attempts_seen: list[int] = []
    normalized_rows = 0
    calls = 0

    def delivery_fn(message: DeliveryMessage) -> Failure | None:
        nonlocal calls, normalized_rows
        calls += 1
        attempts_seen.append(message.attempts)
        if calls < 3:
            return make_failure("timeout", "transient")
        normalized_rows += 1  # the idempotent sink adds exactly one row
        return None

    message, decision, delays = run_delivery(_message(), delivery_fn, random_fn=_no_jitter)
    assert decision.action == DELIVER
    assert calls == 3
    assert message.attempts == 3
    assert delays == [2.0, 4.0]  # bounded exponential schedule
    assert normalized_rows == 1  # retries never create extra normalized rows
    assert attempts_seen == [1, 2, 3]
    assert message.tenant_id == _message().tenant_id  # identity never changes


def test_run_delivery_exhausts_budget_to_dead_letter() -> None:
    calls = 0

    def always_down(message: DeliveryMessage) -> Failure:
        nonlocal calls
        calls += 1
        return make_failure("queue_unavailable", "down")

    message, decision, delays = run_delivery(_message(), always_down, random_fn=_no_jitter)
    assert decision.action == DEAD_LETTER
    assert decision.dead_letter is not None
    assert decision.dead_letter.reason == "budget_exhausted"
    assert decision.dead_letter.attempts_used == 5
    assert decision.dead_letter.last_error.code == "queue_unavailable"
    assert calls == 5
    assert len(delays) == 4
    assert all(0.0 < delay <= 60.0 for delay in delays)  # no busy loop


def test_run_delivery_permanent_failure_stops_after_first_attempt() -> None:
    calls = 0

    def rejects(message: DeliveryMessage) -> Failure:
        nonlocal calls
        calls += 1
        return make_failure("passive_phase1_violation", "workload key")

    message, decision, delays = run_delivery(_message(), rejects, random_fn=_no_jitter)
    assert decision.action == DEAD_LETTER
    assert decision.dead_letter.reason == "permanent_failure"
    assert calls == 1
    assert delays == []


def test_zero_silent_drops_across_failure_matrix() -> None:
    codes = ["timeout", "validation_error", "digest_mismatch", "temporary_unavailable",
             "provenance_conflict", "policy_violation", "unknown_failure_code"]
    for code in codes:
        outcome_seen: list[str] = []

        def delivery_fn(message: DeliveryMessage, code=code) -> Failure | None:
            return make_failure(code, "synthetic")

        message, decision, _ = run_delivery(_message(), delivery_fn, random_fn=_no_jitter)
        assert decision.action in (DELIVER, DEAD_LETTER), code
        if decision.action == DEAD_LETTER:
            assert decision.dead_letter is not None
            assert decision.dead_letter.to_dict()["last_error"]["code"] == code
