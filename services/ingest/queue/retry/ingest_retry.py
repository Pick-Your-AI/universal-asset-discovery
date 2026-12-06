"""Ingest queue retry policy (UAD-E12-WP13-T01, #905).

Classifies delivery failures as retryable transients or permanent
validation/policy/digest-conflict failures, enforces capped exponential
backoff with bounded jitter, and moves messages to the dead-letter queue on
budget exhaustion — always preserving tenant/device/namespace and error
metadata. Every message ends in exactly one observable outcome: delivered,
retry (with a bounded delay) or dead-lettered. Nothing is silently dropped.

Python 3.12+ standard library only. The clock and the random function are
injectable, so tests are fully deterministic.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
import random
import time
from typing import Any, Callable

POLICY_VERSION = "1.0.0"

#: Transient failures worth retrying (bounded).
RETRYABLE_CODES = frozenset(
    {
        "temporary_unavailable",
        "timeout",
        "connection_error",
        "lease_lost",
        "store_unavailable",
        "queue_unavailable",
        "too_many_requests",
        "transient",
    }
)

#: Permanent failures: validation, policy and digest/provenance conflicts.
PERMANENT_CODES = frozenset(
    {
        "validation_error",
        "invalid_envelope",
        "missing_provenance",
        "unsupported_schema_version",
        "unknown_extension",
        "passive_phase1_violation",
        "permission_denied",
        "unsupported_source",
        "out_of_allowlist_source",
        "secret_present",
        "non_read_only_operation",
        "policy_violation",
        "digest_mismatch",
        "provenance_conflict",
        "delivery_rejected",
    }
)

#: Exception types treated as transients; anything else unexpected is
#: permanent (fail fast, still observable in the dead-letter queue).
RETRYABLE_EXCEPTIONS = (TimeoutError, ConnectionError, OSError)

DEFAULT_MAX_ATTEMPTS = 5
DEFAULT_BASE_SECONDS = 1.0
DEFAULT_MAX_BACKOFF_SECONDS = 60.0
DEFAULT_JITTER_FRACTION = 0.25

DELIVER = "deliver"
RETRY = "retry"
DEAD_LETTER = "dead_letter"


class RetryPolicyError(ValueError):
    """Invalid retry policy configuration."""


@dataclass(frozen=True)
class Failure:
    code: str
    detail: str
    kind: str  # "retryable" | "permanent"


@dataclass(frozen=True)
class RetryPolicy:
    max_attempts: int = DEFAULT_MAX_ATTEMPTS
    base_seconds: float = DEFAULT_BASE_SECONDS
    max_backoff_seconds: float = DEFAULT_MAX_BACKOFF_SECONDS
    jitter_fraction: float = DEFAULT_JITTER_FRACTION

    def __post_init__(self) -> None:
        if self.max_attempts < 1:
            raise RetryPolicyError("max_attempts must be >= 1")
        if self.base_seconds <= 0 or self.max_backoff_seconds < self.base_seconds:
            raise RetryPolicyError("backoff bounds invalid")
        if not 0.0 <= self.jitter_fraction <= 1.0:
            raise RetryPolicyError("jitter_fraction must be in [0, 1]")


@dataclass(frozen=True)
class DeliveryMessage:
    """One durable message; identity fields never change across attempts."""

    message_id: str
    tenant_id: str
    device_id: str
    source_id: str
    source_record_id: str
    attempts: int = 0
    last_error: Failure | None = None


@dataclass(frozen=True)
class DeadLetter:
    message_id: str
    tenant_id: str
    device_id: str
    source_id: str
    source_record_id: str
    reason: str  # "permanent_failure" | "budget_exhausted"
    last_error: Failure
    attempts_used: int
    dead_lettered_at: float

    def to_dict(self) -> dict:
        return {
            "message_id": self.message_id,
            "tenant_id": self.tenant_id,
            "device_id": self.device_id,
            "source_id": self.source_id,
            "source_record_id": self.source_record_id,
            "reason": self.reason,
            "last_error": {"code": self.last_error.code, "detail": self.last_error.detail,
                           "kind": self.last_error.kind},
            "attempts_used": self.attempts_used,
            "dead_lettered_at": self.dead_lettered_at,
        }


@dataclass(frozen=True)
class RetryDecision:
    action: str  # deliver | retry | dead_letter
    delay_seconds: float = 0.0
    dead_letter: DeadLetter | None = None


def classify_failure(code: str) -> str:
    """Return "retryable" or "permanent" for a failure code.

    Unknown codes default to retryable: nothing is silently dropped, and the
    retry budget still bounds the damage.
    """
    if code in PERMANENT_CODES:
        return "permanent"
    if code in RETRYABLE_CODES:
        return "retryable"
    return "retryable"


def classify_error(error: BaseException) -> str:
    """Map exception types: known transients are retryable, the rest permanent."""
    if isinstance(error, RETRYABLE_EXCEPTIONS):
        return "retryable"
    return "permanent"


def make_failure(code_or_error: str | BaseException, detail: str = "") -> Failure:
    if isinstance(code_or_error, BaseException):
        kind = classify_error(code_or_error)
        code = type(code_or_error).__name__
        if not detail:
            detail = str(code_or_error)
        return Failure(code=code, detail=detail, kind=kind)
    return Failure(code=code_or_error, detail=detail, kind=classify_failure(code_or_error))


def backoff_seconds(
    attempt_number: int,
    *,
    policy: RetryPolicy | None = None,
    random_fn: Callable[[float, float], float] = random.uniform,
) -> float:
    """Capped exponential backoff with bounded jitter for a 1-based attempt.

    raw = min(cap, base * 2 ** (attempt_number - 1)). The jittered delay is
    uniform in [raw * (1 - jitter), raw * (1 + jitter)] clamped to [0, cap],
    so the delay is always bounded and never below zero (no busy loop).
    """
    active = policy or RetryPolicy()
    raw = min(active.max_backoff_seconds, active.base_seconds * (2 ** (attempt_number - 1)))
    if active.jitter_fraction <= 0.0 or raw <= 0.0:
        return raw
    span = raw * active.jitter_fraction
    low = max(0.0, raw - span)
    high = min(active.max_backoff_seconds, raw + span)
    return random_fn(low, high)


def decide(
    message: DeliveryMessage,
    failure: Failure | None,
    *,
    policy: RetryPolicy | None = None,
    clock: Callable[[], float] = time.monotonic,
    random_fn: Callable[[float, float], float] = random.uniform,
) -> RetryDecision:
    """Decide the next action for a message after its last delivery attempt.

    failure is None when the last attempt succeeded. A permanent failure or
    an exhausted retry budget produces a DeadLetter with full metadata; a
    retryable failure produces a bounded, jittered delay. No path drops the
    message.
    """
    active = policy or RetryPolicy()
    if failure is None:
        return RetryDecision(action=DELIVER)
    if failure.kind == "permanent":
        return RetryDecision(
            action=DEAD_LETTER,
            dead_letter=DeadLetter(
                message_id=message.message_id,
                tenant_id=message.tenant_id,
                device_id=message.device_id,
                source_id=message.source_id,
                source_record_id=message.source_record_id,
                reason="permanent_failure",
                last_error=failure,
                attempts_used=message.attempts,
                dead_lettered_at=clock(),
            ),
        )
    if message.attempts >= active.max_attempts:
        return RetryDecision(
            action=DEAD_LETTER,
            dead_letter=DeadLetter(
                message_id=message.message_id,
                tenant_id=message.tenant_id,
                device_id=message.device_id,
                source_id=message.source_id,
                source_record_id=message.source_record_id,
                reason="budget_exhausted",
                last_error=failure,
                attempts_used=message.attempts,
                dead_lettered_at=clock(),
            ),
        )
    return RetryDecision(
        action=RETRY,
        delay_seconds=backoff_seconds(message.attempts + 1, policy=active, random_fn=random_fn),
    )


def run_delivery(
    message: DeliveryMessage,
    delivery_fn: Callable[[DeliveryMessage], Failure | None],
    *,
    policy: RetryPolicy | None = None,
    clock: Callable[[], float] = time.monotonic,
    random_fn: Callable[[float, float], float] = random.uniform,
    max_simulated_attempts: int = 100,
) -> tuple[DeliveryMessage, RetryDecision, list[float]]:
    """Drive a message through attempts; returns final message, final decision
    and the scheduled retry delays. Does not sleep (delays are returned, so
    the caller owns the timer); the guard max_simulated_attempts makes a busy
    loop impossible even with a misbehaving delivery_fn.
    """
    attempts = 0
    failure: Failure | None = None
    delays: list[float] = []
    current = message
    while True:
        if attempts > 0:
            decision = decide(current, failure, policy=policy, clock=clock, random_fn=random_fn)
            if decision.action == DELIVER:
                return current, decision, delays
            if decision.action == DEAD_LETTER:
                return current, decision, delays
            delays.append(decision.delay_seconds)
        attempts += 1
        if attempts > max_simulated_attempts:
            raise RetryPolicyError("delivery loop exceeded the simulated attempt guard")
        current = replace(message, attempts=attempts)
        failure = delivery_fn(current)
        current = replace(current, last_error=failure)
        if failure is None:
            return current, RetryDecision(action=DELIVER), delays
