"""Passive Folding@home synchronization contract (#436).

Defines passive ingestion replay from the UAD agent to the UAD service only:
immutable envelope IDs, consent checks, duplicate-ACK handling, ordered
delivery with an out-of-order buffer, reconnect checkpoints, quarantine and
bounded backoff. The engine talks to an injected transport — never to
Folding@home work servers — and never imports socket or HTTP libraries.

Standard library only (Python 3.12+). The clock and backoff parameters are
injectable, so every behavior is deterministic in tests.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

CONTRACT_VERSION = (1, 0, 0)
CONTRACT_VERSION_STR = "1.0.0"

DEFAULT_BASE_SECONDS = 1.0
DEFAULT_MAX_BACKOFF_SECONDS = 60.0
DEFAULT_MAX_ATTEMPTS = 5

OUTCOMES = ("acked", "duplicate_ack", "quarantined", "buffered", "retry_wait")


class SyncError(ValueError):
    """Raised on a malformed envelope, consent map or checkpoint."""


@dataclass(frozen=True)
class Envelope:
    sequence: int
    envelope_id: str
    consent_event_id: str | None


@dataclass(frozen=True)
class Outcome:
    kind: str  # acked | duplicate_ack | quarantined | buffered | retry_wait
    envelope_id: str
    reason: str | None = None
    delay_seconds: float = 0.0


@dataclass
class SyncCheckpoint:
    last_acked_sequence: int = 0

    def to_dict(self) -> dict:
        return {"last_acked_sequence": self.last_acked_sequence}

    @classmethod
    def from_dict(cls, payload: dict) -> "SyncCheckpoint":
        if not isinstance(payload, dict) or not isinstance(payload.get("last_acked_sequence"), int):
            raise SyncError("checkpoint must carry an integer last_acked_sequence")
        return cls(last_acked_sequence=payload["last_acked_sequence"])


class MockSyncServer:
    """Synthetic transport: the only thing the engine may talk to.

    Never contacts Folding@home work servers; supports injected transient
    failures and dropped ACKs (the server records the envelope but returns no
    response, exactly like a lost ACK on a real transport).
    """

    def __init__(self) -> None:
        self.records: dict[str, Envelope] = {}
        self.transient_failures_remaining = 0
        self.drop_next_ack = False

    def send(self, envelope: Envelope) -> str | None:
        if self.transient_failures_remaining > 0:
            self.transient_failures_remaining -= 1
            return "transient"
        if self.drop_next_ack:
            self.drop_next_ack = False
            self.records[envelope.envelope_id] = envelope
            return None  # ACK dropped: recorded, no response
        if envelope.envelope_id in self.records:
            return "duplicate"
        self.records[envelope.envelope_id] = envelope
        return "ack"


def backoff_seconds(attempt_number: int, *, base=DEFAULT_BASE_SECONDS, cap=DEFAULT_MAX_BACKOFF_SECONDS) -> float:
    """Capped exponential backoff for the next (1-based) attempt."""
    return min(cap, base * (2 ** (attempt_number - 1)))


class SyncEngine:
    """Ordered, checkpointed, consent-checked envelope synchronization."""

    def __init__(
        self,
        server: MockSyncServer,
        consent_states: dict[str, str],
        *,
        base_seconds: float = DEFAULT_BASE_SECONDS,
        max_backoff_seconds: float = DEFAULT_MAX_BACKOFF_SECONDS,
        max_attempts: int = DEFAULT_MAX_ATTEMPTS,
        checkpoint: SyncCheckpoint | None = None,
    ) -> None:
        self._server = server
        self._consent = dict(consent_states)
        self._checkpoint = checkpoint or SyncCheckpoint()
        self._base = base_seconds
        self._cap = max_backoff_seconds
        self._max_attempts = max_attempts
        self._buffer: dict[int, Envelope] = {}
        self._attempts: dict[str, int] = {}
        self._pending_retry: dict[str, Envelope] = {}
        self._next_expected = self._checkpoint.last_acked_sequence + 1

    def checkpoint(self) -> dict:
        return self._checkpoint.to_dict()

    @classmethod
    def reconnect(
        cls,
        server: MockSyncServer,
        consent_states: dict[str, str],
        checkpoint: dict,
        **options: Any,
    ) -> "SyncEngine":
        """Rebuild the engine from a persisted checkpoint; unsent envelopes
        (sequence above last_acked) must be resubmitted by the caller."""
        return cls(server, consent_states, checkpoint=SyncCheckpoint.from_dict(checkpoint), **options)

    def submit(self, envelope: Envelope) -> Outcome:
        if not isinstance(envelope, Envelope):
            raise SyncError("envelope must be an Envelope")
        if envelope.sequence <= 0:
            raise SyncError("sequence must be positive")
        if not envelope.envelope_id:
            raise SyncError("envelope_id must be non-empty")

        consent = envelope.consent_event_id
        if consent is None:
            return Outcome("quarantined", envelope.envelope_id, reason="consent_not_provided")
        state = self._consent.get(consent)
        if state != "active":
            return Outcome("quarantined", envelope.envelope_id, reason=f"consent_{state or 'unknown'}")

        if envelope.sequence < self._next_expected:
            return Outcome("duplicate_ack", envelope.envelope_id, reason="already_acked")
        if envelope.sequence > self._next_expected:
            self._buffer[envelope.sequence] = envelope
            return Outcome("buffered", envelope.envelope_id, reason=f"awaiting_sequence_{self._next_expected}")
        return self._send(envelope)

    def _send(self, envelope: Envelope) -> Outcome:
        attempt = self._attempts.get(envelope.envelope_id, 0) + 1
        self._attempts[envelope.envelope_id] = attempt
        response = self._server.send(envelope)
        if response == "ack":
            self._advance(envelope)
            return Outcome("acked", envelope.envelope_id)
        if response == "duplicate":
            # Server already has this envelope (its ACK was dropped earlier).
            self._advance(envelope)
            return Outcome("duplicate_ack", envelope.envelope_id, reason="server_already_has_record")
        if attempt >= self._max_attempts:
            self._pending_retry.pop(envelope.envelope_id, None)
            return Outcome("quarantined", envelope.envelope_id, reason="max_attempts_exceeded")
        delay = backoff_seconds(attempt + 1, base=self._base, cap=self._cap)
        self._pending_retry[envelope.envelope_id] = envelope
        return Outcome("retry_wait", envelope.envelope_id, reason="transient_failure", delay_seconds=delay)

    def _advance(self, envelope: Envelope) -> None:
        self._checkpoint.last_acked_sequence = envelope.sequence
        self._next_expected = envelope.sequence + 1
        self._pending_retry.pop(envelope.envelope_id, None)
        self._flush_buffer()

    def _flush_buffer(self) -> None:
        while self._next_expected in self._buffer:
            envelope = self._buffer.pop(self._next_expected)
            self._send(envelope)

    def retry_pending(self) -> list[Outcome]:
        """Retry every waiting envelope once, in sequence order."""
        outcomes = []
        for envelope_id in sorted(self._pending_retry, key=lambda eid: self._pending_retry[eid].sequence):
            envelope = self._pending_retry.pop(envelope_id)
            outcomes.append(self._send(envelope))
        return outcomes
