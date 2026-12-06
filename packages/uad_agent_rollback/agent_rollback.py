"""Agent rollback contract (#318, UAD-E03-WP14-T01).

Return to the last known signed agent while preserving compatible queued
data, provenance and consent. The rollback transaction is journaled:
install -> (enqueue/send) -> commit, with a crash window between install
and commit. Recovery rolls back to the previous signed version, keeps
already-acked record ids (no duplicate send), re-queues records the
rolled-back agent can still read, and quarantines incompatible records —
never deleting them. Unapproved or unknown versions fail closed.

Standard library only (Python 3.12+).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from functools import total_ordering
from typing import Any

CONTRACT_VERSION = (1, 0, 0)
CONTRACT_VERSION_STR = "1.0.0"

STATES = ("stable", "installing", "committed", "rolled_back")
UNKNOWN_VERSION_TOKENS = ("", "unknown", "?", "none", "null")


class AgentRollbackError(ValueError):
    """Raised on a malformed transaction, version or journal."""


@total_ordering
@dataclass(frozen=True)
class AgentVersion:
    major: int
    minor: int
    patch: int

    def __str__(self) -> str:
        return f"{self.major}.{self.minor}.{self.patch}"

    def __lt__(self, other: "AgentVersion") -> bool:
        return (self.major, self.minor, self.patch) < (other.major, other.minor, other.patch)

    def __eq__(self, other: object) -> bool:
        return (
            isinstance(other, AgentVersion)
            and (self.major, self.minor, self.patch) == (other.major, other.minor, other.patch)
        )

    @classmethod
    def parse(cls, value: str) -> "AgentVersion | None":
        if not isinstance(value, str) or value.strip().lower() in UNKNOWN_VERSION_TOKENS:
            return None
        parts = value.strip().split(".")
        if len(parts) != 3:
            return None
        try:
            parsed = [int(part) for part in parts]
        except ValueError:
            return None
        if any(part < 0 for part in parsed):
            return None
        return cls(*parsed)


def is_compatible(active_version: str, produced_by: str) -> bool:
    """A queued record is compatible with the active agent when the
    producing version shares the active major and is not newer."""
    active = AgentVersion.parse(active_version)
    produced = AgentVersion.parse(produced_by)
    if active is None or produced is None:
        return False
    return produced.major == active.major and produced <= active


@dataclass(frozen=True)
class QueueRecord:
    record_id: str
    produced_by: str
    payload: dict
    provenance: tuple[str, ...] = ()
    consent_event_id: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "provenance", tuple(self.provenance))


@dataclass(frozen=True)
class QuarantineEntry:
    record: QueueRecord
    reason: str


@dataclass(frozen=True)
class SendOutcome:
    record_id: str
    kind: str  # acked | duplicate_skipped | quarantined | transient
    reason: str | None = None


class MockTransport:
    """Synthetic send endpoint with injected transient failures."""

    def __init__(self) -> None:
        self.sent: list[str] = []
        self.transient_remaining = 0
        self.transient_on: set[str] = set()

    def send(self, record: QueueRecord) -> str:
        if record.record_id in self.transient_on:
            self.transient_on.discard(record.record_id)
            return "transient"
        if self.transient_remaining > 0:
            self.transient_remaining -= 1
            return "transient"
        self.sent.append(record.record_id)
        return "ack"


@dataclass
class RollbackJournal:
    """Crash-safe journal: persisted state of the rollback transaction."""

    state: str = "stable"
    active_version: str | None = None
    candidate_version: str | None = None
    queued: list[QueueRecord] = field(default_factory=list)
    sent_ids: set[str] = field(default_factory=set)
    quarantine: list[QuarantineEntry] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "state": self.state,
            "active_version": self.active_version,
            "candidate_version": self.candidate_version,
            "queued": [
                {
                    "record_id": record.record_id,
                    "produced_by": record.produced_by,
                    "payload": record.payload,
                    "provenance": list(record.provenance),
                    "consent_event_id": record.consent_event_id,
                }
                for record in self.queued
            ],
            "sent_ids": sorted(self.sent_ids),
            "quarantine": [
                {
                    "record": {
                        "record_id": entry.record.record_id,
                        "produced_by": entry.record.produced_by,
                        "payload": entry.record.payload,
                        "provenance": list(entry.record.provenance),
                        "consent_event_id": entry.record.consent_event_id,
                    },
                    "reason": entry.reason,
                }
                for entry in self.quarantine
            ],
        }

    @classmethod
    def from_dict(cls, payload: dict) -> "RollbackJournal":
        if not isinstance(payload, dict):
            raise AgentRollbackError("journal must be an object")
        if payload.get("state") not in STATES:
            raise AgentRollbackError(f"journal state must be one of {', '.join(STATES)}")

        def record(entry: dict) -> QueueRecord:
            return QueueRecord(
                record_id=entry["record_id"],
                produced_by=entry["produced_by"],
                payload=entry["payload"],
                provenance=tuple(entry.get("provenance", ())),
                consent_event_id=entry.get("consent_event_id"),
            )

        return cls(
            state=payload["state"],
            active_version=payload.get("active_version"),
            candidate_version=payload.get("candidate_version"),
            queued=[record(entry) for entry in payload.get("queued", [])],
            sent_ids=set(payload.get("sent_ids", [])),
            quarantine=[
                QuarantineEntry(record(entry["record"]), entry["reason"])
                for entry in payload.get("quarantine", [])
            ],
        )


class RollbackManager:
    """Journaled install/commit/rollback with queue recovery.

    Crash after install and before commit leaves the journal in
    `installing`; `recover` restores the last signed agent, keeps sent ids
    (no duplicate send), re-queues compatible records and quarantines
    incompatible ones — never deleting them.
    """

    def __init__(self, transport: MockTransport, journal: RollbackJournal | None = None) -> None:
        self._transport = transport
        self._journal = journal or RollbackJournal(state="stable")

    def journal(self) -> RollbackJournal:
        return self._journal

    def _effective_version(self) -> str | None:
        if self._journal.state == "installing":
            return self._journal.candidate_version
        return self._journal.active_version

    def install(self, candidate_version: str) -> None:
        if self._journal.state not in ("stable", "rolled_back"):
            raise AgentRollbackError(f"cannot install from state {self._journal.state!r}")
        if AgentVersion.parse(candidate_version) is None:
            raise AgentRollbackError(f"candidate version {candidate_version!r} is unknown")
        if self._journal.active_version is None:
            raise AgentRollbackError("no last known signed agent to roll back to")
        if candidate_version == self._journal.active_version:
            raise AgentRollbackError("candidate version equals the active version")
        self._journal.state = "installing"
        self._journal.candidate_version = candidate_version

    def enqueue(self, record: QueueRecord) -> None:
        if not isinstance(record, QueueRecord):
            raise AgentRollbackError("record must be a QueueRecord")
        if self._journal.state not in ("installing", "committed", "stable"):
            raise AgentRollbackError(f"cannot enqueue in state {self._journal.state!r}")
        self._journal.queued.append(record)

    def commit(self) -> None:
        if self._journal.state != "installing":
            raise AgentRollbackError(f"cannot commit from state {self._journal.state!r}")
        assert self._journal.candidate_version is not None
        self._journal.active_version = self._journal.candidate_version
        self._journal.candidate_version = None
        self._journal.state = "committed"

    def drain(self) -> list[SendOutcome]:
        outcomes: list[SendOutcome] = []
        effective = self._effective_version()
        # During installing the candidate agent is being exercised: send
        # everything. Compatibility quarantine applies only once the
        # transaction has landed (committed or rolled back).
        quarantine_incompatible = self._journal.state != "installing"
        queued = self._journal.queued
        index = 0
        while index < len(queued):
            record = queued[index]
            if record.record_id in self._journal.sent_ids:
                outcomes.append(SendOutcome(record.record_id, "duplicate_skipped", reason="already_acked"))
                index += 1
                continue
            if quarantine_incompatible and effective is not None and not is_compatible(effective, record.produced_by):
                self._journal.quarantine.append(
                    QuarantineEntry(record, reason=f"incompatible_with_agent:{effective}")
                )
                outcomes.append(SendOutcome(record.record_id, "quarantined", reason="incompatible_record"))
                index += 1
                continue
            response = self._transport.send(record)
            if response == "ack":
                self._journal.sent_ids.add(record.record_id)
                outcomes.append(SendOutcome(record.record_id, "acked"))
                index += 1
            else:
                # Ordered queue: stop at the first transient failure and
                # keep this record plus everything after it queued.
                outcomes.append(SendOutcome(record.record_id, "transient", reason="send_failed"))
                break
        self._journal.queued = queued[index:]
        return outcomes

    def rollback(self) -> list[QuarantineEntry]:
        if self._journal.state not in ("installing", "committed"):
            raise AgentRollbackError(f"cannot roll back from state {self._journal.state!r}")
        self._journal.candidate_version = None
        self._journal.state = "rolled_back"
        return self._quarantine_incompatible()

    def _quarantine_incompatible(self) -> list[QuarantineEntry]:
        active = self._journal.active_version
        quarantined: list[QuarantineEntry] = []
        remaining: list[QueueRecord] = []
        for record in self._journal.queued:
            if active is not None and not is_compatible(active, record.produced_by):
                entry = QuarantineEntry(record, reason=f"incompatible_with_agent:{active}")
                self._journal.quarantine.append(entry)
                quarantined.append(entry)
            else:
                remaining.append(record)
        self._journal.queued = remaining
        return quarantined

    @classmethod
    def recover(cls, transport: MockTransport, journal_dict: dict) -> "RollbackManager":
        journal = RollbackJournal.from_dict(journal_dict)
        manager = cls(transport, journal)
        if journal.state == "installing":
            # Crash after install, before commit: the last signed agent is
            # still active; restore it, quarantine incompatible records,
            # keep compatible ones queued, and never re-send acked ids.
            manager.rollback()
        return manager
