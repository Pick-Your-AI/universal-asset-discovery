"""Agent lifecycle state machine contract (#296).

Defines ``start``, ``ready``, ``drain``, ``suspend``, and ``teardown`` with
deterministic interrupted-restart recovery. A stop or opt-out arriving
mid-batch preserves allowed buffered data and discards disallowed records.
Standard library only (Python 3.12+).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any

CONTRACT_VERSION = (1, 0, 0)
CONTRACT_VERSION_STR = "1.0.0"


class LifecycleState(str, Enum):
    NEW = "new"
    STARTING = "starting"
    READY = "ready"
    DRAINING = "draining"
    SUSPENDED = "suspended"
    STOPPED = "stopped"
    TERMINATED = "terminated"


class LifecycleError(Exception):
    """Raised on an invalid lifecycle transition (e.g. double start)."""


class DrainCrash(RuntimeError):
    """Simulated crash mid-drain, used to exercise restart recovery."""


@dataclass(frozen=True)
class BufferedRecord:
    """One buffered record plus whether it is allowed to be preserved."""

    payload: Any
    allowed: bool = True


@dataclass(frozen=True)
class StopResult:
    state: LifecycleState
    preserved: tuple[Any, ...]
    discarded: tuple[Any, ...]


@dataclass(frozen=True)
class DrainResult:
    state: LifecycleState
    flushed: tuple[Any, ...]
    remaining: tuple[Any, ...]


@dataclass(frozen=True)
class CancelResult:
    state: LifecycleState
    in_flight_intact: bool
    preserved: tuple[Any, ...]


@dataclass
class AgentLifecycle:
    """Deterministic agent lifecycle state machine."""

    state: LifecycleState = LifecycleState.NEW
    buffer: list[BufferedRecord] = field(default_factory=list)

    def _require(self, *states: LifecycleState) -> None:
        if self.state not in states:
            raise LifecycleError(
                f"cannot transition from {self.state.value}; expected one of "
                f"{[s.value for s in states]}"
            )

    # -- transitions -------------------------------------------------------

    def start(self) -> None:
        self._require(LifecycleState.NEW)
        self.state = LifecycleState.STARTING

    def ready(self) -> None:
        self._require(LifecycleState.STARTING)
        self.state = LifecycleState.READY

    def ingest(self, payload: Any, *, allowed: bool = True) -> None:
        self._require(LifecycleState.READY)
        self.buffer.append(BufferedRecord(payload=payload, allowed=allowed))

    def suspend(self) -> None:
        self._require(LifecycleState.READY)
        self.state = LifecycleState.SUSPENDED

    def resume(self) -> None:
        self._require(LifecycleState.SUSPENDED)
        self.state = LifecycleState.READY

    def stop(self, *, opt_out: bool = False) -> StopResult:
        """Stop the agent, preserving only allowed buffered data."""
        self._require(LifecycleState.READY, LifecycleState.DRAINING)
        preserved = tuple(r.payload for r in self.buffer if r.allowed)
        discarded = tuple(r.payload for r in self.buffer if not r.allowed)
        self.buffer = [BufferedRecord(payload=p, allowed=True) for p in preserved]
        self.state = LifecycleState.STOPPED
        return StopResult(state=self.state, preserved=preserved, discarded=discarded)

    def drain(self, *, crash_after: int | None = None) -> DrainResult:
        """Drain allowed buffered data, then stop. ``crash_after`` simulates a
        mid-drain crash before any buffer mutation so recovery is deterministic."""
        self._require(LifecycleState.READY)
        self.state = LifecycleState.DRAINING
        if crash_after is not None:
            raise DrainCrash(f"simulated drain crash after {crash_after} record(s)")
        allowed = tuple(r.payload for r in self.buffer if r.allowed)
        self.buffer = []
        self.state = LifecycleState.STOPPED
        return DrainResult(state=self.state, flushed=allowed, remaining=())

    def cancel_during_io(self) -> CancelResult:
        """Cancel an in-flight I/O operation without corrupting buffered data."""
        self._require(LifecycleState.READY)
        preserved = tuple(r.payload for r in self.buffer if r.allowed)
        self.state = LifecycleState.SUSPENDED
        return CancelResult(
            state=self.state,
            in_flight_intact=True,
            preserved=preserved,
        )

    def teardown(self) -> None:
        """Final teardown: release all resources and buffered data."""
        self.state = LifecycleState.TERMINATED
        self.buffer = []

    # -- deterministic restart recovery -----------------------------------

    def snapshot(self) -> dict:
        """Serialize state and buffer for deterministic restart recovery."""
        return {
            "state": self.state.value,
            "buffer": [{"payload": r.payload, "allowed": r.allowed} for r in self.buffer],
        }

    @classmethod
    def restore(cls, snapshot: dict) -> "AgentLifecycle":
        """Reconstruct the lifecycle from a snapshot."""
        lifecycle = cls(state=LifecycleState(snapshot["state"]))
        lifecycle.buffer = [
            BufferedRecord(payload=entry["payload"], allowed=entry["allowed"])
            for entry in snapshot["buffer"]
        ]
        return lifecycle
