"""Common collector interface contract: probe, collect, cancel, health.

Defines the versioned operation surface every passive collector adapter must
implement. The surface carries bounded typed results, a deadline/cancellation
context, explicit backpressure and partial-data states, and a crisp
timeout-vs-unsupported distinction. Standard library only (Python 3.12+).
"""

from __future__ import annotations

import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from enum import Enum
from typing import Any

CONTRACT_VERSION = (1, 0, 0)
CONTRACT_VERSION_STR = "1.0.0"

# Default resource ceilings for a passive collection operation.
DEFAULT_MAX_RECORDS = 100
DEFAULT_MAX_PAYLOAD_BYTES = 1024 * 1024


class OperationStatus(str, Enum):
    """Completion status for a bounded collector operation.

    ``TIMEOUT`` and ``UNSUPPORTED`` are deliberately distinct: a timeout is a
    retryable resource/deadline condition, while unsupported is a permanent
    capability gap of the adapter.
    """

    OK = "ok"
    PARTIAL = "partial"
    TIMEOUT = "timeout"
    CANCELLED = "cancelled"
    UNSUPPORTED = "unsupported"
    BACKPRESSURE = "backpressure"
    ERROR = "error"


class CollectorState(str, Enum):
    """Lifecycle state reported through ``health()``."""

    IDLE = "idle"
    PROBING = "probing"
    COLLECTING = "collecting"
    CANCELLED = "cancelled"
    UNHEALTHY = "unhealthy"


class CollectorContractError(Exception):
    """Base error for the common collector interface."""


class CollectorTimeoutError(TimeoutError):
    """Raised when an operation exceeds its deadline. Retryable."""


class UnsupportedOperationError(CollectorContractError):
    """Raised when a capability is not implemented by the adapter. Not retryable."""


class CollectorCancelledError(CollectorContractError):
    """Raised when an operation observes a cancellation request."""


class BackpressureError(CollectorContractError):
    """Raised when the downstream sink is saturated and cannot accept more records."""


@dataclass(frozen=True)
class Bounds:
    """Resource ceilings applied to a collection operation."""

    max_records: int = DEFAULT_MAX_RECORDS
    max_payload_bytes: int = DEFAULT_MAX_PAYLOAD_BYTES

    def __post_init__(self) -> None:
        if self.max_records < 0:
            raise ValueError("max_records must be >= 0")
        if self.max_payload_bytes < 0:
            raise ValueError("max_payload_bytes must be >= 0")


@dataclass(frozen=True)
class CollectorContext:
    """Deadline and cancellation signals for a single operation.

    ``deadline`` is a monotonic-clock timestamp in seconds (the same clock as
    ``time.monotonic()``); ``None`` means no deadline.
    """

    deadline: float | None = None
    cancelled: bool = False

    def remaining(self, now: float | None = None) -> float | None:
        """Seconds left before the deadline, or ``None`` without a deadline."""
        if self.deadline is None:
            return None
        return max(0.0, self.deadline - (time.monotonic() if now is None else now))

    @property
    def expired(self) -> bool:
        """True when the deadline has already passed."""
        remaining = self.remaining()
        return remaining is not None and remaining <= 0.0

    def raise_if_cancelled(self) -> None:
        """Raise :class:`CollectorCancelledError` if a cancellation is pending."""
        if self.cancelled:
            raise CollectorCancelledError("operation cancelled")

    @classmethod
    def with_deadline(
        cls, timeout_seconds: float | None, *, now: float | None = None
    ) -> "CollectorContext":
        """Build a context whose deadline is ``timeout_seconds`` from ``now``."""
        if timeout_seconds is None:
            return cls(deadline=None)
        if timeout_seconds < 0:
            raise ValueError("timeout_seconds must be >= 0 or None")
        base = time.monotonic() if now is None else now
        return cls(deadline=base + timeout_seconds)


@dataclass(frozen=True)
class ProbeResult:
    """Capability discovery result. Probe is read-only and side-effect free."""

    status: OperationStatus
    supported: tuple[str, ...] = ()
    unsupported: tuple[str, ...] = ()
    side_effects: bool = False

    def __post_init__(self) -> None:
        if self.side_effects:
            raise CollectorContractError("probe must be side-effect free")


@dataclass(frozen=True)
class CollectResult:
    """Bounded collection result with explicit partial/truncation flags."""

    status: OperationStatus
    records: tuple[Any, ...] = ()
    partial: bool = False
    truncated: bool = False

    @property
    def record_count(self) -> int:
        return len(self.records)


@dataclass(frozen=True)
class CancelResult:
    """Outcome of a cancellation request."""

    status: OperationStatus
    acknowledged: bool = True


@dataclass(frozen=True)
class HealthResult:
    """Collector health and lifecycle state."""

    state: CollectorState
    status: OperationStatus = OperationStatus.OK
    detail: str = ""


def raise_for_status(status: OperationStatus) -> None:
    """Raise the canonical exception for a non-OK operation status."""
    if status is OperationStatus.OK:
        return
    if status is OperationStatus.TIMEOUT:
        raise CollectorTimeoutError("operation timed out")
    if status is OperationStatus.CANCELLED:
        raise CollectorCancelledError("operation cancelled")
    if status is OperationStatus.UNSUPPORTED:
        raise UnsupportedOperationError("capability unsupported")
    if status is OperationStatus.BACKPRESSURE:
        raise BackpressureError("downstream sink saturated")
    if status is OperationStatus.ERROR:
        raise CollectorContractError("collector reported an error")


class Collector(ABC):
    """Common passive collector contract (probe / collect / cancel / health)."""

    @abstractmethod
    def probe(self, ctx: CollectorContext | None = None) -> ProbeResult:
        """Discover supported capabilities. MUST be side-effect free."""

    @abstractmethod
    def collect(
        self,
        ctx: CollectorContext | None = None,
        bounds: Bounds | None = None,
    ) -> CollectResult:
        """Collect observations honoring deadline, cancellation, and backpressure."""

    @abstractmethod
    def cancel(self) -> CancelResult:
        """Request cancellation of an in-flight collect. Must be idempotent."""

    @abstractmethod
    def health(self) -> HealthResult:
        """Report the current lifecycle state."""
