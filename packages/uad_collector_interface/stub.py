"""Reference stub implementing the common collector contract for synthetic tests."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .interface import (
    Bounds,
    CancelResult,
    CollectResult,
    Collector,
    CollectorContext,
    CollectorState,
    HealthResult,
    OperationStatus,
    ProbeResult,
)


@dataclass
class StubCollector(Collector):
    """Deterministic, side-effect-free synthetic collector.

    Behavior knobs exercise each contract path: ``backpressure``, ``partial``,
    ``truncated``, ``collect_status``, and cancellation/deadline via the
    supplied :class:`CollectorContext`.
    """

    supported: tuple[str, ...] = ("host", "cpu", "os")
    unsupported: tuple[str, ...] = ()
    records: tuple[dict[str, Any], ...] = ()
    collect_status: OperationStatus = OperationStatus.OK
    partial: bool = False
    truncated: bool = False
    backpressure: bool = False
    _cancelled: bool = field(default=False, init=False)
    _probe_calls: int = field(default=0, init=False)

    def probe(self, ctx: CollectorContext | None = None) -> ProbeResult:
        """Report capabilities without mutating any collected or target state."""
        self._probe_calls += 1
        return ProbeResult(
            status=OperationStatus.OK,
            supported=self.supported,
            unsupported=self.unsupported,
            side_effects=False,
        )

    def collect(
        self,
        ctx: CollectorContext | None = None,
        bounds: Bounds | None = None,
    ) -> CollectResult:
        ctx = ctx if ctx is not None else CollectorContext()
        bounds = bounds if bounds is not None else Bounds()

        if self.collect_status is OperationStatus.UNSUPPORTED:
            return CollectResult(status=OperationStatus.UNSUPPORTED)

        if self.backpressure:
            return CollectResult(status=OperationStatus.BACKPRESSURE)

        if ctx.cancelled or self._cancelled:
            return CollectResult(status=OperationStatus.CANCELLED)

        if ctx.expired:
            return CollectResult(status=OperationStatus.TIMEOUT)

        records = self.records
        truncated = self.truncated or len(records) > bounds.max_records
        emitted = records[: bounds.max_records]
        partial = self.partial or truncated

        return CollectResult(
            status=OperationStatus.PARTIAL if partial else self.collect_status,
            records=emitted,
            partial=partial,
            truncated=truncated,
        )

    def cancel(self) -> CancelResult:
        self._cancelled = True
        return CancelResult(status=OperationStatus.OK, acknowledged=True)

    def health(self) -> HealthResult:
        if self._cancelled:
            return HealthResult(state=CollectorState.CANCELLED, status=OperationStatus.OK)
        if self.backpressure:
            return HealthResult(
                state=CollectorState.UNHEALTHY,
                status=OperationStatus.BACKPRESSURE,
                detail="downstream sink saturated",
            )
        return HealthResult(state=CollectorState.IDLE, status=OperationStatus.OK)
