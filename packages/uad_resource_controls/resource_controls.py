"""Resource controls contract (#306, UAD-E03-WP08-T01).

Enforces documented worker concurrency, time, I/O and queue bounds with
cancellation and observable budget exhaustion. No compute workloads: passive
discovery only — workload/compute adapters are refused, never scheduled.

Platform enforcement (hard, fail-closed) versus best-effort measurement
(soft, observed-only):

- platform-enforced: worker concurrency, adapter time (cancellation),
  queue depth, workload refusal;
- best-effort measured: I/O bytes, CPU percent, RSS — threshold crossings
  are recorded as observable budget-exhaustion events and never crash a run.

Hot and battery-constrained modes skip adapters safely before any budget is
consumed. The clock and all thresholds are injectable, so every behavior is
deterministic in tests. Standard library only (Python 3.12+).
"""
from __future__ import annotations

import time as _time
from dataclasses import dataclass, field
from typing import Any, Callable

CONTRACT_VERSION = (1, 0, 0)
CONTRACT_VERSION_STR = "1.0.0"

MODES = ("normal", "hot", "battery_constrained")
PASSIVE_KIND = "passive"
WORKLOAD_KINDS = ("workload", "compute")

DEFAULT_BACKOFF_BASE = 1.0
DEFAULT_BACKOFF_CAP = 60.0

#: Which bounds are platform-enforced (hard) vs best-effort (measured).
ENFORCED_KINDS = ("concurrency", "time", "queue", "workload")
MEASURED_KINDS = ("io", "cpu", "rss")


class ResourceControlError(ValueError):
    """Raised on a hard bound violation (platform-enforced)."""


class TransientAdapterError(Exception):
    """Raised by an adapter to signal a retryable failure."""


@dataclass(frozen=True)
class ResourceBudget:
    """Documented bounds; cpu/rss/io thresholds are best-effort."""

    max_workers: int = 4
    timeout_seconds: float = 30.0
    max_io_bytes: int = 10_000_000
    max_queue_depth: int = 32
    max_cpu_percent: int | None = 80
    max_rss_mb: int | None = 2048


@dataclass(frozen=True)
class BudgetExhaustion:
    """An observable exhaustion event: what crossed which bound, when."""

    kind: str  # concurrency | time | io | queue | cpu | rss
    limit: Any
    observed: Any
    detail: str = ""
    at: float = 0.0


@dataclass(frozen=True)
class RunOutcome:
    kind: str  # completed | timeout_cancelled | retry_wait | skipped_hot | skipped_battery | refused_workload
    adapter_id: str
    delay_seconds: float = 0.0
    detail: str | None = None


@dataclass
class AdapterMetrics:
    io_bytes: int = 0
    cpu_percent: int = 0
    rss_mb: int = 0


def backoff_seconds(attempt_number: int, *, base: float = DEFAULT_BACKOFF_BASE, cap: float = DEFAULT_BACKOFF_CAP) -> float:
    """Capped exponential backoff for the next (1-based) attempt."""
    return min(cap, base * (2 ** (attempt_number - 1)))


class ResourceController:
    """Bounds enforcement + observable exhaustion for passive adapters."""

    def __init__(self, budget: ResourceBudget | None = None, *, clock: Callable[[], float] | None = None) -> None:
        self._budget = budget or ResourceBudget()
        self._clock = clock or _time.monotonic
        self._mode = "normal"
        self._workers = 0
        self._queue: list[str] = []
        self._attempts: dict[str, int] = {}
        self._exhaustions: list[BudgetExhaustion] = []
        self._io_total = 0

    @property
    def mode(self) -> str:
        return self._mode

    def set_mode(self, mode: str) -> None:
        if mode not in MODES:
            raise ResourceControlError(f"mode must be one of {', '.join(MODES)}")
        self._mode = mode

    @property
    def active_workers(self) -> int:
        return self._workers

    @property
    def queued(self) -> tuple[str, ...]:
        return tuple(self._queue)

    def exhaustion_log(self) -> tuple[BudgetExhaustion, ...]:
        return tuple(self._exhaustions)

    def _exhaust(self, kind: str, limit: Any, observed: Any, detail: str = "") -> None:
        self._exhaustions.append(BudgetExhaustion(kind, limit, observed, detail, at=self._clock()))

    def acquire_slot(self) -> None:
        if self._workers >= self._budget.max_workers:
            self._exhaust("concurrency", self._budget.max_workers, self._workers + 1, "worker_slot_denied")
            raise ResourceControlError("concurrency_exhausted")
        self._workers += 1

    def release_slot(self) -> None:
        if self._workers <= 0:
            raise ResourceControlError("no worker slot to release")
        self._workers -= 1

    def enqueue(self, task_id: str) -> None:
        if not isinstance(task_id, str) or not task_id:
            raise ResourceControlError("task_id must be a non-empty string")
        if len(self._queue) >= self._budget.max_queue_depth:
            self._exhaust("queue", self._budget.max_queue_depth, len(self._queue) + 1, f"task {task_id!r} denied")
            raise ResourceControlError("queue_exhausted")
        self._queue.append(task_id)

    def run_adapter(
        self,
        adapter_id: str,
        work_fn: Callable[[], AdapterMetrics | None],
        *,
        kind: str = PASSIVE_KIND,
    ) -> RunOutcome:
        """Run one passive adapter under the documented bounds.

        - hot/battery-constrained mode: skip safely, the adapter never runs;
        - workload/compute kinds: refused, never scheduled;
        - time bound: platform-enforced cancellation when the adapter's
          simulated elapsed time exceeds the budget timeout;
        - transient adapter failures: capped exponential backoff via
          retry_wait outcomes (the caller owns the timer, this never sleeps);
        - io/cpu/rss thresholds: best-effort — measured, recorded as
          observable exhaustion events, never crashing the run.
        """
        if not isinstance(adapter_id, str) or not adapter_id:
            raise ResourceControlError("adapter_id must be a non-empty string")
        if self._mode == "hot":
            return RunOutcome("skipped_hot", adapter_id, detail="hot mode: adapter skipped safely")
        if self._mode == "battery_constrained":
            return RunOutcome("skipped_battery", adapter_id, detail="battery-constrained mode: adapter skipped safely")
        if kind in WORKLOAD_KINDS:
            self._exhaust("workload", kind, "refused", "no compute workloads")
            return RunOutcome("refused_workload", adapter_id, detail="workload adapters are never scheduled")

        self.acquire_slot()
        try:
            start = self._clock()
            attempt = self._attempts.get(adapter_id, 0) + 1
            self._attempts[adapter_id] = attempt
            try:
                metrics = work_fn()
            except TransientAdapterError:
                delay = backoff_seconds(attempt + 1)
                return RunOutcome("retry_wait", adapter_id, delay_seconds=delay, detail="transient_failure")

            elapsed = self._clock() - start
            if elapsed > self._budget.timeout_seconds:
                self._exhaust("time", self._budget.timeout_seconds, elapsed, "adapter cancelled")
                return RunOutcome("timeout_cancelled", adapter_id, detail=f"elapsed {elapsed:g}s > timeout")

            metrics = metrics or AdapterMetrics()
            self._io_total += metrics.io_bytes
            if self._io_total > self._budget.max_io_bytes:
                self._exhaust("io", self._budget.max_io_bytes, self._io_total, "best-effort measurement")
            if self._budget.max_cpu_percent is not None and metrics.cpu_percent > self._budget.max_cpu_percent:
                self._exhaust("cpu", self._budget.max_cpu_percent, metrics.cpu_percent, "best-effort measurement")
            if self._budget.max_rss_mb is not None and metrics.rss_mb > self._budget.max_rss_mb:
                self._exhaust("rss", self._budget.max_rss_mb, metrics.rss_mb, "best-effort measurement")

            self._attempts.pop(adapter_id, None)
            return RunOutcome("completed", adapter_id)
        finally:
            self.release_slot()
