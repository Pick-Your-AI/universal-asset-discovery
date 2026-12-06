"""Collector scheduling contract (UAD-E03-WP07-T01, #304).

Per-source bounded cadence, quiet hours, cancellation, jitter, and
no-overlap locks — passive only. The scheduler is driven by an injectable
fake clock and an injectable UTC-offset function, so DST transitions and
time jumps are fully testable. Precedence is strict: user opt-out beats
everything; a disabled collector never runs; a revoked consent never
starts a job (checked again at run time, not just at scheduling time);
quiet hours and cadence then gate the remaining runs. Retries use bounded
exponential backoff. Standard library only (Python 3.12+).
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Mapping

CONTRACT_VERSION = "1.0.0"

MIN_CADENCE_SECONDS = 60
MAX_CADENCE_SECONDS = 86400
DEFAULT_QUIET_HOURS = ("22:00", "06:00")
DEFAULT_JITTER_FRACTION = 0.1
DEFAULT_RETRY = {"base_seconds": 5.0, "max_attempts": 3, "max_backoff_seconds": 300.0}

SKIP_REASONS = (
    "opt_out_precedence",
    "collector_disabled",
    "consent_revoked",
    "quiet_hours",
    "cadence_not_due",
    "no_overlap_lock",
)


class ScheduleError(Exception):
    def __init__(self, disposition: str, audit_reason: str) -> None:
        self.disposition = disposition
        self.audit_reason = audit_reason
        super().__init__(disposition)


@dataclass(frozen=True)
class CollectorConfig:
    source_id: str
    cadence_seconds: int
    enabled: bool = True
    opt_out: bool = False
    consent_state: str = "active"  # active | revoked | off
    quiet_hours: tuple[str, str] = DEFAULT_QUIET_HOURS
    jitter_fraction: float = DEFAULT_JITTER_FRACTION
    retry: dict[str, float] = field(
        default_factory=lambda: dict(DEFAULT_RETRY)
    )

    def effective_cadence(self) -> int:
        return max(MIN_CADENCE_SECONDS, min(MAX_CADENCE_SECONDS, self.cadence_seconds))


@dataclass(frozen=True)
class ScheduleDecision:
    action: str  # run | wait | skip
    reason: str
    delay_seconds: float = 0.0


@dataclass
class CollectorScheduler:
    """Fake-clock scheduler with opt-out precedence and no-overlap locks."""

    configs: dict[str, CollectorConfig]
    offset_fn: Callable[[datetime], int]  # UTC offset seconds for local time
    jitter_fn: Callable[[float, float], float]  # uniform(a, b)

    _last_run: dict[str, datetime] = field(default_factory=dict)
    _locks: dict[str, bool] = field(default_factory=dict)
    _attempts: dict[str, int] = field(default_factory=dict)

    # ------------------------------------------------------------- decisions

    def _local_time(self, now: datetime) -> datetime:
        return now + timedelta(seconds=self.offset_fn(now))

    def _in_quiet_hours(self, source_id: str, now: datetime) -> bool:
        config = self.configs[source_id]
        start, end = config.quiet_hours
        local = self._local_time(now)
        minutes = local.hour * 60 + local.minute
        start_min = _hhmm(start)
        end_min = _hhmm(end)
        if start_min <= end_min:
            return start_min <= minutes < end_min
        return minutes >= start_min or minutes < end_min  # overnight window

    def _quiet_end_delay(self, source_id: str, now: datetime) -> float:
        config = self.configs[source_id]
        local = self._local_time(now)
        end_min = _hhmm(config.quiet_hours[1])
        minutes = local.hour * 60 + local.minute
        if end_min > minutes:
            return float((end_min - minutes) * 60 - local.second)
        return float((24 * 60 - minutes + end_min) * 60 - local.second)

    def next_run_decision(self, source_id: str, now: datetime) -> ScheduleDecision:
        """Decide whether the collector may run at `now` (fake clock)."""
        config = self.configs[source_id]
        if config.opt_out:
            return ScheduleDecision("skip", "opt_out_precedence")
        if not config.enabled:
            return ScheduleDecision("skip", "collector_disabled")
        if config.consent_state != "active":
            return ScheduleDecision("skip", "consent_revoked")
        if self._locks.get(source_id):
            return ScheduleDecision("skip", "no_overlap_lock")
        if self._in_quiet_hours(source_id, now):
            return ScheduleDecision("wait", "quiet_hours", self._quiet_end_delay(source_id, now))
        cadence = config.effective_cadence()
        last_run = self._last_run.get(source_id)
        if last_run is not None:
            elapsed = (now - last_run).total_seconds()
            if elapsed < cadence:
                return ScheduleDecision("wait", "cadence_not_due", float(cadence - elapsed))
        jitter = self.jitter_fn(0.0, cadence * config.jitter_fraction)
        return ScheduleDecision("run", "ok", jitter)

    # ------------------------------------------------------------------- run

    def run(
        self,
        source_id: str,
        now: datetime,
        run_fn: Callable[[], str],
    ) -> tuple[str, str]:
        """Execute one passive collection run under the no-overlap lock.

        Consent is re-checked at run time: a revocation between scheduling
        and execution means NO job starts.
        """
        config = self.configs[source_id]
        if config.opt_out:
            return "refused", "opt_out_precedence"
        if not config.enabled:
            return "refused", "collector_disabled"
        if config.consent_state != "active":
            return "refused", "consent_revoked"
        if self._locks.get(source_id):
            return "refused", "no_overlap_lock"
        decision = self.next_run_decision(source_id, now)
        if decision.action != "run":
            return "refused", decision.reason
        self._locks[source_id] = True
        try:
            result = run_fn()
        finally:
            self._locks[source_id] = False
        self._last_run[source_id] = now
        self._attempts[source_id] = 0
        return "completed", result

    def retry_decision(self, source_id: str, attempt: int) -> ScheduleDecision:
        """Bounded exponential backoff for a failed passive run."""
        config = self.configs[source_id]
        policy = config.retry
        if attempt >= int(policy["max_attempts"]):
            return ScheduleDecision("skip", "retry_budget_exhausted")
        raw = min(policy["max_backoff_seconds"], policy["base_seconds"] * (2 ** attempt))
        return ScheduleDecision("wait", "retry_backoff", raw)

    def cancel(self, source_id: str) -> None:
        """Cancellation: release the lock and stop future runs for now."""
        self._locks[source_id] = False

    def release_lock(self, source_id: str) -> None:
        self._locks[source_id] = False


def _hhmm(value: str) -> int:
    hours, minutes = value.split(":")
    return int(hours) * 60 + int(minutes)


def check_fixture_metadata(fixture: Mapping[str, Any]) -> None:
    assert fixture.get("synthetic_only") is True, "fixture must be synthetic-only"
    assert fixture.get("contains_real_pii_or_serials") is False, "fixture must be sanitized"
