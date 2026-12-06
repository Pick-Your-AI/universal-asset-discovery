"""Tests for packages/uad_resource_controls/.

Covers UAD-E03-WP08-T01: documented worker concurrency, time, I/O and queue
bounds with cancellation and observable budget exhaustion; no compute
workloads; platform enforcement vs best-effort measurement; slow-adapter
timeout, backoff triggering and hot/battery-constrained safe skips.
Table-driven over tests/fixtures/planning/e03/resource-controls.json.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from uad_resource_controls import (
    AdapterMetrics,
    ResourceBudget,
    ResourceControlError,
    ResourceController,
    TransientAdapterError,
    backoff_seconds,
)

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "resource-controls.json"
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CASES = FIXTURE["cases"]
BUDGET = ResourceBudget(**FIXTURE["budget"])


def _clock() -> list:
    return [0.0]


def _work_fn(adapter: dict, clock: list, calls: list) -> callable:
    def work() -> AdapterMetrics | None:
        calls.append(adapter["adapter_id"])
        if adapter.get("transient"):
            raise TransientAdapterError("synthetic transient failure")
        clock[0] += adapter["advance"]
        metrics = adapter["metrics"]
        return AdapterMetrics(**metrics) if metrics else None

    return work


def test_worker_concurrency_bound() -> None:
    case = next(c for c in CASES if c["case_id"] == "rc-01-worker-concurrency")
    clock = _clock()
    controller = ResourceController(BUDGET, clock=lambda: clock[0])
    for adapter in case["adapters"]:
        outcome = controller.run_adapter(adapter["adapter_id"], _work_fn(adapter, clock, []))
        assert outcome.kind == "completed"
    assert controller.active_workers == 0
    controller.acquire_slot()
    controller.acquire_slot()
    with pytest.raises(ResourceControlError, match="concurrency_exhausted"):
        controller.acquire_slot()
    assert [event.kind for event in controller.exhaustion_log()] == case["expected"]["exhaustion_kinds"]


def test_slow_adapter_times_out_with_cancellation_and_exhaustion() -> None:
    case = next(c for c in CASES if c["case_id"] == "rc-02-slow-adapter-timeout")
    clock = _clock()
    controller = ResourceController(BUDGET, clock=lambda: clock[0])
    calls: list = []
    outcome = controller.run_adapter("slow", _work_fn(case["adapters"][0], clock, calls))
    expected = case["expected"]
    assert outcome.kind == expected["outcomes"][0]
    assert [event.kind for event in controller.exhaustion_log()] == expected["exhaustion_kinds"]
    assert controller.exhaustion_log()[-1].observed == expected["exhaustion_observed"]
    assert controller.active_workers == 0  # slot released after cancellation


def test_backoff_triggers_on_transient_failures() -> None:
    case = next(c for c in CASES if c["case_id"] == "rc-03-backoff-triggers")
    clock = _clock()
    controller = ResourceController(BUDGET, clock=lambda: clock[0])
    expected = case["expected"]
    calls: list = []

    first = controller.run_adapter("flaky", _work_fn(case["adapters"][0], clock, calls))
    assert first.kind == expected["first_outcome"]
    assert first.delay_seconds == expected["first_delay"]

    second = controller.run_adapter("flaky", _work_fn(case["adapters"][0], clock, calls))
    assert second.kind == expected["second_outcome"]
    assert second.delay_seconds == expected["second_delay"]

    def succeed() -> AdapterMetrics:
        calls.append("flaky")
        clock[0] += 1.0
        return AdapterMetrics()

    third = controller.run_adapter("flaky", succeed)
    assert third.kind == expected["success_outcome"]


def test_io_budget_is_best_effort_measurement() -> None:
    case = next(c for c in CASES if c["case_id"] == "rc-04-io-budget-best-effort")
    clock = _clock()
    controller = ResourceController(BUDGET, clock=lambda: clock[0])
    outcomes = [controller.run_adapter(a["adapter_id"], _work_fn(a, clock, [])) for a in case["adapters"]]
    expected = case["expected"]
    assert [outcome.kind for outcome in outcomes] == expected["outcomes"]
    assert [event.kind for event in controller.exhaustion_log()] == expected["exhaustion_kinds"]


def test_cpu_and_rss_thresholds_are_observed_not_blocking() -> None:
    case = next(c for c in CASES if c["case_id"] == "rc-05-cpu-rss-thresholds")
    clock = _clock()
    controller = ResourceController(BUDGET, clock=lambda: clock[0])
    outcome = controller.run_adapter("hotcpu", _work_fn(case["adapters"][0], clock, []))
    expected = case["expected"]
    assert outcome.kind == expected["outcomes"][0]
    assert [event.kind for event in controller.exhaustion_log()] == expected["exhaustion_kinds"]


def test_queue_bound_enforced() -> None:
    case = next(c for c in CASES if c["case_id"] == "rc-06-queue-bound")
    controller = ResourceController(BUDGET)
    for task in case["tasks"][:2]:
        controller.enqueue(task)
    assert list(controller.queued) == case["expected"]["accepted"]
    with pytest.raises(ResourceControlError, match="queue_exhausted"):
        controller.enqueue(case["tasks"][2])
    assert [event.kind for event in controller.exhaustion_log()] == case["expected"]["exhaustion_kinds"]


def test_hot_mode_skips_safely_without_running_adapter() -> None:
    case = next(c for c in CASES if c["case_id"] == "rc-07-hot-mode-skips-safely")
    clock = _clock()
    controller = ResourceController(BUDGET, clock=lambda: clock[0])
    controller.set_mode(case["mode"])
    calls: list = []
    outcome = controller.run_adapter("a-hot", _work_fn(case["adapters"][0], clock, calls))
    expected = case["expected"]
    assert outcome.kind == expected["outcomes"][0]
    assert calls == []  # adapter never ran
    assert controller.exhaustion_log() == ()


def test_battery_constrained_mode_skips_safely() -> None:
    case = next(c for c in CASES if c["case_id"] == "rc-08-battery-constrained-skips-safely")
    clock = _clock()
    controller = ResourceController(BUDGET, clock=lambda: clock[0])
    controller.set_mode(case["mode"])
    calls: list = []
    outcome = controller.run_adapter("a-batt", _work_fn(case["adapters"][0], clock, calls))
    expected = case["expected"]
    assert outcome.kind == expected["outcomes"][0]
    assert calls == []
    assert controller.exhaustion_log() == ()


def test_workload_adapters_are_refused_never_scheduled() -> None:
    case = next(c for c in CASES if c["case_id"] == "rc-09-workload-refused")
    clock = _clock()
    controller = ResourceController(BUDGET, clock=lambda: clock[0])
    calls: list = []
    outcome = controller.run_adapter("fah-work", _work_fn(case["adapters"][0], clock, calls), kind="workload")
    expected = case["expected"]
    assert outcome.kind == expected["outcomes"][0]
    assert calls == []
    assert [event.kind for event in controller.exhaustion_log()] == expected["exhaustion_kinds"]


def test_backoff_is_capped_exponential() -> None:
    assert [backoff_seconds(n, cap=8.0) for n in (1, 2, 3, 4, 5, 6)] == [1.0, 2.0, 4.0, 8.0, 8.0, 8.0]


def test_malformed_inputs_fail_closed() -> None:
    controller = ResourceController(BUDGET)
    with pytest.raises(ResourceControlError, match="mode must be one of"):
        controller.set_mode("turbo")
    with pytest.raises(ResourceControlError, match="adapter_id must be"):
        controller.run_adapter("", lambda: None)
    with pytest.raises(ResourceControlError, match="task_id must be"):
        controller.enqueue("")
    with pytest.raises(ResourceControlError, match="no worker slot to release"):
        controller.release_slot()
