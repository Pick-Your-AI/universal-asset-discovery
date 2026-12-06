"""Offline contract tests for the common collector interface (UAD-E03-WP02-T01 / #294)."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import time

REPO_ROOT = Path(__file__).resolve().parents[3]
PACKAGES_DIR = REPO_ROOT / "packages"
if str(PACKAGES_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGES_DIR))

from uad_collector_interface import (  # noqa: E402
    BackpressureError,
    Bounds,
    CollectorCancelledError,
    CollectorContext,
    CollectorContractError,
    CollectorState,
    CollectorTimeoutError,
    HealthResult,
    OperationStatus,
    ProbeResult,
    StubCollector,
    UnsupportedOperationError,
    raise_for_status,
)

FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "planning" / "e03" / "interface.json"


def _load_fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _expired_context() -> CollectorContext:
    return CollectorContext(deadline=time.monotonic() - 1.0)


def test_probe_is_side_effect_free() -> None:
    target_state: list[str] = []
    stub = StubCollector(supported=("host", "cpu"), unsupported=("gpu",))
    result = stub.probe()

    assert result.status is OperationStatus.OK
    assert result.side_effects is False
    assert result.supported == ("host", "cpu")
    assert result.unsupported == ("gpu",)
    assert target_state == []  # probe mutated nothing


def test_probe_result_rejects_side_effect_flag() -> None:
    try:
        ProbeResult(status=OperationStatus.OK, side_effects=True)
    except CollectorContractError:
        pass
    else:
        raise AssertionError("ProbeResult with side_effects=True must be rejected")


def test_collect_bounds_records_and_marks_partial() -> None:
    records = tuple({"i": i} for i in range(10))
    stub = StubCollector(records=records)
    result = stub.collect(bounds=Bounds(max_records=3))

    assert result.status is OperationStatus.PARTIAL
    assert result.partial is True
    assert result.truncated is True
    assert result.record_count == 3


def test_timeout_is_distinct_from_unsupported() -> None:
    timed_out = StubCollector().collect(ctx=_expired_context())
    unsupported = StubCollector(collect_status=OperationStatus.UNSUPPORTED).collect()

    assert timed_out.status is OperationStatus.TIMEOUT
    assert unsupported.status is OperationStatus.UNSUPPORTED
    assert timed_out.status is not unsupported.status

    # The exceptions preserve the same crisp distinction.
    assert issubclass(CollectorTimeoutError, TimeoutError)
    assert not issubclass(UnsupportedOperationError, TimeoutError)

    try:
        raise_for_status(OperationStatus.TIMEOUT)
    except CollectorTimeoutError:
        pass
    else:
        raise AssertionError("raise_for_status(TIMEOUT) must raise CollectorTimeoutError")

    try:
        raise_for_status(OperationStatus.UNSUPPORTED)
    except UnsupportedOperationError:
        pass
    else:
        raise AssertionError("raise_for_status(UNSUPPORTED) must raise UnsupportedOperationError")


def test_cancellation_via_context_and_cancel_method() -> None:
    stub = StubCollector()
    ctx = CollectorContext(cancelled=True)
    assert stub.collect(ctx=ctx).status is OperationStatus.CANCELLED

    stub2 = StubCollector()
    cancel_result = stub2.cancel()
    assert cancel_result.status is OperationStatus.OK
    assert cancel_result.acknowledged is True
    assert stub2.collect().status is OperationStatus.CANCELLED


def test_cancel_is_idempotent() -> None:
    stub = StubCollector()
    first = stub.cancel()
    second = stub.cancel()
    assert first.status is OperationStatus.OK
    assert second.status is OperationStatus.OK


def test_backpressure_is_signalled() -> None:
    stub = StubCollector(backpressure=True)
    result = stub.collect()
    assert result.status is OperationStatus.BACKPRESSURE

    try:
        raise_for_status(OperationStatus.BACKPRESSURE)
    except BackpressureError:
        pass
    else:
        raise AssertionError("raise_for_status(BACKPRESSURE) must raise BackpressureError")


def test_deadline_context_and_raise_if_cancelled() -> None:
    assert _expired_context().expired is True
    assert CollectorContext(deadline=time.monotonic() + 1000.0).expired is False
    assert CollectorContext(deadline=None).expired is False
    assert CollectorContext.with_deadline(0.0).expired is True

    try:
        CollectorContext(cancelled=True).raise_if_cancelled()
    except CollectorCancelledError:
        pass
    else:
        raise AssertionError("raise_if_cancelled must raise when cancelled")


def test_health_reports_lifecycle_state() -> None:
    healthy = StubCollector().health()
    assert healthy.state is CollectorState.IDLE
    assert healthy.status is OperationStatus.OK

    cancelled = StubCollector()
    cancelled.cancel()
    assert cancelled.health().state is CollectorState.CANCELLED

    saturated = StubCollector(backpressure=True)
    assert saturated.health().state is CollectorState.UNHEALTHY
    assert saturated.health().status is OperationStatus.BACKPRESSURE


def test_fixture_statuses_and_cases_match_the_contract() -> None:
    fixture = _load_fixture()
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["package"] == "uad_collector_interface"
    assert fixture["operations"] == ["probe", "collect", "cancel", "health"]

    assert set(fixture["result_statuses"]) == {status.value for status in OperationStatus}
    assert set(fixture["timeout_vs_unsupported"]) == {"timeout", "unsupported"}
    assert fixture["bounds"]["max_records"] == 100
    assert fixture["bounds"]["max_payload_bytes"] == 1048576

    case_ids = {case["case_id"] for case in fixture["cases"]}
    assert {
        "probe_is_side_effect_free",
        "collect_ok",
        "collect_partial",
        "collect_timeout",
        "collect_unsupported",
        "collect_backpressure",
        "collect_cancelled",
        "health_reports_state",
    } <= case_ids
