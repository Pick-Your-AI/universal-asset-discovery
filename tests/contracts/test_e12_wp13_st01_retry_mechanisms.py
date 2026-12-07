"""Offline contract tests for UAD-E12-WP13-T01-ST01 (#927).

Exercises synthetic offline retry fixtures and negative controls at
tests/fixtures/uad/e12/queue/retry/ against the parent T01 module
(services/ingest/queue/retry/ingest_retry.py) using Python 3.12+ standard
library only and zero network/live state.
"""
from __future__ import annotations

import builtins
import copy
import importlib.util
import json
from pathlib import Path
import sys
from typing import Callable

import pytest

ROOT = Path(__file__).resolve().parents[2]
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e12" / "queue" / "retry"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
RETRY_MODULE_PATH = ROOT / "services" / "ingest" / "queue" / "retry" / "ingest_retry.py"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e12-13-queue-retry.md"


def _load_retry_module():
    module_name = "e12_wp13_st01_ingest_retry"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, RETRY_MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


ingest_retry = _load_retry_module()

CASES_DATA = json.loads(CASES_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))

CLASSIFICATION_CASES = CASES_DATA["classification_cases"]
BACKOFF_CASES = CASES_DATA["backoff_cases"]
DECIDE_CASES = CASES_DATA["decide_cases"]
DELIVERY_CASES = CASES_DATA["delivery_cases"]
NEGATIVE_CONTROLS = CONTROLS_DATA["controls"]

EXCEPTION_MAP: dict[str, type[BaseException]] = {
    "TimeoutError": builtins.TimeoutError,
    "ConnectionError": builtins.ConnectionError,
    "OSError": builtins.OSError,
    "ValueError": builtins.ValueError,
    "KeyError": builtins.KeyError,
    "RuntimeError": builtins.RuntimeError,
}


class FakeClock:
    """Deterministic injectable clock for offline retry tests."""

    def __init__(self, initial: float, step: float) -> None:
        self.now = initial
        self.step = step
        self.ticks = 0

    def __call__(self) -> float:
        self.now += self.step
        self.ticks += 1
        return self.now


def _random_fn(mode: str) -> Callable[[float, float], float]:
    if mode == "midpoint":
        return lambda low, high: (low + high) / 2.0
    if mode == "low":
        return lambda low, _high: low
    if mode == "high":
        return lambda _low, high: high
    if mode == "exact":
        return lambda low, high: (low + high) / 2.0
    raise ValueError(f"Unsupported jitter_mode: {mode}")


def _build_policy(spec: dict):
    return ingest_retry.RetryPolicy(
        max_attempts=spec["max_attempts"],
        base_seconds=spec["base_seconds"],
        max_backoff_seconds=spec["max_backoff_seconds"],
        jitter_fraction=spec["jitter_fraction"],
    )


def _build_message(spec: dict):
    return ingest_retry.DeliveryMessage(
        message_id=spec["message_id"],
        tenant_id=spec["tenant_id"],
        device_id=spec["device_id"],
        source_id=spec["source_id"],
        source_record_id=spec["source_record_id"],
        attempts=spec.get("attempts", 0),
    )


def _build_failure(spec: dict | None):
    if spec is None:
        return None
    if "exception_type" in spec:
        exc_cls = EXCEPTION_MAP[spec["exception_type"]]
        return ingest_retry.make_failure(exc_cls(spec["detail"]))
    return ingest_retry.make_failure(spec["code"], spec["detail"])


def test_fixture_layout_and_synthetic_labeling() -> None:
    assert FIXTURE_DIR.is_dir()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert README_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert RETRY_MODULE_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    assert CASES_DATA["synthetic"] is True
    assert CONTROLS_DATA["synthetic"] is True
    assert CASES_DATA["issue"] == 927
    assert CASES_DATA["parent_issue"] == 905
    assert CONTROLS_DATA["issue"] == 927
    assert CONTROLS_DATA["parent_issue"] == 905

    all_case_ids = [
        c["case_id"]
        for c in (*CLASSIFICATION_CASES, *BACKOFF_CASES, *DECIDE_CASES, *DELIVERY_CASES)
    ]
    assert len(all_case_ids) == len(set(all_case_ids))
    assert len({c["control_id"] for c in NEGATIVE_CONTROLS}) == len(NEGATIVE_CONTROLS)

    for item in (*CLASSIFICATION_CASES, *BACKOFF_CASES, *DECIDE_CASES, *DELIVERY_CASES, *NEGATIVE_CONTROLS):
        assert item.get("synthetic") is True


def test_classification_fixtures_cover_full_contract_sets() -> None:
    code_cases = {c["code"] for c in CLASSIFICATION_CASES if c["input_type"] == "code"}
    assert ingest_retry.RETRYABLE_CODES <= code_cases
    assert ingest_retry.PERMANENT_CODES <= code_cases

    exc_cases = {c["exception_type"] for c in CLASSIFICATION_CASES if c["input_type"] == "exception"}
    expected_exc_names = {cls.__name__ for cls in ingest_retry.RETRYABLE_EXCEPTIONS}
    assert expected_exc_names <= exc_cases


@pytest.mark.parametrize("case", CLASSIFICATION_CASES, ids=[c["case_id"] for c in CLASSIFICATION_CASES])
def test_failure_classification_cases(case: dict) -> None:
    if case["input_type"] == "code":
        kind = ingest_retry.classify_failure(case["code"])
        failure = ingest_retry.make_failure(case["code"], case["detail"])
        assert failure.code == case["code"]
        expected_detail = case["detail"]
    elif case["input_type"] == "exception":
        exc = EXCEPTION_MAP[case["exception_type"]](case["detail"])
        kind = ingest_retry.classify_error(exc)
        failure = ingest_retry.make_failure(exc)
        assert failure.code == case["exception_type"]
        expected_detail = str(exc)
    else:
        pytest.fail(f"Unknown input_type: {case['input_type']}")

    assert kind == case["expected_kind"], case["case_id"]
    assert failure.kind == case["expected_kind"], case["case_id"]
    assert failure.detail == expected_detail, case["case_id"]


@pytest.mark.parametrize("case", BACKOFF_CASES, ids=[c["case_id"] for c in BACKOFF_CASES])
def test_bounded_backoff_and_jitter_cases(case: dict) -> None:
    policy = _build_policy(case["policy"])
    random_fn = _random_fn(case["jitter_mode"])
    delays = [
        ingest_retry.backoff_seconds(attempt, policy=policy, random_fn=random_fn)
        for attempt in case["attempts"]
    ]
    assert delays == pytest.approx(case["expected_delays"]), case["case_id"]

    for delay, low_bound, high_bound in zip(
        delays, case["expected_min_bounds"], case["expected_max_bounds"], strict=True
    ):
        assert 0.0 < delay <= policy.max_backoff_seconds, case["case_id"]
        assert low_bound <= delay <= high_bound, case["case_id"]


@pytest.mark.parametrize("case", DECIDE_CASES, ids=[c["case_id"] for c in DECIDE_CASES])
def test_decide_cases_with_fake_clock(case: dict) -> None:
    clock = FakeClock(case["clock"]["initial_epoch_seconds"], case["clock"]["step_seconds"])
    policy = _build_policy(case["policy"])
    message = _build_message(case["message"])
    failure = _build_failure(case["failure"])
    before = copy.deepcopy(message)

    decision = ingest_retry.decide(
        message,
        failure,
        policy=policy,
        clock=clock,
        random_fn=_random_fn(case["jitter_mode"]),
    )
    expected = case["expected"]

    assert message == before
    assert decision.action == expected["action"], case["case_id"]
    assert decision.delay_seconds == pytest.approx(expected["delay_seconds"]), case["case_id"]
    assert clock.ticks == expected["clock_ticks"], case["case_id"]

    if expected["dead_letter"] is None:
        assert decision.dead_letter is None
    else:
        assert decision.dead_letter is not None
        assert decision.dead_letter.to_dict() == expected["dead_letter"], case["case_id"]


@pytest.mark.parametrize("case", DELIVERY_CASES, ids=[c["case_id"] for c in DELIVERY_CASES])
def test_run_delivery_scenarios_with_fake_clock_and_idempotent_sink(case: dict) -> None:
    clock = FakeClock(case["clock"]["initial_epoch_seconds"], case["clock"]["step_seconds"])
    policy = _build_policy(case["policy"])
    message = _build_message(case["message"])
    outcomes = list(case["attempt_outcomes"])
    observed_identities: list[tuple[str, str, str, str]] = []
    normalized_sink: dict[tuple[str, str, str, str], dict] = {}
    attempt_index = 0

    def delivery_fn(current):
        nonlocal attempt_index
        identity = (
            current.message_id,
            current.tenant_id,
            current.device_id,
            current.source_id,
            current.source_record_id,
        )
        observed_identities.append(identity)
        step = outcomes[attempt_index]
        attempt_index += 1
        if step["outcome"] == "ok":
            sink_key = (
                current.tenant_id,
                current.device_id,
                current.source_id,
                current.source_record_id,
            )
            normalized_sink[sink_key] = {
                "message_id": current.message_id,
                "attempts": current.attempts,
            }
            return None
        if step["outcome"] == "code":
            return ingest_retry.make_failure(step["code"], step["detail"])
        if step["outcome"] == "exception":
            exc_cls = EXCEPTION_MAP[step["exception_type"]]
            return ingest_retry.make_failure(exc_cls(step["detail"]))
        pytest.fail(f"Unknown outcome type: {step['outcome']}")

    final_msg, decision, delays = ingest_retry.run_delivery(
        message,
        delivery_fn,
        policy=policy,
        clock=clock,
        random_fn=_random_fn(case["jitter_mode"]),
    )

    expected = case["expected"]
    assert decision.action == expected["action"], case["case_id"]
    assert final_msg.attempts == expected["attempts"], case["case_id"]
    assert delays == pytest.approx(expected["delays"]), case["case_id"]
    assert all(0.0 < d <= policy.max_backoff_seconds for d in delays), case["case_id"]
    assert len(normalized_sink) == expected["normalized_rows_created"], case["case_id"]
    assert clock.ticks == expected["clock_ticks"], case["case_id"]

    expected_identity = (
        message.message_id,
        message.tenant_id,
        message.device_id,
        message.source_id,
        message.source_record_id,
    )
    assert len(observed_identities) == expected["attempts"]
    assert all(ident == expected_identity for ident in observed_identities)

    if expected["dead_letter"] is None:
        assert decision.dead_letter is None
    else:
        assert decision.dead_letter is not None
        assert decision.dead_letter.to_dict() == expected["dead_letter"], case["case_id"]


@pytest.mark.parametrize("control", NEGATIVE_CONTROLS, ids=[c["control_id"] for c in NEGATIVE_CONTROLS])
def test_negative_controls(control: dict) -> None:
    category = control["category"]
    if category == "invalid_policy":
        with pytest.raises(ingest_retry.RetryPolicyError) as exc_info:
            _build_policy(control["policy"])
        assert control["expected_message_substring"] in str(exc_info.value)
        return

    policy = _build_policy(control["policy"])
    clock = FakeClock(
        CASES_DATA["fake_clock"]["initial_epoch_seconds"],
        CASES_DATA["fake_clock"]["step_seconds"],
    )
    msg = ingest_retry.DeliveryMessage(
        message_id=f"synthetic-nc-{control['control_id'].lower()}",
        tenant_id="00000000-0000-4000-8000-00000000a099",
        device_id="00000000-0000-4000-8000-00000000d099",
        source_id="00000000-0000-4000-8000-00000000s099",
        source_record_id=f"synthetic-nc-record-{control['control_id'].lower()}",
    )

    if category == "busy_loop_guard":
        calls = 0

        def always_transient(_current):
            nonlocal calls
            calls += 1
            return ingest_retry.make_failure(
                control["failure"]["code"],
                control["failure"]["detail"],
            )

        with pytest.raises(ingest_retry.RetryPolicyError) as exc_info:
            ingest_retry.run_delivery(
                msg,
                always_transient,
                policy=policy,
                clock=clock,
                random_fn=_random_fn("midpoint"),
                max_simulated_attempts=control["max_simulated_attempts"],
            )
        assert control["expected_message_substring"] in str(exc_info.value)
        assert calls == control["max_simulated_attempts"]
        return

    if category in ("no_retry_permanent", "no_silent_drop"):
        normalized_rows = 0

        def failing_delivery(_current):
            if "exception_type" in control:
                exc_cls = EXCEPTION_MAP[control["exception_type"]]
                return ingest_retry.make_failure(exc_cls(control["detail"]))
            return ingest_retry.make_failure(
                control["failure"]["code"],
                control["failure"]["detail"],
            )

        final_msg, decision, delays = ingest_retry.run_delivery(
            msg,
            failing_delivery,
            policy=policy,
            clock=clock,
            random_fn=_random_fn("midpoint"),
        )
        assert decision.action == control["expected_action"]
        assert decision.dead_letter is not None
        assert decision.dead_letter.reason == control["expected_reason"]
        assert final_msg.attempts == control["expected_attempts"]
        assert normalized_rows == 0
        if control.get("must_not_retry"):
            assert delays == control["expected_delays"]
        else:
            assert len(delays) == control["expected_delay_count"]
            assert all(0.0 < d <= policy.max_backoff_seconds for d in delays)
        return

    pytest.fail(f"Unknown control category: {category}")


def test_positive_delay_invariant_and_full_jitter_clamping() -> None:
    # For any jitter_fraction in [0, 1), worst-case low jitter stays strictly positive (no busy loop).
    strict_policy = ingest_retry.RetryPolicy(
        max_attempts=5,
        base_seconds=0.25,
        max_backoff_seconds=4.0,
        jitter_fraction=0.9,
    )
    for attempt in range(1, 12):
        low_delay = ingest_retry.backoff_seconds(
            attempt, policy=strict_policy, random_fn=_random_fn("low")
        )
        high_delay = ingest_retry.backoff_seconds(
            attempt, policy=strict_policy, random_fn=_random_fn("high")
        )
        assert 0.0 < low_delay <= high_delay <= strict_policy.max_backoff_seconds

    # Even with jitter_fraction == 1.0, output stays clamped inside [0.0, max_backoff_seconds].
    full_jitter = ingest_retry.RetryPolicy(
        max_attempts=3,
        base_seconds=1.0,
        max_backoff_seconds=4.0,
        jitter_fraction=1.0,
    )
    for attempt in range(1, 6):
        low_delay = ingest_retry.backoff_seconds(
            attempt, policy=full_jitter, random_fn=_random_fn("low")
        )
        high_delay = ingest_retry.backoff_seconds(
            attempt, policy=full_jitter, random_fn=_random_fn("high")
        )
        assert 0.0 <= low_delay <= high_delay <= full_jitter.max_backoff_seconds
