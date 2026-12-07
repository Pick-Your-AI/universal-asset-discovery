"""Offline stdlib-only contract verification suite for UAD-E12-WP13-T01-ST02 (#928).

Verifies the retry mechanisms contract (``docs/architecture/contracts/e12-13-queue-retry.md``)
and parent T01 implementation (``services/ingest/queue/retry/ingest_retry.py``, #905)
against the sibling ST01 synthetic fixtures (``tests/fixtures/uad/e12/queue/retry/``, #927)
and parent T01 test suite (``services/ingest/queue/retry/test_ingest_queue_retry.py``).

Observes and enforces the package-specific invariant:
  "Exhaustion is observable and retry cannot create extra normalized rows;
   deterministic clock in tests."

Python 3.12+ standard library only (plus pytest test runner), 100% offline,
synthetic data only. Records explicit unexercised capabilities without mutating
existing parent code or fixtures.
"""
from __future__ import annotations

import ast
import builtins
import copy
import dataclasses
import importlib.util
import json
from pathlib import Path
import random
import re
import socket
import subprocess
import sys
import time
from typing import Any, Callable
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
PACKAGES_DIR = ROOT / "packages"
if str(PACKAGES_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGES_DIR))

WORK_ITEM_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E12-WP13-T01-ST02.md"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e12-13-queue-retry.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

RETRY_DIR = ROOT / "services" / "ingest" / "queue" / "retry"
RETRY_MODULE_PATH = RETRY_DIR / "ingest_retry.py"
PARENT_TESTS_PATH = RETRY_DIR / "test_ingest_queue_retry.py"
IDEMPOTENCY_MODULE_PATH = ROOT / "services" / "ingest" / "dedup" / "idempotency" / "ingest_idempotency.py"

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e12" / "queue" / "retry"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
ST01_TESTS_PATH = ROOT / "tests" / "contracts" / "test_e12_wp13_st01_retry_mechanisms.py"

PACKAGE_INVARIANT = (
    "Exhaustion is observable and retry cannot create extra normalized rows; "
    "deterministic clock in tests."
)

SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, Any], ...] = (
    {
        "capability": "durable_queue_persistence_and_lease_timers",
        "boundary": "services/ingest/queue/durable/durable_queue.py & PostgreSQL user_data",
        "verified_offline": False,
        "reason": (
            "ingest_retry is a pure in-memory policy module: run_delivery() returns "
            "scheduled delay floats without sleeping or persisting queue leases/outbox "
            "rows in SQLite or PostgreSQL user_data."
        ),
    },
    {
        "capability": "dlq_quarantine_storage_and_operator_requeue",
        "boundary": "services/ingest/queue/dead-letter/dead_letter.py (E12-14)",
        "verified_offline": False,
        "reason": (
            "ingest_retry produces immutable DeadLetter records/dicts on exhaustion or "
            "permanent failure; downstream DLQ persistence, payload redaction, role-gated "
            "review, and correction-backed replay are owned by E12-14 and unexercised here."
        ),
    },
    {
        "capability": "live_network_transport_and_collector_endpoints",
        "boundary": "E12-02 observation HTTP API & collector transports",
        "verified_offline": False,
        "reason": (
            "Contract verification executes 100% offline with synthetic Failure payloads "
            "and exception instances while socket and subprocess primitives are patched closed."
        ),
    },
    {
        "capability": "multi_worker_concurrency_and_wall_clock_jitter",
        "boundary": "Distributed queue consumers & default random.uniform / time.monotonic",
        "verified_offline": False,
        "reason": (
            "Tests inject deterministic FakeClock and fixed/boundary random_fn callables "
            "in a single process; multi-process lease races, clock skew, and statistical "
            "PRNG jitter distribution are unexercised."
        ),
    },
    {
        "capability": "unhandled_exception_interception_in_run_delivery",
        "boundary": "ingest_retry.run_delivery(message, delivery_fn)",
        "verified_offline": False,
        "reason": (
            "run_delivery expects delivery_fn to return Failure | None (via make_failure); "
            "raw exceptions raised directly out of delivery_fn propagate unhandled rather "
            "than being classified into RetryDecision."
        ),
    },
    {
        "capability": "non_positive_attempt_number_validation_in_backoff",
        "boundary": "ingest_retry.backoff_seconds(attempt_number)",
        "verified_offline": False,
        "reason": (
            "RetryPolicy validates max_attempts/base/cap/jitter_fraction, whereas "
            "backoff_seconds accepts attempt_number < 1 without raising RetryPolicyError."
        ),
    },
)


def _load_module(module_name: str, path: Path) -> Any:
    """Load a Python module from path, registering sys.modules before exec_module."""
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module spec from {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


ingest_retry = _load_module("e12_wp13_st02_ingest_retry", RETRY_MODULE_PATH)
ingest_idempotency = _load_module("e12_wp13_st02_ingest_idempotency", IDEMPOTENCY_MODULE_PATH)

CASES_DATA: dict[str, Any] = json.loads(CASES_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA: dict[str, Any] = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))

CLASSIFICATION_CASES: list[dict[str, Any]] = CASES_DATA["classification_cases"]
BACKOFF_CASES: list[dict[str, Any]] = CASES_DATA["backoff_cases"]
DECIDE_CASES: list[dict[str, Any]] = CASES_DATA["decide_cases"]
DELIVERY_CASES: list[dict[str, Any]] = CASES_DATA["delivery_cases"]
NEGATIVE_CONTROLS: list[dict[str, Any]] = CONTROLS_DATA["controls"]

EXCEPTION_MAP: dict[str, type[BaseException]] = {
    "TimeoutError": builtins.TimeoutError,
    "ConnectionError": builtins.ConnectionError,
    "OSError": builtins.OSError,
    "ValueError": builtins.ValueError,
    "KeyError": builtins.KeyError,
    "RuntimeError": builtins.RuntimeError,
    "TypeError": builtins.TypeError,
}


class FakeClock:
    """Deterministic injectable clock for offline retry contract verification."""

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


def _offline_and_deterministic_guards() -> tuple[Any, ...]:
    """Patch network/subprocess primitives and wall-clock/global PRNG defaults."""
    return (
        unittest.mock.patch.object(socket, "socket", side_effect=AssertionError("offline-only: no sockets")),
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline-only: no network")
        ),
        unittest.mock.patch.object(subprocess, "Popen", side_effect=AssertionError("offline-only: no subprocess")),
        unittest.mock.patch.object(subprocess, "run", side_effect=AssertionError("offline-only: no subprocess")),
        unittest.mock.patch.object(time, "sleep", side_effect=AssertionError("deterministic-only: no sleep")),
        unittest.mock.patch.object(
            time, "monotonic", side_effect=AssertionError("deterministic-only: injected clock required")
        ),
        unittest.mock.patch.object(
            random, "uniform", side_effect=AssertionError("deterministic-only: injected random_fn required")
        ),
    )


def _enter_guards(stack: list[Any], patches: tuple[Any, ...]) -> None:
    for patcher in patches:
        stack.append(patcher.__enter__())


def _exit_guards(patches: tuple[Any, ...]) -> None:
    for patcher in reversed(patches):
        patcher.__exit__(None, None, None)


def _build_policy(spec: dict[str, Any]) -> Any:
    return ingest_retry.RetryPolicy(
        max_attempts=spec["max_attempts"],
        base_seconds=spec["base_seconds"],
        max_backoff_seconds=spec["max_backoff_seconds"],
        jitter_fraction=spec["jitter_fraction"],
    )


def _build_message(spec: dict[str, Any]) -> Any:
    return ingest_retry.DeliveryMessage(
        message_id=spec["message_id"],
        tenant_id=spec["tenant_id"],
        device_id=spec["device_id"],
        source_id=spec["source_id"],
        source_record_id=spec["source_record_id"],
        attempts=spec.get("attempts", 0),
    )


def _build_failure(spec: dict[str, Any] | None) -> Any:
    if spec is None:
        return None
    if "exception_type" in spec:
        exc_cls = EXCEPTION_MAP[spec["exception_type"]]
        return ingest_retry.make_failure(exc_cls(spec["detail"]))
    return ingest_retry.make_failure(spec["code"], spec["detail"])


def build_contract_verification_report() -> dict[str, Any]:
    """Build a structured ST02 contract verification summary with unexercised capabilities."""
    return {
        "work_item": "UAD-E12-WP13-T01-ST02",
        "issue": 928,
        "parent_issue": 905,
        "fixture_issue": 927,
        "contract": CASES_DATA["contract"],
        "policy_version": ingest_retry.POLICY_VERSION,
        "package_invariant": PACKAGE_INVARIANT,
        "offline_only": True,
        "synthetic_only": True,
        "exercised_invariants": [
            "exhaustion_is_observable_with_full_metadata",
            "zero_silent_drops_across_all_failure_modes",
            "retry_cannot_create_extra_normalized_rows",
            "deterministic_fake_clock_and_rng_reproducibility",
            "capped_exponential_backoff_with_bounded_jitter_no_busy_loop",
            "permanent_failures_fail_fast_without_retry",
            "fail_closed_policy_validation_and_simulated_attempt_guard",
        ],
        "unexercised_capabilities": list(UNEXERCISED_CAPABILITIES),
    }


def test_st02_artifacts_contract_metadata_and_stdlib_audit() -> None:
    for path in (
        WORK_ITEM_PROMPT_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        RETRY_DIR,
        RETRY_MODULE_PATH,
        PARENT_TESTS_PATH,
        FIXTURE_DIR,
        CASES_PATH,
        CONTROLS_PATH,
        README_PATH,
        ST01_TESTS_PATH,
    ):
        assert path.exists(), f"Missing required artifact: {path}"

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()
    assert not (RETRY_DIR / "__init__.py").exists()

    assert ingest_retry.POLICY_VERSION == "1.0.0"
    assert ingest_retry.DELIVER == "deliver"
    assert ingest_retry.RETRY == "retry"
    assert ingest_retry.DEAD_LETTER == "dead_letter"
    assert ingest_retry.DEFAULT_MAX_ATTEMPTS == 5
    assert ingest_retry.DEFAULT_BASE_SECONDS == 1.0
    assert ingest_retry.DEFAULT_MAX_BACKOFF_SECONDS == 60.0
    assert ingest_retry.DEFAULT_JITTER_FRACTION == 0.25

    assert CASES_DATA["synthetic"] is True
    assert CONTROLS_DATA["synthetic"] is True
    assert CASES_DATA["contract"] == "uad.e12.queue.retry"
    assert CASES_DATA["contract_version"] == ingest_retry.POLICY_VERSION
    assert CONTROLS_DATA["contract"] == "uad.e12.queue.retry.negative_controls"
    assert CONTROLS_DATA["contract_version"] == ingest_retry.POLICY_VERSION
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

    contract_doc = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    for token in (
        "Failure classification",
        "backoff_seconds",
        "decide",
        "run_delivery",
        "DeadLetter",
        "RetryPolicyError",
        "budget_exhausted",
        "permanent_failure",
        "no busy loop",
        "zero silent drops",
        "deterministic",
    ):
        assert token in contract_doc, f"Contract doc missing '{token}'"

    for fixture_file in (CASES_PATH, CONTROLS_PATH, README_PATH):
        raw = fixture_file.read_text(encoding="utf-8")
        for rx in SECRET_PATTERNS:
            assert not rx.search(raw), f"{fixture_file.name}: matched {rx.pattern}"

    # Verify parent implementation uses Python stdlib only.
    tree = ast.parse(RETRY_MODULE_PATH.read_text(encoding="utf-8"))
    imported_roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_roots.add(node.module.split(".")[0])
    assert imported_roots <= set(sys.stdlib_module_names), (
        f"Unexpected non-stdlib imports in ingest_retry.py: {imported_roots - set(sys.stdlib_module_names)}"
    )


def test_classification_sets_disjoint_and_fully_covered_by_st01() -> None:
    assert ingest_retry.RETRYABLE_CODES.isdisjoint(ingest_retry.PERMANENT_CODES)

    code_cases = {c["code"] for c in CLASSIFICATION_CASES if c["input_type"] == "code"}
    assert ingest_retry.RETRYABLE_CODES <= code_cases
    assert ingest_retry.PERMANENT_CODES <= code_cases

    exc_cases = {c["exception_type"] for c in CLASSIFICATION_CASES if c["input_type"] == "exception"}
    expected_exc_names = {cls.__name__ for cls in ingest_retry.RETRYABLE_EXCEPTIONS}
    assert expected_exc_names <= exc_cases


@pytest.mark.parametrize("case", CLASSIFICATION_CASES, ids=[c["case_id"] for c in CLASSIFICATION_CASES])
def test_st01_failure_classification_cases(case: dict[str, Any]) -> None:
    patches = _offline_and_deterministic_guards()
    stack: list[Any] = []
    _enter_guards(stack, patches)
    try:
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
    finally:
        _exit_guards(patches)


@pytest.mark.parametrize("case", BACKOFF_CASES, ids=[c["case_id"] for c in BACKOFF_CASES])
def test_st01_bounded_backoff_and_jitter_cases(case: dict[str, Any]) -> None:
    patches = _offline_and_deterministic_guards()
    stack: list[Any] = []
    _enter_guards(stack, patches)
    try:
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
    finally:
        _exit_guards(patches)


@pytest.mark.parametrize("case", DECIDE_CASES, ids=[c["case_id"] for c in DECIDE_CASES])
def test_st01_decide_cases_with_fake_clock(case: dict[str, Any]) -> None:
    patches = _offline_and_deterministic_guards()
    stack: list[Any] = []
    _enter_guards(stack, patches)
    try:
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
    finally:
        _exit_guards(patches)


@pytest.mark.parametrize("case", DELIVERY_CASES, ids=[c["case_id"] for c in DELIVERY_CASES])
def test_st01_run_delivery_with_fake_clock_and_idempotent_sink(case: dict[str, Any]) -> None:
    patches = _offline_and_deterministic_guards()
    stack: list[Any] = []
    _enter_guards(stack, patches)
    try:
        clock = FakeClock(case["clock"]["initial_epoch_seconds"], case["clock"]["step_seconds"])
        policy = _build_policy(case["policy"])
        message = _build_message(case["message"])
        outcomes = list(case["attempt_outcomes"])
        observed_identities: list[tuple[str, str, str, str, str]] = []
        normalized_sink: dict[tuple[str, str, str, str], dict[str, Any]] = {}
        attempt_index = 0

        def delivery_fn(current: Any) -> Any:
            nonlocal attempt_index
            observed_identities.append(
                (
                    current.message_id,
                    current.tenant_id,
                    current.device_id,
                    current.source_id,
                    current.source_record_id,
                )
            )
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
    finally:
        _exit_guards(patches)


@pytest.mark.parametrize("control", NEGATIVE_CONTROLS, ids=[c["control_id"] for c in NEGATIVE_CONTROLS])
def test_st01_negative_controls(control: dict[str, Any]) -> None:
    category = control["category"]
    if category == "invalid_policy":
        with pytest.raises(ingest_retry.RetryPolicyError) as exc_info:
            _build_policy(control["policy"])
        assert control["expected_message_substring"] in str(exc_info.value)
        return

    patches = _offline_and_deterministic_guards()
    stack: list[Any] = []
    _enter_guards(stack, patches)
    try:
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

            def always_transient(_current: Any) -> Any:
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
            assert clock.ticks == 0
            return

        if category in ("no_retry_permanent", "no_silent_drop"):
            normalized_rows = 0

            def failing_delivery(_current: Any) -> Any:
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
            assert clock.ticks == 1
            return

        pytest.fail(f"Unknown control category: {category}")
    finally:
        _exit_guards(patches)


def test_invariant_exhaustion_is_observable_and_zero_silent_drops_full_matrix() -> None:
    """Every failure code and exception terminates visibly in DELIVER or DEAD_LETTER."""
    patches = _offline_and_deterministic_guards()
    stack: list[Any] = []
    _enter_guards(stack, patches)
    try:
        policy = ingest_retry.RetryPolicy(
            max_attempts=3,
            base_seconds=1.0,
            max_backoff_seconds=4.0,
            jitter_fraction=0.25,
        )
        all_codes = (
            *sorted(ingest_retry.RETRYABLE_CODES),
            *sorted(ingest_retry.PERMANENT_CODES),
            "synthetic_unregistered_code",
        )
        for idx, code in enumerate(all_codes):
            clock = FakeClock(1767225600.0, 2.0)
            msg = ingest_retry.DeliveryMessage(
                message_id=f"synthetic-matrix-code-{idx}",
                tenant_id="00000000-0000-4000-8000-00000000a201",
                device_id="00000000-0000-4000-8000-00000000d201",
                source_id="00000000-0000-4000-8000-00000000s201",
                source_record_id=f"synthetic-matrix-record-{idx}",
            )
            final_msg, decision, delays = ingest_retry.run_delivery(
                msg,
                lambda _m, c=code: ingest_retry.make_failure(c, f"synthetic {c}"),
                policy=policy,
                clock=clock,
                random_fn=_random_fn("midpoint"),
            )
            assert decision.action == ingest_retry.DEAD_LETTER
            assert decision.dead_letter is not None
            dl_dict = decision.dead_letter.to_dict()
            assert dl_dict["message_id"] == msg.message_id
            assert dl_dict["tenant_id"] == msg.tenant_id
            assert dl_dict["device_id"] == msg.device_id
            assert dl_dict["source_id"] == msg.source_id
            assert dl_dict["source_record_id"] == msg.source_record_id
            assert dl_dict["last_error"]["code"] == code
            assert dl_dict["dead_lettered_at"] == pytest.approx(1767225602.0)
            assert clock.ticks == 1

            if code in ingest_retry.PERMANENT_CODES:
                assert dl_dict["reason"] == "permanent_failure"
                assert dl_dict["attempts_used"] == 1
                assert final_msg.attempts == 1
                assert delays == []
            else:
                assert dl_dict["reason"] == "budget_exhausted"
                assert dl_dict["attempts_used"] == 3
                assert final_msg.attempts == 3
                assert len(delays) == 2
                assert all(0.0 < d <= policy.max_backoff_seconds for d in delays)

        # Exception matrix including make_failure explicit detail override and OSError subclass.
        exc_samples: list[tuple[BaseException, str]] = [
            (TimeoutError("raw"), "retryable"),
            (ConnectionError("raw"), "retryable"),
            (OSError("raw"), "retryable"),
            (PermissionError("oserror subclass"), "retryable"),
            (ValueError("raw"), "permanent"),
            (KeyError("raw"), "permanent"),
            (TypeError("raw"), "permanent"),
            (RuntimeError("raw"), "permanent"),
        ]
        for exc, expected_kind in exc_samples:
            overridden = ingest_retry.make_failure(exc, detail="synthetic custom detail")
            assert overridden.kind == expected_kind
            assert overridden.code == type(exc).__name__
            assert overridden.detail == "synthetic custom detail"
    finally:
        _exit_guards(patches)


def test_invariant_retry_cannot_create_extra_normalized_rows_with_idempotency_store() -> None:
    """Pair run_delivery with E12-07 IngestIdempotencyStore to prove zero duplicate rows."""
    patches = _offline_and_deterministic_guards()
    stack: list[Any] = []
    _enter_guards(stack, patches)
    try:
        store = ingest_idempotency.IngestIdempotencyStore()
        ns_alpha = ingest_idempotency.AuthenticatedNamespace(
            "00000000-0000-4000-8000-00000000a301",
            "00000000-0000-4000-8000-00000000s301",
        )
        ns_beta = ingest_idempotency.AuthenticatedNamespace(
            "00000000-0000-4000-8000-00000000a302",
            "00000000-0000-4000-8000-00000000s301",
        )
        payload = {
            "synthetic": True,
            "device_id": "00000000-0000-4000-8000-00000000d301",
            "cpu_count": 8,
            "collection": "user_data",
        }
        clock = FakeClock(1767225600.0, 1.0)
        policy = ingest_retry.RetryPolicy(
            max_attempts=5,
            base_seconds=1.0,
            max_backoff_seconds=16.0,
            jitter_fraction=0.0,
        )

        # Scenario A: Ambiguous-ack transients AFTER sink write still create only 1 row.
        receipts_alpha: list[Any] = []
        attempt_counter = 0

        def ambiguous_ack_delivery(current: Any) -> Any:
            nonlocal attempt_counter
            attempt_counter += 1
            binding = ingest_idempotency.bind(ns_alpha, current.source_record_id, copy.deepcopy(payload))
            receipt = store.deliver(binding)
            receipts_alpha.append(receipt)
            if attempt_counter == 1:
                return ingest_retry.make_failure("lease_lost", "synthetic ack lost after commit")
            if attempt_counter == 2:
                return ingest_retry.make_failure("timeout", "synthetic response timeout after commit")
            return None

        msg_alpha = ingest_retry.DeliveryMessage(
            message_id="synthetic-msg-idem-alpha",
            tenant_id=ns_alpha.tenant_id,
            device_id="00000000-0000-4000-8000-00000000d301",
            source_id=ns_alpha.source_id,
            source_record_id="synthetic-idem-record-001",
        )
        final_alpha, decision_alpha, delays_alpha = ingest_retry.run_delivery(
            msg_alpha,
            ambiguous_ack_delivery,
            policy=policy,
            clock=clock,
            random_fn=_random_fn("exact"),
        )
        assert decision_alpha.action == ingest_retry.DELIVER
        assert final_alpha.attempts == 3
        assert delays_alpha == [2.0, 4.0]
        assert clock.ticks == 0
        assert len(store.keys()) == 1
        assert len({r.receipt_id for r in receipts_alpha}) == 1
        assert [r.outcome for r in receipts_alpha] == [
            ingest_idempotency.ACCEPTED,
            ingest_idempotency.DUPLICATE,
            ingest_idempotency.DUPLICATE,
        ]
        alpha_record = store.record(store.keys()[0])
        assert alpha_record["deliveries"] == 3
        assert len(alpha_record["variants"]) == 1

        # Scenario B: Exhaustion & permanent failure never create rows in the normalized store.
        msg_exhaust = ingest_retry.DeliveryMessage(
            message_id="synthetic-msg-idem-exhaust",
            tenant_id=ns_alpha.tenant_id,
            device_id="00000000-0000-4000-8000-00000000d301",
            source_id=ns_alpha.source_id,
            source_record_id="synthetic-idem-record-exhaust",
        )
        _, exhaust_decision, _ = ingest_retry.run_delivery(
            msg_exhaust,
            lambda _m: ingest_retry.make_failure("store_unavailable", "synthetic store down"),
            policy=ingest_retry.RetryPolicy(max_attempts=2, base_seconds=1.0, max_backoff_seconds=4.0, jitter_fraction=0.0),
            clock=clock,
            random_fn=_random_fn("exact"),
        )
        assert exhaust_decision.action == ingest_retry.DEAD_LETTER
        assert exhaust_decision.dead_letter is not None
        assert exhaust_decision.dead_letter.reason == "budget_exhausted"
        assert len(store.keys()) == 1

        # Scenario C: Different tenant with identical source_record_id stays isolated.
        msg_beta = ingest_retry.DeliveryMessage(
            message_id="synthetic-msg-idem-beta",
            tenant_id=ns_beta.tenant_id,
            device_id="00000000-0000-4000-8000-00000000d301",
            source_id=ns_beta.source_id,
            source_record_id="synthetic-idem-record-001",
        )
        beta_attempts = 0

        def beta_delivery(current: Any) -> Any:
            nonlocal beta_attempts
            beta_attempts += 1
            if beta_attempts == 1:
                return ingest_retry.make_failure("temporary_unavailable", "synthetic transient")
            store.deliver(ingest_idempotency.bind(ns_beta, current.source_record_id, copy.deepcopy(payload)))
            return None

        _, beta_decision, beta_delays = ingest_retry.run_delivery(
            msg_beta,
            beta_delivery,
            policy=policy,
            clock=clock,
            random_fn=_random_fn("exact"),
        )
        assert beta_decision.action == ingest_retry.DELIVER
        assert beta_delays == [2.0]
        assert len(store.keys()) == 2
    finally:
        _exit_guards(patches)


def test_invariant_deterministic_clock_reproducibility_and_edge_precedence() -> None:
    """Verify bit-for-bit deterministic clock behavior, precedence, and caller immutability."""
    patches = _offline_and_deterministic_guards()
    stack: list[Any] = []
    _enter_guards(stack, patches)
    try:
        policy = ingest_retry.RetryPolicy(
            max_attempts=4,
            base_seconds=1.5,
            max_backoff_seconds=5.0,
            jitter_fraction=0.25,
        )
        msg = ingest_retry.DeliveryMessage(
            message_id="synthetic-msg-det-001",
            tenant_id="00000000-0000-4000-8000-00000000a401",
            device_id="00000000-0000-4000-8000-00000000d401",
            source_id="00000000-0000-4000-8000-00000000s401",
            source_record_id="synthetic-det-record-001",
            attempts=99,  # run_delivery resets simulation counter from 1 without mutating caller msg
        )
        msg_snapshot = copy.deepcopy(msg)

        runs: list[tuple[Any, Any, list[float], int]] = []
        for _ in range(2):
            clock = FakeClock(1767225600.0, 2.5)
            final_msg, decision, delays = ingest_retry.run_delivery(
                msg,
                lambda _m: ingest_retry.make_failure("timeout", "synthetic repeatable timeout"),
                policy=policy,
                clock=clock,
                random_fn=_random_fn("midpoint"),
            )
            runs.append((final_msg, decision, delays, clock.ticks))

        assert msg == msg_snapshot
        assert runs[0][0] == runs[1][0]
        assert runs[0][1] == runs[1][1]
        assert runs[0][2] == runs[1][2]
        assert runs[0][3] == runs[1][3] == 1
        assert runs[0][0].attempts == 4
        assert runs[0][1].dead_letter is not None
        assert runs[0][1].dead_letter.to_dict() == runs[1][1].dead_letter.to_dict()

        # Edge 1: max_attempts == 1 exhausts immediately after 1st transient with zero retry delays.
        single_attempt_policy = ingest_retry.RetryPolicy(
            max_attempts=1,
            base_seconds=1.0,
            max_backoff_seconds=4.0,
            jitter_fraction=0.0,
        )
        clock_single = FakeClock(1767225600.0, 3.0)
        final_single, decision_single, delays_single = ingest_retry.run_delivery(
            msg,
            lambda _m: ingest_retry.make_failure("temporary_unavailable", "synthetic single attempt"),
            policy=single_attempt_policy,
            clock=clock_single,
            random_fn=_random_fn("exact"),
        )
        assert final_single.attempts == 1
        assert delays_single == []
        assert decision_single.action == ingest_retry.DEAD_LETTER
        assert decision_single.dead_letter is not None
        assert decision_single.dead_letter.reason == "budget_exhausted"
        assert decision_single.dead_letter.dead_lettered_at == pytest.approx(1767225603.0)

        # Edge 2: Permanent failure takes precedence over budget_exhausted even when attempts >= max_attempts.
        exhausted_perm_msg = dataclasses.replace(msg, attempts=policy.max_attempts)
        clock_perm = FakeClock(1767225600.0, 4.0)
        perm_decision = ingest_retry.decide(
            exhausted_perm_msg,
            ingest_retry.make_failure("validation_error", "synthetic permanent at max attempts"),
            policy=policy,
            clock=clock_perm,
            random_fn=_random_fn("midpoint"),
        )
        assert perm_decision.action == ingest_retry.DEAD_LETTER
        assert perm_decision.dead_letter is not None
        assert perm_decision.dead_letter.reason == "permanent_failure"
        assert perm_decision.dead_letter.attempts_used == policy.max_attempts
        assert clock_perm.ticks == 1

        # Edge 3: Transient failure when attempts > max_attempts still dead-letters as budget_exhausted.
        over_msg = dataclasses.replace(msg, attempts=policy.max_attempts + 2)
        over_decision = ingest_retry.decide(
            over_msg,
            ingest_retry.make_failure("queue_unavailable", "synthetic over budget"),
            policy=policy,
            clock=clock_perm,
            random_fn=_random_fn("midpoint"),
        )
        assert over_decision.action == ingest_retry.DEAD_LETTER
        assert over_decision.dead_letter is not None
        assert over_decision.dead_letter.reason == "budget_exhausted"
        assert over_decision.dead_letter.attempts_used == policy.max_attempts + 2
        assert clock_perm.ticks == 2
    finally:
        _exit_guards(patches)


def test_backoff_bounds_no_busy_loop_guard_and_frozen_dataclasses() -> None:
    patches = _offline_and_deterministic_guards()
    stack: list[Any] = []
    _enter_guards(stack, patches)
    try:
        # Verify strictly positive delays for any jitter_fraction < 1.0, and clamp at 0.0 for 1.0.
        near_full = ingest_retry.RetryPolicy(
            max_attempts=6,
            base_seconds=0.5,
            max_backoff_seconds=4.0,
            jitter_fraction=0.95,
        )
        for attempt in range(1, 10):
            low = ingest_retry.backoff_seconds(attempt, policy=near_full, random_fn=_random_fn("low"))
            high = ingest_retry.backoff_seconds(attempt, policy=near_full, random_fn=_random_fn("high"))
            assert 0.0 < low <= high <= near_full.max_backoff_seconds

        full_jitter = ingest_retry.RetryPolicy(
            max_attempts=3,
            base_seconds=1.0,
            max_backoff_seconds=4.0,
            jitter_fraction=1.0,
        )
        assert ingest_retry.backoff_seconds(1, policy=full_jitter, random_fn=_random_fn("low")) == 0.0
        assert ingest_retry.backoff_seconds(3, policy=full_jitter, random_fn=_random_fn("high")) == 4.0

        # Boundary: max_simulated_attempts == policy.max_attempts finishes with DEAD_LETTER (no guard error).
        policy = ingest_retry.RetryPolicy(
            max_attempts=3,
            base_seconds=1.0,
            max_backoff_seconds=8.0,
            jitter_fraction=0.0,
        )
        msg = ingest_retry.DeliveryMessage(
            message_id="synthetic-msg-guard-eq",
            tenant_id="00000000-0000-4000-8000-00000000a501",
            device_id="00000000-0000-4000-8000-00000000d501",
            source_id="00000000-0000-4000-8000-00000000s501",
            source_record_id="synthetic-guard-eq-001",
        )
        clock = FakeClock(1767225600.0, 1.0)
        final_msg, decision, delays = ingest_retry.run_delivery(
            msg,
            lambda _m: ingest_retry.make_failure("connection_error", "synthetic transient"),
            policy=policy,
            clock=clock,
            random_fn=_random_fn("exact"),
            max_simulated_attempts=3,
        )
        assert final_msg.attempts == 3
        assert decision.action == ingest_retry.DEAD_LETTER
        assert delays == [2.0, 4.0]

        # Frozen dataclass immutability checks.
        failure = ingest_retry.make_failure("timeout", "synthetic")
        assert decision.dead_letter is not None
        for obj, field_name in (
            (policy, "max_attempts"),
            (failure, "code"),
            (msg, "tenant_id"),
            (decision.dead_letter, "reason"),
            (decision, "action"),
        ):
            with pytest.raises(dataclasses.FrozenInstanceError):
                setattr(obj, field_name, "synthetic-tamper")
    finally:
        _exit_guards(patches)


def test_unexercised_capabilities_recorded_and_boundary_behaviors_verified() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == "UAD-E12-WP13-T01-ST02"
    assert report["issue"] == 928
    assert report["parent_issue"] == 905
    assert report["fixture_issue"] == 927
    assert report["contract"] == "uad.e12.queue.retry"
    assert report["policy_version"] == "1.0.0"
    assert report["package_invariant"] == PACKAGE_INVARIANT
    assert report["offline_only"] is True
    assert report["synthetic_only"] is True
    assert len(report["exercised_invariants"]) == 7

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES)
    assert len({entry["capability"] for entry in unexercised}) == len(unexercised)
    for entry in unexercised:
        assert entry["verified_offline"] is False
        assert entry["capability"]
        assert entry["boundary"]
        assert entry["reason"]

    # Confirm the two documented ingest_retry.py boundary behaviors without mutating parent code:
    # 1. Raw exception raised directly out of delivery_fn propagates unhandled.
    msg = ingest_retry.DeliveryMessage(
        message_id="synthetic-msg-boundary-001",
        tenant_id="00000000-0000-4000-8000-00000000a601",
        device_id="00000000-0000-4000-8000-00000000d601",
        source_id="00000000-0000-4000-8000-00000000s601",
        source_record_id="synthetic-boundary-001",
    )
    with pytest.raises(RuntimeError, match="synthetic unhandled exception"):
        ingest_retry.run_delivery(
            msg,
            lambda _m: (_ for _ in ()).throw(RuntimeError("synthetic unhandled exception")),
            clock=FakeClock(1767225600.0, 1.0),
            random_fn=_random_fn("exact"),
        )

    # 2. backoff_seconds does not validate attempt_number < 1 (computes 2**(attempt_number - 1)).
    exact_policy = ingest_retry.RetryPolicy(
        max_attempts=3,
        base_seconds=1.0,
        max_backoff_seconds=8.0,
        jitter_fraction=0.0,
    )
    assert ingest_retry.backoff_seconds(0, policy=exact_policy) == pytest.approx(0.5)
