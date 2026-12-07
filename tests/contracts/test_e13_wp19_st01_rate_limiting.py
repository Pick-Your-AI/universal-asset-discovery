"""Offline stdlib-only contract tests for UAD-E13-WP19-T01-ST01 (#1035).

Exercises every synthetic case and negative control at
``tests/fixtures/uad/e13/limits/budgets/`` against the parent T01 module
(``services/api/limits/budgets/limits_budgets.py``, #978), covering virtual clock
with concurrent callers, bypassed untrusted headers, tenant isolation, distinct
catalog/ingestion caps, and limit rollover.

Python 3.12+ stdlib only, 100% offline, synthetic data only.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import copy
import importlib.util
import json
from pathlib import Path
import re
import sys
import threading
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
MODULE_PATH = ROOT / "services" / "api" / "limits" / "budgets" / "limits_budgets.py"
PARENT_FIXTURE_PATH = (
    ROOT / "services" / "api" / "limits" / "budgets" / "limits-budgets-fixtures.json"
)
CONTRACT_DOC_PATH = (
    ROOT / "docs" / "architecture" / "contracts" / "e13-19-limits-budgets.md"
)
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e13" / "limits" / "budgets"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"


def _load_limits_budgets_module():
    """Load flat limits_budgets.py with sys.modules registration before exec."""
    module_name = "e13_19_limits_budgets_st01"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


lb = _load_limits_budgets_module()
BudgetLimiter = lb.BudgetLimiter
OPERATION_CLASS_LIMITS = lb.OPERATION_CLASS_LIMITS
UNTRUSTED_HEADERS = lb.UNTRUSTED_HEADERS

CASES_DATA: dict[str, Any] = json.loads(CASES_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA: dict[str, Any] = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = CASES_DATA["cases"]
CONTROLS: list[dict[str, Any]] = CONTROLS_DATA["controls"]

SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)


class VirtualClock:
    """Deterministic injectable virtual clock for offline limit rollover tests."""

    def __init__(self, start: float = 0.0) -> None:
        self.now = float(start)

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> float:
        self.now += float(seconds)
        return self.now


def _assert_decision_matches(
    got: dict[str, Any], expected: dict[str, Any], label: str
) -> None:
    assert got["allowed"] is expected["allowed"], label
    assert got["remaining"] == expected["remaining"], label
    assert got["limit"] == expected["limit"], label
    assert got["ignored_headers"] == expected["ignored_headers"], label
    if expected["retry_after_seconds"] is None:
        assert got["retry_after_seconds"] is None, label
    else:
        assert got["retry_after_seconds"] == pytest.approx(
            expected["retry_after_seconds"], abs=1e-9
        ), label


def test_fixture_layout_synthetic_labeling_and_contract_parity() -> None:
    assert FIXTURE_DIR.is_dir()
    assert README_PATH.is_file()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert MODULE_PATH.is_file()
    assert PARENT_FIXTURE_PATH.is_file()

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()
    assert not (MODULE_PATH.parent / "__init__.py").exists()

    for doc in (CASES_DATA, CONTROLS_DATA):
        assert doc["schema_version"] == "1.0.0"
        assert doc["contract_version"] == lb.CONTRACT_VERSION
        assert doc["issue"] == 1035
        assert doc["parent_issue"] == 978
        assert doc["work_item"] == "UAD-E13-WP19-T01-ST01"
        assert doc["parent_work_item"] == "UAD-E13-WP19-T01"
        assert doc["synthetic"] is True
        assert doc["synthetic_only"] is True
        assert doc["contains_real_pii_or_serials"] is False

    assert CASES_DATA["contract_limits"] == OPERATION_CLASS_LIMITS
    assert set(CASES_DATA["untrusted_headers"]) == UNTRUSTED_HEADERS

    parent_fixture = json.loads(PARENT_FIXTURE_PATH.read_text(encoding="utf-8"))
    assert parent_fixture["contract_version"] == CASES_DATA["contract_version"]
    assert parent_fixture["limits"] == CASES_DATA["contract_limits"]
    assert set(parent_fixture["untrusted_headers"]) == UNTRUSTED_HEADERS

    contract_doc = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    assert "BudgetLimiter" in contract_doc
    assert "catalog_read" in contract_doc
    assert "ingestion" in contract_doc
    assert "ignored_headers" in contract_doc
    assert "retry_after_seconds" in contract_doc

    readme_text = README_PATH.read_text(encoding="utf-8")
    assert "UAD-E13-WP19-T01-ST01" in readme_text
    assert "#1035" in readme_text
    assert "Synthetic" in readme_text

    assert all(case.get("synthetic") is True for case in CASES)
    assert all(ctrl.get("synthetic") is True for ctrl in CONTROLS)
    assert len({case["id"] for case in CASES}) == len(CASES)
    assert len({ctrl["control_id"] for ctrl in CONTROLS}) == len(CONTROLS)

    required_categories = {
        "bounded_burst",
        "operation_class_isolation",
        "concurrent_callers",
        "tenant_isolation",
        "limit_rollover",
        "untrusted_headers",
    }
    assert required_categories <= {case["category"] for case in CASES}

    for path in (README_PATH, CASES_PATH, CONTROLS_PATH):
        text = path.read_text(encoding="utf-8")
        for rx in SECRET_PATTERNS:
            assert rx.search(text) is None, f"secret-like pattern in {path}"


@pytest.mark.parametrize("case", CASES, ids=lambda case: case["id"])
def test_synthetic_rate_limiting_case(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    clock = VirtualClock(case["start_time"])
    limiter = BudgetLimiter(clock=clock)
    principals = CASES_DATA["principals"]
    tenants = CASES_DATA["tenants"]

    for idx, step in enumerate(case["steps"]):
        clock.advance(step["dt"])
        decision = limiter.check(
            principal=principals[step["principal"]],
            tenant=tenants[step["tenant"]],
            operation_class=step["operation_class"],
            now=clock.now,
            headers=step.get("headers"),
        )
        _assert_decision_matches(
            decision,
            step["expected"],
            label=f"{case['id']}:step[{idx}]",
        )


@pytest.mark.parametrize("control", CONTROLS, ids=lambda ctrl: ctrl["control_id"])
def test_synthetic_negative_control(control: dict[str, Any]) -> None:
    assert control["synthetic"] is True
    operation = control["operation"]

    if operation == "unknown_operation_class":
        limiter = BudgetLimiter(clock=VirtualClock(0.0))
        expected = control["expected"]
        for probe in control["probes"]:
            with pytest.raises(ValueError) as exc_info:
                limiter.check(
                    principal=control["principal"],
                    tenant=control["tenant"],
                    operation_class=probe["operation_class"],
                    now=0.0,
                )
            assert expected["message_contains"] in str(exc_info.value), (
                f"{control['control_id']}:{probe['probe_id']}"
            )
        return

    if operation == "untrusted_header_bypass_attempt":
        clock = VirtualClock(0.0)
        limiter = BudgetLimiter(clock=clock)
        for _ in range(control["burst_to_exhaust"]):
            ok = limiter.check(
                principal=control["principal"],
                tenant=control["tenant"],
                operation_class=control["operation_class"],
                now=clock.now,
            )
            assert ok["allowed"] is True

        expected = control["expected"]
        for attempt in control["spoof_attempts"]:
            denied = limiter.check(
                principal=control["principal"],
                tenant=control["tenant"],
                operation_class=control["operation_class"],
                now=clock.now,
                headers=attempt["headers"],
            )
            label = f"{control['control_id']}:{attempt['attempt_id']}"
            assert denied["allowed"] is expected["allowed"], label
            assert denied["remaining"] == expected["remaining"], label
            assert denied["limit"] == expected["limit"], label
            assert denied["retry_after_seconds"] == pytest.approx(
                expected["retry_after_seconds"], abs=1e-9
            ), label
            assert len(denied["ignored_headers"]) == expected["ignored_count"], label
            assert set(denied["ignored_headers"]) == set(attempt["headers"].keys()), label
        return

    if operation == "clock_rewind":
        t0 = float(control["initial_time"])
        limiter = BudgetLimiter(clock=VirtualClock(t0))
        burst = OPERATION_CLASS_LIMITS[control["operation_class"]]["burst"]
        for _ in range(burst):
            assert (
                limiter.check(
                    principal=control["principal"],
                    tenant=control["tenant"],
                    operation_class=control["operation_class"],
                    now=t0,
                )["allowed"]
                is True
            )

        expected = control["expected"]
        for rewound_now in control["rewind_times"]:
            decision = limiter.check(
                principal=control["principal"],
                tenant=control["tenant"],
                operation_class=control["operation_class"],
                now=float(rewound_now),
            )
            assert decision["allowed"] is expected["allowed"]
            assert decision["remaining"] == expected["remaining"]
            assert decision["limit"] == expected["limit"]
            assert decision["retry_after_seconds"] == pytest.approx(
                expected["retry_after_seconds"], abs=1e-9
            )
        return

    if operation == "burst_ceiling_overflow_check":
        clock = VirtualClock(control["initial_time"])
        limiter = BudgetLimiter(clock=clock)
        assert (
            limiter.check(
                principal=control["principal"],
                tenant=control["tenant"],
                operation_class=control["operation_class"],
                now=clock.now,
            )["allowed"]
            is True
        )

        clock.advance(control["idle_seconds"])
        expected = control["expected"]
        first = limiter.check(
            principal=control["principal"],
            tenant=control["tenant"],
            operation_class=control["operation_class"],
            now=clock.now,
        )
        _assert_decision_matches(
            first,
            {**expected["first_after_idle"], "ignored_headers": []},
            label=f"{control['control_id']}:first_after_idle",
        )

        for _ in range(expected["additional_allowed_before_denial"]):
            assert (
                limiter.check(
                    principal=control["principal"],
                    tenant=control["tenant"],
                    operation_class=control["operation_class"],
                    now=clock.now,
                )["allowed"]
                is True
            )

        sixth = limiter.check(
            principal=control["principal"],
            tenant=control["tenant"],
            operation_class=control["operation_class"],
            now=clock.now,
        )
        _assert_decision_matches(
            sixth,
            {**expected["sixth_request_denied"], "ignored_headers": []},
            label=f"{control['control_id']}:sixth_request_denied",
        )
        return

    if operation == "sub_threshold_refill":
        clock = VirtualClock(control["initial_time"])
        limiter = BudgetLimiter(clock=clock)
        burst = OPERATION_CLASS_LIMITS[control["operation_class"]]["burst"]
        for _ in range(burst):
            assert (
                limiter.check(
                    principal=control["principal"],
                    tenant=control["tenant"],
                    operation_class=control["operation_class"],
                    now=clock.now,
                )["allowed"]
                is True
            )

        for idx, step in enumerate(control["steps"]):
            clock.advance(step["dt"])
            decision = limiter.check(
                principal=control["principal"],
                tenant=control["tenant"],
                operation_class=control["operation_class"],
                now=clock.now,
            )
            _assert_decision_matches(
                decision,
                {
                    "allowed": step["allowed"],
                    "remaining": step["remaining"],
                    "limit": burst,
                    "retry_after_seconds": step["retry_after_seconds"],
                    "ignored_headers": [],
                },
                label=f"{control['control_id']}:step[{idx}]",
            )
        return

    if operation == "default_clock_when_now_omitted":
        clock = VirtualClock(control["start_time"])
        limiter = BudgetLimiter(clock=clock)
        burst = OPERATION_CLASS_LIMITS[control["operation_class"]]["burst"]
        for _ in range(burst):
            assert (
                limiter.check(
                    principal=control["principal"],
                    tenant=control["tenant"],
                    operation_class=control["operation_class"],
                )["allowed"]
                is True
            )

        denied = limiter.check(
            principal=control["principal"],
            tenant=control["tenant"],
            operation_class=control["operation_class"],
        )
        assert denied["allowed"] is False
        assert denied["retry_after_seconds"] == pytest.approx(
            control["expected"]["denied_retry_after_seconds"], abs=1e-9
        )

        clock.advance(control["rollover_advance_seconds"])
        recovered = limiter.check(
            principal=control["principal"],
            tenant=control["tenant"],
            operation_class=control["operation_class"],
        )
        assert recovered["allowed"] is control["expected"]["allowed_after_advance"]
        return

    if operation == "caller_headers_unmodified":
        limiter = BudgetLimiter(clock=VirtualClock(0.0))
        original = copy.deepcopy(control["headers"])
        headers = copy.deepcopy(original)
        decision = limiter.check(
            principal=control["principal"],
            tenant=control["tenant"],
            operation_class=control["operation_class"],
            now=0.0,
            headers=headers,
        )
        assert headers == original
        assert decision["ignored_headers"] == control["expected"]["ignored_headers"]
        return

    if operation == "invariant_check":
        expected = control["expected"]
        assert OPERATION_CLASS_LIMITS["catalog_read"]["rate"] == expected["catalog_read_rate"]
        assert OPERATION_CLASS_LIMITS["catalog_read"]["burst"] == expected["catalog_read_burst"]
        assert OPERATION_CLASS_LIMITS["ingestion"]["rate"] == expected["ingestion_rate"]
        assert OPERATION_CLASS_LIMITS["ingestion"]["burst"] == expected["ingestion_burst"]
        assert (
            OPERATION_CLASS_LIMITS["catalog_read"]["burst"]
            != OPERATION_CLASS_LIMITS["ingestion"]["burst"]
        )
        assert (
            OPERATION_CLASS_LIMITS["catalog_read"]["rate"]
            != OPERATION_CLASS_LIMITS["ingestion"]["rate"]
        )
        assert set(expected["required_untrusted_headers"]) <= UNTRUSTED_HEADERS
        limiter = BudgetLimiter(clock=VirtualClock(0.0))
        assert limiter._key("p1", "t1", "catalog_read") != limiter._key(
            "p2", "t1", "catalog_read"
        )
        assert limiter._key("p1", "t1", "catalog_read") != limiter._key(
            "p1", "t2", "catalog_read"
        )
        assert limiter._key("p1", "t1", "catalog_read") != limiter._key(
            "p1", "t1", "ingestion"
        )
        return

    raise AssertionError(f"Unhandled negative control operation: {operation!r}")


def test_concurrent_threads_isolated_across_principals_and_tenants() -> None:
    """Concurrent callers across distinct tenants/principals never throttle each other."""
    clock = VirtualClock(500.0)
    limiter = BudgetLimiter(clock=clock)
    callers = [
        ("principal-synthetic-worker-1", "tenant-synthetic-alpha-001", "ingestion", 5),
        ("principal-synthetic-worker-2", "tenant-synthetic-alpha-001", "ingestion", 5),
        ("principal-synthetic-worker-1", "tenant-synthetic-beta-002", "ingestion", 5),
        ("principal-synthetic-worker-3", "tenant-synthetic-beta-002", "catalog_read", 20),
    ]
    barrier = threading.Barrier(len(callers))

    def _run_caller(spec: tuple[str, str, str, int]) -> tuple[str, int, bool]:
        principal, tenant, op_class, burst = spec
        barrier.wait(timeout=5.0)
        allowed_count = 0
        for _ in range(burst):
            res = limiter.check(
                principal=principal,
                tenant=tenant,
                operation_class=op_class,
                now=clock.now,
            )
            if res["allowed"]:
                allowed_count += 1
        denied = limiter.check(
            principal=principal,
            tenant=tenant,
            operation_class=op_class,
            now=clock.now,
        )
        return f"{principal}:{tenant}:{op_class}", allowed_count, denied["allowed"]

    with ThreadPoolExecutor(max_workers=len(callers)) as pool:
        results = list(pool.map(_run_caller, callers))

    for idx, (_principal, _tenant, _op_class, expected_burst) in enumerate(callers):
        label, allowed_count, extra_allowed = results[idx]
        assert allowed_count == expected_burst, label
        assert extra_allowed is False, label
