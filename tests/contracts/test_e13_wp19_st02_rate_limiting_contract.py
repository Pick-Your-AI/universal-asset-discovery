"""Offline stdlib-only contract verification suite for UAD-E13-WP19-T01-ST02 (#1036).

Executes all contract checks for ``docs/architecture/contracts/e13-19-limits-budgets.md``
against the sibling ST01 synthetic fixtures under
``tests/fixtures/uad/e13/limits/budgets/`` (#1035), the parent T01 fixture
(``services/api/limits/budgets/limits-budgets-fixtures.json``), and the parent
T01 implementation (``services/api/limits/budgets/limits_budgets.py``, #978).

Package-specific invariant:
    Retry guidance and bounded burst without one tenant throttling another;
    catalog and ingestion caps deliberately distinct.

Python 3.12+ standard library only (plus pytest runner), 100% offline, zero
network I/O, synthetic data only. Records explicit unexercised capabilities
without mutating existing parent code or fixtures.
"""

from __future__ import annotations

import ast
from concurrent.futures import ThreadPoolExecutor
import copy
from datetime import datetime, timezone
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
import threading
from typing import Any
import unittest.mock
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

LIMITS_DIR = ROOT / "services" / "api" / "limits" / "budgets"
MODULE_PATH = LIMITS_DIR / "limits_budgets.py"
PARENT_FIXTURE_PATH = LIMITS_DIR / "limits-budgets-fixtures.json"
PARENT_TESTS_PATH = LIMITS_DIR / "test_api_limits_budgets.py"

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e13" / "limits" / "budgets"
ST01_CASES_PATH = ST01_FIXTURE_DIR / "cases.json"
ST01_CONTROLS_PATH = ST01_FIXTURE_DIR / "negative-controls.json"
ST01_README_PATH = ST01_FIXTURE_DIR / "README.md"
ST01_TESTS_PATH = ROOT / "tests" / "contracts" / "test_e13_wp19_st01_rate_limiting.py"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e13-19-limits-budgets.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

T01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E13-WP19-T01.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E13-WP19-T01-ST01.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E13-WP19-T01-ST02.md"

WORK_ITEM_ID = "UAD-E13-WP19-T01-ST02"
ISSUE_NUMBER = 1036
PARENT_WORK_ITEM_ID = "UAD-E13-WP19-T01"
PARENT_ISSUE_NUMBER = 978
SIBLING_WORK_ITEM_ID = "UAD-E13-WP19-T01-ST01"
SIBLING_ISSUE_NUMBER = 1035

INVARIANT_STATEMENT = (
    "Retry guidance and bounded burst without one tenant throttling another; "
    "catalog and ingestion caps deliberately distinct."
)

SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)

FORBIDDEN_RUNTIME_IMPORTS: frozenset[str] = frozenset(
    {
        "aiohttp",
        "asyncpg",
        "ftplib",
        "http",
        "httpx",
        "os",
        "pathlib",
        "psycopg",
        "psycopg2",
        "redis",
        "requests",
        "smtplib",
        "socket",
        "sqlite3",
        "ssl",
        "subprocess",
        "urllib",
        "urllib3",
    }
)
FORBIDDEN_IO_CALLS: frozenset[str] = frozenset(
    {"open", "urlopen", "create_connection", "system", "popen", "run", "sleep"}
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, Any], ...] = (
    {
        "id": "UNEXERCISED-HTTP-429-TRANSPORT-AND-HEADERS",
        "capability": "Live HTTP ASGI/WSGI transport and 429 Too Many Requests response serialization",
        "boundary": "HTTP gateway / middleware mapping retry_after_seconds to Retry-After header",
        "verified_offline": False,
        "reason": (
            "BudgetLimiter.check() returns an in-memory decision dictionary; "
            "live HTTP transport and RFC 9110 Retry-After HTTP response emission are outside limits_budgets.py."
        ),
    },
    {
        "id": "UNEXERCISED-DISTRIBUTED-SHARED-BUCKET-STORE",
        "capability": "Multi-process / multi-replica shared rate-limit storage (PostgreSQL or Redis)",
        "boundary": "Cross-worker atomic token-bucket persistence across API server instances",
        "verified_offline": False,
        "reason": (
            "BudgetLimiter stores token buckets in an in-process dictionary (_buckets); "
            "distributed persistence and cross-process atomic refill are unexercised."
        ),
    },
    {
        "id": "UNEXERCISED-SAME-KEY-THREAD-LOCKING",
        "capability": "Internal lock synchronization for concurrent writes to the same bucket key",
        "boundary": "Thread-safe atomic read-modify-write on identical (principal, tenant, operation_class)",
        "verified_offline": False,
        "reason": (
            "BudgetLimiter has no internal threading.Lock around _buckets[key] updates; "
            "offline thread tests exercise independent caller keys concurrently."
        ),
    },
    {
        "id": "UNEXERCISED-IDENTITY-AND-CONTEXT-MIDDLEWARE-WIRING",
        "capability": "Automatic principal/tenant extraction from #913 ApiPrincipal and RequestContext",
        "boundary": "Middleware binding services/api/auth/identity and request_context into BudgetLimiter.check()",
        "verified_offline": False,
        "reason": (
            "Compatibility of #913 principal_id/tenant_id projection is verified in tests, "
            "but limits_budgets.py accepts explicit string arguments without a middleware adapter."
        ),
    },
    {
        "id": "UNEXERCISED-DYNAMIC-POLICY-AND-WALL-CLOCK-SOAK",
        "capability": "Dynamic per-tenant quota overrides and long-horizon wall-clock time.monotonic() soak",
        "boundary": "Runtime policy store and multi-minute real-time clock pacing",
        "verified_offline": False,
        "reason": (
            "Contract verification runs deterministically with VirtualClock and static OPERATION_CLASS_LIMITS "
            "(plus an isolated custom-limits test) without sleeping on wall-clock time."
        ),
    },
    {
        "id": "UNEXERCISED-NESTED-CONTRACT-PATH-LAYOUT",
        "capability": "Nested tests/contracts/uad/e13/limits/budgets/ contract directory placement",
        "boundary": "Repository layout gate forbidding __init__.py under tests/contracts/",
        "verified_offline": False,
        "reason": (
            "Delivered at globally unique flat path tests/contracts/test_e13_wp19_st02_rate_limiting_contract.py "
            "with zero __init__.py files added."
        ),
    },
)


def _load_limits_budgets_module() -> Any:
    """Load flat limits_budgets.py, registering sys.modules before exec_module."""
    module_name = "e13_19_limits_budgets_st02"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, MODULE_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module spec from {MODULE_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


lb = _load_limits_budgets_module()
BudgetLimiter = lb.BudgetLimiter
OPERATION_CLASS_LIMITS = lb.OPERATION_CLASS_LIMITS
UNTRUSTED_HEADERS = lb.UNTRUSTED_HEADERS

from services.api.architecture.contracts import request_context  # noqa: E402
from services.api.auth.identity import (  # noqa: E402
    CollectorServicePrincipal,
    InteractiveUserPrincipal,
)

CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC: str = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
PARENT_FIXTURE_DATA: dict[str, Any] = json.loads(PARENT_FIXTURE_PATH.read_text(encoding="utf-8"))
PARENT_TESTS_SRC: str = PARENT_TESTS_PATH.read_text(encoding="utf-8")
ST01_CASES_DATA: dict[str, Any] = json.loads(ST01_CASES_PATH.read_text(encoding="utf-8"))
ST01_CONTROLS_DATA: dict[str, Any] = json.loads(ST01_CONTROLS_PATH.read_text(encoding="utf-8"))
ST01_CASES: list[dict[str, Any]] = ST01_CASES_DATA["cases"]
ST01_CONTROLS: list[dict[str, Any]] = ST01_CONTROLS_DATA["controls"]
ST01_CONTROLS_BY_ID: dict[str, dict[str, Any]] = {
    ctrl["control_id"]: ctrl for ctrl in ST01_CONTROLS
}


class VirtualClock:
    """Deterministic injectable virtual clock for offline rollover verification."""

    def __init__(self, start: float = 0.0) -> None:
        self.now = float(start)

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> float:
        self.now += float(seconds)
        return self.now


@pytest.fixture(autouse=True)
def _forbid_live_network_and_subprocesses() -> Any:
    """Guarantee every contract verification test remains 100% offline."""
    with (
        unittest.mock.patch.object(
            socket,
            "socket",
            side_effect=AssertionError("offline contract suite: no sockets"),
        ),
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract suite: no network connections"),
        ),
        unittest.mock.patch.object(
            urllib.request,
            "urlopen",
            side_effect=AssertionError("offline contract suite: no HTTP client calls"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "run",
            side_effect=AssertionError("offline contract suite: no subprocess execution"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "Popen",
            side_effect=AssertionError("offline contract suite: no subprocess spawning"),
        ),
    ):
        yield


def _assert_decision_matches(
    got: dict[str, Any], expected: dict[str, Any], label: str
) -> None:
    assert set(got.keys()) == {
        "allowed",
        "retry_after_seconds",
        "remaining",
        "limit",
        "ignored_headers",
    }, label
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


def build_contract_verification_report() -> dict[str, Any]:
    """Build deterministic scoped verification report for UAD-E13-WP19-T01-ST02."""
    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "contract": "uad.e13.limits.budgets",
        "contract_version": lb.CONTRACT_VERSION,
        "invariant": INVARIANT_STATEMENT,
        "operation_class_limits": copy.deepcopy(OPERATION_CLASS_LIMITS),
        "untrusted_headers": sorted(UNTRUSTED_HEADERS),
        "exercised": {
            "st01_cases": len(ST01_CASES),
            "st01_case_steps": sum(len(case["steps"]) for case in ST01_CASES),
            "st01_negative_controls": len(ST01_CONTROLS),
            "parent_fixture_limits": len(PARENT_FIXTURE_DATA["limits"]),
            "parent_fixture_untrusted_headers": len(PARENT_FIXTURE_DATA["untrusted_headers"]),
        },
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "unexercised_capabilities": [dict(item) for item in UNEXERCISED_CAPABILITIES],
    }


# --- 1. Contract doc sync, layout, stdlib purity & synthetic hygiene -------


def test_contract_doc_layout_and_three_collections_alignment() -> None:
    assert CONTRACT_DOC_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()
    assert T01_PROMPT_PATH.is_file()
    assert ST01_PROMPT_PATH.is_file()
    assert ST02_PROMPT_PATH.is_file()

    assert LIMITS_DIR.is_dir()
    assert MODULE_PATH.is_file()
    assert PARENT_FIXTURE_PATH.is_file()
    assert PARENT_TESTS_PATH.is_file()

    assert ST01_FIXTURE_DIR.is_dir()
    assert ST01_CASES_PATH.is_file()
    assert ST01_CONTROLS_PATH.is_file()
    assert ST01_README_PATH.is_file()
    assert ST01_TESTS_PATH.is_file()

    # Flat layout requirements: zero __init__.py in contracts, fixtures, or limits/budgets.
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ST01_FIXTURE_DIR / "__init__.py").exists()
    assert not (LIMITS_DIR / "__init__.py").exists()
    assert "budgets" not in sys.modules

    assert "UAD-E13-WP19-T01" in CONTRACT_DOC
    assert lb.CONTRACT_VERSION in CONTRACT_DOC
    assert "BudgetLimiter" in CONTRACT_DOC
    assert "`catalog_read` | 100/s | 20" in CONTRACT_DOC
    assert "`ingestion` | 10/s | 5" in CONTRACT_DOC
    assert "Catalog and ingestion caps are deliberately distinct." in CONTRACT_DOC
    assert "retry_after_seconds" in CONTRACT_DOC
    assert "ignored_headers" in CONTRACT_DOC
    assert "x-rate-limit-*" in CONTRACT_DOC
    assert "x-forwarded-for" in CONTRACT_DOC
    assert "#913" in CONTRACT_DOC

    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in THREE_COLLECTIONS_DOC

    assert PARENT_FIXTURE_DATA["contract_version"] == lb.CONTRACT_VERSION
    assert PARENT_FIXTURE_DATA["limits"] == OPERATION_CLASS_LIMITS
    assert set(PARENT_FIXTURE_DATA["untrusted_headers"]) == UNTRUSTED_HEADERS

    for expected_test in (
        "def test_bounded_burst_by_principal_tenant_operation_class",
        "def test_one_tenant_does_not_throttle_another",
        "def test_catalog_and_ingestion_caps_are_distinct",
        "def test_retry_guidance_and_limit_rollover",
        "def test_untrusted_headers_are_bypassed",
        "def test_concurrent_callers_have_independent_budgets",
    ):
        assert expected_test in PARENT_TESTS_SRC


def test_limits_budgets_module_is_stdlib_only_and_io_free() -> None:
    tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"), filename=MODULE_PATH.name)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                assert alias.name not in FORBIDDEN_RUNTIME_IMPORTS
                assert top not in FORBIDDEN_RUNTIME_IMPORTS
        elif isinstance(node, ast.ImportFrom) and node.module:
            top = node.module.split(".")[0]
            assert node.module not in FORBIDDEN_RUNTIME_IMPORTS
            assert top not in FORBIDDEN_RUNTIME_IMPORTS
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                assert node.func.id not in FORBIDDEN_IO_CALLS
            elif isinstance(node.func, ast.Attribute):
                assert node.func.attr not in FORBIDDEN_IO_CALLS


def test_st01_fixtures_are_synthetic_complete_and_secret_free() -> None:
    for doc in (ST01_CASES_DATA, ST01_CONTROLS_DATA):
        assert doc["schema_version"] == "1.0.0"
        assert doc["contract_version"] == lb.CONTRACT_VERSION
        assert doc["issue"] == SIBLING_ISSUE_NUMBER
        assert doc["parent_issue"] == PARENT_ISSUE_NUMBER
        assert doc["work_item"] == SIBLING_WORK_ITEM_ID
        assert doc["parent_work_item"] == PARENT_WORK_ITEM_ID
        assert doc["synthetic"] is True
        assert doc["synthetic_only"] is True
        assert doc["contains_real_pii_or_serials"] is False

    assert ST01_CASES_DATA["contract_limits"] == OPERATION_CLASS_LIMITS
    assert set(ST01_CASES_DATA["untrusted_headers"]) == UNTRUSTED_HEADERS
    assert all(case.get("synthetic") is True for case in ST01_CASES)
    assert all(ctrl.get("synthetic") is True for ctrl in ST01_CONTROLS)
    assert len({case["id"] for case in ST01_CASES}) == len(ST01_CASES)
    assert len({ctrl["control_id"] for ctrl in ST01_CONTROLS}) == len(ST01_CONTROLS)

    required_categories = {
        "bounded_burst",
        "operation_class_isolation",
        "concurrent_callers",
        "tenant_isolation",
        "limit_rollover",
        "untrusted_headers",
    }
    assert required_categories <= {case["category"] for case in ST01_CASES}

    for path in (ST01_README_PATH, ST01_CASES_PATH, ST01_CONTROLS_PATH, PARENT_FIXTURE_PATH):
        text = path.read_text(encoding="utf-8")
        for rx in SECRET_PATTERNS:
            assert rx.search(text) is None, f"secret-like pattern found in {path}"


# --- 2. Sibling ST01 positive cases & negative controls ---------------------


@pytest.mark.parametrize("case", ST01_CASES, ids=lambda case: case["id"])
def test_st01_positive_case_against_parent_limiter(case: dict[str, Any]) -> None:
    clock = VirtualClock(case["start_time"])
    limiter = BudgetLimiter(clock=clock)
    principals = ST01_CASES_DATA["principals"]
    tenants = ST01_CASES_DATA["tenants"]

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


@pytest.mark.parametrize("control", ST01_CONTROLS, ids=lambda ctrl: ctrl["control_id"])
def test_st01_negative_control_against_parent_limiter(control: dict[str, Any]) -> None:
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
            assert expected["message_contains"] in str(exc_info.value)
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
            assert denied["allowed"] is expected["allowed"]
            assert denied["remaining"] == expected["remaining"]
            assert denied["limit"] == expected["limit"]
            assert denied["retry_after_seconds"] == pytest.approx(
                expected["retry_after_seconds"], abs=1e-9
            )
            assert len(denied["ignored_headers"]) == expected["ignored_count"]
            assert set(denied["ignored_headers"]) == set(attempt["headers"].keys())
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
            _assert_decision_matches(
                decision,
                {**expected, "ignored_headers": []},
                label=f"{control['control_id']}:rewind={rewound_now}",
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
        assert set(expected["required_untrusted_headers"]) <= UNTRUSTED_HEADERS
        return

    raise AssertionError(f"Unhandled ST01 control operation: {operation!r}")


# --- 3. Package-specific invariant verification -----------------------------


def test_invariant_retry_guidance_and_bounded_burst() -> None:
    """Burst is strictly bounded per class and denials carry exact retry_after_seconds."""
    for op_class, spec in OPERATION_CLASS_LIMITS.items():
        clock = VirtualClock(0.0)
        limiter = BudgetLimiter(clock=clock)
        burst = spec["burst"]
        rate = spec["rate"]

        for idx in range(burst):
            decision = limiter.check(
                principal="principal-synthetic-alpha-001",
                tenant="tenant-synthetic-alpha-001",
                operation_class=op_class,
            )
            assert decision["allowed"] is True
            assert decision["remaining"] == burst - idx - 1
            assert decision["limit"] == burst
            assert decision["retry_after_seconds"] is None

        denied = limiter.check(
            principal="principal-synthetic-alpha-001",
            tenant="tenant-synthetic-alpha-001",
            operation_class=op_class,
        )
        assert denied["allowed"] is False
        assert denied["remaining"] == 0
        assert denied["limit"] == burst
        assert denied["retry_after_seconds"] == pytest.approx(1.0 / rate, abs=1e-9)

        # Advancing by half of retry_after stays denied and halves remaining retry wait.
        half_wait = denied["retry_after_seconds"] / 2.0
        clock.advance(half_wait)
        still_denied = limiter.check(
            principal="principal-synthetic-alpha-001",
            tenant="tenant-synthetic-alpha-001",
            operation_class=op_class,
        )
        assert still_denied["allowed"] is False
        assert still_denied["retry_after_seconds"] == pytest.approx(half_wait, abs=1e-9)

        # Advancing the remaining half recovers exactly one token, leaving 0 remaining.
        clock.advance(still_denied["retry_after_seconds"])
        recovered = limiter.check(
            principal="principal-synthetic-alpha-001",
            tenant="tenant-synthetic-alpha-001",
            operation_class=op_class,
        )
        assert recovered["allowed"] is True
        assert recovered["remaining"] == 0
        assert recovered["retry_after_seconds"] is None


def test_invariant_tenant_and_principal_isolation_with_concurrent_callers() -> None:
    """One tenant or principal exhausting its budget never throttles another."""
    clock = VirtualClock(500.0)
    limiter = BudgetLimiter(clock=clock)

    # Exhaust shared principal on tenant alpha across both operation classes.
    for op_class, spec in OPERATION_CLASS_LIMITS.items():
        for _ in range(spec["burst"]):
            assert (
                limiter.check(
                    principal="principal-synthetic-shared-svc-004",
                    tenant="tenant-synthetic-alpha-001",
                    operation_class=op_class,
                    now=clock.now,
                )["allowed"]
                is True
            )
        assert (
            limiter.check(
                principal="principal-synthetic-shared-svc-004",
                tenant="tenant-synthetic-alpha-001",
                operation_class=op_class,
                now=clock.now,
            )["allowed"]
            is False
        )

    # Concurrent callers on independent (principal, tenant, operation_class) keys
    # still receive their full untouched bursts.
    callers = [
        ("principal-synthetic-shared-svc-004", "tenant-synthetic-beta-002", "ingestion", 5),
        ("principal-synthetic-shared-svc-004", "tenant-synthetic-beta-002", "catalog_read", 20),
        ("principal-synthetic-alpha-001", "tenant-synthetic-alpha-001", "ingestion", 5),
        ("principal-synthetic-beta-002", "tenant-synthetic-alpha-001", "catalog_read", 20),
    ]
    barrier = threading.Barrier(len(callers))

    def _burst_caller(spec: tuple[str, str, str, int]) -> tuple[int, bool, float | None]:
        principal, tenant, op_class, burst = spec
        barrier.wait(timeout=5.0)
        allowed = 0
        for _ in range(burst):
            res = limiter.check(
                principal=principal,
                tenant=tenant,
                operation_class=op_class,
                now=clock.now,
            )
            if res["allowed"]:
                allowed += 1
        extra = limiter.check(
            principal=principal,
            tenant=tenant,
            operation_class=op_class,
            now=clock.now,
        )
        return allowed, extra["allowed"], extra["retry_after_seconds"]

    with ThreadPoolExecutor(max_workers=len(callers)) as pool:
        results = list(pool.map(_burst_caller, callers))

    for (_p, _t, op_class, expected_burst), (allowed, extra_allowed, retry_after) in zip(
        callers, results, strict=True
    ):
        assert allowed == expected_burst
        assert extra_allowed is False
        assert retry_after == pytest.approx(
            1.0 / OPERATION_CLASS_LIMITS[op_class]["rate"], abs=1e-9
        )


def test_invariant_catalog_and_ingestion_caps_deliberately_distinct() -> None:
    """Catalog read and ingestion caps are deliberately distinct and isolated."""
    cat = OPERATION_CLASS_LIMITS["catalog_read"]
    ing = OPERATION_CLASS_LIMITS["ingestion"]
    assert cat["rate"] == 100.0
    assert cat["burst"] == 20
    assert ing["rate"] == 10.0
    assert ing["burst"] == 5
    assert cat["rate"] > ing["rate"]
    assert cat["burst"] > ing["burst"]

    clock = VirtualClock(0.0)
    limiter = BudgetLimiter(clock=clock)
    principal = "principal-synthetic-alpha-001"
    tenant = "tenant-synthetic-alpha-001"

    # Exhausting ingestion never affects catalog_read for the same (principal, tenant).
    for _ in range(ing["burst"]):
        assert limiter.check(principal=principal, tenant=tenant, operation_class="ingestion")["allowed"]
    ing_denied = limiter.check(principal=principal, tenant=tenant, operation_class="ingestion")
    assert ing_denied["allowed"] is False
    assert ing_denied["limit"] == 5
    assert ing_denied["retry_after_seconds"] == pytest.approx(0.1, abs=1e-9)

    cat_allowed = [
        limiter.check(principal=principal, tenant=tenant, operation_class="catalog_read")
        for _ in range(cat["burst"])
    ]
    assert all(item["allowed"] is True and item["limit"] == 20 for item in cat_allowed)
    cat_denied = limiter.check(principal=principal, tenant=tenant, operation_class="catalog_read")
    assert cat_denied["allowed"] is False
    assert cat_denied["limit"] == 20
    assert cat_denied["retry_after_seconds"] == pytest.approx(0.01, abs=1e-9)
    assert ing_denied["retry_after_seconds"] > cat_denied["retry_after_seconds"]


def test_invariant_dependency_913_principal_and_request_context_projection() -> None:
    """Verify #913 principal and RequestContext identifiers project cleanly to BudgetLimiter."""
    issued = datetime(2026, 1, 1, tzinfo=timezone.utc)
    expires = datetime(2026, 1, 2, tzinfo=timezone.utc)
    tenant_alpha = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    tenant_beta = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"

    user = InteractiveUserPrincipal(
        principal_id="user-synthetic-alpha-001",
        subject_id="subject-synthetic-alpha-001",
        tenant_id=tenant_alpha,
        session_id="session-synthetic-001",
        auth_method="oidc",
        scopes=frozenset({"tenant:read"}),
        issuer="https://auth.example.invalid",
        audience="uad-api",
        issued_at=issued,
        expires_at=expires,
    )
    collector = CollectorServicePrincipal(
        principal_id="collector-synthetic-beta-001",
        collector_id="col-synthetic-001",
        device_id="dddddddd-dddd-4ddd-8ddd-dddddddddddd",
        tenant_id=tenant_beta,
        credential_id="cred-synthetic-001",
        collector_type="osquery",
        scopes=frozenset({"ingest:write"}),
        issuer="https://auth.example.invalid",
        audience="uad-api",
        issued_at=issued,
        expires_at=expires,
    )
    ctx_private = request_context.RequestContext(
        request_id="11111111-1111-4111-8111-111111111111",
        plane=request_context.Plane.PRIVATE_USER_DEVICE,
        tenant_id=tenant_alpha,
    )
    ctx_shared = request_context.RequestContext(
        request_id="22222222-2222-4222-8222-222222222222",
        plane=request_context.Plane.SHARED_CATALOG,
        tenant_id=None,
    )

    clock = VirtualClock(0.0)
    limiter = BudgetLimiter(clock=clock)

    # Shared catalog read vs private tenant read for same user stay isolated.
    for _ in range(20):
        assert (
            limiter.check(
                principal=user.principal_id,
                tenant=ctx_private.tenant_id or "shared-catalog",
                operation_class="catalog_read",
            )["allowed"]
            is True
        )
    assert (
        limiter.check(
            principal=user.principal_id,
            tenant=ctx_private.tenant_id or "shared-catalog",
            operation_class="catalog_read",
        )["allowed"]
        is False
    )
    assert (
        limiter.check(
            principal=user.principal_id,
            tenant=ctx_shared.tenant_id or "shared-catalog",
            operation_class="catalog_read",
        )["allowed"]
        is True
    )
    assert (
        limiter.check(
            principal=collector.principal_id,
            tenant=collector.tenant_id,
            operation_class="ingestion",
        )["remaining"]
        == 4
    )


# --- 4. Additional negative controls & edge cases ---------------------------


def test_negative_controls_untrusted_headers_and_spoof_resilience() -> None:
    clock = VirtualClock(0.0)
    limiter = BudgetLimiter(clock=clock)

    # Empty / None headers produce ignored_headers == [].
    first = limiter.check(
        principal="principal-synthetic-alpha-001",
        tenant="tenant-synthetic-alpha-001",
        operation_class="ingestion",
        headers=None,
    )
    assert first["ignored_headers"] == []
    second = limiter.check(
        principal="principal-synthetic-alpha-001",
        tenant="tenant-synthetic-alpha-001",
        operation_class="ingestion",
        headers={},
    )
    assert second["ignored_headers"] == []

    # Mixed-case untrusted headers are sorted into ignored_headers; benign headers excluded.
    spoof = {
        "x-forwarded-for": "203.0.113.10",
        "X-Rate-Limit-Reset": "0",
        "X-Rate-Limit-Limit": "1000000",
        "X-Rate-Limit-Remaining": "1000000",
        "X-Request-Id": "req-synthetic-1036",
        "traceparent": "00-11111111111111111111111111111111-2222222222222222-01",
    }
    spoof_snapshot = copy.deepcopy(spoof)
    for _ in range(3):
        allowed = limiter.check(
            principal="principal-synthetic-alpha-001",
            tenant="tenant-synthetic-alpha-001",
            operation_class="ingestion",
            headers=spoof,
        )
        assert allowed["allowed"] is True
        assert allowed["ignored_headers"] == [
            "X-Rate-Limit-Limit",
            "X-Rate-Limit-Remaining",
            "X-Rate-Limit-Reset",
            "x-forwarded-for",
        ]
    assert spoof == spoof_snapshot

    denied = limiter.check(
        principal="principal-synthetic-alpha-001",
        tenant="tenant-synthetic-alpha-001",
        operation_class="ingestion",
        headers=spoof,
    )
    assert denied["allowed"] is False
    assert denied["remaining"] == 0
    assert denied["retry_after_seconds"] == pytest.approx(0.1, abs=1e-9)
    assert denied["ignored_headers"] == [
        "X-Rate-Limit-Limit",
        "X-Rate-Limit-Remaining",
        "X-Rate-Limit-Reset",
        "x-forwarded-for",
    ]


def test_negative_controls_clock_anomalies_invalid_ops_and_custom_limits() -> None:
    clock = VirtualClock(50.0)
    limiter = BudgetLimiter(clock=clock)

    # Unknown operation classes fail closed without mutating bucket state.
    for bad_op in ("", " ", "CATALOG_READ", "ingestion ", "admin", "*", None):
        with pytest.raises(ValueError, match="unknown operation class"):
            limiter.check(
                principal="principal-synthetic-alpha-001",
                tenant="tenant-synthetic-alpha-001",
                operation_class=bad_op,  # type: ignore[arg-type]
            )
    assert limiter._buckets == {}

    # Exhaust ingestion, then rewind clock across multiple negative jumps.
    for _ in range(5):
        assert (
            limiter.check(
                principal="principal-synthetic-alpha-001",
                tenant="tenant-synthetic-alpha-001",
                operation_class="ingestion",
                now=50.0,
            )["allowed"]
            is True
        )
    for rewind in (49.999, 10.0, -5.0):
        denied = limiter.check(
            principal="principal-synthetic-alpha-001",
            tenant="tenant-synthetic-alpha-001",
            operation_class="ingestion",
            now=rewind,
        )
        assert denied["allowed"] is False
        assert denied["remaining"] == 0
        assert denied["retry_after_seconds"] == pytest.approx(0.1, abs=1e-9)

    # Custom limits instance remains isolated from global OPERATION_CLASS_LIMITS.
    custom = BudgetLimiter(
        clock=VirtualClock(0.0),
        limits={
            "catalog_read": {"rate": 2.0, "burst": 2},
            "ingestion": {"rate": 1.0, "burst": 1},
        },
    )
    assert custom.check(principal="p1", tenant="t1", operation_class="ingestion")["remaining"] == 0
    denied_custom = custom.check(principal="p1", tenant="t1", operation_class="ingestion")
    assert denied_custom["allowed"] is False
    assert denied_custom["retry_after_seconds"] == pytest.approx(1.0, abs=1e-9)
    assert OPERATION_CLASS_LIMITS["ingestion"] == {"rate": 10.0, "burst": 5}


# --- 5. Scoped verification report & explicit unexercised capabilities ------


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == WORK_ITEM_ID
    assert report["issue"] == ISSUE_NUMBER
    assert report["parent_work_item"] == PARENT_WORK_ITEM_ID
    assert report["parent_issue"] == PARENT_ISSUE_NUMBER
    assert report["sibling_work_item"] == SIBLING_WORK_ITEM_ID
    assert report["sibling_issue"] == SIBLING_ISSUE_NUMBER
    assert report["contract"] == "uad.e13.limits.budgets"
    assert report["contract_version"] == lb.CONTRACT_VERSION
    assert report["invariant"] == INVARIANT_STATEMENT
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["exercised"] == {
        "st01_cases": 6,
        "st01_case_steps": 71,
        "st01_negative_controls": 8,
        "parent_fixture_limits": 2,
        "parent_fixture_untrusted_headers": 4,
    }

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) >= 5
    for item in unexercised:
        assert item["id"].startswith("UNEXERCISED-")
        assert item["capability"]
        assert item["boundary"]
        assert item["verified_offline"] is False
        assert item["reason"]

    serialized = json.dumps(report, sort_keys=True)
    for rx in SECRET_PATTERNS:
        assert rx.search(serialized) is None
