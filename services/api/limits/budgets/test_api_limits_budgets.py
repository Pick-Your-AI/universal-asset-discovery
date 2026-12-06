"""Tests for the bounded request budgets contract (#978)."""

from __future__ import annotations

import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from limits_budgets import BudgetLimiter, UNTRUSTED_HEADERS  # noqa: E402

FIXTURE_PATH = HERE / "limits-budgets-fixtures.json"


class VirtualClock:
    def __init__(self, start: float = 0.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def _load_fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def test_fixture_metadata_matches_contract() -> None:
    fixture = _load_fixture()
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["limits"]["catalog_read"]["burst"] == 20
    assert fixture["limits"]["ingestion"]["burst"] == 5
    assert UNTRUSTED_HEADERS == set(fixture["untrusted_headers"])


def test_bounded_burst_by_principal_tenant_operation_class() -> None:
    clock = VirtualClock()
    limiter = BudgetLimiter(clock=clock)

    for _ in range(20):
        assert limiter.check(principal="p1", tenant="t1", operation_class="catalog_read", now=clock.now)["allowed"] is True

    denied = limiter.check(principal="p1", tenant="t1", operation_class="catalog_read", now=clock.now)
    assert denied["allowed"] is False
    assert denied["retry_after_seconds"] > 0


def test_one_tenant_does_not_throttle_another() -> None:
    clock = VirtualClock()
    limiter = BudgetLimiter(clock=clock)

    for _ in range(20):
        limiter.check(principal="p1", tenant="t1", operation_class="catalog_read", now=clock.now)

    # Tenant A is exhausted; tenant B still gets a full burst.
    assert limiter.check(principal="p2", tenant="t2", operation_class="catalog_read", now=clock.now)["allowed"] is True


def test_catalog_and_ingestion_caps_are_distinct() -> None:
    clock = VirtualClock()
    limiter = BudgetLimiter(clock=clock)

    ingestion_allowed = sum(
        1
        for _ in range(100)
        if limiter.check(principal="p1", tenant="t1", operation_class="ingestion", now=clock.now)["allowed"]
    )
    assert ingestion_allowed == 5  # ingestion burst is 5, not catalog's 20


def test_retry_guidance_and_limit_rollover() -> None:
    clock = VirtualClock()
    limiter = BudgetLimiter(clock=clock)

    for _ in range(5):
        limiter.check(principal="p1", tenant="t1", operation_class="ingestion", now=clock.now)

    denied = limiter.check(principal="p1", tenant="t1", operation_class="ingestion", now=clock.now)
    assert denied["allowed"] is False
    assert denied["retry_after_seconds"] > 0

    # Rollover: after enough time, a token is available again.
    clock.advance(denied["retry_after_seconds"])
    assert limiter.check(principal="p1", tenant="t1", operation_class="ingestion", now=clock.now)["allowed"] is True


def test_untrusted_headers_are_bypassed() -> None:
    clock = VirtualClock()
    limiter = BudgetLimiter(clock=clock)

    headers = {
        "x-rate-limit-limit": "9999",
        "x-rate-limit-remaining": "9999",
        "x-forwarded-for": "1.2.3.4",
    }
    decision = limiter.check(
        principal="p1", tenant="t1", operation_class="catalog_read",
        now=clock.now, headers=headers,
    )
    assert decision["allowed"] is True
    assert set(decision["ignored_headers"]) == set(headers)  # ignored, never trusted


def test_concurrent_callers_have_independent_budgets() -> None:
    clock = VirtualClock()
    limiter = BudgetLimiter(clock=clock)

    # Two principals alternate; neither exhausts the other's budget.
    for _ in range(20):
        assert limiter.check(principal="p1", tenant="t1", operation_class="catalog_read", now=clock.now)["allowed"]
        assert limiter.check(principal="p2", tenant="t1", operation_class="catalog_read", now=clock.now)["allowed"]


def test_unknown_operation_class_rejected() -> None:
    limiter = BudgetLimiter(clock=VirtualClock())
    try:
        limiter.check(principal="p1", tenant="t1", operation_class="bogus")
    except ValueError:
        pass
    else:
        raise AssertionError("unknown operation class must raise ValueError")
