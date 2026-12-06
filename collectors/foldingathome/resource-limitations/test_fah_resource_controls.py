"""Tests for collectors/foldingathome/resource-limitations/fah_resource_controls.py.

Covers UAD-E05-WP13-T01: mock-only policy evaluation with bounded
CPU/GPU/time/energy constraints, platform enforceability limits, owner
ceilings, unresolved approval gates and emergency-stop intent; missing
ceilings and expired consent are rejected; the adapter accepts zero workload
commands. Table-driven over tests/fixtures/planning/e05/fah-resource-controls.json.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path
import sys

import pytest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE))

from fah_resource_controls import (  # noqa: E402
    OwnerCeiling,
    PLATFORM_LIMITS,
    ResourcePolicyError,
    evaluate_policy,
    unresolved_approval_gates,
)

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e05" / "fah-resource-controls.json"
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CASES = FIXTURE["cases"]
NOW = FIXTURE["now"]


def _ceilings(case: dict) -> dict:
    return {
        kind: OwnerCeiling(kind=kind, limit=entry["limit"], approved=entry["approved"])
        for kind, entry in case["ceilings"].items()
    }


@pytest.mark.parametrize("case", CASES, ids=[case["case_id"] for case in CASES])
def test_resource_control_fixture_cases(case: dict) -> None:
    before = copy.deepcopy(case)
    decision = evaluate_policy(
        ceilings=_ceilings(case),
        consent=copy.deepcopy(case["consent"]),
        request=copy.deepcopy(case["request"]),
        now=NOW,
    )
    expected = case["expected"]

    assert decision.decision == expected["decision"]
    assert decision.command_accepted is False
    if "reason" in expected:
        assert decision.reason == expected["reason"]
    if "unresolved_approvals" in expected:
        assert decision.unresolved_approvals == tuple(expected["unresolved_approvals"])
    assert case == before  # pure evaluation, nothing mutated


def test_allow_decision_has_no_reason_and_no_unresolved_gates() -> None:
    case = next(c for c in CASES if c["case_id"] == "rc-01-allow-within-ceilings")
    decision = evaluate_policy(
        ceilings=_ceilings(case), consent=case["consent"], request=case["request"], now=NOW
    )
    assert decision.reason is None
    assert decision.unresolved_approvals == ()


def test_adapter_accepts_zero_workload_commands() -> None:
    case = next(c for c in CASES if c["case_id"] == "rc-07-workload-command-refused")
    decision = evaluate_policy(
        ceilings=_ceilings(case), consent=case["consent"], request=case["request"], now=NOW
    )
    assert decision.decision == "refuse_command"
    assert decision.command_accepted is False
    assert "never accepted" in decision.reason
    # Command refusal wins even with valid ceilings and active consent.
    assert decision.unresolved_approvals == ()


def test_unresolved_approval_gates_are_published() -> None:
    case = next(c for c in CASES if c["case_id"] == "rc-06-unresolved-approval")
    assert unresolved_approval_gates(_ceilings(case)) == ("gpu_slots",)
    approved = next(c for c in CASES if c["case_id"] == "rc-01-allow-within-ceilings")
    assert unresolved_approval_gates(_ceilings(approved)) == ()


def test_platform_limits_are_published_and_bounded() -> None:
    for kind in ("cpu_threads", "gpu_slots", "memory_mb", "vram_mb", "time_hours_per_day", "energy_wh_per_day"):
        assert isinstance(PLATFORM_LIMITS[kind], int) and PLATFORM_LIMITS[kind] > 0, kind


def test_malformed_inputs_fail_closed() -> None:
    case = CASES[0]
    with pytest.raises(ResourcePolicyError, match="unknown ceiling kind"):
        evaluate_policy(
            ceilings={"bogus": OwnerCeiling("bogus", 1, True)},
            consent=case["consent"], request=case["request"], now=NOW,
        )
    with pytest.raises(ResourcePolicyError, match="must be a non-negative integer"):
        evaluate_policy(
            ceilings=_ceilings(case), consent=case["consent"],
            request={"cpu_threads": -1}, now=NOW,
        )
    with pytest.raises(ResourcePolicyError, match="ISO-8601"):
        evaluate_policy(
            ceilings=_ceilings(case), consent=case["consent"],
            request=case["request"], now="not-a-time",
        )
    with pytest.raises(ResourcePolicyError, match="consent must be an object"):
        evaluate_policy(
            ceilings=_ceilings(case), consent="active",
            request=case["request"], now=NOW,
        )
