"""Tests for collectors/foldingathome/computational-resource-information/fah_capacity.py.

Covers UAD-E05-WP09-T01: slot CPU thread counts, GPU compute budgets,
memory/VRAM limits and power/idle state are captured as unverified claims
with provenance, distinct from configured controls and benchmark claims;
battery, sleep, stale-metric and unknown-limit fixtures never imply
resources are authorized; nothing mutates slots or starts folding.
Table-driven over tests/fixtures/planning/e05/capacity.json.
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

from fah_capacity import (  # noqa: E402
    CapacitySnapshot,
    is_stale,
    normalize_capacity,
)

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e05" / "capacity.json"
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CASES = FIXTURE["cases"]


@pytest.mark.parametrize("case", CASES, ids=[case["case_id"] for case in CASES])
def test_capacity_fixture_cases(case: dict) -> None:
    before = copy.deepcopy(case["snapshot"])
    snapshot = normalize_capacity(case["snapshot"])
    expected = case["expected"]

    assert snapshot.source_classification == expected["source_classification"]
    assert snapshot.captured_at == expected.get(
        "captured_at", case["snapshot"]["info"]["captured_at"]
    )
    assert snapshot.expiry == expected.get("expiry", case["snapshot"]["info"].get("expiry"))
    assert snapshot.ttl_seconds == 300
    assert snapshot.workload_executed is False

    hint_kinds = sorted({claim.kind for claim in snapshot.hints()})
    for kind in expected["hint_kinds"]:
        assert kind in hint_kinds, (case["case_id"], kind, hint_kinds)
    for claim in snapshot.claims:
        assert claim.unverified is True

    if "control_fields" in expected:
        assert sorted({claim.source_field for claim in snapshot.controls()}) == sorted(
            expected["control_fields"]
        )
    if "benchmark_kinds" in expected:
        benchmark_kinds = sorted({claim.kind for claim in snapshot.benchmarks()})
        assert benchmark_kinds == sorted(expected["benchmark_kinds"]), benchmark_kinds
    if "power_state_value" in expected:
        assert any(
            claim.kind == "power_state" and claim.value == expected["power_state_value"]
            for claim in snapshot.hints()
        )
    if "idle_state_value" in expected:
        assert any(
            claim.kind == "idle_state" and claim.value == expected["idle_state_value"]
            for claim in snapshot.hints()
        )
    if "memory_limit_value" in expected:
        memory = next(claim for claim in snapshot.hints() if claim.kind == "memory_limit")
        assert memory.value is None and expected["memory_limit_value"] is None

    if "stale_after" in expected:
        assert is_stale(snapshot, expected["stale_after"]) is True
        assert is_stale(snapshot, expected["fresh_before"]) is False

    # Battery/sleep/stale/unknown-limit never authorize anything: the
    # normalized output contains no authorization, no commands, no mutation.
    dumped = json.dumps(_snapshot_dump(snapshot), sort_keys=True)
    assert "ALLOW" not in dumped and "authorized" not in dumped and "cmd" not in dumped
    assert case["snapshot"] == before


def test_normal_case_captures_typed_hints_with_provenance() -> None:
    case = next(c for c in CASES if c["case_id"] == "cap-01-normal")
    snapshot = normalize_capacity(case["snapshot"])

    cpu_threads = next(claim for claim in snapshot.hints() if claim.kind == "cpu_threads")
    assert cpu_threads.value == 8 and cpu_threads.unit == "threads"
    assert cpu_threads.source_field == "units[0].description"
    assert cpu_threads.source_value == "cpu:8"

    gpu_allocation = next(claim for claim in snapshot.hints() if claim.kind == "gpu_allocation")
    assert gpu_allocation.value == "0"
    assert gpu_allocation.source_field == "units[1].description"

    memory = next(claim for claim in snapshot.hints() if claim.kind == "memory_limit")
    assert memory.value == 32768 and memory.unit == "MB"
    assert memory.source_field == "info.memory"

    vram = next(claim for claim in snapshot.hints() if claim.kind == "vram_limit")
    assert vram.value == 8192 and vram.source_field == "info.gpus[0].memory"

    ppd = next(claim for claim in snapshot.benchmarks() if claim.kind == "ppd")
    assert ppd.value == 250000 and ppd.unit == "points/day"
    assert ppd.category == "benchmark_claim"

    controls = {claim.source_field: claim.value for claim in snapshot.controls()}
    assert controls["units[0].options.cpus"] == "8"
    assert controls["units[1].options.gpu"] == "0"


def test_battery_and_sleep_never_imply_authorization() -> None:
    for case_id in ("cap-02-battery", "cap-03-sleep"):
        case = next(c for c in CASES if c["case_id"] == case_id)
        snapshot = normalize_capacity(case["snapshot"])
        assert snapshot.workload_executed is False
        assert not snapshot.benchmarks()
        assert not snapshot.controls()


def test_stale_metric_remains_unverified_and_unauthorized() -> None:
    case = next(c for c in CASES if c["case_id"] == "cap-04-stale")
    snapshot = normalize_capacity(case["snapshot"])
    assert is_stale(snapshot, "2026-02-01T11:00:00Z") is True
    cpu = next(claim for claim in snapshot.hints() if claim.kind == "cpu_count")
    assert cpu.unverified is True
    assert snapshot.workload_executed is False


def test_unknown_limit_is_explicit_never_a_limit() -> None:
    case = next(c for c in CASES if c["case_id"] == "cap-05-unknown-limit")
    snapshot = normalize_capacity(case["snapshot"])
    memory = next(claim for claim in snapshot.hints() if claim.kind == "memory_limit")
    assert memory.value is None
    assert memory.unverified is True


def test_command_frames_are_rejected_and_input_never_mutated() -> None:
    from fah_capacity import CapacityError

    with pytest.raises(CapacityError):
        normalize_capacity({"cmd": "pause", "info": {"version": "8.5.7"}})
    case = CASES[0]
    before = copy.deepcopy(case["snapshot"])
    normalize_capacity(case["snapshot"])
    assert case["snapshot"] == before


def test_missing_captured_at_is_rejected_never_invented() -> None:
    from fah_capacity import CapacityError

    case = copy.deepcopy(CASES[0]["snapshot"])
    del case["info"]["captured_at"]
    with pytest.raises(CapacityError, match="captured_at"):
        normalize_capacity(case)


def _snapshot_dump(snapshot: CapacitySnapshot) -> dict:
    return {
        "captured_at": snapshot.captured_at,
        "expiry": snapshot.expiry,
        "ttl_seconds": snapshot.ttl_seconds,
        "source_classification": snapshot.source_classification,
        "claims": [
            {
                "category": claim.category,
                "kind": claim.kind,
                "value": claim.value,
                "source_field": claim.source_field,
            }
            for claim in snapshot.claims
        ],
        "unknown_fields": list(snapshot.unknown_fields),
        "workload_executed": snapshot.workload_executed,
    }
