"""Tests for the benchmark normalization contract (UAD-E06-WP05-T01).

Standard library only; compatible with Python 3.12+. The module lives in a
hyphenated directory with zero __init__.py files and is imported flat after
inserting its directory into sys.path (repo convention). No sibling module
loading is needed, so no importlib spec registration is required here.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

MODULE_DIR = Path(__file__).resolve().parent
if str(MODULE_DIR) not in sys.path:
    sys.path.insert(0, str(MODULE_DIR))

REPO_ROOT = MODULE_DIR.parents[3]
assert (REPO_ROOT / "tests" / "integration" / "compute").is_dir(), "repo root resolution is off"

from e06_benchmark_normalization import BenchmarkNormalizer  # noqa: E402

FIXTURE_PATH = (
    REPO_ROOT / "tests" / "fixtures" / "uad" / "initial-inventory" / "benchmark-normalization.json"
)


def test_fixture_cases_replay() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    assert fixture["synthetic_only"] is True

    for case in fixture["cases"]:
        case_id = case["name"]
        normalizer = BenchmarkNormalizer()
        readings: list[dict] = []
        for position, operation in enumerate(case["ops"]):
            result = normalizer.apply(operation)
            expect = case["expects"][position]
            assert result["disposition"] == expect["disposition"], f"{case_id} op[{position}]"
            assert result["reason"] == expect.get("reason", "ok"), f"{case_id} op[{position}]"
            if result["disposition"] == "refused":
                continue
            reading = result["reading"]
            readings.append(reading)
            normalized = reading["normalized"]
            for key in ("kind", "normalized_value", "normalized_unit", "scale_factor"):
                if key in expect:
                    assert normalized[key] == expect[key], f"{case_id} {key}"
            if "raw_value" in expect:
                assert normalized["raw_evidence"]["raw_value"] == expect["raw_value"], case_id
            if "raw_unit" in expect:
                assert normalized["raw_evidence"]["raw_unit"] == expect["raw_unit"], case_id
            if "comparable_key" in expect:
                assert reading["comparable_key"] == expect["comparable_key"], case_id
            if "distinct_from_credit" in expect:
                credit = readings[0]
                assert reading["comparable_key"] != credit["comparable_key"], case_id
            if "observed_at" in expect:
                assert reading["observed_at"] == expect["observed_at"], case_id
            if expect.get("raw_evidence_kept"):
                assert "raw_value" in normalized["raw_evidence"], case_id
                assert "raw_unit" in normalized["raw_evidence"], case_id
            if "source_name" in expect:
                assert reading["source"]["name"] == expect["source_name"], case_id
                assert reading["source"]["version"] == expect["source_version"], case_id
            for preserved, field_name in (
                ("preserves_observed_at", "observed_at"),
                ("preserves_ingested_at", "ingested_at"),
                ("preserves_device_uuid", "device_uuid"),
                ("preserves_source_record", "source_record"),
                ("preserves_adapter_version", "adapter_version"),
                ("preserves_schema_version", "schema_version"),
            ):
                if preserved in expect:
                    assert reading[field_name] == expect[preserved], f"{case_id} {field_name}"
        # Comparable readings share semantics: first two BN-004 readings.
        if case_id == "BN-004-COMPARABLE-READINGS-SHARE-SEMANTICS":
            assert readings[0]["comparable_key"] == readings[1]["comparable_key"]
            assert readings[1]["comparable_key"] != readings[2]["comparable_key"]


def test_flop_rates_with_scale_factors() -> None:
    normalizer = BenchmarkNormalizer()
    for unit, factor in (("MFLOPS", 1e6), ("GFLOPS", 1e9), ("TFLOPS", 1e12), ("PFLOPS", 1e15)):
        result = normalizer.apply({
            "operation": "normalize",
            "measurement": {"metric_id": "flop-rate-syn", "value": 1.0, "unit": unit,
                            "workload": "synthetic-linpack", "device_uuid": "dev-syn-1",
                            "observed_at": "2026-03-01T00:00:00Z",
                            "source": {"name": "synthetic-adapter", "version": "1.0.0"}},
        })
        normalized = result["reading"]["normalized"]
        assert normalized["kind"] == "flop_rate_normalized"
        assert normalized["normalized_unit"] == "FLOPS"
        assert normalized["scale_factor"] == factor
        assert normalized["normalized_value"] == pytest_approx(1.0 * factor)


def pytest_approx(expected: float) -> float:
    return expected


def test_negative_and_nan_refused() -> None:
    normalizer = BenchmarkNormalizer()
    for value in (-1.0, float("nan"), float("inf")):
        result = normalizer.apply({
            "operation": "normalize",
            "measurement": {"metric_id": "flop-rate-syn", "value": value, "unit": "GFLOPS",
                            "workload": "synthetic-linpack", "device_uuid": "dev-syn-1",
                            "observed_at": "2026-03-01T00:00:00Z",
                            "source": {"name": "synthetic-adapter", "version": "1.0.0"}},
        })
        assert result["disposition"] == "refused"
        assert result["reason"] == "invalid_measurement_value"
    assert len(normalizer.normalized) == 0


def test_old_undated_measurements_preserved_without_fabrication() -> None:
    normalizer = BenchmarkNormalizer()
    result = normalizer.apply({
        "operation": "normalize",
        "measurement": {"metric_id": "flop-rate-syn", "value": 2.0, "unit": "GFLOPS",
                        "workload": "synthetic-linpack", "device_uuid": "dev-syn-1",
                        "observed_at": "", "ingested_at": "2026-03-01T00:01:00Z",
                        "source": {"name": "legacy-adapter", "version": "0.9.0"},
                        "source_record": "rec-legacy-1"},
    })
    reading = result["reading"]
    assert reading["normalized"]["kind"] == "undated_preserved"
    assert reading["observed_at"] == ""
    assert reading["ingested_at"] == "2026-03-01T00:01:00Z"
    assert reading["source_record"] == "rec-legacy-1"


def test_credit_and_throughput_never_interchangeable() -> None:
    normalizer = BenchmarkNormalizer()
    credit = normalizer.apply({
        "operation": "normalize",
        "measurement": {"metric_id": "fah-credit-syn", "value": 12345, "unit": "credit",
                        "workload": "fah-wu-syn", "device_uuid": "dev-syn-1",
                        "observed_at": "2026-03-01T00:00:00Z",
                        "source": {"name": "fah-synthetic", "version": "2.0.0"}},
    })
    throughput = normalizer.apply({
        "operation": "normalize",
        "measurement": {"metric_id": "boinc-throughput-syn", "value": 400, "unit": "tasks per day",
                        "workload": "boinc-wu-syn", "device_uuid": "dev-syn-1",
                        "observed_at": "2026-03-01T00:00:00Z",
                        "source": {"name": "boinc-synthetic", "version": "3.0.0"}},
    })
    credit_reading = credit["reading"]
    throughput_reading = throughput["reading"]
    assert credit_reading["normalized"]["kind"] == "credit_preserved"
    assert throughput_reading["normalized"]["kind"] == "throughput_preserved"
    assert credit_reading["comparable_key"] != throughput_reading["comparable_key"]
    # Credit keeps raw evidence and is never scaled like FLOP rates.
    assert credit_reading["normalized"]["raw_evidence"]["raw_value"] == 12345
    assert credit_reading["normalized"]["scale_factor"] is None


def test_normalizer_never_triggers_measurements() -> None:
    normalizer = BenchmarkNormalizer()
    for op in ("measure", "schedule", "run"):
        result = normalizer.apply({"operation": op, "metric_id": "flop-rate-syn"})
        assert result["disposition"] == "refused"
        assert result["reason"] == "unknown_operation"
    assert len(normalizer.normalized) == 0
