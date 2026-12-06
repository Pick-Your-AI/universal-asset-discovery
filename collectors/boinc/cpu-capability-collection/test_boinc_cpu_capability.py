"""Offline tests for the BOINC CPU capability collection contract (#360)."""

from __future__ import annotations

from dataclasses import fields
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from cpu_capability import (  # noqa: E402
    FEATURE_NORMALIZATION,
    FLAG_DEPENDENCIES,
    FLOPS_UNIT,
    IOPS_UNIT,
    PRIVACY_GATED_FIELDS,
    BenchmarkScore,
    CpuCapability,
    FeatureClaim,
    collect_capabilities,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "planning" / "e04" / "cpu-capability.json"


def _load_fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def test_fixture_metadata_matches_contract() -> None:
    fixture = _load_fixture()
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["source"] == "boinc"
    assert fixture["rpc"] == "get_host_info"
    assert fixture["flops_unit"] == "flops"
    assert fixture["iops_unit"] == "iops"
    assert FEATURE_NORMALIZATION == fixture["feature_normalization"]
    assert FLAG_DEPENDENCIES == fixture["flag_dependencies"]
    assert PRIVACY_GATED_FIELDS == set(fixture["privacy_gated_fields"])


def test_each_fixture_case() -> None:
    fixture = _load_fixture()
    for case in fixture["cases"]:
        result = collect_capabilities(case["host_info"])
        expected = case["expected"]

        assert [f.flag for f in result.features] == [e["flag"] for e in expected["features"]], case["case_id"]
        assert [f.normalized for f in result.features] == [e["normalized"] for e in expected["features"]], case["case_id"]
        assert [f.known for f in result.features] == [e["known"] for e in expected["features"]], case["case_id"]
        assert [f.contradictory for f in result.features] == [e["contradictory"] for e in expected["features"]], case["case_id"]
        assert result.unknown_flags == tuple(expected["unknown_flags"]), case["case_id"]
        assert result.partial is expected["partial"], case["case_id"]

        if "benchmark_units" in expected:
            assert [b.unit for b in result.benchmarks] == expected["benchmark_units"], case["case_id"]
        if "benchmark_values" in expected:
            assert [b.value for b in result.benchmarks] == expected["benchmark_values"], case["case_id"]


def test_benchmark_scores_have_explicit_units_and_sample_context() -> None:
    result = collect_capabilities(
        "<host_info><p_features>sse2</p_features>"
        "<p_fpops>5200000000.0</p_fpops><p_iops>2500000000.0</p_iops>"
        "<p_calculated>1735689600.0</p_calculated></host_info>"
    )
    assert len(result.benchmarks) == 2
    fpops, iops = result.benchmarks
    assert fpops.unit == FLOPS_UNIT == "flops"
    assert iops.unit == IOPS_UNIT == "iops"
    assert fpops.calculated_at == "1735689600.0"
    assert fpops.unverified is True
    assert iops.unverified is True


def test_unknown_is_not_unsupported() -> None:
    result = collect_capabilities("<host_info><p_features>sse2 foo123</p_features></host_info>")
    unknown_claim = result.features[1]
    assert unknown_claim.flag == "foo123"
    assert unknown_claim.known is False
    assert unknown_claim.normalized is None
    assert unknown_claim.contradictory is False


def test_no_privacy_gated_identifier_leaks() -> None:
    for model in (CpuCapability, FeatureClaim, BenchmarkScore):
        model_fields = {f.name for f in fields(model)}
        assert model_fields.isdisjoint(PRIVACY_GATED_FIELDS)


def test_workload_executed_is_always_false() -> None:
    result = collect_capabilities(
        "<host_info><p_features>sse2</p_features><p_fpops>1.0</p_fpops></host_info>"
    )
    assert result.workload_executed is False


def test_accepts_full_reply_envelope_with_etx() -> None:
    wrapped = (
        "<boinc_gui_rpc_reply>\n"
        "<host_info><p_features>sse2 avx</p_features></host_info>"
        "\n</boinc_gui_rpc_reply>\x03"
    )
    result = collect_capabilities(wrapped)
    assert [f.flag for f in result.features] == ["sse2", "avx"]


def test_missing_host_info_raises() -> None:
    try:
        collect_capabilities("<boinc_gui_rpc_reply></boinc_gui_rpc_reply>")
    except ValueError:
        pass
    else:
        raise AssertionError("missing <host_info> must raise ValueError")
