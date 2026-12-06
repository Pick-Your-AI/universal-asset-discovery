"""Offline tests for the BOINC benchmark data collection contract (#364)."""

from __future__ import annotations

from dataclasses import fields
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from boinc_benchmarks import (  # noqa: E402
    BENCHMARK_SPECS,
    FORBIDDEN_RPCS,
    PRIVACY_GATED_FIELDS,
    STALE_AFTER_SECONDS,
    BenchmarkClaim,
    BenchmarkCollection,
    collect_benchmarks,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "planning" / "e04" / "benchmarks.json"

METRICS = ("fpops", "iops", "membw")


def _load_fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _claim_by_metric(collection: BenchmarkCollection, metric: str) -> BenchmarkClaim:
    for claim in collection.claims:
        if claim.metric == metric:
            return claim
    raise AssertionError(f"missing claim for metric {metric}")


def test_fixture_metadata_matches_contract() -> None:
    fixture = _load_fixture()
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["source"] == "boinc"
    assert fixture["rpc"] == "get_host_info"
    assert fixture["stale_after_seconds"] == STALE_AFTER_SECONDS
    code_specs = {source_field: [metric, unit] for source_field, metric, unit in BENCHMARK_SPECS}
    assert code_specs == fixture["benchmark_specs"]
    assert FORBIDDEN_RPCS == set(fixture["forbidden_rpcs"])
    assert PRIVACY_GATED_FIELDS == set(fixture["privacy_gated_fields"])


def test_each_fixture_case() -> None:
    fixture = _load_fixture()
    now = fixture["now"]
    for case in fixture["cases"]:
        result = collect_benchmarks(case["host_info"], now=now)
        expected = case["expected"]

        assert result.disabled is expected["disabled"], case["case_id"]
        assert result.workload_executed is expected["workload_executed"], case["case_id"]

        for metric in METRICS:
            claim = _claim_by_metric(result, metric)
            assert claim.value == expected["values"][metric], case["case_id"]
            assert claim.unit == expected["units"][metric], case["case_id"]
            assert claim.stale is expected["stale"][metric], case["case_id"]
            assert claim.unverified is expected["unverified"], case["case_id"]


def test_claims_carry_provenance() -> None:
    result = collect_benchmarks(
        "<host_info><p_fpops>5200000000.0</p_fpops><p_calculated>1735689600.0</p_calculated></host_info>",
        now=1735689600.0,
    )
    fpops = _claim_by_metric(result, "fpops")
    assert fpops.source_field == "p_fpops"
    assert fpops.source_value == "5200000000.0"
    assert fpops.calculated_at == "1735689600.0"


def test_no_privacy_gated_identifier_leaks() -> None:
    for model in (BenchmarkClaim, BenchmarkCollection):
        model_fields = {f.name for f in fields(model)}
        assert model_fields.isdisjoint(PRIVACY_GATED_FIELDS)


def test_never_triggers_forbidden_rpcs() -> None:
    assert "run_benchmarks" in FORBIDDEN_RPCS
    result = collect_benchmarks("<host_info><p_vendor>ARM</p_vendor></host_info>", now=0.0)
    assert result.workload_executed is False


def test_accepts_full_reply_envelope_with_etx() -> None:
    wrapped = (
        "<boinc_gui_rpc_reply>\n"
        "<host_info><p_fpops>5200000000.0</p_fpops><p_calculated>1735689600.0</p_calculated></host_info>"
        "\n</boinc_gui_rpc_reply>\x03"
    )
    result = collect_benchmarks(wrapped, now=1735689600.0)
    assert _claim_by_metric(result, "fpops").value == 5200000000.0


def test_missing_host_info_raises() -> None:
    try:
        collect_benchmarks("<boinc_gui_rpc_reply></boinc_gui_rpc_reply>")
    except ValueError:
        pass
    else:
        raise AssertionError("missing <host_info> must raise ValueError")
