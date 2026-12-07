"""Offline ST01 contract tests for baseline & regression signal verification
(UAD-E17-WP21-T01-ST01, #1363).

Exercises `ops/observability/performance-dashboard.json` and the parent T01 module
(`ops/observability/e17_wp21_define_release_window_performanc.py`) against both the
parent T01 fixture suite and the ST01 synthetic fixture suite at
`tests/fixtures/observability/e17-wp21-st01/verify_baseline_regression_signa.json`:
  - Stable synthetic load compared against raw pinned sample aggregates and an
    independent stdlib oracle before approving thresholds (`operational_approval_granted`
    remains False).
  - Regression signal verification for tail-latency p99, throughput drop, and retry-ratio
    spikes, plus boundary checks around comparison thresholds.
  - Known five-bucket histogram calibration verifying plotted units across all seven
    panels, traffic markers (`baseline_marker`, `release_window_marker`,
    `completeness_marker`), and cumulative vs. non-cumulative equivalence.
  - Sparse (`0 < N < 20` -> `unknown`), low-N (`20 <= N < 100` -> `insufficient`),
    exact floor (`N = 100` -> `sufficient`), and empty (`N = 0` -> `empty`, `unknown`,
    never coerced to `0.0`) interval semantics.
  - Fail-closed negative controls for live data, unconfirmed compute opt-in, forbidden
    unit/PII keys, identifying patterns, unapproved labels, workload mismatch, missing
    component_build provenance, invalid units/samples/histograms, and contract mutations.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""
from __future__ import annotations

import copy
import importlib.util
import json
import math
from pathlib import Path
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
OBS_DIR = ROOT / "ops" / "observability"
DASHBOARD_PATH = OBS_DIR / "performance-dashboard.json"
MOD_PATH = OBS_DIR / "e17_wp21_define_release_window_performanc.py"
PARENT_FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "observability" / "e17-wp21-performance-dashboard-fixtures.json"
)
ST01_FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "observability"
    / "e17-wp21-st01"
    / "verify_baseline_regression_signa.json"
)
DOC_PATH = ROOT / "docs" / "release" / "define-release-window-performanc.md"


def _load_parent_module() -> Any:
    """Load parent T01 module via spec_from_file_location, registering sys.modules first."""
    mod_name = "e17_wp21_define_release_window_performanc_st01_mod"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, MOD_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_MOD = _load_parent_module()


def _load_dashboard() -> dict[str, Any]:
    return _MOD.load_performance_dashboard(DASHBOARD_PATH)


def _load_st01_fixture() -> dict[str, Any]:
    return json.loads(ST01_FIXTURE_PATH.read_text(encoding="utf-8"))


def _scenario(name: str) -> dict[str, Any]:
    for sc in _load_st01_fixture()["scenarios"]:
        if sc["name"] == name:
            return copy.deepcopy(sc)
    raise AssertionError(f"Missing ST01 fixture scenario {name!r}")


def _oracle_nearest_rank(samples: list[float], q: float) -> float:
    ordered = sorted(float(x) for x in samples)
    idx = max(0, min(len(ordered) - 1, math.ceil(q * len(ordered)) - 1))
    return round(ordered[idx], 6)


# ---------------------------------------------------------------------------
# 1. Deliverables, ST01 fixture metadata, doc parity, and parent T01 suite
# ---------------------------------------------------------------------------


def test_st01_deliverables_metadata_and_doc_parity() -> None:
    assert DASHBOARD_PATH.is_file(), DASHBOARD_PATH
    assert MOD_PATH.is_file(), MOD_PATH
    assert PARENT_FIXTURE_PATH.is_file(), PARENT_FIXTURE_PATH
    assert ST01_FIXTURE_PATH.is_file(), ST01_FIXTURE_PATH
    assert DOC_PATH.is_file(), DOC_PATH
    assert not (ROOT / "db").exists()

    dash = _load_dashboard()
    assert _MOD.validate_dashboard_contract(dash) == []
    assert dash["work_item"] == "UAD-E17-WP21-T01"
    assert dash["issue_number"] == 1298
    assert dash["child_issue"] == 1363
    assert dash["synthetic_only"] is True
    assert dash["operational_approval_granted"] is False

    fixture = _load_st01_fixture()
    assert fixture["work_item"] == "UAD-E17-WP21-T01-ST01"
    assert fixture["parent_work_item"] == "UAD-E17-WP21-T01"
    assert fixture["issue_number"] == 1363
    assert fixture["parent_issue"] == 1298
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["operational_approval_granted"] is False
    assert fixture["three_collections"] == list(_MOD.THREE_COLLECTIONS)

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    for token in (
        "UAD-E17-WP21-T01",
        "#1363",
        "ops/observability/performance-dashboard.json",
        "user_data",
        "hardware_catalog",
        "software_catalog",
        "insufficient",
        "unknown",
    ):
        assert token in doc_text, token


def test_st01_and_parent_fixture_suites_pass() -> None:
    parent_summary = _MOD.run_fixture_suite(PARENT_FIXTURE_PATH, DASHBOARD_PATH)
    assert parent_summary["passed"] is True, parent_summary["failures"]
    assert parent_summary["scenario_count"] == 7

    st01_summary = _MOD.run_fixture_suite(ST01_FIXTURE_PATH, DASHBOARD_PATH)
    assert st01_summary["passed"] is True, st01_summary["failures"]
    assert st01_summary["scenario_count"] == 10


# ---------------------------------------------------------------------------
# 2. Stable synthetic load vs. raw pinned sample aggregate oracle
# ---------------------------------------------------------------------------


def test_stable_synthetic_load_matches_raw_pinned_sample_oracle() -> None:
    dash = _load_dashboard()
    fixture = _load_st01_fixture()
    sc = _scenario("st01_stable_synthetic_load_pinned_sample_oracle")
    cand = sc["candidate_window"]

    out = _MOD.evaluate_release_window_comparison(
        dash,
        cand,
        baseline_version=sc["baseline_version"],
    )

    assert out["comparison_status"] == "within_baseline_budget"
    assert out["regressions"] == []
    assert out["overall_interval_status"] == "complete"
    assert out["overall_p99_status"] == "sufficient"
    assert out["operational_approval_granted"] is False

    # Independent oracle computed directly from the raw pinned samples & counts
    for domain in ("ingestion_latency", "query_latency", "queue_residence"):
        raw_samples = cand[domain]["samples"]
        panel = out["rendered_panels"][domain]
        assert panel["sample_size"] == len(raw_samples)
        assert panel["p50"] == _oracle_nearest_rank(raw_samples, 0.50)
        assert panel["p95"] == _oracle_nearest_rank(raw_samples, 0.95)
        assert panel["p99"] == _oracle_nearest_rank(raw_samples, 0.99)
        assert panel["min"] == round(min(raw_samples), 6)
        assert panel["max"] == round(max(raw_samples), 6)
        assert panel["mean"] == round(sum(raw_samples) / len(raw_samples), 6)
        assert panel["p99_status"] == "sufficient"
        assert panel["unit"] == fixture["expected_panel_units"][domain]

    tp_in = cand["throughput"]
    tp_out = out["rendered_panels"]["throughput"]
    assert tp_out["sample_size"] == tp_in["ingestion_events_count"] + tp_in["query_requests_count"]
    assert tp_out["ingestion_events_per_second"] == round(
        tp_in["ingestion_events_count"] / tp_in["window_seconds"], 6
    )
    assert tp_out["query_requests_per_second"] == round(
        tp_in["query_requests_count"] / tp_in["window_seconds"], 6
    )

    rr_in = cand["retry_ratio"]
    rr_out = out["rendered_panels"]["retry_ratio"]
    assert rr_out["retries_count"] == rr_in["retries_count"]
    assert rr_out["total_attempts"] == rr_in["total_attempts"]
    assert rr_out["sample_size"] == rr_in["total_attempts"]
    assert rr_out["ratio"] == round(rr_in["retries_count"] / rr_in["total_attempts"], 6)

    # Plotted units & traffic markers match dashboard contract
    for panel_key, expected_unit in fixture["expected_panel_units"].items():
        assert out["rendered_panels"][panel_key]["unit"] == expected_unit

    markers = out["rendered_panels"]["sample_size"]["traffic_markers"]
    assert markers == sc["expect"]["expected_traffic_markers"]


# ---------------------------------------------------------------------------
# 3. Regression signal verification & threshold boundary checks
# ---------------------------------------------------------------------------


def test_regression_signal_tail_throughput_and_retry_spike() -> None:
    dash = _load_dashboard()
    sc = _scenario("st01_throughput_drop_and_retry_spike_regression")
    out = _MOD.evaluate_release_window_comparison(
        dash,
        sc["candidate_window"],
        baseline_version=sc["baseline_version"],
    )

    assert out["comparison_status"] == "regression_detected"
    assert out["operational_approval_granted"] is False
    assert set(out["regressions"]) == {
        "ingestion_latency_p99_regression",
        "ingestion_throughput_regression",
        "retry_ratio_regression",
    }
    assert out["rendered_panels"]["ingestion_latency"]["p50"] == 0.045
    assert out["rendered_panels"]["ingestion_latency"]["p99"] == 1.95
    assert out["rendered_panels"]["throughput"]["ingestion_events_per_second"] == 150.0
    assert out["rendered_panels"]["retry_ratio"]["ratio"] == 0.06


def test_regression_threshold_boundaries_do_not_trigger_at_exact_limit() -> None:
    dash = _load_dashboard()
    sc = _scenario("st01_stable_synthetic_load_pinned_sample_oracle")
    cand = sc["candidate_window"]

    # Baseline 2026.11.0-synthetic-baseline-1 ingestion_latency p99 is 0.22; multiplier 1.5 -> 0.33
    # At exact 0.33 (not strictly greater than 0.22 * 1.5), no regression should fire.
    cand["ingestion_latency"]["samples"] = [0.045] * 98 + [0.33, 0.33]
    out_at_limit = _MOD.evaluate_release_window_comparison(
        dash, cand, baseline_version=sc["baseline_version"]
    )
    assert "ingestion_latency_p99_regression" not in out_at_limit["regressions"]
    assert out_at_limit["comparison_status"] == "within_baseline_budget"

    # Slightly above 0.33 (0.34 > 0.33) triggers regression
    cand["ingestion_latency"]["samples"] = [0.045] * 98 + [0.34, 0.34]
    out_above_limit = _MOD.evaluate_release_window_comparison(
        dash, cand, baseline_version=sc["baseline_version"]
    )
    assert "ingestion_latency_p99_regression" in out_above_limit["regressions"]
    assert out_above_limit["comparison_status"] == "regression_detected"


# ---------------------------------------------------------------------------
# 4. Five-bucket histogram verification, plotted units, and traffic markers
# ---------------------------------------------------------------------------


def test_five_bucket_histogram_units_markers_and_cumulative_equivalence() -> None:
    dash = _load_dashboard()
    fixture = _load_st01_fixture()
    sc = _scenario("st01_five_bucket_histogram_units_and_markers")
    cand = sc["candidate_window"]

    out = _MOD.evaluate_release_window_comparison(
        dash,
        cand,
        baseline_version=sc["baseline_version"],
    )

    assert out["comparison_status"] == "within_baseline_budget"
    assert out["overall_interval_status"] == "complete"
    assert out["overall_p99_status"] == "sufficient"
    assert out["operational_approval_granted"] is False

    # Verify plotted units across every rendered panel and dashboard spec
    panel_spec_units = {p["panel_key"]: p["unit"] for p in dash["panels"]}
    for panel_key, expected_unit in fixture["expected_panel_units"].items():
        assert panel_spec_units[panel_key] == expected_unit
        assert out["rendered_panels"][panel_key]["unit"] == expected_unit

    # Verify dashboard traffic markers & annotations contract
    assert dash["traffic_markers"] == {
        "baseline_marker": "baseline_version",
        "release_window_marker": "release_window_start",
        "low_n_marker": "insufficient",
        "empty_series_marker": "empty",
        "sparse_interval_marker": "unknown",
    }
    ann_markers = {a["marker"] for a in dash["annotations"]["list"]}
    assert {"release_window_start", "baseline_version", "insufficient"} <= ann_markers

    markers = out["rendered_panels"]["sample_size"]["traffic_markers"]
    assert markers == sc["expect"]["expected_traffic_markers"]

    # Verify cumulative equivalent produces identical percentiles for all 3 latency domains
    for domain in ("ingestion_latency", "query_latency", "queue_residence"):
        bounds = cand[domain]["bucket_upper_bounds"]
        counts = cand[domain]["bucket_counts"]
        assert len(bounds) == 5
        assert len(counts) == 5
        running = 0
        cum_counts: list[int] = []
        for c in counts:
            running += c
            cum_counts.append(running)

        non_cum = _MOD.compute_percentiles_from_histogram(bounds, counts, cumulative=False)
        cum = _MOD.compute_percentiles_from_histogram(bounds, cum_counts, cumulative=True)
        assert cum == non_cum
        rendered = out["rendered_panels"][domain]
        assert rendered["p50"] == non_cum["p50"]
        assert rendered["p95"] == non_cum["p95"]
        assert rendered["p99"] == non_cum["p99"]


# ---------------------------------------------------------------------------
# 5. Sparse intervals marked unknown, low-N insufficient, empty never zero
# ---------------------------------------------------------------------------


def test_sparse_low_n_and_empty_interval_semantics() -> None:
    dash = _load_dashboard()

    sparse_sc = _scenario("st01_sparse_interval_marked_unknown")
    sparse_out = _MOD.evaluate_release_window_comparison(
        dash,
        sparse_sc["candidate_window"],
        baseline_version=sparse_sc["baseline_version"],
    )
    assert sparse_out["comparison_status"] == "incomplete_low_n"
    assert sparse_out["overall_interval_status"] == "sparse"
    assert sparse_out["overall_p99_status"] == "insufficient"
    assert sparse_out["rendered_panels"]["sample_size"]["data_completeness"] == "unknown"
    assert (
        sparse_out["rendered_panels"]["sample_size"]["traffic_markers"]
        == sparse_sc["expect"]["expected_traffic_markers"]
    )
    for dom in ("ingestion_latency", "query_latency", "queue_residence"):
        p = sparse_out["rendered_panels"][dom]
        assert p["interval_status"] == "sparse"
        assert p["data_completeness"] == "unknown"
        assert p["p95"] is None
        assert p["p99"] is None
        assert p["p99_status"] == "insufficient"
        assert p["p99_label"] == "insufficient"

    empty_sc = _scenario("st01_empty_series_unknown_never_coerced_to_zero")
    empty_out = _MOD.evaluate_release_window_comparison(
        dash,
        empty_sc["candidate_window"],
        baseline_version=empty_sc["baseline_version"],
    )
    assert empty_out["comparison_status"] == "incomplete_empty_series"
    assert empty_out["overall_interval_status"] == "empty"
    assert empty_out["overall_p99_status"] == "insufficient"
    assert empty_out["rendered_panels"]["throughput"]["ingestion_events_per_second"] is None
    assert empty_out["rendered_panels"]["throughput"]["query_requests_per_second"] is None
    assert empty_out["rendered_panels"]["retry_ratio"]["ratio"] is None
    assert (
        empty_out["rendered_panels"]["sample_size"]["traffic_markers"]
        == empty_sc["expect"]["expected_traffic_markers"]
    )

    # Explicit observed zero traffic vs missing/empty series distinction
    obs_zero_cand = copy.deepcopy(empty_sc["candidate_window"])
    obs_zero_cand["throughput"]["explicit_zero_traffic_observed"] = True
    obs_zero_out = _MOD.evaluate_release_window_comparison(
        dash, obs_zero_cand, baseline_version=empty_sc["baseline_version"]
    )
    tp_zero = obs_zero_out["rendered_panels"]["throughput"]
    assert tp_zero["series_state"] == "observed_zero"
    assert tp_zero["ingestion_events_per_second"] == 0.0
    assert tp_zero["query_requests_per_second"] == 0.0

    # Sparse (N=15) and low-N (N=60) 5-bucket histograms
    hist_sparse = _MOD.compute_percentiles_from_histogram(
        [0.05, 0.1, 0.25, 0.5, 1.0], [5, 4, 3, 2, 1]
    )
    assert hist_sparse["sample_size"] == 15
    assert hist_sparse["interval_status"] == "sparse"
    assert hist_sparse["data_completeness"] == "unknown"
    assert hist_sparse["p95"] is None
    assert hist_sparse["p99"] is None
    assert hist_sparse["p99_label"] == "insufficient"

    hist_low_n = _MOD.compute_percentiles_from_histogram(
        [0.05, 0.1, 0.25, 0.5, 1.0], [20, 15, 15, 5, 5]
    )
    assert hist_low_n["sample_size"] == 60
    assert hist_low_n["interval_status"] == "low_n"
    assert hist_low_n["data_completeness"] == "partial_low_n"
    assert hist_low_n["p95"] is not None
    assert hist_low_n["p99"] is None
    assert hist_low_n["p99_label"] == "insufficient"


# ---------------------------------------------------------------------------
# 6. Fail-closed negative controls
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "scenario_name",
    [
        "st01_negative_live_data_rejected",
        "st01_negative_compute_without_opt_in_rejected",
        "st01_negative_forbidden_unit_identifier_rejected",
        "st01_negative_workload_mismatch_rejected",
        "st01_negative_missing_build_provenance_rejected",
    ],
)
def test_st01_fixture_negative_controls_fail_closed(scenario_name: str) -> None:
    dash = _load_dashboard()
    sc = _scenario(scenario_name)
    assert sc["expect_error"] is True
    with pytest.raises(_MOD.PerformanceDashboardError, match=sc["expected_error_substring"]):
        _MOD.evaluate_release_window_comparison(
            dash,
            sc["candidate_window"],
            baseline_version=sc["baseline_version"],
        )


@pytest.mark.parametrize(
    "forbidden_key",
    ["tenant_id", "device_uuid", "serial_number", "receipt_id", "raw_value", "payload"],
)
def test_negative_forbidden_keys_fail_closed(forbidden_key: str) -> None:
    dash = _load_dashboard()
    sc = _scenario("st01_stable_synthetic_load_pinned_sample_oracle")
    sc["candidate_window"]["labels"][forbidden_key] = "synthetic-forbidden"
    with pytest.raises(_MOD.PerformanceDashboardError, match="forbidden key"):
        _MOD.evaluate_release_window_comparison(dash, sc["candidate_window"])


@pytest.mark.parametrize(
    ("bad_value", "expected_pattern"),
    [
        ("11111111-2222-3333-4444-555555555555", "uuid"),
        ("synthetic-operator@example.invalid", "email"),
        ("192.0.2.99", "ipv4"),
        ("secret=example-throwaway-value", "credential_assignment"),
    ],
)
def test_negative_identifying_patterns_fail_closed(bad_value: str, expected_pattern: str) -> None:
    dash = _load_dashboard()
    sc = _scenario("st01_stable_synthetic_load_pinned_sample_oracle")
    sc["candidate_window"]["component_build"]["build_id"] = bad_value
    with pytest.raises(_MOD.PerformanceDashboardError, match=expected_pattern):
        _MOD.evaluate_release_window_comparison(dash, sc["candidate_window"])


def test_negative_invalid_labels_units_histograms_and_contract_mutations() -> None:
    dash = _load_dashboard()
    sc = _scenario("st01_stable_synthetic_load_pinned_sample_oracle")

    # Unapproved label key & out-of-allowlist value
    bad_key = copy.deepcopy(sc["candidate_window"])
    bad_key["labels"]["custom_unapproved"] = "val"
    with pytest.raises(_MOD.PerformanceDashboardError, match="Unapproved label key"):
        _MOD.evaluate_release_window_comparison(dash, bad_key)

    bad_val = copy.deepcopy(sc["candidate_window"])
    bad_val["labels"]["environment"] = "production_live"
    with pytest.raises(_MOD.PerformanceDashboardError, match="outside bounded allowlist"):
        _MOD.evaluate_release_window_comparison(dash, bad_val)

    # Unsupported latency unit
    bad_unit = copy.deepcopy(sc["candidate_window"])
    bad_unit["ingestion_latency"]["unit"] = "milliseconds"
    with pytest.raises(_MOD.PerformanceDashboardError, match="Unsupported latency unit"):
        _MOD.evaluate_release_window_comparison(dash, bad_unit)

    # Unknown baseline version
    with pytest.raises(_MOD.PerformanceDashboardError, match="Unknown baseline_version"):
        _MOD.evaluate_release_window_comparison(
            dash, sc["candidate_window"], baseline_version="2099.99.0-missing"
        )

    # Invalid histogram inputs
    with pytest.raises(_MOD.PerformanceDashboardError, match="strictly increasing"):
        _MOD.compute_percentiles_from_histogram([0.1, 0.1, 0.2, 0.5, 1.0], [10, 20, 30, 20, 20])
    with pytest.raises(_MOD.PerformanceDashboardError, match="non-decreasing"):
        _MOD.compute_percentiles_from_histogram(
            [0.05, 0.1, 0.25, 0.5, 1.0], [40, 30, 80, 95, 100], cumulative=True
        )
    with pytest.raises(_MOD.PerformanceDashboardError, match="non-negative int"):
        _MOD.compute_percentiles_from_histogram([0.05, 0.1, 0.25, 0.5, 1.0], [20, -1, 30, 30, 20])

    # Dashboard contract mutations fail closed
    d_approval = copy.deepcopy(dash)
    d_approval["operational_approval_granted"] = True
    assert any(
        "operational_approval_granted" in err
        for err in _MOD.validate_dashboard_contract(d_approval)
    )
    with pytest.raises(_MOD.PerformanceDashboardError, match="operational_approval_granted"):
        _MOD.evaluate_release_window_comparison(d_approval, sc["candidate_window"])

    d_opt_in = copy.deepcopy(dash)
    d_opt_in["passive_discovery_policy"]["compute_opt_in_required"] = False
    assert any(
        "compute_opt_in_required" in err for err in _MOD.validate_dashboard_contract(d_opt_in)
    )
