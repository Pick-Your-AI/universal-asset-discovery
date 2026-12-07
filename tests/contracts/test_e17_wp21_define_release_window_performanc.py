"""Contract and unit tests for ops/observability/performance-dashboard.json
(UAD-E17-WP21-T01 #1298, UAD-E17-WP21-T01-ST01 #1363).

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
Covers:
- Dashboard contract validation, three-collections separation, passive discovery /
  compute opt-in policy, sample floors, and doc synchronization.
- Replaying two distributions including slow outliers (comparing healthy vs.
  tail-regressed distributions against pinned baseline version, workload, and
  component build).
- Empty series and sparse/low-N interval handling (labeling p99 as
  `insufficient` below the recorded floor without coercing empty series to 0.0).
- Boundary tests around p99_min_samples (N=0, N=19, N=20, N=99, N=100) and
  5-bucket histogram quantile verification with units and traffic markers.
- Fail-closed negative controls for forbidden identifier keys, identifying
  patterns, non-synthetic inputs, unconfirmed compute opt-in, workload
  mismatch, missing provenance, and invalid metric values.
"""
from __future__ import annotations

import copy
import importlib.util
import json
import math
from pathlib import Path
import subprocess
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
OBS_DIR = ROOT / "ops" / "observability"
DASHBOARD_PATH = OBS_DIR / "performance-dashboard.json"
MOD_PATH = OBS_DIR / "e17_wp21_define_release_window_performanc.py"
FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "observability" / "e17-wp21-performance-dashboard-fixtures.json"
)
DOC_PATH = ROOT / "docs" / "release" / "define-release-window-performanc.md"

_SPEC = importlib.util.spec_from_file_location(
    "e17_wp21_define_release_window_performanc_mod",
    MOD_PATH,
)
assert _SPEC is not None and _SPEC.loader is not None
_MOD = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _MOD
_SPEC.loader.exec_module(_MOD)


def _load_dashboard() -> dict[str, Any]:
    return _MOD.load_performance_dashboard(DASHBOARD_PATH)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _scenario_by_name(name: str) -> dict[str, Any]:
    for sc in _load_fixture()["scenarios"]:
        if sc["name"] == name:
            return copy.deepcopy(sc)
    raise AssertionError(f"Missing fixture scenario {name!r}")


# ---------------------------------------------------------------------------
# 1. Deliverables, contract validation, baseline provenance, and doc parity
# ---------------------------------------------------------------------------


def test_deliverables_contract_and_doc_sync() -> None:
    assert DASHBOARD_PATH.is_file(), DASHBOARD_PATH
    assert MOD_PATH.is_file(), MOD_PATH
    assert FIXTURE_PATH.is_file(), FIXTURE_PATH
    assert DOC_PATH.is_file(), DOC_PATH
    assert not (ROOT / "db").exists()

    dash = _load_dashboard()
    assert _MOD.validate_dashboard_contract(dash) == []
    assert dash["work_item"] == "UAD-E17-WP21-T01"
    assert dash["issue_number"] == 1298
    assert dash["parent_issue"] == 1277
    assert dash["child_issue"] == 1363
    assert dash["synthetic_only"] is True
    assert dash["operational_approval_granted"] is False

    assert dash["three_collections_policy"]["independent_schemas"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert dash["three_collections_policy"]["unit_records_collection"] == "user_data"
    assert dash["three_collections_policy"]["export_unit_identifiers_to_dashboard"] is False
    assert dash["passive_discovery_policy"]["passive_discovery_only"] is True
    assert dash["passive_discovery_policy"]["compute_opt_in_required"] is True

    assert dash["sample_floors"]["p99_min_samples"] == 100
    assert dash["sample_floors"]["low_n_label"] == "insufficient"

    panel_keys = [p["panel_key"] for p in dash["panels"]]
    assert panel_keys == list(_MOD.REQUIRED_PANELS)

    for baseline in dash["baselines"]:
        assert baseline["baseline_version"]
        assert set(_MOD.REQUIRED_WORKLOAD_FIELDS) <= set(baseline["workload"])
        assert set(_MOD.REQUIRED_COMPONENT_BUILD_FIELDS) <= set(baseline["component_build"])

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    for token in (
        "UAD-E17-WP21-T01",
        "#1298",
        "ops/observability/performance-dashboard.json",
        "user_data",
        "hardware_catalog",
        "software_catalog",
        "insufficient",
        "component_build",
        "workload",
    ):
        assert token in doc_text, token


# ---------------------------------------------------------------------------
# 2. Replay two distributions including slow outliers
# ---------------------------------------------------------------------------


def test_replay_two_distributions_healthy_vs_slow_outliers() -> None:
    dash = _load_dashboard()
    healthy_sc = _scenario_by_name("healthy_candidate_distribution")
    outlier_sc = _scenario_by_name("candidate_with_slow_outliers")

    healthy_out = _MOD.evaluate_release_window_comparison(
        dash,
        healthy_sc["candidate_window"],
        baseline_version=healthy_sc["baseline_version"],
    )
    outlier_out = _MOD.evaluate_release_window_comparison(
        dash,
        outlier_sc["candidate_window"],
        baseline_version=outlier_sc["baseline_version"],
    )

    assert healthy_out["comparison_status"] == "within_baseline_budget"
    assert healthy_out["regressions"] == []
    assert healthy_out["operational_approval_granted"] is False

    h_ing = healthy_out["rendered_panels"]["ingestion_latency"]
    assert h_ing["sample_size"] == 100
    assert h_ing["p50"] == 0.045
    assert h_ing["p95"] == 0.045
    assert h_ing["p99"] == 0.12
    assert h_ing["p99_status"] == "sufficient"
    assert h_ing["baseline_version"] == "2026.11.0-synthetic-baseline-1"
    assert h_ing["delta_p99_seconds"] == round(0.12 - 0.22, 6)

    # Second distribution has slow outliers: p50 stays steady while p99 spikes and flags regressions
    assert outlier_out["comparison_status"] == "regression_detected"
    assert set(outlier_out["regressions"]) == {
        "ingestion_latency_p99_regression",
        "query_latency_p99_regression",
        "queue_residence_p99_regression",
    }

    o_ing = outlier_out["rendered_panels"]["ingestion_latency"]
    assert o_ing["sample_size"] == 100
    assert o_ing["p50"] == 0.045  # median unchanged despite tail outliers
    assert o_ing["p95"] == 0.045
    assert o_ing["p99"] == 1.85  # tail outlier captured in p99
    assert o_ing["max"] == 2.4
    assert o_ing["p99_status"] == "sufficient"
    assert o_ing["delta_p99_seconds"] == round(1.85 - 0.22, 6)

    o_qry = outlier_out["rendered_panels"]["query_latency"]
    assert o_qry["p50"] == 0.028
    assert o_qry["p99"] == 0.95

    o_qres = outlier_out["rendered_panels"]["queue_residence"]
    assert o_qres["p50"] == 0.08
    assert o_qres["p99"] == 1.5

    # Baseline comparison panel preserves exact workload and component_build for both sides
    cmp_panel = outlier_out["rendered_panels"]["baseline_comparison"]
    assert cmp_panel["baseline_version"] == "2026.11.0-synthetic-baseline-1"
    assert cmp_panel["workload"]["workload_id"] == "synthetic-ingest-query-mix-v1"
    assert cmp_panel["baseline_component_build"]["component_version"] == "0.17.21-synthetic"
    assert cmp_panel["candidate_component_build"]["component_version"] == "0.17.21-synthetic-rc2"
    assert cmp_panel["operational_approval_granted"] is False


# ---------------------------------------------------------------------------
# 3. Empty series & low-N interval boundaries
# ---------------------------------------------------------------------------


def test_empty_series_never_coerced_to_zero_and_marks_insufficient() -> None:
    dash = _load_dashboard()
    empty_sc = _scenario_by_name("empty_series_interval")
    out = _MOD.evaluate_release_window_comparison(
        dash,
        empty_sc["candidate_window"],
        baseline_version=empty_sc["baseline_version"],
    )

    assert out["comparison_status"] == "incomplete_empty_series"
    assert out["overall_interval_status"] == "empty"
    assert out["overall_p99_status"] == "insufficient"

    for key in ("ingestion_latency", "query_latency", "queue_residence"):
        panel = out["rendered_panels"][key]
        assert panel["sample_size"] == 0
        assert panel["series_state"] == "empty"
        assert panel["data_completeness"] == "unknown"
        assert panel["p50"] is None
        assert panel["p95"] is None
        assert panel["p99"] is None
        assert panel["p99_status"] == "insufficient"
        assert panel["p99_label"] == "insufficient"

    tp = out["rendered_panels"]["throughput"]
    assert tp["series_state"] == "empty"
    assert tp["ingestion_events_per_second"] is None
    assert tp["query_requests_per_second"] is None

    rr = out["rendered_panels"]["retry_ratio"]
    assert rr["series_state"] == "empty"
    assert rr["ratio"] is None

    ss = out["rendered_panels"]["sample_size"]
    assert ss["sample_size"] == 0
    assert ss["traffic_markers"]["completeness_marker"] == "empty"


def test_low_n_interval_and_exact_floor_boundary() -> None:
    dash = _load_dashboard()
    low_n_sc = _scenario_by_name("low_n_interval_below_floor")
    out = _MOD.evaluate_release_window_comparison(
        dash,
        low_n_sc["candidate_window"],
        baseline_version=low_n_sc["baseline_version"],
    )

    assert out["comparison_status"] == "incomplete_low_n"
    assert out["overall_interval_status"] == "low_n"
    assert out["overall_p99_status"] == "insufficient"

    ing = out["rendered_panels"]["ingestion_latency"]
    assert ing["sample_size"] == 25
    assert ing["p50_status"] == "sufficient"
    assert ing["p95_status"] == "sufficient"
    assert ing["p99_status"] == "insufficient"
    assert ing["p99_label"] == "insufficient"
    assert ing["p99"] is None
    assert ing["delta_p99_seconds"] is None

    ss = out["rendered_panels"]["sample_size"]
    assert ss["p99_min_sample_floor"] == 100
    assert ss["p99_status"] == "insufficient"
    assert ss["traffic_markers"]["completeness_marker"] == "insufficient"

    # Boundary checks on compute_percentiles_from_samples directly:
    sparse = _MOD.compute_percentiles_from_samples([0.05] * 19)
    assert sparse["sample_size"] == 19
    assert sparse["interval_status"] == "sparse"
    assert sparse["data_completeness"] == "unknown"
    assert sparse["p95_status"] == "insufficient"
    assert sparse["p95"] is None
    assert sparse["p99_status"] == "insufficient"
    assert sparse["p99"] is None

    boundary_99 = _MOD.compute_percentiles_from_samples([0.05] * 99)
    assert boundary_99["sample_size"] == 99
    assert boundary_99["p95_status"] == "sufficient"
    assert boundary_99["p99_status"] == "insufficient"
    assert boundary_99["p99_label"] == "insufficient"
    assert boundary_99["p99"] is None

    boundary_100 = _MOD.compute_percentiles_from_samples([0.05] * 100)
    assert boundary_100["sample_size"] == 100
    assert boundary_100["p99_status"] == "sufficient"
    assert boundary_100["p99_label"] == "sufficient"
    assert boundary_100["p99"] == 0.05


# ---------------------------------------------------------------------------
# 4. Five-bucket histogram oracle, units, and traffic markers
# ---------------------------------------------------------------------------


def test_five_bucket_histogram_oracle_units_and_markers() -> None:
    dash = _load_dashboard()
    hist_sc = _scenario_by_name("five_bucket_histogram_calibration")
    out = _MOD.evaluate_release_window_comparison(
        dash,
        hist_sc["candidate_window"],
        baseline_version=hist_sc["baseline_version"],
    )

    assert out["comparison_status"] == "within_baseline_budget"
    ing = out["rendered_panels"]["ingestion_latency"]
    assert ing["unit"] == "seconds"
    assert ing["sample_size"] == 100
    assert ing["p50"] == 0.075
    assert ing["p95"] == 0.5
    assert ing["p99"] == 0.9
    assert ing["p99_status"] == "sufficient"

    assert out["rendered_panels"]["throughput"]["unit"] == "ops_per_second"
    assert out["rendered_panels"]["retry_ratio"]["unit"] == "ratio"
    assert out["rendered_panels"]["queue_residence"]["unit"] == "seconds"
    markers = out["rendered_panels"]["sample_size"]["traffic_markers"]
    assert markers["baseline_marker"] == "2026.10.0-synthetic-baseline-0"
    assert markers["release_window_marker"] == "synthetic-window-5bucket-005"
    assert markers["completeness_marker"] == "sufficient"

    # Cumulative equivalent yields identical quantiles
    cum_res = _MOD.compute_percentiles_from_histogram(
        [0.05, 0.1, 0.25, 0.5, 1.0],
        [40, 60, 80, 95, 100],
        cumulative=True,
    )
    assert cum_res["p50"] == 0.075
    assert cum_res["p95"] == 0.5
    assert cum_res["p99"] == 0.9


# ---------------------------------------------------------------------------
# 5. Negative controls (privacy, opt-in, workload, provenance, and validation)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "forbidden_key",
    ["tenant_id", "device_id", "device_uuid", "serial_number", "receipt_id", "raw_value", "payload"],
)
def test_negative_forbidden_identifier_keys_fail_closed(forbidden_key: str) -> None:
    dash = _load_dashboard()
    sc = _scenario_by_name("healthy_candidate_distribution")
    sc["candidate_window"]["labels"][forbidden_key] = "synthetic-forbidden-val"
    with pytest.raises(_MOD.PerformanceDashboardError, match="forbidden key"):
        _MOD.evaluate_release_window_comparison(dash, sc["candidate_window"])


@pytest.mark.parametrize(
    ("field_val", "expected_pattern"),
    [
        ("11111111-2222-3333-4444-555555555555", "uuid"),
        ("synthetic-operator@example.invalid", "email"),
        ("192.0.2.42", "ipv4"),
        ("token=example-throwaway-secret", "credential_assignment"),
    ],
)
def test_negative_identifying_value_patterns_fail_closed(
    field_val: str, expected_pattern: str
) -> None:
    dash = _load_dashboard()
    sc = _scenario_by_name("healthy_candidate_distribution")
    sc["candidate_window"]["component_build"]["build_id"] = field_val
    with pytest.raises(_MOD.PerformanceDashboardError, match=expected_pattern):
        _MOD.evaluate_release_window_comparison(dash, sc["candidate_window"])


def test_negative_live_data_compute_opt_in_and_provenance_controls() -> None:
    dash = _load_dashboard()

    # Non-synthetic live data rejected
    sc_live = _scenario_by_name("healthy_candidate_distribution")
    sc_live["candidate_window"]["synthetic_only"] = False
    with pytest.raises(_MOD.PerformanceDashboardError, match="synthetic_only must be true"):
        _MOD.evaluate_release_window_comparison(dash, sc_live["candidate_window"])

    # Compute workload without opt-in rejected
    sc_compute = _scenario_by_name("healthy_candidate_distribution")
    sc_compute["candidate_window"]["compute_participation_requested"] = True
    sc_compute["candidate_window"]["compute_opt_in"] = False
    with pytest.raises(_MOD.PerformanceDashboardError, match="compute_opt_in must be true"):
        _MOD.evaluate_release_window_comparison(dash, sc_compute["candidate_window"])

    # Workload mismatch rejected
    sc_mismatch = _scenario_by_name("healthy_candidate_distribution")
    sc_mismatch["candidate_window"]["workload"]["workload_id"] = "synthetic-other-workload-v9"
    with pytest.raises(_MOD.PerformanceDashboardError, match="Workload mismatch"):
        _MOD.evaluate_release_window_comparison(dash, sc_mismatch["candidate_window"])

    # Unknown baseline_version rejected
    sc_unknown_base = _scenario_by_name("healthy_candidate_distribution")
    with pytest.raises(_MOD.PerformanceDashboardError, match="Unknown baseline_version"):
        _MOD.evaluate_release_window_comparison(
            dash,
            sc_unknown_base["candidate_window"],
            baseline_version="2099.01.0-nonexistent",
        )

    # Missing component_build field rejected
    sc_missing_build = _scenario_by_name("healthy_candidate_distribution")
    sc_missing_build["candidate_window"]["component_build"]["pinned_image_digest"] = ""
    with pytest.raises(_MOD.PerformanceDashboardError, match="pinned_image_digest"):
        _MOD.evaluate_release_window_comparison(dash, sc_missing_build["candidate_window"])

    # Invalid retries > attempts rejected
    sc_bad_retry = _scenario_by_name("healthy_candidate_distribution")
    sc_bad_retry["candidate_window"]["retry_ratio"] = {"retries_count": 50, "total_attempts": 10}
    with pytest.raises(_MOD.PerformanceDashboardError, match="cannot exceed total_attempts"):
        _MOD.evaluate_release_window_comparison(dash, sc_bad_retry["candidate_window"])


def test_negative_sample_and_dashboard_contract_mutations() -> None:
    for bad_val in (-0.1, math.nan, math.inf, True, "0.5"):
        with pytest.raises(_MOD.PerformanceDashboardError):
            _MOD.compute_percentiles_from_samples([bad_val])  # type: ignore[list-item]

    base = _load_dashboard()

    d1 = copy.deepcopy(base)
    d1["sample_floors"]["never_coerce_missing_or_empty_to_zero"] = False
    assert any("never_coerce_missing_or_empty_to_zero" in e for e in _MOD.validate_dashboard_contract(d1))

    d2 = copy.deepcopy(base)
    d2["three_collections_policy"]["export_unit_identifiers_to_dashboard"] = True
    assert any("export_unit_identifiers_to_dashboard" in e for e in _MOD.validate_dashboard_contract(d2))

    d3 = copy.deepcopy(base)
    d3["baselines"][0]["component_build"] = {}
    assert any("component_build missing" in e for e in _MOD.validate_dashboard_contract(d3))

    d4 = copy.deepcopy(base)
    d4["panels"] = [p for p in d4["panels"] if p["panel_key"] != "queue_residence"]
    assert any("queue_residence" in e for e in _MOD.validate_dashboard_contract(d4))


# ---------------------------------------------------------------------------
# 6. Fixture suite & CLI verification
# ---------------------------------------------------------------------------


def test_fixture_suite_and_cli_execution_pass() -> None:
    summary = _MOD.run_fixture_suite(FIXTURE_PATH, DASHBOARD_PATH)
    assert summary["passed"] is True, summary["failures"]
    assert summary["scenario_count"] == 7

    proc = subprocess.run(
        [sys.executable, "-B", str(MOD_PATH)],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    cli_summary = json.loads(proc.stdout)
    assert cli_summary["passed"] is True
    assert cli_summary["failures"] == []
