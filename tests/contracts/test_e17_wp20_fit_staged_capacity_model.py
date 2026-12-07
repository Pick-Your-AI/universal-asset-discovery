"""Offline contract tests for UAD-E17-WP20-T01 (#1297).

Covers:
  - Deliverable integrity, zero top-level db/ path, and doc-sync parity
    between docs/operations/capacity-envelope.md and
    tests/fixtures/operations/e17-wp20-capacity-envelope.json.
  - Epistemic label separation (`input`, `measured`, `estimate`) with explicit
    units, source traceability, and `unverified_fields`.
  - Recomputing all scenarios (`low`, `base`, `high`, `zero_traffic`,
    `burst_and_catchup`, `saturated_overload`) from fixture inputs and
    measured synthetic baselines.
  - Boundary checks: zero traffic (both `devices=0` and `events=0`),
    simultaneous burst/catch-up without baseline double-counting, and
    saturated overload (`headroom_pct < 0`).
  - Independent variation of source fan-out (`sources_per_device`), payload
    size (`raw_event_bytes`), raw retention (`raw_retention_days`), and
    normalized retention (`normalized_retention_days`) to detect double
    counting and verify three-collection isolation.
  - All fail-closed negative controls (missing labels, invalid units, 256 KiB
    payload cap, catalog collection-boundary leaks, compute opt-in gate,
    non-synthetic fixture rejection, and missing lineage).
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
DOC_PATH = ROOT / "docs" / "operations" / "capacity-envelope.md"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "operations" / "e17-wp20-capacity-envelope.json"
MOD_PATH = ROOT / "ops" / "capacity" / "e17_wp20_fit_staged_capacity_model.py"


def _load_model():
    spec = importlib.util.spec_from_file_location(
        "e17_wp20_fit_staged_capacity_model",
        MOD_PATH,
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


m = _load_model()
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
DOC_TEXT = DOC_PATH.read_text(encoding="utf-8")


# --- 1. Deliverables, synthetic isolation & doc-sync parity ------------------


def test_deliverables_exist_and_fixture_envelope_validates() -> None:
    assert DOC_PATH.is_file()
    assert FIXTURE_PATH.is_file()
    assert MOD_PATH.is_file()
    assert not (ROOT / "db").exists()
    assert not (ROOT / "ops" / "capacity" / "__init__.py").exists()
    assert not (ROOT / "tests" / "fixtures" / "operations" / "__init__.py").exists()

    m.validate_fixture_envelope(copy.deepcopy(FIXTURE))
    assert FIXTURE["work_item"] == "UAD-E17-WP20-T01"
    assert FIXTURE["issue_number"] == 1297
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["real_tenant_telemetry_used"] is False
    assert FIXTURE["operational_approval_granted"] is False
    assert FIXTURE["passive_discovery_only"] is True
    assert FIXTURE["compute_opt_in_default"] is False
    assert FIXTURE["boinc_fah_execution_controls"] == "absent"


def test_doc_sync_parity_and_drift_detection() -> None:
    assert m.verify_doc_parity(DOC_TEXT, FIXTURE) == []

    # Mutating a single scenario value in markdown must fail parity check.
    tampered_doc = DOC_TEXT.replace("| `low` | `250` |", "| `low` | `999` |", 1)
    assert tampered_doc != DOC_TEXT
    errors = m.verify_doc_parity(tampered_doc, FIXTURE)
    assert errors
    assert any("low" in err and "Devices" in err for err in errors)


def test_deliverables_contain_no_secrets_or_local_paths() -> None:
    for path in (DOC_PATH, FIXTURE_PATH, MOD_PATH):
        raw = path.read_text(encoding="utf-8")
        assert "BEGIN " + "PRIVATE KEY" not in raw
        assert not re.search(r"AKIA[0-9A-Z]{16}", raw)
        assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", raw)
        assert not re.search(r"(?:/Users/|/home/|C:\\\\?Users\\\\?)", raw)


# --- 2. Scenario recomputation & worksheet coverage --------------------------


@pytest.mark.parametrize(
    "scenario",
    FIXTURE["scenarios"],
    ids=lambda s: s["scenario_id"],
)
def test_recompute_all_scenarios_from_fixture_workloads(scenario: dict) -> None:
    computed = m.compute_scenario_capacity(
        copy.deepcopy(scenario),
        copy.deepcopy(FIXTURE["measured_synthetic_baselines"]),
        copy.deepcopy(FIXTURE["catalog_baseline"]),
    )
    for key, expected_val in scenario["expected_outputs"].items():
        assert computed[key] == expected_val, f"{scenario['scenario_id']}.{key}"
    assert set(computed["output_labels"].values()) == {"estimate"}
    assert computed["status"] in m.ALLOWED_SCENARIO_STATUSES


def test_worksheet_includes_low_base_high_saturation_and_headroom() -> None:
    by_id = {s["scenario_id"]: s for s in FIXTURE["scenarios"]}
    assert {"low", "base", "high", "zero_traffic", "burst_and_catchup", "saturated_overload"} <= set(by_id)

    for tier in ("low", "base", "high"):
        res = m.compute_scenario_capacity(
            by_id[tier],
            FIXTURE["measured_synthetic_baselines"],
            FIXTURE["catalog_baseline"],
        )
        assert res["saturation_constraint"] in {
            "ingest_eps",
            "ingest_bytes_per_sec",
            "worker_eps",
            "db_write_eps",
            "storage_bytes",
        }
        assert isinstance(res["headroom_pct"], float)
        assert res["catalog_gib"] == pytest.approx(0.3125, abs=1e-6)


# --- 3. Boundary cases: zero traffic & burst/catch-up ------------------------


def test_zero_traffic_boundary_both_zero_devices_and_zero_events() -> None:
    zero_scenario = copy.deepcopy(
        next(s for s in FIXTURE["scenarios"] if s["scenario_id"] == "zero_traffic")
    )
    res_devices = m.compute_scenario_capacity(
        zero_scenario,
        FIXTURE["measured_synthetic_baselines"],
        FIXTURE["catalog_baseline"],
    )
    assert res_devices["steady_eps"] == 0.0
    assert res_devices["combined_burst_catchup_eps"] == 0.0
    assert res_devices["total_userdata_gib"] == 0.0
    assert res_devices["backup_gib"] == 0.0
    assert res_devices["catalog_gib"] == pytest.approx(0.3125, abs=1e-6)
    assert res_devices["status"] == "healthy"
    assert res_devices["headroom_pct"] > 99.0

    # Also test active devices with 0 events/source/day
    zero_events = copy.deepcopy(
        next(s for s in FIXTURE["scenarios"] if s["scenario_id"] == "low")
    )
    zero_events["inputs"]["steady_events_per_source_day"] = 0
    res_events = m.compute_scenario_capacity(
        zero_events,
        FIXTURE["measured_synthetic_baselines"],
        FIXTURE["catalog_baseline"],
    )
    assert res_events["steady_eps"] == 0.0
    assert res_events["total_userdata_gib"] == 0.0
    assert res_events["catalog_gib"] == pytest.approx(0.3125, abs=1e-6)
    assert res_events["status"] == "healthy"


def test_burst_and_catchup_combined_rate_and_saturation() -> None:
    by_id = {s["scenario_id"]: s for s in FIXTURE["scenarios"]}
    base_res = m.compute_scenario_capacity(
        by_id["base"], FIXTURE["measured_synthetic_baselines"], FIXTURE["catalog_baseline"]
    )
    burst_res = m.compute_scenario_capacity(
        by_id["burst_and_catchup"], FIXTURE["measured_synthetic_baselines"], FIXTURE["catalog_baseline"]
    )
    overload_res = m.compute_scenario_capacity(
        by_id["saturated_overload"], FIXTURE["measured_synthetic_baselines"], FIXTURE["catalog_baseline"]
    )

    # Combined burst+catch-up subtracts shared 1.0x steady baseline once:
    # base steady = 8.3333 eps, peak=4.5, catchup=4.0 -> (4.5 + 4.0 - 1.0) * 8.3333 = 62.5 eps
    assert burst_res["steady_eps"] == base_res["steady_eps"]
    assert burst_res["combined_burst_catchup_eps"] == pytest.approx(62.5, abs=1e-4)
    assert burst_res["saturation_constraint"] == "db_write_eps"
    assert burst_res["status"] == "warning_low_headroom"
    assert 0.0 < burst_res["headroom_pct"] < 25.0

    assert overload_res["saturation_constraint"] == "db_write_eps"
    assert overload_res["headroom_pct"] < 0.0
    assert overload_res["status"] == "saturated"


# --- 4. Independent fan-out / payload / retention & three collections --------


def test_vary_fanout_and_payload_size_separately_no_double_counting() -> None:
    base = copy.deepcopy(next(s for s in FIXTURE["scenarios"] if s["scenario_id"] == "base"))
    baselines = copy.deepcopy(FIXTURE["measured_synthetic_baselines"])
    catalog = copy.deepcopy(FIXTURE["catalog_baseline"])

    baseline_res = m.compute_scenario_capacity(base, baselines, catalog)

    # Double source fan-out only -> steady_eps, raw bytes/s, and user_data storage double; catalog constant
    doubled_fanout = copy.deepcopy(base)
    doubled_fanout["inputs"]["sources_per_device"] *= 2.0
    fanout_res = m.compute_scenario_capacity(doubled_fanout, baselines, catalog)
    assert fanout_res["steady_eps"] == pytest.approx(baseline_res["steady_eps"] * 2.0, rel=1e-4)
    assert fanout_res["steady_raw_bytes_per_sec"] == pytest.approx(
        baseline_res["steady_raw_bytes_per_sec"] * 2.0, rel=1e-4
    )
    assert fanout_res["raw_retained_gib"] == pytest.approx(baseline_res["raw_retained_gib"] * 2.0, rel=1e-4)
    assert fanout_res["normalized_retained_gib"] == pytest.approx(
        baseline_res["normalized_retained_gib"] * 2.0, rel=1e-4
    )
    assert fanout_res["catalog_gib"] == baseline_res["catalog_gib"]

    # Double payload size only -> steady_eps unchanged, raw throughput & raw storage double, normalized unchanged
    doubled_payload_baselines = copy.deepcopy(baselines)
    doubled_payload_baselines["m2_fleet_osquery"]["raw_event_bytes"] *= 2
    payload_res = m.compute_scenario_capacity(base, doubled_payload_baselines, catalog)
    assert payload_res["steady_eps"] == baseline_res["steady_eps"]
    assert payload_res["steady_raw_bytes_per_sec"] == pytest.approx(
        baseline_res["steady_raw_bytes_per_sec"] * 2.0, rel=1e-4
    )
    assert payload_res["raw_retained_gib"] == pytest.approx(baseline_res["raw_retained_gib"] * 2.0, rel=1e-4)
    assert payload_res["normalized_retained_gib"] == baseline_res["normalized_retained_gib"]
    assert payload_res["catalog_gib"] == baseline_res["catalog_gib"]


def test_raw_and_normalized_retention_vary_independently() -> None:
    base = copy.deepcopy(next(s for s in FIXTURE["scenarios"] if s["scenario_id"] == "base"))
    baselines = FIXTURE["measured_synthetic_baselines"]
    catalog = FIXTURE["catalog_baseline"]
    baseline_res = m.compute_scenario_capacity(base, baselines, catalog)

    doubled_raw_ret = copy.deepcopy(base)
    doubled_raw_ret["inputs"]["raw_retention_days"] *= 2
    raw_ret_res = m.compute_scenario_capacity(doubled_raw_ret, baselines, catalog)
    assert raw_ret_res["raw_retained_gib"] == pytest.approx(baseline_res["raw_retained_gib"] * 2.0, rel=1e-4)
    assert raw_ret_res["normalized_retained_gib"] == baseline_res["normalized_retained_gib"]

    doubled_norm_ret = copy.deepcopy(base)
    doubled_norm_ret["inputs"]["normalized_retention_days"] *= 2
    norm_ret_res = m.compute_scenario_capacity(doubled_norm_ret, baselines, catalog)
    assert norm_ret_res["normalized_retained_gib"] == pytest.approx(
        baseline_res["normalized_retained_gib"] * 2.0, rel=1e-4
    )
    assert norm_ret_res["raw_retained_gib"] == baseline_res["raw_retained_gib"]


def test_epistemic_label_separation_and_labeled_value() -> None:
    labels_by_param = {p["parameter_id"]: p["label_kind"] for p in FIXTURE["parameter_catalog"]}
    assert labels_by_param["devices"] == "input"
    assert labels_by_param["raw_event_bytes"] == "measured"
    assert labels_by_param["headroom_pct"] == "estimate"

    lv = m.LabeledValue(
        value=250.0,
        unit="devices",
        label_kind="input",
        source_ref="planning:tier-fleet-target",
    )
    assert lv.label_kind == "input"

    with pytest.raises(m.CapacityModelError) as exc_label:
        m.LabeledValue(value=1.0, unit="devices", label_kind="guessed", source_ref="planning:x")
    assert exc_label.value.code == "missing_label_classification"

    with pytest.raises(m.CapacityModelError) as exc_unit:
        m.LabeledValue(value=1.0, unit="", label_kind="input", source_ref="planning:x")
    assert exc_unit.value.code == "invalid_parameter_unit"

    with pytest.raises(m.CapacityModelError) as exc_src:
        m.LabeledValue(value=1.0, unit="devices", label_kind="input", source_ref="")
    assert exc_src.value.code == "missing_lineage_or_traceability"


# --- 5. Fail-closed negative controls & CLI execution ------------------------


@pytest.mark.parametrize(
    "control",
    FIXTURE["negative_controls"],
    ids=lambda c: c["control_id"],
)
def test_negative_controls_fail_closed(control: dict) -> None:
    fixture = copy.deepcopy(FIXTURE)
    base = copy.deepcopy(next(s for s in fixture["scenarios"] if s["scenario_id"] == "base"))
    baselines = copy.deepcopy(fixture["measured_synthetic_baselines"])
    catalog = copy.deepcopy(fixture["catalog_baseline"])
    mutation = control["mutation"]

    with pytest.raises(m.CapacityModelError) as exc_info:
        if mutation == "drop_label_on_devices":
            del base["inputs"]["labels"]["devices"]
            m.compute_scenario_capacity(base, baselines, catalog)
        elif mutation == "negative_devices":
            base["inputs"]["devices"] = -10
            m.compute_scenario_capacity(base, baselines, catalog)
        elif mutation == "raw_event_bytes_over_256kib":
            baselines["m2_fleet_osquery"]["raw_event_bytes"] = 262_145
            m.compute_scenario_capacity(base, baselines, catalog)
        elif mutation == "inject_tenant_id_in_catalog_baseline":
            catalog["nested"] = {"tenant_id": "synthetic-tenant-leak"}
            m.compute_scenario_capacity(base, baselines, catalog)
        elif mutation == "nonzero_compute_fraction_without_opt_in":
            base["inputs"]["compute_opt_in_enabled"] = False
            base["inputs"]["compute_opt_in_fraction"] = 0.25
            m.compute_scenario_capacity(base, baselines, catalog)
        elif mutation == "real_tenant_telemetry_true":
            fixture["real_tenant_telemetry_used"] = True
            m.validate_fixture_envelope(fixture)
        elif mutation == "drop_baseline_lineage":
            del fixture["measured_synthetic_baselines"]["m2_fleet_osquery"]["lineage"]
            m.validate_fixture_envelope(fixture)
        else:
            raise AssertionError(f"Unhandled negative control mutation: {mutation}")

    assert exc_info.value.code == control["expected_error_code"]


def test_rejects_multiplier_below_one_and_missing_unverified_fields() -> None:
    base = copy.deepcopy(next(s for s in FIXTURE["scenarios"] if s["scenario_id"] == "base"))
    base["inputs"]["peak_multiplier"] = 0.5
    with pytest.raises(m.CapacityModelError) as exc_mult:
        m.compute_scenario_capacity(
            base,
            FIXTURE["measured_synthetic_baselines"],
            FIXTURE["catalog_baseline"],
        )
    assert exc_mult.value.code == "invalid_parameter_unit"

    bad_fixture = copy.deepcopy(FIXTURE)
    bad_fixture["measured_synthetic_baselines"]["m1_passive_boinc_fah"]["unverified_fields"] = None
    with pytest.raises(m.CapacityModelError) as exc_unv:
        m.validate_fixture_envelope(bad_fixture)
    assert exc_unv.value.code == "missing_lineage_or_traceability"


def test_cli_entrypoint_runs_cleanly() -> None:
    proc = subprocess.run(
        [sys.executable, "-B", str(MOD_PATH)],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload == {"verified_scenarios": 6, "status": "ok"}
