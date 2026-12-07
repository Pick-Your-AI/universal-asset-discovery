"""Offline ST01 contract tests for UAD-E17-WP20-T01-ST01 (#1320): Review capacity assumptions independently.

Independently verifies:
  - Deliverable integrity, synthetic-only safety flags, zero top-level db/,
    no tests/contracts/__init__.py, and zero secrets or local home paths.
  - Units, epistemic labels (`input`, `measured`, `estimate`), source-ref
    traceability, and explicit `unverified_fields` + synthetic lineage across
    every parameter and source phase.
  - Growth by source phase (`m1_passive_boinc_fah`, `m2_fleet_osquery`,
    `m3_extended_unified`) under constant fleet inputs using an independent
    reference equation check alongside `ops/capacity/e17_wp20_fit_staged_capacity_model.py`.
  - Independent sweeps of source fan-out (`sources_per_device`) and payload
    size (`raw_event_bytes`) to detect double counting across EPS, byte
    throughput, raw retention, normalized growth, and combined burst+catch-up.
  - Separation of `raw_retention_days` from `normalized_retention_days` inside
    `user_data` while `hardware_catalog` + `software_catalog` remain tenant-free
    and invariant (`0.3125 GiB`).
  - Fail-closed negative controls covering units, labels, 256 KiB payload cap,
    collection boundaries, compute opt-in gating, synthetic-only flags,
    lineage traceability, and markdown doc-parity drift.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
DOC_PATH = ROOT / "docs" / "operations" / "capacity-envelope.md"
MOD_PATH = ROOT / "ops" / "capacity" / "e17_wp20_fit_staged_capacity_model.py"
PARENT_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "operations" / "e17-wp20-capacity-envelope.json"
ST01_FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "ops" / "e17-wp20-st01" / "review_capacity_assumptions_inde.json"
)

BYTES_PER_GIB = float(1024**3)
SECONDS_PER_DAY = 86_400.0


def _load_parent_model():
    name = "e17_wp20_fit_staged_capacity_model_st01_mod"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, MOD_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


MODEL = _load_parent_model()
PARENT_FIXTURE = json.loads(PARENT_FIXTURE_PATH.read_text(encoding="utf-8"))
ST01_FIXTURE = json.loads(ST01_FIXTURE_PATH.read_text(encoding="utf-8"))
DOC_TEXT = DOC_PATH.read_text(encoding="utf-8")


def _scenario_by_id(scenario_id: str) -> dict[str, Any]:
    return copy.deepcopy(
        next(s for s in PARENT_FIXTURE["scenarios"] if s["scenario_id"] == scenario_id)
    )


def _independent_recompute(
    scenario: dict[str, Any],
    baselines: dict[str, Any],
    catalog: dict[str, Any],
) -> dict[str, Any]:
    """Independent reference implementation of the documented capacity equations."""
    inp = scenario["inputs"]
    base = baselines[scenario["source_phase"]]
    ceilings = scenario["ceilings"]

    streams = float(inp["devices"]) * float(inp["sources_per_device"])
    events_per_day = streams * float(inp["steady_events_per_source_day"])
    steady_eps = events_per_day / SECONDS_PER_DAY
    combined_mult = float(inp["peak_multiplier"]) + float(inp["catchup_multiplier"]) - 1.0
    combined_eps = steady_eps * combined_mult

    raw_bytes_per_event = float(base["raw_event_bytes"])
    norm_bytes_per_record = float(base["normalized_record_bytes"])
    steady_raw_bps = steady_eps * raw_bytes_per_event
    combined_raw_bps = combined_eps * raw_bytes_per_event

    raw_daily_bytes = events_per_day * raw_bytes_per_event
    norm_daily_bytes = events_per_day * norm_bytes_per_record
    raw_retained_bytes = raw_daily_bytes * float(inp["raw_retention_days"])
    norm_retained_bytes = norm_daily_bytes * float(inp["normalized_retention_days"])

    idx_ratio = float(inp["index_overhead_ratio"])
    index_bytes = (raw_retained_bytes + norm_retained_bytes) * idx_ratio
    userdata_indexed_bytes = raw_retained_bytes + norm_retained_bytes + index_bytes

    if float(inp["devices"]) == 0.0 or events_per_day == 0.0:
        backup_bytes = 0.0
    else:
        daily_indexed_delta = (raw_daily_bytes + norm_daily_bytes) * (1.0 + idx_ratio)
        backup_bytes = (
            userdata_indexed_bytes + daily_indexed_delta * float(inp["backup_retention_days"])
        ) * float(inp["backup_overhead_ratio"])

    total_userdata_bytes = userdata_indexed_bytes + backup_bytes
    catalog_total_bytes = (
        float(catalog["hardware_catalog_base_bytes"])
        + float(catalog["software_catalog_base_bytes"])
    ) * (1.0 + float(catalog["catalog_index_overhead_ratio"]))
    total_platform_bytes = total_userdata_bytes + catalog_total_bytes

    util_by_stage = {
        "ingest_eps": (combined_eps / float(ceilings["ingest_eps_ceiling"])) * 100.0,
        "ingest_bytes_per_sec": (
            combined_raw_bps / float(ceilings["ingest_bytes_per_sec_ceiling"])
        )
        * 100.0,
        "worker_eps": (combined_eps / float(ceilings["worker_eps_ceiling"])) * 100.0,
        "db_write_eps": (combined_eps / float(ceilings["db_write_eps_ceiling"])) * 100.0,
        "storage_bytes": (total_platform_bytes / float(ceilings["storage_bytes_ceiling"])) * 100.0,
    }
    constraint, max_util = max(util_by_stage.items(), key=lambda kv: kv[1])
    headroom_pct = round(100.0 - max_util, 2)
    if headroom_pct < 0.0:
        status = "saturated"
    elif headroom_pct < float(inp["target_headroom_pct"]):
        status = "warning_low_headroom"
    else:
        status = "healthy"

    return {
        "steady_eps": round(steady_eps, 4),
        "combined_burst_catchup_eps": round(combined_eps, 4),
        "steady_raw_bytes_per_sec": round(steady_raw_bps, 2),
        "combined_raw_bytes_per_sec": round(combined_raw_bps, 2),
        "raw_retained_gib": round(raw_retained_bytes / BYTES_PER_GIB, 4),
        "normalized_retained_gib": round(norm_retained_bytes / BYTES_PER_GIB, 4),
        "index_gib": round(index_bytes / BYTES_PER_GIB, 4),
        "backup_gib": round(backup_bytes / BYTES_PER_GIB, 4),
        "total_userdata_gib": round(total_userdata_bytes / BYTES_PER_GIB, 4),
        "catalog_gib": round(catalog_total_bytes / BYTES_PER_GIB, 4),
        "saturation_constraint": constraint,
        "headroom_pct": headroom_pct,
        "status": status,
    }


# --- 1. Deliverables, synthetic safety flags & hygiene ----------------------


def test_st01_deliverables_and_synthetic_isolation() -> None:
    assert DOC_PATH.is_file()
    assert MOD_PATH.is_file()
    assert PARENT_FIXTURE_PATH.is_file()
    assert ST01_FIXTURE_PATH.is_file()
    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()

    assert ST01_FIXTURE["work_item"] == "UAD-E17-WP20-T01-ST01"
    assert ST01_FIXTURE["parent_work_item"] == "UAD-E17-WP20-T01"
    assert ST01_FIXTURE["issue_number"] == 1320
    assert ST01_FIXTURE["parent_issue"] == 1297
    assert ST01_FIXTURE["synthetic_only"] is True
    assert ST01_FIXTURE["contains_real_pii_or_serials"] is False
    assert ST01_FIXTURE["real_tenant_telemetry_used"] is False
    assert ST01_FIXTURE["operational_approval_granted"] is False
    assert ST01_FIXTURE["passive_discovery_only"] is True
    assert ST01_FIXTURE["compute_opt_in_default"] is False
    assert ST01_FIXTURE["boinc_fah_execution_controls"] == "absent"
    assert ST01_FIXTURE["three_collections"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]

    MODEL.validate_fixture_envelope(copy.deepcopy(PARENT_FIXTURE))
    assert MODEL.verify_doc_parity(DOC_TEXT, PARENT_FIXTURE) == []


def test_st01_files_contain_no_secrets_or_local_home_paths() -> None:
    home_path_re = re.compile(
        r"(?:/" + r"Users/|/" + r"home/|C:\\\\?" + r"Users\\\\?)"
    )
    for path in (ST01_FIXTURE_PATH, Path(__file__)):
        raw = path.read_text(encoding="utf-8")
        assert "BEGIN " + "PRIVATE KEY" not in raw
        assert not re.search(r"AKIA[0-9A-Z]{16}", raw)
        assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", raw)
        assert not home_path_re.search(raw)


# --- 2. Parameter units, epistemic labels & source-phase traceability --------


def test_units_epistemic_labels_and_traceability_across_catalog_and_phases() -> None:
    expected_units = ST01_FIXTURE["expected_parameter_units"]
    catalog_by_id = {p["parameter_id"]: p for p in PARENT_FIXTURE["parameter_catalog"]}
    assert set(catalog_by_id) == set(expected_units)

    for param_id, spec in expected_units.items():
        entry = catalog_by_id[param_id]
        assert entry["label_kind"] == spec["label_kind"], param_id
        assert entry["unit"] == spec["unit"], param_id
        assert entry["source_ref"].startswith(spec["source_ref_prefix"]), param_id
        assert isinstance(entry["unverified"], bool), param_id

    for phase_id, baseline in PARENT_FIXTURE["measured_synthetic_baselines"].items():
        assert baseline["label_kind"] == "measured", phase_id
        assert 0 < baseline["raw_event_bytes"] <= MODEL.MAX_PAYLOAD_BYTES_CAP
        assert baseline["normalized_record_bytes"] > 0
        lineage = baseline["lineage"]
        assert lineage["source_id"].startswith("synthetic-"), phase_id
        assert lineage["source_record_id"].startswith("rec-synth-"), phase_id
        assert lineage["schema_version"] == "v1"
        assert lineage["observed_at"] <= lineage["ingested_at"]
        assert len(baseline["unverified_fields"]) >= 2


# --- 3. Source-phase growth under constant fleet inputs ----------------------


@pytest.mark.parametrize(
    "case",
    ST01_FIXTURE["cross_phase_growth_cases"],
    ids=lambda c: c["case_id"],
)
def test_growth_by_source_phase_with_independent_recalculation(case: dict[str, Any]) -> None:
    baselines = copy.deepcopy(PARENT_FIXTURE["measured_synthetic_baselines"])
    catalog = copy.deepcopy(PARENT_FIXTURE["catalog_baseline"])
    scenario = _scenario_by_id(case["base_scenario_id"])
    scenario["scenario_id"] = case["case_id"]
    scenario["source_phase"] = case["source_phase"]

    computed = MODEL.compute_scenario_capacity(scenario, baselines, catalog)
    independent = _independent_recompute(scenario, baselines, catalog)

    for key, expected_val in case["expected_outputs"].items():
        assert computed[key] == expected_val, f"{case['case_id']}.{key} (model)"
        assert independent[key] == expected_val, f"{case['case_id']}.{key} (independent)"

    m1_case = next(
        c for c in ST01_FIXTURE["cross_phase_growth_cases"] if c["source_phase"] == "m1_passive_boinc_fah"
    )
    m1_raw = m1_case["expected_outputs"]["raw_retained_gib"]
    m1_norm = m1_case["expected_outputs"]["normalized_retained_gib"]
    assert computed["raw_retained_gib"] == pytest.approx(
        m1_raw * case["expected_raw_scale_vs_m1"], rel=1e-4
    )
    assert computed["normalized_retained_gib"] == pytest.approx(
        m1_norm * case["expected_normalized_scale_vs_m1"], rel=1e-4
    )
    assert computed["catalog_gib"] == pytest.approx(0.3125, abs=1e-6)


# --- 4. Independent fan-out vs payload-size sweeps (no double counting) ------


def test_independent_fanout_sweep_scales_linearly_without_double_counting() -> None:
    baselines = copy.deepcopy(PARENT_FIXTURE["measured_synthetic_baselines"])
    catalog = copy.deepcopy(PARENT_FIXTURE["catalog_baseline"])
    cases = ST01_FIXTURE["independent_fanout_sweep_cases"]

    results = []
    for case in cases:
        scenario = _scenario_by_id(case["base_scenario_id"])
        scenario["inputs"]["sources_per_device"] *= float(case["fanout_multiplier"])
        computed = MODEL.compute_scenario_capacity(scenario, baselines, catalog)
        independent = _independent_recompute(scenario, baselines, catalog)
        for key, expected_val in case["expected_outputs"].items():
            assert computed[key] == expected_val, f"{case['case_id']}.{key}"
            assert independent[key] == expected_val, f"{case['case_id']}.{key} (independent)"
        results.append((float(case["fanout_multiplier"]), computed))

    _, res_1x = results[0]
    for mult, res in results[1:]:
        assert res["steady_eps"] == pytest.approx(res_1x["steady_eps"] * mult, rel=1e-4)
        assert res["combined_burst_catchup_eps"] == pytest.approx(
            res_1x["combined_burst_catchup_eps"] * mult, rel=1e-4
        )
        assert res["steady_raw_bytes_per_sec"] == pytest.approx(
            res_1x["steady_raw_bytes_per_sec"] * mult, rel=1e-4
        )
        assert res["raw_retained_gib"] == pytest.approx(res_1x["raw_retained_gib"] * mult, rel=1e-4)
        assert res["normalized_retained_gib"] == pytest.approx(
            res_1x["normalized_retained_gib"] * mult, rel=1e-4
        )
        assert res["catalog_gib"] == res_1x["catalog_gib"]


def test_independent_payload_size_sweep_leaves_eps_and_normalized_growth_invariant() -> None:
    catalog = copy.deepcopy(PARENT_FIXTURE["catalog_baseline"])
    cases = ST01_FIXTURE["independent_payload_size_sweep_cases"]

    results = []
    for case in cases:
        baselines = copy.deepcopy(PARENT_FIXTURE["measured_synthetic_baselines"])
        scenario = _scenario_by_id(case["base_scenario_id"])
        phase = scenario["source_phase"]
        baselines[phase]["raw_event_bytes"] *= int(case["payload_multiplier"])
        computed = MODEL.compute_scenario_capacity(scenario, baselines, catalog)
        independent = _independent_recompute(scenario, baselines, catalog)
        for key, expected_val in case["expected_outputs"].items():
            assert computed[key] == expected_val, f"{case['case_id']}.{key}"
            assert independent[key] == expected_val, f"{case['case_id']}.{key} (independent)"
        results.append((int(case["payload_multiplier"]), computed))

    _, res_1x = results[0]
    for mult, res in results[1:]:
        assert res["steady_eps"] == res_1x["steady_eps"]
        assert res["combined_burst_catchup_eps"] == res_1x["combined_burst_catchup_eps"]
        assert res["normalized_retained_gib"] == res_1x["normalized_retained_gib"]
        assert res["catalog_gib"] == res_1x["catalog_gib"]
        assert res["steady_raw_bytes_per_sec"] == pytest.approx(
            res_1x["steady_raw_bytes_per_sec"] * mult, rel=1e-4
        )
        assert res["combined_raw_bytes_per_sec"] == pytest.approx(
            res_1x["combined_raw_bytes_per_sec"] * mult, rel=1e-4
        )
        assert res["raw_retained_gib"] == pytest.approx(res_1x["raw_retained_gib"] * mult, rel=1e-4)


def test_combined_burst_and_catchup_subtracts_shared_steady_baseline_once() -> None:
    burst = _scenario_by_id("burst_and_catchup")
    computed = MODEL.compute_scenario_capacity(
        burst,
        PARENT_FIXTURE["measured_synthetic_baselines"],
        PARENT_FIXTURE["catalog_baseline"],
    )
    naive_double_counted = (
        burst["inputs"]["peak_multiplier"] + burst["inputs"]["catchup_multiplier"]
    ) * computed["steady_eps"]
    assert computed["combined_burst_catchup_eps"] == pytest.approx(
        naive_double_counted - computed["steady_eps"], abs=1e-3
    )
    assert computed["combined_burst_catchup_eps"] < naive_double_counted


# --- 5. Raw payload retention vs normalized record growth & 256 KiB cap -----


@pytest.mark.parametrize(
    "case",
    ST01_FIXTURE["independent_retention_separation_cases"],
    ids=lambda c: c["case_id"],
)
def test_raw_retention_and_normalized_growth_separate_and_additive(case: dict[str, Any]) -> None:
    baselines = copy.deepcopy(PARENT_FIXTURE["measured_synthetic_baselines"])
    catalog = copy.deepcopy(PARENT_FIXTURE["catalog_baseline"])
    scenario = _scenario_by_id(case["base_scenario_id"])
    scenario["inputs"]["raw_retention_days"] = case["raw_retention_days"]
    scenario["inputs"]["normalized_retention_days"] = case["normalized_retention_days"]

    computed = MODEL.compute_scenario_capacity(scenario, baselines, catalog)
    independent = _independent_recompute(scenario, baselines, catalog)
    for key, expected_val in case["expected_outputs"].items():
        assert computed[key] == expected_val, f"{case['case_id']}.{key}"
        assert independent[key] == expected_val, f"{case['case_id']}.{key} (independent)"

    # Index overhead decomposes cleanly into raw + normalized parts without cross-talk.
    expected_index_bytes = (
        computed["raw_retained_bytes"] + computed["normalized_retained_bytes"]
    ) * scenario["inputs"]["index_overhead_ratio"]
    assert computed["index_bytes"] == pytest.approx(expected_index_bytes, abs=1e-1)


def test_exact_256_kib_payload_cap_boundary_passes() -> None:
    case = ST01_FIXTURE["payload_cap_boundary_case"]
    baselines = copy.deepcopy(PARENT_FIXTURE["measured_synthetic_baselines"])
    catalog = copy.deepcopy(PARENT_FIXTURE["catalog_baseline"])
    scenario = _scenario_by_id(case["base_scenario_id"])
    baselines[scenario["source_phase"]]["raw_event_bytes"] = case["raw_event_bytes"]

    computed = MODEL.compute_scenario_capacity(scenario, baselines, catalog)
    independent = _independent_recompute(scenario, baselines, catalog)
    for key, expected_val in case["expected_outputs"].items():
        assert computed[key] == expected_val, f"256kib.{key}"
        assert independent[key] == expected_val, f"256kib.{key} (independent)"


# --- 6. Fail-closed negative controls & doc-parity drift detection -----------


@pytest.mark.parametrize(
    "control",
    ST01_FIXTURE["negative_controls"],
    ids=lambda c: c["control_id"],
)
def test_st01_negative_controls_fail_closed(control: dict[str, Any]) -> None:
    envelope = copy.deepcopy(PARENT_FIXTURE)
    scenario = _scenario_by_id("base")
    baselines = copy.deepcopy(envelope["measured_synthetic_baselines"])
    catalog = copy.deepcopy(envelope["catalog_baseline"])
    mutation = control["mutation"]

    with pytest.raises(MODEL.CapacityModelError) as exc_info:
        if mutation == "clear_unit_on_raw_event_bytes":
            for entry in envelope["parameter_catalog"]:
                if entry["parameter_id"] == "raw_event_bytes":
                    entry["unit"] = ""
            MODEL.validate_fixture_envelope(envelope)
        elif mutation == "negative_raw_retention_days":
            scenario["inputs"]["raw_retention_days"] = -1
            MODEL.compute_scenario_capacity(scenario, baselines, catalog)
        elif mutation == "catchup_multiplier_below_one":
            scenario["inputs"]["catchup_multiplier"] = 0.75
            MODEL.compute_scenario_capacity(scenario, baselines, catalog)
        elif mutation == "boolean_devices":
            scenario["inputs"]["devices"] = True
            MODEL.compute_scenario_capacity(scenario, baselines, catalog)
        elif mutation == "drop_label_raw_retention_days":
            del scenario["inputs"]["labels"]["raw_retention_days"]
            MODEL.compute_scenario_capacity(scenario, baselines, catalog)
        elif mutation == "baseline_label_kind_estimate":
            baselines[scenario["source_phase"]]["label_kind"] = "estimate"
            MODEL.compute_scenario_capacity(scenario, baselines, catalog)
        elif mutation == "raw_event_bytes_262145":
            baselines[scenario["source_phase"]]["raw_event_bytes"] = 262_145
            MODEL.compute_scenario_capacity(scenario, baselines, catalog)
        elif mutation == "inject_serial_number_in_catalog":
            catalog["hardware_catalog_sample"] = {"serial_number": "synthetic-serial-001"}
            MODEL.compute_scenario_capacity(scenario, baselines, catalog)
        elif mutation == "inject_raw_payload_in_catalog":
            catalog["software_catalog_sample"] = {"raw_payload": "synthetic-raw-blob"}
            MODEL.compute_scenario_capacity(scenario, baselines, catalog)
        elif mutation == "catalog_tenant_free_false":
            envelope["catalog_baseline"]["tenant_free"] = False
            MODEL.validate_fixture_envelope(envelope)
        elif mutation == "catalog_includes_user_data_schema":
            envelope["catalog_baseline"]["schemas"] = ["user_data", "hardware_catalog"]
            MODEL.validate_fixture_envelope(envelope)
        elif mutation == "nonzero_compute_fraction_without_opt_in":
            scenario["inputs"]["compute_opt_in_enabled"] = False
            scenario["inputs"]["compute_opt_in_fraction"] = 0.1
            MODEL.compute_scenario_capacity(scenario, baselines, catalog)
        elif mutation == "passive_discovery_false":
            envelope["passive_discovery_only"] = False
            MODEL.validate_fixture_envelope(envelope)
        elif mutation == "boinc_fah_controls_enabled":
            envelope["boinc_fah_execution_controls"] = "enabled"
            MODEL.validate_fixture_envelope(envelope)
        elif mutation == "operational_approval_true":
            envelope["operational_approval_granted"] = True
            MODEL.validate_fixture_envelope(envelope)
        elif mutation == "synthetic_only_false":
            envelope["synthetic_only"] = False
            MODEL.validate_fixture_envelope(envelope)
        elif mutation == "drop_m3_lineage_source_id":
            del envelope["measured_synthetic_baselines"]["m3_extended_unified"]["lineage"]["source_id"]
            MODEL.validate_fixture_envelope(envelope)
        elif mutation == "unknown_source_phase":
            scenario["source_phase"] = "m4_unmodeled_phase"
            MODEL.compute_scenario_capacity(scenario, baselines, catalog)
        elif mutation == "non_list_unverified_fields":
            envelope["measured_synthetic_baselines"]["m2_fleet_osquery"]["unverified_fields"] = "unknown"
            MODEL.validate_fixture_envelope(envelope)
        else:
            raise AssertionError(f"Unhandled ST01 negative mutation: {mutation}")

    assert exc_info.value.code == control["expected_error_code"]


@pytest.mark.parametrize(
    "control",
    ST01_FIXTURE["doc_parity_negative_controls"],
    ids=lambda c: c["control_id"],
)
def test_st01_doc_parity_tampering_detected(control: dict[str, Any]) -> None:
    assert control["find"] in DOC_TEXT
    tampered = DOC_TEXT.replace(control["find"], control["replace"], 1)
    errors = MODEL.verify_doc_parity(tampered, PARENT_FIXTURE)
    assert errors, f"{control['control_id']} failed to detect doc drift"
    assert any(control["expected_substring"] in err for err in errors), errors
