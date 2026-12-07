"""Offline ST01 contract tests for metrics cardinality verification (UAD-E17-WP14-T01-ST01, #1314).

Exercises the parent T01 module (`ops/observability/e17_wp14_low_cardinality_operations_metrics.py`)
and `ops/observability/metrics-registry.yaml` against both the parent T01 fixture suite and the
ST01 synthetic cardinality verification scenarios and negative controls in
`tests/fixtures/observability/e17-wp14-st01-metrics-cardinality-verification.json`:
  - 100 synthetic tenant IDs leave series count invariant while processing counter deltas match
    fixture outcomes (both single-profile and mixed source profiles).
  - Replay of success, compute-opt-in denial, unavailable, rejected, unverified, and lineage
    conflict cases inspects bounded labeled counters, gauges, histograms, and exposition.
  - Missingness (`missing_never_seen`, `lost_stale`) is tracked and alerted separately from
    numerical zero (`observed_zero`), including TTL boundary and recovery transitions.
  - Negative controls verify fail-closed allowlist/cardinality enforcement on raw exposition
    samples, forbidden identifier keys, identifying patterns, per-family/global series caps, and
    broken registry invariants.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
OBS_DIR = ROOT / "ops" / "observability"
REGISTRY_PATH = OBS_DIR / "metrics-registry.yaml"
MODULE_PATH = OBS_DIR / "e17_wp14_low_cardinality_operations_metrics.py"
PARENT_FIXTURE_PATH = OBS_DIR / "e17-wp14-low-cardinality-operations-metrics-fixtures.json"
ST01_FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "observability" / "e17-wp14-st01-metrics-cardinality-verification.json"
)
DOC_PATH = ROOT / "docs" / "release" / "low-cardinality-operations-metrics.md"


def _load_parent_module():
    name = "e17_wp14_low_cardinality_operations_metrics_st01_mod"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_MOD = _load_parent_module()
REGISTRY = _MOD.load_metrics_registry(REGISTRY_PATH)
ST01_FIXTURE = json.loads(ST01_FIXTURE_PATH.read_text(encoding="utf-8"))


def _labels_key(labels: dict[str, str]) -> tuple[tuple[str, str], ...]:
    return tuple((k, labels[k]) for k in sorted(labels))


def _fresh_registry() -> dict[str, Any]:
    return copy.deepcopy(REGISTRY)


# ---------------------------------------------------------------------------
# 1. Deliverables, registry allowlist, and release documentation sync
# ---------------------------------------------------------------------------


def test_st01_deliverables_registry_and_doc_sync() -> None:
    assert REGISTRY_PATH.is_file()
    assert MODULE_PATH.is_file()
    assert PARENT_FIXTURE_PATH.is_file()
    assert ST01_FIXTURE_PATH.is_file()
    assert DOC_PATH.is_file()
    assert not (ROOT / "db").exists()

    assert _MOD.validate_registry_contract(REGISTRY) == []
    assert REGISTRY["work_item"] == "UAD-E17-WP14-T01"
    assert REGISTRY["issue_number"] == 1291
    assert REGISTRY["child_issue"] == 1314

    assert ST01_FIXTURE["work_item"] == "UAD-E17-WP14-T01-ST01"
    assert ST01_FIXTURE["parent_work_item"] == "UAD-E17-WP14-T01"
    assert ST01_FIXTURE["issue_number"] == 1314
    assert ST01_FIXTURE["synthetic_only"] is True
    assert ST01_FIXTURE["contains_real_pii_or_serials"] is False
    assert ST01_FIXTURE["three_collections"] == list(_MOD.THREE_COLLECTIONS)

    limits = REGISTRY["global_limits"]
    assert limits["allow_unknown_label_keys"] is False
    assert limits["allow_unknown_label_values"] is False
    assert limits["reject_identifying_values"] is True

    alerts_by_name = {alert["name"]: alert for alert in REGISTRY["alerts"]}
    assert "OperationsMetricSeriesMissingNeverSeen" in alerts_by_name
    assert "OperationsMetricSeriesLostStale" in alerts_by_name
    assert "OperationsMetricSeriesCapOverflow" in alerts_by_name
    assert "OperationsMetricForbiddenLabelRejected" in alerts_by_name
    for alert in alerts_by_name.values():
        assert alert["ignore_numerical_zero"] is True

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    assert "#1314" in doc_text
    assert "ops/observability/metrics-registry.yaml" in doc_text
    assert "e17-wp14-st01-metrics-cardinality-verification.json" in doc_text
    assert "test_e17_wp14_st01_add_metrics_cardinality_verification.py" in doc_text


def test_parent_t01_fixture_suite_passes_unchanged() -> None:
    summary = _MOD.run_fixture_suite(PARENT_FIXTURE_PATH, REGISTRY_PATH)
    assert summary["passed"] is True, summary["failures"]
    assert summary["scenario_count"] == 4


# ---------------------------------------------------------------------------
# 2. 100 synthetic tenant IDs cardinality invariance & processing delta
# ---------------------------------------------------------------------------


def test_100_synthetic_tenants_single_profile_cardinality_and_delta() -> None:
    cfg = ST01_FIXTURE["tenant_cardinality_invariance"]
    tenant_count = int(cfg["tenant_count"])
    assert tenant_count == 100
    base_event = dict(cfg["single_tenant_baseline_event"])

    single_engine = _MOD.OperationsMetricsEngine(_fresh_registry(), expected_series_override={})
    single_engine.ingest_event(base_event)

    multi_engine = _MOD.OperationsMetricsEngine(_fresh_registry(), expected_series_override={})
    for idx in range(1, tenant_count + 1):
        ev = dict(base_event)
        ev["tenant_id"] = f"synthetic-tenant-{idx:03d}"
        ev["device_id"] = f"synthetic-device-{idx:03d}"
        ev["timestamp"] = float(base_event["timestamp"]) + idx * 0.1
        multi_engine.ingest_event(ev)

    assert single_engine.total_active_series() == cfg["expected_constant_series_count"]
    assert multi_engine.total_active_series() == single_engine.total_active_series()

    outcome_key = (
        "uad_ops_ingestion_outcomes_total",
        _labels_key(
            {
                "stage": base_event["stage"],
                "outcome": base_event["outcome"],
                "source_namespace": base_event["source_namespace"],
            }
        ),
    )
    cap_key = (
        "uad_ops_source_capability_total",
        _labels_key(
            {
                "source_namespace": base_event["source_namespace"],
                "capability_category": base_event["capability_category"],
                "capability_state": base_event["capability_state"],
            }
        ),
    )
    assert (
        multi_engine.counters[outcome_key] - single_engine.counters[outcome_key]
        == cfg["expected_counter_delta_from_single_to_hundred"]
    )
    assert multi_engine.counters[outcome_key] == tenant_count
    assert multi_engine.counters[cap_key] == tenant_count

    expo = multi_engine.render_exposition(now_timestamp=float(base_event["timestamp"]) + 20.0)
    assert _MOD.verify_exposition(expo, REGISTRY) == []
    for forbidden in cfg["never_exported_substrings"]:
        assert forbidden not in expo


def test_100_synthetic_tenants_mixed_profiles_bounded_series_and_exact_deltas() -> None:
    cfg = ST01_FIXTURE["tenant_cardinality_invariance"]
    tenant_count = int(cfg["tenant_count"])
    profiles = cfg["mixed_source_profiles"]
    engine = _MOD.OperationsMetricsEngine(_fresh_registry(), expected_series_override={})

    expected_outcomes: dict[tuple[str, str, str], int] = {}
    expected_caps: dict[tuple[str, str, str], int] = {}

    for idx in range(tenant_count):
        prof = profiles[idx % len(profiles)]
        event = {
            "tenant_id": f"synthetic-tenant-{idx + 1:03d}",
            "device_id": f"synthetic-device-{idx + 1:03d}",
            "source_namespace": prof["source_namespace"],
            "stage": prof["stage"],
            "outcome": prof["outcome"],
            "capability_category": prof["capability_category"],
            "capability_state": prof["capability_state"],
            "compute_opt_in": prof["compute_opt_in"],
            "queue_name": prof["queue_name"],
            "queue_state": prof["queue_state"],
            "queue_depth": prof["queue_depth"],
            "latency_seconds": prof["latency_seconds"],
            "timestamp": 250.0 + idx * 0.05,
        }
        recorded = engine.ingest_event(event)
        assert all(recorded.values())

        okey = (prof["stage"], prof["expected_outcome"], prof["source_namespace"])
        ckey = (
            prof["source_namespace"],
            prof["capability_category"],
            prof["expected_capability_state"],
        )
        expected_outcomes[okey] = expected_outcomes.get(okey, 0) + 1
        expected_caps[ckey] = expected_caps.get(ckey, 0) + 1

    assert sum(expected_outcomes.values()) == tenant_count
    assert sum(expected_caps.values()) == tenant_count

    for (stage, outcome, ns), count in expected_outcomes.items():
        key = (
            "uad_ops_ingestion_outcomes_total",
            _labels_key({"stage": stage, "outcome": outcome, "source_namespace": ns}),
        )
        assert engine.counters[key] == count

    for (ns, cat, cstate), count in expected_caps.items():
        key = (
            "uad_ops_source_capability_total",
            _labels_key(
                {
                    "source_namespace": ns,
                    "capability_category": cat,
                    "capability_state": cstate,
                }
            ),
        )
        assert engine.counters[key] == count

    for fam_name, cap in engine.family_caps.items():
        assert engine.family_series_count(fam_name) <= cap
    assert engine.total_active_series() <= REGISTRY["global_limits"]["max_total_series"]
    assert sum(engine.family_overflow.values()) == 0

    expo = engine.render_exposition(now_timestamp=260.0)
    assert _MOD.verify_exposition(expo, REGISTRY) == []
    for forbidden in cfg["never_exported_substrings"]:
        assert forbidden not in expo


# ---------------------------------------------------------------------------
# 3. Replay success, denial, and unavailable cases
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "replay_case",
    ST01_FIXTURE["replay_outcome_and_capability_cases"],
    ids=lambda c: c["case_id"],
)
def test_replay_success_denial_and_unavailable_cases(replay_case: dict[str, Any]) -> None:
    engine = _MOD.OperationsMetricsEngine(_fresh_registry(), expected_series_override={})
    for ev in replay_case["events"]:
        engine.ingest_event(ev)

    for check in replay_case.get("expected_counters", []):
        key = (check["family"], _labels_key(check["labels"]))
        assert engine.counters.get(key, 0) == check["value"]

    for absent in replay_case.get("forbidden_zero_or_accepted_counters", []):
        key = (absent["family"], _labels_key(absent["labels"]))
        assert key not in engine.counters

    for gcheck in replay_case.get("expected_gauges", []):
        key = (gcheck["family"], _labels_key(gcheck["labels"]))
        assert engine.gauges.get(key) == gcheck["value"]

    for hcheck in replay_case.get("expected_histograms", []):
        key = ("uad_ops_stage_latency_seconds", _labels_key(hcheck["labels"]))
        assert engine.histograms[key]["count"] == hcheck["count"]

    expo = engine.render_exposition(now_timestamp=float(replay_case["now_timestamp"]))
    assert _MOD.verify_exposition(expo, REGISTRY) == []
    assert "synthetic-tenant-" not in expo
    assert "synthetic-device-" not in expo


# ---------------------------------------------------------------------------
# 4. Missingness vs numerical zero separation, TTL boundary, and recovery
# ---------------------------------------------------------------------------


def test_missingness_vs_numerical_zero_alerts_and_recovery() -> None:
    case = ST01_FIXTURE["missingness_vs_zero_cases"]
    engine = _MOD.OperationsMetricsEngine(
        _fresh_registry(),
        expected_series_override=case["expected_series_override"],
    )
    for ev in case["initial_events"]:
        engine.ingest_event(ev)

    eval_ts = float(case["evaluation_timestamp"])
    report = engine.evaluate_series_states(now_timestamp=eval_ts)
    expo_without_presence = engine.render_exposition(
        now_timestamp=eval_ts, include_presence_metric=False
    )
    expo_with_presence = engine.render_exposition(
        now_timestamp=eval_ts, include_presence_metric=True
    )
    assert _MOD.verify_exposition(expo_without_presence, REGISTRY) == []
    assert _MOD.verify_exposition(expo_with_presence, REGISTRY) == []

    series_by_key = {
        (item["metric_family"], _labels_key(item["labels"])): item
        for item in report["series"]
    }
    alerts_by_key = {
        (alert["metric_family"], _labels_key(alert["labels"])): alert
        for alert in report["alerts"]
        if "labels" in alert
    }

    for exp in case["expected_states"]:
        skey = (exp["metric_family"], _labels_key(exp["labels"]))
        record = series_by_key[skey]
        assert record["missingness_state"] == exp["missingness_state"]
        assert record["is_numerical_zero"] is exp["is_numerical_zero"]
        assert record["is_missing"] is exp["is_missing"]

        lbl_selector = ",".join(f'{k}="{v}"' for k, v in sorted(exp["labels"].items()))
        sample_prefix = f'{exp["metric_family"]}{{{lbl_selector}}}'
        if exp["exported_in_sample_lines"]:
            assert f"{sample_prefix} 0" in expo_without_presence
            assert skey not in alerts_by_key
        else:
            assert sample_prefix not in expo_without_presence
            assert alerts_by_key[skey]["alert"] == exp["expected_alert"]
            assert alerts_by_key[skey]["is_numerical_zero"] is False

    # Presence gauge reflects exact counts per missingness state.
    assert (
        'uad_ops_series_presence_state{metric_family="uad_ops_queue_depth",missingness_state="observed_zero"} 2'
        in expo_with_presence
    )
    assert (
        'uad_ops_series_presence_state{metric_family="uad_ops_queue_depth",missingness_state="lost_stale"} 1'
        in expo_with_presence
    )
    assert (
        'uad_ops_series_presence_state{metric_family="uad_ops_queue_depth",missingness_state="missing_never_seen"} 1'
        in expo_with_presence
    )

    # Recovery event transitions the stale series back to observed_zero and clears its lost_stale alert.
    for ev in case["recovery_events"]:
        engine.ingest_event(ev)
    recovered_report = engine.evaluate_series_states(
        now_timestamp=float(case["recovery_evaluation_timestamp"])
    )
    recovered_alerts = [
        a for a in recovered_report["alerts"] if a["alert"] == "OperationsMetricSeriesLostStale"
    ]
    assert recovered_alerts == []
    recovered_expo = engine.render_exposition(
        now_timestamp=float(case["recovery_evaluation_timestamp"]),
        include_presence_metric=False,
    )
    assert _MOD.verify_exposition(recovered_expo, REGISTRY) == []
    assert 'uad_ops_queue_depth{queue_name="ingest_raw",queue_state="in_flight"} 0' in recovered_expo


# ---------------------------------------------------------------------------
# 5. Negative controls: allowlist exposition verification, ingestion, and caps
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "control",
    ST01_FIXTURE["negative_exposition_allowlist_controls"],
    ids=lambda c: c["control_id"],
)
def test_negative_exposition_allowlist_controls(control: dict[str, Any]) -> None:
    expo_text = "\n".join(control["exposition_lines"]) + "\n"
    violations = _MOD.verify_exposition(
        expo_text,
        REGISTRY,
        family_caps_override=control.get("family_caps_override"),
    )
    assert violations, f"{control['control_id']} unexpectedly passed exposition verification"
    expected_sub = control["expected_violation_substring"]
    assert any(expected_sub in v for v in violations), (
        f"{control['control_id']}: expected {expected_sub!r} in {violations!r}"
    )


def test_negative_global_max_total_series_in_exposition() -> None:
    tight_registry = _fresh_registry()
    tight_registry["global_limits"]["max_total_series"] = 1
    expo = "\n".join(
        [
            'uad_ops_queue_depth{queue_name="ingest_raw",queue_state="pending"} 1',
            'uad_ops_ingestion_outcomes_total{outcome="accepted",source_namespace="boinc",stage="receive"} 2',
        ]
    )
    violations = _MOD.verify_exposition(expo, tight_registry)
    assert any("exceeds max_total_series=1" in v for v in violations)


@pytest.mark.parametrize(
    "forbidden_key",
    ST01_FIXTURE["negative_ingestion_and_cardinality_controls"]["forbidden_identifier_keys"],
)
def test_negative_forbidden_identifier_keys_rejected_fail_closed(forbidden_key: str) -> None:
    engine = _MOD.OperationsMetricsEngine(_fresh_registry(), expected_series_override={})
    with pytest.raises(_MOD.MetricsContractError):
        engine.ingest_event(
            {
                "metric_family": "uad_ops_ingestion_outcomes_total",
                "direct_labels": {
                    "stage": "receive",
                    "outcome": "accepted",
                    "source_namespace": "boinc",
                    forbidden_key: "synthetic-placeholder-value",
                },
            }
        )
    assert engine.forbidden_label_rejections == 1
    assert engine.total_active_series() == 0
    report = engine.evaluate_series_states(now_timestamp=10.0)
    assert any(a["alert"] == "OperationsMetricForbiddenLabelRejected" for a in report["alerts"])


@pytest.mark.parametrize(
    "bad_namespace",
    ST01_FIXTURE["negative_ingestion_and_cardinality_controls"]["identifying_event_namespaces"],
)
def test_negative_identifying_namespace_in_ingest_event_rejected(bad_namespace: str) -> None:
    engine = _MOD.OperationsMetricsEngine(_fresh_registry(), expected_series_override={})
    with pytest.raises(_MOD.MetricsContractError):
        engine.ingest_event(
            {
                "source_namespace": bad_namespace,
                "stage": "receive",
                "outcome": "accepted",
            }
        )
    assert engine.total_active_series() == 0


def test_negative_global_total_series_cap_blocks_cross_family_overflow() -> None:
    case = ST01_FIXTURE["negative_ingestion_and_cardinality_controls"][
        "global_series_cap_overflow_case"
    ]
    max_total = int(case["max_total_series_override"])
    tight_registry = _fresh_registry()
    tight_registry["global_limits"]["max_total_series"] = max_total
    for fam in tight_registry["metrics"]:
        fam["series_cap"] = min(int(fam["series_cap"]), max_total)
    engine = _MOD.OperationsMetricsEngine(tight_registry, expected_series_override={})

    for ev in case["events"]:
        recorded = engine.ingest_event(ev)
        assert list(recorded.values()) == [ev["expect_recorded"]]

    report = engine.evaluate_series_states(now_timestamp=20.0)
    assert report["total_active_series"] == case["expected_total_active_series"]
    assert report["total_overflow"] == case["expected_total_overflow"]
    assert any(a["alert"] == "OperationsMetricSeriesCapOverflow" for a in report["alerts"])
    expo = engine.render_exposition(now_timestamp=20.0, include_presence_metric=False)
    assert _MOD.verify_exposition(expo, tight_registry) == []


def test_negative_registry_contract_rejects_broken_cardinality_and_alert_invariants() -> None:
    broken_unknown_keys = _fresh_registry()
    broken_unknown_keys["global_limits"]["allow_unknown_label_keys"] = True
    assert any(
        "allow_unknown_label_keys" in err
        for err in _MOD.validate_registry_contract(broken_unknown_keys)
    )

    broken_unknown_vals = _fresh_registry()
    broken_unknown_vals["global_limits"]["allow_unknown_label_values"] = True
    assert any(
        "allow_unknown_label_values" in err
        for err in _MOD.validate_registry_contract(broken_unknown_vals)
    )

    broken_alert_zero = _fresh_registry()
    broken_alert_zero["alerts"][0]["ignore_numerical_zero"] = False
    assert any(
        "ignore_numerical_zero" in err
        for err in _MOD.validate_registry_contract(broken_alert_zero)
    )

    broken_allowlist_forbidden = _fresh_registry()
    broken_allowlist_forbidden["label_allowlist"]["tenant_id"] = ["synthetic-t1"]
    assert any(
        "label_allowlist cannot contain forbidden key 'tenant_id'" in err
        for err in _MOD.validate_registry_contract(broken_allowlist_forbidden)
    )
