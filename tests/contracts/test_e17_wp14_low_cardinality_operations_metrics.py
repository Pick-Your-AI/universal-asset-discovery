"""Contract tests for ops/observability/metrics-registry.yaml
(UAD-E17-WP14-T01 #1291, UAD-E17-WP14-T01-ST01 #1314).

100% offline using synthetic fixtures only:
- Validates the YAML registry contract, three-collections isolation, passive
  discovery / compute opt-in separation, forbidden identifier keys, and
  per-family series caps.
- Exercises 100 synthetic tenant IDs to prove series cardinality invariance and
  exact processing counter deltas.
- Replays success, denial, and unavailable source states and inspects bounded
  counters, capability categories, queue depth, and latency histograms.
- Verifies Prometheus exposition against the allowlist and confirms numerical
  zero is distinct from missing/lost series alerts.
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
OBS_DIR = ROOT / "ops" / "observability"
REGISTRY_PATH = OBS_DIR / "metrics-registry.yaml"
FIXTURE_PATH = OBS_DIR / "e17-wp14-low-cardinality-operations-metrics-fixtures.json"
DOC_PATH = ROOT / "docs" / "release" / "low-cardinality-operations-metrics.md"
MOD_PATH = OBS_DIR / "e17_wp14_low_cardinality_operations_metrics.py"

_SPEC = importlib.util.spec_from_file_location(
    "e17_wp14_low_cardinality_operations_metrics_contract_mod", MOD_PATH
)
assert _SPEC is not None and _SPEC.loader is not None
m = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = m
_SPEC.loader.exec_module(m)


def test_required_deliverables_and_registry_contract() -> None:
    assert REGISTRY_PATH.is_file()
    assert FIXTURE_PATH.is_file()
    assert DOC_PATH.is_file()
    assert not (ROOT / "db").exists()

    registry = m.load_metrics_registry(REGISTRY_PATH)
    assert m.validate_registry_contract(registry) == []
    assert registry["work_item"] == "UAD-E17-WP14-T01"
    assert registry["issue_number"] == 1291
    assert registry["child_issue"] == 1314

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    assert "ops/observability/metrics-registry.yaml" in doc_text
    assert "user_data" in doc_text
    assert "hardware_catalog" in doc_text
    assert "software_catalog" in doc_text


def test_100_synthetic_tenant_ids_do_not_affect_series_count() -> None:
    registry = m.load_metrics_registry(REGISTRY_PATH)

    # Baseline run with 1 synthetic tenant
    single_engine = m.OperationsMetricsEngine(registry, expected_series_override={})
    single_engine.ingest_event(
        {
            "tenant_id": "synthetic-tenant-001",
            "device_id": "synthetic-device-001",
            "source_namespace": "boinc",
            "stage": "project",
            "outcome": "projected",
            "capability_category": "passive_discovery",
            "capability_state": "supported",
            "latency_seconds": 0.15,
            "timestamp": 100.0,
        }
    )

    # Multi-tenant run with 100 distinct synthetic tenant IDs & device IDs
    hundred_engine = m.OperationsMetricsEngine(registry, expected_series_override={})
    for idx in range(1, 101):
        hundred_engine.ingest_event(
            {
                "tenant_id": f"synthetic-tenant-{idx:03d}",
                "device_id": f"synthetic-device-{idx:03d}",
                "source_namespace": "boinc",
                "stage": "project",
                "outcome": "projected",
                "capability_category": "passive_discovery",
                "capability_state": "supported",
                "latency_seconds": 0.15,
                "timestamp": 100.0 + idx * 0.1,
            }
        )

    assert hundred_engine.total_active_series() == single_engine.total_active_series()
    assert hundred_engine.total_active_series() == 3  # 1 outcome + 1 capability + 1 latency series

    outcome_key = (
        "uad_ops_ingestion_outcomes_total",
        (("outcome", "projected"), ("source_namespace", "boinc"), ("stage", "project")),
    )
    cap_key = (
        "uad_ops_source_capability_total",
        (
            ("capability_category", "passive_discovery"),
            ("capability_state", "supported"),
            ("source_namespace", "boinc"),
        ),
    )
    assert hundred_engine.counters[outcome_key] - single_engine.counters[outcome_key] == 99
    assert hundred_engine.counters[outcome_key] == 100
    assert hundred_engine.counters[cap_key] == 100

    expo = hundred_engine.render_exposition(now_timestamp=120.0)
    assert m.verify_exposition(expo, registry) == []
    assert "synthetic-tenant-" not in expo
    assert "synthetic-device-" not in expo


def test_mixed_100_tenants_and_source_states_bounded_cardinality() -> None:
    registry = m.load_metrics_registry(REGISTRY_PATH)
    engine = m.OperationsMetricsEngine(registry, expected_series_override={})

    source_profiles = [
        ("boinc", "receive", "accepted", "passive_discovery", "supported", True),
        ("fah", "validate_seal", "accepted", "compute_opt_in", "supported", False),  # unconfirmed opt-in -> denied
        ("osquery", "normalize", "accepted", "software_inventory", "unverified", True),
        ("fleet", "project", "projected", "hardware_inventory", "supported", True),
        ("snmp", "receive", "unavailable", "network_inventory", "unavailable", True),
    ]

    expected_counts = {
        ("receive", "accepted", "boinc"): 0,
        ("validate_seal", "denied", "fah"): 0,
        ("normalize", "accepted", "osquery"): 0,
        ("project", "projected", "fleet"): 0,
        ("receive", "unavailable", "snmp"): 0,
    }

    for idx in range(100):
        ns, stage, outcome, cap_cat, cap_state, opt_in = source_profiles[idx % len(source_profiles)]
        engine.ingest_event(
            {
                "tenant_id": f"synthetic-tenant-{idx + 1:03d}",
                "device_id": f"synthetic-device-{idx + 1:03d}",
                "source_namespace": ns,
                "stage": stage,
                "outcome": outcome,
                "capability_category": cap_cat,
                "capability_state": cap_state,
                "compute_opt_in": opt_in,
                "queue_name": "ingest_raw",
                "queue_state": "pending",
                "queue_depth": 0 if idx % 2 == 0 else 2,
                "latency_seconds": 0.04 if stage == "receive" else 0.35,
                "timestamp": 200.0,
            }
        )
        effective_outcome = "denied" if (cap_cat == "compute_opt_in" and not opt_in) else outcome
        expected_counts[(stage, effective_outcome, ns)] += 1

    for (stage, outcome, ns), expected_val in expected_counts.items():
        key = (
            "uad_ops_ingestion_outcomes_total",
            (("outcome", outcome), ("source_namespace", ns), ("stage", stage)),
        )
        assert engine.counters[key] == expected_val

    assert sum(expected_counts.values()) == 100
    for fam_name, cap in engine.family_caps.items():
        assert engine.family_series_count(fam_name) <= cap

    expo = engine.render_exposition(now_timestamp=200.0)
    assert m.verify_exposition(expo, registry) == []
    assert "tenant_id" not in expo
    assert "device_id" not in expo


def test_missingness_vs_zero_exposition_and_alerting_contract() -> None:
    registry = m.load_metrics_registry(REGISTRY_PATH)
    engine = m.OperationsMetricsEngine(
        registry,
        expected_series_override={
            "uad_ops_queue_depth": [
                {"queue_name": "dead_letter", "queue_state": "pending"},
                {"queue_name": "replay", "queue_state": "pending"},
                {"queue_name": "ingest_raw", "queue_state": "in_flight"},
            ]
        },
    )
    # dead_letter actively reports 0 (fresh at t=490)
    engine.record_queue_depth(queue_name="dead_letter", queue_state="pending", depth=0, timestamp=490.0)
    # ingest_raw reported at t=100, now stale at t=500 (TTL=120)
    engine.record_queue_depth(queue_name="ingest_raw", queue_state="in_flight", depth=5, timestamp=100.0)
    # replay was never reported (missing_never_seen)

    eval_report = engine.evaluate_series_states(now_timestamp=500.0)
    expo = engine.render_exposition(now_timestamp=500.0)
    assert m.verify_exposition(expo, registry) == []

    # Observed numerical zero IS emitted as 0 and has zero missingness alerts
    assert 'uad_ops_queue_depth{queue_name="dead_letter",queue_state="pending"} 0' in expo
    # Missing & stale series are NEVER coerced to numeric 0 in uad_ops_queue_depth
    assert 'uad_ops_queue_depth{queue_name="replay"' not in expo
    assert 'uad_ops_queue_depth{queue_name="ingest_raw"' not in expo

    alerts_by_queue = {
        a["labels"]["queue_name"]: a
        for a in eval_report["alerts"]
        if a.get("metric_family") == "uad_ops_queue_depth" and "labels" in a
    }
    assert "dead_letter" not in alerts_by_queue
    assert alerts_by_queue["replay"]["alert"] == "OperationsMetricSeriesMissingNeverSeen"
    assert alerts_by_queue["ingest_raw"]["alert"] == "OperationsMetricSeriesLostStale"


def test_fixture_suite_and_cli_execution_pass() -> None:
    summary = m.run_fixture_suite(FIXTURE_PATH, REGISTRY_PATH)
    assert summary["passed"] is True, summary["failures"]
    assert summary["scenario_count"] == 4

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
