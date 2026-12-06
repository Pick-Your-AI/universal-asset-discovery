"""Unit tests for low-cardinality operations metrics parser, validator, and engine
(UAD-E17-WP14-T01 #1291, ST01 #1314).
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
MOD_PATH = ROOT / "ops" / "observability" / "e17_wp14_low_cardinality_operations_metrics.py"
_SPEC = importlib.util.spec_from_file_location(
    "e17_wp14_low_cardinality_operations_metrics_unit_mod", MOD_PATH
)
assert _SPEC is not None and _SPEC.loader is not None
m = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = m
_SPEC.loader.exec_module(m)


def _fresh_registry() -> dict:
    return copy.deepcopy(m.load_metrics_registry())


def test_yaml_parser_supports_registry_and_json_fallback() -> None:
    doc = m.parse_yaml_text(
        """
# Header comment
name: "test-registry"
enabled: true
disabled: false
nothing: null
count: 42
ratio: 0.25
inline_list: [alpha, "beta", 3]
inline_map: {k1: "v1", k2: 2}
items:
  - id: one
    tags:
      - a
      - b
  - id: two
"""
    )
    assert doc["name"] == "test-registry"
    assert doc["enabled"] is True
    assert doc["disabled"] is False
    assert doc["nothing"] is None
    assert doc["count"] == 42
    assert doc["ratio"] == 0.25
    assert doc["inline_list"] == ["alpha", "beta", 3]
    assert doc["inline_map"] == {"k1": "v1", "k2": 2}
    assert doc["items"] == [{"id": "one", "tags": ["a", "b"]}, {"id": "two"}]

    json_doc = m.parse_yaml_text(json.dumps({"a": [1, True, None]}))
    assert json_doc == {"a": [1, True, None]}


@pytest.mark.parametrize(
    "bad_yaml",
    [
        "",
        "   # comment only\n",
        "key:\n\t- tabbed",
        "dup: 1\ndup: 2",
        "just_a_scalar_without_colon",
        "bad_flow: [1, 2",
    ],
)
def test_yaml_parser_rejects_malformed_inputs(bad_yaml: str) -> None:
    with pytest.raises(m.RegistryParseError):
        m.parse_yaml_text(bad_yaml)


def test_registry_contract_validation_rejects_broken_invariants() -> None:
    reg = _fresh_registry()
    assert m.validate_registry_contract(reg) == []

    bad_unit_export = _fresh_registry()
    bad_unit_export["three_collections_policy"]["export_unit_identifiers_to_metrics"] = True
    assert any("export_unit_identifiers_to_metrics" in e for e in m.validate_registry_contract(bad_unit_export))

    bad_opt_in = _fresh_registry()
    bad_opt_in["passive_discovery_policy"]["compute_opt_in_required"] = False
    assert any("compute_opt_in_required" in e for e in m.validate_registry_contract(bad_opt_in))

    bad_missing_coerce = _fresh_registry()
    bad_missing_coerce["metrics"][0]["missingness_policy"]["never_coerce_missing_to_zero"] = False
    assert any("never_coerce_missing_to_zero" in e for e in m.validate_registry_contract(bad_missing_coerce))

    bad_buckets = _fresh_registry()
    hist = next(x for x in bad_buckets["metrics"] if x["type"] == "histogram")
    hist["buckets"] = [1.0, 0.5]
    assert any("strictly increasing" in e for e in m.validate_registry_contract(bad_buckets))

    bad_cap = _fresh_registry()
    bad_cap["metrics"][0]["series_cap"] = 9999
    assert any("exceeds max_total_series" in e for e in m.validate_registry_contract(bad_cap))


@pytest.mark.parametrize(
    "forbidden_key",
    [
        "tenant_id",
        "device_id",
        "device_uuid",
        "serial",
        "serial_number",
        "user_id",
        "receipt_id",
        "source_record_id",
        "observation_id",
        "email",
        "ip_address",
        "hostname",
    ],
)
def test_engine_rejects_every_forbidden_identifier_key(forbidden_key: str) -> None:
    engine = m.OperationsMetricsEngine(_fresh_registry())
    labels = {
        "stage": "receive",
        "outcome": "accepted",
        "source_namespace": "boinc",
        forbidden_key: "synthetic-val",
    }
    with pytest.raises(m.MetricsContractError):
        engine.inc_counter("uad_ops_ingestion_outcomes_total", labels)
    assert engine.forbidden_label_rejections == 1
    assert engine.total_active_series() == 0


@pytest.mark.parametrize(
    "bad_value",
    [
        "5f3a9c18-d742-4e60-b1a9-8c25e7f04d3b",
        "synthetic.user@example.invalid",
        "192.0.2.10",
        "a" * 32,
        "token=placeholder-nonprod",
        "unapproved_namespace_value",
        "x" * 65,
    ],
)
def test_engine_rejects_identifying_or_unbounded_values(bad_value: str) -> None:
    engine = m.OperationsMetricsEngine(_fresh_registry())
    with pytest.raises(m.MetricsContractError):
        engine.record_ingestion_outcome(
            stage="receive",
            outcome="accepted",
            source_namespace=bad_value,
        )


def test_boundary_values_and_histogram_buckets() -> None:
    engine = m.OperationsMetricsEngine(_fresh_registry(), expected_series_override={})
    # Exact bucket boundaries (0.05 and 600.0) and above-max (+Inf only)
    assert engine.record_stage_latency(stage="receive", source_namespace="boinc", latency_seconds=0.05, timestamp=10.0)
    assert engine.record_stage_latency(stage="receive", source_namespace="boinc", latency_seconds=600.0, timestamp=10.0)
    assert engine.record_stage_latency(stage="receive", source_namespace="boinc", latency_seconds=900.0, timestamp=10.0)

    key = ("uad_ops_stage_latency_seconds", (("source_namespace", "boinc"), ("stage", "receive")))
    hist = engine.histograms[key]
    assert hist["count"] == 3
    assert hist["sum"] == pytest.approx(1500.05)
    # 0.05 <= 0.05 -> bucket 0 count == 1; 600.0 <= 600.0 -> last finite bucket == 2; +Inf == 3
    assert hist["bucket_counts"][0] == 1
    assert hist["bucket_counts"][-2] == 2
    assert hist["bucket_counts"][-1] == 3

    # Invalid numeric inputs rejected
    with pytest.raises(m.MetricsContractError):
        engine.record_stage_latency(stage="receive", source_namespace="boinc", latency_seconds=-0.01)
    with pytest.raises(m.MetricsContractError):
        engine.record_stage_latency(stage="receive", source_namespace="boinc", latency_seconds=float("nan"))
    with pytest.raises(m.MetricsContractError):
        engine.record_queue_depth(queue_name="ingest_raw", queue_state="pending", depth=-1)
    with pytest.raises(m.MetricsContractError):
        engine.record_queue_depth(queue_name="ingest_raw", queue_state="pending", depth=True)


def test_per_family_series_cap_and_existing_series_updates() -> None:
    engine = m.OperationsMetricsEngine(
        _fresh_registry(),
        family_caps_override={"uad_ops_queue_depth": 2},
        expected_series_override={},
    )
    assert engine.record_queue_depth(queue_name="ingest_raw", queue_state="pending", depth=3, timestamp=1.0) is True
    assert engine.record_queue_depth(queue_name="dead_letter", queue_state="pending", depth=0, timestamp=1.0) is True
    # Existing series update still succeeds even at cap
    assert engine.record_queue_depth(queue_name="ingest_raw", queue_state="pending", depth=5, timestamp=2.0) is True
    # 3rd distinct series is refused and counted in overflow
    assert engine.record_queue_depth(queue_name="replay", queue_state="pending", depth=2, timestamp=2.0) is False
    assert engine.family_series_count("uad_ops_queue_depth") == 2
    assert engine.family_overflow["uad_ops_queue_depth"] == 1


def test_missingness_ttl_boundary_and_zero_distinction() -> None:
    engine = m.OperationsMetricsEngine(
        _fresh_registry(),
        expected_series_override={
            "uad_ops_queue_depth": [
                {"queue_name": "dead_letter", "queue_state": "pending"},
                {"queue_name": "replay", "queue_state": "pending"},
            ]
        },
    )
    # queue_depth TTL is 120s. Record dead_letter=0 at t=100.
    engine.record_queue_depth(queue_name="dead_letter", queue_state="pending", depth=0, timestamp=100.0)

    # At t=220 (age == 120.0, not > 120.0): dead_letter is observed_zero, replay is missing_never_seen
    eval_at_ttl = engine.evaluate_series_states(now_timestamp=220.0)
    by_q = {
        s["labels"]["queue_name"]: s
        for s in eval_at_ttl["series"]
        if s["metric_family"] == "uad_ops_queue_depth"
    }
    assert by_q["dead_letter"]["missingness_state"] == "observed_zero"
    assert by_q["dead_letter"]["is_numerical_zero"] is True
    assert by_q["dead_letter"]["is_missing"] is False
    assert by_q["replay"]["missingness_state"] == "missing_never_seen"
    assert by_q["replay"]["is_missing"] is True
    q_alerts_ttl = [
        a["alert"]
        for a in eval_at_ttl["alerts"]
        if a.get("metric_family") == "uad_ops_queue_depth"
    ]
    assert q_alerts_ttl == ["OperationsMetricSeriesMissingNeverSeen"]

    # At t=221 (age == 121 > 120): dead_letter transitions to lost_stale
    eval_past_ttl = engine.evaluate_series_states(now_timestamp=221.0)
    by_q_late = {
        s["labels"]["queue_name"]: s
        for s in eval_past_ttl["series"]
        if s["metric_family"] == "uad_ops_queue_depth"
    }
    assert by_q_late["dead_letter"]["missingness_state"] == "lost_stale"
    assert by_q_late["dead_letter"]["is_missing"] is True
    expo_late = engine.render_exposition(now_timestamp=221.0, include_presence_metric=False)
    assert 'queue_name="dead_letter"' not in expo_late


def test_verify_exposition_catches_allowlist_and_cap_violations() -> None:
    reg = _fresh_registry()
    bad_expo = "\n".join(
        [
            'uad_ops_queue_depth{queue_name="ingest_raw",queue_state="pending",tenant_id="synthetic-t1"} 1',
            'uad_ops_queue_depth{queue_name="unknown_q",queue_state="pending"} 1',
            'uad_unknown_metric{foo="bar"} 1',
        ]
    )
    violations = m.verify_exposition(bad_expo, reg)
    assert any("forbidden identifier label 'tenant_id'" in v for v in violations)
    assert any("not in allowlist" in v for v in violations)
    assert any("unapproved metric family 'uad_unknown_metric'" in v for v in violations)
