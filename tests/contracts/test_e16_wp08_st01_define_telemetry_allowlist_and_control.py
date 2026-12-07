"""Offline contract tests for UAD-E16-WP08-T01-ST01 (#1229).

Exercises the telemetry counter allowlist, bucket definitions, aggregation
intervals, absence representations, and enabling controls in
``docs/security/telemetry.md`` and ``tests/fixtures/security/telemetry.json``
against the parent T01 module
(``docs/security/test_e16_wp08_constrain_usage_telemetry_to_privacy_safe_operat.py``).

Python 3.12+ stdlib + pytest only, 100% offline, synthetic data only.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

PARENT_T01_PATH = (
    ROOT / "docs" / "security" / "test_e16_wp08_constrain_usage_telemetry_to_privacy_safe_operat.py"
)
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "telemetry.json"
DOC_PATH = ROOT / "docs" / "security" / "telemetry.md"

EXPECTED_COUNTERS = (
    "uad_telemetry_collector_runs_total",
    "uad_telemetry_ingest_batches_total",
    "uad_telemetry_match_outcomes_total",
    "uad_telemetry_stage_latency_bucket",
    "uad_telemetry_export_suppressed_total",
)
EXPECTED_LATENCY_BUCKETS = [
    "le_0.1s",
    "le_0.5s",
    "le_1s",
    "le_5s",
    "le_30s",
    "le_120s",
    "gt_120s",
]
EXPECTED_CONTROL_STATES = ["disabled", "missing", "sampled", "enabled"]
EXPECTED_INTERVALS = [300, 3600]


def _load_parent_t01() -> Any:
    module_name = "uad_e16_wp08_t01_parent_telemetry"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, PARENT_T01_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT_T01 = _load_parent_t01()
FIXTURE: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
DOC_TEXT: str = DOC_PATH.read_text(encoding="utf-8")
SENTINELS: tuple[str, ...] = tuple(s["value"] for s in FIXTURE["pii_sentinels"])
COUNTERS_BY_NAME: dict[str, dict[str, Any]] = {c["name"]: c for c in FIXTURE["counters"]}


def _valid_batch() -> list[dict[str, Any]]:
    return [
        {
            "counter": "uad_telemetry_collector_runs_total",
            "cohort_size": 25,
            "value": 25,
            "labels": {
                "component": "collector",
                "platform_family": "linux",
                "outcome": "success",
                "window_interval": "300s",
                "cohort_size_bucket": "10-49",
            },
        },
        {
            "counter": "uad_telemetry_collector_runs_total",
            "cohort_size": 30,
            "value": 30,
            "labels": {
                "component": "collector",
                "platform_family": "macos",
                "outcome": "success",
                "window_interval": "300s",
                "cohort_size_bucket": "10-49",
            },
        },
        {
            "counter": "uad_telemetry_ingest_batches_total",
            "cohort_size": 60,
            "value": 60,
            "labels": {
                "component": "ingest",
                "outcome": "success",
                "window_interval": "300s",
                "cohort_size_bucket": "50-249",
            },
        },
        {
            "counter": "uad_telemetry_match_outcomes_total",
            "cohort_size": 300,
            "value": 300,
            "labels": {
                "component": "matcher",
                "outcome": "success",
                "window_interval": "3600s",
                "cohort_size_bucket": "250+",
            },
        },
    ]


def _parse_enabling_controls_table(doc_text: str) -> dict[str, dict[str, str]]:
    marker = "### Enabling controls (`disabled`, `missing`, `sampled`, `enabled`)"
    section = doc_text.split(marker, 1)[1].split("## 3.", 1)[0]
    rows: list[list[str]] = []
    for line in section.strip().splitlines():
        stripped = line.strip()
        if not stripped.startswith("|"):
            continue
        cells = [cell.strip().strip("`") for cell in stripped.strip("|").split("|")]
        if not cells or cells[0].startswith("-"):
            continue
        rows.append(cells)
    parsed: dict[str, dict[str, str]] = {}
    for row in rows[1:]:
        assert len(row) == 4, row
        state, behavior, emission, inventory = row
        parsed[state] = {
            "effective_behavior": behavior,
            "sink_emission": emission,
            "authorized_inventory_collection": inventory,
        }
    return parsed


def test_layout_synthetic_markers_and_no_package_inits() -> None:
    assert PARENT_T01_PATH.is_file()
    assert FIXTURE_PATH.is_file()
    assert DOC_PATH.is_file()

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), directory

    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert "UAD-E16-WP08-T01" in FIXTURE["issue_refs"]
    assert "UAD-E16-WP08-T01-ST01" in FIXTURE["issue_refs"]
    assert "#1229" in DOC_TEXT
    assert "UAD-E16-WP08-T01-ST01" in DOC_TEXT

    control_ids = [c["case_id"] for c in FIXTURE["control_cases"]]
    payload_ids = [c["case_id"] for c in FIXTURE["label_and_payload_cases"]]
    assert len(set(control_ids)) == len(control_ids)
    assert len(set(payload_ids)) == len(payload_ids)


def test_counter_allowlist_intervals_buckets_and_doc_sync() -> None:
    controls = FIXTURE["telemetry_controls"]
    assert controls["default_state"] == "disabled"
    assert controls["supported_states"] == EXPECTED_CONTROL_STATES
    assert controls["aggregation_intervals_seconds"] == EXPECTED_INTERVALS
    assert 0 < controls["sample_rate"] <= 1.0

    assert list(COUNTERS_BY_NAME.keys()) == list(EXPECTED_COUNTERS)

    doc_rows = PARENT_T01._parse_markdown_table(DOC_TEXT, "counter-allowlist")
    doc_counters: dict[str, dict[str, Any]] = {}
    for row in doc_rows:
        assert len(row) == 7, row
        name, purpose, default_state, absence, interval_s, buckets_s, labels_s = row
        buckets = [] if buckets_s == "none" else [b.strip().strip("`") for b in buckets_s.split(",")]
        labels = [lbl.strip().strip("`") for lbl in labels_s.split(",")]
        doc_counters[name] = {
            "name": name,
            "purpose": purpose,
            "default_state": default_state,
            "absence_representation": absence,
            "aggregation_interval_seconds": int(interval_s),
            "buckets": buckets,
            "allowed_labels": labels,
        }

    assert doc_counters == COUNTERS_BY_NAME

    doc_vocab_rows = PARENT_T01._parse_markdown_table(DOC_TEXT, "label-vocabulary")
    doc_vocab = {
        key: [v.strip().strip("`") for v in values_s.split(",")]
        for key, values_s in doc_vocab_rows
    }
    assert doc_vocab == FIXTURE["label_vocabulary"]
    assert doc_vocab["latency_bucket"] == EXPECTED_LATENCY_BUCKETS
    assert doc_vocab["window_interval"] == [f"{sec}s" for sec in EXPECTED_INTERVALS]

    enabling_table = _parse_enabling_controls_table(DOC_TEXT)
    assert list(enabling_table.keys()) == EXPECTED_CONTROL_STATES
    for state in EXPECTED_CONTROL_STATES:
        assert enabling_table[state]["authorized_inventory_collection"] == "Unaffected (allowed)"


@pytest.mark.parametrize("counter_spec", FIXTURE["counters"], ids=list(COUNTERS_BY_NAME.keys()))
def test_each_counter_documents_purpose_default_absence_buckets_and_intervals(
    counter_spec: dict[str, Any],
) -> None:
    name = counter_spec["name"]
    assert isinstance(counter_spec["purpose"], str) and len(counter_spec["purpose"]) >= 12
    assert counter_spec["default_state"] == "disabled"
    assert counter_spec["aggregation_interval_seconds"] in EXPECTED_INTERVALS
    assert f"{counter_spec['aggregation_interval_seconds']}s" in FIXTURE["label_vocabulary"]["window_interval"]

    for label_key in counter_spec["allowed_labels"]:
        assert label_key in FIXTURE["label_vocabulary"], (name, label_key)
        assert label_key not in set(FIXTURE["forbidden_label_keys"]), (name, label_key)
    assert "window_interval" in counter_spec["allowed_labels"]

    if name == "uad_telemetry_stage_latency_bucket":
        assert counter_spec["buckets"] == EXPECTED_LATENCY_BUCKETS
        assert "latency_bucket" in counter_spec["allowed_labels"]
        assert (
            counter_spec["absence_representation"]
            == "omitted_when_disabled_zero_bucket_counts_when_enabled"
        )
    else:
        assert counter_spec["buckets"] == []
        assert "latency_bucket" not in counter_spec["allowed_labels"]
        assert (
            counter_spec["absence_representation"]
            == "omitted_when_disabled_zero_when_enabled_no_events"
        )

    exporter = PARENT_T01.PrivacySafeTelemetryExporter(FIXTURE, control_state="disabled")
    assert exporter.absence_state(name) == counter_spec["absence_representation"]


@pytest.mark.parametrize(
    "case",
    FIXTURE["control_cases"],
    ids=[c["case_id"] for c in FIXTURE["control_cases"]],
)
def test_enabling_controls_deterministic_and_inventory_unaffected(case: dict[str, Any]) -> None:
    snapshot = copy.deepcopy(case)
    batch = _valid_batch()

    exp_a = PARENT_T01.PrivacySafeTelemetryExporter(
        FIXTURE,
        control_state=case["control_state"],
        sentinels=SENTINELS,
    )
    exp_b = PARENT_T01.PrivacySafeTelemetryExporter(
        FIXTURE,
        control_state=case["control_state"],
        sentinels=SENTINELS,
    )

    assert exp_a.effective_state == case["expected_effective_state"], case["case_id"]
    assert exp_b.effective_state == case["expected_effective_state"], case["case_id"]

    results_a = [exp_a.record(ev) for ev in batch]
    results_b = [exp_b.record(ev) for ev in batch]
    assert results_a == results_b, f"non-deterministic outcome for {case['case_id']}"
    assert exp_a.sink.serialized_dump() == exp_b.sink.serialized_dump()
    assert len(exp_a.sink.emitted) == case["expected_emitted_count"], case["case_id"]

    if case["expected_effective_state"] == "disabled":
        assert all(decision == "omitted" for decision, _ in results_a)
        assert exp_a.sink.emitted == []
    elif case["expected_effective_state"] == "sampled":
        assert results_a == [
            ("accepted", "ok"),
            ("sampled_out", "deterministic_sample_skip"),
            ("accepted", "ok"),
            ("sampled_out", "deterministic_sample_skip"),
        ]
    elif case["expected_effective_state"] == "enabled":
        assert all(result == ("accepted", "ok") for result in results_a)
        expected_intervals = [
            COUNTERS_BY_NAME[ev["counter"]]["aggregation_interval_seconds"] for ev in batch
        ]
        observed_intervals = [item["aggregation_interval_seconds"] for item in exp_a.sink.emitted]
        assert observed_intervals == expected_intervals

    if "expected_absence_representation" in case:
        assert (
            exp_a.absence_state("uad_telemetry_collector_runs_total")
            == case["expected_absence_representation"]
        )

    inventory_accepted = PARENT_T01.collect_authorized_inventory(
        consent_active=True,
        telemetry_state=str(case["control_state"]),
        device_uuid="dddddddd-dddd-4ddd-8ddd-dddddddddddd",
        tenant_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        observed_items=7,
    )
    assert (inventory_accepted["decision"] == "accepted") is case[
        "expected_inventory_collection_allowed"
    ]
    assert inventory_accepted["collection"] == "user_data"

    inventory_denied = PARENT_T01.collect_authorized_inventory(
        consent_active=False,
        telemetry_state=str(case["control_state"]),
        device_uuid="dddddddd-dddd-4ddd-8ddd-dddddddddddd",
        tenant_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        observed_items=7,
    )
    assert (inventory_denied["decision"], inventory_denied["reason"]) == (
        "denied",
        "consent_absent",
    )

    dump = exp_a.sink.serialized_dump()
    assert "dddddddd-dddd-4ddd-8ddd-dddddddddddd" not in dump
    assert "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa" not in dump
    assert case == snapshot


def test_default_exporter_without_control_state_argument_fails_closed() -> None:
    exporter = PARENT_T01.PrivacySafeTelemetryExporter(FIXTURE, sentinels=SENTINELS)
    assert exporter.effective_state == "disabled"
    for event in _valid_batch():
        decision, reason = exporter.record(event)
        assert decision == "omitted"
        assert reason == "disabled"
    assert exporter.sink.emitted == []


@pytest.mark.parametrize(
    "bad_state",
    ["", "enabled_all", "debug", "opt_out_bypass", "synthetic_invalid_state"],
)
def test_unrecognized_control_states_fail_closed_to_disabled(bad_state: str) -> None:
    exporter = PARENT_T01.PrivacySafeTelemetryExporter(
        FIXTURE,
        control_state=bad_state,
        sentinels=SENTINELS,
    )
    assert exporter.effective_state == "disabled"
    decision, _ = exporter.record(_valid_batch()[0])
    assert decision == "omitted"
    assert exporter.sink.emitted == []


@pytest.mark.parametrize("bucket", EXPECTED_LATENCY_BUCKETS)
def test_all_documented_latency_buckets_accepted_when_enabled(bucket: str) -> None:
    exporter = PARENT_T01.PrivacySafeTelemetryExporter(
        FIXTURE,
        control_state="enabled",
        sentinels=SENTINELS,
    )
    decision, reason = exporter.record(
        {
            "counter": "uad_telemetry_stage_latency_bucket",
            "cohort_size": 15,
            "value": 4,
            "labels": {
                "component": "ingest",
                "latency_bucket": bucket,
                "window_interval": "300s",
                "cohort_size_bucket": "10-49",
            },
        }
    )
    assert (decision, reason) == ("accepted", "ok")
    assert len(exporter.sink.emitted) == 1
    assert exporter.sink.emitted[0]["labels"]["latency_bucket"] == bucket
    assert exporter.sink.emitted[0]["aggregation_interval_seconds"] == 300


def test_all_allowlisted_counters_accepted_when_enabled_and_emitted_fields_minimal() -> None:
    exporter = PARENT_T01.PrivacySafeTelemetryExporter(
        FIXTURE,
        control_state="enabled",
        sentinels=SENTINELS,
    )
    events = [
        {
            "counter": "uad_telemetry_collector_runs_total",
            "cohort_size": 12,
            "value": 12,
            "labels": {
                "component": "collector",
                "platform_family": "linux",
                "outcome": "success",
                "window_interval": "300s",
                "cohort_size_bucket": "10-49",
            },
        },
        {
            "counter": "uad_telemetry_ingest_batches_total",
            "cohort_size": 50,
            "value": 50,
            "labels": {
                "component": "ingest",
                "outcome": "partial",
                "window_interval": "300s",
                "cohort_size_bucket": "50-249",
            },
        },
        {
            "counter": "uad_telemetry_match_outcomes_total",
            "cohort_size": 250,
            "value": 250,
            "labels": {
                "component": "matcher",
                "outcome": "unknown",
                "window_interval": "3600s",
                "cohort_size_bucket": "250+",
            },
        },
        {
            "counter": "uad_telemetry_stage_latency_bucket",
            "cohort_size": 12,
            "value": 12,
            "labels": {
                "component": "ingest",
                "latency_bucket": "gt_120s",
                "window_interval": "300s",
                "cohort_size_bucket": "10-49",
            },
        },
        {
            "counter": "uad_telemetry_export_suppressed_total",
            "cohort_size": 12,
            "value": 2,
            "labels": {
                "component": "exporter",
                "outcome": "rejected",
                "window_interval": "3600s",
            },
        },
    ]
    for event in events:
        decision, reason = exporter.record(event)
        assert (decision, reason) == ("accepted", "ok"), event["counter"]

    assert [item["counter"] for item in exporter.sink.emitted] == list(EXPECTED_COUNTERS)
    for item in exporter.sink.emitted:
        assert set(item.keys()) == {
            "counter",
            "labels",
            "value",
            "aggregation_interval_seconds",
        }
        spec = COUNTERS_BY_NAME[item["counter"]]
        assert item["aggregation_interval_seconds"] == spec["aggregation_interval_seconds"]
        assert set(item["labels"].keys()) == set(spec["allowed_labels"])


@pytest.mark.parametrize(
    "case",
    FIXTURE["label_and_payload_cases"],
    ids=[c["case_id"] for c in FIXTURE["label_and_payload_cases"]],
)
def test_all_label_and_payload_fixture_cases_against_parent_exporter(
    case: dict[str, Any],
) -> None:
    snapshot = copy.deepcopy(case)
    exporter = PARENT_T01.PrivacySafeTelemetryExporter(
        FIXTURE,
        control_state="enabled",
        sentinels=SENTINELS,
    )
    candidate: dict[str, Any] = {
        "counter": case["counter"],
        "cohort_size": case["cohort_size"],
        "value": case["value"],
        "labels": case["labels"],
    }
    if "extra_payload" in case:
        candidate.update(case["extra_payload"])

    decision, reason = exporter.record(candidate)
    assert decision == case["expected"]["decision"], case["case_id"]
    assert reason == case["expected"]["reason"], case["case_id"]

    if decision == "accepted":
        assert len(exporter.sink.emitted) == 1
        assert exporter.sink.emitted[0]["aggregation_interval_seconds"] == (
            COUNTERS_BY_NAME[case["counter"]]["aggregation_interval_seconds"]
        )
    else:
        assert exporter.sink.emitted == []
    assert case == snapshot


@pytest.mark.parametrize("forbidden_key", FIXTURE["forbidden_label_keys"])
def test_every_forbidden_identifying_label_key_rejected_fail_closed(
    forbidden_key: str,
) -> None:
    exporter = PARENT_T01.PrivacySafeTelemetryExporter(
        FIXTURE,
        control_state="enabled",
        sentinels=SENTINELS,
    )
    decision, reason = exporter.record(
        {
            "counter": "uad_telemetry_collector_runs_total",
            "cohort_size": 25,
            "value": 1,
            "labels": {
                "component": "collector",
                "platform_family": "linux",
                "outcome": "success",
                "window_interval": "300s",
                "cohort_size_bucket": "10-49",
                forbidden_key: "synthetic-example-forbidden-value",
            },
        }
    )
    assert (decision, reason) == ("rejected", "forbidden_identifying_label"), forbidden_key
    assert exporter.sink.emitted == []
