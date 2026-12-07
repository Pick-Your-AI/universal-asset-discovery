"""Offline contract tests for UAD-E12-WP19-T01-ST01 (#939).

Exercises every synthetic scenario, lag histogram boundary, scrubbing case,
cardinality flood case, and negative control at
``tests/fixtures/uad/e12/observability/metrics/`` against the parent T01 module
(``services/ingest/observability/metrics/ingest_metrics.py``). Python 3.12+
stdlib only, 100% offline, synthetic data only.
"""
from __future__ import annotations

import importlib.util
import itertools
import json
import math
from pathlib import Path
import re
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e12" / "observability" / "metrics"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
METRICS_MODULE_PATH = ROOT / "services" / "ingest" / "observability" / "metrics" / "ingest_metrics.py"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e12-19-observability-metrics.md"


def _load_metrics_module():
    """Load ingest_metrics via spec_from_file_location with sys.modules registered first."""
    module_name = "e12_wp19_st01_ingest_metrics"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, METRICS_MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


im = _load_metrics_module()

CASES_DATA = json.loads(CASES_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))

SCENARIOS = CASES_DATA["scenarios"]
LAG_CASES = CASES_DATA["lag_histogram_cases"]
SCRUB_CASES = CASES_DATA["scrub_cases"]
FLOOD_CASE = CASES_DATA["cardinality_flood_case"]
CONTROLS = CONTROLS_DATA["controls"]


def test_fixture_layout_synthetic_labeling_and_contract_parity() -> None:
    assert FIXTURE_DIR.is_dir()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert README_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    for data in (CASES_DATA, CONTROLS_DATA):
        assert data["issue"] == 939
        assert data["work_item"] == "UAD-E12-WP19-T01-ST01"
        assert data["parent_work_item"] == "UAD-E12-WP19-T01"
        assert data["parent_issue"] == 911
        assert data["synthetic"] is True
        assert data["synthetic_only"] is True
        assert data["contains_real_pii_or_serials"] is False

    bounds = CASES_DATA["bounds"]
    assert tuple(bounds["stages"]) == im.STAGES
    assert tuple(bounds["outcomes"]) == im.OUTCOMES
    assert tuple(bounds["source_namespaces"]) == im.NAMESPACES
    assert tuple(bounds["error_classes"]) == im.ERROR_CLASSES
    assert tuple(bounds["forbidden_label_keys"]) == im.FORBIDDEN_LABEL_KEYS
    expected_buckets = [float("inf") if b == "inf" else b for b in bounds["lag_buckets_seconds"]]
    assert tuple(expected_buckets) == im.LAG_BUCKETS
    assert bounds["max_series"] == im.MAX_SERIES
    assert bounds["max_message_length"] == im.MAX_MESSAGE_LENGTH

    doc = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    assert str(im.MAX_SERIES) in doc
    assert str(im.MAX_MESSAGE_LENGTH) in doc
    for stage in im.STAGES:
        assert stage in doc

    assert all(s.get("synthetic") is True for s in SCENARIOS)
    assert all(c.get("synthetic") is True for c in LAG_CASES)
    assert all(c.get("synthetic") is True for c in SCRUB_CASES)
    assert all(c.get("synthetic") is True for c in CONTROLS)
    assert len({s["name"] for s in SCENARIOS}) == len(SCENARIOS)
    assert len({c["control_id"] for c in CONTROLS}) == len(CONTROLS)


def test_run_fixture_executes_all_st01_scenarios_cleanly() -> None:
    assert im.run_fixture(CASES_PATH) == []


@pytest.mark.parametrize("scenario", SCENARIOS, ids=[s["name"] for s in SCENARIOS])
def test_observability_scenario_counters_rates_and_traces(scenario: dict) -> None:
    metrics = im.IngestMetrics(scenario["trace_key"].encode("utf-8"))
    exporter = im.InProcessExporter(metrics)

    for event in scenario["events"]:
        if event.get("expect_error"):
            with pytest.raises(im.MetricsError):
                metrics.record(event)
        else:
            metrics.record(event)

    expect = scenario["expect"]
    if "rates" in expect:
        assert metrics.rates() == expect["rates"]

    for check in expect.get("counts", []):
        labels = {k: v for k, v in check.items() if k not in ("metric", "value")}
        metric_name = check.get("metric", "uad_ingest_events_total")
        assert metrics.count(metric_name, **labels) == check["value"]

    for receipt_id, expected_stages in expect.get("trace_stages", {}).items():
        spans = metrics.trace_for(receipt_id)
        assert [s["stage"] for s in spans] == expected_stages

    for receipt_id, expected_errors in expect.get("trace_errors", {}).items():
        got_errors = [s["error"] for s in metrics.trace_for(receipt_id) if "error" in s]
        assert got_errors == expected_errors

    snapshot = exporter.snapshot()
    assert exporter.validate(snapshot) == []
    total_series = len(snapshot["counters"]) + len(snapshot["histograms"])
    if "max_series" in expect:
        assert total_series <= expect["max_series"]
    assert total_series <= im.MAX_SERIES

    serialized = json.dumps(snapshot)
    for receipt_id in expect.get("receipt_ids_never_exported", []):
        assert receipt_id not in serialized


@pytest.mark.parametrize("case", LAG_CASES, ids=[c["case_id"] for c in LAG_CASES])
def test_stage_lag_histogram_buckets_and_duration_clamping(case: dict) -> None:
    metrics = im.IngestMetrics(b"fake-synthetic-lag-key")
    metrics.record(
        {
            "receipt_id": f"uad-receipt-v1/{case['case_id']}",
            "stage": case["stage"],
            "outcome": "received",
            "source_namespace": "boinc",
            "received_at": case["received_at"],
            "started_at": case["started_at"],
            "finished_at": case["finished_at"],
        }
    )

    exporter = im.InProcessExporter(metrics)
    snapshot = exporter.snapshot()
    assert exporter.validate(snapshot) == []
    assert len(snapshot["histograms"]) == 1

    hist = snapshot["histograms"][0]
    assert hist["name"] == "uad_ingest_stage_lag_seconds"
    assert hist["labels"] == {"stage": case["stage"]}
    buckets = hist["buckets"]
    assert len(buckets) == len(im.LAG_BUCKETS)

    expected_counts = [0] * len(im.LAG_BUCKETS)
    expected_counts[case["expected_bucket_index"]] = 1
    assert [count for _, count in buckets] == expected_counts
    assert buckets[case["expected_bucket_index"]][0] == case["expected_bucket_label"]

    spans = metrics.trace_for(f"uad-receipt-v1/{case['case_id']}")
    assert len(spans) == 1
    assert math.isclose(spans[0]["duration_seconds"], case["expected_duration_seconds"], rel_tol=0.0, abs_tol=1e-9)


@pytest.mark.parametrize("case", SCRUB_CASES, ids=[c["case_id"] for c in SCRUB_CASES])
def test_error_scrubbing_and_truncation_cases(case: dict) -> None:
    if "raw_error" in case:
        scrubbed = im.scrub(case["raw_error"])
        assert scrubbed == case["expected_scrubbed"]
    else:
        raw = case["raw_error_prefix"] + (case["repeat_char"] * case["repeat_count"])
        scrubbed = im.scrub(raw)
        assert len(scrubbed) <= case["expected_max_length"] == im.MAX_MESSAGE_LENGTH
        assert scrubbed.startswith(case["expected_prefix"])
        assert scrubbed.endswith(case["expected_suffix"])

    for forbidden in case["forbidden_substrings"]:
        assert forbidden not in scrubbed


def test_cardinality_flood_folds_into_closed_sets() -> None:
    metrics = im.IngestMetrics(b"fake-synthetic-flood-key")
    for idx in range(FLOOD_CASE["event_count"]):
        metrics.record(
            {
                "receipt_id": f"uad-receipt-v1/synthetic-flood-{idx}",
                "stage": FLOOD_CASE["stage"],
                "outcome": FLOOD_CASE["outcome"],
                "source_namespace": f"synthetic-ns-{idx}",
                "received_at": "2026-06-02T12:00:00+00:00",
                "started_at": "2026-06-02T12:00:00+00:00",
                "finished_at": "2026-06-02T12:00:01+00:00",
                "error_class": f"synthetic-err-{idx}",
                "error": f"unit 5f3a9c18-d742-4e60-b1a9-{idx:012d} failed token=fake-flood-{idx}",
            }
        )

    exporter = im.InProcessExporter(metrics)
    snapshot = exporter.snapshot()
    assert len(snapshot["counters"]) + len(snapshot["histograms"]) <= FLOOD_CASE["max_exported_series"]
    assert snapshot["series_overflow"] == 0
    assert exporter.validate(snapshot) == []
    assert metrics.count(stage=FLOOD_CASE["stage"], outcome=FLOOD_CASE["outcome"], source_namespace=FLOOD_CASE["expected_namespace"]) == FLOOD_CASE["event_count"]
    assert metrics.count("uad_ingest_errors_total", stage=FLOOD_CASE["stage"], error_class=FLOOD_CASE["expected_error_class"]) == FLOOD_CASE["event_count"]


@pytest.mark.parametrize("control", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_observability_negative_controls(control: dict) -> None:
    operation = control["operation"]
    expected = control["expected"]

    if operation == "forbidden_label_keys":
        metrics = im.IngestMetrics(b"fake-synthetic-nc-key")
        for key in control["keys"]:
            with pytest.raises(im.MetricsError) as exc_info:
                metrics._labels(**{key: "synthetic-value"})
            assert expected["message_contains"] in str(exc_info.value)

    elif operation == "unknown_stage_or_outcome":
        metrics = im.IngestMetrics(b"fake-synthetic-nc-key")
        for bad_stage in control["bad_stages"]:
            with pytest.raises(im.MetricsError) as exc_info:
                metrics.record(
                    {
                        "receipt_id": "uad-receipt-v1/synthetic-bad-stage",
                        "stage": bad_stage,
                        "outcome": "received",
                        "source_namespace": "boinc",
                        "received_at": "2026-06-02T12:00:00+00:00",
                        "started_at": "2026-06-02T12:00:00+00:00",
                        "finished_at": "2026-06-02T12:00:00+00:00",
                    }
                )
            assert expected["message_contains"] in str(exc_info.value)

        for bad_outcome in control["bad_outcomes"]:
            with pytest.raises(im.MetricsError) as exc_info:
                metrics.record(
                    {
                        "receipt_id": "uad-receipt-v1/synthetic-bad-outcome",
                        "stage": "receive",
                        "outcome": bad_outcome,
                        "source_namespace": "boinc",
                        "received_at": "2026-06-02T12:00:00+00:00",
                        "started_at": "2026-06-02T12:00:00+00:00",
                        "finished_at": "2026-06-02T12:00:00+00:00",
                    }
                )
            assert expected["message_contains"] in str(exc_info.value)

    elif operation == "series_cap_overflow":
        metrics = im.IngestMetrics(control["trace_key"].encode("utf-8"))
        for stage, outcome, ns in itertools.product(im.STAGES, im.OUTCOMES, im.NAMESPACES):
            metrics.record(
                {
                    "receipt_id": "uad-receipt-v1/synthetic-cap-check",
                    "stage": stage,
                    "outcome": outcome,
                    "source_namespace": ns,
                    "received_at": "2026-06-02T12:00:00+00:00",
                    "started_at": "2026-06-02T12:00:00+00:00",
                    "finished_at": "2026-06-02T12:00:01+00:00",
                }
            )
        exporter = im.InProcessExporter(metrics)
        snapshot = exporter.snapshot()
        assert len(snapshot["counters"]) + len(snapshot["histograms"]) == expected["max_series"]
        assert snapshot["series_overflow"] >= expected["min_series_overflow"]
        assert exporter.validate(snapshot) == expected["exporter_problems"]

        first_counter_labels = snapshot["counters"][0]["labels"]
        before_val = snapshot["counters"][0]["value"]
        metrics.record(
            {
                "receipt_id": "uad-receipt-v1/synthetic-cap-existing",
                "stage": first_counter_labels["stage"],
                "outcome": first_counter_labels["outcome"],
                "source_namespace": first_counter_labels["source_namespace"],
                "received_at": "2026-06-02T12:00:00+00:00",
                "started_at": "2026-06-02T12:00:00+00:00",
                "finished_at": "2026-06-02T12:00:01+00:00",
            }
        )
        assert metrics.count(**first_counter_labels) == before_val + 1

    elif operation == "unscrubbed_span_patterns":
        for payload in control["payloads"]:
            metrics = im.IngestMetrics(b"fake-synthetic-nc-key")
            metrics.record(
                {
                    "receipt_id": "uad-receipt-v1/synthetic-unscrubbed",
                    "stage": "receive",
                    "outcome": "received",
                    "source_namespace": "boinc",
                    "received_at": "2026-06-02T12:00:00+00:00",
                    "started_at": "2026-06-02T12:00:00+00:00",
                    "finished_at": "2026-06-02T12:00:00+00:00",
                }
            )
            next(iter(metrics.traces.values()))[0]["error"] = payload
            problems = im.InProcessExporter(metrics).validate()
            assert problems
            assert any(expected["problem_substring"] in p for p in problems), payload

    elif operation == "disallowed_span_attribute":
        metrics = im.IngestMetrics(b"fake-synthetic-nc-key")
        metrics.record(
            {
                "receipt_id": "uad-receipt-v1/synthetic-extra-attr",
                "stage": "receive",
                "outcome": "received",
                "source_namespace": "boinc",
                "received_at": "2026-06-02T12:00:00+00:00",
                "started_at": "2026-06-02T12:00:00+00:00",
                "finished_at": "2026-06-02T12:00:00+00:00",
            }
        )
        span = next(iter(metrics.traces.values()))[0]
        span.update(control["extra_attributes"])
        problems = im.InProcessExporter(metrics).validate()
        assert problems
        assert any(expected["problem_substring"] in p for p in problems)

    elif operation == "tampered_metric_labels":
        for bad_labels in control["tampered_labels"]:
            metrics = im.IngestMetrics(b"fake-synthetic-nc-key")
            metrics.counters[("uad_ingest_events_total", tuple(sorted(bad_labels.items())))] = 1
            problems = im.InProcessExporter(metrics).validate()
            assert problems, f"Expected validation failure for {bad_labels}"

    elif operation == "oversized_snapshot":
        exporter = im.InProcessExporter(im.IngestMetrics(b"fake-synthetic-nc-key"))
        synthetic_snapshot = {
            "counters": [
                {"name": "uad_ingest_events_total", "labels": {"stage": "receive", "outcome": "received", "source_namespace": "boinc"}, "value": 1}
                for _ in range(control["series_count"])
            ],
            "histograms": [],
            "series_overflow": 0,
            "traces": {},
        }
        problems = exporter.validate(synthetic_snapshot)
        assert problems
        assert any(expected["problem_substring"] in p for p in problems)

    elif operation == "disabled_scrubbing":
        original_scrub = im.scrub
        im.scrub = lambda message: str(message)
        try:
            failures = im.run_fixture(CASES_PATH)
        finally:
            im.scrub = original_scrub
        assert any(expected["failure_substring"] in f for f in failures)

    elif operation == "receipt_isolation":
        m_a = im.IngestMetrics(control["trace_key_a"].encode("utf-8"))
        m_b = im.IngestMetrics(control["trace_key_b"].encode("utf-8"))
        receipt = control["receipt_id"]
        tid_a = m_a.trace_id(receipt)
        tid_b = m_b.trace_id(receipt)
        assert re.fullmatch(rf"[0-9a-f]{{{expected['trace_id_hex_length']}}}", tid_a)
        assert re.fullmatch(rf"[0-9a-f]{{{expected['trace_id_hex_length']}}}", tid_b)
        assert tid_a != tid_b
        assert m_a.trace_id(receipt) == tid_a

        m_a.record(
            {
                "receipt_id": receipt,
                "stage": "receive",
                "outcome": "received",
                "source_namespace": "boinc",
                "received_at": "2026-06-02T12:00:00+00:00",
                "started_at": "2026-06-02T12:00:00+00:00",
                "finished_at": "2026-06-02T12:00:00+00:00",
            }
        )
        snapshot = im.InProcessExporter(m_a).snapshot()
        assert receipt not in json.dumps(snapshot)

    else:
        pytest.fail(f"Unhandled negative control operation: {operation!r}")
