"""Synthetic tests for UAD-E12-WP19-T01 (#911). In-process exporter; no network, no collector."""
import importlib.util
import itertools
import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("uad_ingest_observability_metrics", HERE / "ingest_metrics.py")
im = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = im  # registered before exec_module
_spec.loader.exec_module(im)

FIXTURE = HERE / "observability-metrics-fixtures.json"
DATA = json.loads(FIXTURE.read_text(encoding="utf-8"))
T0, T1 = "2026-06-01T12:00:00+00:00", "2026-06-01T12:00:02+00:00"


def event(receipt, stage="receive", outcome="received", ns="boinc", **extra):
    return dict({"receipt_id": receipt, "stage": stage, "outcome": outcome, "source_namespace": ns,
                 "received_at": T0, "started_at": T0, "finished_at": T1}, **extra)


class Fixture(unittest.TestCase):
    def test_all_scenarios_behave_as_declared(self):
        self.assertEqual(im.run_fixture(FIXTURE), [])


class ExporterValidation(unittest.TestCase):
    def test_counters_rates_and_correlation_by_receipt(self):
        metrics = im.IngestMetrics(b"fake-trace-key-for-tests-only")
        for stage, outcome in (("receive", "received"), ("validate_seal", "accepted"), ("persist_raw", "stored")):
            metrics.record(event("uad-receipt-v1/r1", stage, outcome))
        self.assertEqual(metrics.count(stage="persist_raw", outcome="stored"), 1)
        self.assertEqual([s["stage"] for s in metrics.trace_for("uad-receipt-v1/r1")], ["receive", "validate_seal", "persist_raw"])
        other_key = im.IngestMetrics(b"another-fake-key-for-tests")
        self.assertNotEqual(metrics.trace_id("uad-receipt-v1/r1"), other_key.trace_id("uad-receipt-v1/r1"))
        snapshot = im.InProcessExporter(metrics).snapshot()
        self.assertNotIn("uad-receipt-v1/r1", json.dumps(snapshot))
        self.assertEqual(im.InProcessExporter(metrics).validate(snapshot), [])

    def test_cardinality_stays_bounded_under_a_flood(self):
        metrics = im.IngestMetrics()
        for i in range(5000):
            metrics.record(event(f"uad-receipt-v1/{i}", "validate_seal", "rejected", ns=f"synthetic-namespace-{i}",
                                 error_class=f"synthetic-class-{i}", error=f"device 5f3a9c18-d742-4e60-b1a9-{i:012d} failed"))
        exporter = im.InProcessExporter(metrics)
        snapshot = exporter.snapshot()
        self.assertLessEqual(len(snapshot["counters"]) + len(snapshot["histograms"]), 3)
        self.assertEqual(exporter.validate(snapshot), [])

    def test_series_limit_is_enforced(self):
        metrics = im.IngestMetrics()
        for stage, outcome, ns in itertools.product(im.STAGES, im.OUTCOMES, im.NAMESPACES):
            metrics.record(event("uad-receipt-v1/x", stage, outcome, ns=ns))
        snapshot = im.InProcessExporter(metrics).snapshot()
        self.assertLessEqual(len(snapshot["counters"]) + len(snapshot["histograms"]), im.MAX_SERIES)
        self.assertGreater(snapshot["series_overflow"], 0)

    def test_per_device_and_tenant_labels_are_refused(self):
        metrics = im.IngestMetrics()
        for key in ("device_id", "tenant_id", "receipt_id", "source_record_id", "hostname"):
            with self.subTest(key):
                with self.assertRaises(im.MetricsError):
                    metrics._labels(**{key: "x"})

    def test_errors_are_scrubbed_and_truncated(self):
        text = im.scrub("password=fake-pass for synthetic.person@example.invalid " + "x" * 300)
        self.assertNotIn("fake-pass", text)
        self.assertNotIn("synthetic.person", text)
        self.assertLessEqual(len(text), im.MAX_MESSAGE_LENGTH)


class NegativeControls(unittest.TestCase):
    """The exporter's own validation and the fixture must catch leaks."""

    def test_unscrubbed_span_is_reported(self):
        metrics = im.IngestMetrics()
        metrics.record(event("uad-receipt-v1/r1"))
        next(iter(metrics.traces.values()))[0]["error"] = "device 5f3a9c18-d742-4e60-b1a9-8c25e7f04d3b"
        self.assertTrue(im.InProcessExporter(metrics).validate())

    def test_identifying_label_value_is_reported(self):
        metrics = im.IngestMetrics()
        metrics.counters[("uad_ingest_events_total", (("stage", "synthetic.person@example.invalid"),))] = 1
        self.assertTrue(im.InProcessExporter(metrics).validate())

    def test_disabled_scrubbing_fails_the_fixture(self):
        original = im.scrub
        im.scrub = lambda message: str(message)
        try:
            failures = im.run_fixture(FIXTURE)
        finally:
            im.scrub = original
        self.assertTrue(any("validation-and-dead-letter" in f for f in failures))


if __name__ == "__main__":
    unittest.main()
