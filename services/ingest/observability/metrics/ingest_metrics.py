"""Ingest observability metrics and protected traces (UAD-E12-WP19-T01, #911). Standard library only, Python 3.12+.

Aggregate health metrics and traces for the ingest stages of the E12-01 pipeline
(``receive``, ``validate_seal``, ``persist_raw``, ``queue_publish``, ``normalize``, ``project``)
plus ``dead_letter`` (E12-14).

* Metrics: counters ``uad_ingest_events_total`` and ``uad_ingest_errors_total`` and the histogram
  ``uad_ingest_stage_lag_seconds`` (time from receipt to the end of each stage, fixed buckets).
  Labels come only from closed sets: ``stage``, ``outcome``, ``source_namespace``, ``error_class``.
  A label key outside the allowlist, or any per-device, tenant, receipt, record or host-name key,
  is refused. Unknown namespace or error values become ``other``. At most ``MAX_SERIES`` series
  exist; further new series are refused and counted as ``series_overflow`` in the snapshot.
* Traces: one trace per receipt. The trace id is an HMAC of the receipt id under a process key,
  so stages correlate by receipt while the receipt id itself is never exported. Spans carry only
  stage, outcome, namespace, duration, error class and a scrubbed, truncated error message.
* Error scrubbing: UUIDs, e-mail addresses, IP addresses, long hex digests and ``key=value``
  secrets are replaced by placeholders before a message enters a span; messages never become
  metric labels.
* Rates (throughput, duplicate, validation failure, dead-letter) are computed from the counters.
* ``InProcessExporter.validate()`` re-checks a snapshot: label keys, series bound, and no
  identifying pattern in any label value or span attribute.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
from collections import defaultdict
from datetime import datetime
from pathlib import Path

STAGES = ("receive", "validate_seal", "persist_raw", "queue_publish", "normalize", "project", "dead_letter")
OUTCOMES = ("received", "accepted", "rejected", "stored", "duplicate", "conflict_preserved", "published",
            "normalized", "projected", "retried", "dead_lettered")
NAMESPACES = ("boinc", "fah", "osquery", "fleet", "other")
ERROR_CLASSES = ("schema_violation", "auth_failure", "digest_mismatch", "workload_key", "retry_exhausted",
                 "store_unavailable", "other")
LABELS = {"stage": STAGES, "outcome": OUTCOMES, "source_namespace": NAMESPACES, "error_class": ERROR_CLASSES}
FORBIDDEN_LABEL_KEYS = ("device_id", "device_uuid", "tenant_id", "receipt_id", "envelope_id", "source_record_id",
                        "source_id", "observation_id", "hostname", "serial", "user_id", "email")
LAG_BUCKETS = (0.1, 0.5, 1, 5, 30, 120, 600, float("inf"))
MAX_SERIES = 256
MAX_MESSAGE_LENGTH = 120

SCRUBBERS = (
    (re.compile(r"(?i)\b(password|passwd|token|secret|api[_-]?key|authorization|bearer)\b\s*[:=]?\s*\S+"), r"\1=<redacted>"),
    (re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"), "<uuid>"),
    (re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), "<email>"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "<ip>"),
    (re.compile(r"\b(?:sha256:)?[0-9a-fA-F]{32,}\b"), "<digest>"),
)
IDENTIFYING = (re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"), re.compile(r"@[A-Za-z0-9.-]+\."),
               re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), re.compile(r"[0-9a-fA-F]{32,}"),
               re.compile(r"(?i)(password|token|secret)=(?!<redacted>)"))


class MetricsError(Exception):
    pass


def scrub(message: str) -> str:
    text = str(message)
    for pattern, replacement in SCRUBBERS:
        text = pattern.sub(replacement, text)
    return text if len(text) <= MAX_MESSAGE_LENGTH else text[: MAX_MESSAGE_LENGTH - 1] + "…"


def _seconds_between(start: str, end: str) -> float:
    return (datetime.fromisoformat(end) - datetime.fromisoformat(start)).total_seconds()


class IngestMetrics:
    def __init__(self, trace_key: bytes | None = None):
        self._key = trace_key or secrets.token_bytes(32)
        self.counters: dict[tuple, int] = defaultdict(int)
        self.histograms: dict[tuple, list[int]] = {}
        self.overflow = 0
        self.traces: dict[str, list[dict]] = defaultdict(list)

    def _labels(self, **labels) -> tuple:
        for key in labels:
            if key in FORBIDDEN_LABEL_KEYS or key not in LABELS:
                raise MetricsError(f"label {key!r} is not allowed")
        clean = []
        for key, value in sorted(labels.items()):
            allowed = LABELS[key]
            if value not in allowed:
                if "other" not in allowed:
                    raise MetricsError(f"label {key}={value!r} is not in its closed set")
                value = "other"
            clean.append((key, value))
        return tuple(clean)

    def _series_count(self):
        return len(self.counters) + len(self.histograms)

    def _inc(self, name, labels, amount=1):
        key = (name, labels)
        if key not in self.counters and self._series_count() >= MAX_SERIES:
            self.overflow += 1
            return
        self.counters[key] += amount

    def _observe(self, name, labels, value):
        key = (name, labels)
        if key not in self.histograms:
            if self._series_count() >= MAX_SERIES:
                self.overflow += 1
                return
            self.histograms[key] = [0] * len(LAG_BUCKETS)
        for index, bound in enumerate(LAG_BUCKETS):
            if value <= bound:
                self.histograms[key][index] += 1
                break

    def trace_id(self, receipt_id: str) -> str:
        return hmac.new(self._key, receipt_id.encode("utf-8"), hashlib.sha256).hexdigest()[:24]

    def record(self, event: dict) -> None:
        """One stage event: receipt_id, stage, outcome, source_namespace, received_at, started_at,
        finished_at, optional error_class and error (free text, scrubbed)."""
        labels = self._labels(stage=event["stage"], outcome=event["outcome"], source_namespace=event.get("source_namespace", "other"))
        self._inc("uad_ingest_events_total", labels)
        stage_labels = self._labels(stage=event["stage"])
        self._observe("uad_ingest_stage_lag_seconds", stage_labels, max(0.0, _seconds_between(event["received_at"], event["finished_at"])))
        span = {"stage": event["stage"], "outcome": event["outcome"], "source_namespace": dict(labels)["source_namespace"],
                "duration_seconds": round(max(0.0, _seconds_between(event["started_at"], event["finished_at"])), 3)}
        if event.get("error_class") or event.get("error"):
            error_labels = self._labels(stage=event["stage"], error_class=event.get("error_class", "other"))
            self._inc("uad_ingest_errors_total", error_labels)
            span["error_class"] = dict(error_labels)["error_class"]
            if event.get("error"):
                span["error"] = scrub(event["error"])
        self.traces[self.trace_id(event["receipt_id"])].append(span)

    def trace_for(self, receipt_id: str) -> list[dict]:
        return list(self.traces.get(self.trace_id(receipt_id), []))

    def count(self, name="uad_ingest_events_total", **labels) -> int:
        want = dict(labels)
        return sum(v for (n, l), v in self.counters.items() if n == name and all(dict(l).get(k) == x for k, x in want.items()))

    def rates(self) -> dict:
        received = self.count(stage="receive", outcome="received")
        persisted = sum(self.count(stage="persist_raw", outcome=o) for o in ("stored", "duplicate", "conflict_preserved"))
        ratio = lambda part, whole: round(part / whole, 4) if whole else 0.0
        return {"received": received,
                "throughput_projected": self.count(stage="project", outcome="projected"),
                "duplicate_rate": ratio(self.count(stage="persist_raw", outcome="duplicate"), persisted),
                "validation_failure_rate": ratio(self.count(stage="validate_seal", outcome="rejected"), received),
                "dead_letter_rate": ratio(self.count(stage="dead_letter", outcome="dead_lettered"), received)}


class InProcessExporter:
    def __init__(self, metrics: IngestMetrics):
        self.metrics = metrics

    def snapshot(self) -> dict:
        m = self.metrics
        return {"counters": [{"name": n, "labels": dict(l), "value": v} for (n, l), v in sorted(m.counters.items())],
                "histograms": [{"name": n, "labels": dict(l), "buckets": list(zip([str(b) for b in LAG_BUCKETS], c))}
                               for (n, l), c in sorted(m.histograms.items())],
                "series_overflow": m.overflow,
                "traces": {trace_id: list(spans) for trace_id, spans in m.traces.items()}}

    def validate(self, snapshot: dict | None = None) -> list[str]:
        snapshot = snapshot or self.snapshot()
        problems = []
        series = snapshot["counters"] + snapshot["histograms"]
        if len(series) > MAX_SERIES:
            problems.append(f"{len(series)} series exceed the bound {MAX_SERIES}")
        for item in series:
            for key, value in item["labels"].items():
                if key not in LABELS or value not in LABELS[key]:
                    problems.append(f"label {key}={value!r} outside its closed set")
        texts = [json.dumps(item["labels"]) for item in series]
        texts += [json.dumps(span) for spans in snapshot["traces"].values() for span in spans]
        for text in texts:
            for pattern in IDENTIFYING:
                if pattern.search(text):
                    problems.append(f"identifying pattern {pattern.pattern!r} in exported data")
        for spans in snapshot["traces"].values():
            for span in spans:
                extra = set(span) - {"stage", "outcome", "source_namespace", "duration_seconds", "error_class", "error"}
                if extra:
                    problems.append(f"span attributes outside the allowlist: {sorted(extra)}")
        return problems


def run_fixture(path: Path | str) -> list[str]:
    fixture = json.loads(Path(path).read_text(encoding="utf-8"))
    failures = []
    for scenario in fixture["scenarios"]:
        metrics = IngestMetrics(scenario["trace_key"].encode("utf-8"))
        exporter = InProcessExporter(metrics)
        name = scenario["name"]
        for event in scenario["events"]:
            try:
                metrics.record(event)
                if event.get("expect_error"):
                    failures.append(f"{name}: expected MetricsError for {event['stage']}")
            except MetricsError:
                if not event.get("expect_error"):
                    failures.append(f"{name}: unexpected MetricsError for {event}")
        expect = scenario["expect"]
        if "rates" in expect and metrics.rates() != expect["rates"]:
            failures.append(f"{name}: rates {metrics.rates()} != {expect['rates']}")
        for check in expect.get("counts", []):
            labels = {k: v for k, v in check.items() if k not in ("metric", "value")}
            actual = metrics.count(check.get("metric", "uad_ingest_events_total"), **labels)
            if actual != check["value"]:
                failures.append(f"{name}: count {check} got {actual}")
        for receipt, stages in expect.get("trace_stages", {}).items():
            got = [s["stage"] for s in metrics.trace_for(receipt)]
            if got != stages:
                failures.append(f"{name}: trace for {receipt} {got} != {stages}")
        for receipt, errors in expect.get("trace_errors", {}).items():
            got = [s.get("error") for s in metrics.trace_for(receipt) if "error" in s]
            if got != errors:
                failures.append(f"{name}: scrubbed errors {got} != {errors}")
        problems = exporter.validate()
        if problems:
            failures.append(f"{name}: exporter validation {problems}")
        if "max_series" in expect and len(exporter.snapshot()["counters"]) + len(exporter.snapshot()["histograms"]) > expect["max_series"]:
            failures.append(f"{name}: more than {expect['max_series']} series")
        if receipts := expect.get("receipt_ids_never_exported"):
            text = json.dumps(exporter.snapshot())
            for receipt in receipts:
                if receipt in text:
                    failures.append(f"{name}: receipt id exported")
    return failures


if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else str(Path(__file__).resolve().with_name("observability-metrics-fixtures.json"))
    problems = run_fixture(target)
    for problem in problems:
        print(problem)
    print("FAIL" if problems else f"OK: {target}")
    sys.exit(1 if problems else 0)
