"""Offline performance budget contract for
docs/planning/e01/performance.md (#227).

Machine-checks the agreed thresholds (p50/p95 timings, sample sizes and
CPU/RSS/I/O counters) and exercises the synthetic-only harness: batches
benchmark against thresholds, a delayed collector is flagged, and samples
from actual user machines are refused — no user machine is ever measured.
Standard library only (Python 3.12+); no network, no secrets.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]  # docs/planning/e01 -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

PERFORMANCE_DOC = ROOT / "docs" / "planning" / "e01" / "performance.md"


@dataclass
class BudgetRow:
    workload: str
    scope: str
    timings: str
    sample_size: int
    counters: str
    scheduling: str


@dataclass
class PerformanceHarness:
    """Synthetic-only benchmark harness; never measures user machines."""

    def __init__(self, rows: list[BudgetRow]):
        self.rows = {row.workload: row for row in rows}

    def _p50_p95(self, values: list[float]) -> tuple[float, float]:
        ordered = sorted(values)
        n = len(ordered)
        p50 = ordered[n // 2] if n else 0.0
        p95 = ordered[min(n - 1, int(n * 0.95))] if n else 0.0
        return p50, p95

    def evaluate(self, operation: dict) -> dict:
        workload = operation.get("workload")
        if not isinstance(workload, str):
            return {"disposition": "refused", "reason": "unknown_workload"}
        row = self.rows.get(workload)
        if row is None:
            return {"disposition": "refused", "reason": "unknown_workload"}
        samples = operation.get("samples")
        if not isinstance(samples, list) or not samples:
            return {"disposition": "refused", "reason": "invalid_shape"}
        for sample in samples:
            if not isinstance(sample, dict) or sample.get("source") != "synthetic":
                return {"disposition": "refused", "reason": "user_machine_measurement_forbidden"}
        if len(samples) < row.sample_size:
            return {"disposition": "refused", "reason": "insufficient_samples"}
        latencies = [float(s["latency_ms"]) for s in samples]
        p50, p95 = self._p50_p95(latencies)
        p95_match = re.search(r"p95 (\d+)ms", row.timings)
        rss_match = re.search(r"rss (\d+)MiB", row.counters)
        assert p95_match is not None, row.workload
        assert rss_match is not None, row.workload
        p95_threshold = float(p95_match.group(1))
        if p95 > p95_threshold:
            return {"disposition": "refused", "reason": "delayed_collector",
                    "p95_ms": p95, "threshold_ms": p95_threshold}
        rss_peak = max(float(s.get("rss_mib", 0)) for s in samples)
        rss_threshold = float(rss_match.group(1))
        if rss_peak > rss_threshold:
            return {"disposition": "refused", "reason": "over_budget",
                    "counter": "rss", "peak": rss_peak, "threshold": rss_threshold}
        return {"disposition": "accepted", "reason": "ok",
                "p50_ms": p50, "p95_ms": p95, "samples": len(samples)}


def parse_manifest(document: Path) -> list[BudgetRow]:
    text = document.read_text(encoding="utf-8")
    match = re.search(r"<!-- performance-manifest\n(.*?)\n-->", text, re.DOTALL)
    assert match is not None, "performance-manifest block missing"
    rows: list[BudgetRow] = []
    for line in match.group(1).splitlines():
        line = line.strip()
        if not line:
            continue
        workload, scope, timings, sample_size, counters, scheduling = line.split("|")
        rows.append(BudgetRow(workload.strip(), scope.strip(), timings.strip(),
                              int(sample_size.strip()), counters.strip(), scheduling.strip()))
    return rows


def load_rows() -> list[BudgetRow]:
    return parse_manifest(PERFORMANCE_DOC)


def synthetic_batch(sample_size: int, latency_ms: float = 100.0, rss_mib: float = 20.0) -> list[dict]:
    return [
        {"source": "synthetic", "latency_ms": latency_ms, "rss_mib": rss_mib, "cpu_pct": 1.0}
        for _ in range(sample_size)
    ]


# ---------------------------------------------------------------- contract tests

def test_agreed_thresholds_present() -> None:
    rows = load_rows()
    names = [row.workload for row in rows]
    for expected in ("passive-run", "ingestion", "reconciliation"):
        assert expected in names, f"missing workload {expected}"
    for row in rows:
        assert re.search(r"p50 \d+ms p95 \d+ms", row.timings), row.workload
        assert row.sample_size > 0, row.workload
        for counter in ("cpu", "rss", "io"):
            assert counter in row.counters, f"{row.workload} missing {counter}"
        assert row.scheduling == "no work scheduling", row.workload


def test_synthetic_batch_within_budget() -> None:
    harness = PerformanceHarness(load_rows())
    result = harness.evaluate({
        "workload": "passive-run",
        "samples": synthetic_batch(500, latency_ms=150.0, rss_mib=40.0),
    })
    assert result["disposition"] == "accepted"
    assert result["samples"] == 500
    assert result["p95_ms"] <= 500


def test_delayed_collector_flagged() -> None:
    harness = PerformanceHarness(load_rows())
    samples = synthetic_batch(500, latency_ms=300.0, rss_mib=40.0)
    for sample in samples[400:]:
        sample["latency_ms"] = 900.0
    result = harness.evaluate({"workload": "passive-run", "samples": samples})
    assert result["disposition"] == "refused"
    assert result["reason"] == "delayed_collector"
    assert result["p95_ms"] > result["threshold_ms"]


def test_insufficient_samples_refused() -> None:
    harness = PerformanceHarness(load_rows())
    result = harness.evaluate({
        "workload": "passive-run",
        "samples": synthetic_batch(10, latency_ms=50.0),
    })
    assert result["disposition"] == "refused"
    assert result["reason"] == "insufficient_samples"


def test_zero_measuring_of_actual_user_machines() -> None:
    harness = PerformanceHarness(load_rows())
    samples = synthetic_batch(500, latency_ms=50.0)
    samples[0]["source"] = "user_machine"
    result = harness.evaluate({"workload": "passive-run", "samples": samples})
    assert result["disposition"] == "refused"
    assert result["reason"] == "user_machine_measurement_forbidden"
    missing_source = synthetic_batch(500, latency_ms=50.0)
    del missing_source[0]["source"]
    refused = harness.evaluate({"workload": "passive-run", "samples": missing_source})
    assert refused["reason"] == "user_machine_measurement_forbidden"


def test_rss_over_budget_refused() -> None:
    harness = PerformanceHarness(load_rows())
    samples = synthetic_batch(500, latency_ms=100.0, rss_mib=200.0)
    result = harness.evaluate({"workload": "passive-run", "samples": samples})
    assert result["disposition"] == "refused"
    assert result["reason"] == "over_budget"
    assert result["counter"] == "rss"


def test_no_work_scheduling() -> None:
    harness = PerformanceHarness(load_rows())
    for op in ("schedule_work", "launch", "run"):
        result = harness.evaluate({"workload": op, "samples": synthetic_batch(1)})
        assert result["disposition"] == "refused"
        assert result["reason"] == "unknown_workload"


def test_no_network_and_no_secrets() -> None:
    doc_text = PERFORMANCE_DOC.read_text(encoding="utf-8").lower()
    for needle in ("urlopen", "requests.get", "requests.post", "http.client"):
        assert needle not in doc_text, f"document carries network primitive {needle}"
    test_text = Path(__file__).read_text(encoding="utf-8")
    for line in test_text.splitlines():
        stripped = line.strip()
        if stripped.startswith(("import ", "from ")):
            assert "socket" not in stripped and "urllib" not in stripped and "requests" not in stripped, stripped
    for row in load_rows():
        for field_value in (row.workload, row.scope, row.timings, row.counters, row.scheduling):
            lowered = field_value.lower()
            for needle in ("password", "secret", "api_key", "token"):
                assert needle not in lowered, f"{row.workload} carries secret-bearing word {needle!r}"
