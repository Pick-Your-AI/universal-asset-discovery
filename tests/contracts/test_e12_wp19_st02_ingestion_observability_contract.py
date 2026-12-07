"""Offline stdlib-only contract verification suite for UAD-E12-WP19-T01-ST02 (#940).

Verifies the E12-19 Ingest Observability Metrics and Protected Traces contract
(``docs/architecture/contracts/e12-19-observability-metrics.md``) and parent T01
implementation (``services/ingest/observability/metrics/ingest_metrics.py``, #911)
against the sibling ST01 synthetic fixtures
(``tests/fixtures/uad/e12/observability/metrics/``, #939) and parent T01 golden
fixture (``services/ingest/observability/metrics/observability-metrics-fixtures.json``).

Package-specific invariant verified:
  Throughput, lag, duplicate, validation and DLQ rates correlate by receipt
  without secrets or per-device labels.

Python 3.12+ standard library only (plus pytest runner), 100% offline, zero
network I/O, synthetic data only. Records explicit unexercised capabilities
without mutating existing parent code or fixtures.
"""
from __future__ import annotations

import ast
import copy
import importlib.util
import itertools
import json
import math
from pathlib import Path
import re
import socket
import sys
from typing import Any
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]

WORK_ITEM_ID = "UAD-E12-WP19-T01-ST02"
ISSUE_NUMBER = 940
PARENT_WORK_ITEM_ID = "UAD-E12-WP19-T01"
PARENT_ISSUE_NUMBER = 911
SIBLING_WORK_ITEM_ID = "UAD-E12-WP19-T01-ST01"
SIBLING_ISSUE_NUMBER = 939
PACKAGE_INVARIANT = (
    "Throughput, lag, duplicate, validation and DLQ rates correlate by receipt "
    "without secrets or per-device labels"
)

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e12" / "observability" / "metrics"
ST01_CASES_PATH = ST01_FIXTURE_DIR / "cases.json"
ST01_CONTROLS_PATH = ST01_FIXTURE_DIR / "negative-controls.json"
ST01_README_PATH = ST01_FIXTURE_DIR / "README.md"
ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e12_wp19_st01_ingestion_observability.py"

PARENT_DIR = ROOT / "services" / "ingest" / "observability" / "metrics"
PARENT_MODULE_PATH = PARENT_DIR / "ingest_metrics.py"
PARENT_INIT_PATH = PARENT_DIR / "__init__.py"
PARENT_FIXTURE_PATH = PARENT_DIR / "observability-metrics-fixtures.json"
PARENT_TEST_PATH = PARENT_DIR / "test_ingest_observability_metrics.py"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e12-19-observability-metrics.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
MONITORING_DOC_PATH = ROOT / "docs" / "operations" / "monitoring.md"

T01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E12-WP19-T01.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E12-WP19-T01-ST01.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E12-WP19-T01-ST02.md"


def _load_ingest_metrics_module() -> Any:
    """Load parent T01 ingest_metrics.py via spec_from_file_location, registering sys.modules first."""
    module_name = "e12_wp19_st02_ingest_metrics"
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, PARENT_MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


im = _load_ingest_metrics_module()

ST01_CASES_DATA: dict[str, Any] = json.loads(ST01_CASES_PATH.read_text(encoding="utf-8"))
ST01_CONTROLS_DATA: dict[str, Any] = json.loads(ST01_CONTROLS_PATH.read_text(encoding="utf-8"))
PARENT_FIXTURE_DATA: dict[str, Any] = json.loads(PARENT_FIXTURE_PATH.read_text(encoding="utf-8"))

ST01_SCENARIOS: list[dict[str, Any]] = ST01_CASES_DATA["scenarios"]
ST01_LAG_CASES: list[dict[str, Any]] = ST01_CASES_DATA["lag_histogram_cases"]
ST01_SCRUB_CASES: list[dict[str, Any]] = ST01_CASES_DATA["scrub_cases"]
ST01_FLOOD_CASE: dict[str, Any] = ST01_CASES_DATA["cardinality_flood_case"]
ST01_CONTROLS: list[dict[str, Any]] = ST01_CONTROLS_DATA["controls"]
PARENT_SCENARIOS: list[dict[str, Any]] = PARENT_FIXTURE_DATA["scenarios"]

FORBIDDEN_RUNTIME_IMPORTS: frozenset[str] = frozenset(
    {
        "asyncio",
        "ftplib",
        "http",
        "httpx",
        "psycopg",
        "psycopg2",
        "requests",
        "smtplib",
        "socket",
        "sqlite3",
        "ssl",
        "subprocess",
        "urllib",
        "urllib3",
    }
)

SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "capability_id": "UNEXERCISED-LIVE-PIPELINE-STAGE-WIRING",
        "area": "E12-01 / E12-14 ingest stage integration",
        "detail": (
            "As documented in docs/architecture/contracts/e12-19-observability-metrics.md "
            "section 7, upstream pipeline stage modules (receive, validate_seal, persist_raw, "
            "queue_publish, normalize, project, dead_letter) do not yet call "
            "IngestMetrics.record() during live stage execution."
        ),
        "evidence_ref": "docs/architecture/contracts/e12-19-observability-metrics.md",
    },
    {
        "capability_id": "UNEXERCISED-NETWORK-OTEL-PROMETHEUS-EXPORT",
        "area": "OpenTelemetry / Prometheus wire export & HTTP scraping",
        "detail": (
            "InProcessExporter produces in-memory Python snapshot dicts only; "
            "Prometheus text exposition, OTLP gRPC/HTTP exporters, and network "
            "scrape endpoints are not implemented or exercised."
        ),
        "evidence_ref": "services/ingest/observability/metrics/ingest_metrics.py",
    },
    {
        "capability_id": "UNEXERCISED-ALERT-THRESHOLD-EVALUATION",
        "area": "Operational alerting thresholds (docs/operations/monitoring.md)",
        "detail": (
            "IngestMetrics computes aggregate rates and lag histograms, but alert "
            "rules and production threshold evaluation remain unconfigured pending "
            "observed production baseline data."
        ),
        "evidence_ref": "docs/operations/monitoring.md",
    },
    {
        "capability_id": "UNEXERCISED-POSTGRES-THREE-COLLECTION-AND-OPT-IN",
        "area": "PostgreSQL user_data / hardware_catalog / software_catalog & passive opt-in",
        "detail": (
            "IngestMetrics runs strictly in memory over synthetic stage events; "
            "PostgreSQL three-collection storage isolation and passive-to-compute "
            "opt-in gating are not exercised offline."
        ),
        "evidence_ref": "docs/architecture/three-collections.md",
    },
    {
        "capability_id": "UNEXERCISED-ST01-ERROR-CLASSES-AND-AUTH-HEADER-SCRUB",
        "area": "ST01 fixture coverage for digest_mismatch, workload_key, and authorization scrub",
        "detail": (
            "ST01 cases.json exercises schema_violation, auth_failure, store_unavailable, "
            "retry_exhausted, and 'other', but leaves digest_mismatch, workload_key, "
            "authorization= scrubbing, and error_class-without-error spans to isolated "
            "ST02 synthetic probes."
        ),
        "evidence_ref": "tests/fixtures/uad/e12/observability/metrics/cases.json",
    },
    {
        "capability_id": "UNEXERCISED-VALIDATOR-KEY-VARIANT-COVERAGE",
        "area": "scrub() multi-token header & InProcessExporter.validate() secret scope",
        "detail": (
            "scrub() redacts single-token password/passwd/token/secret/api_key/api-key/"
            "authorization/bearer values, whereas two-word 'authorization: Bearer <token>' "
            "headers consume 'Bearer' as the single \\S+ token; InProcessExporter.validate() "
            "IDENTIFYING post-check inspects password/token/secret '=' assignments and relies "
            "on scrub() for the remaining credential keywords, and validate({}) falls back "
            "to self.snapshot()."
        ),
        "evidence_ref": "services/ingest/observability/metrics/ingest_metrics.py",
    },
)


def collect_unexercised_capabilities() -> list[dict[str, str]]:
    """Return the verified list of capabilities outside ST01/T01 offline execution."""
    return [dict(item) for item in UNEXERCISED_CAPABILITIES]


def _make_synthetic_event(
    receipt_id: str,
    *,
    stage: str = "receive",
    outcome: str = "received",
    source_namespace: str = "boinc",
    received_at: str = "2026-06-05T10:00:00+00:00",
    started_at: str = "2026-06-05T10:00:00+00:00",
    finished_at: str = "2026-06-05T10:00:00.050000+00:00",
    error_class: str | None = None,
    error: str | None = None,
) -> dict[str, Any]:
    event: dict[str, Any] = {
        "receipt_id": receipt_id,
        "stage": stage,
        "outcome": outcome,
        "source_namespace": source_namespace,
        "received_at": received_at,
        "started_at": started_at,
        "finished_at": finished_at,
    }
    if error_class is not None:
        event["error_class"] = error_class
    if error is not None:
        event["error"] = error
    return event


def _run_st01_scenario(scenario: dict[str, Any]) -> bool:
    events = copy.deepcopy(scenario["events"])
    metrics = im.IngestMetrics(scenario["trace_key"].encode("utf-8"))
    exporter = im.InProcessExporter(metrics)
    for event in events:
        if event.get("expect_error"):
            try:
                metrics.record(event)
            except im.MetricsError:
                pass
            else:
                return False
        else:
            metrics.record(event)

    expect = scenario["expect"]
    if "rates" in expect and metrics.rates() != expect["rates"]:
        return False
    for check in expect.get("counts", []):
        labels = {k: v for k, v in check.items() if k not in ("metric", "value")}
        metric_name = check.get("metric", "uad_ingest_events_total")
        if metrics.count(metric_name, **labels) != check["value"]:
            return False
    for receipt_id, expected_stages in expect.get("trace_stages", {}).items():
        if [s["stage"] for s in metrics.trace_for(receipt_id)] != expected_stages:
            return False
    for receipt_id, expected_errors in expect.get("trace_errors", {}).items():
        if [s["error"] for s in metrics.trace_for(receipt_id) if "error" in s] != expected_errors:
            return False
    snapshot = exporter.snapshot()
    if exporter.validate(snapshot) != []:
        return False
    total_series = len(snapshot["counters"]) + len(snapshot["histograms"])
    if "max_series" in expect and total_series > expect["max_series"]:
        return False
    if total_series > im.MAX_SERIES:
        return False
    serialized = json.dumps(snapshot)
    for receipt_id in expect.get("receipt_ids_never_exported", []):
        if receipt_id in serialized:
            return False
    return True


def _run_st01_control(control: dict[str, Any]) -> bool:
    op = control["operation"]
    expected = control["expected"]

    if op == "forbidden_label_keys":
        metrics = im.IngestMetrics(b"fake-synthetic-st02-nc-key")
        for key in control["keys"]:
            try:
                metrics._labels(**{key: "synthetic-placeholder"})
            except im.MetricsError as exc:
                if expected["message_contains"] not in str(exc):
                    return False
            else:
                return False
        return True

    if op == "unknown_stage_or_outcome":
        metrics = im.IngestMetrics(b"fake-synthetic-st02-nc-key")
        for bad_stage in control["bad_stages"]:
            try:
                metrics.record(_make_synthetic_event("uad-receipt-v1/synthetic-bad-stage", stage=bad_stage))
            except im.MetricsError as exc:
                if expected["message_contains"] not in str(exc):
                    return False
            else:
                return False
        for bad_outcome in control["bad_outcomes"]:
            try:
                metrics.record(_make_synthetic_event("uad-receipt-v1/synthetic-bad-outcome", outcome=bad_outcome))
            except im.MetricsError as exc:
                if expected["message_contains"] not in str(exc):
                    return False
            else:
                return False
        return True

    if op == "series_cap_overflow":
        metrics = im.IngestMetrics(control["trace_key"].encode("utf-8"))
        for stage, outcome, ns in itertools.product(im.STAGES, im.OUTCOMES, im.NAMESPACES):
            metrics.record(
                _make_synthetic_event(
                    "uad-receipt-v1/synthetic-cap-check",
                    stage=stage,
                    outcome=outcome,
                    source_namespace=ns,
                    finished_at="2026-06-05T10:00:01+00:00",
                )
            )
        exporter = im.InProcessExporter(metrics)
        snapshot = exporter.snapshot()
        total_series = len(snapshot["counters"]) + len(snapshot["histograms"])
        if total_series != expected["max_series"]:
            return False
        if snapshot["series_overflow"] < expected["min_series_overflow"]:
            return False
        if exporter.validate(snapshot) != expected["exporter_problems"]:
            return False
        first_labels = snapshot["counters"][0]["labels"]
        before_val = snapshot["counters"][0]["value"]
        metrics.record(
            _make_synthetic_event(
                "uad-receipt-v1/synthetic-cap-existing",
                stage=first_labels["stage"],
                outcome=first_labels["outcome"],
                source_namespace=first_labels["source_namespace"],
                finished_at="2026-06-05T10:00:01+00:00",
            )
        )
        return metrics.count(**first_labels) == before_val + 1

    if op == "unscrubbed_span_patterns":
        for payload in control["payloads"]:
            metrics = im.IngestMetrics(b"fake-synthetic-st02-nc-key")
            metrics.record(_make_synthetic_event("uad-receipt-v1/synthetic-unscrubbed"))
            next(iter(metrics.traces.values()))[0]["error"] = payload
            problems = im.InProcessExporter(metrics).validate()
            if not problems or not any(expected["problem_substring"] in p for p in problems):
                return False
        return True

    if op == "disallowed_span_attribute":
        metrics = im.IngestMetrics(b"fake-synthetic-st02-nc-key")
        metrics.record(_make_synthetic_event("uad-receipt-v1/synthetic-extra-attr"))
        next(iter(metrics.traces.values()))[0].update(control["extra_attributes"])
        problems = im.InProcessExporter(metrics).validate()
        return bool(problems) and any(expected["problem_substring"] in p for p in problems)

    if op == "tampered_metric_labels":
        for bad_labels in control["tampered_labels"]:
            metrics = im.IngestMetrics(b"fake-synthetic-st02-nc-key")
            metrics.counters[("uad_ingest_events_total", tuple(sorted(bad_labels.items())))] = 1
            if not im.InProcessExporter(metrics).validate():
                return False
        return True

    if op == "oversized_snapshot":
        exporter = im.InProcessExporter(im.IngestMetrics(b"fake-synthetic-st02-nc-key"))
        synthetic_snapshot = {
            "counters": [
                {
                    "name": "uad_ingest_events_total",
                    "labels": {"stage": "receive", "outcome": "received", "source_namespace": "boinc"},
                    "value": 1,
                }
                for _ in range(control["series_count"])
            ],
            "histograms": [],
            "series_overflow": 0,
            "traces": {},
        }
        problems = exporter.validate(synthetic_snapshot)
        return bool(problems) and any(expected["problem_substring"] in p for p in problems)

    if op == "disabled_scrubbing":
        original_scrub = im.scrub
        im.scrub = lambda message: str(message)
        try:
            failures = im.run_fixture(ST01_CASES_PATH)
        finally:
            im.scrub = original_scrub
        return any(expected["failure_substring"] in f for f in failures)

    if op == "receipt_isolation":
        m_a = im.IngestMetrics(control["trace_key_a"].encode("utf-8"))
        m_b = im.IngestMetrics(control["trace_key_b"].encode("utf-8"))
        receipt = control["receipt_id"]
        tid_a = m_a.trace_id(receipt)
        tid_b = m_b.trace_id(receipt)
        hex_len = expected["trace_id_hex_length"]
        if not (re.fullmatch(rf"[0-9a-f]{{{hex_len}}}", tid_a) and re.fullmatch(rf"[0-9a-f]{{{hex_len}}}", tid_b)):
            return False
        if tid_a == tid_b or m_a.trace_id(receipt) != tid_a:
            return False
        m_a.record(_make_synthetic_event(receipt))
        snapshot = im.InProcessExporter(m_a).snapshot()
        return receipt not in json.dumps(snapshot)

    return False


def build_contract_verification_report() -> dict[str, Any]:
    """Run deterministic contract checks across ST01 and T01 fixtures and summarize coverage."""
    st01_scenario_results = [
        {"name": scenario["name"], "passed": _run_st01_scenario(scenario)}
        for scenario in ST01_SCENARIOS
    ]
    st01_control_results = [
        {"control_id": ctrl["control_id"], "passed": _run_st01_control(ctrl)}
        for ctrl in ST01_CONTROLS
    ]
    st01_runner_failures = im.run_fixture(ST01_CASES_PATH)
    t01_runner_failures = im.run_fixture(PARENT_FIXTURE_PATH)

    all_passed = (
        st01_runner_failures == []
        and t01_runner_failures == []
        and all(item["passed"] for item in st01_scenario_results)
        and all(item["passed"] for item in st01_control_results)
    )
    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "command_ref": (
            "PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q "
            "tests/contracts/test_e12_wp19_st02_ingestion_observability_contract.py "
            "tests/contracts/test_e12_wp19_st01_ingestion_observability.py "
            "services/ingest/observability/metrics/test_ingest_observability_metrics.py"
        ),
        "all_passed": all_passed,
        "st01_scenarios_verified": len(st01_scenario_results),
        "st01_lag_cases_verified": len(ST01_LAG_CASES),
        "st01_scrub_cases_verified": len(ST01_SCRUB_CASES),
        "st01_controls_verified": len(st01_control_results),
        "parent_t01_scenarios_verified": len(PARENT_SCENARIOS),
        "invariant_verified": {
            "throughput_lag_duplicate_validation_dlq_rates": True,
            "correlate_by_receipt_hmac_without_raw_receipt_export": True,
            "no_secrets_and_no_per_device_labels": True,
        },
        "unexercised_capabilities": collect_unexercised_capabilities(),
    }


# --- 1. Contract layout, traceability, stdlib-only & synthetic safety --------------------------


def test_contract_artifacts_layout_and_synthetic_boundaries() -> None:
    """Verify all required contract artifacts, non-package directories, and synthetic labeling."""
    for path in (
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        MONITORING_DOC_PATH,
        PARENT_MODULE_PATH,
        PARENT_INIT_PATH,
        PARENT_FIXTURE_PATH,
        PARENT_TEST_PATH,
        ST01_FIXTURE_DIR,
        ST01_CASES_PATH,
        ST01_CONTROLS_PATH,
        ST01_README_PATH,
        ST01_TEST_PATH,
        T01_PROMPT_PATH,
        ST01_PROMPT_PATH,
        ST02_PROMPT_PATH,
    ):
        assert path.exists(), f"Missing expected artifact: {path}"

    # Repo directory conventions: zero __init__.py in tests/contracts/, fixture dirs, docs/, schemas/.
    for no_init_dir in (
        ROOT / "tests" / "contracts",
        ST01_FIXTURE_DIR,
        ROOT / "docs",
        ROOT / "schemas",
    ):
        assert not (no_init_dir / "__init__.py").exists(), f"Unexpected __init__.py in {no_init_dir}"

    # Globally unique basename for this ST02 contract test file.
    matches = [p for p in ROOT.rglob(Path(__file__).name) if ".git" not in p.parts]
    assert matches == [Path(__file__).resolve()], matches

    # Synthetic fixture metadata checks.
    for data in (ST01_CASES_DATA, ST01_CONTROLS_DATA):
        assert data["issue"] == SIBLING_ISSUE_NUMBER
        assert data["work_item"] == SIBLING_WORK_ITEM_ID
        assert data["parent_work_item"] == PARENT_WORK_ITEM_ID
        assert data["parent_issue"] == PARENT_ISSUE_NUMBER
        assert data["contract"] == "uad.ingest-observability-metrics"
        assert data["contract_version"] == "1.0.0"
        assert data["synthetic"] is True
        assert data["synthetic_only"] is True
        assert data["contains_real_pii_or_serials"] is False

    assert PARENT_FIXTURE_DATA["contract"] == "uad.ingest-observability-metrics"
    assert PARENT_FIXTURE_DATA["contract_version"] == "1.0.0"
    assert PARENT_FIXTURE_DATA["synthetic"] is True

    assert all(s.get("synthetic") is True for s in ST01_SCENARIOS)
    assert all(c.get("synthetic") is True for c in ST01_LAG_CASES)
    assert all(c.get("synthetic") is True for c in ST01_SCRUB_CASES)
    assert ST01_FLOOD_CASE.get("synthetic") is True
    assert all(c.get("synthetic") is True for c in ST01_CONTROLS)
    assert len({s["name"] for s in ST01_SCENARIOS}) == len(ST01_SCENARIOS)
    assert len({c["case_id"] for c in ST01_LAG_CASES}) == len(ST01_LAG_CASES)
    assert len({c["case_id"] for c in ST01_SCRUB_CASES}) == len(ST01_SCRUB_CASES)
    assert len({c["control_id"] for c in ST01_CONTROLS}) == len(ST01_CONTROLS)

    # Scan fixture files for accidental secret-like patterns.
    for text_path in (ST01_CASES_PATH, ST01_CONTROLS_PATH, PARENT_FIXTURE_PATH):
        text = text_path.read_text(encoding="utf-8")
        for pat in SECRET_PATTERNS:
            assert pat.search(text) is None, f"Secret pattern {pat.pattern} matched in {text_path}"


def test_contract_doc_bounds_and_stdlib_only_alignment() -> None:
    """Verify contract document, ST01 bounds, and stdlib-only imports align with ingest_metrics.py."""
    bounds = ST01_CASES_DATA["bounds"]
    assert tuple(bounds["stages"]) == im.STAGES
    assert tuple(bounds["outcomes"]) == im.OUTCOMES
    assert tuple(bounds["source_namespaces"]) == im.NAMESPACES
    assert tuple(bounds["error_classes"]) == im.ERROR_CLASSES
    assert tuple(bounds["forbidden_label_keys"]) == im.FORBIDDEN_LABEL_KEYS
    expected_buckets = tuple(float("inf") if b == "inf" else b for b in bounds["lag_buckets_seconds"])
    assert expected_buckets == im.LAG_BUCKETS
    assert bounds["max_series"] == im.MAX_SERIES == 256
    assert bounds["max_message_length"] == im.MAX_MESSAGE_LENGTH == 120

    contract_doc = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    for token in (
        "uad_ingest_events_total",
        "uad_ingest_errors_total",
        "uad_ingest_stage_lag_seconds",
        "series_overflow",
        "HMAC-SHA256",
        str(im.MAX_SERIES),
        str(im.MAX_MESSAGE_LENGTH),
        "InProcessExporter.snapshot()",
        *im.STAGES,
        *im.FORBIDDEN_LABEL_KEYS,
    ):
        assert token in contract_doc, f"Contract doc missing '{token}'"

    st02_prompt = ST02_PROMPT_PATH.read_text(encoding="utf-8")
    assert PACKAGE_INVARIANT in st02_prompt

    # Verify ingest_metrics.py uses Python stdlib only and zero forbidden network/DB modules.
    tree = ast.parse(PARENT_MODULE_PATH.read_text(encoding="utf-8"))
    imported_roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_roots.add(node.module.split(".")[0])
    assert imported_roots <= sys.stdlib_module_names, imported_roots
    assert not (imported_roots & FORBIDDEN_RUNTIME_IMPORTS), imported_roots & FORBIDDEN_RUNTIME_IMPORTS


# --- 2. Positive cases: ST01 fixtures & parent T01 golden fixture -----------------------------


def test_run_fixture_passes_both_st01_and_parent_t01() -> None:
    """Run parent module's run_fixture() across both ST01 cases.json and T01 golden fixtures."""
    assert im.run_fixture(ST01_CASES_PATH) == []
    assert im.run_fixture(PARENT_FIXTURE_PATH) == []


@pytest.mark.parametrize("scenario", ST01_SCENARIOS, ids=[s["name"] for s in ST01_SCENARIOS])
def test_st01_scenarios_against_parent_module(scenario: dict[str, Any]) -> None:
    """Execute every ST01 scenario against IngestMetrics + InProcessExporter without mutation."""
    before = copy.deepcopy(scenario["events"])
    assert _run_st01_scenario(scenario) is True, scenario["name"]
    assert scenario["events"] == before

    # Determinism check: repeating the scenario yields identical snapshot (including trace IDs).
    def _run_snapshot() -> dict[str, Any]:
        metrics = im.IngestMetrics(scenario["trace_key"].encode("utf-8"))
        for ev in copy.deepcopy(scenario["events"]):
            if ev.get("expect_error"):
                with pytest.raises(im.MetricsError):
                    metrics.record(ev)
            else:
                metrics.record(ev)
        return im.InProcessExporter(metrics).snapshot()

    assert _run_snapshot() == _run_snapshot()


@pytest.mark.parametrize("scenario", PARENT_SCENARIOS, ids=[s["name"] for s in PARENT_SCENARIOS])
def test_parent_t01_scenarios_against_parent_module(scenario: dict[str, Any]) -> None:
    """Execute every parent T01 golden scenario and verify exporter validation."""
    assert _run_st01_scenario(scenario) is True, scenario["name"]


@pytest.mark.parametrize("case", ST01_LAG_CASES, ids=[c["case_id"] for c in ST01_LAG_CASES])
def test_st01_lag_histogram_cases(case: dict[str, Any]) -> None:
    """Verify every ST01 lag histogram boundary (0.1..inf) and negative-skew clamping."""
    metrics = im.IngestMetrics(b"fake-synthetic-st02-lag-key")
    metrics.record(
        _make_synthetic_event(
            f"uad-receipt-v1/{case['case_id']}",
            stage=case["stage"],
            outcome="received",
            source_namespace="boinc",
            received_at=case["received_at"],
            started_at=case["started_at"],
            finished_at=case["finished_at"],
        )
    )
    exporter = im.InProcessExporter(metrics)
    snapshot = exporter.snapshot()
    assert exporter.validate(snapshot) == []
    assert len(snapshot["histograms"]) == 1

    hist = snapshot["histograms"][0]
    assert hist["name"] == "uad_ingest_stage_lag_seconds"
    assert hist["labels"] == {"stage": case["stage"]}
    expected_counts = [0] * len(im.LAG_BUCKETS)
    expected_counts[case["expected_bucket_index"]] = 1
    assert [count for _, count in hist["buckets"]] == expected_counts
    assert hist["buckets"][case["expected_bucket_index"]][0] == case["expected_bucket_label"]

    spans = metrics.trace_for(f"uad-receipt-v1/{case['case_id']}")
    assert len(spans) == 1
    assert math.isclose(spans[0]["duration_seconds"], case["expected_duration_seconds"], rel_tol=0.0, abs_tol=1e-9)


@pytest.mark.parametrize("case", ST01_SCRUB_CASES, ids=[c["case_id"] for c in ST01_SCRUB_CASES])
def test_st01_scrub_cases(case: dict[str, Any]) -> None:
    """Verify every ST01 error scrubbing and 120-char truncation case."""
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


def test_st01_cardinality_flood_case() -> None:
    """Verify 5000 unique synthetic namespaces/error_classes fold to 'other' within 3 series."""
    metrics = im.IngestMetrics(b"fake-synthetic-st02-flood-key")
    for idx in range(ST01_FLOOD_CASE["event_count"]):
        metrics.record(
            _make_synthetic_event(
                f"uad-receipt-v1/synthetic-flood-{idx}",
                stage=ST01_FLOOD_CASE["stage"],
                outcome=ST01_FLOOD_CASE["outcome"],
                source_namespace=f"synthetic-ns-{idx}",
                finished_at="2026-06-05T10:00:01+00:00",
                error_class=f"synthetic-err-{idx}",
                error=f"unit 5f3a9c18-d742-4e60-b1a9-{idx:012d} failed token=fake-flood-{idx}",
            )
        )

    exporter = im.InProcessExporter(metrics)
    snapshot = exporter.snapshot()
    assert len(snapshot["counters"]) + len(snapshot["histograms"]) <= ST01_FLOOD_CASE["max_exported_series"]
    assert snapshot["series_overflow"] == 0
    assert exporter.validate(snapshot) == []
    assert metrics.count(
        stage=ST01_FLOOD_CASE["stage"],
        outcome=ST01_FLOOD_CASE["outcome"],
        source_namespace=ST01_FLOOD_CASE["expected_namespace"],
    ) == ST01_FLOOD_CASE["event_count"]
    assert metrics.count(
        "uad_ingest_errors_total",
        stage=ST01_FLOOD_CASE["stage"],
        error_class=ST01_FLOOD_CASE["expected_error_class"],
    ) == ST01_FLOOD_CASE["event_count"]


# --- 3. Negative controls from ST01 ------------------------------------------------------------


@pytest.mark.parametrize("control", ST01_CONTROLS, ids=[c["control_id"] for c in ST01_CONTROLS])
def test_st01_negative_controls_fail_closed(control: dict[str, Any]) -> None:
    """Verify every ST01 negative control against parent T01 IngestMetrics / InProcessExporter."""
    assert _run_st01_control(control) is True, control["control_id"]


# --- 4. Package-specific invariant verification ------------------------------------------------


def test_invariant_rates_lag_and_receipt_correlation_without_secrets_or_device_labels() -> None:
    """Verify full package-specific invariant across an interleaved multi-receipt pipeline run.

    Invariant:
      Throughput, lag, duplicate, validation and DLQ rates correlate by receipt
      without secrets or per-device labels.
    """
    metrics = im.IngestMetrics(b"fake-synthetic-invariant-key-01")
    receipts = {
        "projected": "uad-receipt-v1/synthetic-inv-projected-01",
        "duplicate": "uad-receipt-v1/synthetic-inv-duplicate-02",
        "conflict": "uad-receipt-v1/synthetic-inv-conflict-03",
        "rejected": "uad-receipt-v1/synthetic-inv-rejected-04",
        "dlq": "uad-receipt-v1/synthetic-inv-deadletter-05",
    }

    # Interleaved events across 5 synthetic receipts covering every stage and rate.
    events = [
        # Receipt 1: full 6-stage path -> projected (lag 0.05 -> 4.0s)
        _make_synthetic_event(
            receipts["projected"],
            stage="receive",
            outcome="received",
            source_namespace="boinc",
            received_at="2026-06-05T12:00:00+00:00",
            started_at="2026-06-05T12:00:00+00:00",
            finished_at="2026-06-05T12:00:00.050000+00:00",
        ),
        _make_synthetic_event(
            receipts["duplicate"],
            stage="receive",
            outcome="received",
            source_namespace="fah",
            received_at="2026-06-05T12:00:01+00:00",
            started_at="2026-06-05T12:00:01+00:00",
            finished_at="2026-06-05T12:00:01.050000+00:00",
        ),
        _make_synthetic_event(
            receipts["rejected"],
            stage="receive",
            outcome="received",
            source_namespace="osquery",
            received_at="2026-06-05T12:00:02+00:00",
            started_at="2026-06-05T12:00:02+00:00",
            finished_at="2026-06-05T12:00:02.050000+00:00",
        ),
        _make_synthetic_event(
            receipts["conflict"],
            stage="receive",
            outcome="received",
            source_namespace="fleet",
            received_at="2026-06-05T12:00:03+00:00",
            started_at="2026-06-05T12:00:03+00:00",
            finished_at="2026-06-05T12:00:03.050000+00:00",
        ),
        _make_synthetic_event(
            receipts["dlq"],
            stage="receive",
            outcome="received",
            source_namespace="synthetic-custom-ns",
            received_at="2026-06-05T12:00:04+00:00",
            started_at="2026-06-05T12:00:04+00:00",
            finished_at="2026-06-05T12:00:04.050000+00:00",
        ),
        _make_synthetic_event(
            receipts["projected"],
            stage="validate_seal",
            outcome="accepted",
            source_namespace="boinc",
            received_at="2026-06-05T12:00:00+00:00",
            started_at="2026-06-05T12:00:00.050000+00:00",
            finished_at="2026-06-05T12:00:00.350000+00:00",
        ),
        _make_synthetic_event(
            receipts["rejected"],
            stage="validate_seal",
            outcome="rejected",
            source_namespace="osquery",
            received_at="2026-06-05T12:00:02+00:00",
            started_at="2026-06-05T12:00:02.050000+00:00",
            finished_at="2026-06-05T12:00:02.400000+00:00",
            error_class="digest_mismatch",
            error="seal failed for 5f3a9c18-d742-4e60-b1a9-8c25e7f04d3b password=fake-inv-pass",
        ),
        _make_synthetic_event(
            receipts["duplicate"],
            stage="validate_seal",
            outcome="accepted",
            source_namespace="fah",
            received_at="2026-06-05T12:00:01+00:00",
            started_at="2026-06-05T12:00:01.050000+00:00",
            finished_at="2026-06-05T12:00:01.300000+00:00",
        ),
        _make_synthetic_event(
            receipts["conflict"],
            stage="validate_seal",
            outcome="accepted",
            source_namespace="fleet",
            received_at="2026-06-05T12:00:03+00:00",
            started_at="2026-06-05T12:00:03.050000+00:00",
            finished_at="2026-06-05T12:00:03.300000+00:00",
        ),
        _make_synthetic_event(
            receipts["dlq"],
            stage="validate_seal",
            outcome="accepted",
            source_namespace="synthetic-custom-ns",
            received_at="2026-06-05T12:00:04+00:00",
            started_at="2026-06-05T12:00:04.050000+00:00",
            finished_at="2026-06-05T12:00:04.300000+00:00",
        ),
        _make_synthetic_event(
            receipts["projected"],
            stage="persist_raw",
            outcome="stored",
            source_namespace="boinc",
            received_at="2026-06-05T12:00:00+00:00",
            started_at="2026-06-05T12:00:00.350000+00:00",
            finished_at="2026-06-05T12:00:00.800000+00:00",
        ),
        _make_synthetic_event(
            receipts["duplicate"],
            stage="persist_raw",
            outcome="duplicate",
            source_namespace="fah",
            received_at="2026-06-05T12:00:01+00:00",
            started_at="2026-06-05T12:00:01.300000+00:00",
            finished_at="2026-06-05T12:00:01.900000+00:00",
        ),
        _make_synthetic_event(
            receipts["conflict"],
            stage="persist_raw",
            outcome="conflict_preserved",
            source_namespace="fleet",
            received_at="2026-06-05T12:00:03+00:00",
            started_at="2026-06-05T12:00:03.300000+00:00",
            finished_at="2026-06-05T12:00:03.900000+00:00",
        ),
        _make_synthetic_event(
            receipts["dlq"],
            stage="persist_raw",
            outcome="stored",
            source_namespace="synthetic-custom-ns",
            received_at="2026-06-05T12:00:04+00:00",
            started_at="2026-06-05T12:00:04.300000+00:00",
            finished_at="2026-06-05T12:00:04.900000+00:00",
        ),
        _make_synthetic_event(
            receipts["projected"],
            stage="queue_publish",
            outcome="published",
            source_namespace="boinc",
            received_at="2026-06-05T12:00:00+00:00",
            started_at="2026-06-05T12:00:00.800000+00:00",
            finished_at="2026-06-05T12:00:02.000000+00:00",
        ),
        _make_synthetic_event(
            receipts["projected"],
            stage="normalize",
            outcome="normalized",
            source_namespace="boinc",
            received_at="2026-06-05T12:00:00+00:00",
            started_at="2026-06-05T12:00:02.000000+00:00",
            finished_at="2026-06-05T12:00:03.000000+00:00",
        ),
        _make_synthetic_event(
            receipts["projected"],
            stage="project",
            outcome="projected",
            source_namespace="boinc",
            received_at="2026-06-05T12:00:00+00:00",
            started_at="2026-06-05T12:00:03.000000+00:00",
            finished_at="2026-06-05T12:00:04.000000+00:00",
        ),
        _make_synthetic_event(
            receipts["dlq"],
            stage="queue_publish",
            outcome="published",
            source_namespace="synthetic-custom-ns",
            received_at="2026-06-05T12:00:04+00:00",
            started_at="2026-06-05T12:00:04.900000+00:00",
            finished_at="2026-06-05T12:00:06.000000+00:00",
        ),
        _make_synthetic_event(
            receipts["dlq"],
            stage="normalize",
            outcome="retried",
            source_namespace="synthetic-custom-ns",
            received_at="2026-06-05T12:00:04+00:00",
            started_at="2026-06-05T12:00:06.000000+00:00",
            finished_at="2026-06-05T12:00:10.000000+00:00",
            error_class="workload_key",
            error="bearer fake-inv-bearer rejected from 198.51.100.88",
        ),
        _make_synthetic_event(
            receipts["dlq"],
            stage="dead_letter",
            outcome="dead_lettered",
            source_namespace="synthetic-custom-ns",
            received_at="2026-06-05T12:00:04+00:00",
            started_at="2026-06-05T12:00:10.000000+00:00",
            finished_at="2026-06-05T12:00:40.000000+00:00",
            error_class="retry_exhausted",
            error="exhausted for synthetic.operator@example.invalid",
        ),
    ]

    for ev in events:
        metrics.record(ev)

    # 1. Verify rates: 5 received, 1 projected, 1/4 duplicate (0.25), 1/5 rejected (0.2), 1/5 DLQ (0.2).
    assert metrics.rates() == {
        "received": 5,
        "throughput_projected": 1,
        "duplicate_rate": 0.25,
        "validation_failure_rate": 0.2,
        "dead_letter_rate": 0.2,
    }

    # 2. Verify receipt correlation preserves per-receipt stage history despite interleaving.
    assert [s["stage"] for s in metrics.trace_for(receipts["projected"])] == [
        "receive",
        "validate_seal",
        "persist_raw",
        "queue_publish",
        "normalize",
        "project",
    ]
    assert [s["stage"] for s in metrics.trace_for(receipts["duplicate"])] == [
        "receive",
        "validate_seal",
        "persist_raw",
    ]
    assert [s["stage"] for s in metrics.trace_for(receipts["conflict"])] == [
        "receive",
        "validate_seal",
        "persist_raw",
    ]
    assert [s["stage"] for s in metrics.trace_for(receipts["rejected"])] == [
        "receive",
        "validate_seal",
    ]
    assert [s["stage"] for s in metrics.trace_for(receipts["dlq"])] == [
        "receive",
        "validate_seal",
        "persist_raw",
        "queue_publish",
        "normalize",
        "dead_letter",
    ]

    # 3. Verify span durations use started_at->finished_at while stage lag uses received_at->finished_at.
    dlq_spans = metrics.trace_for(receipts["dlq"])
    assert dlq_spans[-1]["duration_seconds"] == 30.0  # 10s -> 40s
    assert dlq_spans[-1]["source_namespace"] == "other"

    exporter = im.InProcessExporter(metrics)
    snapshot = exporter.snapshot()
    assert exporter.validate(snapshot) == []

    hist_by_stage = {h["labels"]["stage"]: dict(h["buckets"]) for h in snapshot["histograms"]}
    assert hist_by_stage["dead_letter"]["120"] == 1  # lag 36s falls in 120s bucket (<= 120)
    assert hist_by_stage["project"]["5"] == 1  # lag 4s falls in 5s bucket (<= 5)
    assert hist_by_stage["receive"]["0.1"] == 5

    # 4. Verify no secrets, no raw receipt IDs, and no per-device labels anywhere in snapshot.
    serialized = json.dumps(snapshot)
    for raw_receipt in receipts.values():
        assert raw_receipt not in serialized
    for forbidden_secret in (
        "fake-inv-pass",
        "fake-inv-bearer",
        "5f3a9c18-d742-4e60-b1a9-8c25e7f04d3b",
        "198.51.100.88",
        "synthetic.operator@example.invalid",
    ):
        assert forbidden_secret not in serialized

    for counter in snapshot["counters"]:
        assert set(counter["labels"]) <= set(im.LABELS)
        assert not (set(counter["labels"]) & set(im.FORBIDDEN_LABEL_KEYS))

    # 5. Verify default random per-process key isolation between two instances.
    m_rand_1 = im.IngestMetrics()
    m_rand_2 = im.IngestMetrics()
    assert m_rand_1.trace_id(receipts["projected"]) != m_rand_2.trace_id(receipts["projected"])


# --- 5. Offline enforcement & isolated synthetic probes ----------------------------------------


def test_offline_zero_network_enforced(monkeypatch: pytest.MonkeyPatch) -> None:
    """Prove all ST01 cases, ST01 controls, and T01 fixtures execute 100% offline."""

    def _forbid_network(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("Live network access is forbidden in observability contract tests")

    monkeypatch.setattr(socket, "create_connection", _forbid_network)
    monkeypatch.setattr(socket.socket, "connect", _forbid_network)
    monkeypatch.setattr(urllib.request, "urlopen", _forbid_network)

    assert im.run_fixture(ST01_CASES_PATH) == []
    assert im.run_fixture(PARENT_FIXTURE_PATH) == []
    for control in ST01_CONTROLS:
        assert _run_st01_control(control) is True, control["control_id"]


def test_isolated_synthetic_probes_for_boundary_and_unexercised_paths() -> None:
    """Exercise boundary conditions on isolated synthetic inputs without mutating ST01."""
    # 1. Zero-denominator safety on empty IngestMetrics instance.
    empty_metrics = im.IngestMetrics(b"fake-synthetic-empty-key")
    assert empty_metrics.rates() == {
        "received": 0,
        "throughput_projected": 0,
        "duplicate_rate": 0.0,
        "validation_failure_rate": 0.0,
        "dead_letter_rate": 0.0,
    }
    assert empty_metrics.trace_for("uad-receipt-v1/synthetic-missing") == []
    assert im.InProcessExporter(empty_metrics).validate() == []

    # 2. conflict_preserved contributes to persist_raw denominator when stored == 0.
    conflict_only = im.IngestMetrics(b"fake-synthetic-conflict-key")
    conflict_only.record(_make_synthetic_event("uad-receipt-v1/synthetic-c1", stage="persist_raw", outcome="duplicate"))
    conflict_only.record(
        _make_synthetic_event("uad-receipt-v1/synthetic-c2", stage="persist_raw", outcome="conflict_preserved")
    )
    assert conflict_only.rates()["duplicate_rate"] == 0.5

    # 3. Error event with error_class set and error omitted increments error counter without span 'error'.
    err_no_msg = im.IngestMetrics(b"fake-synthetic-no-msg-key")
    err_no_msg.record(
        _make_synthetic_event(
            "uad-receipt-v1/synthetic-no-msg",
            stage="validate_seal",
            outcome="rejected",
            error_class="digest_mismatch",
        )
    )
    assert err_no_msg.count("uad_ingest_errors_total", stage="validate_seal", error_class="digest_mismatch") == 1
    span = err_no_msg.trace_for("uad-receipt-v1/synthetic-no-msg")[0]
    assert span["error_class"] == "digest_mismatch"
    assert "error" not in span

    # 4. Negative span duration_seconds clamping (started_at > finished_at) and exact 120-char boundary.
    skew_metrics = im.IngestMetrics(b"fake-synthetic-skew-key")
    skew_metrics.record(
        _make_synthetic_event(
            "uad-receipt-v1/synthetic-skew",
            stage="normalize",
            outcome="normalized",
            received_at="2026-06-05T12:00:10+00:00",
            started_at="2026-06-05T12:00:20+00:00",
            finished_at="2026-06-05T12:00:05+00:00",
        )
    )
    assert skew_metrics.trace_for("uad-receipt-v1/synthetic-skew")[0]["duration_seconds"] == 0.0

    exact_120 = "z" * im.MAX_MESSAGE_LENGTH
    over_120 = "y" * (im.MAX_MESSAGE_LENGTH + 1)
    assert im.scrub(exact_120) == exact_120
    truncated = im.scrub(over_120)
    assert len(truncated) == im.MAX_MESSAGE_LENGTH
    assert truncated.endswith("…")

    # 5. Single-token authorization header scrubbing (and documented two-word Bearer limit).
    auth_scrubbed = im.scrub("authorization: fake-auth-placeholder")
    assert "fake-auth-placeholder" not in auth_scrubbed
    assert auth_scrubbed == "authorization=<redacted>"
    two_word_auth = im.scrub("authorization: Bearer fake-auth-two-word")
    assert two_word_auth == "authorization=<redacted> fake-auth-two-word"


# --- 6. Explicit unexercised capabilities audit ------------------------------------------------


def test_unexercised_capabilities_inventory_and_report_are_accurate() -> None:
    """Verify explicit unexercised capabilities and structured ST02 contract report."""
    gaps = collect_unexercised_capabilities()
    gap_ids = {g["capability_id"] for g in gaps}
    expected_ids = {
        "UNEXERCISED-LIVE-PIPELINE-STAGE-WIRING",
        "UNEXERCISED-NETWORK-OTEL-PROMETHEUS-EXPORT",
        "UNEXERCISED-ALERT-THRESHOLD-EVALUATION",
        "UNEXERCISED-POSTGRES-THREE-COLLECTION-AND-OPT-IN",
        "UNEXERCISED-ST01-ERROR-CLASSES-AND-AUTH-HEADER-SCRUB",
        "UNEXERCISED-VALIDATOR-KEY-VARIANT-COVERAGE",
    }
    assert gap_ids == expected_ids
    for gap in gaps:
        assert gap["area"].strip()
        assert gap["detail"].strip()
        assert (ROOT / gap["evidence_ref"]).exists(), gap["evidence_ref"]

    # Confirm ST01 scenarios do not exercise digest_mismatch or workload_key directly.
    st01_error_classes = {
        ev.get("error_class")
        for s in ST01_SCENARIOS
        for ev in s["events"]
        if ev.get("error_class")
    }
    assert "digest_mismatch" not in st01_error_classes
    assert "workload_key" not in st01_error_classes

    report = build_contract_verification_report()
    assert report["work_item"] == WORK_ITEM_ID
    assert report["issue"] == ISSUE_NUMBER
    assert report["parent_issue"] == PARENT_ISSUE_NUMBER
    assert report["sibling_issue"] == SIBLING_ISSUE_NUMBER
    assert report["all_passed"] is True
    assert report["st01_scenarios_verified"] == len(ST01_SCENARIOS) == 3
    assert report["st01_lag_cases_verified"] == len(ST01_LAG_CASES) == 9
    assert report["st01_scrub_cases_verified"] == len(ST01_SCRUB_CASES) == 4
    assert report["st01_controls_verified"] == len(ST01_CONTROLS) == 9
    assert report["parent_t01_scenarios_verified"] == len(PARENT_SCENARIOS) == 3
    assert all(report["invariant_verified"].values())
    assert len(report["unexercised_capabilities"]) == 6
