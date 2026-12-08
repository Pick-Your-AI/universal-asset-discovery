"""Offline stdlib-only contract verification suite for UAD-E16-WP08-T01-ST02 (#1230).

Verifies privacy budget, bounded cardinality, bounded label domains, and sparse
cohort suppression across:
  - ``docs/security/telemetry.md`` (pinned documentation contract)
  - ``tests/fixtures/security/telemetry.json`` (synthetic fixture spec)
  - ``docs/security/test_e16_wp08_constrain_usage_telemetry_to_privacy_safe_operat.py``
    (parent T01 exporter and policy gate implementation)
  - ``tests/contracts/test_e16_wp08_st01_define_telemetry_allowlist_and_control.py``
    (sibling ST01 contract suite)

Package-specific invariant verified:
    Product health counters stay strictly separate from ``user_data``,
    ``hardware_catalog``, and ``software_catalog``; finite label domains and
    counter allowlists reject unsupported/identifying labels fail-closed; sparse
    cohorts (< 10) are suppressed; series cardinality stays bounded (<= 128)
    under 1,000+ invented ID floods; telemetry control state never blocks
    authorized passive inventory collection (``passive_discovery_only: true``,
    ``operational_approval_granted: false``).

Python 3.12+ standard library only (plus pytest runner), 100% offline, zero
network/DB/subprocess I/O, synthetic data only. Records explicit unexercised
capabilities (``not_run``, ``unknown``, ``not_supported``) without mutating
receipts, fixtures, or docs.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

WORK_ITEM_ID = "UAD-E16-WP08-T01-ST02"
ISSUE_NUMBER = 1230
PARENT_WORK_ITEM_ID = "UAD-E16-WP08-T01"
PARENT_ISSUE_NUMBER = 1210
SIBLING_WORK_ITEM_ID = "UAD-E16-WP08-T01-ST01"
SIBLING_ISSUE_NUMBER = 1229
WP_ID = "UAD-E16-WP08"
WP_ISSUE_NUMBER = 1194

PACKAGE_INVARIANT = (
    "Set bounded label domains and suppress or aggregate sparse cohorts under "
    "the documented reporting policy; keep product health counters separate "
    "from user_data and catalogs without UUIDs, serials, raw evidence, or "
    "free-form labels."
)

PARENT_T01_KEY = "uad_e16_wp08_st02_parent_telemetry"
PARENT_T01_PATH = (
    ROOT
    / "docs"
    / "security"
    / "test_e16_wp08_constrain_usage_telemetry_to_privacy_safe_operat.py"
)
SIBLING_ST01_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "test_e16_wp08_st01_define_telemetry_allowlist_and_control.py"
)
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "telemetry.json"
DOC_PATH = ROOT / "docs" / "security" / "telemetry.md"
SECURITY_ARCH_DOC_PATH = ROOT / "docs" / "security" / "architecture.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
E12_19_DOC_PATH = (
    ROOT / "docs" / "architecture" / "contracts" / "e12-19-observability-metrics.md"
)
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E16-WP08-T01-ST02.md"
E20_WP12_RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp12" / "receipt.json"

FORBIDDEN_RUNTIME_IMPORTS: frozenset[str] = frozenset(
    {
        "aiohttp",
        "asyncpg",
        "ftplib",
        "http",
        "httpx",
        "os",
        "psycopg",
        "psycopg2",
        "requests",
        "smtplib",
        "socket",
        "sqlalchemy",
        "sqlite3",
        "ssl",
        "subprocess",
        "urllib",
        "urllib3",
    }
)

ALLOWED_TEST_IMPORTS: frozenset[str] = frozenset(
    {
        "__future__",
        "ast",
        "copy",
        "dataclasses",
        "hashlib",
        "importlib",
        "json",
        "pathlib",
        "pytest",
        "re",
        "sys",
        "typing",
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
        "capability_id": "UNEXERCISED-LIVE-TELEMETRY-SINK-EXPORT",
        "area": "live_telemetry_sink_network_export",
        "status": "not_run",
        "detail": (
            "No live network telemetry sink, OTLP collector, or Prometheus wire "
            "exporter runs offline; bounded series emission is verified against "
            "the in-memory MemoryTelemetrySink."
        ),
        "evidence_ref": "docs/architecture/contracts/e12-19-observability-metrics.md",
        "contract_keyword": "no network exporter, no OpenTelemetry or Prometheus wire format",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-POSTGRES-THREE-COLLECTION-RLS",
        "area": "live_postgresql_rls_collection_isolation",
        "status": "not_run",
        "detail": (
            "No live PostgreSQL instance or RLS enforcement across user_data, "
            "hardware_catalog, and software_catalog executes in offline stdlib "
            "verification."
        ),
        "evidence_ref": "docs/security/architecture.md",
        "contract_keyword": "Row-Level Security (RLS)",
    },
    {
        "capability_id": "UNEXERCISED-HOST-PLATFORM-COLLECTOR-PROBES",
        "area": "non_host_platform_collector_probes",
        "status": "not_supported",
        "detail": (
            "OS-specific hardware and software probe drivers across linux, macos, "
            "windows, and android are not executed on the test host offline; "
            "platform_family vocabulary validation runs against synthetic events."
        ),
        "evidence_ref": "docs/security/architecture.md",
        "contract_keyword": "capability_unavailable",
    },
    {
        "capability_id": "UNEXERCISED-OBSERVED-FLEET-ALERT-THRESHOLDS",
        "area": "production_fleet_alert_thresholds",
        "status": "unknown",
        "detail": (
            "Operational alert thresholds and live fleet cohort distributions "
            "cannot be derived from synthetic offline fixtures and remain "
            "explicitly unknown until observed in production."
        ),
        "evidence_ref": "docs/architecture/contracts/e12-19-observability-metrics.md",
        "contract_keyword": "no alert thresholds (to be set from observed data",
    },
    {
        "capability_id": "UNEXERCISED-COMPUTE-PARTICIPATION-OPT-IN",
        "area": "compute_workload_opt_in_execution",
        "status": "not_supported",
        "detail": (
            "Compute participation remains disabled by default "
            "(operational_approval_granted=false, passive_discovery_only=true) "
            "and is never enabled or dispatched by telemetry checks."
        ),
        "evidence_ref": "docs/security/architecture.md",
        "contract_keyword": "capabilities.compute_participation",
    },
)


def _load_unique_module(unique_name: str, path: Path) -> Any:
    """Load a Python module by path with a unique sys.modules registration first."""
    if unique_name in sys.modules:
        return sys.modules[unique_name]
    spec = importlib.util.spec_from_file_location(unique_name, path)
    assert spec is not None and spec.loader is not None, f"Cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT_T01 = _load_unique_module(PARENT_T01_KEY, PARENT_T01_PATH)
FIXTURE: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
DOC_TEXT: str = DOC_PATH.read_text(encoding="utf-8")
SENTINELS: tuple[str, ...] = tuple(s["value"] for s in FIXTURE["pii_sentinels"])
COUNTERS_BY_NAME: dict[str, dict[str, Any]] = {c["name"]: c for c in FIXTURE["counters"]}


def _top_level_imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    imports: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            imports.add(node.module.split(".", 1)[0])
    return imports


def _base_labels_for(counter_name: str, *, cohort_size: int = 25) -> dict[str, str]:
    """Return a valid finite label dict matching the counter's allowed_labels."""
    spec = COUNTERS_BY_NAME[counter_name]
    bucket = PARENT_T01._cohort_bucket_for(cohort_size)
    defaults = {
        "component": "collector" if "collector" in counter_name else (
            "ingest" if ("ingest" in counter_name or "latency" in counter_name) else (
                "matcher" if "match" in counter_name else "exporter"
            )
        ),
        "platform_family": "linux",
        "outcome": "success",
        "latency_bucket": "le_0.5s",
        "window_interval": f"{spec['aggregation_interval_seconds']}s",
        "cohort_size_bucket": bucket or "10-49",
    }
    return {key: defaults[key] for key in spec["allowed_labels"]}


def _sha256_hex(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _parse_forbidden_labels_section(doc_text: str) -> list[str]:
    marker = "### Forbidden identifying and free-form labels"
    section = doc_text.split(marker, 1)[1].split("## 4.", 1)[0]
    return re.findall(r"`([a-z0-9_]+)`", section)


def _assert_sink_clean(sink: Any, extra_forbidden_tokens: tuple[str, ...] = ()) -> None:
    """Assert emitted payloads never expose PII, device details, or forbidden keys."""
    dump = sink.serialized_dump()
    assert not PARENT_T01.UUID_RE.search(dump)
    assert not PARENT_T01.EMAIL_RE.search(dump)
    assert not PARENT_T01.IPV4_RE.search(dump)
    assert not PARENT_T01.LONG_HEX_RE.search(dump)
    lowered = dump.lower()
    for sentinel in SENTINELS:
        assert sentinel.lower() not in lowered, sentinel
    for token in extra_forbidden_tokens:
        assert token.lower() not in lowered, token
    for item in sink.emitted:
        assert set(item.keys()) == {
            "counter",
            "labels",
            "value",
            "aggregation_interval_seconds",
        }
        assert "cohort_size" not in item
        for key in item["labels"]:
            assert key not in set(FIXTURE["forbidden_label_keys"])
        if "cohort_size_bucket" in item["labels"]:
            assert item["labels"]["cohort_size_bucket"] in {"10-49", "50-249", "250+"}


# --- 1. Artifact layout, stdlib purity, and pinned-digest non-mutation -------


def test_required_artifacts_exist_and_no_package_inits() -> None:
    for path in (
        PARENT_T01_PATH,
        SIBLING_ST01_PATH,
        FIXTURE_PATH,
        DOC_PATH,
        SECURITY_ARCH_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        E12_19_DOC_PATH,
        ST02_PROMPT_PATH,
        E20_WP12_RECEIPT_PATH,
    ):
        assert path.is_file(), path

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


def test_stdlib_only_offline_imports_and_no_network_db_subprocess() -> None:
    this_imports = _top_level_imports(Path(__file__))
    parent_imports = _top_level_imports(PARENT_T01_PATH)
    sibling_imports = _top_level_imports(SIBLING_ST01_PATH)

    assert not (this_imports & FORBIDDEN_RUNTIME_IMPORTS), this_imports & FORBIDDEN_RUNTIME_IMPORTS
    assert not (parent_imports & FORBIDDEN_RUNTIME_IMPORTS), parent_imports & FORBIDDEN_RUNTIME_IMPORTS
    assert not (sibling_imports & FORBIDDEN_RUNTIME_IMPORTS), sibling_imports & FORBIDDEN_RUNTIME_IMPORTS
    assert this_imports <= ALLOWED_TEST_IMPORTS, this_imports - ALLOWED_TEST_IMPORTS


def test_pinned_docs_fixtures_and_e20_wp12_receipt_digest_intact() -> None:
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    for ref in (WORK_ITEM_ID, PARENT_WORK_ITEM_ID, SIBLING_WORK_ITEM_ID):
        assert ref in FIXTURE["issue_refs"]

    rendered = FIXTURE_PATH.read_text(encoding="utf-8")
    for rx in SECRET_PATTERNS:
        assert not rx.search(rendered), rx.pattern

    assert f"#{ISSUE_NUMBER}" in DOC_TEXT
    assert WORK_ITEM_ID in DOC_TEXT
    assert "min_cohort_size = 10" in DOC_TEXT
    assert "max_series = 128" in DOC_TEXT
    assert "suppressed_sparse_cohort" in DOC_TEXT
    assert "series_budget_exhausted" in DOC_TEXT
    assert "series_overflow_count" in DOC_TEXT

    doc_forbidden = _parse_forbidden_labels_section(DOC_TEXT)
    assert doc_forbidden == FIXTURE["forbidden_label_keys"]

    receipt = json.loads(E20_WP12_RECEIPT_PATH.read_text(encoding="utf-8"))
    pinned = receipt["input_digests"]["docs/security/telemetry.md"]
    assert pinned == f"sha256:{_sha256_hex(DOC_PATH)}"
    assert receipt["operational_approval_granted"] is False
    assert receipt["architectural_invariants"]["passive_discovery_separate_from_compute_opt_in"] is True


# --- 2. Bounded label domains and fail-closed rejection --------------------


def test_entire_finite_label_vocabulary_accepted_within_counter_domains() -> None:
    vocab = FIXTURE["label_vocabulary"]
    exporter = PARENT_T01.PrivacySafeTelemetryExporter(
        FIXTURE, control_state="enabled", sentinels=SENTINELS
    )

    for component in vocab["component"]:
        for platform in vocab["platform_family"]:
            labels = _base_labels_for("uad_telemetry_collector_runs_total", cohort_size=15)
            labels["component"] = component
            labels["platform_family"] = platform
            assert exporter.record(
                {
                    "counter": "uad_telemetry_collector_runs_total",
                    "cohort_size": 15,
                    "value": 15,
                    "labels": labels,
                }
            ) == ("accepted", "ok")

    for outcome in vocab["outcome"]:
        labels = _base_labels_for("uad_telemetry_ingest_batches_total", cohort_size=50)
        labels["outcome"] = outcome
        assert exporter.record(
            {
                "counter": "uad_telemetry_ingest_batches_total",
                "cohort_size": 50,
                "value": 50,
                "labels": labels,
            }
        ) == ("accepted", "ok")

    for bucket in vocab["latency_bucket"]:
        labels = _base_labels_for("uad_telemetry_stage_latency_bucket", cohort_size=250)
        labels["latency_bucket"] = bucket
        assert exporter.record(
            {
                "counter": "uad_telemetry_stage_latency_bucket",
                "cohort_size": 250,
                "value": 250,
                "labels": labels,
            }
        ) == ("accepted", "ok")

    for interval in vocab["window_interval"]:
        labels = _base_labels_for("uad_telemetry_export_suppressed_total", cohort_size=20)
        labels["window_interval"] = interval
        assert exporter.record(
            {
                "counter": "uad_telemetry_export_suppressed_total",
                "cohort_size": 20,
                "value": 1,
                "labels": labels,
            }
        ) == ("accepted", "ok")

    _assert_sink_clean(exporter.sink)


@pytest.mark.parametrize(
    ("counter_name", "disallowed_key", "disallowed_val"),
    [
        ("uad_telemetry_ingest_batches_total", "platform_family", "linux"),
        ("uad_telemetry_match_outcomes_total", "platform_family", "macos"),
        ("uad_telemetry_stage_latency_bucket", "platform_family", "windows"),
        ("uad_telemetry_export_suppressed_total", "platform_family", "linux"),
        ("uad_telemetry_collector_runs_total", "latency_bucket", "le_0.1s"),
        ("uad_telemetry_ingest_batches_total", "latency_bucket", "le_1s"),
        ("uad_telemetry_match_outcomes_total", "latency_bucket", "gt_120s"),
        ("uad_telemetry_export_suppressed_total", "latency_bucket", "le_0.1s"),
        ("uad_telemetry_export_suppressed_total", "cohort_size_bucket", "10-49"),
        ("uad_telemetry_stage_latency_bucket", "outcome", "success"),
    ],
)
def test_cross_counter_disallowed_labels_rejected_fail_closed(
    counter_name: str,
    disallowed_key: str,
    disallowed_val: str,
) -> None:
    exporter = PARENT_T01.PrivacySafeTelemetryExporter(
        FIXTURE, control_state="enabled", sentinels=SENTINELS
    )
    labels = _base_labels_for(counter_name, cohort_size=25)
    labels[disallowed_key] = disallowed_val
    decision, reason = exporter.record(
        {
            "counter": counter_name,
            "cohort_size": 25,
            "value": 1,
            "labels": labels,
        }
    )
    assert (decision, reason) == ("rejected", "unsupported_label_key")
    assert exporter.sink.emitted == []
    assert exporter.series == {}


@pytest.mark.parametrize("label_key", list(FIXTURE["label_vocabulary"].keys()))
@pytest.mark.parametrize(
    "bad_value",
    [
        "",
        " ",
        "LINUX",
        "free-form-custom-value",
        "success_extra",
        None,
        123,
        ["linux"],
        {"nested": "value"},
    ],
)
def test_unsupported_label_values_never_coerced_to_other(
    label_key: str,
    bad_value: Any,
) -> None:
    counter_for_key = (
        "uad_telemetry_stage_latency_bucket"
        if label_key == "latency_bucket"
        else "uad_telemetry_collector_runs_total"
    )
    exporter = PARENT_T01.PrivacySafeTelemetryExporter(
        FIXTURE, control_state="enabled", sentinels=SENTINELS
    )
    labels = _base_labels_for(counter_for_key, cohort_size=25)
    labels[label_key] = bad_value
    decision, reason = exporter.record(
        {
            "counter": counter_for_key,
            "cohort_size": 25,
            "value": 1,
            "labels": labels,
        }
    )
    assert decision == "rejected"
    assert reason == "unsupported_label_value"
    assert exporter.sink.emitted == []


@pytest.mark.parametrize("forbidden_key", FIXTURE["forbidden_label_keys"])
def test_forbidden_identifying_label_keys_always_rejected(forbidden_key: str) -> None:
    exporter = PARENT_T01.PrivacySafeTelemetryExporter(
        FIXTURE, control_state="enabled", sentinels=SENTINELS
    )
    labels = _base_labels_for("uad_telemetry_collector_runs_total", cohort_size=25)
    labels[forbidden_key] = "synthetic-placeholder"
    decision, reason = exporter.record(
        {
            "counter": "uad_telemetry_collector_runs_total",
            "cohort_size": 25,
            "value": 1,
            "labels": labels,
        }
    )
    assert (decision, reason) == ("rejected", "forbidden_identifying_label")
    assert exporter.sink.emitted == []


def test_malformed_candidates_and_unknown_counters_rejected_fail_closed() -> None:
    exporter = PARENT_T01.PrivacySafeTelemetryExporter(
        FIXTURE, control_state="enabled", sentinels=SENTINELS
    )
    valid_labels = _base_labels_for("uad_telemetry_collector_runs_total", cohort_size=25)

    malformed_cases: list[tuple[dict[str, Any], str]] = [
        (
            {
                "counter": "uad_telemetry_unlisted_metric",
                "cohort_size": 25,
                "value": 1,
                "labels": valid_labels,
            },
            "unknown_counter",
        ),
        (
            {
                "counter": "",
                "cohort_size": 25,
                "value": 1,
                "labels": valid_labels,
            },
            "unknown_counter",
        ),
        (
            {
                "counter": "uad_telemetry_collector_runs_total",
                "cohort_size": 25,
                "value": -1,
                "labels": valid_labels,
            },
            "invalid_counter_value",
        ),
        (
            {
                "counter": "uad_telemetry_collector_runs_total",
                "cohort_size": 25,
                "value": True,
                "labels": valid_labels,
            },
            "invalid_counter_value",
        ),
        (
            {
                "counter": "uad_telemetry_collector_runs_total",
                "cohort_size": 25,
                "value": 1.5,
                "labels": valid_labels,
            },
            "invalid_counter_value",
        ),
        (
            {
                "counter": "uad_telemetry_collector_runs_total",
                "cohort_size": -1,
                "value": 1,
                "labels": valid_labels,
            },
            "invalid_cohort_size",
        ),
        (
            {
                "counter": "uad_telemetry_collector_runs_total",
                "cohort_size": True,
                "value": 1,
                "labels": valid_labels,
            },
            "invalid_cohort_size",
        ),
        (
            {
                "counter": "uad_telemetry_collector_runs_total",
                "cohort_size": 25,
                "value": 1,
                "labels": ["not", "a", "dict"],
            },
            "invalid_labels",
        ),
        (
            {
                "counter": "uad_telemetry_collector_runs_total",
                "cohort_size": 25,
                "value": 1,
                "labels": {"component": "collector", "platform_family": "linux"},
            },
            "missing_required_labels",
        ),
        (
            {
                "counter": "uad_telemetry_collector_runs_total",
                "cohort_size": 25,
                "value": 1,
                "labels": valid_labels,
                "unexpected_extra": "synthetic-extra",
            },
            "pii_sentinel_or_extra_field_rejected",
        ),
    ]

    for candidate, expected_reason in malformed_cases:
        decision, reason = exporter.record(candidate)
        assert decision == "rejected", candidate
        assert reason == expected_reason, candidate

    assert exporter.sink.emitted == []
    assert exporter.series == {}


# --- 3. Sparse cohort suppression & coarse bucketing -----------------------


@pytest.mark.parametrize("sparse_size", [0, 1, 2, 5, 8, 9])
def test_sparse_cohorts_below_min_cohort_size_10_suppressed(sparse_size: int) -> None:
    exporter = PARENT_T01.PrivacySafeTelemetryExporter(
        FIXTURE, control_state="enabled", sentinels=SENTINELS
    )
    assert exporter.min_cohort_size == 10

    labels = _base_labels_for("uad_telemetry_collector_runs_total", cohort_size=10)
    decision, reason = exporter.record(
        {
            "counter": "uad_telemetry_collector_runs_total",
            "cohort_size": sparse_size,
            "value": max(1, sparse_size),
            "labels": labels,
        }
    )
    assert (decision, reason) == ("suppressed", "suppressed_sparse_cohort")
    assert exporter.suppressed_sparse_count == 1
    assert exporter.sink.emitted == []
    assert exporter.series == {}


@pytest.mark.parametrize(
    ("cohort_size", "expected_bucket", "wrong_buckets"),
    [
        (10, "10-49", ("50-249", "250+")),
        (49, "10-49", ("50-249", "250+")),
        (50, "50-249", ("10-49", "250+")),
        (249, "50-249", ("10-49", "250+")),
        (250, "250+", ("10-49", "50-249")),
        (1200, "250+", ("10-49", "50-249")),
    ],
)
def test_cohort_bucket_boundaries_and_mismatch_rejection(
    cohort_size: int,
    expected_bucket: str,
    wrong_buckets: tuple[str, ...],
) -> None:
    exporter = PARENT_T01.PrivacySafeTelemetryExporter(
        FIXTURE, control_state="enabled", sentinels=SENTINELS
    )

    for wrong in wrong_buckets:
        bad_labels = _base_labels_for("uad_telemetry_match_outcomes_total", cohort_size=cohort_size)
        bad_labels["cohort_size_bucket"] = wrong
        d_bad, r_bad = exporter.record(
            {
                "counter": "uad_telemetry_match_outcomes_total",
                "cohort_size": cohort_size,
                "value": cohort_size,
                "labels": bad_labels,
            }
        )
        assert (d_bad, r_bad) == ("rejected", "cohort_bucket_mismatch")
    assert exporter.sink.emitted == []

    good_labels = _base_labels_for("uad_telemetry_match_outcomes_total", cohort_size=cohort_size)
    assert good_labels["cohort_size_bucket"] == expected_bucket
    d_ok, r_ok = exporter.record(
        {
            "counter": "uad_telemetry_match_outcomes_total",
            "cohort_size": cohort_size,
            "value": cohort_size,
            "labels": good_labels,
        }
    )
    assert (d_ok, r_ok) == ("accepted", "ok")
    assert len(exporter.sink.emitted) == 1
    assert exporter.sink.emitted[0]["labels"]["cohort_size_bucket"] == expected_bucket
    _assert_sink_clean(exporter.sink)


# --- 4. Privacy budget & bounded cardinality (1,000+ invented IDs) ---------


def test_thousand_invented_ids_across_all_vectors_keep_zero_series() -> None:
    flood_spec = FIXTURE["cardinality_flood_spec"]
    invented_count = int(flood_spec["invented_id_count"])
    max_allowed = int(flood_spec["max_allowed_series"])
    prefix = str(flood_spec["invented_id_prefix"])
    assert invented_count == 1000
    assert max_allowed == 128

    exporter = PARENT_T01.PrivacySafeTelemetryExporter(
        FIXTURE, control_state="enabled", sentinels=SENTINELS
    )
    assert exporter.max_series == max_allowed

    invented_ids = [f"{prefix}{idx:04d}" for idx in range(invented_count)]
    for idx, invented_id in enumerate(invented_ids):
        # Vector 1: invented ID as a finite-domain label value
        val_labels = _base_labels_for("uad_telemetry_collector_runs_total", cohort_size=25)
        val_labels["platform_family"] = invented_id
        d1, r1 = exporter.record(
            {
                "counter": "uad_telemetry_collector_runs_total",
                "cohort_size": 25,
                "value": 1,
                "labels": val_labels,
            }
        )
        assert (d1, r1) == ("rejected", "unsupported_label_value")

        # Vector 2: invented ID as an arbitrary extra label key
        key_labels = _base_labels_for("uad_telemetry_ingest_batches_total", cohort_size=25)
        key_labels[f"invented_unit_{idx:04d}"] = invented_id
        d2, r2 = exporter.record(
            {
                "counter": "uad_telemetry_ingest_batches_total",
                "cohort_size": 25,
                "value": 1,
                "labels": key_labels,
            }
        )
        assert (d2, r2) == ("rejected", "unsupported_label_key")

        # Vector 3: invented ID as an unlisted counter name
        d3, r3 = exporter.record(
            {
                "counter": f"uad_telemetry_{invented_id}",
                "cohort_size": 25,
                "value": 1,
                "labels": _base_labels_for("uad_telemetry_collector_runs_total", cohort_size=25),
            }
        )
        assert (d3, r3) == ("rejected", "unknown_counter")

        # Vector 4: invented ID smuggled as an extra top-level payload field
        d4, r4 = exporter.record(
            {
                "counter": "uad_telemetry_match_outcomes_total",
                "cohort_size": 25,
                "value": 1,
                "labels": _base_labels_for("uad_telemetry_match_outcomes_total", cohort_size=25),
                "unit_marker": invented_id,
            }
        )
        assert (d4, r4) == ("rejected", "pii_sentinel_or_extra_field_rejected")

    assert len(exporter.series) == 0
    assert len(exporter.sink.emitted) == 0
    assert exporter.rejected_count == invented_count * 4
    dump = exporter.sink.serialized_dump()
    for invented_id in invented_ids:
        assert invented_id not in dump


def test_max_series_128_cap_enforced_with_overflow_accounting_and_existing_updates() -> None:
    exporter = PARENT_T01.PrivacySafeTelemetryExporter(
        FIXTURE, control_state="enabled", sentinels=SENTINELS
    )
    vocab = FIXTURE["label_vocabulary"]
    cohort_by_bucket = {"10-49": 25, "50-249": 100, "250+": 300}

    first_accepted_event: dict[str, Any] | None = None
    accepted_count = 0
    overflow_count = 0

    # 5 platforms * 6 outcomes * 2 intervals * 3 cohort buckets = 180 distinct valid series (> 128)
    for platform in vocab["platform_family"]:
        for outcome in vocab["outcome"]:
            for window_interval in vocab["window_interval"]:
                for cohort_bucket in vocab["cohort_size_bucket"]:
                    event = {
                        "counter": "uad_telemetry_collector_runs_total",
                        "cohort_size": cohort_by_bucket[cohort_bucket],
                        "value": 10,
                        "labels": {
                            "component": "collector",
                            "platform_family": platform,
                            "outcome": outcome,
                            "window_interval": window_interval,
                            "cohort_size_bucket": cohort_bucket,
                        },
                    }
                    decision, reason = exporter.record(event)
                    if accepted_count < 128:
                        assert (decision, reason) == ("accepted", "ok")
                        accepted_count += 1
                        if first_accepted_event is None:
                            first_accepted_event = copy.deepcopy(event)
                    else:
                        assert (decision, reason) == ("rejected", "series_budget_exhausted")
                        overflow_count += 1

    assert accepted_count == 128
    assert overflow_count == 180 - 128 == 52
    assert len(exporter.series) == 128
    assert exporter.series_overflow_count == 52
    assert len(exporter.sink.emitted) == 128

    # Adding a different counter's new series while at 128 cap also fails closed
    d_extra, r_extra = exporter.record(
        {
            "counter": "uad_telemetry_export_suppressed_total",
            "cohort_size": 25,
            "value": 5,
            "labels": _base_labels_for("uad_telemetry_export_suppressed_total", cohort_size=25),
        }
    )
    assert (d_extra, r_extra) == ("rejected", "series_budget_exhausted")
    assert len(exporter.series) == 128
    assert exporter.series_overflow_count == 53

    # Updating an already-registered series within the 128 cap still succeeds
    assert first_accepted_event is not None
    d_existing, r_existing = exporter.record(first_accepted_event)
    assert (d_existing, r_existing) == ("accepted", "ok")
    assert len(exporter.series) == 128
    first_key = (
        first_accepted_event["counter"],
        tuple(sorted(first_accepted_event["labels"].items())),
    )
    assert exporter.series[first_key] == 20
    _assert_sink_clean(exporter.sink)


# --- 5. PII sentinel, pattern scanner, and inventory separation ------------


def test_pii_sentinels_and_pattern_variants_blocked_everywhere() -> None:
    exporter = PARENT_T01.PrivacySafeTelemetryExporter(
        FIXTURE, control_state="enabled", sentinels=SENTINELS
    )
    # Seed one clean payload so sink is non-empty during dump scans
    assert exporter.record(
        {
            "counter": "uad_telemetry_collector_runs_total",
            "cohort_size": 25,
            "value": 25,
            "labels": _base_labels_for("uad_telemetry_collector_runs_total", cohort_size=25),
        }
    ) == ("accepted", "ok")

    pattern_samples = [
        ("uuid_upper", "AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE"),
        ("email_mixed", "Synthetic.Operator@Example.Invalid"),
        ("ipv4_rfc5737", "203.0.113.77"),
        ("long_hex_32", "0123456789abcdef0123456789abcdef"),
        *[
            (s["sentinel_id"], s["value"].upper())
            for s in FIXTURE["pii_sentinels"]
        ],
    ]
    for sample_id, sample_val in pattern_samples:
        bad_labels = _base_labels_for("uad_telemetry_collector_runs_total", cohort_size=25)
        bad_labels["platform_family"] = sample_val
        d1, _ = exporter.record(
            {
                "counter": "uad_telemetry_collector_runs_total",
                "cohort_size": 25,
                "value": 1,
                "labels": bad_labels,
            }
        )
        assert d1 == "rejected", sample_id

        d2, _ = exporter.record(
            {
                "counter": "uad_telemetry_collector_runs_total",
                "cohort_size": 25,
                "value": 1,
                "labels": _base_labels_for("uad_telemetry_collector_runs_total", cohort_size=25),
                "raw_value": sample_val,
            }
        )
        assert d2 == "rejected", sample_id

    assert len(exporter.sink.emitted) == 1
    _assert_sink_clean(
        exporter.sink,
        extra_forbidden_tokens=tuple(val for _, val in pattern_samples),
    )


def test_telemetry_controls_orthogonal_to_authorized_user_data_inventory() -> None:
    device_uuid = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
    tenant_id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"

    for case in FIXTURE["control_cases"]:
        snapshot = copy.deepcopy(case)
        exporter = PARENT_T01.PrivacySafeTelemetryExporter(
            FIXTURE,
            control_state=case["control_state"],
            sentinels=SENTINELS,
        )
        assert exporter.effective_state == case["expected_effective_state"]

        # Record a sparse cohort and a valid cohort; sparse never emits even when enabled
        sparse_decision, sparse_reason = exporter.record(
            {
                "counter": "uad_telemetry_collector_runs_total",
                "cohort_size": 3,
                "value": 3,
                "labels": _base_labels_for("uad_telemetry_collector_runs_total", cohort_size=10),
            }
        )
        if exporter.effective_state == "disabled":
            assert sparse_decision == "omitted"
        else:
            assert (sparse_decision, sparse_reason) == ("suppressed", "suppressed_sparse_cohort")

        inv_ok = PARENT_T01.collect_authorized_inventory(
            consent_active=True,
            telemetry_state=str(case["control_state"]),
            device_uuid=device_uuid,
            tenant_id=tenant_id,
            observed_items=9,
        )
        assert inv_ok["collection"] == "user_data"
        assert inv_ok["decision"] == "accepted"

        inv_denied = PARENT_T01.collect_authorized_inventory(
            consent_active=False,
            telemetry_state=str(case["control_state"]),
            device_uuid=device_uuid,
            tenant_id=tenant_id,
            observed_items=9,
        )
        assert (inv_denied["decision"], inv_denied["reason"]) == ("denied", "consent_absent")

        _assert_sink_clean(exporter.sink, extra_forbidden_tokens=(device_uuid, tenant_id))
        assert case == snapshot


# --- 6. Scoped verification report & explicit unexercised capabilities -----


def collect_unexercised_capabilities() -> list[dict[str, str]]:
    """Return explicit unexercised capability records for offline verification."""
    return [dict(item) for item in UNEXERCISED_CAPABILITIES]


def build_contract_verification_report() -> dict[str, Any]:
    """Replay ST02 checks in-memory and emit a deterministic verification summary."""
    pre_hashes = {
        "telemetry_doc": _sha256_hex(DOC_PATH),
        "telemetry_fixture": _sha256_hex(FIXTURE_PATH),
        "parent_t01": _sha256_hex(PARENT_T01_PATH),
        "sibling_st01": _sha256_hex(SIBLING_ST01_PATH),
        "e20_wp12_receipt": _sha256_hex(E20_WP12_RECEIPT_PATH),
    }

    exporter = PARENT_T01.PrivacySafeTelemetryExporter(
        FIXTURE, control_state="enabled", sentinels=SENTINELS
    )
    fixture_case_results: list[dict[str, Any]] = []
    for case in FIXTURE["label_and_payload_cases"]:
        candidate: dict[str, Any] = {
            "counter": case["counter"],
            "cohort_size": case["cohort_size"],
            "value": case["value"],
            "labels": case["labels"],
        }
        if "extra_payload" in case:
            candidate.update(case["extra_payload"])
        decision, reason = exporter.record(candidate)
        fixture_case_results.append(
            {
                "case_id": case["case_id"],
                "passed": (
                    decision == case["expected"]["decision"]
                    and reason == case["expected"]["reason"]
                ),
            }
        )
    _assert_sink_clean(exporter.sink)

    # Replay 1,000 invented IDs in report verification
    flood_exporter = PARENT_T01.PrivacySafeTelemetryExporter(
        FIXTURE, control_state="enabled", sentinels=SENTINELS
    )
    flood_spec = FIXTURE["cardinality_flood_spec"]
    prefix = str(flood_spec["invented_id_prefix"])
    flood_count = int(flood_spec["invented_id_count"])
    for idx in range(flood_count):
        bad_labels = _base_labels_for("uad_telemetry_collector_runs_total", cohort_size=25)
        bad_labels["platform_family"] = f"{prefix}{idx:04d}"
        d, r = flood_exporter.record(
            {
                "counter": "uad_telemetry_collector_runs_total",
                "cohort_size": 25,
                "value": 1,
                "labels": bad_labels,
            }
        )
        assert (d, r) == ("rejected", "unsupported_label_value")

    post_hashes = {
        "telemetry_doc": _sha256_hex(DOC_PATH),
        "telemetry_fixture": _sha256_hex(FIXTURE_PATH),
        "parent_t01": _sha256_hex(PARENT_T01_PATH),
        "sibling_st01": _sha256_hex(SIBLING_ST01_PATH),
        "e20_wp12_receipt": _sha256_hex(E20_WP12_RECEIPT_PATH),
    }

    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "work_package": WP_ID,
        "work_package_issue": WP_ISSUE_NUMBER,
        "invariant": PACKAGE_INVARIANT,
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "passive_discovery_only": True,
        "operational_approval_granted": False,
        "pinned_artifacts_unmutated": pre_hashes == post_hashes,
        "all_passed": all(r["passed"] for r in fixture_case_results)
        and len(flood_exporter.series) == 0
        and len(flood_exporter.sink.emitted) == 0,
        "exercised": {
            "fixture_label_and_payload_cases": len(fixture_case_results),
            "control_cases": len(FIXTURE["control_cases"]),
            "forbidden_label_keys": len(FIXTURE["forbidden_label_keys"]),
            "pii_sentinels": len(FIXTURE["pii_sentinels"]),
            "invented_id_flood_count": flood_count,
            "max_series_cap": int(flood_spec["max_allowed_series"]),
            "min_cohort_size": int(FIXTURE["telemetry_controls"]["min_cohort_size"]),
        },
        "unexercised_capabilities": collect_unexercised_capabilities(),
    }


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == WORK_ITEM_ID
    assert report["issue"] == ISSUE_NUMBER
    assert report["parent_work_item"] == PARENT_WORK_ITEM_ID
    assert report["parent_issue"] == PARENT_ISSUE_NUMBER
    assert report["sibling_work_item"] == SIBLING_WORK_ITEM_ID
    assert report["sibling_issue"] == SIBLING_ISSUE_NUMBER
    assert report["work_package"] == WP_ID
    assert report["work_package_issue"] == WP_ISSUE_NUMBER
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["passive_discovery_only"] is True
    assert report["operational_approval_granted"] is False
    assert report["pinned_artifacts_unmutated"] is True
    assert report["all_passed"] is True
    assert report["exercised"] == {
        "fixture_label_and_payload_cases": 19,
        "control_cases": 6,
        "forbidden_label_keys": 19,
        "pii_sentinels": 8,
        "invented_id_flood_count": 1000,
        "max_series_cap": 128,
        "min_cohort_size": 10,
    }

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES) == 5
    assert {item["status"] for item in unexercised} == {
        "not_run",
        "unknown",
        "not_supported",
    }

    seen_ids: set[str] = set()
    for item in unexercised:
        cid = item["capability_id"]
        assert cid.startswith("UNEXERCISED-")
        assert cid not in seen_ids
        seen_ids.add(cid)
        assert item["area"]
        assert item["detail"]
        evidence_path = ROOT / item["evidence_ref"]
        assert evidence_path.is_file(), item["evidence_ref"]
        assert item["contract_keyword"] in evidence_path.read_text(encoding="utf-8"), cid
