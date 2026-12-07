"""Privacy-safe usage telemetry contract and acceptance tests (#1210 / UAD-E16-WP08-T01).

Covers UAD-E16-WP08 (#1194), UAD-E16-WP08-T01 (#1210), ST01 (#1229), and
ST02 (#1230) using Python 3.12+ standard library only and synthetic fixtures:
  - Product health counters stay strictly separate from user_data inventory
    and hardware/software catalogs.
  - Export schema enforces a finite label vocabulary and counter allowlist;
    unsupported/identifying/free-form labels and raw evidence are rejected.
  - Telemetry states (disabled, missing, sampled, enabled) behave
    deterministically, and disabled/missing telemetry never blocks authorized
    inventory collection.
  - Emitted payloads captured in an in-memory sink never contain fictional PII
    sentinels, UUIDs, serials, hostnames, emails, IPs, or device-level detail.
  - Sparse cohorts (< min_cohort_size) are suppressed, and feeding 1,000
    invented IDs keeps series cardinality strictly bounded.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]  # docs/security -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "telemetry.json"
TELEMETRY_DOC = ROOT / "docs" / "security" / "telemetry.md"

UUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
LONG_HEX_RE = re.compile(r"\b[0-9a-fA-F]{32,}\b")


def _fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _cohort_bucket_for(cohort_size: int) -> str | None:
    if cohort_size < 10:
        return None
    if cohort_size <= 49:
        return "10-49"
    if cohort_size <= 249:
        return "50-249"
    return "250+"


def _contains_identifying_pattern(text: str, extra_sentinels: tuple[str, ...] = ()) -> bool:
    for pattern in (UUID_RE, EMAIL_RE, IPV4_RE, LONG_HEX_RE):
        if pattern.search(text):
            return True
    lowered = text.lower()
    for sentinel in extra_sentinels:
        if sentinel and sentinel.lower() in lowered:
            return True
    return False


@dataclass
class MemoryTelemetrySink:
    """In-memory sink capturing serialized privacy-safe telemetry payloads."""

    emitted: list[dict[str, Any]] = field(default_factory=list)

    def write(self, payload: dict[str, Any]) -> None:
        # Store deep-cloned JSON-safe payload
        self.emitted.append(json.loads(json.dumps(payload, sort_keys=True)))

    def serialized_dump(self) -> str:
        return json.dumps(self.emitted, sort_keys=True)


def collect_authorized_inventory(
    *,
    consent_active: bool,
    telemetry_state: str,
    device_uuid: str,
    tenant_id: str,
    observed_items: int,
) -> dict[str, Any]:
    """Simulate authorized passive inventory collection into user_data.

    Telemetry control state (disabled, missing, sampled, enabled) never
    blocks authorized user_data inventory collection.
    """
    del telemetry_state  # telemetry control state is orthogonal to inventory authorization
    if not consent_active:
        return {"collection": "user_data", "decision": "denied", "reason": "consent_absent"}
    return {
        "collection": "user_data",
        "decision": "accepted",
        "reason": "ok",
        "tenant_id": tenant_id,
        "device_uuid": device_uuid,
        "observed_items": observed_items,
    }


class PrivacySafeTelemetryExporter:
    """Bounded, finite-vocabulary operational telemetry gate and exporter."""

    def __init__(
        self,
        spec: dict[str, Any],
        *,
        control_state: str | None = None,
        sink: MemoryTelemetrySink | None = None,
        sentinels: tuple[str, ...] = (),
    ) -> None:
        self._controls = spec["telemetry_controls"]
        self._counters = {c["name"]: c for c in spec["counters"]}
        self._vocab: dict[str, set[str]] = {
            key: set(values) for key, values in spec["label_vocabulary"].items()
        }
        self._forbidden_keys = set(spec["forbidden_label_keys"])
        self._sentinels = sentinels
        self._sink = sink if sink is not None else MemoryTelemetrySink()

        raw_state = self._controls["default_state"] if control_state is None else control_state
        # Missing or unrecognized control state fails closed to disabled.
        self.effective_state = "disabled" if raw_state in ("disabled", "missing") else raw_state
        if self.effective_state not in ("disabled", "sampled", "enabled"):
            self.effective_state = "disabled"

        self.min_cohort_size = int(self._controls["min_cohort_size"])
        self.max_series = int(self._controls["max_series"])
        self.sample_rate = float(self._controls["sample_rate"])

        self.series: dict[tuple[str, tuple[tuple[str, str], ...]], int] = {}
        self.suppressed_sparse_count = 0
        self.rejected_count = 0
        self.series_overflow_count = 0
        self._sample_seq = 0

    @property
    def sink(self) -> MemoryTelemetrySink:
        return self._sink

    def record(self, candidate: dict[str, Any]) -> tuple[str, str]:
        """Validate and emit one candidate operational telemetry aggregate."""
        if self.effective_state == "disabled":
            return "omitted", self._controls.get("default_state", "disabled")

        allowed_top_keys = {"counter", "cohort_size", "value", "labels", "window_interval"}
        extra_keys = set(candidate) - allowed_top_keys
        if extra_keys:
            self.rejected_count += 1
            return "rejected", "pii_sentinel_or_extra_field_rejected"

        # Scan full candidate JSON for identifying patterns / PII sentinels
        if _contains_identifying_pattern(json.dumps(candidate, sort_keys=True), self._sentinels):
            self.rejected_count += 1
            # Check if a forbidden identifying label key was supplied first for exact reason reporting
            labels_obj = candidate.get("labels")
            if isinstance(labels_obj, dict) and (set(labels_obj) & self._forbidden_keys):
                return "rejected", "forbidden_identifying_label"
            return "rejected", "pii_sentinel_or_extra_field_rejected"

        counter_name = candidate.get("counter")
        counter_spec = self._counters.get(counter_name)
        if counter_spec is None:
            self.rejected_count += 1
            return "rejected", "unknown_counter"

        value = candidate.get("value")
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            self.rejected_count += 1
            return "rejected", "invalid_counter_value"

        cohort_size = candidate.get("cohort_size")
        if isinstance(cohort_size, bool) or not isinstance(cohort_size, int) or cohort_size < 0:
            self.rejected_count += 1
            return "rejected", "invalid_cohort_size"

        labels = candidate.get("labels")
        if not isinstance(labels, dict):
            self.rejected_count += 1
            return "rejected", "invalid_labels"

        for key, val in labels.items():
            if key in self._forbidden_keys:
                self.rejected_count += 1
                return "rejected", "forbidden_identifying_label"
            if key not in counter_spec["allowed_labels"] or key not in self._vocab:
                self.rejected_count += 1
                return "rejected", "unsupported_label_key"
            if not isinstance(val, str) or val not in self._vocab[key]:
                self.rejected_count += 1
                return "rejected", "unsupported_label_value"

        if set(labels) != set(counter_spec["allowed_labels"]):
            self.rejected_count += 1
            return "rejected", "missing_required_labels"

        if cohort_size < self.min_cohort_size:
            self.suppressed_sparse_count += 1
            return "suppressed", "suppressed_sparse_cohort"

        if "cohort_size_bucket" in labels:
            expected_bucket = _cohort_bucket_for(cohort_size)
            if labels["cohort_size_bucket"] != expected_bucket:
                self.rejected_count += 1
                return "rejected", "cohort_bucket_mismatch"

        if self.effective_state == "sampled":
            # Deterministic sampling gate: emit when (seq % step) == 0 for sample_rate 0.5 -> every 2nd
            step = max(1, round(1.0 / self.sample_rate))
            emit_this = (self._sample_seq % step) == 0
            self._sample_seq += 1
            if not emit_this:
                return "sampled_out", "deterministic_sample_skip"

        series_key = (counter_name, tuple(sorted(labels.items())))
        if series_key not in self.series and len(self.series) >= self.max_series:
            self.series_overflow_count += 1
            return "rejected", "series_budget_exhausted"

        self.series[series_key] = self.series.get(series_key, 0) + value
        self._sink.write(
            {
                "counter": counter_name,
                "labels": dict(sorted(labels.items())),
                "value": value,
                "aggregation_interval_seconds": counter_spec["aggregation_interval_seconds"],
            }
        )
        return "accepted", "ok"

    def absence_state(self, counter_name: str) -> str:
        spec = self._counters[counter_name]
        return spec["absence_representation"]


# ----------------------------------------------------------- fixture & doc-sync


def test_fixture_metadata_is_synthetic_and_secret_free() -> None:
    fixture = _fixture()
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    rendered = json.dumps(fixture)
    for marker in ("BEGIN PRIVATE KEY", "-----BEGIN", "ghp_", "github_pat_"):
        assert marker not in rendered, marker

    # Also ensure compatibility with security-tests.json secret_redaction key-name scan
    forbidden_json_keys = {
        "client_secret", "api_key", "password", "serial_number",
        "private_key", "secret", "token",
    }

    def _collect_keys(node: Any, out: set[str]) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                out.add(str(k).lower())
                _collect_keys(v, out)
        elif isinstance(node, list):
            for item in node:
                _collect_keys(item, out)

    keys: set[str] = set()
    _collect_keys(fixture, keys)
    assert not (forbidden_json_keys & keys), forbidden_json_keys & keys


def _parse_markdown_table(doc: str, marker: str) -> list[list[str]]:
    begin = f"<!-- BEGIN {marker} -->"
    end = f"<!-- END {marker} -->"
    block = doc.split(begin, 1)[1].split(end, 1)[0]
    rows: list[list[str]] = []
    for line in block.strip().splitlines():
        cells = [cell.strip().strip("`") for cell in line.strip("|").split("|")]
        if not cells or cells[0].startswith("-"):
            continue
        rows.append(cells)
    return rows[1:]  # skip header row


def test_doc_counter_allowlist_matches_fixture() -> None:
    fixture = _fixture()
    doc = TELEMETRY_DOC.read_text(encoding="utf-8")
    table_rows = _parse_markdown_table(doc, "counter-allowlist")
    doc_counters = {}
    for row in table_rows:
        assert len(row) == 7, row
        name, purpose, default_state, absence, interval_s, buckets_s, labels_s = row
        buckets = [] if buckets_s == "none" else [b.strip().strip("`") for b in buckets_s.split(",")]
        labels = [l.strip().strip("`") for l in labels_s.split(",")]
        doc_counters[name] = {
            "name": name,
            "purpose": purpose,
            "default_state": default_state,
            "absence_representation": absence,
            "aggregation_interval_seconds": int(interval_s),
            "buckets": buckets,
            "allowed_labels": labels,
        }
    fixture_counters = {c["name"]: c for c in fixture["counters"]}
    assert doc_counters == fixture_counters


def test_doc_label_vocabulary_matches_fixture() -> None:
    fixture = _fixture()
    doc = TELEMETRY_DOC.read_text(encoding="utf-8")
    table_rows = _parse_markdown_table(doc, "label-vocabulary")
    doc_vocab = {}
    for row in table_rows:
        assert len(row) == 2, row
        key, values_s = row
        doc_vocab[key] = [v.strip().strip("`") for v in values_s.split(",")]
    assert doc_vocab == fixture["label_vocabulary"]


def test_doc_links_resolve_inside_repo() -> None:
    doc = TELEMETRY_DOC.read_text(encoding="utf-8")
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (TELEMETRY_DOC.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target


# ---------------------------------------------- ST01: controls & separation


def test_telemetry_control_states_deterministic_and_inventory_unaffected() -> None:
    fixture = _fixture()
    sentinels = tuple(s["value"] for s in fixture["pii_sentinels"])
    valid_batch = [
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

    for case in fixture["control_cases"]:
        exporter = PrivacySafeTelemetryExporter(
            fixture,
            control_state=case["control_state"],
            sentinels=sentinels,
        )
        assert exporter.effective_state == case["expected_effective_state"], case["case_id"]
        for event in valid_batch:
            exporter.record(event)
        assert len(exporter.sink.emitted) == case["expected_emitted_count"], case["case_id"]
        if "expected_absence_representation" in case:
            assert (
                exporter.absence_state("uad_telemetry_collector_runs_total")
                == case["expected_absence_representation"]
            )

        # Verify authorized inventory collection in user_data works independently
        inventory_result = collect_authorized_inventory(
            consent_active=True,
            telemetry_state=case["control_state"],
            device_uuid="dddddddd-dddd-4ddd-8ddd-dddddddddddd",
            tenant_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            observed_items=12,
        )
        assert (inventory_result["decision"] == "accepted") is case[
            "expected_inventory_collection_allowed"
        ]
        assert inventory_result["collection"] == "user_data"
        # Ensure user_data identifiers never cross into telemetry sink
        dump = exporter.sink.serialized_dump()
        assert "dddddddd-dddd-4ddd-8ddd-dddddddddddd" not in dump
        assert "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa" not in dump


# ------------------------------------ #1210: memory sink & PII sentinel checks


def test_memory_sink_contains_zero_fictional_pii_sentinels() -> None:
    fixture = _fixture()
    sentinels = tuple(s["value"] for s in fixture["pii_sentinels"])
    exporter = PrivacySafeTelemetryExporter(
        fixture,
        control_state="enabled",
        sentinels=sentinels,
    )

    # First emit one legitimate aggregate event
    decision, reason = exporter.record(
        {
            "counter": "uad_telemetry_collector_runs_total",
            "cohort_size": 40,
            "value": 40,
            "labels": {
                "component": "collector",
                "platform_family": "linux",
                "outcome": "success",
                "window_interval": "300s",
                "cohort_size_bucket": "10-49",
            },
        }
    )
    assert (decision, reason) == ("accepted", "ok")

    # Attempt to smuggle every fictional PII sentinel into labels and payload fields
    for sentinel in fixture["pii_sentinels"]:
        val = sentinel["value"]
        # 1) As a label value
        d1, _ = exporter.record(
            {
                "counter": "uad_telemetry_collector_runs_total",
                "cohort_size": 40,
                "value": 1,
                "labels": {
                    "component": "collector",
                    "platform_family": val,
                    "outcome": "success",
                    "window_interval": "300s",
                    "cohort_size_bucket": "10-49",
                },
            }
        )
        assert d1 == "rejected", sentinel["sentinel_id"]

        # 2) As an extra label key
        d2, _ = exporter.record(
            {
                "counter": "uad_telemetry_collector_runs_total",
                "cohort_size": 40,
                "value": 1,
                "labels": {
                    "component": "collector",
                    "platform_family": "linux",
                    "outcome": "success",
                    "window_interval": "300s",
                    "cohort_size_bucket": "10-49",
                    "device_id": val,
                },
            }
        )
        assert d2 == "rejected", sentinel["sentinel_id"]

        # 3) As an extra top-level payload field
        d3, _ = exporter.record(
            {
                "counter": "uad_telemetry_collector_runs_total",
                "cohort_size": 40,
                "value": 1,
                "labels": {
                    "component": "collector",
                    "platform_family": "linux",
                    "outcome": "success",
                    "window_interval": "300s",
                    "cohort_size_bucket": "10-49",
                },
                "raw_evidence": val,
            }
        )
        assert d3 == "rejected", sentinel["sentinel_id"]

    # Assert NONE of the fictional PII sentinels appear in the memory sink
    dump = exporter.sink.serialized_dump()
    assert len(exporter.sink.emitted) == 1
    for sentinel in fixture["pii_sentinels"]:
        assert sentinel["value"] not in dump, sentinel["sentinel_id"]
        assert sentinel["value"].lower() not in dump.lower(), sentinel["sentinel_id"]
    assert not UUID_RE.search(dump)
    assert not EMAIL_RE.search(dump)
    assert not IPV4_RE.search(dump)
    assert not LONG_HEX_RE.search(dump)


# ---------------------- ST02: finite labels, sparse cohort, and boundary cases


def test_label_and_payload_fixture_cases() -> None:
    fixture = _fixture()
    sentinels = tuple(s["value"] for s in fixture["pii_sentinels"])
    exporter = PrivacySafeTelemetryExporter(
        fixture,
        control_state="enabled",
        sentinels=sentinels,
    )
    for case in fixture["label_and_payload_cases"]:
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

    # Sample output must never expose device-level detail (only cohorts >= 10)
    for item in exporter.sink.emitted:
        assert "device_id" not in item["labels"]
        assert "device_uuid" not in item["labels"]
        if "cohort_size_bucket" in item["labels"]:
            assert item["labels"]["cohort_size_bucket"] in {"10-49", "50-249", "250+"}


def test_invalid_counter_values_and_missing_labels_rejected() -> None:
    fixture = _fixture()
    exporter = PrivacySafeTelemetryExporter(fixture, control_state="enabled")
    base_labels = {
        "component": "collector",
        "platform_family": "linux",
        "outcome": "success",
        "window_interval": "300s",
        "cohort_size_bucket": "10-49",
    }
    assert exporter.record(
        {
            "counter": "uad_telemetry_collector_runs_total",
            "cohort_size": 10,
            "value": -1,
            "labels": base_labels,
        }
    ) == ("rejected", "invalid_counter_value")
    assert exporter.record(
        {
            "counter": "uad_telemetry_collector_runs_total",
            "cohort_size": 10,
            "value": True,
            "labels": base_labels,
        }
    ) == ("rejected", "invalid_counter_value")
    assert exporter.record(
        {
            "counter": "uad_telemetry_collector_runs_total",
            "cohort_size": 10,
            "value": 10,
            "labels": {"component": "collector"},
        }
    ) == ("rejected", "missing_required_labels")


# ----------------------- ST02: 1,000 invented IDs bounded cardinality test


def test_thousand_invented_ids_keep_series_count_bounded() -> None:
    fixture = _fixture()
    flood_spec = fixture["cardinality_flood_spec"]
    invented_count = int(flood_spec["invented_id_count"])
    max_allowed = int(flood_spec["max_allowed_series"])
    prefix = str(flood_spec["invented_id_prefix"])

    exporter = PrivacySafeTelemetryExporter(fixture, control_state="enabled")
    assert exporter.max_series == max_allowed

    invented_ids = [f"{prefix}{idx:04d}" for idx in range(invented_count)]
    for idx, invented_id in enumerate(invented_ids):
        # Attempt 1: invented ID as a label value
        d1, r1 = exporter.record(
            {
                "counter": "uad_telemetry_collector_runs_total",
                "cohort_size": 20,
                "value": 1,
                "labels": {
                    "component": "collector",
                    "platform_family": invented_id,
                    "outcome": "success",
                    "window_interval": "300s",
                    "cohort_size_bucket": "10-49",
                },
            }
        )
        assert d1 == "rejected" and r1 == "unsupported_label_value"

        # Attempt 2: invented ID as an extra label key
        d2, r2 = exporter.record(
            {
                "counter": "uad_telemetry_ingest_batches_total",
                "cohort_size": 20,
                "value": 1,
                "labels": {
                    "component": "ingest",
                    "outcome": "success",
                    "window_interval": "300s",
                    "cohort_size_bucket": "10-49",
                    f"unit_{idx}": invented_id,
                },
            }
        )
        assert d2 == "rejected" and r2 == "unsupported_label_key"

    # Also saturate valid finite label combinations to verify hard max_series ceiling
    vocab = fixture["label_vocabulary"]
    for platform in vocab["platform_family"]:
        for outcome in vocab["outcome"]:
            for window_interval in vocab["window_interval"]:
                for cohort_bucket in vocab["cohort_size_bucket"]:
                    exporter.record(
                        {
                            "counter": "uad_telemetry_collector_runs_total",
                            "cohort_size": 10 if cohort_bucket == "10-49" else (50 if cohort_bucket == "50-249" else 250),
                            "value": 10,
                            "labels": {
                                "component": "collector",
                                "platform_family": platform,
                                "outcome": outcome,
                                "window_interval": window_interval,
                                "cohort_size_bucket": cohort_bucket,
                            },
                        }
                    )

    assert len(exporter.series) <= max_allowed
    assert exporter.series_overflow_count > 0  # 5*6*2*3 = 180 combinations > 128 cap
    dump = exporter.sink.serialized_dump()
    for invented_id in invented_ids:
        assert invented_id not in dump
