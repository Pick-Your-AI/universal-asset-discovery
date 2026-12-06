"""Offline tests for the usage telemetry contract (#517).

Covers the minimized event schema: allowlisted categories with documented
units/buckets/purposes, consent gate (defaults OFF, revocation stops
collection), fail-closed rejection of sensitive keys, and the testing
requirement cases — absent/revoked consent, negative values, skew, empty
aggregates, and denied payload fields. Standard library only (3.12+);
zero secrets.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]  # schemas/user-data/usage-telemetry -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"
MODULE_DIR = Path(__file__).resolve().parent
if str(MODULE_DIR) not in sys.path:
    sys.path.insert(0, str(MODULE_DIR))

from usage_telemetry import (  # noqa: E402
    ALLOWLISTED_CATEGORIES,
    SENSITIVE_KEYS,
    ConsentRegistry,
    UsageTelemetryStore,
    check_fixture_metadata,
    find_sensitive_keys,
)

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "tenant-device" / "usage-telemetry.json"
TELEMETRY_DOC = ROOT / "docs" / "planning" / "tenant-device" / "usage-telemetry.md"


def _fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _consent(fixture: dict) -> ConsentRegistry:
    registry = ConsentRegistry()
    for entry in fixture["consent"]:
        registry.set(entry["tenant_id"], entry["device_uuid"], entry["category"], entry["state"])
    return registry


# ------------------------------------------------------------------- fixture

def test_fixture_metadata_and_consent() -> None:
    fixture = _fixture()
    check_fixture_metadata(fixture)
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["retention_days"] == 30
    states = {entry["category"]: entry["state"] for entry in fixture["consent"]}
    assert states["cpu.percent"] == "active"
    assert states["compute.duration_seconds"] == "revoked"


def test_fixture_commits_no_secrets() -> None:
    rendered = json.dumps(_fixture())
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "password"):
        assert marker not in rendered, marker


def test_allowlist_documents_units_buckets_and_purposes() -> None:
    for category, spec in ALLOWLISTED_CATEGORIES.items():
        assert spec["unit"] and spec["purpose"], category
        assert isinstance(spec["time_bucket_seconds"], int) and spec["time_bucket_seconds"] > 0, category


def test_sensitive_key_detection_is_recursive() -> None:
    assert find_sensitive_keys({"window_title": "x"}) == ["window_title"]
    assert find_sensitive_keys({"nested": {"command_line": "x"}}) == ["command_line"]
    assert find_sensitive_keys({"list": [{"keystrokes": "x"}]}) == ["keystrokes"]
    assert find_sensitive_keys({"cpu.percent": 10}) == []


# -------------------------------------------------------------------- cases

def test_every_fixture_case() -> None:
    fixture = _fixture()
    consent = _consent(fixture)
    store = UsageTelemetryStore(retention_days=fixture["retention_days"])
    for case in fixture["cases"]:
        expected = case["expected"]
        if "event_id" in case["input"]:
            disposition, reason = store.ingest(case["input"], consent, now=fixture["now"])
            assert disposition == expected["disposition"], (case["case_id"], reason)
            if expected["disposition"] == "refused":
                assert reason == expected["reason"], case["case_id"]
        else:
            aggregate_store = UsageTelemetryStore(retention_days=fixture["retention_days"])
            totals = aggregate_store.aggregate(
                case["input"]["tenant_id"],
                case["input"]["device_uuid"],
                case["input"]["time_bucket"],
            )
            assert totals["cpu.percent"] == expected["total"], case["case_id"]


def test_revocation_stops_collection_immediately() -> None:
    fixture = _fixture()
    consent = _consent(fixture)
    store = UsageTelemetryStore(retention_days=fixture["retention_days"])
    event = {
        "event_id": "usage-revoke",
        "tenant_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        "device_uuid": "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
        "category": "cpu.percent",
        "value": 5,
        "unit": "percent",
        "time_bucket": "2026-06-15T12:00:00Z",
        "purpose": "capacity_planning",
        "collected_at": "2026-06-15T12:01:00Z",
    }
    assert store.ingest(event, consent, now=fixture["now"]) == ("accepted", "ok")
    consent.revoke(event["tenant_id"], event["device_uuid"], "cpu.percent")
    disposition, reason = store.ingest(
        {**event, "event_id": "usage-revoke-2"}, consent, now=fixture["now"]
    )
    assert (disposition, reason) == ("refused", "consent_revoked")
    assert len(store.events) == 1  # collection stopped, nothing new stored


def test_collection_defaults_off() -> None:
    fixture = _fixture()
    store = UsageTelemetryStore(retention_days=fixture["retention_days"])
    event = {
        "event_id": "usage-default",
        "tenant_id": "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
        "device_uuid": "ffffffff-ffff-4fff-8fff-ffffffffffff",
        "category": "power.watts",
        "value": 12,
        "unit": "watts",
        "time_bucket": "2026-06-15T12:00:00Z",
        "purpose": "capacity_planning",
        "collected_at": "2026-06-15T12:01:00Z",
    }
    disposition, reason = store.ingest(event, ConsentRegistry(), now=fixture["now"])
    assert (disposition, reason) == ("refused", "consent_absent")


def test_empty_aggregate_returns_zeros_without_failure() -> None:
    fixture = _fixture()
    store = UsageTelemetryStore(retention_days=fixture["retention_days"])
    totals = store.aggregate(
        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
        "2026-06-15T12:00:00Z",
    )
    assert set(totals) == set(ALLOWLISTED_CATEGORIES)
    assert all(value == 0.0 for value in totals.values())


def test_retention_purge_drops_expired_events() -> None:
    fixture = _fixture()
    consent = _consent(fixture)
    store = UsageTelemetryStore(retention_days=fixture["retention_days"])
    old = {
        "event_id": "usage-old",
        "tenant_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        "device_uuid": "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
        "category": "cpu.percent",
        "value": 1,
        "unit": "percent",
        "time_bucket": "2026-05-01T12:00:00Z",
        "purpose": "capacity_planning",
        "collected_at": "2026-05-01T12:01:00Z",
    }
    assert store.ingest(old, consent, now="2026-05-01T12:05:00Z") == ("accepted", "ok")
    dropped = store.purge_expired(now=fixture["now"])
    assert dropped == 1
    assert store.events == []


def test_aggregation_is_tenant_scoped() -> None:
    fixture = _fixture()
    consent = _consent(fixture)
    store = UsageTelemetryStore(retention_days=fixture["retention_days"])
    case = next(c for c in fixture["cases"] if c["case_id"] == "USAGE-001-OPTED-IN-CATEGORY-INGESTS")
    store.ingest(case["input"], consent, now=fixture["now"])
    own = store.aggregate(
        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
        "2026-06-15T12:00:00Z",
    )
    other = store.aggregate(
        "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
        "2026-06-15T12:00:00Z",
    )
    assert own["cpu.percent"] == 42.5
    assert other["cpu.percent"] == 0.0


# ---------------------------------------------------------------- doc sync

def _doc() -> str:
    return TELEMETRY_DOC.read_text(encoding="utf-8")


def test_doc_category_table_matches_allowlist() -> None:
    doc = _doc()
    block = doc.split("<!-- BEGIN categories -->", 1)[1].split("<!-- END categories -->", 1)[0]
    rows: dict[str, tuple[str, str, str]] = {}
    for line in block.strip().splitlines():
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) != 4 or cells[0].startswith("-") or cells[0] == "Category" or not cells[0]:
            continue
        rows[cells[0]] = (cells[1], cells[2], cells[3])
    assert set(rows) == set(ALLOWLISTED_CATEGORIES)
    for category, (unit, bucket, purpose) in rows.items():
        spec = ALLOWLISTED_CATEGORIES[category]
        assert unit == spec["unit"], category
        assert purpose == spec["purpose"], category


def test_doc_dispositions_table_covers_reasons() -> None:
    doc = _doc()
    block = doc.split("<!-- BEGIN dispositions -->", 1)[1].split("<!-- END dispositions -->", 1)[0]
    for phrase in ("consent_absent", "consent_revoked", "denied_sensitive_field",
                   "category_not_allowlisted", "negative_value", "unit_mismatch",
                   "purpose_mismatch", "skew_exceeded", "retention_expired"):
        assert phrase in block, phrase


def test_doc_links_resolve_and_commit_no_secrets() -> None:
    doc = _doc()
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (TELEMETRY_DOC.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_"):
        assert marker not in doc, marker
