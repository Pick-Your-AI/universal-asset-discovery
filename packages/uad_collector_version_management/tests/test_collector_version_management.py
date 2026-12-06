"""Tests for packages/uad_collector_version_management/.

Covers UAD-E03-WP16-T01: collector semver recording, the published
compatibility matrix for upgrade and fallback, explicit quarantine of
unknown versions, and provenance preserved across two plugin versions
without mixing schemas. Table-driven over
tests/fixtures/planning/e03/e03-collector-versions.json.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from uad_collector_version_management import (
    COMPATIBILITY_MATRIX,
    CollectorLedger,
    CollectorRecord,
    Version,
    VersionError,
    assess,
)

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "e03-collector-versions.json"
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CASES = FIXTURE["cases"]


def _records(case: dict) -> list[CollectorRecord]:
    return [CollectorRecord(**entry) for entry in case["records"]]


def _ingest(case: dict) -> tuple[CollectorLedger, list]:
    ledger = CollectorLedger()
    assessments = [ledger.ingest(record) for record in _records(case)]
    return ledger, assessments


def test_compatible_record() -> None:
    case = next(c for c in CASES if c["case_id"] == "cv-01-compatible")
    ledger, assessments = _ingest(case)
    assert [item.verdict for item in assessments] == case["expected"]["verdicts"]
    assert ledger.quarantine() == ()
    assert ledger.records("bastet-collector", "2.0.0")[0].build_id == "bastet-build-1"


def test_upgrade_verdict_and_provenance_preserving_derivation() -> None:
    case = next(c for c in CASES if c["case_id"] == "cv-02-upgrade")
    ledger, assessments = _ingest(case)
    assert [item.verdict for item in assessments] == case["expected"]["verdicts"]

    original = ledger.records("bastet-collector", "1.0.0")[0]
    derived = ledger.upgrade_record(original)
    assert derived.schema_version == "2.0.0"
    assert derived.provenance == ("bastet-v1.5.0", "upgraded:1.0.0->2.0.0")
    assert derived.payload == original.payload
    # The original bucket is untouched: no schema mixing.
    assert ledger.records("bastet-collector", "1.0.0") == (original,)
    assert ledger.records("bastet-collector", "2.0.0") == (derived,)


def test_fallback_verdict_names_newest_reader() -> None:
    case = next(c for c in CASES if c["case_id"] == "cv-03-fallback")
    ledger, assessments = _ingest(case)
    assert [item.verdict for item in assessments] == case["expected"]["verdicts"]
    assert assessments[0].fallback_version == case["expected"]["fallback_version"]
    assert ledger.quarantine() == ()
    assert ledger.records("bastet-collector", "3.0.0")  # newer-schema bucket kept separate


def test_unknown_version_quarantined_explicitly() -> None:
    case = next(c for c in CASES if c["case_id"] == "cv-04-unknown-version")
    ledger, assessments = _ingest(case)
    assert [item.verdict for item in assessments] == case["expected"]["verdicts"]
    assert [entry.reason for entry in ledger.quarantine()] == case["expected"]["quarantine_reasons"]
    assert ledger.records("bastet-collector") == ()


def test_unknown_schema_quarantined_explicitly() -> None:
    case = next(c for c in CASES if c["case_id"] == "cv-05-unknown-schema")
    ledger, assessments = _ingest(case)
    assert [entry.reason for entry in ledger.quarantine()] == case["expected"]["quarantine_reasons"]
    assert ledger.records("bastet-collector") == ()


def test_version_schema_mismatch_quarantined() -> None:
    case = next(c for c in CASES if c["case_id"] == "cv-06-version-schema-mismatch")
    ledger, assessments = _ingest(case)
    assert [entry.reason for entry in ledger.quarantine()] == case["expected"]["quarantine_reasons"]
    assert ledger.records("bastet-collector") == ()


def test_two_plugin_versions_preserve_provenance_without_mixed_schema() -> None:
    case = next(c for c in CASES if c["case_id"] == "cv-07-two-plugin-versions-preserve-provenance")
    ledger, assessments = _ingest(case)
    expected = case["expected"]
    assert [item.verdict for item in assessments] == expected["verdicts"]
    assert ledger.quarantine() == ()

    schema_1 = ledger.records("bastet-collector", "1.0.0")
    assert [record.provenance for record in schema_1] == [tuple(expected["schema_1_provenance"])]

    schema_2 = ledger.records("bastet-collector", "2.0.0")
    assert [record.provenance for record in schema_2] == [tuple(expected["schema_2_native_provenance"])]

    derived = ledger.upgrade_record(schema_1[0])
    assert derived.provenance == tuple(expected["upgraded_provenance"])
    # Both schema-2 records coexist with their own provenance chains; the
    # schema-1 bucket still holds its original record untouched.
    bucket_2 = ledger.records("bastet-collector", "2.0.0")
    assert len(bucket_2) == 2
    assert {record.schema_version for record in bucket_2} == {"2.0.0"}
    assert [tuple(record.provenance) for record in bucket_2] == [
        tuple(expected["schema_2_native_provenance"]),
        tuple(expected["upgraded_provenance"]),
    ]
    assert len(ledger.records("bastet-collector", "1.0.0")) == 1
    assert ledger.buckets("bastet-collector").keys() == {"1.0.0", "2.0.0"}


def test_matrix_is_published_and_consistent() -> None:
    assert set(COMPATIBILITY_MATRIX) == {"bastet-collector", "generic-http-collector"}
    for name, entry in COMPATIBILITY_MATRIX.items():
        assert Version.parse(entry["current"]) is not None, name
        for schema, window in entry["schemas"].items():
            assert Version.parse(schema) is not None, name
            assert Version.parse(window["since"]) is not None, name
            if "until" in window:
                assert Version.parse(window["until"]) is not None, name


def test_version_parsing_is_strict() -> None:
    assert Version.parse("2.0.0") == Version(2, 0, 0)
    assert Version.parse("1.9.9") < Version.parse("2.0.0")
    for unknown in ("", "unknown", "?", "none", "null", "v2.0", "2.0", "2.0.0-beta"):
        assert Version.parse(unknown) is None, unknown
    assert Version.parse("-1.0.0") is None


def test_unknown_collector_quarantined() -> None:
    result = assess(COMPATIBILITY_MATRIX, "no-such-collector", "1.0.0", "1.0.0")
    assert result.verdict == "quarantine"
    assert result.reason == "unknown_collector"


def test_no_fallback_reader_quarantined() -> None:
    # generic-http-collector has no entry for 1.3.0+ schemas newer than current.
    result = assess(COMPATIBILITY_MATRIX, "generic-http-collector", "1.3.0", "2.0.0")
    assert result.verdict == "quarantine"
    assert result.reason == "unknown_schema"


def test_malformed_records_fail_closed() -> None:
    ledger = CollectorLedger()
    with pytest.raises(VersionError, match="must be a CollectorRecord"):
        ledger.ingest("not-a-record")
    with pytest.raises(VersionError, match="must be a CollectorRecord"):
        ledger.upgrade_record("not-a-record")
    record = CollectorRecord("bastet-collector", "2.0.0", "2.0.0", "1.0.0", {})
    with pytest.raises(VersionError, match="not upgradable"):
        ledger.upgrade_record(record)
