"""Tests for the ingest quality rules contract (#910)."""

from __future__ import annotations

import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from quality_rules import publish_report  # noqa: E402

FIXTURE_PATH = HERE / "quality-rules-fixtures.json"


def _load_fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def test_fixture_metadata_matches_contract() -> None:
    fixture = _load_fixture()
    assert fixture["contract_version"] == "1.0.0"
    assert len(fixture["observations"]) == 5


def test_golden_quality_report() -> None:
    fixture = _load_fixture()
    report = publish_report(fixture["observations"])

    assert report["contract_version"] == "1.0.0"
    assert report["total_observations"] == 5

    bucket = report["by_source_version"]["boinc/1.0.0"]
    expected = fixture["expected"]["boinc/1.0.0"]
    for key, value in expected.items():
        assert bucket[key] == value, f"{key}: {bucket[key]} != {value}"


def test_unknown_missing_and_invalid_are_separate() -> None:
    fixture = _load_fixture()
    report = publish_report(fixture["observations"])
    bucket = report["by_source_version"]["boinc/1.0.0"]
    assert bucket["missing_count"] == 0
    assert bucket["unknown_count"] == 2
    assert bucket["invalid_count"] == 1
    assert bucket["missing_count"] != bucket["unknown_count"] != bucket["invalid_count"]


def test_threshold_does_not_drop_evidence() -> None:
    fixture = _load_fixture()
    report = publish_report(fixture["observations"])
    bucket = report["by_source_version"]["boinc/1.0.0"]
    assert bucket["evidence_dropped"] == 0
    assert bucket["observation_count"] == 5  # every observation still counted


def test_below_threshold_flag() -> None:
    fixture = _load_fixture()
    report = publish_report(
        fixture["observations"],
        completeness_threshold=1.0,
        validity_threshold=1.0,
        consistency_threshold=1.0,
    )
    bucket = report["by_source_version"]["boinc/1.0.0"]
    assert bucket["below_threshold"] is True


def test_report_is_deterministic() -> None:
    fixture = _load_fixture()
    first = publish_report(fixture["observations"])
    second = publish_report(fixture["observations"])
    assert first == second
