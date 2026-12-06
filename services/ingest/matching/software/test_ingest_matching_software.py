"""Tests for the ingest software matching contract (#902)."""

from __future__ import annotations

import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from matching_software import ObservationRefused, build_from_fixture, load_fixture  # noqa: E402

FIXTURE_PATH = HERE / "matching-software-fixtures.json"


def _fixture() -> dict:
    return load_fixture(FIXTURE_PATH)


def test_fixture_metadata_matches_contract() -> None:
    fixture = _fixture()
    assert fixture["contract_version"] == "1.0.0"
    assert len(fixture["products"]) == 3
    assert len(fixture["version_operations"]) == 3
    assert len(fixture["alias_operations"]) == 3


def test_each_case() -> None:
    fixture = _fixture()
    matcher = build_from_fixture(fixture)
    for case in fixture["cases"]:
        result = matcher.match(case["observation"])
        expected = case["expected"]
        assert result["product_id"] == expected["product_id"], case["case_id"]
        assert result["version_id"] == expected.get("version_id"), case["case_id"]
        assert result["conflict"] is expected["conflict"], case["case_id"]
        if "license_state" in expected:
            assert result["license_state"] == expected["license_state"], case["case_id"]
        if "candidate_products" in expected:
            assert result["candidate_products"] == expected["candidate_products"], case["case_id"]


def test_distinguish_flatpak_debian_windows_records() -> None:
    fixture = _fixture()
    matcher = build_from_fixture(fixture)
    ids = {
        case["case_id"]: matcher.match(case["observation"])["product_id"]
        for case in fixture["cases"]
        if case["case_id"] in ("flatpak_record", "debian_record", "windows_record")
    }
    assert ids == {
        "flatpak_record": "p-flatpak",
        "debian_record": "p-deb",
        "windows_record": "p-msi",
    }
    assert len(set(ids.values())) == 3  # identical titles stay distinct


def test_unconfirmed_license_is_preserved() -> None:
    fixture = _fixture()
    matcher = build_from_fixture(fixture)
    case = next(c for c in fixture["cases"] if c["case_id"] == "windows_record")
    result = matcher.match(case["observation"])
    assert result["license_state"] == "unconfirmed"  # never forced to confirmed


def test_unit_identity_is_not_sent_to_catalog() -> None:
    fixture = _fixture()
    matcher = build_from_fixture(fixture)
    observation = {
        "tenant_id": "t1", "device_id": "d1", "observation_id": "o9", "observed_at": "2026-01-01T00:00:00Z",
        "product": {"title": "Example App", "publisher_id": "pub-a", "ecosystem": "flatpak",
                    "version": "1.0.0", "evidence": [], "device_id": "leak", "serial_number": "leak"},
    }
    result = matcher.match(observation)
    for query in matcher.queries:
        assert "device_id" not in query
        assert "serial_number" not in query
    assert result["product_id"] == "p-flatpak"  # still matched on product-class fields only
