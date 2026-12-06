"""Tests for the API contract version compatibility rules (#976)."""

from __future__ import annotations

import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import versions_compat  # noqa: E402
from versions_compat import migrate_payload, negotiate, validate_payload  # noqa: E402

FIXTURE_PATH = HERE / "versions-compat-fixtures.json"


def _load_fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _payload(fixture: dict, name: str) -> dict:
    return dict(fixture[name])


def test_fixture_metadata_matches_contract() -> None:
    fixture = _load_fixture()
    assert fixture["contract_version"] == "1.0.0"
    assert versions_compat.CONTRACT_VERSION == "1.0.0"


def test_each_case() -> None:
    fixture = _load_fixture()
    for case in fixture["cases"]:
        if case["operation"] == "negotiate":
            result = negotiate(case["client_version"])
        elif case["operation"] == "validate":
            result = validate_payload(_payload(fixture, case["payload"]), case["client_version"])
        elif case["operation"] == "migrate":
            result = migrate_payload(_payload(fixture, case["payload"]), case["from_version"])
        else:
            raise AssertionError(f"unknown op {case['operation']}")

        for key, value in case["expected"].items():
            assert result[key] == value, f"{case['case_id']}: {key} {result.get(key)!r} != {value!r}"


def test_negotiate_known_contract() -> None:
    assert negotiate("1.0.0") == {"status": "ok", "negotiated_version": "1.0.0"}
    assert negotiate("1.1.0") == {"status": "ok", "negotiated_version": "1.1.0"}


def test_unknown_negotiation_fails_clearly() -> None:
    assert negotiate("9.9.9") == {
        "status": "unknown",
        "negotiated_version": None,
        "error": "unknown_version",
    }


def test_breaking_version_has_explicit_migration() -> None:
    result = negotiate("0.9.0")
    assert result["status"] == "sunset"
    assert result["migration"]["to"] == "1.0.0"
    assert result["migration"]["field_map"] == {"name": "device_name"}


def test_enum_extension_is_incompatible_for_prior_client() -> None:
    payload = {"device_id": "d1", "status": "deleted"}
    assert validate_payload(payload, "1.0.0")["reason"] == "unknown_enum"
    assert validate_payload(payload, "1.1.0")["status"] == "ok"


def test_migrate_sunset_payload() -> None:
    result = migrate_payload({"name": "laptop"}, "0.9.0")
    assert result["status"] == "ok"
    assert result["migrated_to"] == "1.0.0"
    assert result["payload"] == {"device_name": "laptop"}
