"""Tests for the bounded osquery integration adapter.

Stdlib-only: the module imports no test framework, so it runs under the
repository's pytest command. No osquery runtime is used; every case is a
recorded result or an osqueryi --json snapshot replayed through the policy.
"""

import copy
import json
import socket
from pathlib import Path
import sys
import tempfile
import unittest.mock

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(Path(__file__).resolve().parent))

import osquery_adapter as adapter
import osquery_policy as policy

FIXTURE = ROOT / "tests/fixtures/uad/fleet-osquery/osquery-integration.json"
DOC = ROOT / "docs/planning/fleet-osquery/osquery-integration.md"
OBSERVATION_SCHEMA = ROOT / "schemas/observations/v1.json"


def _fixture():
    return adapter.load_fixture(FIXTURE)


def _document():
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def _expect_error(document):
    try:
        adapter.validate_fixture(document)
    except adapter.IntegrationError as exc:
        return str(exc)
    raise AssertionError("expected IntegrationError")


def _block(text, name):
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def test_fixture_is_valid_and_pinned():
    fixture = _fixture()
    assert fixture["osquery"]["pin"] == "5.14.1"
    assert fixture["license"]["expression"] == "Apache-2.0 OR GPL-2.0-only"
    assert fixture["license"]["selected_route"] is None
    assert fixture["license"]["vendored_upstream_source"] is False
    assert policy.SELECTED_LICENSE_ROUTE is None


def test_capabilities_are_explicit_and_bounded():
    capabilities = policy.capabilities()
    assert capabilities["read_only"] is True
    assert capabilities["statements"] == ["SELECT"]
    assert 0 < capabilities["max_limit"] <= capabilities["max_rows"]
    assert len(capabilities["tables"]) == len(policy.TABLE_POLICIES)
    for table in capabilities["tables"]:
        assert table["permission"] == "unprivileged"
        assert not set(table["columns"]) & set(table["restricted"])
    assert "hardware_serial" in policy.TABLE_POLICIES["system_info"].restricted
    assert "environment" in policy.TABLE_POLICIES["apps"].restricted
    assert policy.TABLE_POLICIES["pci_devices"].platforms == frozenset(
        {"linux", "macos"}
    )


def test_required_replay_categories_are_present():
    tags = {tag for case in _fixture()["cases"] for tag in case["tags"]}
    assert adapter.REQUIRED_TAGS <= tags


def test_replay_cases_match_expected():
    fixture = _fixture()
    results = adapter.replay(fixture)
    assert len(results) == len(fixture["cases"])
    by_id = {result.case_id: result for result in results}
    for case in fixture["cases"]:
        result = by_id[case["id"]]
        expected = case["expected"]
        assert result.disposition == expected["disposition"], case["id"]
        assert result.table == expected["table"], case["id"]
        assert list(result.columns) == expected["columns"], case["id"]
        assert list(result.dropped_columns) == expected["dropped_columns"], case["id"]
        assert [dict(row) for row in result.rows] == expected["rows"], case["id"]


def test_no_extra_open_calls():
    case = next(
        case for case in _fixture()["cases"] if case["id"] == "allowed-system-info"
    )
    with unittest.mock.patch(
        "builtins.open", side_effect=AssertionError("unexpected open")
    ):
        with unittest.mock.patch.object(
            socket, "socket", side_effect=AssertionError("unexpected socket")
        ):
            with unittest.mock.patch.object(
                socket,
                "create_connection",
                side_effect=AssertionError("unexpected connect"),
            ):
                result = adapter.collect(case)
    assert result.disposition == "accepted"
    assert result.rows


def test_policy_rejects_disallowed_shapes():
    cases = {
        "DELETE FROM system_info;": "rejected_query_shape",
        "SELECT * FROM system_info;": "rejected_query_shape",
        "SELECT hostname FROM system_info UNION SELECT name FROM apps;": "rejected_query_shape",
        "SELECT hostname FROM system_info; SELECT name FROM apps;": "rejected_query_shape",
        "PRAGMA table_info(system_info);": "rejected_query_shape",
        "SELECT name FROM osquery_info;": "rejected_query_shape",
        "SELECT hardware_serial FROM system_info;": "rejected_restricted_column",
        "SELECT hostname FROM system_info WHERE 1=1;": "rejected_query_shape",
        "SELECT hostname FROM system_info LIMIT 1001;": "rejected_query_shape",
        "SELECT hostname FROM system_info -- trailing": "rejected_query_shape",
    }
    for sql, expected in cases.items():
        assert policy.evaluate_query(sql, "linux").disposition == expected, sql


def test_platform_and_privilege_gates():
    assert policy.evaluate_query(
        "SELECT name FROM rpm_packages;", "macos"
    ).disposition == ("unsupported_for_os")
    assert policy.evaluate_query(
        "SELECT hostname FROM system_info;", "freebsd"
    ).disposition == ("not-yet-verified")
    assert policy.evaluate_query("SELECT name FROM apps;", "windows").disposition == (
        "unsupported_for_os"
    )
    assert policy.evaluate_query("SELECT pid FROM processes;", "linux").disposition == (
        "not_collected"
    )
    assert policy.evaluate_query(
        "SELECT pci_slot FROM pci_devices;", "macos"
    ).disposition == ("accepted")
    assert policy.evaluate_query(
        "SELECT pci_slot FROM pci_devices;", "windows"
    ).disposition == ("unsupported_for_os")


def test_error_classification():
    assert adapter.classify_osquery_error("no such table: apps") == "unsupported_for_os"
    assert (
        adapter.classify_osquery_error("Permission denied") == "os_permission_limited"
    )
    assert adapter.classify_osquery_error("context deadline exceeded") == (
        "retryable_runtime_error"
    )
    assert adapter.classify_osquery_error("unexpected failure") == (
        "rejected_unexpected_result"
    )


def test_build_observation_matches_v1_contract():
    schema = json.loads(OBSERVATION_SCHEMA.read_text(encoding="utf-8"))
    fixture = _fixture()
    result = next(
        result
        for result in adapter.replay(fixture)
        if result.case_id == "restricted-column-dropped"
    )
    observation = adapter.build_observation(
        result,
        0,
        source_id="11111111-1111-4111-8111-111111111111",
        device_id="22222222-2222-4222-8222-222222222222",
        observation_id="33333333-3333-4333-8333-333333333333",
        observed_at="2026-01-01T00:00:00Z",
        ingested_at="2026-01-01T00:00:01Z",
        collector_version="osquery-integration-1",
    )
    assert set(schema["required"]) <= set(observation)
    assert observation["schema_version"] == "1.0.0"
    assert observation["catalog_id"] is None
    assert observation["match_confidence"] is None
    assert observation["source_record_id"].startswith("osquery:system_info:")
    serialized = json.dumps(observation)
    assert "SYNTHETIC-SERIAL" not in serialized
    assert "hardware_serial" not in observation["raw_value"]["row"]
    assert "hardware_serial" not in observation["normalized_value"]["fields"]
    assert observation["quality"]["state"] == "partial"
    try:
        adapter.build_observation(
            result,
            0,
            source_id="not-a-uuid",
            device_id="22222222-2222-4222-8222-222222222222",
            observation_id="33333333-3333-4333-8333-333333333333",
            observed_at="2026-01-01T00:00:00Z",
            ingested_at="2026-01-01T00:00:01Z",
            collector_version="osquery-integration-1",
        )
    except adapter.IntegrationError:
        pass
    else:
        raise AssertionError("expected IntegrationError for a malformed UUID")


def test_notice_separation():
    notice = (Path(__file__).resolve().parent / "NOTICE.md").read_text(encoding="utf-8")
    for token in (
        "Apache-2.0",
        "GPL-2.0-only",
        "No upstream osquery source",
        "separate",
    ):
        assert token in notice, token


def test_document_matches_fixture():
    fixture = _fixture()
    text = DOC.read_text(encoding="utf-8")
    assert _block(text, "CAPABILITY TABLE") == adapter.render_capability_table()
    assert _block(text, "CASE TABLE") == adapter.render_case_table(fixture)
    assert (
        _block(text, "FIXTURE DIGEST") == f"sha256: {adapter.fixture_digest(FIXTURE)}"
    )


def test_validation_fails_closed():
    base = _document()
    assert _expect_error(
        {
            **base,
            "osquery": {"pin": "5.14.0", "schema_url": base["osquery"]["schema_url"]},
        }
    )

    duplicate = copy.deepcopy(base)
    duplicate["cases"][1]["id"] = duplicate["cases"][0]["id"]
    assert _expect_error(duplicate)

    missing_category = copy.deepcopy(base)
    for case in missing_category["cases"]:
        case["tags"] = [tag for tag in case["tags"] if tag != "permission-denied"]
    assert _expect_error(missing_category)

    selected_route = copy.deepcopy(base)
    selected_route["license"]["selected_route"] = "Apache-2.0"
    assert _expect_error(selected_route)

    wrong_ceiling = copy.deepcopy(base)
    wrong_ceiling["capabilities"]["max_rows"] = 10
    assert _expect_error(wrong_ceiling)

    unknown_field = copy.deepcopy(base)
    unknown_field["cases"][0]["extra"] = True
    assert _expect_error(unknown_field)

    unknown_disposition = copy.deepcopy(base)
    unknown_disposition["cases"][0]["expected"]["disposition"] = "accepted_live"
    assert _expect_error(unknown_disposition)


def test_load_rejects_malformed_json():
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "broken.json"
        path.write_text("not json", encoding="utf-8")
        for candidate in (path, Path(directory) / "missing.json"):
            try:
                adapter.load_fixture(candidate)
            except adapter.IntegrationError:
                pass
            else:
                raise AssertionError(f"expected IntegrationError for {candidate}")
