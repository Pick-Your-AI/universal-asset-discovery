"""Tests for the bounded local service discovery contract (UAD-E09-WP09-T01).

Stdlib-only offline suite. Never executes osquery, never opens sockets or
subprocesses, and replays only synthetic recorded fixtures.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import socket
import subprocess
import sys
import unittest.mock

HERE = Path(__file__).resolve().parent
MODULE_PATH = HERE / "e09_service_discovery.py"
SPEC = importlib.util.spec_from_file_location("e09_service_discovery", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
sd = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = sd
SPEC.loader.exec_module(sd)

ROOT = HERE.parents[2]
FIXTURE = ROOT / "tests/fixtures/uad/fleet-osquery/service-discovery.json"
DOC = ROOT / "docs/planning/fleet-osquery/service-discovery.md"
OBSERVATION_SCHEMA = ROOT / "schemas/observations/v1.json"


def _fixture():
    return sd.load_fixture(FIXTURE)


def _document():
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def _expect_error(document):
    try:
        sd.validate_fixture(document)
    except sd.ServiceDiscoveryError as exc:
        return str(exc)
    raise AssertionError("expected ServiceDiscoveryError")


def _block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def test_fixture_is_valid_synthetic_and_pinned():
    fixture = _fixture()
    assert fixture["synthetic"] is True
    assert fixture["pins"]["osquery"] == "5.14.1"
    assert fixture["pins"]["fleet"] == "fleet-v4.62.0"
    assert fixture["license"]["osquery_expression"] == "Apache-2.0 OR GPL-2.0-only"
    assert fixture["license"]["selected_route"] is None
    assert fixture["license"]["vendored_upstream_source"] is False
    assert sd.SELECTED_LICENSE_ROUTE is None


def test_capabilities_are_bounded_and_read_only():
    caps = sd.capabilities()
    assert caps["read_only"] is True
    assert caps["service_control_allowed"] is False
    assert caps["remote_probes_allowed"] is False
    assert caps["phase1_gate_required"] is True
    assert caps["statements"] == ["SELECT"]
    assert 0 < caps["max_limit"] <= caps["max_rows"]
    assert set(caps["declared_states"]) == {
        "enabled",
        "manual",
        "disabled",
        "not_installed",
        "unknown",
    }
    for table in caps["tables"]:
        assert table["permission"] == "unprivileged"
        assert not (set(table["columns"]) & set(table["restricted"]))
    assert {"systemd_units", "launchd", "services"} == {
        t["table"] for t in caps["tables"]
    }


def test_required_replay_categories_are_present():
    tags = {tag for case in _fixture()["cases"] for tag in case["tags"]}
    assert sd.REQUIRED_TAGS <= tags


def test_replay_cases_match_expected_and_trace_is_read_only():
    fixture = _fixture()
    results = sd.replay(fixture)
    assert len(results) == len(fixture["cases"])
    by_id = {result.case_id: result for result in results}

    for case in fixture["cases"]:
        result = by_id[case["id"]]
        expected = case["expected"]
        assert result.disposition == expected["disposition"], case["id"]
        assert result.table == expected["table"], case["id"]
        assert list(result.columns) == expected["columns"], case["id"]
        assert list(result.dropped_columns) == expected["dropped_columns"], case["id"]
        assert list(result.trace.control_operations) == expected["control_operations"], case["id"]
        assert result.trace.control_operations == (), case["id"]
        assert result.trace.remote_probes == (), case["id"]

        actual_services = [
            {
                "canonical_name": svc.canonical_name,
                "declared_state": svc.declared_state,
                "category": svc.category,
                "accessibility": svc.accessibility,
                "quality_state": svc.quality_state,
                "duplicate_count": svc.duplicate_count,
            }
            for svc in result.services
        ]
        assert actual_services == expected["services"], case["id"]

        actual_transitions = [
            {
                "canonical_name": tr.canonical_name,
                "previous_state": tr.previous_state,
                "current_state": tr.current_state,
                "previous_observed_at": tr.previous_observed_at,
                "current_observed_at": tr.current_observed_at,
                "changed": tr.changed,
            }
            for tr in result.state_transitions
        ]
        assert actual_transitions == expected["state_transitions"], case["id"]


def test_disabled_not_installed_unknown_remain_distinct():
    assert len({sd.STATE_DISABLED, sd.STATE_NOT_INSTALLED, sd.STATE_UNKNOWN}) == 3
    fixture = _fixture()
    by_id = {res.case_id: res for res in sd.replay(fixture)}

    systemd_ok = by_id["linux-systemd-enabled-manual-disabled"]
    assert {s.canonical_name: s.declared_state for s in systemd_ok.services} == {
        "example-sshd.service": "enabled",
        "example-cleanup.timer": "manual",
        "example-legacy.service": "disabled",
    }

    not_installed = by_id["linux-systemd-not-installed"]
    assert not_installed.services[0].declared_state == "not_installed"
    assert not_installed.services[0].accessibility == "absent"

    unknown = by_id["linux-systemd-unknown-state"]
    assert unknown.services[0].declared_state == "unknown"
    assert unknown.services[0].accessibility == "accessible"
    assert unknown.services[0].quality_state == "unknown"

    empty = by_id["empty-service-table"]
    assert empty.disposition == "accepted_empty"
    assert empty.services == ()


def test_duplicate_labels_preserve_raw_lineage():
    by_id = {res.case_id: res for res in sd.replay(_fixture())}
    dup_case = by_id["macos-launchd-duplicate-labels"]
    assert dup_case.disposition == "accepted_partial"
    by_name = {s.canonical_name: s for s in dup_case.services}

    conflict = by_name["com.example.sync-agent"]
    assert conflict.declared_state == "unknown"
    assert conflict.quality_state == "conflicting"
    assert conflict.duplicate_count == 2
    assert len(conflict.raw_rows) == 2

    dedup = by_name["com.example.helper"]
    assert dedup.declared_state == "enabled"
    assert dedup.quality_state == "partial"
    assert dedup.duplicate_count == 2
    assert len(dedup.raw_rows) == 2


def test_inaccessible_row_vs_table_permission_denied():
    by_id = {res.case_id: res for res in sd.replay(_fixture())}
    win = by_id["windows-services-inaccessible-row"]
    assert win.disposition == "accepted_partial"
    protected = next(s for s in win.services if s.canonical_name == "example-protected-svc")
    assert protected.declared_state == "unknown"
    assert protected.accessibility == "inaccessible"
    assert protected.quality_state == "unknown"

    denied = by_id["os-permission-denied-table"]
    assert denied.disposition == "os_permission_limited"
    assert denied.services == ()


def test_changing_state_sequence_is_passive():
    by_id = {res.case_id: res for res in sd.replay(_fixture())}
    seq = by_id["changing-state-sequence-linux"]
    assert seq.disposition == "accepted_partial"
    assert seq.trace.control_operations == ()
    assert len(seq.state_transitions) == 4
    assert [
        (t.canonical_name, t.previous_state, t.current_state)
        for t in seq.state_transitions
    ] == [
        ("example-worker.service", "enabled", "disabled"),
        ("example-agent.service", "manual", "enabled"),
        ("example-worker.service", "disabled", "not_installed"),
        ("example-agent.service", "enabled", "unknown"),
    ]


def test_no_io_socket_or_subprocess_during_replay():
    fixture = _fixture()
    with unittest.mock.patch("builtins.open", side_effect=AssertionError("unexpected open")):
        with unittest.mock.patch.object(socket, "socket", side_effect=AssertionError("unexpected socket")):
            with unittest.mock.patch.object(
                socket, "create_connection", side_effect=AssertionError("unexpected connect")
            ):
                with unittest.mock.patch.object(
                    subprocess, "run", side_effect=AssertionError("unexpected subprocess")
                ):
                    results = sd.replay(fixture)
    assert len(results) == len(fixture["cases"])
    assert all(r.trace.control_operations == () for r in results)


def test_policy_and_boundary_rejections():
    bad_queries = {
        "DELETE FROM systemd_units;": sd.REJECTED_QUERY_SHAPE,
        "SELECT * FROM systemd_units;": sd.REJECTED_QUERY_SHAPE,
        "SELECT id FROM systemd_units UNION SELECT label FROM launchd;": sd.REJECTED_QUERY_SHAPE,
        "SELECT id FROM systemd_units; SELECT label FROM launchd;": sd.REJECTED_QUERY_SHAPE,
        "SELECT id FROM systemd_units -- comment": sd.REJECTED_QUERY_SHAPE,
        "PRAGMA table_info(systemd_units);": sd.REJECTED_QUERY_SHAPE,
        "SELECT id FROM systemd_units WHERE id='x';": sd.REJECTED_QUERY_SHAPE,
        "SELECT id FROM systemd_units LIMIT 0;": sd.REJECTED_QUERY_SHAPE,
        "SELECT id FROM systemd_units LIMIT 1001;": sd.REJECTED_QUERY_SHAPE,
        "SELECT id, id FROM systemd_units;": sd.REJECTED_QUERY_SHAPE,
        "SELECT id FROM osquery_info;": sd.REJECTED_QUERY_SHAPE,
        "SELECT label, program_arguments FROM launchd;": sd.REJECTED_RESTRICTED_COLUMN,
        "SELECT name, user_account FROM services;": sd.REJECTED_RESTRICTED_COLUMN,
        "SELECT id, user FROM systemd_units;": sd.REJECTED_RESTRICTED_COLUMN,
        "SELECT label, key FROM launchd_overrides;": sd.NOT_COLLECTED,
        "systemctl restart example.service": sd.PROHIBITED_SERVICE_CONTROL,
        "launchctl bootout system/com.example": sd.PROHIBITED_SERVICE_CONTROL,
        "sc.exe stop example-svc": sd.PROHIBITED_SERVICE_CONTROL,
    }
    for sql, expected in bad_queries.items():
        os_name = "macos" if "launchd" in sql else ("windows" if "services" in sql or "sc.exe" in sql else "linux")
        assert sd.evaluate_query(sql, os_name).disposition == expected, sql

    assert sd.evaluate_query("SELECT id FROM systemd_units;", "macos").disposition == sd.UNSUPPORTED_FOR_OS
    assert sd.evaluate_query("SELECT id FROM systemd_units;", "freebsd").disposition == sd.NOT_YET_VERIFIED
    assert sd.evaluate_query("SELECT label FROM launchd;", "windows").disposition == sd.UNSUPPORTED_FOR_OS
    assert sd.evaluate_query("SELECT name FROM services;", "linux").disposition == sd.UNSUPPORTED_FOR_OS

    for verb in ("start", "stop", "restart", "enable", "disable", "bootstrap", "kickstart"):
        res = sd.collect(
            {
                "id": f"op-{verb}",
                "kind": "recorded-osquery",
                "os": "linux",
                "operation": verb,
                "query": "SELECT id FROM systemd_units;",
                "recorded": {"status": 0, "rows": []},
            }
        )
        assert res.disposition == sd.PROHIBITED_SERVICE_CONTROL
        assert res.trace.control_operations == ()
        assert verb in res.trace.blocked_operations

    non_fleet_rest = sd.collect(
        {
            "id": "external-probe",
            "kind": "mock-rest",
            "os": "linux",
            "request": {"method": "GET", "endpoint": "https://example.invalid/services", "edition": "free"},
            "recorded": {"http_status": 200},
        }
    )
    assert non_fleet_rest.disposition == sd.PROHIBITED_REMOTE_PROBE


def test_http_and_osquery_error_classification():
    assert sd.classify_osquery_error("no such table: launchd") == sd.UNSUPPORTED_FOR_OS
    assert sd.classify_osquery_error("Access is denied") == sd.OS_PERMISSION_LIMITED
    assert sd.classify_osquery_error("timed out") == sd.RETRYABLE_RUNTIME_ERROR
    assert sd.classify_osquery_error("unknown error") == sd.REJECTED_UNEXPECTED_RESULT

    assert sd.classify_http_status(200) == sd.ACCEPTED
    assert sd.classify_http_status(401) == sd.REJECTED_AUTH
    assert sd.classify_http_status(402) == sd.REJECTED_EDITION_GATED
    assert sd.classify_http_status(403) == sd.REJECTED_PERMISSION
    assert sd.classify_http_status(404) == sd.UNKNOWN_TARGET
    assert sd.classify_http_status(429) == sd.RETRYABLE_RUNTIME_ERROR
    assert sd.classify_http_status(503) == sd.RETRYABLE_RUNTIME_ERROR
    assert sd.classify_http_status(418) == sd.REJECTED_UNEXPECTED_RESULT


def test_build_observation_matches_v1_contract_and_strips_restricted():
    schema = json.loads(OBSERVATION_SCHEMA.read_text(encoding="utf-8"))
    by_id = {res.case_id: res for res in sd.replay(_fixture())}
    dropped_case = by_id["restricted-column-dropped"]

    obs = sd.build_observation(
        dropped_case,
        0,
        source_id="11111111-1111-4111-8111-111111111111",
        device_id="22222222-2222-4222-8222-222222222222",
        observation_id="33333333-3333-4333-8333-333333333333",
        observed_at="2026-12-06T12:00:00Z",
        ingested_at="2026-12-06T12:00:01Z",
        collector_version="e09-service-discovery-1.0.0",
        os_name="macos",
    )
    assert set(schema["required"]) <= set(obs)
    assert obs["schema_version"] == "1.0.0"
    assert obs["catalog_id"] is None
    assert obs["match_confidence"] is None
    assert obs["source_record_id"].startswith("osquery-service:launchd:")
    serialized = json.dumps(obs)
    assert "synthetic-token-value" not in serialized
    assert "example_user" not in serialized
    assert "program_arguments" not in json.dumps(obs["raw_value"])
    assert "username" not in json.dumps(obs["raw_value"])
    assert "program_arguments" not in obs["normalized_value"]
    assert "username" not in obs["normalized_value"]
    assert "dropped_column:program_arguments" in obs["quality"]["reasons"]
    assert "dropped_column:username" in obs["quality"]["reasons"]
    assert obs["normalized_value"] == {
        "canonical_name": "com.example.telemetry",
        "declared_state": "enabled",
        "category": "launchd_standard",
        "accessibility": "accessible",
        "os": "macos",
    }
    assert obs["quality"]["state"] == "partial"

    # Bad UUID and empty case fail closed
    try:
        sd.build_observation(
            dropped_case,
            0,
            source_id="bad-uuid",
            device_id="22222222-2222-4222-8222-222222222222",
            observation_id="33333333-3333-4333-8333-333333333333",
            observed_at="2026-12-06T12:00:00Z",
            ingested_at="2026-12-06T12:00:01Z",
            collector_version="e09-service-discovery-1.0.0",
        )
    except sd.ServiceDiscoveryError:
        pass
    else:
        raise AssertionError("expected ServiceDiscoveryError for malformed UUID")

    try:
        sd.build_observation(
            by_id["empty-service-table"],
            0,
            source_id="11111111-1111-4111-8111-111111111111",
            device_id="22222222-2222-4222-8222-222222222222",
            observation_id="33333333-3333-4333-8333-333333333333",
            observed_at="2026-12-06T12:00:00Z",
            ingested_at="2026-12-06T12:00:01Z",
            collector_version="e09-service-discovery-1.0.0",
        )
    except sd.ServiceDiscoveryError:
        pass
    else:
        raise AssertionError("expected ServiceDiscoveryError for empty result")


def test_validation_fails_closed():
    base = _document()

    bad_pin = copy.deepcopy(base)
    bad_pin["pins"]["osquery"] = "5.14.0"
    assert _expect_error(bad_pin)

    not_synthetic = copy.deepcopy(base)
    not_synthetic["synthetic"] = False
    assert _expect_error(not_synthetic)

    dup_id = copy.deepcopy(base)
    dup_id["cases"][1]["id"] = dup_id["cases"][0]["id"]
    assert _expect_error(dup_id)

    missing_tag = copy.deepcopy(base)
    for case in missing_tag["cases"]:
        case["tags"] = [t for t in case["tags"] if t != "service-control"]
    assert _expect_error(missing_tag)

    selected_route = copy.deepcopy(base)
    selected_route["license"]["selected_route"] = "Apache-2.0"
    assert _expect_error(selected_route)

    bad_ctrl = copy.deepcopy(base)
    bad_ctrl["cases"][0]["expected"]["control_operations"] = ["restart"]
    assert _expect_error(bad_ctrl)

    extra_field = copy.deepcopy(base)
    extra_field["unexpected"] = 1
    assert _expect_error(extra_field)


def test_notice_separation():
    notice = (HERE / "NOTICE.md").read_text(encoding="utf-8")
    for token in ("Apache-2.0", "GPL-2.0-only", "5.14.1", "fleet-v4.62.0", "SELECTED_LICENSE_ROUTE = None"):
        assert token in notice, token


def test_document_matches_fixture():
    fixture = _fixture()
    text = DOC.read_text(encoding="utf-8")
    assert _block(text, "CAPABILITY TABLE") == sd.render_capability_table()
    assert _block(text, "CASE TABLE") == sd.render_case_table(fixture)
    assert _block(text, "FIXTURE DIGEST") == f"sha256: {sd.fixture_digest(FIXTURE)}"
