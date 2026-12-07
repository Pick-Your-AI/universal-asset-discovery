"""Tests for the Phase 2 process discovery deliverable (UAD-E09-WP08-T01, #655).

Stdlib-only: runs under the repository's pytest command with zero network,
zero live host scanning, and zero osquery/subprocess execution.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import socket
import sys
import tempfile
import unittest.mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]

_MODULE_PATH = HERE / "e09_wp08_process_discovery.py"
_SPEC = importlib.util.spec_from_file_location("e09_wp08_process_discovery", _MODULE_PATH)
assert _SPEC is not None and _SPEC.loader is not None
pd = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = pd
_SPEC.loader.exec_module(pd)

FIXTURE = ROOT / "tests/fixtures/uad/fleet-osquery/process-discovery.json"
DOC = ROOT / "docs/planning/fleet-osquery/process-discovery.md"
OBSERVATION_SCHEMA = ROOT / "schemas/observations/v1.json"


def _fixture():
    return pd.load_fixture(FIXTURE)


def _document():
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def _expect_error(document):
    try:
        pd.validate_fixture(document)
    except pd.ProcessDiscoveryError as exc:
        return str(exc)
    raise AssertionError("expected ProcessDiscoveryError")


def _block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def test_fixture_is_synthetic_pinned_and_unvendored():
    fixture = _fixture()
    assert fixture["synthetic"] is True
    assert fixture["pins"] == {"osquery": "5.14.1", "fleet": "fleet-v4.62.0"}
    assert fixture["license"]["expression"] == "Apache-2.0 OR GPL-2.0-only"
    assert fixture["license"]["selected_route"] is None
    assert fixture["license"]["vendored_upstream_source"] is False
    assert pd.SELECTED_LICENSE_ROUTE is None


def test_capabilities_are_explicit_and_minimized():
    caps = pd.capabilities()
    assert caps["phase"] == "phase_2_opt_in"
    assert caps["requires_phase1_gate"] is True
    assert caps["requires_separate_opt_in"] is True
    assert caps["collection_category"] == "process_discovery"
    assert caps["collection_target"] == "user_data"
    assert caps["read_only"] is True
    assert caps["allowed_output_columns"] == [
        "process_name",
        "known_product_id",
        "identity_status",
        "process_count",
    ]
    assert set(caps["allowed_output_columns"]).isdisjoint(set(caps["forbidden_columns"]))
    assert set(caps["allowed_sql_columns"]).isdisjoint(set(caps["forbidden_columns"]))
    assert "cmdline" in caps["forbidden_columns"]
    assert "environment" in caps["forbidden_columns"]
    assert "owner" in caps["forbidden_columns"]
    assert "path" in caps["forbidden_columns"]


def test_required_replay_categories_are_present():
    tags = {tag for case in _fixture()["cases"] for tag in case["tags"]}
    assert pd.REQUIRED_TAGS <= tags


def test_all_fixture_cases_match_expected():
    fixture = _fixture()
    results = pd.replay(fixture)
    assert len(results) == len(fixture["cases"])
    by_id = {result.case_id: result for result in results}
    for case in fixture["cases"]:
        result = by_id[case["id"]]
        expected = case["expected"]
        assert result.disposition == expected["disposition"], (case["id"], result.detail)
        assert result.observation_count == expected["observation_count"], case["id"]
        assert list(result.columns) == expected["columns"], case["id"]
        assert list(result.dropped_columns) == expected["dropped_columns"], case["id"]
        assert [dict(row) for row in result.rows] == expected["rows"], case["id"]


def test_secret_arguments_never_exit_provider():
    fixture = _fixture()
    results = {res.case_id: res for res in pd.replay(fixture)}
    secret_tokens = (
        "example-secret-key-not-real",
        "fake-example-token-0000",
        "placeholder-pwd-123",
        "example-alice",
        "/Users/example/bin/boinc",
        "example-www",
        "/usr/sbin/nginx",
        "fake-example-secret-value",
        "placeholder-token-123",
        "/usr/bin/dockerd",
        "example-operator",
    )
    for case_id in ("secret-arguments-stripped-rest", "secret-arguments-stripped-osquery"):
        result = results[case_id]
        assert result.disposition == "accepted_partial"
        assert result.observation_count > 0
        for row in result.rows:
            assert tuple(row.keys()) == pd.ALLOWED_OUTPUT_COLUMNS
            assert isinstance(row["process_count"], int) and row["process_count"] >= 1
        serialized_rows = json.dumps([dict(r) for r in result.rows])
        for token in secret_tokens:
            assert token not in serialized_rows
            assert token not in (result.detail or "")

        obs = pd.build_observation(
            result,
            0,
            source_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            device_id="11111111-1111-4111-8111-111111111111",
            observation_id="bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
            observed_at="2026-06-15T12:00:00Z",
            ingested_at="2026-06-15T12:00:01Z",
            collector_version="process-discovery-1",
        )
        serialized_obs = json.dumps(obs)
        for token in secret_tokens:
            assert token not in serialized_obs
        for forbidden_col in ("cmdline", "environment", "owner", "path", "uid", "pid"):
            assert forbidden_col not in obs["raw_value"]["row"]
            assert forbidden_col not in obs["normalized_value"]["fields"]


def test_unknown_process_identity_never_guessed():
    fixture = _fixture()
    result = next(
        res for res in pd.replay(fixture) if res.case_id == "unknown-process-not-guessed"
    )
    assert result.disposition == "accepted"
    by_name = {row["process_name"]: row for row in result.rows}
    assert by_name["boinc"]["known_product_id"] == "boinc-client"
    assert by_name["boinc"]["identity_status"] == "known_product"
    for unknown_name in ("boinc-fork-example", "example-custom-daemon"):
        assert by_name[unknown_name]["known_product_id"] is None
        assert by_name[unknown_name]["identity_status"] == "unknown"


def test_opt_in_and_temporal_boundaries():
    fixture = _fixture()
    grants = list(fixture["opt_in_grants"])
    approved = list(fixture["approved_tenants"])
    base_case = copy.deepcopy(
        next(c for c in fixture["cases"] if c["id"] == "approved-recorded-osquery-aggregates")
    )

    # Just before withdrawal instant: allowed
    before_withdrawal = copy.deepcopy(base_case)
    before_withdrawal["request"]["device_id"] = "44444444-4444-4444-8444-444444444444"
    before_withdrawal["request"]["evaluated_at"] = "2026-05-31T23:59:59Z"
    res_before = pd.collect(
        before_withdrawal, approved_tenants=approved, opt_in_grants=grants
    )
    assert res_before.disposition == "accepted"

    # Exactly at withdrawal instant: denied (withdrawal wins boundary race)
    at_withdrawal = copy.deepcopy(before_withdrawal)
    at_withdrawal["request"]["evaluated_at"] = "2026-06-01T00:00:00Z"
    res_at = pd.collect(at_withdrawal, approved_tenants=approved, opt_in_grants=grants)
    assert res_at.disposition == "rejected_opt_in_required"
    assert res_at.observation_count == 0

    # Before effective_at: denied
    before_effective = copy.deepcopy(base_case)
    before_effective["request"]["evaluated_at"] = "2025-12-31T23:59:59Z"
    res_early = pd.collect(
        before_effective, approved_tenants=approved, opt_in_grants=grants
    )
    assert res_early.disposition == "rejected_opt_in_required"
    assert res_early.observation_count == 0

    # Compute grant never authorizes process_discovery
    compute_only_grants = [
        {
            "grant_id": "grant-compute-only-example",
            "tenant_id": "tenant-second-example",
            "purpose": "compute_participation",
            "category": "compute",
            "status": "active",
            "effective_at": "2026-01-01T00:00:00Z",
            "withdrawn_at": None,
            "expires_at": None,
            "device_id": "11111111-1111-4111-8111-111111111111",
        }
    ]
    compute_case = copy.deepcopy(base_case)
    compute_case["request"]["tenant_id"] = "tenant-second-example"
    res_compute = pd.collect(
        compute_case, approved_tenants=approved, opt_in_grants=compute_only_grants
    )
    assert res_compute.disposition == "rejected_opt_in_required"
    assert res_compute.observation_count == 0

    # Expired grant denied at exact expiration instant
    expired_grants = [
        {
            "grant_id": "grant-expired-example",
            "tenant_id": "tenant-second-example",
            "purpose": "process_discovery",
            "category": "process_discovery",
            "status": "active",
            "effective_at": "2026-01-01T00:00:00Z",
            "withdrawn_at": None,
            "expires_at": "2026-06-15T12:00:00Z",
            "device_id": None,
        }
    ]
    res_expired = pd.collect(
        compute_case, approved_tenants=approved, opt_in_grants=expired_grants
    )
    assert res_expired.disposition == "rejected_opt_in_required"
    assert res_expired.observation_count == 0


def test_sql_and_rest_gates_fail_closed():
    sql_cases = {
        "SELECT name FROM processes LIMIT 100;": "accepted",
        "SELECT name, cmdline FROM processes;": "rejected_restricted_column",
        "SELECT name, environment FROM processes;": "rejected_restricted_column",
        "SELECT name, owner FROM processes;": "rejected_restricted_column",
        "SELECT name, path FROM processes;": "rejected_restricted_column",
        "SELECT name, password FROM processes;": "rejected_restricted_column",
        "SELECT name, pid FROM processes;": "rejected_restricted_column",
        "SELECT * FROM processes;": "rejected_query_shape",
        "SELECT name FROM process_envs;": "rejected_query_shape",
        "SELECT name FROM processes WHERE name='boinc';": "rejected_query_shape",
        "SELECT name FROM processes LIMIT 1001;": "rejected_query_shape",
        "SELECT name FROM processes; SELECT name FROM processes;": "rejected_query_shape",
        "SELECT name FROM processes -- comment": "rejected_query_shape",
    }
    for sql, expected in sql_cases.items():
        assert pd.evaluate_sql_query(sql).disposition == expected, sql

    assert pd.evaluate_rest_request(
        "GET /api/v1/fleet/hosts/1/processes", "free"
    ).disposition == "accepted"
    assert pd.evaluate_rest_request(
        "GET /api/v1/fleet/teams/1/processes", "free"
    ).disposition == "rejected_edition_gated"
    assert pd.evaluate_rest_request(
        "POST /api/v1/fleet/queries/1/run", "premium"
    ).disposition == "prohibited_write"
    assert pd.evaluate_rest_request(
        "GET /api/v2/other/processes", "premium"
    ).disposition == "rejected_query_shape"


def test_version_and_row_limit_boundaries():
    fixture = _fixture()
    approved = list(fixture["approved_tenants"])
    grants = list(fixture["opt_in_grants"])
    base_case = copy.deepcopy(
        next(c for c in fixture["cases"] if c["id"] == "approved-recorded-osquery-aggregates")
    )

    bad_osquery = copy.deepcopy(base_case)
    bad_osquery["request"]["osquery_version"] = "5.13.0"
    assert (
        pd.collect(bad_osquery, approved_tenants=approved, opt_in_grants=grants).disposition
        == "not-yet-verified"
    )

    bad_fleet = copy.deepcopy(
        next(c for c in fixture["cases"] if c["id"] == "approved-mock-rest-aggregates")
    )
    bad_fleet["request"]["fleet_version"] = "fleet-v4.61.0"
    assert (
        pd.collect(bad_fleet, approved_tenants=approved, opt_in_grants=grants).disposition
        == "not-yet-verified"
    )

    many_rows = copy.deepcopy(base_case)
    many_rows["recorded"] = {
        "status": 0,
        "rows": [{"name": f"example-proc-{i:04d}"} for i in range(pd.MAX_ROWS + 5)],
    }
    capped = pd.collect(many_rows, approved_tenants=approved, opt_in_grants=grants)
    assert capped.disposition == "accepted_partial"
    assert capped.observation_count == pd.MAX_ROWS
    assert "row_limit" in (capped.detail or "")


def test_no_io_socket_or_subprocess_during_replay():
    fixture = _fixture()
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
                with unittest.mock.patch(
                    "subprocess.run", side_effect=AssertionError("unexpected subprocess")
                ):
                    results = pd.replay(fixture)
    assert len(results) == len(fixture["cases"])


def test_build_observation_matches_v1_schema():
    schema = json.loads(OBSERVATION_SCHEMA.read_text(encoding="utf-8"))
    fixture = _fixture()
    results = {res.case_id: res for res in pd.replay(fixture)}
    ok_result = results["approved-recorded-osquery-aggregates"]
    obs = pd.build_observation(
        ok_result,
        0,
        source_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        device_id="11111111-1111-4111-8111-111111111111",
        observation_id="cccccccc-cccc-4ccc-8ccc-cccccccccccc",
        observed_at="2026-06-15T12:00:00Z",
        ingested_at="2026-06-15T12:00:01Z",
        collector_version="process-discovery-1",
    )
    assert set(schema["required"]) <= set(obs)
    assert obs["schema_version"] == "1.0.0"
    assert obs["catalog_id"] is None
    assert obs["match_confidence"] is None
    assert obs["source_record_id"].startswith("osquery:process_discovery:")
    assert obs["raw_value"]["collection_target"] == "user_data"
    assert obs["normalized_value"]["collection_target"] == "user_data"
    assert obs["quality"]["state"] == "observed"

    refused_result = results["unapproved-tenant"]
    try:
        pd.build_observation(
            refused_result,
            0,
            source_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            device_id="11111111-1111-4111-8111-111111111111",
            observation_id="dddddddd-dddd-4ddd-8ddd-dddddddddddd",
            observed_at="2026-06-15T12:00:00Z",
            ingested_at="2026-06-15T12:00:01Z",
            collector_version="process-discovery-1",
        )
    except pd.ProcessDiscoveryError:
        pass
    else:
        raise AssertionError("expected ProcessDiscoveryError for refused result")


def test_notice_and_doc_sync():
    notice = (HERE / "NOTICE.md").read_text(encoding="utf-8")
    for token in ("Apache-2.0", "GPL-2.0-only", "5.14.1", "fleet-v4.62.0", "separate"):
        assert token in notice, token

    fixture = _fixture()
    text = DOC.read_text(encoding="utf-8")
    assert _block(text, "CAPABILITY TABLE") == pd.render_capability_table()
    assert _block(text, "CASE TABLE") == pd.render_case_table(fixture)
    assert _block(text, "FIXTURE DIGEST") == f"sha256: {pd.fixture_digest(FIXTURE)}"


def test_validation_fails_closed():
    base = _document()
    assert _expect_error({**base, "synthetic": False})
    assert _expect_error({**base, "pins": {"osquery": "5.14.0", "fleet": "fleet-v4.62.0"}})

    route = copy.deepcopy(base)
    route["license"]["selected_route"] = "Apache-2.0"
    assert _expect_error(route)

    drift = copy.deepcopy(base)
    drift["capabilities"]["max_rows"] = 10
    assert _expect_error(drift)

    dup = copy.deepcopy(base)
    dup["cases"][1]["id"] = dup["cases"][0]["id"]
    assert _expect_error(dup)

    missing_tag = copy.deepcopy(base)
    for case in missing_tag["cases"]:
        case["tags"] = [t for t in case["tags"] if t != "secret-arguments"] or ["allowed"]
    assert _expect_error(missing_tag)

    bad_count = copy.deepcopy(base)
    bad_count["cases"][0]["expected"]["observation_count"] = 99
    assert _expect_error(bad_count)

    with tempfile.TemporaryDirectory() as tmp:
        broken = Path(tmp) / "broken.json"
        broken.write_text("{not-json", encoding="utf-8")
        for candidate in (broken, Path(tmp) / "missing.json"):
            try:
                pd.load_fixture(candidate)
            except pd.ProcessDiscoveryError:
                pass
            else:
                raise AssertionError(f"expected ProcessDiscoveryError for {candidate}")
