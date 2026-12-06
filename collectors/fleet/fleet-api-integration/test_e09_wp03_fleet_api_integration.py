"""Offline contract, pagination, error/retry, and scope tests for Fleet API integration (#650).

Stdlib-only (Python 3.12+): uses ``importlib.util.spec_from_file_location`` and
registers ``sys.modules[spec.name] = mod`` before ``exec_module`` so full-repo
pytest has zero module import collisions.
"""

from __future__ import annotations

import copy
import dataclasses
import importlib.util
import json
from pathlib import Path
import re
import socket
import sys
import unittest.mock

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent


def _load_sibling(module_name: str, filename: str):
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    path = HERE / filename
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


policy = _load_sibling(
    "e09_wp03_fleet_api_integration_policy",
    "e09_wp03_fleet_api_integration_policy.py",
)
integration = _load_sibling(
    "e09_wp03_fleet_api_integration",
    "e09_wp03_fleet_api_integration.py",
)

FIXTURE = ROOT / "tests/fixtures/uad/fleet-osquery/fleet-api-integration.json"
DOC = ROOT / "docs/planning/fleet-osquery/fleet-api-integration.md"
OBSERVATION_SCHEMA = ROOT / "schemas/observations/v1.json"

UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")


def _fixture():
    return integration.load_fixture(FIXTURE)


def _raw_fixture():
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def _markdown_block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _expect_integration_error(document):
    try:
        integration.validate_fixture(document)
    except integration.IntegrationError as exc:
        return str(exc)
    raise AssertionError("expected IntegrationError")


def test_fixture_validates_and_covers_required_tags():
    fixture = _fixture()
    assert fixture["fleet"]["pin"] == "fleet-v4.62.0"
    assert fixture["fleet"]["osquery_pin"] == "5.14.1"
    assert fixture["license"]["selected_route"] is None
    assert fixture["license"]["vendored_upstream_source"] is False
    tags = {tag for case in fixture["cases"] for tag in case["tags"]}
    assert integration.REQUIRED_TAGS <= tags


def test_replay_matches_all_fixture_cases_and_never_leaks_tokens():
    fixture = _fixture()
    results = integration.replay(fixture)
    assert len(results) == len(fixture["cases"])
    by_id = {res.case_id: res for res in results}

    for case in fixture["cases"]:
        res = by_id[case["id"]]
        exp = case["expected"]
        assert res.disposition == exp["disposition"], case["id"]
        assert res.handshake_disposition == exp["handshake_disposition"], case["id"]
        assert res.error_type == exp["error_type"], case["id"]
        assert res.retryable is exp["retryable"], case["id"]
        assert res.server_version == exp["server_version"], case["id"]
        assert res.edition == exp["edition"], case["id"]
        assert list(res.requests_made) == exp["requests_made"], case["id"]
        assert list(res.pages_consumed) == exp["pages_consumed"], case["id"]
        assert res.attempts == exp["attempts"], case["id"]
        assert res.health_event["status"] == exp["health_status"], case["id"]
        assert res.health_event["redacted"] is True, case["id"]
        assert len(res.records) == exp["record_count"], case["id"]
        assert len(res.partial_failures) == exp["partial_failure_count"], case["id"]
        assert len(res.incompatible_fields) == exp["incompatible_field_count"], case["id"]
        assert list(res.dropped_fields) == exp["dropped_fields"], case["id"]
        assert len(res.pages_consumed) == len(set(res.pages_consumed)), case["id"]

        serialized_result = json.dumps(dataclasses.asdict(res))
        token = case["credentials"].get("token")
        if token:
            assert token not in serialized_result, case["id"]


def test_pagination_empty_pages_and_duplicate_cursor_semantics():
    by_id = {res.case_id: res for res in integration.replay(_fixture())}

    hosts_paged = by_id["paginated-hosts-read"]
    assert hosts_paged.disposition == policy.ACCEPTED
    assert len(hosts_paged.pages_consumed) == 3
    assert [r["source_record_id"] for r in hosts_paged.records] == ["1", "2", "3"]
    assert all(r["collection_target"] == "user_data" for r in hosts_paged.records)

    sw_cursor = by_id["paginated-software-cursor"]
    assert sw_cursor.disposition == policy.ACCEPTED
    assert all(r["collection_target"] == "software_catalog" for r in sw_cursor.records)

    empty_first = by_id["empty-first-page"]
    assert empty_first.disposition == policy.ACCEPTED_EMPTY
    assert empty_first.records == ()
    assert empty_first.health_event["status"] == "healthy"

    empty_tail = by_id["empty-trailing-page"]
    assert empty_tail.disposition == policy.ACCEPTED
    assert len(empty_tail.records) == 1
    assert len(empty_tail.pages_consumed) == 2

    dup = by_id["duplicate-cursor-rejected"]
    assert dup.disposition == policy.REJECTED_DUPLICATE_CURSOR
    assert dup.error_type == "CursorLoopError"
    assert dup.retryable is False
    assert dup.pages_consumed.count(
        "GET /api/v1/fleet/software/versions?after=cursor-sw-dup&per_page=1"
    ) == 1


def test_cursor_cycle_and_pagination_bounds():
    cfg = policy.OperatorConfig(
        tenant_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        org_id="org-synthetic-alpha",
        base_url="https://fleet-free.example.internal",
        max_pages=2,
        max_records=2,
    )

    # Returning to an earlier cursor in a multi-hop cycle (cur-a -> cur-b -> cur-a) fails closed.
    cycle_transport = integration.MockRestTransport(
        {
            "GET /api/v1/fleet/version": [
                {"status": 200, "body": {"version": "4.62.0", "edition": "free"}}
            ],
            "GET /api/v1/fleet/me": [
                {
                    "status": 200,
                    "body": {
                        "org_id": "org-synthetic-alpha",
                        "user": {"id": 1, "api_only": True, "global_role": "observer", "teams": []},
                    },
                }
            ],
            "GET /api/v1/fleet/hosts?after=cur-a": [
                {
                    "status": 200,
                    "body": {
                        "hosts": [{"id": 1, "uuid": "11111111-1111-4111-8111-111111111111"}],
                        "meta": {"has_next_results": True, "next_cursor": "cur-b"},
                    },
                }
            ],
            "GET /api/v1/fleet/hosts?after=cur-b": [
                {
                    "status": 200,
                    "body": {
                        "hosts": [{"id": 2, "uuid": "22222222-2222-4222-8222-222222222222"}],
                        "meta": {"has_next_results": True, "next_cursor": "cur-a"},
                    },
                }
            ],
        }
    )
    res_cycle = integration.FleetApiClient(
        cfg, lambda: "synthetic-test-token-placeholder", cycle_transport
    ).execute("cursor-cycle", [{"method": "GET", "path": "/api/v1/fleet/hosts", "query": {"after": "cur-a"}}])
    assert res_cycle.disposition == policy.REJECTED_DUPLICATE_CURSOR
    assert res_cycle.error_type == "CursorLoopError"
    assert cycle_transport.consumed_counts["GET /api/v1/fleet/hosts?after=cur-a"] == 1

    # max_pages ceiling halts cleanly and reports partial truncation.
    bounded_transport = integration.MockRestTransport(
        {
            "GET /api/v1/fleet/version": [
                {"status": 200, "body": {"version": "4.62.0", "edition": "free"}}
            ],
            "GET /api/v1/fleet/me": [
                {
                    "status": 200,
                    "body": {
                        "org_id": "org-synthetic-alpha",
                        "user": {"id": 1, "api_only": True, "global_role": "observer", "teams": []},
                    },
                }
            ],
            "GET /api/v1/fleet/hosts?page=0": [
                {
                    "status": 200,
                    "body": {
                        "hosts": [{"id": 1, "uuid": "11111111-1111-4111-8111-111111111111"}],
                        "meta": {"has_next_results": True},
                    },
                }
            ],
            "GET /api/v1/fleet/hosts?page=1": [
                {
                    "status": 200,
                    "body": {
                        "hosts": [{"id": 2, "uuid": "22222222-2222-4222-8222-222222222222"}],
                        "meta": {"has_next_results": True},
                    },
                }
            ],
        }
    )
    res_bound = integration.FleetApiClient(
        cfg, lambda: "synthetic-test-token-placeholder", bounded_transport
    ).execute("max-pages-bound", [{"method": "GET", "path": "/api/v1/fleet/hosts", "query": {"page": 0}}])
    assert res_bound.disposition == policy.ACCEPTED_PARTIAL
    assert len(res_bound.records) == 2
    assert len(res_bound.partial_failures) == 1
    assert "max_pages ceiling" in res_bound.partial_failures[0]["detail"]


def test_scope_mismatch_and_record_team_isolation():
    by_id = {res.case_id: res for res in integration.replay(_fixture())}
    for cid in ("scope-mismatch-org", "scope-mismatch-team", "scope-mismatch-tenant"):
        res = by_id[cid]
        assert res.disposition == policy.REJECTED_ORG_SCOPE
        assert res.error_type == "ScopeMismatchError"
        assert res.records == ()

    # Returned host record belonging to a different team than the scoped token fails closed.
    cfg = policy.OperatorConfig(
        tenant_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        org_id="org-synthetic-alpha",
        base_url="https://fleet-premium.example.internal",
        expected_edition="premium",
        allowed_team_ids=(10,),
        team_scope_required=True,
    )
    leak_transport = integration.MockRestTransport(
        {
            "GET /api/v1/fleet/version": [
                {"status": 200, "body": {"version": "4.62.0", "edition": "premium"}}
            ],
            "GET /api/v1/fleet/me": [
                {
                    "status": 200,
                    "body": {
                        "org_id": "org-synthetic-alpha",
                        "user": {
                            "id": 103,
                            "api_only": True,
                            "global_role": None,
                            "teams": [{"id": 10, "role": "observer"}],
                        },
                    },
                }
            ],
            "GET /api/v1/fleet/hosts?team_id=10": [
                {
                    "status": 200,
                    "body": {
                        "hosts": [
                            {
                                "id": 50,
                                "uuid": "55555555-5555-4555-8555-555555555555",
                                "team_id": 99,
                            }
                        ]
                    },
                }
            ],
        }
    )
    res_leak = integration.FleetApiClient(
        cfg, lambda: "synthetic-test-token-placeholder", leak_transport
    ).execute("team-leak", [{"method": "GET", "path": "/api/v1/fleet/hosts", "query": {"team_id": 10}}])
    assert res_leak.disposition == policy.REJECTED_ORG_SCOPE
    assert res_leak.error_type == "ScopeMismatchError"
    assert res_leak.records == ()


def test_redirects_writes_and_error_retry_semantics():
    by_id = {res.case_id: res for res in integration.replay(_fixture())}

    # Redirects across all 3xx statuses are never followed.
    assert by_id["redirect-302-rejected"].disposition == policy.REJECTED_REDIRECT
    assert by_id["redirect-302-rejected"].error_type == "RedirectProhibitedError"

    cfg = policy.OperatorConfig(
        tenant_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        org_id="org-synthetic-alpha",
        base_url="https://fleet-free.example.internal",
        max_retries=2,
        retry_after_cap_seconds=60,
    )
    for code in (301, 302, 303, 307, 308):
        tr = integration.MockRestTransport(
            {
                "GET /api/v1/fleet/version": [
                    {"status": 200, "body": {"version": "4.62.0", "edition": "free"}}
                ],
                "GET /api/v1/fleet/me": [
                    {
                        "status": 200,
                        "body": {
                            "org_id": "org-synthetic-alpha",
                            "user": {"id": 1, "api_only": True, "global_role": "observer", "teams": []},
                        },
                    }
                ],
                "GET /api/v1/fleet/hosts": [
                    {"status": code, "headers": {"location": "https://other.example.internal"}, "body": {}}
                ],
            }
        )
        res = integration.FleetApiClient(
            cfg, lambda: "synthetic-test-token-placeholder", tr
        ).execute(f"redirect-{code}", [{"method": "GET", "path": "/api/v1/fleet/hosts"}])
        assert res.disposition == policy.REJECTED_REDIRECT
        assert res.attempts == 3
        assert len(tr.requests) == 3

    # Write methods & paths refused pre-wire.
    for method, path in (
        ("POST", "/api/v1/fleet/hosts"),
        ("PUT", "/api/v1/fleet/hosts/1"),
        ("PATCH", "/api/v1/fleet/config"),
        ("DELETE", "/api/v1/fleet/hosts/1"),
        ("POST", "/api/v1/fleet/scripts/run"),
        ("POST", "/api/v1/fleet/queries/12/run"),
        ("POST", "/api/v1/fleet/software/install"),
        ("POST", "/api/v1/fleet/enrollment_profiles/automatic"),
        ("GET", "/api/v1/fleet/spec/enroll_secret"),
        ("GET", "/api/v1/fleet/enroll_secrets"),
        ("GET", "/api/v1/fleet/hosts/1/lock"),
    ):
        dec = policy.evaluate_request(method, path)
        assert not dec.allowed and dec.disposition == policy.PROHIBITED_WRITE

    # 429 Retry-After above cap halts without retrying.
    tr_cap = integration.MockRestTransport(
        {
            "GET /api/v1/fleet/version": [
                {"status": 200, "body": {"version": "4.62.0", "edition": "free"}}
            ],
            "GET /api/v1/fleet/me": [
                {
                    "status": 200,
                    "body": {
                        "org_id": "org-synthetic-alpha",
                        "user": {"id": 1, "api_only": True, "global_role": "observer", "teams": []},
                    },
                }
            ],
            "GET /api/v1/fleet/hosts": [
                {"status": 429, "headers": {"retry-after": "600"}, "body": {}}
            ],
        }
    )
    res_cap = integration.FleetApiClient(
        cfg, lambda: "synthetic-test-token-placeholder", tr_cap
    ).execute("over-cap", [{"method": "GET", "path": "/api/v1/fleet/hosts"}])
    assert res_cap.disposition == policy.RETRYABLE_RATE_LIMITED
    assert res_cap.error_type == "RateLimitError"
    assert res_cap.retryable is True
    assert res_cap.attempts == 3


def test_incompatible_fields_redaction_and_observation_envelopes():
    fixture = _fixture()
    by_id = {res.case_id: res for res in integration.replay(fixture)}

    partial_incompat = by_id["upstream-incompatible-field-partial"]
    assert partial_incompat.disposition == policy.ACCEPTED_PARTIAL
    assert partial_incompat.records[0]["field_status"]["os_version"] == "incompatible"
    assert "os_version" not in partial_incompat.records[0]["fields"]
    assert partial_incompat.incompatible_fields[0]["field"] == "os_version"

    rejected_incompat = by_id["upstream-incompatible-field-rejected"]
    assert rejected_incompat.disposition == policy.REJECTED_INCOMPATIBLE_FIELD
    assert rejected_incompat.error_type == "UpstreamCompatibilityError"

    # Offline proof and schema conformance for unit-specific user_data observations.
    paginated_case = next(c for c in fixture["cases"] if c["id"] == "paginated-hosts-read")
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
                result = integration.collect(paginated_case)

    schema = json.loads(OBSERVATION_SCHEMA.read_text(encoding="utf-8"))
    envelopes = integration.build_observations(
        result,
        source_id="10000000-0000-4000-8000-000000000001",
        device_id="10000000-0000-4000-8000-000000000002",
        observed_at="2026-01-01T00:00:00Z",
        ingested_at="2026-01-01T00:00:01Z",
    )
    assert len(envelopes) == 3
    allowed_keys = set(schema["properties"])
    required_keys = set(schema["required"])
    for env in envelopes:
        assert required_keys <= set(env)
        assert set(env) <= allowed_keys
        for uuid_field in ("source_id", "device_id", "observation_id"):
            assert UUID_RE.fullmatch(env[uuid_field]), uuid_field
        assert env["schema_version"] == "1.0.0"
        assert env["catalog_id"] is None
        assert env["match_confidence"] is None
        assert env["normalized_value"]["collection_target"] == "user_data"

    # Software catalog records do not mix into user_data observation envelopes.
    sw_envelopes = integration.build_observations(
        by_id["paginated-software-cursor"],
        source_id="10000000-0000-4000-8000-000000000001",
        device_id="10000000-0000-4000-8000-000000000002",
        observed_at="2026-01-01T00:00:00Z",
        ingested_at="2026-01-01T00:00:01Z",
    )
    assert sw_envelopes == []

    # Redacted secrets & osquery case scrubs all tokens/serials/addresses.
    redacted = by_id["redacted-tokens-and-osquery"]
    serialized = json.dumps(dataclasses.asdict(redacted))
    for forbidden in (
        "synthetic-serial-placeholder",
        "synthetic-board-placeholder",
        "192.0.2.10",
        "00:00:5e:00:53:10",
        "synthetic-test-bearer-token-placeholder",
    ):
        assert forbidden not in serialized


def test_prewire_config_and_os_boundaries():
    bad_configs = [
        policy.OperatorConfig("t1", "o1", "http://fleet.example.internal"),
        policy.OperatorConfig("t1", "o1", "https://user:pass@fleet.example.internal"),
        policy.OperatorConfig("t1", "o1", "https://fleet.example.internal/extra"),
        policy.OperatorConfig("t1", "o1", "https://localhost"),
        policy.OperatorConfig("t1", "o1", "https://127.0.0.1"),
        policy.OperatorConfig("t1", "o1", "https://fleet.example.internal", tls_verify=False),
        policy.OperatorConfig("t1", "o1", "https://fleet.example.internal", operator_dns_resolved=False),
    ]
    for cfg in bad_configs:
        dec = policy.validate_operator_config(cfg)
        assert not dec.allowed
        assert dec.disposition == policy.REJECTED_INSECURE_TRANSPORT

    assert (
        policy.validate_operator_config(
            policy.OperatorConfig("t1", "o1", "https://fleet.example.internal", team_scope_required=True)
        ).disposition
        == policy.REJECTED_ORG_SCOPE
    )
    assert (
        policy.validate_operator_config(
            policy.OperatorConfig("t1", "o1", "https://fleet.example.internal", per_page=501)
        ).disposition
        == policy.REJECTED_INVALID_REQUEST
    )
    assert (
        policy.validate_operator_config(
            policy.OperatorConfig("t1", "o1", "https://fleet.example.internal", max_pages=101)
        ).disposition
        == policy.REJECTED_INVALID_REQUEST
    )
    assert (
        policy.evaluate_request("GET", "/api/v1/fleet/hosts/1/mdm", host_os="freebsd").disposition
        == policy.NOT_YET_VERIFIED
    )


def test_fixture_validation_rejects_mutations():
    base = _raw_fixture()

    unknown_top = copy.deepcopy(base)
    unknown_top["extra"] = 1
    assert "unknown fields" in _expect_integration_error(unknown_top)

    bad_pin = copy.deepcopy(base)
    bad_pin["fleet"]["pin"] = "fleet-v4.0.0"
    assert "fleet-v4.62.0" in _expect_integration_error(bad_pin)

    redirects_enabled = copy.deepcopy(base)
    redirects_enabled["client_boundary"]["follow_redirects"] = True
    assert "redirects must never be followed" in _expect_integration_error(redirects_enabled)

    dup_pages = copy.deepcopy(base)
    dup_pages["client_boundary"]["consume_pages_once"] = False
    assert "consumed once" in _expect_integration_error(dup_pages)

    dup_id = copy.deepcopy(base)
    dup_id["cases"].append(copy.deepcopy(dup_id["cases"][0]))
    assert "duplicate case id" in _expect_integration_error(dup_id)

    missing_tag = copy.deepcopy(base)
    missing_tag["cases"] = [c for c in missing_tag["cases"] if "duplicate-cursor" not in c["tags"]]
    assert "duplicate-cursor" in _expect_integration_error(missing_tag)


def test_doc_matches_rendered_tables_and_fixture_digest():
    fixture = _fixture()
    doc_text = DOC.read_text(encoding="utf-8")
    assert _markdown_block(doc_text, "BOUNDARY TABLE") == integration.render_boundary_table()
    assert _markdown_block(doc_text, "CASE TABLE") == integration.render_case_table(fixture)
    assert _markdown_block(doc_text, "FIXTURE DIGEST") == f"sha256: {integration.fixture_digest(FIXTURE)}"
