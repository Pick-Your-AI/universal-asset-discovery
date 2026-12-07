"""Offline contract and boundary tests for Fleet server integration (#607).

Stdlib-only (Python 3.12+): uses ``importlib.util.spec_from_file_location`` and
registers ``sys.modules[spec.name] = mod`` before ``exec_module`` so full-repo
pytest has zero module import collisions.
"""

from __future__ import annotations

import copy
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
    "e09_wp02_fleet_server_policy",
    "e09_wp02_fleet_server_policy.py",
)
integration = _load_sibling(
    "e09_wp02_fleet_server_integration",
    "e09_wp02_fleet_server_integration.py",
)

FIXTURE = ROOT / "tests/fixtures/uad/fleet-osquery/fleet-server-integration.json"
DOC = ROOT / "docs/planning/fleet-osquery/fleet-server-integration.md"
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


def test_replay_matches_all_fixture_cases():
    fixture = _fixture()
    results = integration.replay(fixture)
    assert len(results) == len(fixture["cases"])
    by_id = {res.case_id: res for res in results}

    for case in fixture["cases"]:
        res = by_id[case["id"]]
        exp = case["expected"]
        assert res.disposition == exp["disposition"], case["id"]
        assert res.handshake_disposition == exp["handshake_disposition"], case["id"]
        assert res.server_version == exp["server_version"], case["id"]
        assert res.edition == exp["edition"], case["id"]
        assert list(res.requests_made) == exp["requests_made"], case["id"]
        assert res.attempts == exp["attempts"], case["id"]
        assert res.health_event["status"] == exp["health_status"], case["id"]
        assert res.health_event["redacted"] is True, case["id"]
        assert len(res.records) == exp["record_count"], case["id"]
        assert list(res.dropped_fields) == exp["dropped_fields"], case["id"]
        json.dumps(res.health_event)


def test_testing_requirements_tls_org_healthy_missing_creds_and_redacted_health():
    by_id = {res.case_id: res for res in integration.replay(_fixture())}

    # 1. Stub TLS failure: fails closed on first attempt and scrubs token from detail.
    tls = by_id["tls-failure"]
    assert tls.disposition == policy.REJECTED_TLS_ERROR
    assert tls.attempts == 1
    assert tls.health_event["status"] == "error"
    assert tls.health_event["redacted"] is True
    assert "synthetic-test-bearer-token-placeholder" not in json.dumps(tls.health_event)
    assert "[REDACTED]" in tls.health_event["detail"]
    assert {"authorization", "explicit_secret"} <= set(tls.health_event["redacted_fields"])

    # 2. Wrong organization scope & wrong team scope: zero inventory reads.
    org = by_id["wrong-org-scope"]
    assert org.disposition == policy.REJECTED_ORG_SCOPE
    assert org.health_event["status"] == "denied"
    assert not any("/hosts" in req for req in org.requests_made)

    team = by_id["wrong-team-scope"]
    assert team.disposition == policy.REJECTED_ORG_SCOPE
    assert not any("/hosts" in req for req in team.requests_made)

    # 3. Healthy read: handshake discovers version/edition/capabilities + observations.
    healthy = by_id["healthy-read"]
    assert healthy.disposition == policy.ACCEPTED
    assert healthy.server_version == "4.62.0"
    assert healthy.edition == "free"
    assert healthy.capabilities["read_only"] is True
    assert healthy.capabilities["write_operations_allowed"] is False
    assert (
        healthy.capabilities["operations"]["fleet-teams-list"]["status"]
        == policy.REJECTED_EDITION_GATED
    )
    assert (
        healthy.capabilities["operations"]["fleet-hosts-list"]["status"] == "supported"
    )
    assert healthy.records[1]["field_status"]["os_version"] == "omitted"
    assert healthy.records[0]["field_status"]["build"] == "empty"
    assert healthy.records[0]["field_status"]["team_id"] == "null"

    # 4. Credentials missing: pre-wire denial, zero transport attempts.
    creds = by_id["credentials-missing"]
    assert creds.disposition == policy.REJECTED_CREDENTIALS_MISSING
    assert creds.attempts == 0
    assert creds.requests_made == ()
    assert creds.health_event["status"] == "denied"

    # 5. Redacted health & recorded osquery drops sensitive fields everywhere.
    redacted = by_id["healthy-read-recorded-osquery-redacted"]
    assert redacted.disposition == policy.ACCEPTED_PARTIAL
    serialized = json.dumps({"records": redacted.records, "health": redacted.health_event})
    for forbidden in (
        "synthetic-serial-placeholder",
        "synthetic-board-placeholder",
        "192.0.2.10",
        "00:00:5e:00:53:10",
        "synthetic-test-bearer-token-placeholder",
    ):
        assert forbidden not in serialized


def test_healthy_read_is_offline_and_conforms_to_observation_schema_v1():
    case = next(c for c in _fixture()["cases"] if c["id"] == "healthy-read")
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
                result = integration.collect(case)

    schema = json.loads(OBSERVATION_SCHEMA.read_text(encoding="utf-8"))
    envelopes = integration.build_observations(
        result,
        source_id="10000000-0000-4000-8000-000000000001",
        device_id="10000000-0000-4000-8000-000000000002",
        observed_at="2026-01-01T00:00:00Z",
        ingested_at="2026-01-01T00:00:01Z",
    )
    assert len(envelopes) == 2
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
    assert envelopes[0]["quality"]["state"] == "observed"
    assert envelopes[1]["quality"]["state"] == "partial"


def test_prohibited_writes_and_transport_boundaries_fail_closed():
    write_requests = [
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
    ]
    for method, path in write_requests:
        decision = policy.evaluate_request(method, path)
        assert not decision.allowed, (method, path)
        assert decision.disposition == policy.PROHIBITED_WRITE, (method, path)

    # Host search query parameter and path traversal are also refused pre-wire.
    assert policy.evaluate_request("GET", "/api/v1/fleet/hosts", {"query": "serial"}).disposition == (
        policy.REJECTED_NOT_APPROVED
    )
    assert policy.evaluate_request("GET", "/api/v1/fleet/../admin").disposition == (
        policy.REJECTED_INVALID_REQUEST
    )

    bad_configs = [
        policy.OperatorConfig("t1", "o1", "http://fleet.example.internal"),
        policy.OperatorConfig("t1", "o1", "https://user:pass@fleet.example.internal"),
        policy.OperatorConfig("t1", "o1", "https://fleet.example.internal/extra"),
        policy.OperatorConfig("t1", "o1", "https://localhost"),
        policy.OperatorConfig("t1", "o1", "https://127.0.0.1"),
        policy.OperatorConfig("t1", "o1", "https://fleet.example.internal", tls_verify=False),
        policy.OperatorConfig(
            "t1", "o1", "https://fleet.example.internal", operator_dns_resolved=False
        ),
    ]
    for cfg in bad_configs:
        dec = policy.validate_operator_config(cfg)
        assert not dec.allowed
        assert dec.disposition == policy.REJECTED_INSECURE_TRANSPORT

    assert (
        policy.validate_operator_config(
            policy.OperatorConfig("t1", "o1", "https://fleet.example.internal", tenant_approved=False)
        ).disposition
        == policy.REJECTED_NOT_APPROVED
    )
    assert (
        policy.validate_operator_config(
            policy.OperatorConfig("t1", "o1", "https://fleet.example.internal", max_retries=4)
        ).disposition
        == policy.REJECTED_INVALID_REQUEST
    )


def test_bounded_retry_edges_and_handshake_failures():
    cfg = policy.OperatorConfig(
        tenant_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        org_id="org-synthetic-alpha",
        base_url="https://fleet.example.internal",
        max_retries=1,
        retry_after_cap_seconds=60,
    )
    # Retry-After above cap stops immediately without retrying.
    transport_cap = integration.MockRestTransport(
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
    res_cap = integration.FleetServerConnector(
        cfg, lambda: "synthetic-test-token-placeholder", transport_cap
    ).execute("over-cap", [{"method": "GET", "path": "/api/v1/fleet/hosts"}])
    assert res_cap.disposition == policy.RETRYABLE_RATE_LIMITED
    assert res_cap.attempts == 3

    # Transient timeout retries up to max_retries=1 then fails closed.
    transport_to = integration.MockRestTransport(
        {
            "GET /api/v1/fleet/version": [
                {"fault": "timeout", "detail": "synthetic timeout"},
                {"fault": "timeout", "detail": "synthetic timeout"},
            ]
        }
    )
    res_to = integration.FleetServerConnector(
        cfg, lambda: "synthetic-test-token-placeholder", transport_to
    ).execute("timeout-bound", [{"method": "GET", "path": "/api/v1/fleet/hosts"}])
    assert res_to.disposition == policy.RETRYABLE_UPSTREAM_ERROR
    assert res_to.attempts == 2
    assert res_to.retry_waits_seconds == (1.0,)

    # api_only=False fails closed as non-readonly identity.
    hs = policy.evaluate_handshake(
        cfg,
        {"version": "4.62.0"},
        {
            "org_id": "org-synthetic-alpha",
            "user": {"id": 1, "api_only": False, "global_role": "observer", "teams": []},
        },
    )
    assert hs.disposition == policy.REJECTED_NON_READONLY_IDENTITY


def test_fixture_validation_rejects_mutations():
    base = _raw_fixture()

    unknown_top = copy.deepcopy(base)
    unknown_top["extra"] = 1
    assert "unknown fields" in _expect_integration_error(unknown_top)

    bad_pin = copy.deepcopy(base)
    bad_pin["fleet"]["pin"] = "fleet-v4.0.0"
    assert "fleet-v4.62.0" in _expect_integration_error(bad_pin)

    vendored = copy.deepcopy(base)
    vendored["license"]["vendored_upstream_source"] = True
    assert "expected false" in _expect_integration_error(vendored)

    dup_id = copy.deepcopy(base)
    dup_id["cases"].append(copy.deepcopy(dup_id["cases"][0]))
    assert "duplicate case id" in _expect_integration_error(dup_id)

    missing_tag = copy.deepcopy(base)
    missing_tag["cases"] = [c for c in missing_tag["cases"] if "tls-failure" not in c["tags"]]
    assert "tls-failure" in _expect_integration_error(missing_tag)


def test_doc_matches_rendered_tables_and_fixture_digest():
    fixture = _fixture()
    doc_text = DOC.read_text(encoding="utf-8")
    assert _markdown_block(doc_text, "BOUNDARY TABLE") == integration.render_boundary_table()
    assert _markdown_block(doc_text, "CASE TABLE") == integration.render_case_table(fixture)
    assert _markdown_block(doc_text, "FIXTURE DIGEST") == f"sha256: {integration.fixture_digest(FIXTURE)}"
