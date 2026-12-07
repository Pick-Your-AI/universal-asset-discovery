"""Offline tests for Fleet device identity mapping (#663 / #685).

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
    "e09_wp16_fleet_device_identity_mapping_policy",
    "e09_wp16_fleet_device_identity_mapping_policy.py",
)
mapper = _load_sibling(
    "e09_wp16_fleet_device_identity_mapping",
    "e09_wp16_fleet_device_identity_mapping.py",
)

FIXTURE = ROOT / "tests/fixtures/uad/fleet-osquery/fleet-device-identity-mapping.json"
DOC = ROOT / "docs/planning/fleet-osquery/fleet-device-identity-mapping.md"
OBSERVATION_SCHEMA = ROOT / "schemas/observations/v1.json"

UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")


def _fixture():
    return mapper.load_fixture(FIXTURE)


def _raw_fixture():
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def _markdown_block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _expect_fixture_error(document):
    try:
        mapper.validate_fixture(document)
    except mapper.IdentityFixtureError as exc:
        return str(exc)
    raise AssertionError("expected IdentityFixtureError")


def _server_payload(
    hosts: list[dict],
    *,
    fleet_instance_id: str = "fleet-srv-alpha",
    org_id: str = "org-synthetic-alpha",
    tenant_id: str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
    edition: str = "free",
    team_id: int | None = None,
):
    query = {"team_id": team_id} if team_id is not None else None
    path_key = f"/api/v1/fleet/hosts?team_id={team_id}" if team_id is not None else "/api/v1/fleet/hosts"
    user = (
        {"id": 101, "api_only": True, "global_role": None, "teams": [{"id": team_id, "role": "observer"}]}
        if team_id is not None
        else {"id": 1, "api_only": True, "global_role": "observer", "teams": []}
    )
    op = {"method": "GET", "path": "/api/v1/fleet/hosts"}
    if query:
        op["query"] = query
    return {
        "config": {
            "fleet_instance_id": fleet_instance_id,
            "org_id": org_id,
            "base_url": f"https://{fleet_instance_id}.example.internal",
            "expected_edition": edition,
            "allowed_team_ids": [team_id] if team_id is not None else [],
            "team_scope_required": team_id is not None,
            "tls_verify": True,
            "operator_dns_resolved": True,
            "token": "synthetic-test-token-placeholder",
        },
        "operations": [op],
        "responses": {
            "GET /api/v1/fleet/version": [
                {"status": 200, "body": {"version": "4.62.0", "edition": edition}}
            ],
            "GET /api/v1/fleet/me": [
                {
                    "status": 200,
                    "body": {"tenant_id": tenant_id, "org_id": org_id, "user": user},
                }
            ],
            f"GET {path_key}": [{"status": 200, "body": {"hosts": hosts}}],
        },
    }


def test_fixture_validates_and_covers_required_tags():
    fixture = _fixture()
    assert fixture["fleet"]["pin"] == "fleet-v4.62.0"
    assert fixture["fleet"]["osquery_pin"] == "5.14.1"
    assert fixture["license"]["selected_route"] is None
    assert fixture["license"]["vendored_upstream_source"] is False
    assert fixture["identity_boundary"]["trust_hostname_alone"] is False
    assert fixture["identity_boundary"]["trust_hardware_serial_alone"] is False
    assert fixture["identity_boundary"]["e07_enrollment_gate_required"] is True
    assert fixture["identity_boundary"]["collection_target"] == "user_data"
    tags = {tag for case in fixture["cases"] for tag in case["tags"]}
    assert mapper.REQUIRED_TAGS <= tags


def test_replay_matches_all_fixture_cases_and_never_leaks_secrets():
    fixture = _fixture()
    results = mapper.replay(fixture)
    assert len(results) == len(fixture["cases"])
    by_id = {res.case_id: res for res in results}

    for case in fixture["cases"]:
        res = by_id[case["id"]]
        exp = case["expected"]
        assert res.disposition == exp["disposition"], case["id"]
        assert res.error_type == exp["error_type"], case["id"]
        assert res.mapped_count == exp["mapped_count"], case["id"]
        assert res.preserved_count == exp["preserved_count"], case["id"]
        assert res.new_enrollment_count == exp["new_enrollment_count"], case["id"]
        assert res.unresolved_count == exp["unresolved_count"], case["id"]
        assert res.refused_count == exp["refused_count"], case["id"]
        assert list(res.device_uuids) == exp["device_uuids"], case["id"]
        assert list(res.mapping_statuses) == exp["mapping_statuses"], case["id"]
        assert list(res.requests_made) == exp["requests_made"], case["id"]
        assert res.health_event["status"] == exp["health_status"], case["id"]
        assert res.health_event["redacted"] is True, case["id"]
        assert list(res.dropped_fields) == exp["dropped_fields"], case["id"]

        serialized = json.dumps(dataclasses.asdict(res))
        for srv in case["servers"]:
            token = (srv.get("config") or {}).get("token")
            if token:
                assert token not in serialized, case["id"]
        for enr in case["enrollments"]:
            marker = enr.get("marker")
            if marker:
                assert marker not in serialized, case["id"]


def test_approved_link_survives_refresh_and_sequential_refreshes():
    by_id = {res.case_id: res for res in mapper.replay(_fixture())}
    res = by_id["preserved-approved-link-survives-refresh"]
    assert res.disposition == policy.ACCEPTED
    assert res.device_uuids == ("11111111-1111-4111-8111-111111111111",)
    assert res.mapping_statuses == (policy.MAPPING_PRESERVED_APPROVED,)
    assert res.outcomes[0].untrusted_signals_ignored == ("hardware_serial", "hostname")

    # Enroll in pass 1, then refresh with changed hostname & serial in pass 2 -> same UUID preserved.
    tenant_id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    ledger = mapper.FleetIdentityLedger(
        tenant_id=tenant_id,
        now="2026-01-01T00:05:00Z",
        enrollments=[
            {
                "enrollment_id": "enroll-seq-1",
                "tenant_id": tenant_id,
                "fleet_instance_id": "fleet-srv-alpha",
                "team_id": None,
                "host_id": 500,
                "installation_id": "inst-seq-500",
                "approval_id": "appr-seq-1",
                "approved_by": "owner-alice",
                "approver_role": "owner",
                "collector_type": "fleet",
                "collector_version": "fleet-v4.62.0",
                "marker": "synthetic-test-marker-placeholder-seq",
                "issued_at": "2026-01-01T00:00:00Z",
                "expires_at": "2026-01-01T00:10:00Z",
                "preview_categories": ["device_identity"],
                "accepted_categories": ["device_identity"],
            }
        ],
    )
    mc = policy.MappingConfig(tenant_id=tenant_id, now="2026-01-01T00:05:00Z")
    engine = mapper.FleetIdentityMapper(mc, ledger)

    pass1 = engine.execute(
        "seq-pass-1",
        [
            _server_payload(
                [
                    {
                        "id": 500,
                        "team_id": None,
                        "installation_id": "inst-seq-500",
                        "hostname": "initial-name.example.internal",
                        "hardware_serial": "SYNTHETIC-SER-INITIAL",
                    }
                ]
            )
        ],
    )
    assert pass1.disposition == policy.ACCEPTED
    assert pass1.new_enrollment_count == 1
    issued_uuid = pass1.device_uuids[0]
    assert UUID_RE.fullmatch(issued_uuid)

    pass2 = engine.execute(
        "seq-pass-2",
        [
            _server_payload(
                [
                    {
                        "id": 500,
                        "team_id": None,
                        "installation_id": "inst-seq-500",
                        "hostname": "renamed-after-reimage.example.internal",
                        "hardware_serial": "SYNTHETIC-SER-MODIFIED",
                    }
                ]
            )
        ],
    )
    assert pass2.disposition == policy.ACCEPTED
    assert pass2.preserved_count == 1
    assert pass2.new_enrollment_count == 0
    assert pass2.device_uuids == (issued_uuid,)
    assert pass2.mapping_statuses == (policy.MAPPING_PRESERVED_APPROVED,)


def test_recycled_host_ids_and_deleted_reenrolled_do_not_collapse():
    by_id = {res.case_id: res for res in mapper.replay(_fixture())}

    reenrolled = by_id["deleted-and-reenrolled-host-recycled-id-new-uuid"]
    assert reenrolled.disposition == policy.ACCEPTED
    assert reenrolled.mapping_statuses == (policy.MAPPING_RE_ENROLLED_NEW_UUID,)
    assert reenrolled.device_uuids == ("33333333-3333-4333-8333-333333333042",)
    assert reenrolled.device_uuids[0] != "11111111-1111-4111-8111-111111111042"
    assert reenrolled.outcomes[0].re_enrollment_of == "enroll-42-old"

    recycled_denied = by_id["recycled-host-id-without-enrollment-refused"]
    assert recycled_denied.disposition == policy.REJECTED_UNRESOLVED_BINDING
    assert recycled_denied.error_type == "UnresolvedBindingError"
    assert recycled_denied.device_uuids == ()
    assert "recycled Fleet host_id 42" in recycled_denied.outcomes[0].detail


def test_shared_names_and_untrusted_signals_never_collapse():
    by_id = {res.case_id: res for res in mapper.replay(_fixture())}

    shared = by_id["shared-hostname-and-serial-do-not-collapse"]
    assert shared.disposition == policy.ACCEPTED
    assert shared.mapped_count == 2
    assert len(set(shared.device_uuids)) == 2
    assert shared.mapping_statuses == (
        policy.MAPPING_PRESERVED_APPROVED,
        policy.MAPPING_NEWLY_ENROLLED,
    )

    refused = by_id["hostname-and-serial-alone-refused"]
    assert refused.disposition == policy.REJECTED_UNVERIFIED_SIGNAL
    assert refused.error_type == "UntrustedIdentitySignalError"
    assert refused.device_uuids == ()

    # MappingConfig explicitly rejects allow_hostname_alone or allow_serial_alone.
    for kw in ({"allow_hostname_alone": True}, {"allow_serial_alone": True}):
        dec = policy.validate_mapping_config(
            policy.MappingConfig(
                tenant_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                now="2026-01-01T00:05:00Z",
                **kw,
            )
        )
        assert not dec.allowed
        assert dec.disposition == policy.REJECTED_UNVERIFIED_SIGNAL


def test_multi_server_teams_isolation():
    by_id = {res.case_id: res for res in mapper.replay(_fixture())}
    res = by_id["multi-server-teams-isolated-mappings"]
    assert res.disposition == policy.ACCEPTED
    assert res.mapped_count == 3
    assert len(set(res.device_uuids)) == 3
    assert len({o.scoped_token for o in res.outcomes}) == 3
    # Same numeric team_id=10 and host_id=42 across fleet-srv-alpha and fleet-srv-beta stay distinct.
    alpha_t10 = next(
        o for o in res.outcomes if o.fleet_instance_id == "fleet-srv-alpha" and o.team_id == 10
    )
    beta_t10 = next(
        o for o in res.outcomes if o.fleet_instance_id == "fleet-srv-beta" and o.team_id == 10
    )
    assert alpha_t10.host_id == beta_t10.host_id == 42
    assert alpha_t10.device_uuid != beta_t10.device_uuid
    assert alpha_t10.scoped_token != beta_t10.scoped_token


def test_tenant_mismatch_and_cross_tenant_isolation():
    by_id = {res.case_id: res for res in mapper.replay(_fixture())}

    hs_mismatch = by_id["tenant-mismatch-handshake-rejected"]
    assert hs_mismatch.disposition == policy.REJECTED_TENANT_MISMATCH
    assert hs_mismatch.error_type == "TenantMismatchError"
    assert hs_mismatch.mapped_count == 0

    binding_mismatch = by_id["tenant-mismatch-binding-isolated"]
    assert binding_mismatch.disposition == policy.REJECTED_TENANT_MISMATCH
    assert binding_mismatch.error_type == "TenantMismatchError"
    assert binding_mismatch.device_uuids == ()
    # Tenant B's device_uuid never leaks anywhere in result.
    assert "99999999-9999-4999-8999-bbbbbbbbbbbb" not in json.dumps(
        dataclasses.asdict(binding_mismatch)
    )

    # Scoped installation tokens across tenants for identical server/team/host/installation differ.
    tok_a = policy.scoped_installation_token(
        policy.DEFAULT_BINDING_SECRET,
        tenant_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        fleet_instance_id="fleet-srv-alpha",
        team_id=10,
        host_id=42,
        installation_id="inst-shared",
    )
    tok_b = policy.scoped_installation_token(
        policy.DEFAULT_BINDING_SECRET,
        tenant_id="bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        fleet_instance_id="fleet-srv-alpha",
        team_id=10,
        host_id=42,
        installation_id="inst-shared",
    )
    assert tok_a != tok_b


def test_e07_enrollment_boundaries_ttl_replay_role_consent_and_collisions():
    tenant_id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    base_enrollment = {
        "enrollment_id": "enroll-b-1",
        "tenant_id": tenant_id,
        "fleet_instance_id": "fleet-srv-alpha",
        "team_id": None,
        "host_id": 600,
        "installation_id": "inst-600",
        "approval_id": "appr-600",
        "approved_by": "owner-alice",
        "approver_role": "owner",
        "collector_type": "fleet",
        "collector_version": "fleet-v4.62.0",
        "marker": "synthetic-test-marker-placeholder-600",
        "issued_at": "2026-01-01T00:00:00Z",
        "expires_at": "2026-01-01T00:15:00Z",  # exactly 900s
        "preview_categories": ["device_identity", "inventory_passive"],
        "accepted_categories": ["device_identity", "inventory_passive"],
    }

    # Enrolled 1 second before expiry succeeds; at expiry second fails.
    mc_before = policy.MappingConfig(tenant_id=tenant_id, now="2026-01-01T00:14:59Z")
    ledger_ok = mapper.FleetIdentityLedger(
        tenant_id=tenant_id,
        now=mc_before.now,
        enrollments=[copy.deepcopy(base_enrollment)],
    )
    res_ok = mapper.FleetIdentityMapper(mc_before, ledger_ok).execute(
        "ttl-before",
        [_server_payload([{"id": 600, "team_id": None, "installation_id": "inst-600"}])],
    )
    assert res_ok.disposition == policy.ACCEPTED

    mc_at = policy.MappingConfig(tenant_id=tenant_id, now="2026-01-01T00:15:00Z")
    ledger_exp = mapper.FleetIdentityLedger(
        tenant_id=tenant_id,
        now=mc_at.now,
        enrollments=[copy.deepcopy(base_enrollment)],
    )
    res_exp = mapper.FleetIdentityMapper(mc_at, ledger_exp).execute(
        "ttl-at",
        [_server_payload([{"id": 600, "team_id": None, "installation_id": "inst-600"}])],
    )
    assert res_exp.disposition == policy.REJECTED_ENROLLMENT_DENIED

    # Non-admin approver, revoked approval, consent mismatch, TTL > 900s, and UUID collision all fail closed.
    bad_mutations = [
        {"approver_role": "observer"},
        {"approval_revoked": True},
        {"accepted_categories": ["device_identity"]},
        {"expires_at": "2026-01-01T00:15:01Z"},
        {"collector_version": "fleet-v4.61.0"},
        {"injected_device_uuid": "77777777-7777-4777-8777-777777777777"},
    ]
    for idx, mut in enumerate(bad_mutations):
        enr = copy.deepcopy(base_enrollment)
        enr.update(mut)
        ledger_bad = mapper.FleetIdentityLedger(
            tenant_id=tenant_id,
            now=mc_before.now,
            enrollments=[enr],
            issued_uuids=["77777777-7777-4777-8777-777777777777"],
        )
        res_bad = mapper.FleetIdentityMapper(mc_before, ledger_bad).execute(
            f"bad-e07-{idx}",
            [_server_payload([{"id": 600, "team_id": None, "installation_id": "inst-600"}])],
        )
        assert res_bad.disposition == policy.REJECTED_ENROLLMENT_DENIED, mut
        assert res_bad.device_uuids == ()


def test_version_edition_os_and_permission_boundaries():
    # Pre-wire transport & config boundaries
    bad_servers = [
        policy.ServerConfig("s1", "o1", "http://fleet.example.internal", token="synthetic-test"),
        policy.ServerConfig("s1", "o1", "https://localhost", token="synthetic-test"),
        policy.ServerConfig("s1", "o1", "https://127.0.0.1", token="synthetic-test"),
        policy.ServerConfig("s1", "o1", "https://fleet.example.internal", tls_verify=False, token="synthetic-test"),
        policy.ServerConfig("s1", "o1", "https://fleet.example.internal", operator_dns_resolved=False, token="synthetic-test"),
    ]
    for srv in bad_servers:
        dec = policy.validate_server_config(srv)
        assert not dec.allowed and dec.disposition == policy.REJECTED_INSECURE_TRANSPORT

    assert (
        policy.validate_server_config(
            policy.ServerConfig("s1", "o1", "https://fleet.example.internal", token=None)
        ).disposition
        == policy.REJECTED_CREDENTIALS_MISSING
    )

    # Write & secret paths rejected pre-wire
    for method, path in (
        ("POST", "/api/v1/fleet/hosts"),
        ("DELETE", "/api/v1/fleet/hosts/1"),
        ("POST", "/api/v1/fleet/queries/1/run"),
        ("GET", "/api/v1/fleet/spec/enroll_secret"),
        ("GET", "/api/v1/fleet/hosts/1/lock"),
    ):
        assert policy.evaluate_request(method, path).disposition == policy.PROHIBITED_WRITE

    # OS-gated MDM & osquery table checks
    assert (
        policy.evaluate_request("GET", "/api/v1/fleet/hosts/1/mdm", host_os="linux").disposition
        == policy.REJECTED_NOT_APPROVED
    )
    assert (
        policy.evaluate_request("GET", "/api/v1/fleet/hosts/1/mdm", host_os="macos").allowed
        is True
    )
    _, _, disp_osq, _ = policy.validate_osquery_evidence(
        {"table": "deb_packages", "rows": []}, host_os="windows"
    )
    assert disp_osq == policy.NOT_YET_VERIFIED

    # Non-readonly /me role refused
    mc = policy.MappingConfig(
        tenant_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", now="2026-01-01T00:05:00Z"
    )
    sc = policy.ServerConfig("s1", "org-1", "https://fleet.example.internal", token="synthetic-test")
    hs = policy.evaluate_handshake(
        mc,
        sc,
        {"version": "4.62.0", "edition": "free"},
        {
            "tenant_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            "org_id": "org-1",
            "user": {"id": 1, "api_only": True, "global_role": "admin", "teams": []},
        },
    )
    assert hs.disposition == policy.REJECTED_NON_READONLY_IDENTITY


def test_offline_proof_redaction_and_observation_envelopes():
    fixture = _fixture()
    preserved_case = next(
        c for c in fixture["cases"] if c["id"] == "preserved-approved-link-survives-refresh"
    )
    with unittest.mock.patch("builtins.open", side_effect=AssertionError("unexpected open")):
        with unittest.mock.patch.object(
            socket, "socket", side_effect=AssertionError("unexpected socket")
        ):
            with unittest.mock.patch.object(
                socket,
                "create_connection",
                side_effect=AssertionError("unexpected connect"),
            ):
                res = mapper.collect(preserved_case)

    schema = json.loads(OBSERVATION_SCHEMA.read_text(encoding="utf-8"))
    envelopes = mapper.build_observations(
        res,
        source_id="10000000-0000-4000-8000-000000000001",
        observed_at="2026-01-01T00:05:00Z",
        ingested_at="2026-01-01T00:05:01Z",
    )
    assert len(envelopes) == 1
    env = envelopes[0]
    assert set(schema["required"]) <= set(env)
    assert set(env) <= set(schema["properties"])
    for field in ("source_id", "device_id", "observation_id"):
        assert UUID_RE.fullmatch(env[field]), field
    assert env["device_id"] == "11111111-1111-4111-8111-111111111111"
    assert env["catalog_id"] is None
    assert env["match_confidence"] is None
    assert env["normalized_value"]["collection_target"] == "user_data"

    # Partial batch emits envelope ONLY for the approved host, never for the unresolved host.
    by_id = {r.case_id: r for r in mapper.replay(fixture)}
    partial_envelopes = mapper.build_observations(
        by_id["partial-batch-approved-and-unresolved"],
        source_id="10000000-0000-4000-8000-000000000001",
        observed_at="2026-01-01T00:05:00Z",
        ingested_at="2026-01-01T00:05:01Z",
    )
    assert len(partial_envelopes) == 1
    assert partial_envelopes[0]["quality"]["state"] == "partial"

    # Redaction check on secrets & serials
    redacted_res = by_id["redacted-tokens-and-osquery-evidence"]
    serialized = json.dumps(dataclasses.asdict(redacted_res))
    for secret_str in (
        "synthetic-test-bearer-token-placeholder",
        "synthetic-node-key-placeholder",
        "synthetic-enroll-secret-placeholder",
        "SYNTHETIC-SER-0010",
        "SYNTHETIC-BOARD-0010",
    ):
        assert secret_str not in serialized


def test_fixture_validation_rejects_mutations():
    base = _raw_fixture()

    unknown_top = copy.deepcopy(base)
    unknown_top["extra"] = 1
    assert "unknown fields" in _expect_fixture_error(unknown_top)

    bad_pin = copy.deepcopy(base)
    bad_pin["fleet"]["pin"] = "fleet-v4.0.0"
    assert "fleet-v4.62.0" in _expect_fixture_error(bad_pin)

    bad_host_trust = copy.deepcopy(base)
    bad_host_trust["identity_boundary"]["trust_hostname_alone"] = True
    assert "never be trusted" in _expect_fixture_error(bad_host_trust)

    bad_target = copy.deepcopy(base)
    bad_target["identity_boundary"]["collection_target"] = "hardware_catalog"
    assert "user_data" in _expect_fixture_error(bad_target)

    dup_id = copy.deepcopy(base)
    dup_id["cases"].append(copy.deepcopy(dup_id["cases"][0]))
    assert "duplicate case id" in _expect_fixture_error(dup_id)

    missing_tag = copy.deepcopy(base)
    missing_tag["cases"] = [
        c for c in missing_tag["cases"] if "multi-server-teams" not in c["tags"]
    ]
    assert "multi-server-teams" in _expect_fixture_error(missing_tag)


def test_doc_matches_rendered_tables_and_fixture_digest():
    fixture = _fixture()
    doc_text = DOC.read_text(encoding="utf-8")
    assert _markdown_block(doc_text, "BOUNDARY TABLE") == mapper.render_boundary_table()
    assert _markdown_block(doc_text, "CASE TABLE") == mapper.render_case_table(fixture)
    assert _markdown_block(doc_text, "FIXTURE DIGEST") == f"sha256: {mapper.fixture_digest(FIXTURE)}"
