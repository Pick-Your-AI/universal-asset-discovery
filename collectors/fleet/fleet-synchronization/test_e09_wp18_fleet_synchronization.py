"""Offline unit and contract tests for Fleet synchronization (#665 / #687).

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
import socket
import subprocess
import sys
import unittest.mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def _load_sibling(module_name: str, path: Path):
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


policy = _load_sibling(
    "e09_wp18_fleet_synchronization_policy",
    HERE / "e09_wp18_fleet_synchronization_policy.py",
)
sync = _load_sibling(
    "e09_wp18_fleet_synchronization",
    HERE / "e09_wp18_fleet_synchronization.py",
)
envelope_contract = _load_sibling(
    "uad_e02_wp10_observation_envelope",
    ROOT / "schemas/observations/observation-envelope/observation_envelope.py",
)

FIXTURE = ROOT / "tests/fixtures/uad/fleet-osquery/fleet-synchronization.json"
DOC = ROOT / "docs/planning/fleet-osquery/fleet-synchronization.md"


def _fixture() -> dict:
    return sync.load_fixture(FIXTURE)


def _raw_fixture() -> dict:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def _markdown_block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _base_config(**overrides) -> dict:
    cfg = {
        "tenant_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        "org_id": "org-example-alpha",
        "source_id": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        "consent_event_id": "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
        "consent_purpose": "passive_discovery",
        "fleet_instance_id": "fleet-example-1",
        "sync_scope": "hosts-unit",
        "base_url": "https://fleet-free.example.internal",
        "tenant_approved": True,
        "passive_inventory_gate_passed": True,
        "operator_dns_resolved": True,
        "tls_verify": True,
        "expected_edition": "free",
        "host_os": "linux",
        "osquery_version": "5.14.1",
        "ingested_at": "2026-01-01T00:10:00Z",
        "max_retries": 2,
        "per_page": 2,
        "max_pages": 5,
    }
    cfg.update(overrides)
    return cfg


def _handshake_responses(
    *,
    version: str = "4.62.0",
    edition: str = "free",
    tenant_id: str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
    org_id: str = "org-example-alpha",
    role: str = "observer",
    api_only: bool = True,
) -> dict:
    return {
        "GET /api/v1/fleet/version": [
            {
                "status": 200,
                "body": {
                    "version": version,
                    "revision": policy.FLEET_COMMIT,
                    "edition": edition,
                },
            }
        ],
        "GET /api/v1/fleet/me": [
            {
                "status": 200,
                "body": {
                    "tenant_id": tenant_id,
                    "org_id": org_id,
                    "user": {
                        "id": 101,
                        "name": "example-observer",
                        "api_only": api_only,
                        "global_role": role,
                        "teams": [],
                    },
                },
            }
        ],
    }


def test_fixture_validates_and_covers_required_tags():
    fixture = _fixture()
    assert fixture["synthetic"] is True
    assert fixture["fleet"]["pin"] == "fleet-v4.62.0"
    assert fixture["fleet"]["osquery_pin"] == "5.14.1"
    assert fixture["license"]["selected_route"] is None
    assert fixture["license"]["vendored_upstream_source"] is False
    assert policy.SELECTED_LICENSE_ROUTE is None
    assert policy.VENDORS_UPSTREAM_SOURCE is False

    tags = {tag for case in fixture["cases"] for tag in case["tags"]}
    assert sync.REQUIRED_TAGS <= tags


def test_documentation_tables_match_implementation_and_fixture():
    doc_text = DOC.read_text(encoding="utf-8")
    fixture = _fixture()
    assert _markdown_block(doc_text, "CAPABILITY TABLE") == policy.render_capability_table()
    assert _markdown_block(doc_text, "CASE TABLE") == sync.render_case_table(fixture)


def test_replay_matches_all_fixture_cases_and_validates_envelopes():
    fixture = _fixture()
    with (
        unittest.mock.patch.object(socket, "socket", side_effect=AssertionError("no sockets")),
        unittest.mock.patch.object(subprocess, "Popen", side_effect=AssertionError("no subprocess")),
    ):
        results = sync.replay(fixture)

    assert len(results) == len(fixture["cases"])
    by_id = {res.case_id: res for res in results}

    for case in fixture["cases"]:
        res = by_id[case["id"]]
        exp = case["expected"]
        assert res.final_disposition == exp["final_disposition"], case["id"]
        assert res.final_active_generation == exp["final_active_generation"], case["id"]
        assert list(res.final_active_record_ids) == exp["final_active_record_ids"], case["id"]
        assert list(res.final_software_record_ids) == exp["final_software_record_ids"], case["id"]
        assert res.final_committed_checkpoint_cursor == exp["final_committed_checkpoint_cursor"], case["id"]
        assert res.total_pruned_count == exp["total_pruned_count"], case["id"]
        assert res.duplicate_count == exp["duplicate_count"], case["id"]
        assert res.existing_inventory_preserved is exp["existing_inventory_preserved"], case["id"]
        assert res.read_protected_during_partial_sync is exp["read_protected_during_partial_sync"], case["id"]
        assert len(res.envelopes) == exp["envelope_count"], case["id"]
        assert res.creates_catalog_writes is exp["creates_catalog_writes"], case["id"]

        assert len(res.run_results) == len(case["runs"]), case["id"]
        for run_spec, run_res in zip(case["runs"], res.run_results, strict=True):
            er = run_spec["expected_run"]
            assert run_res.disposition == er["disposition"], f"{case['id']}/{run_spec['run_id']}"
            assert run_res.error_type == er["error_type"], f"{case['id']}/{run_spec['run_id']}"
            assert run_res.active_generation == er["active_generation"], f"{case['id']}/{run_spec['run_id']}"
            assert list(run_res.active_record_ids) == er["active_record_ids"], f"{case['id']}/{run_spec['run_id']}"
            assert run_res.staged_record_count == er["staged_record_count"], f"{case['id']}/{run_spec['run_id']}"
            committed_cursor = (
                run_res.committed_checkpoint.get("cursor")
                if run_res.committed_checkpoint
                else None
            )
            resume_cursor = (
                run_res.resume_checkpoint.get("cursor")
                if run_res.resume_checkpoint
                else None
            )
            assert committed_cursor == er["committed_checkpoint_cursor"], f"{case['id']}/{run_spec['run_id']}"
            assert resume_cursor == er["resume_checkpoint_cursor"], f"{case['id']}/{run_spec['run_id']}"
            assert list(run_res.pages_consumed) == er["pages_consumed"], f"{case['id']}/{run_spec['run_id']}"
            assert run_res.pruned_count == er["pruned_count"], f"{case['id']}/{run_spec['run_id']}"
            assert run_res.duplicate_count == er["duplicate_count"], f"{case['id']}/{run_spec['run_id']}"
            assert run_res.existing_inventory_preserved is er["existing_inventory_preserved"], f"{case['id']}/{run_spec['run_id']}"
            assert run_res.read_protected is er["read_protected"], f"{case['id']}/{run_spec['run_id']}"
            assert run_res.hardware_catalog_writes == ()
            assert run_res.health_event["redacted"] is True

        for env in res.envelopes:
            assert envelope_contract.schema_errors(env) == []
            assert envelope_contract.semantic_errors(env) == []
            assert env["catalog_id"] is None
            assert env["match_confidence"] is None

        serialized = json.dumps(dataclasses.asdict(res))
        token = case["credentials"].get("token")
        if token:
            assert token not in serialized, case["id"]
        for secret_literal in (
            "test-serial-placeholder",
            "test-node-key-placeholder",
            "example-fake-enroll-secret",
            "192.0.2.10",
            "02:00:00:00:00:10",
            "example-host-01.internal",
        ):
            assert secret_literal not in serialized, f"leaked {secret_literal} in {case['id']}"


def test_crash_before_checkpoint_advance_resumes_idempotently_and_protects_reads():
    store = sync.FleetSyncStore()
    payload_store = sync.SanitizedPayloadStore()
    cfg = _base_config(per_page=1)
    creds = {"token": "test-bearer-token-placeholder"}

    store.seed_state(
        tenant_id=cfg["tenant_id"],
        fleet_instance_id=cfg["fleet_instance_id"],
        sync_scope=cfg["sync_scope"],
        active_generation=1,
        active_records=[
            {
                "collection_target": "user_data",
                "source_record_id": "fleet:host:1",
                "host_id": 1,
                "status": "online",
                "observed_at": "2026-01-01T00:01:00Z",
            }
        ],
        committed_checkpoint={"mode": "snapshot", "generation": 1, "cursor": "gen-1-wm"},
    )

    page0_resp = {
        "status": 200,
        "body": {
            "hosts": [
                {
                    "id": 2,
                    "uuid": "22222222-2222-4222-8222-222222222222",
                    "platform": "ubuntu",
                    "os_version": "Ubuntu 24.04.1 LTS",
                    "osquery_version": "5.14.1",
                    "status": "online",
                    "seen_time": "2026-01-01T00:05:00Z",
                }
            ],
            "meta": {"has_next_results": True, "next_cursor": "cur-p1", "page_sequence": 0},
        },
    }
    page1_resp = {
        "status": 200,
        "body": {
            "hosts": [
                {
                    "id": 3,
                    "uuid": "33333333-3333-4333-8333-333333333333",
                    "platform": "darwin",
                    "os_version": "macOS 15.1",
                    "osquery_version": "5.14.1",
                    "status": "online",
                    "seen_time": "2026-01-01T00:06:00Z",
                }
            ],
            "meta": {"has_next_results": False, "watermark_cursor": "gen-2-wm", "page_sequence": 1},
        },
    }

    run1 = sync.execute_sync_run(
        store=store,
        payload_store=payload_store,
        config=cfg,
        credentials=creds,
        run_spec={
            "run_id": "crash-before-ckpt",
            "mode": "snapshot",
            "crash_point": "before_checkpoint_advance",
            "crash_after_page_index": 0,
            "operations": [
                {"method": "GET", "path": "/api/v1/fleet/hosts", "query": {"per_page": 1}, "paginate": True}
            ],
            "responses": {
                **_handshake_responses(),
                "GET /api/v1/fleet/hosts?per_page=1": [copy.deepcopy(page0_resp)],
            },
        },
    )
    assert run1.disposition == policy.INTERRUPTED_STAGED
    assert run1.staged_record_count == 1
    assert run1.resume_checkpoint is None
    assert run1.committed_checkpoint["cursor"] == "gen-1-wm"
    assert run1.read_protected is True

    mid_view = store.read_active_inventory(
        cfg["tenant_id"],
        fleet_instance_id=cfg["fleet_instance_id"],
        sync_scope=cfg["sync_scope"],
    )
    assert mid_view.active_generation == 1
    assert [r["source_record_id"] for r in mid_view.user_records] == ["fleet:host:1"]
    assert mid_view.has_uncommitted_staging is True

    run2 = sync.execute_sync_run(
        store=store,
        payload_store=payload_store,
        config=cfg,
        credentials=creds,
        run_spec={
            "run_id": "resume-after-before-ckpt",
            "mode": "snapshot",
            "resume": True,
            "allow_page_replay": True,
            "operations": [
                {"method": "GET", "path": "/api/v1/fleet/hosts", "query": {"per_page": 1}, "paginate": True}
            ],
            "responses": {
                **_handshake_responses(),
                "GET /api/v1/fleet/hosts?per_page=1": [copy.deepcopy(page0_resp)],
                "GET /api/v1/fleet/hosts?after=cur-p1&per_page=1": [copy.deepcopy(page1_resp)],
            },
        },
    )
    assert run2.disposition == policy.ACCEPTED
    assert run2.active_generation == 2
    assert list(run2.active_record_ids) == ["fleet:host:1", "fleet:host:2", "fleet:host:3"]
    assert run2.duplicate_count == 0
    assert run2.deduped_replay_count == 1
    assert run2.committed_checkpoint["cursor"] == "gen-2-wm"


def test_reordered_pages_keep_newer_observation_and_monotonic_watermark():
    by_id = {res.case_id: res for res in sync.replay(_fixture())}
    reord = by_id["reordered-pages-replay"]
    assert reord.final_disposition == policy.ACCEPTED
    assert reord.final_committed_checkpoint_cursor == "wm-seq-2"
    assert reord.run_results[0].deduped_replay_count == 1
    host2_env = [e for e in reord.envelopes if e["source_record_id"] == "fleet:host:2"][0]
    assert host2_env["observed_at"] == "2026-01-01T02:00:00Z"
    assert host2_env["normalized_value"]["status"] == "online"


def test_mid_snapshot_scope_revocation_variants_never_prune():
    for status_or_meta, expected_error in (
        ({"status": 401, "body": {"message": "token revoked"}}, "ScopeRevokedError"),
        ({"status": 403, "body": {"message": "permission revoked"}}, "ScopeRevokedError"),
        (
            {
                "status": 200,
                "body": {
                    "hosts": [],
                    "meta": {"has_next_results": False, "scope_revoked": True},
                },
            },
            "ScopeRevokedError",
        ),
    ):
        store = sync.FleetSyncStore()
        payload_store = sync.SanitizedPayloadStore()
        cfg = _base_config(per_page=1)
        store.seed_state(
            tenant_id=cfg["tenant_id"],
            fleet_instance_id=cfg["fleet_instance_id"],
            sync_scope=cfg["sync_scope"],
            active_generation=2,
            active_records=[
                {
                    "collection_target": "user_data",
                    "source_record_id": f"fleet:host:{idx}",
                    "host_id": idx,
                    "status": "online",
                    "observed_at": "2026-01-01T00:00:00Z",
                }
                for idx in (1, 2, 3)
            ],
            committed_checkpoint={"mode": "snapshot", "generation": 2, "cursor": "wm-2"},
        )
        res = sync.execute_sync_run(
            store=store,
            payload_store=payload_store,
            config=cfg,
            credentials={"token": "test-bearer-token-placeholder"},
            run_spec={
                "run_id": "mid-revoke",
                "mode": "snapshot",
                "explicit_removals": [{"source_record_id": "fleet:host:3", "reason": "deleted"}],
                "operations": [
                    {"method": "GET", "path": "/api/v1/fleet/hosts", "query": {"per_page": 1}, "paginate": True}
                ],
                "responses": {
                    **_handshake_responses(),
                    "GET /api/v1/fleet/hosts?per_page=1": [
                        {
                            "status": 200,
                            "body": {
                                "hosts": [{"id": 1, "uuid": "11111111-1111-4111-8111-111111111111", "status": "online"}],
                                "explicit_removals": [{"source_record_id": "fleet:host:2", "reason": "deleted"}],
                                "meta": {"has_next_results": True, "next_cursor": "c1", "page_sequence": 0},
                            },
                        }
                    ],
                    "GET /api/v1/fleet/hosts?after=c1&per_page=1": [status_or_meta],
                },
            },
        )
        assert res.disposition == policy.REJECTED_SCOPE_REVOKED
        assert res.error_type == expected_error
        assert res.pruned_count == 0
        assert res.existing_inventory_preserved is True
        assert list(res.active_record_ids) == ["fleet:host:1", "fleet:host:2", "fleet:host:3"]
        assert res.committed_checkpoint["cursor"] == "wm-2"


def test_tenant_isolation_and_payload_store_boundaries():
    store = sync.FleetSyncStore()
    payload_store = sync.SanitizedPayloadStore()
    tenant_a = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    tenant_b = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
    cfg_a = _base_config(tenant_id=tenant_a)
    res_a = sync.execute_sync_run(
        store=store,
        payload_store=payload_store,
        config=cfg_a,
        credentials={"token": "test-bearer-token-placeholder"},
        run_spec={
            "run_id": "tenant-a-sync",
            "mode": "snapshot",
            "operations": [{"method": "GET", "path": "/api/v1/fleet/hosts", "paginate": False}],
            "responses": {
                **_handshake_responses(tenant_id=tenant_a),
                "GET /api/v1/fleet/hosts": [
                    {
                        "status": 200,
                        "body": {
                            "hosts": [{"id": 1, "uuid": "11111111-1111-4111-8111-111111111111", "status": "online"}],
                            "meta": {"has_next_results": False, "watermark_cursor": "a-wm-1"},
                        },
                    }
                ],
            },
        },
    )
    assert res_a.disposition == policy.ACCEPTED
    digest = res_a.envelopes[0]["raw_ref"]["digest"]
    assert payload_store.get(tenant_id=tenant_a, digest=digest)

    try:
        payload_store.get(tenant_id=tenant_b, digest=digest)
        raise AssertionError("expected TenantIsolationError for cross-tenant payload read")
    except policy.TenantIsolationError:
        pass

    try:
        store.read_active_inventory(
            tenant_a,
            fleet_instance_id=cfg_a["fleet_instance_id"],
            sync_scope=cfg_a["sync_scope"],
            caller_tenant_id=tenant_b,
        )
        raise AssertionError("expected TenantIsolationError for cross-tenant inventory read")
    except policy.TenantIsolationError:
        pass

    view_b = store.read_active_inventory(
        tenant_b,
        fleet_instance_id=cfg_a["fleet_instance_id"],
        sync_scope=cfg_a["sync_scope"],
    )
    assert view_b.active_generation == 0
    assert view_b.user_records == ()

    cross_res = sync.execute_sync_run(
        store=store,
        payload_store=payload_store,
        config=cfg_a,
        credentials={"token": "test-bearer-token-placeholder"},
        run_spec={
            "run_id": "cross-tenant-attempt",
            "mode": "snapshot",
            "caller_tenant_id": tenant_b,
            "operations": [{"method": "GET", "path": "/api/v1/fleet/hosts", "paginate": False}],
            "responses": {},
        },
    )
    assert cross_res.disposition == policy.REJECTED_TENANT_MISMATCH
    assert cross_res.active_record_ids == ()
    view_a = store.read_active_inventory(
        tenant_a,
        fleet_instance_id=cfg_a["fleet_instance_id"],
        sync_scope=cfg_a["sync_scope"],
    )
    assert view_a.active_generation == 1
    assert [r["source_record_id"] for r in view_a.user_records] == ["fleet:host:1"]


def test_software_catalog_separation_and_empty_snapshot_and_retries():
    store = sync.FleetSyncStore()
    payload_store = sync.SanitizedPayloadStore()
    cfg = _base_config(sync_scope="software-sync", max_retries=2)
    res_sw = sync.execute_sync_run(
        store=store,
        payload_store=payload_store,
        config=cfg,
        credentials={"token": "test-bearer-token-placeholder"},
        run_spec={
            "run_id": "sw-sync-1",
            "mode": "snapshot",
            "operations": [{"method": "GET", "path": "/api/v1/fleet/software/versions", "paginate": False}],
            "responses": {
                **_handshake_responses(),
                "GET /api/v1/fleet/software/versions": [
                    {"status": 429, "headers": {"retry-after": 2}, "body": {"message": "rate limited"}},
                    {
                        "status": 200,
                        "body": {
                            "software": [
                                {"id": 501, "name": "openssl", "version": "3.0.13", "source": "deb_packages", "hosts_count": 3}
                            ],
                            "meta": {"has_next_results": False, "watermark_cursor": "sw-wm-1"},
                        },
                    },
                ],
            },
        },
    )
    assert res_sw.disposition == policy.ACCEPTED
    assert res_sw.active_record_ids == ()
    assert res_sw.active_software_ids == ("fleet:software:501",)
    assert res_sw.hardware_catalog_writes == ()
    assert len(res_sw.software_catalog_writes) == 1
    assert res_sw.envelopes == ()

    empty_store = sync.FleetSyncStore()
    empty_res = sync.execute_sync_run(
        store=empty_store,
        payload_store=payload_store,
        config=_base_config(sync_scope="empty-sync"),
        credentials={"token": "test-bearer-token-placeholder"},
        run_spec={
            "run_id": "empty-snap",
            "mode": "snapshot",
            "operations": [{"method": "GET", "path": "/api/v1/fleet/hosts", "paginate": False}],
            "responses": {
                **_handshake_responses(),
                "GET /api/v1/fleet/hosts": [
                    {"status": 200, "body": {"hosts": [], "meta": {"has_next_results": False}}}
                ],
            },
        },
    )
    assert empty_res.disposition == policy.ACCEPTED_EMPTY
    assert empty_res.active_record_ids == ()


def test_negative_security_transport_write_redirect_and_fixture_guards():
    cases = [
        ({"base_url": "http://fleet-free.example.internal"}, policy.REJECTED_INSECURE_TRANSPORT, "GET", "/api/v1/fleet/hosts"),
        ({"tls_verify": False}, policy.REJECTED_INSECURE_TRANSPORT, "GET", "/api/v1/fleet/hosts"),
        ({"tenant_approved": False}, policy.REJECTED_NOT_APPROVED, "GET", "/api/v1/fleet/hosts"),
        ({"consent_purpose": "compute_participation"}, policy.REJECTED_NOT_APPROVED, "GET", "/api/v1/fleet/hosts"),
        ({"allow_implicit_pruning": True}, policy.REJECTED_INVALID_REQUEST, "GET", "/api/v1/fleet/hosts"),
        ({"stage_before_checkpoint_advance": False}, policy.REJECTED_INVALID_REQUEST, "GET", "/api/v1/fleet/hosts"),
        ({}, policy.PROHIBITED_WRITE, "POST", "/api/v1/fleet/queries/run"),
    ]
    for cfg_override, expected_disp, method, path in cases:
        res = sync.execute_sync_run(
            store=sync.FleetSyncStore(),
            payload_store=sync.SanitizedPayloadStore(),
            config=_base_config(**cfg_override),
            credentials={"token": "test-bearer-token-placeholder"},
            run_spec={
                "run_id": f"neg-{expected_disp}",
                "mode": "snapshot",
                "operations": [{"method": method, "path": path, "paginate": False}],
                "responses": _handshake_responses(),
            },
        )
        assert res.disposition == expected_disp, (cfg_override, method, path, res)

    redirect_res = sync.execute_sync_run(
        store=sync.FleetSyncStore(),
        payload_store=sync.SanitizedPayloadStore(),
        config=_base_config(),
        credentials={"token": "test-bearer-token-placeholder"},
        run_spec={
            "run_id": "neg-redirect",
            "mode": "snapshot",
            "operations": [{"method": "GET", "path": "/api/v1/fleet/hosts", "paginate": False}],
            "responses": {
                **_handshake_responses(),
                "GET /api/v1/fleet/hosts": [{"status": 302, "headers": {"location": "https://other.example"}}],
            },
        },
    )
    assert redirect_res.disposition == policy.REJECTED_REDIRECT

    raw = _raw_fixture()
    bad_boundary = copy.deepcopy(raw)
    bad_boundary["sync_boundary"]["allow_implicit_pruning"] = True
    try:
        sync.validate_fixture(bad_boundary)
        raise AssertionError("expected SyncFixtureError for allow_implicit_pruning=true")
    except sync.SyncFixtureError:
        pass

    bad_tags = copy.deepcopy(raw)
    bad_tags["cases"] = [bad_tags["cases"][0]]
    try:
        sync.validate_fixture(bad_tags)
        raise AssertionError("expected SyncFixtureError for missing required tags")
    except sync.SyncFixtureError:
        pass
