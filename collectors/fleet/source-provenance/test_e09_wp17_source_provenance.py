"""Offline unit and contract tests for Fleet/osquery source provenance (#664 / #686).

Stdlib-only (Python 3.12+): uses ``importlib.util.spec_from_file_location`` and
registers ``sys.modules[spec.name] = mod`` before ``exec_module`` so full-repo
pytest has zero module import collisions.
"""

from __future__ import annotations

import builtins
import copy
import dataclasses
import hashlib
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
    "e09_wp17_source_provenance_policy",
    HERE / "e09_wp17_source_provenance_policy.py",
)
sp = _load_sibling(
    "e09_wp17_source_provenance",
    HERE / "e09_wp17_source_provenance.py",
)
envelope_contract = _load_sibling(
    "uad_e02_wp10_observation_envelope",
    ROOT / "schemas/observations/observation-envelope/observation_envelope.py",
)

FIXTURE = ROOT / "tests/fixtures/uad/fleet-osquery/source-provenance.json"
DOC = ROOT / "docs/planning/fleet-osquery/source-provenance.md"


def _fixture() -> dict:
    return sp.load_fixture(FIXTURE)


def _raw_fixture() -> dict:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def _markdown_block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _base_case(
    *,
    case_id: str = "synthetic-provenance-case",
    kind: str = "recorded-osquery",
    table: str = "memory_info",
    contract_version: str = "1.0.0",
    host_os: str = "linux",
    rows: list | None = None,
    config_overrides: dict | None = None,
    binding_overrides: dict | None = None,
    request_overrides: dict | None = None,
    recorded_overrides: dict | None = None,
) -> dict:
    config = {
        "tenant_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        "org_id": "org-example-alpha",
        "source_id": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        "consent_event_id": "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
        "consent_purpose": "passive_discovery",
        "phase1_gate_passed": True,
        "tenant_approved": True,
        "ingested_at": "2026-01-01T00:10:00Z",
        "host_os": host_os,
        "osquery_version": "5.14.1",
        "fleet_version": "4.62.0",
        "fleet_edition": "free",
        "token": "test-bearer-token-placeholder",
    }
    if config_overrides:
        config.update(config_overrides)

    binding = {
        "device_id": "11111111-1111-4111-8111-111111111111",
        "verified": True,
    }
    if binding_overrides:
        binding.update(binding_overrides)

    request: dict = {
        "mode": "snapshot",
        "endpoint_class": "osquery_snapshot_query",
        "table": table,
        "contract_version": contract_version,
        "query_name": f"{table}_snapshot",
        "query_revision": "2026.01.1",
    }
    if request_overrides:
        request.update(request_overrides)

    recorded: dict = {
        "status": 0,
        "query_name": request.get("query_name"),
        "query_revision": request.get("query_revision"),
        "rows": rows if rows is not None else [],
    }
    if recorded_overrides:
        recorded.update(recorded_overrides)

    return {
        "id": case_id,
        "kind": kind,
        "config": config,
        "device_binding": binding,
        "request": request,
        "recorded": recorded,
        "expected": {
            "disposition": "accepted",
            "endpoint_class": request.get("endpoint_class"),
            "envelope_count": 0,
            "quarantine_count": 0,
            "quarantine_reasons": [],
            "redacted_fields": [],
            "observed_at_known": None,
            "creates_catalog_writes": False,
        },
        "tags": ["allowed"],
    }


def test_fixture_validates_and_covers_required_tags():
    fx = _fixture()
    assert fx["synthetic"] is True
    assert fx["pins"] == {"fleet": "fleet-v4.62.0", "osquery": "5.14.1"}
    assert fx["license"]["selected_route"] is None
    assert fx["license"]["vendored_upstream_source"] is False
    assert policy.SELECTED_LICENSE_ROUTE is None
    assert policy.VENDORS_UPSTREAM_SOURCE is False
    tags = {tag for case in fx["cases"] for tag in case["tags"]}
    assert policy.REQUIRED_TAGS <= tags


def test_replay_report_passes_all_cases_with_zero_network_subprocess_or_file_opens():
    fx = _fixture()
    store = sp.SanitizedPayloadStore()
    with (
        unittest.mock.patch.object(socket, "socket", side_effect=AssertionError("no sockets")),
        unittest.mock.patch.object(socket, "create_connection", side_effect=AssertionError("no network")),
        unittest.mock.patch.object(subprocess, "Popen", side_effect=AssertionError("no subprocess")),
        unittest.mock.patch.object(subprocess, "run", side_effect=AssertionError("no subprocess")),
        unittest.mock.patch.object(builtins, "open", side_effect=AssertionError("no extra opens during replay")),
    ):
        results = sp.replay(fx, payload_store=store)

    assert len(results) == len(fx["cases"])
    by_id = {res.case_id: res for res in results}
    for case in fx["cases"]:
        res = by_id[case["id"]]
        exp = case["expected"]
        assert res.disposition == exp["disposition"], (case["id"], res.detail)
        assert res.endpoint_class == exp["endpoint_class"], case["id"]
        assert len(res.envelopes) == exp["envelope_count"], case["id"]
        assert len(res.quarantine_records) == exp["quarantine_count"], case["id"]
        assert [q["reason"] for q in res.quarantine_records] == exp["quarantine_reasons"], case["id"]
        assert list(res.redacted_fields) == exp["redacted_fields"], case["id"]
        assert res.observed_at_known is exp["observed_at_known"], case["id"]
        assert res.creates_catalog_writes is False, case["id"]
        assert res.hardware_catalog_writes == (), case["id"]
        assert res.software_catalog_writes == (), case["id"]

        for env in res.envelopes:
            assert envelope_contract.validate(env) == [], (case["id"], env["source_record_id"])
            assert "raw_ref" in env and "raw_value" not in env, case["id"]
            assert env["catalog_id"] is None
            assert env["match_confidence"] is None
            assert env["normalized_value"]["collection_target"] == "user_data"

        if res.envelopes:
            verifications = sp.verify_result_backreferences(
                res, payload_store=store, tenant_id=case["config"]["tenant_id"]
            )
            assert verifications and all(v.verified for v in verifications), case["id"]

        serialized = json.dumps(dataclasses.asdict(res))
        for secret in (
            "test-bearer-token-placeholder",
            "test-header-token-placeholder",
            "test-cookie-placeholder",
            "test-x-token-placeholder",
            "TEST-SERIAL-REDACT-42",
            "TEST-BOARD-REDACT-42",
            "TEST-SERIAL-REDACT-ONLY",
            "test-node-key-placeholder",
            "test-enroll-secret-placeholder",
            "example-laptop-42.local",
            "example-host.local",
            "198.51.100.42",
            "02:00:00:00:00:42",
            "example-user@example.invalid",
        ):
            assert secret not in serialized, (case["id"], secret)

    report = sp.replay_report(FIXTURE)
    assert report.all_passed is True
    assert report.failed_count == 0
    assert report.passed_count == len(fx["cases"])
    assert len(report.fixture_sha256) == 64


def test_doc_tables_and_fixture_digest_match():
    text = DOC.read_text(encoding="utf-8")
    fx = _fixture()
    expected_digest = f"sha256: {hashlib.sha256(FIXTURE.read_bytes()).hexdigest()}"
    assert _markdown_block(text, "ENDPOINT CLASS TABLE") == policy.render_endpoint_class_table()
    assert _markdown_block(text, "CASE TABLE") == sp.render_case_table(fx)
    assert _markdown_block(text, "FIXTURE DIGEST") == expected_digest


def test_endpoint_class_server_agent_versions_and_revisions_preserved():
    store = sp.SanitizedPayloadStore()
    by_id = {res.case_id: res for res in sp.replay(_fixture(), payload_store=store)}

    pack_res = by_id["osquery-pack-system-info-provenance-accepted"]
    pack_prov = pack_res.provenance_records[0]
    assert pack_prov["endpoint_class"] == "osquery_scheduled_pack_query"
    assert pack_prov["server_version"] is None
    assert pack_prov["agent_version"] == "5.14.1"
    assert pack_prov["collector_version"] == policy.COLLECTOR_VERSION
    assert pack_prov["pack_name"] == "uad-osquery-inventory"
    assert pack_prov["pack_revision"] == "1.2.0"
    assert pack_prov["query_name"] == "system_info_inventory"
    assert pack_prov["query_revision"] == "2026.01.1"
    assert pack_prov["query_sql_sha256"] == "1111111111111111111111111111111111111111111111111111111111111111"

    rest_res = by_id["fleet-rest-query-report-premium-revision-accepted"]
    rest_prov = rest_res.provenance_records[0]
    assert rest_prov["endpoint_class"] == "fleet_query_report"
    assert rest_prov["server_version"] == "4.62.0"
    assert rest_prov["fleet_edition"] == "premium"
    assert rest_prov["agent_version"] == "5.14.1"
    assert rest_prov["pack_revision"] == "1.2.0"
    assert rest_prov["query_revision"] == "2026.01.3"

    # Unknown endpoint class fails closed
    unknown_ep = _base_case(request_overrides={"endpoint_class": "osquery_magic_mode"})
    assert sp.collect_provenance(unknown_ep).disposition == policy.REJECTED_UNKNOWN_ENDPOINT_CLASS

    # Mismatched declared osquery endpoint class fails closed
    mismatch_ep = _base_case(
        request_overrides={"mode": "snapshot", "endpoint_class": "osquery_scheduled_pack_query"}
    )
    assert sp.collect_provenance(mismatch_ep).disposition == policy.REJECTED_ENDPOINT_CLASS_MISMATCH


def test_redacted_responses_strip_credentials_and_pii_and_block_embedded_secrets():
    store = sp.SanitizedPayloadStore()
    by_id = {res.case_id: res for res in sp.replay(_fixture(), payload_store=store)}
    res = by_id["fleet-rest-host-detail-redacted-credentials-and-pii"]

    env = res.envelopes[0]
    prov = res.provenance_records[0]
    stored_bytes = store.get(env["tenant_id"], env["raw_ref"]["location"])
    stored_obj = json.loads(stored_bytes.decode("utf-8"))

    assert policy.payload_has_forbidden_keys(stored_obj) is None
    assert "headers" not in stored_obj
    assert set(stored_obj["columns"].keys()) == {
        "platform",
        "os_version",
        "osquery_version",
        "memory",
        "uptime",
        "cpu_type",
        "hardware_vendor",
        "hardware_model",
    }
    assert prov["redacted_fields"] == list(res.redacted_fields)

    # Embedded JWT/Bearer/private key inside an allowlisted string column quarantines without storing secret
    for bad_val in (
        "Bearer test-embedded-token-value-12345",
        "-----BEGIN RSA PRIVATE KEY----- test-placeholder -----END RSA PRIVATE KEY-----",
    ):
        case = _base_case(
            table="system_info",
            rows=[
                {
                    "source_record_id": "osquery:cred-in-col",
                    "observed_at": "2026-01-01T00:05:00Z",
                    "hardware_model": bad_val,
                }
            ],
        )
        bad_store = sp.SanitizedPayloadStore()
        bad_res = sp.collect_provenance(case, payload_store=bad_store)
        assert bad_res.disposition == policy.QUARANTINED
        assert bad_res.quarantine_records[0]["reason"] == policy.REASON_RESPONSE_CREDENTIAL_EXPOSURE
        assert bad_val not in json.dumps(dataclasses.asdict(bad_res))
        assert bad_store._objects == {}


def test_mismatched_revisions_and_sql_sha_quarantine():
    # Query SQL SHA-256 mismatch
    sql_sha_mismatch = _base_case(
        table="system_info",
        request_overrides={
            "mode": "scheduled_pack",
            "endpoint_class": "osquery_scheduled_pack_query",
            "pack_name": "uad-osquery-inventory",
            "pack_revision": "1.2.0",
            "query_name": "system_info_inventory",
            "query_revision": "2026.01.1",
            "query_sql_sha256": "a" * 64,
        },
        recorded_overrides={
            "pack_name": "uad-osquery-inventory",
            "pack_revision": "1.2.0",
            "query_name": "system_info_inventory",
            "query_revision": "2026.01.1",
            "query_sql_sha256": "b" * 64,
        },
        rows=[
            {
                "source_record_id": "osquery:sql-sha-mismatch",
                "observed_at": "2026-01-01T00:05:00Z",
                "hardware_vendor": "ExampleHardware",
            }
        ],
    )
    res = sp.collect_provenance(sql_sha_mismatch)
    assert res.disposition == policy.QUARANTINED
    assert res.envelopes == ()
    assert res.quarantine_records[0]["reason"] == policy.REASON_QUERY_REVISION_MISMATCH


def test_content_hash_field_backreference_tamper_detection_and_tenant_isolation():
    store = sp.SanitizedPayloadStore()
    by_id = {res.case_id: res for res in sp.replay(_fixture(), payload_store=store)}

    # 1. Exact 64-bit integer precision traced back to sanitized JSON pointer
    report_res = by_id["fleet-rest-query-report-premium-revision-accepted"]
    env = report_res.envelopes[0]
    trace_mem = sp.trace_field(
        report_res,
        observation_id=env["observation_id"],
        normalized_field="memory.total_bytes",
        payload_store=store,
        tenant_id=env["tenant_id"],
    )
    assert trace_mem.verified is True
    assert trace_mem.source_column == "memory_total"
    assert trace_mem.sanitized_json_pointer == "/columns/memory_total"
    assert trace_mem.sanitized_raw_value == "9007199254740993"
    assert trace_mem.normalized_value == {
        "value": 9007199254740993,
        "exact_str": "9007199254740993",
        "unit": "bytes",
    }
    assert trace_mem.recomputed_digest == env["raw_ref"]["digest"]

    # 2. Cross-tenant trace and direct store read fail identically to missing record
    other_tenant = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
    try:
        sp.trace_field(
            report_res,
            observation_id=env["observation_id"],
            normalized_field="memory.total_bytes",
            payload_store=store,
            tenant_id=other_tenant,
        )
    except sp.ProvenanceAccessError as exc_cross:
        cross_msg = str(exc_cross)
    else:
        raise AssertionError("expected ProvenanceAccessError for cross-tenant trace")

    try:
        store.get(other_tenant, env["raw_ref"]["location"])
    except sp.ProvenanceAccessError as exc_store_cross:
        assert str(exc_store_cross) == "sanitized payload not found"
    else:
        raise AssertionError("expected ProvenanceAccessError for cross-tenant store read")

    try:
        store.get(env["tenant_id"], "raw-store://user-data/fleet/missing.json")
    except sp.ProvenanceAccessError as exc_missing:
        assert str(exc_missing) == "sanitized payload not found"
    assert cross_msg == "observation provenance not found"

    # 3. Payload tampering detected via recomputed SHA-256
    loc = env["raw_ref"]["location"]
    orig_bytes = store.get(env["tenant_id"], loc)
    tampered_bytes = orig_bytes.replace(b"9007199254740993", b"9007199254740994")
    assert len(tampered_bytes) == len(orig_bytes)
    store.tamper_for_test(loc, tampered_bytes)
    tampered_trace = sp.trace_field(
        report_res,
        observation_id=env["observation_id"],
        normalized_field="memory.total_bytes",
        payload_store=store,
        tenant_id=env["tenant_id"],
    )
    assert tampered_trace.verified is False
    assert tampered_trace.reason == policy.REASON_CONTENT_HASH_MISMATCH

    # 4. SanitizedPayloadStore.put rejects restricted keys directly
    try:
        store.put(env["tenant_id"], env["source_id"], {"columns": {"hardware_serial": "TEST-SER"}})
    except sp.ProvenanceIntegrityError:
        pass
    else:
        raise AssertionError("expected ProvenanceIntegrityError when storing restricted field")


def test_carried_source_times_and_unknown_upstream_timestamps():
    store = sp.SanitizedPayloadStore()
    by_id = {res.case_id: res for res in sp.replay(_fixture(), payload_store=store)}

    # Unknown upstream timestamp explicitly marked, never invented
    missing = by_id["osquery-unknown-upstream-timestamp-explicitly-marked"]
    env = missing.envelopes[0]
    prov = missing.provenance_records[0]
    assert env["observed_at"] is None
    assert env["clock"] == {"origin": "none", "quality": "missing", "skew_ms": None}
    assert "missing_observed_at" in env["quality"]["reasons"]
    assert prov["observed_at_known"] is False
    assert prov["upstream_timestamp_status"] == "unknown_missing"
    assert prov["source_time_format"] == "missing"
    assert prov["source_times"]["detail_updated_at"] == {"status": "unknown", "value": None}
    assert prov["source_times"]["seen_time"] == {"status": "unknown", "value": None}

    # Carried unixTime and calendarTime formats preserved
    pack_prov = by_id["osquery-pack-system-info-provenance-accepted"].provenance_records[0]
    assert pack_prov["source_time_format"] == "unix_seconds"
    assert pack_prov["source_time_raw"] == 1767225900
    assert pack_prov["observed_at"] == "2026-01-01T00:05:00Z"

    snap_prov = by_id["osquery-snapshot-os-version-calendar-time-accepted"].provenance_records[0]
    assert snap_prov["source_time_format"] == "osquery_calendar_time"
    assert snap_prov["source_time_raw"] == "Thu Jan  1 00:05:00 2026 UTC"
    assert snap_prov["observed_at"] == "2026-01-01T00:05:00Z"

    # Secondary detail_updated_at preserved while absent seen_time marked unknown
    host_prov = by_id["fleet-rest-host-detail-redacted-credentials-and-pii"].provenance_records[0]
    assert host_prov["source_times"]["detail_updated_at"]["status"] == "present"
    assert host_prov["source_times"]["detail_updated_at"]["value"] == "2026-01-01T00:04:30Z"
    assert host_prov["source_times"]["seen_time"] == {"status": "unknown", "value": None}

    # Synchronized clock ahead of ingest -> quarantined
    sync_ahead = _base_case(
        rows=[
            {
                "observed_at": "2026-01-01T00:25:00Z",
                "clock": {"origin": "device", "quality": "synchronized", "skew_ms": 0},
                "memory_total": 1024,
            }
        ]
    )
    sync_res = sp.collect_provenance(sync_ahead)
    assert sync_res.disposition == policy.QUARANTINED
    assert sync_res.quarantine_records[0]["reason"] == policy.REASON_INVALID_CLOCK_COHERENCE


def test_capability_and_boundary_gates():
    # Compute participation consent purpose blocked
    compute_case = _base_case(config_overrides={"consent_purpose": "compute_participation"})
    assert sp.collect_provenance(compute_case).disposition == policy.REJECTED_NOT_APPROVED

    # Privileged table rejected
    priv_case = _base_case(table="processes")
    assert sp.collect_provenance(priv_case).disposition == policy.OS_PERMISSION_LIMITED

    # Version-gated table rejected
    ver_case = _base_case(table="npu_accelerators")
    assert sp.collect_provenance(ver_case).disposition == policy.VERSION_GATED

    # Unverified OS rejected
    bsd_case = _base_case(host_os="freebsd", table="system_info")
    assert sp.collect_provenance(bsd_case).disposition == policy.NOT_YET_VERIFIED

    # Unverified osquery version rejected
    oq_drift = _base_case(config_overrides={"osquery_version": "5.15.0"})
    assert sp.collect_provenance(oq_drift).disposition == policy.NOT_YET_VERIFIED

    # SQL wildcard rejected
    wildcard = _base_case(
        table="system_info",
        request_overrides={"query": "SELECT * FROM system_info;"},
    )
    assert sp.collect_provenance(wildcard).disposition == policy.REJECTED_QUERY_SHAPE

    # Non-readonly Fleet user and redirect rejected
    fleet_case = _base_case(
        kind="mock-fleet-rest",
        table="fleet_host_summary",
        request_overrides={
            "method": "GET",
            "path": "/api/v1/fleet/hosts/42",
            "endpoint_class": "fleet_host_detail",
        },
        recorded_overrides={
            "responses": {
                "GET /api/v1/fleet/version": [{"status": 200, "body": {"version": "4.62.0", "edition": "free"}}],
                "GET /api/v1/fleet/me": [
                    {
                        "status": 200,
                        "body": {
                            "tenant_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                            "org_id": "org-example-alpha",
                            "user": {"id": 1, "api_only": True, "global_role": "admin", "teams": []},
                        },
                    }
                ],
            }
        },
    )
    assert sp.collect_provenance(fleet_case).disposition == policy.REJECTED_NON_READONLY_IDENTITY

    fleet_redir = copy.deepcopy(fleet_case)
    fleet_redir["recorded"]["responses"]["GET /api/v1/fleet/me"][0]["body"]["user"]["global_role"] = "observer"
    fleet_redir["recorded"]["responses"]["GET /api/v1/fleet/hosts/42"] = [{"status": 302, "body": {}}]
    assert sp.collect_provenance(fleet_redir).disposition == policy.REJECTED_REDIRECT


def test_validate_fixture_fails_closed_on_tampering():
    base = _raw_fixture()

    for mutator in (
        lambda d: d.update({"synthetic": False}),
        lambda d: d["pins"].update({"fleet": "fleet-v4.63.0"}),
        lambda d: d["license"].update({"vendored_upstream_source": True}),
        lambda d: d["license"].update({"selected_route": "MIT"}),
        lambda d: d["capabilities"].update({"stores_raw_pii": True}),
        lambda d: d["cases"][0]["expected"].update({"creates_catalog_writes": True}),
        lambda d: d["cases"].append(copy.deepcopy(d["cases"][0])),
        lambda d: [c["tags"].clear() or c["tags"].append("allowed") for c in d["cases"]],
    ):
        tampered = copy.deepcopy(base)
        mutator(tampered)
        try:
            sp.validate_fixture(tampered)
        except sp.SourceProvenanceFixtureError:
            pass
        else:
            raise AssertionError("expected SourceProvenanceFixtureError")
