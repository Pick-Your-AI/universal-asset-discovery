"""Offline unit, contract, and end-to-end integration tests for UAD-E09-WP19-T01 (#666 / #688).

Stdlib-only (Python 3.12+): loads sibling modules via
``importlib.util.spec_from_file_location`` and registers
``sys.modules[spec.name] = mod`` before ``exec_module`` so full-repo pytest has
zero module import collisions.
"""

from __future__ import annotations

import copy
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
    "e09_wp19_integration_testing_policy",
    HERE / "e09_wp19_integration_testing_policy.py",
)
harness = _load_sibling(
    "e09_wp19_integration_testing",
    HERE / "e09_wp19_integration_testing.py",
)
envelope_contract = _load_sibling(
    "uad_e02_wp10_observation_envelope",
    ROOT / "schemas/observations/observation-envelope/observation_envelope.py",
)

FIXTURE = ROOT / "tests/fixtures/uad/fleet-osquery/integration-testing.json"
DOC = ROOT / "docs/planning/fleet-osquery/integration-testing.md"


def _raw_fixture() -> dict:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def _markdown_block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def test_full_suite_no_egress_no_subprocess_and_all_cases_pass():
    def _forbid(*args, **kwargs):
        raise AssertionError(f"forbidden live network/subprocess call: {args!r}")

    with (
        unittest.mock.patch.object(socket, "socket", side_effect=_forbid),
        unittest.mock.patch.object(socket, "create_connection", side_effect=_forbid),
        unittest.mock.patch.object(subprocess, "Popen", side_effect=_forbid),
        unittest.mock.patch.object(subprocess, "run", side_effect=_forbid),
    ):
        report = harness.run_integration_suite(FIXTURE)

    assert report.all_passed is True
    assert report.passed_count == report.case_count == 24
    assert report.failed_count == 0
    assert report.mutating_endpoints_touched == 0
    assert report.egress_attempts == 0
    assert report.device_actions == 0
    assert report.creates_hardware_catalog_writes is False
    assert report.runtime_acceptance_claimed is False
    assert report.untested_claims_counted_as_pass == 0
    assert report.pins == {"fleet": "fleet-v4.62.0", "osquery": "5.14.1"}
    assert report.license["selected_route"] is None
    assert report.license["vendored_upstream_source"] is False

    # Actual test tiers stay strictly separate from untested runtime claims
    assert len(report.actual_test_tiers) == 4
    assert sum(t["case_count"] for t in report.actual_test_tiers) == report.case_count
    assert sum(t["passed_count"] for t in report.actual_test_tiers) == report.passed_count
    for tier in report.actual_test_tiers:
        assert tier["no_egress_required"] is True
        assert tier["proves_runtime_acceptance"] is False
        assert tier["case_count"] >= 1
        assert tier["failed_count"] == 0

    assert len(report.untested_runtime_claims) == 7
    for claim in report.untested_runtime_claims:
        assert claim["status"] == "not-yet-verified"
        assert claim["counts_as_pass"] is False


def test_doc_tables_and_fixture_digest_match_live_outputs():
    doc_text = DOC.read_text(encoding="utf-8")
    doc_fixture = harness.load_fixture(FIXTURE)

    assert _markdown_block(doc_text, "TEST TIERS TABLE") == policy.render_test_tiers_table()
    assert _markdown_block(doc_text, "UNTESTED CLAIMS TABLE") == policy.render_untested_claims_table()
    assert _markdown_block(doc_text, "CASE TABLE") == harness.render_case_table(doc_fixture)

    expected_sha = hashlib.sha256(FIXTURE.read_bytes()).hexdigest()
    assert _markdown_block(doc_text, "FIXTURE DIGEST") == f"sha256: {expected_sha}"


def test_e2e_happy_path_envelopes_and_three_collection_separation():
    doc = harness.load_fixture(FIXTURE)
    case_map = {c["id"]: c for c in doc["cases"]}

    res = harness.run_integration_case(case_map["e2e-fleet-sync-identity-provenance-accepted"])
    assert res.disposition == "accepted"
    assert res.stage_dispositions == {
        "gate": "accepted",
        "identity": "accepted",
        "sync": "accepted",
        "provenance": "accepted",
        "normalization": "skipped",
    }
    assert res.envelope_count == 2
    assert res.backreference_verified is True
    assert res.mutating_endpoints_touched == 0
    assert res.creates_hardware_catalog_writes is False
    assert res.software_catalog_isolated is True
    assert res.runtime_acceptance_claimed is False
    for env in res.envelopes:
        assert envelope_contract.schema_errors(env) == []
        assert envelope_contract.semantic_errors(env) == []
        assert env["schema_version"] == "2.0.0"
        assert env["consent"]["purpose"] == "passive_discovery"
        assert env["catalog_id"] is None
        assert env["match_confidence"] is None

    sw_res = harness.run_integration_case(case_map["e2e-incremental-software-catalog-separated"])
    assert sw_res.disposition == "accepted"
    assert sw_res.envelope_count == 0
    assert len(sw_res.software_catalog_writes) == 1
    assert sw_res.software_catalog_isolated is True
    assert sw_res.creates_hardware_catalog_writes is False


def test_mutating_endpoint_guard_blocks_prewire_and_at_transport_proxy():
    mutating_requests = [
        ("POST", "/api/v1/fleet/queries/1/run"),
        ("POST", "/api/v1/fleet/scripts/run"),
        ("POST", "/api/v1/fleet/hosts/1/lock"),
        ("DELETE", "/api/v1/fleet/hosts/1"),
        ("PUT", "/api/v1/fleet/policies/1"),
        ("PATCH", "/api/v1/fleet/users/1"),
        ("GET", "/api/v1/fleet/enroll_secrets"),
        ("GET", "/api/v1/fleet/hosts/1/mdm/wipe"),
        ("GET", "/api/v1/fleet/unknown_surface"),
    ]
    for method, path in mutating_requests:
        is_mut, _ = policy.is_mutating_fleet_request(method, path)
        assert is_mut is True, (method, path)

        class _BoomTransport:
            def request(self, *args, **kwargs):
                raise AssertionError("inner transport must never be called for mutating request")

        proxy = harness.NoEgressTransportProxy(_BoomTransport())
        try:
            proxy.request(method, path, {}, 5.0)
            raise AssertionError(f"expected ProhibitedMutatingEndpointError for {method} {path}")
        except harness.ProhibitedMutatingEndpointError:
            assert proxy.mutating_endpoints_touched == 1

    # Read-only GET endpoints including host MDM read stay permitted
    for path in (
        "/api/v1/fleet/version",
        "/api/v1/fleet/me",
        "/api/v1/fleet/hosts",
        "/api/v1/fleet/hosts/1",
        "/api/v1/fleet/hosts/1/mdm",
        "/api/v1/fleet/software/versions",
        "/api/v1/fleet/teams",
    ):
        is_mut, reason = policy.is_mutating_fleet_request("GET", path)
        assert is_mut is False, (path, reason)


def test_redaction_never_leaks_secrets_or_pii_into_envelopes_or_details():
    doc = harness.load_fixture(FIXTURE)
    case_map = {c["id"]: c for c in doc["cases"]}
    res = harness.run_integration_case(
        case_map["provenance-redacted-credentials-and-pii-accepted-partial"]
    )
    assert res.disposition == "accepted_partial"
    assert res.backreference_verified is True
    assert set(res.redacted_fields) >= {
        "hardware_serial",
        "board_serial",
        "hostname",
        "primary_ip",
        "primary_mac",
        "email",
        "node_key",
        "enroll_secret",
        "header:authorization",
        "header:x-fleet-token",
        "header:set-cookie",
    }
    serialized = json.dumps(
        {
            "envelopes": res.envelopes,
            "detail": res.detail,
        },
        sort_keys=True,
    )
    for forbidden in (
        "SYNTHETIC-SERIAL-DROP-1",
        "SYNTHETIC-BOARD-DROP-1",
        "host-example-redacted.example.internal",
        "198.51.100.42",
        "02:00:00:00:00:42",
        "user@example.invalid",
        "fake-node-key-placeholder",
        "fake-enroll-secret-placeholder",
        "test-bearer-token-placeholder",
        "test-header-token-placeholder",
        "fake-x-fleet-token-placeholder",
        "test-cookie-placeholder",
    ):
        assert forbidden not in serialized, forbidden


def test_provenance_tamper_and_cross_tenant_isolation_fail_closed():
    store = harness.wp17.SanitizedPayloadStore()
    doc = harness.load_fixture(FIXTURE)
    case_map = {c["id"]: c for c in doc["cases"]}
    prov_stage = case_map["e2e-fleet-sync-identity-provenance-accepted"]["provenance_stage"]
    prov_case = {
        "id": "tamper-test",
        "kind": prov_stage["kind"],
        "config": case_map["e2e-fleet-sync-identity-provenance-accepted"]["config"],
        "device_binding": prov_stage["device_binding"],
        "request": prov_stage["request"],
        "recorded": prov_stage["recorded"],
        "expected": {},
        "tags": [],
    }
    res = harness.wp17.collect_provenance(prov_case, payload_store=store)
    obs_id = res.envelopes[0]["observation_id"]
    tenant_a = prov_case["config"]["tenant_id"]
    tenant_b = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"

    # Cross-tenant trace access must fail closed
    try:
        harness.wp17.trace_field(
            res,
            observation_id=obs_id,
            normalized_field="hardware.vendor",
            payload_store=store,
            tenant_id=tenant_b,
        )
        raise AssertionError("expected ProvenanceAccessError for foreign tenant")
    except harness.wp17.ProvenanceAccessError:
        pass

    # Tampered sanitized payload bytes must fail content hash verification
    location = res.envelopes[0]["raw_ref"]["location"]
    store.tamper_for_test(location, b'{"tampered":true}')
    trace = harness.wp17.trace_field(
        res,
        observation_id=obs_id,
        normalized_field="hardware.vendor",
        payload_store=store,
        tenant_id=tenant_a,
    )
    assert trace.verified is False
    assert trace.reason == harness.policy.wp17_policy.REASON_CONTENT_HASH_MISMATCH


def test_negative_fixture_and_envelope_and_catalog_boundary_guards():
    raw = _raw_fixture()

    mutations = [
        ("synthetic", lambda d: d.__setitem__("synthetic", False)),
        ("vendored", lambda d: d["license"].__setitem__("vendored_upstream_source", True)),
        ("selected_route", lambda d: d["license"].__setitem__("selected_route", "mit")),
        ("pins", lambda d: d["pins"].__setitem__("fleet", "fleet-v4.63.0")),
        ("claims_drift", lambda d: d.__setitem__("untested_runtime_claims", [])),
        ("tiers_drift", lambda d: d.__setitem__("test_tiers", [])),
        ("missing_tags", lambda d: d.__setitem__("cases", [d["cases"][0]])),
        (
            "mutating_expected",
            lambda d: d["cases"][0]["expected"].__setitem__("mutating_endpoints_touched", 1),
        ),
        (
            "runtime_claimed",
            lambda d: d["cases"][0]["expected"].__setitem__("runtime_acceptance_claimed", True),
        ),
        (
            "hw_writes",
            lambda d: d["cases"][0]["expected"].__setitem__("creates_hardware_catalog_writes", True),
        ),
    ]
    for label, mutate in mutations:
        bad = copy.deepcopy(raw)
        mutate(bad)
        try:
            harness.validate_fixture(bad)
            raise AssertionError(f"expected IntegrationTestingFixtureError for {label}")
        except harness.IntegrationTestingFixtureError:
            pass

    # Software catalog isolation rejects device/unit/PII keys
    violations = policy.check_software_catalog_isolation(
        [{"collection_target": "software_catalog", "name": "curl", "device_id": "11111111-1111-4111-8111-111111111111"}]
    )
    assert violations and "device_id" in violations[0]

    # Envelope validation fails closed if catalog_id leaks into user_data
    doc = harness.load_fixture(FIXTURE)
    valid_res = harness.run_integration_case(doc["cases"][0])
    bad_env = copy.deepcopy(valid_res.envelopes[0])
    bad_env["catalog_id"] = "11111111-1111-4111-8111-111111111111"
    bad_env["match_confidence"] = 0.95
    try:
        harness._validate_emitted_envelopes([bad_env])
        raise AssertionError("expected EnvelopeContractViolationError")
    except harness.EnvelopeContractViolationError:
        pass


def test_each_case_individually_and_unknown_timestamp_and_revocation_invariants():
    doc = harness.load_fixture(FIXTURE)
    case_map = {c["id"]: c for c in doc["cases"]}
    for case in doc["cases"]:
        res = harness.run_integration_case(case)
        mismatches = harness._compare_expected(res, case["expected"])
        assert mismatches == [], f"{case['id']}: {mismatches}"
        assert res.mutating_endpoints_touched == 0
        assert res.egress_attempts == 0
        assert res.device_actions == 0
        assert res.creates_hardware_catalog_writes is False
        assert res.runtime_acceptance_claimed is False

    # Unknown upstream timestamp must stay null (never invented)
    unk_res = harness.run_integration_case(
        case_map["provenance-unknown-upstream-timestamp-explicit-null"]
    )
    assert len(unk_res.envelopes) == 1
    unk_env = unk_res.envelopes[0]
    assert unk_env["observed_at"] is None
    assert unk_env["clock"] == {"origin": "none", "quality": "missing", "skew_ms": None}
    assert "missing_observed_at" in unk_env["quality"]["reasons"]

    # Revocation and exhausted partition retries must preserve existing inventory
    for cid in (
        "sync-revocation-403-mid-snapshot-preserves-inventory",
        "sync-partition-retries-exhausted-preserves-inventory",
    ):
        r = harness.run_integration_case(case_map[cid])
        assert r.existing_inventory_preserved is True
        assert r.envelope_count == 0
