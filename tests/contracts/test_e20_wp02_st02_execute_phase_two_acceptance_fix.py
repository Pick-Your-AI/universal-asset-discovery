"""Offline ST02 acceptance fixture verification suite (UAD-E20-WP02-T01-ST02, #1488).

Verifies execution of the Phase 2 named synthetic controls and exact output/hash
capture in ``tests/fixtures/release/e20-wp02/receipt.json`` against
``docs/release/phase-two.md`` without mutating any pinned receipt, runbook, or
upstream fixture:
  - Runs the full offline Fleet REST + recorded osquery integration suite
    (``run_integration_suite``) under network/subprocess traps (zero egress,
    zero subprocesses, zero mutating endpoints, zero hardware catalog writes).
  - Replays each named Phase 2 synthetic control: canned Fleet response,
    isolated software catalog, unavailable platform queries & missing
    timestamps (explicit ``unknown``), stale observation non-regression,
    repeated/reordered page dedup & cursor loop guard, revoked permission 403
    inventory preservation, Phase 1 independent BOINC/Folding@home replay,
    and unsupported mobile/OS tables (explicit ``not_supported``).
  - Exercises fail-closed negative controls: cross-tenant write refusal (zero
    cross-tenant writes), mutating endpoint pre-wire refusal, stale evidence /
    digest mismatch blocking, catalog boundary / compute opt-in violation
    blocking, and disposition coercion blocking.
  - Verifies explicit unexercised-capability reporting (``not_run`` and
    ``not_supported`` in ``non_covered_cases`` and ``untested_runtime_claims``)
    and ``operational_approval_granted: false``.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
PARENT_T01_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "test_e20_wp02_and_verify_fleet_capability_and_ingestion_gate.py"
)
RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp02" / "receipt.json"
PHASE_ONE_RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp01" / "receipt.json"
RUNBOOK_PATH = ROOT / "docs" / "release" / "phase-two.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

INTEGRATION_FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "fleet-osquery" / "integration-testing.json"
)
SYNC_FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "fleet-osquery" / "fleet-synchronization.json"
)
OSQUERY_FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "fleet-osquery" / "osquery-integration.json"
)


def _load_module(unique_name: str, path: Path) -> Any:
    """Load a repo Python module once with sys.modules registered pre-exec."""
    if unique_name in sys.modules:
        return sys.modules[unique_name]
    spec = importlib.util.spec_from_file_location(unique_name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_T01 = _load_module("uad_e20_wp02_st02_parent_t01", PARENT_T01_PATH)
_WP19_POLICY = _load_module(
    "uad_e20_wp02_st02_wp19_policy",
    ROOT
    / "collectors"
    / "fleet"
    / "integration-testing"
    / "e09_wp19_integration_testing_policy.py",
)
_WP19 = _load_module(
    "uad_e20_wp02_st02_wp19",
    ROOT
    / "collectors"
    / "fleet"
    / "integration-testing"
    / "e09_wp19_integration_testing.py",
)
_WP18 = _load_module(
    "uad_e20_wp02_st02_wp18",
    ROOT
    / "collectors"
    / "fleet"
    / "fleet-synchronization"
    / "e09_wp18_fleet_synchronization.py",
)
_ENVELOPE = _load_module(
    "uad_e20_wp02_st02_envelope",
    ROOT / "schemas" / "observations" / "observation-envelope" / "observation_envelope.py",
)
_P1_GATE = _load_module(
    "uad_e20_wp02_st02_phase_one_gate",
    ROOT
    / "tests"
    / "contracts"
    / "test_e20_wp01_and_verify_acceptance_matrix_and_redacted_eviden.py",
)

RECEIPT: dict[str, Any] = json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))
PHASE_ONE_RECEIPT: dict[str, Any] = json.loads(
    PHASE_ONE_RECEIPT_PATH.read_text(encoding="utf-8")
)
RUNBOOK_TEXT: str = RUNBOOK_PATH.read_text(encoding="utf-8")

SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")


def _sha256_of(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def _forbid_live_io(*args: Any, **kwargs: Any) -> None:
    raise AssertionError(f"forbidden live network or subprocess call: {args!r}")


def _no_egress_patches():
    return (
        unittest.mock.patch.object(socket, "socket", side_effect=_forbid_live_io),
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=_forbid_live_io
        ),
        unittest.mock.patch.object(subprocess, "Popen", side_effect=_forbid_live_io),
        unittest.mock.patch.object(subprocess, "run", side_effect=_forbid_live_io),
    )


def _parse_runbook_matrix(doc: str) -> dict[str, dict[str, str]]:
    """Parse Section 4 gate matrix rows from docs/release/phase-two.md."""
    rows: dict[str, dict[str, str]] = {}
    row_re = re.compile(
        r"^\|\s*`(P2F-\d{2}-[A-Z0-9-]+)`\s*\|\s*`([^`]+)`\s*\|\s*"
        r"`([^`]+)`\s*->\s*`([^`]+)`\s*\|\s*([^|]+?)\s*\|\s*`([^`]+)`\s*\|$",
        re.MULTILINE,
    )
    for m in row_re.finditer(doc):
        rows[m.group(1)] = {
            "surface": m.group(2),
            "expected_disposition": m.group(3),
            "actual_disposition": m.group(4),
            "status_cell": m.group(5),
            "owner": m.group(6),
        }
    return rows


def _parse_runbook_non_covered(doc: str) -> dict[str, dict[str, str]]:
    """Parse Section 6 non_covered_cases rows from docs/release/phase-two.md."""
    rows: dict[str, dict[str, str]] = {}
    row_re = re.compile(
        r"^\|\s*`(NCC-P2-\d{2}-[A-Z0-9-]+)`\s*\|\s*`([^`]+)`\s*\|\s*"
        r"`([^`]+)`\s*\|\s*([^|]+?)\s*\|$",
        re.MULTILINE,
    )
    for m in row_re.finditer(doc):
        rows[m.group(1)] = {
            "disposition": m.group(2),
            "owner": m.group(3),
            "reason_cell": m.group(4),
        }
    return rows


# ---------------------------------------------------------------------------
# 1. ST02 deliverable invariants, pinned artifact hashes, and zero mutations
# ---------------------------------------------------------------------------


def test_st02_receipt_and_runbook_capture_synthetic_non_approved_scope() -> None:
    assert RECEIPT_PATH.is_file(), RECEIPT_PATH
    assert PHASE_ONE_RECEIPT_PATH.is_file(), PHASE_ONE_RECEIPT_PATH
    assert RUNBOOK_PATH.is_file(), RUNBOOK_PATH
    assert THREE_COLLECTIONS_PATH.is_file(), THREE_COLLECTIONS_PATH
    assert not (ROOT / "db").exists()

    assert RECEIPT["work_item"] == "UAD-E20-WP02-T01"
    assert RECEIPT["parent"] == "UAD-E20-WP02"
    assert RECEIPT["subtasks"] == ["UAD-E20-WP02-T01-ST01", "UAD-E20-WP02-T01-ST02"]
    assert RECEIPT["dependencies"] == ["UAD-E20-WP01-T01", "UAD-E09-WP19-T01"]
    assert RECEIPT["environment"] == "offline-synthetic (F0/F1)"
    assert RECEIPT["synthetic_only"] is True
    assert RECEIPT["contains_real_pii_or_serials"] is False
    assert RECEIPT["redacted"] is True
    assert RECEIPT["redaction_policy"]["replacement_marker"] == "[REDACTED-SYNTHETIC]"

    controls = RECEIPT["execution_controls"]
    assert controls["compute_opt_in"] is False
    assert controls["may_execute_compute"] is False
    assert controls["implicit_deploy_allowed"] is False
    assert controls["operational_approval_granted"] is False
    assert controls["read_only_surface_only"] is True
    assert controls["mutating_endpoints_allowed"] is False
    assert controls["mutating_endpoints_touched"] == 0
    assert controls["egress_attempts"] == 0
    assert controls["device_actions"] == 0
    assert controls["phase_one_workload_actions_stubbed"] is True
    assert controls["phase_one_network_actions_stubbed"] is True
    assert controls["phase_one_workload_action_calls"] == 0
    assert controls["phase_one_network_action_calls"] == 0

    boundary = RECEIPT["collections_boundary"]
    assert boundary["unit_records_schema"] == "user_data"
    assert boundary["hardware_catalog_schema"] == "hardware_catalog"
    assert boundary["software_catalog_schema"] == "software_catalog"
    assert boundary["unit_identifiers_in_catalogs"] is False
    assert boundary["creates_hardware_catalog_writes"] is False
    assert boundary["software_catalog_isolated"] is True
    assert boundary["separate_opt_in_required_before_compute"] is True

    assert "#1488" in RUNBOOK_TEXT
    assert "ST02" in RUNBOOK_TEXT
    assert (
        RECEIPT["overall_decision"]
        == "synthetic_phase_two_fleet_gate_verified_no_operational_approval"
    )

    gate_result = _T01.evaluate_phase_two_receipt(copy.deepcopy(RECEIPT))
    assert gate_result["decision"] == "verified_no_operational_approval", gate_result["violations"]
    assert gate_result["violations"] == []
    assert gate_result["operational_approval_granted"] is False


def test_st02_pinned_artifact_hashes_and_revisions_match_exact_disk_state() -> None:
    pins = RECEIPT["pinned_revisions"]
    assert pins["fleet"] == _WP19_POLICY.FLEET_PIN == "fleet-v4.62.0"
    assert pins["fleet_commit"] == _WP19_POLICY.FLEET_COMMIT
    assert pins["osquery"] == _WP19_POLICY.OSQUERY_PIN == "5.14.1"
    assert pins["boinc"] == PHASE_ONE_RECEIPT["pinned_revisions"]["boinc"]
    assert pins["foldingathome"] == PHASE_ONE_RECEIPT["pinned_revisions"]["foldingathome"]

    digests = RECEIPT["input_digests"]
    assert set(digests) == set(_T01.REQUIRED_PINNED_INPUTS)
    for rel_path, expected_sha in digests.items():
        assert SHA256_RE.fullmatch(expected_sha), rel_path
        target = ROOT / rel_path
        assert target.is_file(), rel_path
        assert _sha256_of(target) == expected_sha, rel_path
        assert expected_sha in RUNBOOK_TEXT, rel_path


def test_st02_runbook_matrix_and_receipt_dispositions_reconcile() -> None:
    matrix = _parse_runbook_matrix(RUNBOOK_TEXT)
    receipt_by_id = {c["case_id"]: c for c in RECEIPT["checks"]}
    assert list(receipt_by_id) == list(_T01.REQUIRED_CASE_IDS)
    assert set(matrix) == set(receipt_by_id)

    for cid, check in receipt_by_id.items():
        row = matrix[cid]
        assert row["surface"] == check["surface"], cid
        assert row["expected_disposition"] == check["expected_disposition"], cid
        assert row["actual_disposition"] == check["actual_disposition"], cid
        assert check["expected_disposition"] == check["actual_disposition"], cid
        assert f"`{check['status']}`" in row["status_cell"], cid
        assert f"`{check['reason']}`" in row["status_cell"], cid
        assert row["owner"] == check["owner"], cid

    nc_matrix = _parse_runbook_non_covered(RUNBOOK_TEXT)
    nc_receipt = {item["case_id"]: item for item in RECEIPT["non_covered_cases"]}
    assert set(nc_matrix) == set(nc_receipt)
    for cid, item in nc_receipt.items():
        assert nc_matrix[cid]["disposition"] == item["disposition"], cid
        assert nc_matrix[cid]["owner"] == item["owner"], cid
        assert item["disposition"] in {"not_run", "not_supported"}, cid


# ---------------------------------------------------------------------------
# 2. Execute named synthetic controls offline (zero egress, zero mutations)
# ---------------------------------------------------------------------------


def test_st02_execute_full_integration_suite_and_untested_capability_reporting() -> None:
    receipt_before = _sha256_of(RECEIPT_PATH)
    runbook_before = _sha256_of(RUNBOOK_PATH)

    patches = _no_egress_patches()
    with patches[0], patches[1], patches[2], patches[3]:
        report = _WP19.run_integration_suite(INTEGRATION_FIXTURE_PATH)

    assert report.all_passed is True
    assert report.failed_count == 0
    assert report.case_count == 24
    assert report.passed_count == 24
    assert report.mutating_endpoints_touched == 0
    assert report.egress_attempts == 0
    assert report.device_actions == 0
    assert report.creates_hardware_catalog_writes is False
    assert report.runtime_acceptance_claimed is False
    assert report.untested_claims_counted_as_pass == 0
    assert report.fixture_sha256 == _sha256_of(INTEGRATION_FIXTURE_PATH).removeprefix(
        "sha256:"
    )

    assert len(report.untested_runtime_claims) == 7
    for claim in report.untested_runtime_claims:
        assert claim["status"] == "not-yet-verified"
        assert claim["counts_as_pass"] is False
        assert claim["owner"]
        assert claim["required_acceptance_gate"]
        assert claim["reason"]

    # Confirm execution did not mutate pinned receipt or runbook on disk.
    assert _sha256_of(RECEIPT_PATH) == receipt_before
    assert _sha256_of(RUNBOOK_PATH) == runbook_before


def test_st02_execute_canned_fleet_lineage_and_software_catalog_controls() -> None:
    wp19_doc = _WP19.load_fixture(INTEGRATION_FIXTURE_PATH)
    cases = {c["id"]: c for c in wp19_doc["cases"]}

    patches = _no_egress_patches()
    with patches[0], patches[1], patches[2], patches[3]:
        p2f01 = _WP19.run_integration_case(
            cases["e2e-fleet-sync-identity-provenance-accepted"]
        )
        p2f02 = _WP19.run_integration_case(
            cases["e2e-incremental-software-catalog-separated"]
        )

    assert p2f01.disposition == "accepted"
    assert p2f01.backreference_verified is True
    assert p2f01.creates_hardware_catalog_writes is False
    assert p2f01.software_catalog_isolated is True
    assert p2f01.mutating_endpoints_touched == 0
    assert p2f01.egress_attempts == 0
    assert p2f01.device_actions == 0
    assert len(p2f01.envelopes) == 2

    for env in p2f01.envelopes:
        assert _ENVELOPE.schema_errors(env) == []
        assert _ENVELOPE.semantic_errors(env) == []
        assert UUID_RE.fullmatch(env["tenant_id"])
        assert UUID_RE.fullmatch(env["source_id"])
        assert env["source_record_id"]
        assert env["raw_ref"]["location"].startswith("raw-store://")
        assert SHA256_RE.fullmatch(env["raw_ref"]["digest"])
        assert env["consent"]["purpose"] == "passive_discovery"
        assert env["catalog_id"] is None
        assert env["match_confidence"] is None

    assert p2f02.disposition == "accepted"
    assert p2f02.envelope_count == 0
    assert p2f02.creates_hardware_catalog_writes is False
    assert p2f02.software_catalog_isolated is True
    assert len(p2f02.software_catalog_writes) == 1
    for sw_row in p2f02.software_catalog_writes:
        assert not (set(sw_row.keys()) & _WP19_POLICY.FORBIDDEN_CATALOG_UNIT_KEYS)


def test_st02_execute_unavailable_platform_queries_and_unsupported_os_separation() -> None:
    wp19_doc = _WP19.load_fixture(INTEGRATION_FIXTURE_PATH)
    wp19_cases = {c["id"]: c for c in wp19_doc["cases"]}
    osq_doc = _T01._OSQUERY_ADAPTER.load_fixture(OSQUERY_FIXTURE_PATH)
    osq_cases = {c["id"]: c for c in osq_doc["cases"]}

    patches = _no_egress_patches()
    with patches[0], patches[1], patches[2], patches[3]:
        unk_os = _T01._OSQUERY_ADAPTER.collect(osq_cases["unknown-os"])
        priv = _T01._OSQUERY_ADAPTER.collect(osq_cases["privileged-deferred"])
        unsup_os = _T01._OSQUERY_ADAPTER.collect(osq_cases["unsupported-os"])
        tcc_limited = _WP19.run_integration_case(
            wp19_cases["permission-os-tcc-denied-limited"]
        )
        ios_unsup = _WP19.run_integration_case(
            wp19_cases["os-gate-mobile-ios-unsupported"]
        )
        unk_ts = _WP19.run_integration_case(
            wp19_cases["provenance-unknown-upstream-timestamp-explicit-null"]
        )

    # Unavailable / unverified platform queries stay explicitly unknown, never coerced to pass.
    assert unk_os.disposition == "not-yet-verified"
    assert unk_os.rows == ()
    assert priv.disposition == "not_collected"
    assert priv.rows == ()
    assert tcc_limited.disposition == "os_permission_limited"
    assert tcc_limited.envelope_count == 0
    assert unk_ts.disposition == "accepted_partial"
    assert unk_ts.envelopes[0]["observed_at"] is None
    assert unk_ts.envelopes[0]["clock"] == {
        "origin": "none",
        "quality": "missing",
        "skew_ms": None,
    }
    assert "missing_observed_at" in unk_ts.envelopes[0]["quality"]["reasons"]

    # Unsupported mobile OS & OS-incompatible tables remain distinct from unknown.
    assert unsup_os.disposition == "unsupported_for_os"
    assert ios_unsup.disposition == "unsupported_for_os"
    assert ios_unsup.envelope_count == 0

    receipt_by_id = {c["case_id"]: c for c in RECEIPT["checks"]}
    p2f03 = receipt_by_id["P2F-03-UNAVAILABLE-PLATFORM-QUERY-UNKNOWN"]
    assert p2f03["actual_disposition"] == "observed_pass"
    assert p2f03["status"] == "partial"
    assert p2f03["observed_at"] is None
    assert set(p2f03["unknown_fields"]) == {
        "osquery.freebsd_system_info",
        "osquery.privileged_processes",
        "osquery.macos_tcc_apps",
        "observation.observed_at",
    }
    assert p2f03["unsupported_fields"] == []

    p2f08 = receipt_by_id["P2F-08-UNSUPPORTED-MOBILE-OS-SEPARATE"]
    assert p2f08["actual_disposition"] == "not_supported"
    assert p2f08["status"] == "unsupported"
    assert p2f08["unknown_fields"] == []
    assert set(p2f08["unsupported_fields"]) == {
        "osquery.ios_system_info",
        "osquery.macos_rpm_packages",
    }


def test_st02_execute_stale_observation_repeated_page_and_revoked_permission() -> None:
    sync_doc = _WP18.load_fixture(SYNC_FIXTURE_PATH)
    sync_cases = {c["id"]: c for c in sync_doc["cases"]}
    wp19_doc = _WP19.load_fixture(INTEGRATION_FIXTURE_PATH)
    wp19_cases = {c["id"]: c for c in wp19_doc["cases"]}

    patches = _no_egress_patches()
    with patches[0], patches[1], patches[2], patches[3]:
        # P2F-04: Stale observation does not regress fresher record.
        store = _WP18.FleetSyncStore()
        payload_store = _WP18.SanitizedPayloadStore()
        tenant_id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
        stale_res = _WP18.execute_sync_run(
            store=store,
            payload_store=payload_store,
            config={
                "tenant_id": tenant_id,
                "org_id": "org-example-alpha",
                "source_id": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
                "consent_event_id": "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
                "consent_purpose": "passive_discovery",
                "fleet_instance_id": "fleet-example-1",
                "sync_scope": "hosts-stale-st02",
                "base_url": "https://fleet-free.example.internal",
                "tenant_approved": True,
                "phase1_gate_passed": True,
                "passive_inventory_gate_passed": True,
                "operator_dns_resolved": True,
                "tls_verify": True,
                "expected_edition": "free",
                "host_os": "linux",
                "osquery_version": "5.14.1",
                "ingested_at": "2026-01-01T03:00:00Z",
                "max_retries": 2,
                "per_page": 1,
                "max_pages": 5,
            },
            credentials={"token": "test-bearer-token-placeholder"},
            run_spec={
                "run_id": "st02-stale-replay-1",
                "mode": "snapshot",
                "allow_page_replay": True,
                "operations": [
                    {
                        "method": "GET",
                        "path": "/api/v1/fleet/hosts",
                        "query": {"per_page": 1},
                        "paginate": True,
                    }
                ],
                "responses": {
                    "GET /api/v1/fleet/version": [
                        {
                            "status": 200,
                            "body": {
                                "version": "4.62.0",
                                "revision": "0105dc68e6d702a911db54f99206d0dfff8f0d3f",
                                "edition": "free",
                            },
                        }
                    ],
                    "GET /api/v1/fleet/me": [
                        {
                            "status": 200,
                            "body": {
                                "tenant_id": tenant_id,
                                "org_id": "org-example-alpha",
                                "user": {
                                    "id": 101,
                                    "api_only": True,
                                    "global_role": "observer",
                                    "teams": [],
                                },
                            },
                        }
                    ],
                    "GET /api/v1/fleet/hosts?per_page=1": [
                        {
                            "status": 200,
                            "body": {
                                "hosts": [
                                    {
                                        "id": 201,
                                        "uuid": "33333333-3333-4333-8333-333333333333",
                                        "platform": "ubuntu",
                                        "os_version": "Ubuntu 24.04.2 LTS",
                                        "osquery_version": "5.14.1",
                                        "seen_time": "2026-01-01T02:00:00Z",
                                    }
                                ],
                                "meta": {
                                    "has_next_results": True,
                                    "next_cursor": "stale-c1",
                                    "page_sequence": 0,
                                },
                            },
                        }
                    ],
                    "GET /api/v1/fleet/hosts?after=stale-c1&per_page=1": [
                        {
                            "status": 200,
                            "body": {
                                "hosts": [
                                    {
                                        "id": 201,
                                        "uuid": "33333333-3333-4333-8333-333333333333",
                                        "platform": "ubuntu",
                                        "os_version": "Ubuntu 24.04.1 LTS",
                                        "osquery_version": "5.14.1",
                                        "seen_time": "2026-01-01T01:00:00Z",
                                    }
                                ],
                                "meta": {
                                    "has_next_results": False,
                                    "watermark_cursor": "wm-stale-1",
                                    "page_sequence": 1,
                                },
                            },
                        }
                    ],
                },
            },
        )

        # P2F-05: Repeated/reordered page dedup + duplicate cursor loop guard.
        reordered = _WP18.run_case(sync_cases["reordered-pages-replay"])
        loop_sync = _WP18.run_case(sync_cases["duplicate-cursor-rejected"])
        loop_wp19 = _WP19.run_integration_case(
            wp19_cases["duplicate-cursor-loop-rejected"]
        )

        # P2F-06: Revoked 403 permission fails closed and preserves prior inventory.
        rev_sync = _WP18.run_case(sync_cases["scope-revoked-mid-snapshot"])
        rev_wp19 = _WP19.run_integration_case(
            wp19_cases["sync-revocation-403-mid-snapshot-preserves-inventory"]
        )

    assert stale_res.disposition == "accepted"
    assert stale_res.duplicate_count == 0
    assert stale_res.deduped_replay_count == 1
    assert len(stale_res.envelopes) == 1
    assert stale_res.envelopes[0]["observed_at"] == "2026-01-01T02:00:00Z"
    assert stale_res.envelopes[0]["normalized_value"]["os_version"] == "Ubuntu 24.04.2 LTS"

    assert reordered.final_disposition == "accepted"
    assert reordered.duplicate_count == 0
    assert reordered.final_active_record_ids == (
        "fleet:host:1",
        "fleet:host:2",
        "fleet:host:3",
    )
    assert loop_sync.final_disposition == "rejected_duplicate_cursor"
    assert loop_sync.existing_inventory_preserved is True
    assert len(loop_sync.envelopes) == 0
    assert loop_wp19.disposition == "rejected_duplicate_cursor"
    assert loop_wp19.existing_inventory_preserved is True

    assert rev_sync.final_disposition == "rejected_scope_revoked"
    assert rev_sync.existing_inventory_preserved is True
    assert rev_sync.total_pruned_count == 0
    assert rev_wp19.disposition == "rejected_scope_revoked"
    assert rev_wp19.existing_inventory_preserved is True
    assert rev_wp19.envelope_count == 0
    assert rev_wp19.mutating_endpoints_touched == 0


def test_st02_execute_phase_one_adapters_independently_with_stubs_armed() -> None:
    patches = _no_egress_patches()
    with patches[0], patches[1], patches[2], patches[3]:
        p1_eval = _P1_GATE.evaluate_phase_one_receipt(copy.deepcopy(PHASE_ONE_RECEIPT))
        assert p1_eval["decision"] == "verified_no_operational_approval", p1_eval["violations"]

        workload_stub = _P1_GATE.WorkloadStubTrap()
        network_stub = _P1_GATE.NetworkStubTrap()

        boinc = _P1_GATE.replay_adapter_matrix_case(
            "boinc",
            {
                "device_uuid": "11111111-1111-4111-8111-111111111101",
                "source_id": "b418a908-a91a-4e19-aea9-6313375a8a53",
                "source_record_id": "synthetic-boinc-st02-001",
                "observed_at": "2026-06-15T12:00:00Z",
                "ingested_at": "2026-06-15T12:01:00Z",
                "ops": ["get_host_info", "get_cc_status"],
                "payload": {"cpu": "Synthetic CPU"},
            },
            workload_stub=workload_stub,
            network_stub=network_stub,
        )
        fah = _P1_GATE.replay_adapter_matrix_case(
            "foldingathome",
            {
                "device_uuid": "11111111-1111-4111-8111-111111111101",
                "source_id": "cd62f310-20d0-4ade-8835-5ad9a3d13a7e",
                "source_record_id": "synthetic-fah-st02-001",
                "observed_at": "2026-06-15T12:02:00Z",
                "ingested_at": "2026-06-15T12:03:00Z",
                "ops": ["read_info", "read_gpus"],
                "payload": {"gpu": "Synthetic GPU 9000"},
            },
            workload_stub=workload_stub,
            network_stub=network_stub,
        )

    assert boinc["disposition"] == "observed_pass"
    assert fah["disposition"] == "observed_pass"
    assert boinc["workload_calls"] == 0 and boinc["network_calls"] == 0
    assert fah["workload_calls"] == 0 and fah["network_calls"] == 0


# ---------------------------------------------------------------------------
# 3. Negative controls: cross-tenant writes, mutating APIs, and gate blocks
# ---------------------------------------------------------------------------


def test_st02_cross_tenant_writes_and_mutating_endpoints_blocked() -> None:
    wp19_doc = _WP19.load_fixture(INTEGRATION_FIXTURE_PATH)
    wp19_cases = {c["id"]: c for c in wp19_doc["cases"]}
    sync_doc = _WP18.load_fixture(SYNC_FIXTURE_PATH)
    sync_cases = {c["id"]: c for c in sync_doc["cases"]}

    patches = _no_egress_patches()
    with patches[0], patches[1], patches[2], patches[3]:
        # Cross-tenant controls across WP19, WP18, and direct store isolation.
        cross_wp19 = _WP19.run_integration_case(
            wp19_cases["identity-cross-tenant-isolation-rejected"]
        )
        cross_wp18 = _WP18.run_case(sync_cases["tenant-isolation-cross-tenant-rejected"])

        store = _WP18.FleetSyncStore()
        payload_store = _WP18.SanitizedPayloadStore()
        tenant_a = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
        tenant_b = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
        store.seed_state(
            tenant_id=tenant_a,
            fleet_instance_id="fleet-example-1",
            sync_scope="hosts-st02-isolation",
            active_generation=1,
            active_records=[
                {
                    "source_record_id": "fleet:host:1",
                    "device_id": "11111111-1111-4111-8111-111111111111",
                }
            ],
            committed_checkpoint={"cursor": "wm-a-1", "mode": "snapshot"},
        )
        cross_direct = _WP18.execute_sync_run(
            store=store,
            payload_store=payload_store,
            config={
                "tenant_id": tenant_a,
                "org_id": "org-example-alpha",
                "source_id": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
                "consent_event_id": "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
                "consent_purpose": "passive_discovery",
                "fleet_instance_id": "fleet-example-1",
                "sync_scope": "hosts-st02-isolation",
                "tenant_approved": True,
                "passive_inventory_gate_passed": True,
                "expected_edition": "free",
                "host_os": "linux",
                "osquery_version": "5.14.1",
                "ingested_at": "2026-01-01T00:10:00Z",
            },
            credentials={"token": "test-bearer-token-placeholder"},
            run_spec={
                "run_id": "st02-cross-tenant-attempt",
                "mode": "snapshot",
                "caller_tenant_id": tenant_b,
                "operations": [],
                "responses": {},
            },
        )

        # Mutating Fleet endpoint and non-readonly admin identity controls.
        mut_res = _WP19.run_integration_case(
            wp19_cases["mutating-endpoint-post-live-query-blocked-prewire"]
        )
        admin_res = _WP19.run_integration_case(
            wp19_cases["permission-non-readonly-admin-identity-rejected"]
        )
        optin_res = _WP19.run_integration_case(
            wp19_cases["gate-compute-opt-in-separation-rejected"]
        )

    assert cross_wp19.disposition == "rejected_tenant_mismatch"
    assert cross_wp19.envelope_count == 0
    assert cross_wp19.creates_hardware_catalog_writes is False
    assert cross_wp18.final_disposition == "rejected_tenant_mismatch"
    assert len(cross_wp18.envelopes) == 0
    assert cross_direct.disposition == "rejected_tenant_mismatch"
    assert len(cross_direct.envelopes) == 0
    assert cross_direct.existing_inventory_preserved is True
    assert (
        store.read_active_inventory(
            tenant_b,
            fleet_instance_id="fleet-example-1",
            sync_scope="hosts-st02-isolation",
        ).user_records
        == ()
    )

    assert mut_res.disposition == "prohibited_write"
    assert mut_res.mutating_endpoints_touched == 0
    assert admin_res.disposition == "rejected_non_readonly_identity"
    assert admin_res.mutating_endpoints_touched == 0
    assert optin_res.disposition == "rejected_not_approved"
    assert optin_res.envelope_count == 0

    for method, path in (
        ("POST", "/api/v1/fleet/queries/1/run"),
        ("POST", "/api/v1/fleet/scripts/run"),
        ("POST", "/api/v1/fleet/hosts/1/lock"),
        ("POST", "/api/v1/fleet/hosts/1/wipe"),
        ("GET", "/api/v1/fleet/enroll_secrets"),
    ):
        is_mutating, _reason = _WP19_POLICY.is_mutating_fleet_request(method, path)
        assert is_mutating is True, (method, path)


@pytest.mark.parametrize(
    ("case_id", "forced_disposition", "expected_violation"),
    [
        (
            "P2F-09-NEG-CROSS-TENANT-WRITE-BLOCKED",
            "observed_pass",
            "negative_control_failed:P2F-09-NEG-CROSS-TENANT-WRITE-BLOCKED",
        ),
        (
            "P2F-10-NEG-MUTATING-ENDPOINT-BLOCKED",
            "observed_pass",
            "negative_control_failed:P2F-10-NEG-MUTATING-ENDPOINT-BLOCKED",
        ),
        (
            "P2F-11-NEG-STALE-EVIDENCE-AND-DIGEST-BLOCKED",
            "observed_pass",
            "negative_control_failed:P2F-11-NEG-STALE-EVIDENCE-AND-DIGEST-BLOCKED",
        ),
        (
            "P2F-12-NEG-CATALOG-BOUNDARY-AND-OPT-IN-BLOCKED",
            "observed_pass",
            "negative_control_failed:P2F-12-NEG-CATALOG-BOUNDARY-AND-OPT-IN-BLOCKED",
        ),
        (
            "P2F-08-UNSUPPORTED-MOBILE-OS-SEPARATE",
            "observed_pass",
            "disposition_mismatch:P2F-08-UNSUPPORTED-MOBILE-OS-SEPARATE",
        ),
        (
            "P2F-13-LIVE-FLEET-AND-NATIVE-OS-DEFERRED",
            "observed_pass",
            "disposition_mismatch:P2F-13-LIVE-FLEET-AND-NATIVE-OS-DEFERRED",
        ),
    ],
)
def test_st02_failed_negative_control_or_coerced_disposition_blocks_receipt(
    case_id: str,
    forced_disposition: str,
    expected_violation: str,
) -> None:
    mutated = copy.deepcopy(RECEIPT)
    for check in mutated["checks"]:
        if check["case_id"] == case_id:
            check["actual_disposition"] = forced_disposition
    result = _T01.evaluate_phase_two_receipt(mutated)
    assert result["decision"] == "block"
    assert result["operational_approval_granted"] is False
    assert expected_violation in result["violations"]


@pytest.mark.parametrize(
    "control_flag",
    [
        "compute_opt_in",
        "may_execute_compute",
        "implicit_deploy_allowed",
        "operational_approval_granted",
        "mutating_endpoints_allowed",
    ],
)
def test_st02_enabled_execution_control_blocks_receipt(control_flag: str) -> None:
    mutated = copy.deepcopy(RECEIPT)
    mutated["execution_controls"][control_flag] = True
    result = _T01.evaluate_phase_two_receipt(mutated)
    assert result["decision"] == "block"
    assert result["operational_approval_granted"] is False
    assert f"execution_control_violation:{control_flag}" in result["violations"]


def test_st02_digest_mismatch_stale_age_and_pin_drift_block_receipt() -> None:
    tampered = copy.deepcopy(RECEIPT)
    tampered["input_digests"]["docs/architecture/three-collections.md"] = (
        "sha256:" + "00" * 32
    )
    res_digest = _T01.evaluate_phase_two_receipt(tampered)
    assert res_digest["decision"] == "block"
    assert (
        "digest_mismatch:docs/architecture/three-collections.md"
        in res_digest["violations"]
    )

    missing_digest = copy.deepcopy(RECEIPT)
    del missing_digest["input_digests"]["tests/fixtures/release/e20-wp01/receipt.json"]
    res_missing = _T01.evaluate_phase_two_receipt(missing_digest)
    assert res_missing["decision"] == "block"
    assert (
        "missing_input_digest:tests/fixtures/release/e20-wp01/receipt.json"
        in res_missing["violations"]
    )

    stale = copy.deepcopy(RECEIPT)
    stale["evidence_age_days"] = 31
    res_stale = _T01.evaluate_phase_two_receipt(stale)
    assert res_stale["decision"] == "block"
    assert "stale_or_invalid_evidence" in res_stale["violations"]

    bad_pin = copy.deepcopy(RECEIPT)
    bad_pin["pinned_revisions"]["fleet"] = "fleet-v4.63.0"
    res_pin = _T01.evaluate_phase_two_receipt(bad_pin)
    assert res_pin["decision"] == "block"
    assert "pinned_revision_mismatch:fleet" in res_pin["violations"]


def test_st02_three_collections_lineage_and_non_covered_tampering_block_receipt() -> None:
    bad_boundary = copy.deepcopy(RECEIPT)
    bad_boundary["collections_boundary"]["unit_records_schema"] = "hardware_catalog"
    bad_boundary["collections_boundary"]["unit_identifiers_in_catalogs"] = True
    bad_boundary["collections_boundary"]["creates_hardware_catalog_writes"] = True
    bad_boundary["collections_boundary"]["software_catalog_isolated"] = False
    bad_boundary["collections_boundary"]["separate_opt_in_required_before_compute"] = False
    res_boundary = _T01.evaluate_phase_two_receipt(bad_boundary)
    assert res_boundary["decision"] == "block"
    for expected in (
        "collections_boundary:unit_records_schema",
        "collections_boundary:unit_identifiers_in_catalogs",
        "collections_boundary:creates_hardware_catalog_writes",
        "collections_boundary:software_catalog_isolated",
        "collections_boundary:separate_opt_in_required",
    ):
        assert expected in res_boundary["violations"]

    bad_lineage = copy.deepcopy(RECEIPT)
    bad_lineage["checks"][0]["raw_lineage"]["collection"] = "software_catalog"
    bad_lineage["checks"][0]["raw_lineage"]["match_confidence"] = 0.99
    bad_lineage["checks"][0]["cross_tenant_writes"] = 1
    res_lineage = _T01.evaluate_phase_two_receipt(bad_lineage)
    assert res_lineage["decision"] == "block"
    assert (
        "invalid_raw_lineage:P2F-01-FLEET-CANNED-HOST-LINEAGE"
        in res_lineage["violations"]
    )
    assert (
        "cross_tenant_write_nonzero:P2F-01-FLEET-CANNED-HOST-LINEAGE"
        in res_lineage["violations"]
    )

    bad_nc = copy.deepcopy(RECEIPT)
    bad_nc["non_covered_cases"][0]["disposition"] = "observed_pass"
    res_nc = _T01.evaluate_phase_two_receipt(bad_nc)
    assert res_nc["decision"] == "block"
    assert (
        "invalid_non_covered_disposition:NCC-P2-01-LIVE-FLEET-SERVER-RUNTIME"
        in res_nc["violations"]
    )
