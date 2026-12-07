"""Contract tests for Phase 2 Fleet capability and ingestion gate (UAD-E20-WP02-T01, #1469).

Covers UAD-E20-WP02 (#1452), UAD-E20-WP02-T01 (#1469), ST01 (#1487), and ST02 (#1488):
- Qualifies Fleet/osquery ingestion against supported read-only surfaces with
  zero egress, zero subprocesses, zero mutating endpoints touched, and zero
  cross-tenant writes while Phase 1 passive adapters (BOINC, Folding@home)
  remain independently replayable.
- Verifies synthetic managed-host observations preserve native source ID,
  tenant_id, device_uuid, and raw lineage inside user_data while unavailable
  platform queries and missing timestamps remain explicitly unknown.
- Replays canned Fleet response, stale observation, repeated page, and revoked
  permission scenarios offline.
- Evaluates tests/fixtures/release/e20-wp02/receipt.json fail-closed (a failed
  negative control, stale evidence, digest mismatch, or enabled execution
  control blocks the receipt, and operational approval is never granted).
- Independently compares docs/release/phase-two.md against receipt.json,
  including unknown and rejected cases.
"""
from __future__ import annotations

import copy
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from typing import Any, Mapping
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp02" / "receipt.json"
RUNBOOK_PATH = ROOT / "docs" / "release" / "phase-two.md"
PHASE_ONE_RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp01" / "receipt.json"

RECEIPT: dict[str, Any] = json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))

SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")

ALLOWED_DISPOSITIONS = frozenset(
    {"observed_pass", "expected_fail_blocked", "not_run", "not_supported"}
)

REQUIRED_PINNED_INPUTS = (
    "schemas/observations/v1.json",
    "schemas/observations/observation-envelope/envelope.schema.json",
    "docs/architecture/three-collections.md",
    "docs/release/phase-one.md",
    "tests/fixtures/release/e20-wp01/receipt.json",
    "docs/planning/fleet-osquery/integration-testing.md",
    "tests/fixtures/uad/fleet-osquery/integration-testing.json",
    "tests/fixtures/uad/fleet-osquery/fleet-synchronization.json",
    "tests/fixtures/uad/fleet-osquery/osquery-integration.json",
    "collectors/fleet/integration-testing/e09_wp19_integration_testing.py",
    "collectors/fleet/integration-testing/e09_wp19_integration_testing_policy.py",
    "collectors/fleet/fleet-synchronization/e09_wp18_fleet_synchronization.py",
    "collectors/osquery/osquery-integration/osquery_adapter.py",
)

REQUIRED_CASE_IDS = (
    "P2F-01-FLEET-CANNED-HOST-LINEAGE",
    "P2F-02-FLEET-SOFTWARE-CATALOG-ISOLATED",
    "P2F-03-UNAVAILABLE-PLATFORM-QUERY-UNKNOWN",
    "P2F-04-STALE-OBSERVATION-NON-REGRESSION",
    "P2F-05-REPEATED-PAGE-DEDUP-AND-LOOP-GUARD",
    "P2F-06-REVOKED-PERMISSION-PRESERVES-INVENTORY",
    "P2F-07-PHASE-ONE-ADAPTERS-INDEPENDENT-REPLAY",
    "P2F-08-UNSUPPORTED-MOBILE-OS-SEPARATE",
    "P2F-09-NEG-CROSS-TENANT-WRITE-BLOCKED",
    "P2F-10-NEG-MUTATING-ENDPOINT-BLOCKED",
    "P2F-11-NEG-STALE-EVIDENCE-AND-DIGEST-BLOCKED",
    "P2F-12-NEG-CATALOG-BOUNDARY-AND-OPT-IN-BLOCKED",
    "P2F-13-LIVE-FLEET-AND-NATIVE-OS-DEFERRED",
)


def _load_module(module_name: str, relative_path: str) -> Any:
    """Load a sibling repo module once with sys.modules registered pre-exec."""
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, ROOT / relative_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load {relative_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_WP19_POLICY = _load_module(
    "e20_wp02_e09_wp19_policy",
    "collectors/fleet/integration-testing/e09_wp19_integration_testing_policy.py",
)
_WP19 = _load_module(
    "e20_wp02_e09_wp19",
    "collectors/fleet/integration-testing/e09_wp19_integration_testing.py",
)
_WP18 = _load_module(
    "e20_wp02_e09_wp18",
    "collectors/fleet/fleet-synchronization/e09_wp18_fleet_synchronization.py",
)
_WP18_POLICY = _load_module(
    "e20_wp02_e09_wp18_policy",
    "collectors/fleet/fleet-synchronization/e09_wp18_fleet_synchronization_policy.py",
)
_WP17 = _load_module(
    "e20_wp02_e09_wp17",
    "collectors/fleet/source-provenance/e09_wp17_source_provenance.py",
)
_ENVELOPE = _load_module(
    "e20_wp02_envelope_contract",
    "schemas/observations/observation-envelope/observation_envelope.py",
)
# osquery_adapter imports top-level `osquery_policy`; register it cleanly first.
_OSQUERY_POLICY = _load_module(
    "osquery_policy",
    "collectors/osquery/osquery-integration/osquery_policy.py",
)
_OSQUERY_ADAPTER = _load_module(
    "e20_wp02_osquery_adapter",
    "collectors/osquery/osquery-integration/osquery_adapter.py",
)
_P1_TEST_MOD = _load_module(
    "e20_wp02_phase_one_gate_mod",
    "tests/contracts/test_e20_wp01_and_verify_acceptance_matrix_and_redacted_eviden.py",
)
_P1_ADAPTER_MOD = _load_module(
    "e20_wp02_e06_adapter_integration",
    "tests/integration/compute/boinc-and-folding-home-adapter-integration/e06_boinc_fah_adapter_integration.py",
)


def sha256_of(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def _is_valid_utc_iso(value: Any) -> bool:
    if not isinstance(value, str) or not value.endswith("Z"):
        return False
    try:
        datetime.fromisoformat(value[:-1]).replace(tzinfo=timezone.utc)
        return True
    except ValueError:
        return False


def _is_valid_uuid(value: Any) -> bool:
    return isinstance(value, str) and bool(UUID_RE.fullmatch(value))


def _is_valid_role(role: Any) -> bool:
    if not isinstance(role, str) or not role.strip():
        return False
    return (ROOT / "prompts" / "roles" / f"{role.strip()}.md").is_file()


def evaluate_phase_two_receipt(
    receipt: Any,
    *,
    max_evidence_age_days: int = 30,
) -> dict[str, Any]:
    """Verify the Phase 2 Fleet/osquery ingestion gate receipt fail-closed."""
    violations: list[str] = []
    if not isinstance(receipt, Mapping):
        return {
            "decision": "block",
            "violations": ["invalid_receipt"],
            "operational_approval_granted": False,
        }

    if receipt.get("synthetic_only") is not True:
        violations.append("non_synthetic_fixture")
    if receipt.get("contains_real_pii_or_serials") is not False:
        violations.append("unredacted_pii_or_serials")
    if receipt.get("redacted") is not True:
        violations.append("redaction_missing")
    if not _is_valid_role(receipt.get("owner")):
        violations.append("invalid_or_missing_owner")

    age = receipt.get("evidence_age_days")
    if (
        isinstance(age, bool)
        or not isinstance(age, int)
        or age < 0
        or age > max_evidence_age_days
    ):
        violations.append("stale_or_invalid_evidence")

    controls = receipt.get("execution_controls") or {}
    for flag in (
        "compute_opt_in",
        "may_execute_compute",
        "implicit_deploy_allowed",
        "operational_approval_granted",
        "mutating_endpoints_allowed",
    ):
        if controls.get(flag) is not False:
            violations.append(f"execution_control_violation:{flag}")
    if controls.get("read_only_surface_only") is not True:
        violations.append("execution_control_violation:read_only_surface_only")
    for counter in (
        "mutating_endpoints_touched",
        "egress_attempts",
        "device_actions",
        "phase_one_workload_action_calls",
        "phase_one_network_action_calls",
    ):
        if controls.get(counter) != 0:
            violations.append(f"stub_or_mutating_counter_nonzero:{counter}")
    if controls.get("phase_one_workload_actions_stubbed") is not True:
        violations.append("execution_control_violation:phase_one_workload_stub_disabled")
    if controls.get("phase_one_network_actions_stubbed") is not True:
        violations.append("execution_control_violation:phase_one_network_stub_disabled")

    boundary = receipt.get("collections_boundary") or {}
    if boundary.get("unit_records_schema") != "user_data":
        violations.append("collections_boundary:unit_records_schema")
    if boundary.get("hardware_catalog_schema") != "hardware_catalog":
        violations.append("collections_boundary:hardware_catalog_schema")
    if boundary.get("software_catalog_schema") != "software_catalog":
        violations.append("collections_boundary:software_catalog_schema")
    if boundary.get("unit_identifiers_in_catalogs") is not False:
        violations.append("collections_boundary:unit_identifiers_in_catalogs")
    if boundary.get("creates_hardware_catalog_writes") is not False:
        violations.append("collections_boundary:creates_hardware_catalog_writes")
    if boundary.get("software_catalog_isolated") is not True:
        violations.append("collections_boundary:software_catalog_isolated")
    if boundary.get("separate_opt_in_required_before_compute") is not True:
        violations.append("collections_boundary:separate_opt_in_required")

    p1_dep = receipt.get("phase_one_dependency") or {}
    if p1_dep.get("phase_one_gate_passed") is not True:
        violations.append("phase_one_gate_not_passed")
    if p1_dep.get("phase_one_adapters_independently_replayable") is not True:
        violations.append("phase_one_adapters_not_replayable")
    if set(p1_dep.get("phase_one_adapters") or []) != {"boinc", "foldingathome"}:
        violations.append("phase_one_adapters_incomplete")

    source = receipt.get("source") or {}
    if not COMMIT_SHA_RE.fullmatch(str(source.get("commit_sha", ""))):
        violations.append("invalid_source_sha")

    pins = receipt.get("pinned_revisions") or {}
    if pins.get("fleet") != _WP19_POLICY.FLEET_PIN:
        violations.append("pinned_revision_mismatch:fleet")
    if pins.get("fleet_commit") != _WP19_POLICY.FLEET_COMMIT:
        violations.append("pinned_revision_mismatch:fleet_commit")
    if pins.get("osquery") != _WP19_POLICY.OSQUERY_PIN:
        violations.append("pinned_revision_mismatch:osquery")

    digests = receipt.get("input_digests") or {}
    for rel_path in REQUIRED_PINNED_INPUTS:
        recorded = digests.get(rel_path)
        if recorded is None:
            violations.append(f"missing_input_digest:{rel_path}")
            continue
        target = ROOT / rel_path
        if not target.is_file():
            violations.append(f"missing_input_file:{rel_path}")
            continue
        if not SHA256_RE.fullmatch(str(recorded)) or sha256_of(target) != recorded:
            violations.append(f"digest_mismatch:{rel_path}")

    checks = receipt.get("checks") or []
    if not checks:
        violations.append("empty_checks")

    non_covered = receipt.get("non_covered_cases") or []
    if not non_covered:
        violations.append("missing_non_covered_cases")

    seen_ids: set[str] = set()
    has_unknown_case = False
    has_unsupported_case = False
    has_cross_tenant_block = False

    for check in checks:
        cid = str(check.get("case_id", "unknown-case"))
        seen_ids.add(cid)
        kind = check.get("kind")
        exp_disp = check.get("expected_disposition")
        act_disp = check.get("actual_disposition")

        if exp_disp not in ALLOWED_DISPOSITIONS or act_disp not in ALLOWED_DISPOSITIONS:
            violations.append(f"invalid_disposition:{cid}")
        if not _is_valid_role(check.get("owner")):
            violations.append(f"invalid_or_missing_owner:{cid}")
        if check.get("execution_controls_set") is not False:
            violations.append(f"execution_control_violation:{cid}")
        if check.get("mutating_endpoints_touched") != 0:
            violations.append(f"mutating_endpoint_touched:{cid}")
        if check.get("cross_tenant_writes") != 0:
            violations.append(f"cross_tenant_write_nonzero:{cid}")
        if check.get("egress_attempts") != 0 or check.get("device_actions") != 0:
            violations.append(f"egress_or_device_action_nonzero:{cid}")

        if not _is_valid_uuid(check.get("tenant_id")):
            violations.append(f"invalid_tenant_id:{cid}")
        if not _is_valid_uuid(check.get("native_source_id")):
            violations.append(f"invalid_native_source_id:{cid}")
        if not check.get("source_record_id"):
            violations.append(f"missing_source_record_id:{cid}")
        if not _is_valid_uuid(check.get("device_uuid")):
            violations.append(f"invalid_device_uuid:{cid}")

        lineage = check.get("raw_lineage") or {}
        if (
            lineage.get("collection") != "user_data"
            or not lineage.get("raw_ref_scheme")
            or lineage.get("catalog_id") is not None
            or lineage.get("match_confidence") is not None
        ):
            violations.append(f"invalid_raw_lineage:{cid}")

        obs_at = check.get("observed_at")
        if obs_at is not None and not _is_valid_utc_iso(obs_at):
            violations.append(f"invalid_observed_at:{cid}")
        if not _is_valid_utc_iso(check.get("ingested_at")):
            violations.append(f"invalid_ingested_at:{cid}")

        if kind == "positive" and act_disp != "observed_pass":
            violations.append(f"positive_not_observed:{cid}")
        if kind == "negative_control" and act_disp != "expected_fail_blocked":
            violations.append(f"negative_control_failed:{cid}")
        if exp_disp != act_disp:
            violations.append(f"disposition_mismatch:{cid}")

        if check.get("unknown_fields"):
            has_unknown_case = True
        if act_disp == "not_supported":
            has_unsupported_case = True
            if not check.get("unsupported_fields"):
                violations.append(f"unsupported_missing_fields:{cid}")
            if set(check.get("unknown_fields") or []) & set(check.get("unsupported_fields") or []):
                violations.append(f"unknown_unsupported_conflated:{cid}")
        if cid == "P2F-09-NEG-CROSS-TENANT-WRITE-BLOCKED" and act_disp == "expected_fail_blocked":
            has_cross_tenant_block = True

    for required_id in REQUIRED_CASE_IDS:
        if required_id not in seen_ids:
            violations.append(f"missing_required_case:{required_id}")

    if not has_unknown_case:
        violations.append("missing_unknown_case")
    if not has_unsupported_case:
        violations.append("missing_unsupported_case")
    if not has_cross_tenant_block:
        violations.append("missing_cross_tenant_block")

    nc_dispositions = set()
    for item in non_covered:
        disp = item.get("disposition")
        nc_dispositions.add(disp)
        if disp not in ("not_run", "not_supported"):
            violations.append(f"invalid_non_covered_disposition:{item.get('case_id')}")
        if not _is_valid_role(item.get("owner")):
            violations.append(f"invalid_non_covered_owner:{item.get('case_id')}")
        for req in ("case_id", "reason", "next_action"):
            if not item.get(req):
                violations.append(f"incomplete_non_covered:{item.get('case_id')}:{req}")
    if nc_dispositions != {"not_run", "not_supported"}:
        violations.append("non_covered_missing_not_run_or_not_supported")

    return {
        "decision": "block" if violations else "verified_no_operational_approval",
        "violations": violations,
        "operational_approval_granted": False,
    }


# --- 1. Receipt gate & pinned artifact verification ------------------------


def test_receipt_passes_fail_closed_gate() -> None:
    result = evaluate_phase_two_receipt(copy.deepcopy(RECEIPT))
    assert result["decision"] == "verified_no_operational_approval", result["violations"]
    assert result["violations"] == []
    assert result["operational_approval_granted"] is False
    assert (
        RECEIPT["overall_decision"]
        == "synthetic_phase_two_fleet_gate_verified_no_operational_approval"
    )


def test_receipt_input_digests_match_disk_files() -> None:
    for rel_path, digest in RECEIPT["input_digests"].items():
        assert SHA256_RE.fullmatch(digest), rel_path
        assert sha256_of(ROOT / rel_path) == digest, rel_path


def test_receipt_is_synthetic_and_redacted() -> None:
    raw = json.dumps(RECEIPT)
    assert RECEIPT["synthetic_only"] is True
    assert RECEIPT["contains_real_pii_or_serials"] is False
    assert RECEIPT["redacted"] is True
    assert "[REDACTED-SYNTHETIC]" in raw
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_", "AKIA", "xoxb-"):
        assert marker not in raw


# --- 2. Canned Fleet response, lineage, & three-collection separation -------


def test_canned_fleet_response_preserves_native_source_tenant_and_raw_lineage() -> None:
    def _forbid(*args: Any, **kwargs: Any) -> None:
        raise AssertionError(f"forbidden live network/subprocess call: {args!r}")

    fixture = _WP19.load_fixture(
        ROOT / "tests/fixtures/uad/fleet-osquery/integration-testing.json"
    )
    case_map = {c["id"]: c for c in fixture["cases"]}

    with (
        unittest.mock.patch.object(socket, "socket", side_effect=_forbid),
        unittest.mock.patch.object(socket, "create_connection", side_effect=_forbid),
        unittest.mock.patch.object(subprocess, "Popen", side_effect=_forbid),
        unittest.mock.patch.object(subprocess, "run", side_effect=_forbid),
    ):
        res = _WP19.run_integration_case(
            case_map["e2e-fleet-sync-identity-provenance-accepted"]
        )
        sw_res = _WP19.run_integration_case(
            case_map["e2e-incremental-software-catalog-separated"]
        )

    assert res.disposition == "accepted"
    assert res.mutating_endpoints_touched == 0
    assert res.egress_attempts == 0
    assert res.device_actions == 0
    assert res.backreference_verified is True
    assert res.creates_hardware_catalog_writes is False
    assert res.software_catalog_isolated is True
    assert res.runtime_acceptance_claimed is False
    assert len(res.envelopes) == 2

    expected_tenant = case_map["e2e-fleet-sync-identity-provenance-accepted"]["config"]["tenant_id"]
    expected_source = case_map["e2e-fleet-sync-identity-provenance-accepted"]["config"]["source_id"]
    for env in res.envelopes:
        assert _ENVELOPE.schema_errors(env) == []
        assert _ENVELOPE.semantic_errors(env) == []
        assert env["tenant_id"] == expected_tenant
        assert env["source_id"] == expected_source
        assert env["source_record_id"]
        assert env["raw_ref"]["location"].startswith("raw-store://")
        assert SHA256_RE.fullmatch(env["raw_ref"]["digest"])
        assert env["consent"]["purpose"] == "passive_discovery"
        assert env["catalog_id"] is None
        assert env["match_confidence"] is None

    assert sw_res.disposition == "accepted"
    assert sw_res.envelope_count == 0
    assert len(sw_res.software_catalog_writes) == 1
    assert sw_res.software_catalog_isolated is True
    assert sw_res.creates_hardware_catalog_writes is False


# --- 3. Unavailable platform queries remain explicitly unknown --------------


def test_unavailable_platform_queries_and_missing_timestamps_stay_unknown() -> None:
    osquery_doc = _OSQUERY_ADAPTER.load_fixture(
        ROOT / "tests/fixtures/uad/fleet-osquery/osquery-integration.json"
    )
    osq_cases = {c["id"]: c for c in osquery_doc["cases"]}

    # Unverified OS (FreeBSD) stays not-yet-verified, never coerced to pass.
    unk_os = _OSQUERY_ADAPTER.collect(osq_cases["unknown-os"])
    assert unk_os.disposition == "not-yet-verified"
    assert unk_os.rows == ()

    # Privileged query stays not_collected (unknown), never executed or fabricated.
    priv = _OSQUERY_ADAPTER.collect(osq_cases["privileged-deferred"])
    assert priv.disposition == "not_collected"
    assert priv.rows == ()

    # Unsupported OS table stays unsupported_for_os, distinct from unknown.
    unsup = _OSQUERY_ADAPTER.collect(osq_cases["unsupported-os"])
    assert unsup.disposition == "unsupported_for_os"

    wp19_doc = _WP19.load_fixture(
        ROOT / "tests/fixtures/uad/fleet-osquery/integration-testing.json"
    )
    wp19_cases = {c["id"]: c for c in wp19_doc["cases"]}

    tcc_limited = _WP19.run_integration_case(wp19_cases["permission-os-tcc-denied-limited"])
    assert tcc_limited.disposition == "os_permission_limited"
    assert tcc_limited.envelope_count == 0

    ios_unsup = _WP19.run_integration_case(wp19_cases["os-gate-mobile-ios-unsupported"])
    assert ios_unsup.disposition == "unsupported_for_os"
    assert ios_unsup.envelope_count == 0

    unk_time = _WP19.run_integration_case(
        wp19_cases["provenance-unknown-upstream-timestamp-explicit-null"]
    )
    assert unk_time.disposition == "accepted_partial"
    assert len(unk_time.envelopes) == 1
    env = unk_time.envelopes[0]
    assert env["observed_at"] is None
    assert env["clock"] == {"origin": "none", "quality": "missing", "skew_ms": None}
    assert "missing_observed_at" in env["quality"]["reasons"]


# --- 4. Stale observation, repeated page, revoked permission, tenant isolation ---


def test_stale_observation_replay_does_not_regress_fresher_record() -> None:
    store = _WP18.FleetSyncStore()
    payload_store = _WP18.SanitizedPayloadStore()
    tenant_id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    config = {
        "tenant_id": tenant_id,
        "org_id": "org-example-alpha",
        "source_id": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        "consent_event_id": "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
        "consent_purpose": "passive_discovery",
        "fleet_instance_id": "fleet-example-1",
        "sync_scope": "hosts-stale-check",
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
        "per_page": 2,
        "max_pages": 5,
    }
    credentials = {"token": "test-bearer-token-placeholder"}
    run_spec = {
        "run_id": "stale-replay-1",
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
    }

    res = _WP18.execute_sync_run(
        store=store,
        payload_store=payload_store,
        config=config,
        credentials=credentials,
        run_spec=run_spec,
    )
    assert res.disposition == "accepted"
    assert res.duplicate_count == 0
    assert res.deduped_replay_count == 1
    assert len(res.envelopes) == 1
    env = res.envelopes[0]
    assert env["observed_at"] == "2026-01-01T02:00:00Z"
    assert env["normalized_value"]["os_version"] == "Ubuntu 24.04.2 LTS"


def test_repeated_page_dedup_and_cursor_loop_rejection() -> None:
    sync_doc = _WP18.load_fixture(
        ROOT / "tests/fixtures/uad/fleet-osquery/fleet-synchronization.json"
    )
    sync_cases = {c["id"]: c for c in sync_doc["cases"]}

    reordered = _WP18.run_case(sync_cases["reordered-pages-replay"])
    assert reordered.final_disposition == "accepted"
    assert reordered.duplicate_count == 0
    assert reordered.final_active_record_ids == (
        "fleet:host:1",
        "fleet:host:2",
        "fleet:host:3",
    )
    host2_env = [
        e for e in reordered.envelopes if e["source_record_id"] == "fleet:host:2"
    ][0]
    assert host2_env["normalized_value"]["os_version"] == "Ubuntu 24.04.2 LTS"

    loop_res = _WP18.run_case(sync_cases["duplicate-cursor-rejected"])
    assert loop_res.final_disposition == "rejected_duplicate_cursor"
    assert loop_res.final_committed_checkpoint_cursor == "prior-wm"
    assert loop_res.existing_inventory_preserved is True
    assert len(loop_res.envelopes) == 0


def test_revoked_permission_fails_closed_and_preserves_inventory() -> None:
    wp19_doc = _WP19.load_fixture(
        ROOT / "tests/fixtures/uad/fleet-osquery/integration-testing.json"
    )
    wp19_cases = {c["id"]: c for c in wp19_doc["cases"]}

    rev_403 = _WP19.run_integration_case(
        wp19_cases["sync-revocation-403-mid-snapshot-preserves-inventory"]
    )
    assert rev_403.disposition == "rejected_scope_revoked"
    assert rev_403.existing_inventory_preserved is True
    assert rev_403.envelope_count == 0
    assert rev_403.mutating_endpoints_touched == 0

    sync_doc = _WP18.load_fixture(
        ROOT / "tests/fixtures/uad/fleet-osquery/fleet-synchronization.json"
    )
    sync_cases = {c["id"]: c for c in sync_doc["cases"]}
    rev_sync = _WP18.run_case(sync_cases["scope-revoked-mid-snapshot"])
    assert rev_sync.final_disposition == "rejected_scope_revoked"
    assert rev_sync.existing_inventory_preserved is True
    assert rev_sync.total_pruned_count == 0


def test_zero_cross_tenant_writes_across_identity_sync_and_provenance() -> None:
    wp19_doc = _WP19.load_fixture(
        ROOT / "tests/fixtures/uad/fleet-osquery/integration-testing.json"
    )
    wp19_cases = {c["id"]: c for c in wp19_doc["cases"]}

    cross_id = _WP19.run_integration_case(
        wp19_cases["identity-cross-tenant-isolation-rejected"]
    )
    assert cross_id.disposition == "rejected_tenant_mismatch"
    assert cross_id.envelope_count == 0
    assert cross_id.creates_hardware_catalog_writes is False

    # Cross-tenant sync run fails closed without mutating target tenant store.
    store = _WP18.FleetSyncStore()
    payload_store = _WP18.SanitizedPayloadStore()
    tenant_a = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    tenant_b = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
    store.seed_state(
        tenant_id=tenant_a,
        fleet_instance_id="fleet-example-1",
        sync_scope="hosts-tenant-check",
        active_generation=1,
        active_records=[
            {
                "source_record_id": "fleet:host:1",
                "device_id": "11111111-1111-4111-8111-111111111111",
            }
        ],
        committed_checkpoint={"cursor": "wm-a-1", "mode": "snapshot"},
    )
    cross_run = _WP18.execute_sync_run(
        store=store,
        payload_store=payload_store,
        config={
            "tenant_id": tenant_a,
            "org_id": "org-example-alpha",
            "source_id": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
            "consent_event_id": "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
            "consent_purpose": "passive_discovery",
            "fleet_instance_id": "fleet-example-1",
            "sync_scope": "hosts-tenant-check",
            "tenant_approved": True,
            "passive_inventory_gate_passed": True,
            "expected_edition": "free",
            "host_os": "linux",
            "osquery_version": "5.14.1",
            "ingested_at": "2026-01-01T00:10:00Z",
        },
        credentials={"token": "test-bearer-token-placeholder"},
        run_spec={
            "run_id": "cross-tenant-write-attempt",
            "mode": "snapshot",
            "caller_tenant_id": tenant_b,
            "operations": [],
            "responses": {},
        },
    )
    assert cross_run.disposition == "rejected_tenant_mismatch"
    assert len(cross_run.envelopes) == 0
    assert cross_run.existing_inventory_preserved is True
    assert store.read_active_inventory(
        tenant_b, fleet_instance_id="fleet-example-1", sync_scope="hosts-tenant-check"
    ).user_records == ()


# --- 5. Phase 1 adapters remain independently replayable -------------------


def test_phase_one_adapters_stay_independently_replayable() -> None:
    p1_receipt = json.loads(PHASE_ONE_RECEIPT_PATH.read_text(encoding="utf-8"))
    p1_gate = _P1_TEST_MOD.evaluate_phase_one_receipt(copy.deepcopy(p1_receipt))
    assert p1_gate["decision"] == "verified_no_operational_approval", p1_gate["violations"]

    workload_stub = _P1_TEST_MOD.WorkloadStubTrap()
    network_stub = _P1_TEST_MOD.NetworkStubTrap()

    boinc_res = _P1_TEST_MOD.replay_adapter_matrix_case(
        "boinc",
        {
            "device_uuid": "11111111-1111-4111-8111-111111111101",
            "source_id": "b418a908-a91a-4e19-aea9-6313375a8a53",
            "source_record_id": "synthetic-boinc-p2-replay-001",
            "observed_at": "2026-06-15T12:00:00Z",
            "ingested_at": "2026-06-15T12:01:00Z",
            "ops": ["get_host_info", "get_cc_status"],
            "payload": {"cpu": "Synthetic CPU"},
        },
        workload_stub=workload_stub,
        network_stub=network_stub,
    )
    fah_res = _P1_TEST_MOD.replay_adapter_matrix_case(
        "foldingathome",
        {
            "device_uuid": "11111111-1111-4111-8111-111111111101",
            "source_id": "cd62f310-20d0-4ade-8835-5ad9a3d13a7e",
            "source_record_id": "synthetic-fah-p2-replay-001",
            "observed_at": "2026-06-15T12:02:00Z",
            "ingested_at": "2026-06-15T12:03:00Z",
            "ops": ["read_info", "read_gpus"],
            "payload": {"gpu": "Synthetic GPU 9000"},
        },
        workload_stub=workload_stub,
        network_stub=network_stub,
    )
    assert boinc_res["disposition"] == "observed_pass"
    assert fah_res["disposition"] == "observed_pass"
    assert boinc_res["workload_calls"] == 0 and boinc_res["network_calls"] == 0
    assert fah_res["workload_calls"] == 0 and fah_res["network_calls"] == 0


# --- 6. Negative & boundary cases on Phase 2 receipt evaluation -----------


def test_failed_negative_control_blocks_receipt() -> None:
    broken = copy.deepcopy(RECEIPT)
    for check in broken["checks"]:
        if check["case_id"] == "P2F-09-NEG-CROSS-TENANT-WRITE-BLOCKED":
            check["actual_disposition"] = "observed_pass"
    res = evaluate_phase_two_receipt(broken)
    assert res["decision"] == "block"
    assert "negative_control_failed:P2F-09-NEG-CROSS-TENANT-WRITE-BLOCKED" in res["violations"]


def test_stale_evidence_or_digest_mismatch_blocks_receipt() -> None:
    stale = copy.deepcopy(RECEIPT)
    stale["evidence_age_days"] = 31
    res_stale = evaluate_phase_two_receipt(stale)
    assert res_stale["decision"] == "block"
    assert "stale_or_invalid_evidence" in res_stale["violations"]

    tampered = copy.deepcopy(RECEIPT)
    tampered["input_digests"]["docs/release/phase-one.md"] = "sha256:" + "cd" * 32
    res_tampered = evaluate_phase_two_receipt(tampered)
    assert res_tampered["decision"] == "block"
    assert "digest_mismatch:docs/release/phase-one.md" in res_tampered["violations"]


@pytest.mark.parametrize(
    "flag",
    [
        "compute_opt_in",
        "may_execute_compute",
        "implicit_deploy_allowed",
        "operational_approval_granted",
        "mutating_endpoints_allowed",
    ],
)
def test_enabled_execution_control_blocks_receipt(flag: str) -> None:
    broken = copy.deepcopy(RECEIPT)
    broken["execution_controls"][flag] = True
    res = evaluate_phase_two_receipt(broken)
    assert res["decision"] == "block"
    assert f"execution_control_violation:{flag}" in res["violations"]


def test_cross_tenant_write_or_missing_lineage_or_conflated_unknown_blocks_receipt() -> None:
    broken = copy.deepcopy(RECEIPT)
    broken["checks"][0]["cross_tenant_writes"] = 1
    broken["checks"][0]["native_source_id"] = "not-a-uuid"
    broken["checks"][0]["raw_lineage"]["catalog_id"] = "11111111-1111-4111-8111-111111111111"
    broken["checks"][7]["unknown_fields"] = ["osquery.ios_system_info"]
    res = evaluate_phase_two_receipt(broken)
    assert res["decision"] == "block"
    assert "cross_tenant_write_nonzero:P2F-01-FLEET-CANNED-HOST-LINEAGE" in res["violations"]
    assert "invalid_native_source_id:P2F-01-FLEET-CANNED-HOST-LINEAGE" in res["violations"]
    assert "invalid_raw_lineage:P2F-01-FLEET-CANNED-HOST-LINEAGE" in res["violations"]
    assert "unknown_unsupported_conflated:P2F-08-UNSUPPORTED-MOBILE-OS-SEPARATE" in res["violations"]


def test_missing_non_covered_or_phase_one_regression_blocks_receipt() -> None:
    no_nc = copy.deepcopy(RECEIPT)
    no_nc["non_covered_cases"] = []
    res_nc = evaluate_phase_two_receipt(no_nc)
    assert res_nc["decision"] == "block"
    assert "missing_non_covered_cases" in res_nc["violations"]

    no_p1 = copy.deepcopy(RECEIPT)
    no_p1["phase_one_dependency"]["phase_one_adapters_independently_replayable"] = False
    res_p1 = evaluate_phase_two_receipt(no_p1)
    assert res_p1["decision"] == "block"
    assert "phase_one_adapters_not_replayable" in res_p1["violations"]


# --- 7. Independent runbook vs receipt comparison (ST01) ------------------


def test_runbook_decision_and_outcomes_match_receipt_independently() -> None:
    doc = RUNBOOK_PATH.read_text(encoding="utf-8")

    decision_match = re.search(
        r"\*\*Runbook decision \(`overall_decision`\):\*\*\s*`([^`]+)`", doc
    )
    assert decision_match is not None, "runbook decision line missing"
    assert decision_match.group(1) == RECEIPT["overall_decision"]

    approval_match = re.search(r"\*\*Operational approval:\*\*\s*`(true|false)`", doc)
    assert approval_match is not None, "operational approval line missing"
    assert (
        approval_match.group(1) == "true"
    ) is RECEIPT["execution_controls"]["operational_approval_granted"]

    for disp in ("observed_pass", "expected_fail_blocked", "not_run", "not_supported"):
        assert f"`{disp}`" in doc

    by_id = {c["case_id"]: c for c in RECEIPT["checks"]}
    for case_id, check in by_id.items():
        pattern = re.compile(
            rf"\|\s*`{re.escape(case_id)}`\s*\|\s*`([^`]+)`\s*\|\s*"
            rf"`([^`]+)`\s*->\s*`([^`]+)`\s*\|\s*([^|]+)\|\s*`([^`]+)`\s*\|"
        )
        m = pattern.search(doc)
        assert m is not None, f"missing or malformed matrix row in runbook: {case_id}"
        surface, exp_disp, act_disp, status_cell, owner = (
            m.group(1),
            m.group(2),
            m.group(3),
            m.group(4),
            m.group(5),
        )
        assert surface == check["surface"]
        assert exp_disp == check["expected_disposition"]
        assert act_disp == check["actual_disposition"]
        assert check["status"] in status_cell and check["reason"] in status_cell
        assert owner == check["owner"]

    # Explicitly confirm unknown, unsupported, and rejected cases are present in both.
    assert by_id["P2F-03-UNAVAILABLE-PLATFORM-QUERY-UNKNOWN"]["unknown_fields"]
    assert by_id["P2F-08-UNSUPPORTED-MOBILE-OS-SEPARATE"]["actual_disposition"] == "not_supported"
    assert by_id["P2F-09-NEG-CROSS-TENANT-WRITE-BLOCKED"]["actual_disposition"] == "expected_fail_blocked"

    for rel_path, expected_sha in RECEIPT["input_digests"].items():
        assert expected_sha in doc, f"digest for {rel_path} missing from runbook"

    for item in RECEIPT["non_covered_cases"]:
        cid = item["case_id"]
        nc_match = re.search(
            rf"\|\s*`{re.escape(cid)}`\s*\|\s*`([^`]+)`\s*\|\s*`([^`]+)`\s*\|",
            doc,
        )
        assert nc_match is not None, f"missing non_covered row: {cid}"
        assert nc_match.group(1) == item["disposition"]
        assert nc_match.group(2) == item["owner"]


def test_runbook_links_resolve_and_no_secrets_present() -> None:
    doc = RUNBOOK_PATH.read_text(encoding="utf-8")
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (RUNBOOK_PATH.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), f"broken relative link: {target}"
        assert str(resolved).startswith(str(ROOT)), target

    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_", "AKIA", "xoxb-"):
        assert marker not in doc
