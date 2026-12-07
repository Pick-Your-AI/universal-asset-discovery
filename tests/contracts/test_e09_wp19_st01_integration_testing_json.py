"""Offline contract tests for UAD-E09-WP19-T01-ST01 (#688).

Replays every planned synthetic case in
``tests/fixtures/uad/fleet-osquery/integration-testing.json`` against the real
integration harness at
``collectors/fleet/integration-testing/e09_wp19_integration_testing.py``
and policy module at
``collectors/fleet/integration-testing/e09_wp19_integration_testing_policy.py``:

- Verifies deliverable paths, globally unique basename, zero unwanted
  ``__init__.py`` files, stdlib-only offline imports, zero real secrets, and
  deterministic SHA-256 fixture digest and tables matching the contract doc.
- Replays all 24 planned fixture cases (e2e pipeline, three-collection
  isolation, partition/retry, crash/resume, revocation, explicit removals,
  malformed/redacted rows, unknown timestamp, tenant/identity isolation,
  permissions, OS/edition/version/Phase-1/compute gates, mutating endpoint
  guard, redirect guard, and duplicate cursor guard) under mocked offline
  socket and subprocess guards.
- Verifies ST01 invariants and edge cases against the real modules:
  * Zero mutating endpoints touched, zero egress attempts, zero device actions
  * Three-collection separation (``user_data`` envelopes, host-free
    ``software_catalog``, zero ``hardware_catalog`` writes)
  * E02 ``envelope.schema.json`` (``2.0.0``) validation and RFC 6901
    ``field_backreferences`` verification with fail-closed tamper & tenant checks
  * Explicit separation of verified offline test tiers from
    ``untested_runtime_claims`` (``untested_claims_counted_as_pass == 0``)
  * Fail-closed fixture validation and pre-wire/transport guards

Python stdlib-only (>= 3.12) + pytest; 100% offline, synthetic data only.
"""

from __future__ import annotations

import ast
import copy
import dataclasses
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"
assert (ROOT / "collectors" / "fleet").is_dir(), "collectors/fleet marker missing"

FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "fleet-osquery" / "integration-testing.json"
)
INTEGRATION_DIR = ROOT / "collectors" / "fleet" / "integration-testing"
POLICY_PATH = INTEGRATION_DIR / "e09_wp19_integration_testing_policy.py"
MODULE_PATH = INTEGRATION_DIR / "e09_wp19_integration_testing.py"
PARENT_TEST_PATH = INTEGRATION_DIR / "test_e09_wp19_integration_testing.py"
NOTICE_PATH = INTEGRATION_DIR / "NOTICE.md"
DOC_PATH = ROOT / "docs" / "planning" / "fleet-osquery" / "integration-testing.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E09-WP19-T01-ST01.md"
ENVELOPE_SCHEMA_PATH = (
    ROOT / "schemas" / "observations" / "observation-envelope" / "envelope.schema.json"
)
ENVELOPE_MODULE_PATH = (
    ROOT / "schemas" / "observations" / "observation-envelope" / "observation_envelope.py"
)
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a module from path with sys.modules registered before exec_module."""
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


policy = _load_module("e09_wp19_integration_testing_policy", POLICY_PATH)
harness = _load_module("e09_wp19_integration_testing", MODULE_PATH)
envelope_contract = _load_module("uad_e02_wp10_observation_envelope", ENVELOPE_MODULE_PATH)

EXPECTED_CASE_IDS = (
    "e2e-fleet-sync-identity-provenance-accepted",
    "e2e-incremental-software-catalog-separated",
    "sync-partition-retry-429-503-recovers",
    "sync-partition-retries-exhausted-preserves-inventory",
    "sync-crash-after-staged-page-resumes-safely",
    "sync-revocation-403-mid-snapshot-preserves-inventory",
    "sync-explicit-removals-only-snapshot",
    "provenance-malformed-json-quarantined",
    "provenance-redacted-credentials-and-pii-accepted-partial",
    "provenance-empty-allowlist-only-pii-quarantined",
    "provenance-unknown-upstream-timestamp-explicit-null",
    "identity-cross-tenant-isolation-rejected",
    "identity-untrusted-hostname-serial-rejected",
    "identity-recycled-host-id-unresolved-rejected",
    "permission-non-readonly-admin-identity-rejected",
    "permission-os-tcc-denied-limited",
    "os-gate-mobile-ios-unsupported",
    "edition-gate-free-teams-rejected",
    "version-gate-fleet-drift-not-yet-verified",
    "mutating-endpoint-post-live-query-blocked-prewire",
    "gate-phase1-not-passed-rejected",
    "gate-compute-opt-in-separation-rejected",
    "redirect-302-rejected",
    "duplicate-cursor-loop-rejected",
)

FORBIDDEN_NETWORK_IMPORTS = frozenset(
    {"socket", "http.client", "urllib.request", "requests", "httpx", "subprocess", "ftplib", "ssl"}
)

FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(r"ssh-(?:rsa|ed25519|ecdsa) AAAA[0-9A-Za-z+/=]{20,}"),
)

UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")

FIXTURE_BYTES: bytes = FIXTURE_PATH.read_bytes()
FIXTURE: dict[str, Any] = harness.load_fixture(FIXTURE_PATH)
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["id"]: case for case in CASES}


def _run_case_offline(case: dict[str, Any]) -> Any:
    """Replay one fixture case with socket network calls and subprocesses blocked."""
    def _forbid(*args: Any, **kwargs: Any) -> None:
        raise AssertionError(f"forbidden live network/subprocess call: {args!r}")

    with (
        unittest.mock.patch.object(socket, "socket", side_effect=_forbid),
        unittest.mock.patch.object(socket, "create_connection", side_effect=_forbid),
        unittest.mock.patch.object(subprocess, "Popen", side_effect=_forbid),
        unittest.mock.patch.object(subprocess, "run", side_effect=_forbid),
    ):
        return harness.run_integration_case(case)


def _run_suite_offline() -> Any:
    """Execute the full integration suite under offline socket/subprocess guards."""
    def _forbid(*args: Any, **kwargs: Any) -> None:
        raise AssertionError(f"forbidden live network/subprocess call: {args!r}")

    with (
        unittest.mock.patch.object(socket, "socket", side_effect=_forbid),
        unittest.mock.patch.object(socket, "create_connection", side_effect=_forbid),
        unittest.mock.patch.object(subprocess, "Popen", side_effect=_forbid),
        unittest.mock.patch.object(subprocess, "run", side_effect=_forbid),
    ):
        return harness.run_integration_suite(FIXTURE_PATH)


def _parse_request_entry(req: str) -> tuple[str, str]:
    """Extract (HTTP_METHOD, path) from '<method> <path>' or '<instance>:<method> <path>'."""
    method_part, path_part = req.split(" ", 1)
    method = method_part.split(":")[-1]
    return method, path_part


def _markdown_block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


# ------------------------------------------------------------ deliverables & hygiene


def test_deliverables_unique_basename_and_no_unwanted_init_files() -> None:
    for path in (
        FIXTURE_PATH,
        POLICY_PATH,
        MODULE_PATH,
        PARENT_TEST_PATH,
        NOTICE_PATH,
        DOC_PATH,
        PROMPT_PATH,
        ENVELOPE_SCHEMA_PATH,
        ENVELOPE_MODULE_PATH,
        THREE_COLLECTIONS_PATH,
    ):
        assert path.is_file(), f"missing expected file: {path}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "uad" / "fleet-osquery",
        ROOT / "tests" / "integration",
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "collectors" / "fleet",
        INTEGRATION_DIR,
        ROOT / "apps",
    ):
        assert not (directory / "__init__.py").exists(), f"unexpected __init__.py in {directory}"

    this_basename = Path(__file__).name
    matches = [p for p in ROOT.rglob(this_basename) if ".git" not in p.parts]
    assert matches == [Path(__file__).resolve()]


def test_offline_stdlib_only_and_zero_secrets_in_deliverables() -> None:
    for py_path in (POLICY_PATH, MODULE_PATH):
        tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name not in FORBIDDEN_NETWORK_IMPORTS, (
                        f"forbidden import {alias.name} in {py_path}"
                    )
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert node.module not in FORBIDDEN_NETWORK_IMPORTS, (
                    f"forbidden import {node.module} in {py_path}"
                )

    test_tree = ast.parse(Path(__file__).resolve().read_text(encoding="utf-8"))
    for node in ast.walk(test_tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name not in (FORBIDDEN_NETWORK_IMPORTS - {"socket", "subprocess"})
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert node.module not in (FORBIDDEN_NETWORK_IMPORTS - {"socket", "subprocess"})

    for text_path in (FIXTURE_PATH, Path(__file__).resolve()):
        content = text_path.read_text(encoding="utf-8")
        for pat in FORBIDDEN_SECRET_PATTERNS:
            assert not pat.search(content), f"secret-like pattern {pat.pattern} in {text_path}"


def test_fixture_metadata_tiers_claims_digest_and_st01_coverage() -> None:
    assert FIXTURE["schema_version"] == "1.0.0"
    assert FIXTURE["synthetic"] is True
    assert FIXTURE["pins"] == {"fleet": "fleet-v4.62.0", "osquery": "5.14.1"}
    assert FIXTURE["license"] == {
        "expression": "MIT AND CC-BY-SA-4.0 AND Fleet-EE-Proprietary AND (Apache-2.0 OR GPL-2.0-only)",
        "selected_route": None,
        "vendored_upstream_source": False,
    }
    assert FIXTURE["capabilities"] == policy.capabilities()
    assert FIXTURE["test_tiers"] == list(policy.TEST_TIER_DEFINITIONS)
    assert FIXTURE["untested_runtime_claims"] == list(policy.UNTESTED_RUNTIME_CLAIMS)

    caps = FIXTURE["capabilities"]
    assert caps["no_egress"] is True
    assert caps["read_only"] is True
    assert caps["device_actions_allowed"] is False
    assert caps["mutating_endpoints_allowed"] is False
    assert caps["creates_hardware_catalog_writes"] is False
    assert caps["runtime_acceptance_claimed"] is False
    assert caps["untested_claims_counted_as_pass"] == 0
    assert caps["collections"] == ["user_data", "hardware_catalog", "software_catalog"]

    case_ids = tuple(case["id"] for case in CASES)
    assert case_ids == EXPECTED_CASE_IDS
    assert len(case_ids) == len(set(case_ids))

    seen_tags = {tag for case in CASES for tag in case["tags"]}
    assert harness.REQUIRED_TAGS <= seen_tags

    expected_sha = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    assert len(expected_sha) == 64

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    assert "integration-testing.json" in prompt_text
    assert _markdown_block(doc_text, "FIXTURE DIGEST") == f"sha256: {expected_sha}"
    assert _markdown_block(doc_text, "TEST TIERS TABLE") == policy.render_test_tiers_table()
    assert _markdown_block(doc_text, "UNTESTED CLAIMS TABLE") == policy.render_untested_claims_table()
    assert _markdown_block(doc_text, "CASE TABLE") == harness.render_case_table(FIXTURE)
    for collection in ("user_data", "hardware_catalog", "software_catalog"):
        assert collection in three_col_text

    # Replay determinism across independent runs under offline network/subprocess guards.
    report_1 = _run_suite_offline()
    report_2 = _run_suite_offline()
    assert report_1 == report_2
    assert report_1.fixture_sha256 == expected_sha
    assert report_1.all_passed is True
    assert report_1.passed_count == report_1.case_count == len(EXPECTED_CASE_IDS)
    assert report_1.failed_count == 0
    assert report_1.mutating_endpoints_touched == 0
    assert report_1.egress_attempts == 0
    assert report_1.device_actions == 0
    assert report_1.creates_hardware_catalog_writes is False
    assert report_1.runtime_acceptance_claimed is False
    assert report_1.untested_claims_counted_as_pass == 0
    assert len(report_1.actual_test_tiers) == 4
    assert sum(t["case_count"] for t in report_1.actual_test_tiers) == report_1.case_count
    assert sum(t["passed_count"] for t in report_1.actual_test_tiers) == report_1.passed_count
    assert len(report_1.untested_runtime_claims) == 7
    for claim in report_1.untested_runtime_claims:
        assert claim["status"] == "not-yet-verified"
        assert claim["counts_as_pass"] is False


# ----------------------------------------------------------- parametrized fixture replay


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_replay_fixture_case_and_enforce_st01_invariants(case_id: str) -> None:
    case = CASES_BY_ID[case_id]
    expected = case["expected"]

    result = _run_case_offline(case)
    assert result.case_id == case_id
    assert result.kind == case["kind"]
    assert result.coverage_area == case["coverage_area"]
    assert result.test_tier == case["test_tier"]
    assert harness._compare_expected(result, expected) == [], (case_id, result.detail)

    assert result.mutating_endpoints_touched == 0
    assert result.egress_attempts == 0
    assert result.device_actions == 0
    assert result.creates_hardware_catalog_writes is False
    assert result.hardware_catalog_writes == ()
    assert result.software_catalog_isolated is True
    assert result.runtime_acceptance_claimed is False

    # Every executed Fleet REST request must be a read-only GET on an approved path.
    for req in result.requests_made:
        method, path_part = _parse_request_entry(req)
        assert method == "GET"
        is_mutating, reason = policy.is_mutating_fleet_request(method, path_part)
        assert is_mutating is False, (req, reason)

    # Every emitted user_data envelope must pass E02 2.0.0 schema and semantic contracts.
    for env in result.envelopes:
        assert envelope_contract.schema_errors(env) == []
        assert envelope_contract.semantic_errors(env) == []
        assert env["schema_version"] == "2.0.0"
        assert env["consent"]["purpose"] == "passive_discovery"
        assert env["catalog_id"] is None
        assert env["match_confidence"] is None
        for uuid_key in ("tenant_id", "device_id", "observation_id", "source_id"):
            assert UUID_RE.fullmatch(env[uuid_key])

    # Software catalog writes must never contain device/unit/PII keys.
    assert policy.check_software_catalog_isolation(result.software_catalog_writes) == []

    # Credentials token must never leak into serialized output.
    serialized = json.dumps(dataclasses.asdict(result), sort_keys=True)
    token = case["credentials"].get("token")
    if token:
        assert token not in serialized


# ----------------------------------------------------------- ST01 category checks


def test_st01_e2e_provenance_three_collections_and_redaction() -> None:
    e2e_res = _run_case_offline(CASES_BY_ID["e2e-fleet-sync-identity-provenance-accepted"])
    assert e2e_res.disposition == "accepted"
    assert e2e_res.stage_dispositions == {
        "gate": "accepted",
        "identity": "accepted",
        "sync": "accepted",
        "provenance": "accepted",
        "normalization": "skipped",
    }
    assert e2e_res.envelope_count == 2
    assert e2e_res.backreference_verified is True

    sw_res = _run_case_offline(CASES_BY_ID["e2e-incremental-software-catalog-separated"])
    assert sw_res.disposition == "accepted"
    assert sw_res.envelope_count == 0
    assert len(sw_res.software_catalog_writes) == 1
    assert sw_res.software_catalog_isolated is True
    assert sw_res.creates_hardware_catalog_writes is False

    redacted = _run_case_offline(
        CASES_BY_ID["provenance-redacted-credentials-and-pii-accepted-partial"]
    )
    assert redacted.disposition == "accepted_partial"
    assert redacted.backreference_verified is True
    assert set(redacted.redacted_fields) >= {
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
        {"envelopes": redacted.envelopes, "detail": redacted.detail},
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

    malformed = _run_case_offline(CASES_BY_ID["provenance-malformed-json-quarantined"])
    assert malformed.disposition == "quarantined"
    assert malformed.quarantine_count == 1
    assert malformed.quarantine_reasons == ("invalid_json",)
    assert malformed.envelope_count == 0

    empty_allow = _run_case_offline(CASES_BY_ID["provenance-empty-allowlist-only-pii-quarantined"])
    assert empty_allow.disposition == "quarantined"
    assert empty_allow.quarantine_count == 1
    assert empty_allow.quarantine_reasons == ("empty_allowlist_projection",)
    assert empty_allow.envelope_count == 0

    unknown_ts = _run_case_offline(
        CASES_BY_ID["provenance-unknown-upstream-timestamp-explicit-null"]
    )
    assert unknown_ts.disposition == "accepted_partial"
    assert unknown_ts.envelope_count == 1
    unk_env = unknown_ts.envelopes[0]
    assert unk_env["observed_at"] is None
    assert unk_env["clock"] == {"origin": "none", "quality": "missing", "skew_ms": None}
    assert "missing_observed_at" in unk_env["quality"]["reasons"]


def test_st01_sync_retry_crash_revocation_identity_and_gates() -> None:
    retry_ok = _run_case_offline(CASES_BY_ID["sync-partition-retry-429-503-recovers"])
    assert retry_ok.disposition == "accepted"
    assert retry_ok.envelope_count == 1

    retry_exhausted = _run_case_offline(
        CASES_BY_ID["sync-partition-retries-exhausted-preserves-inventory"]
    )
    assert retry_exhausted.disposition == "retryable_upstream_error"
    assert retry_exhausted.existing_inventory_preserved is True
    assert retry_exhausted.envelope_count == 0

    crash_resume = _run_case_offline(CASES_BY_ID["sync-crash-after-staged-page-resumes-safely"])
    assert crash_resume.disposition == "accepted"
    assert crash_resume.envelope_count == 2
    assert crash_resume.existing_inventory_preserved is True

    revoked = _run_case_offline(CASES_BY_ID["sync-revocation-403-mid-snapshot-preserves-inventory"])
    assert revoked.disposition == "rejected_scope_revoked"
    assert revoked.existing_inventory_preserved is True
    assert revoked.envelope_count == 0

    explicit_rm = _run_case_offline(CASES_BY_ID["sync-explicit-removals-only-snapshot"])
    assert explicit_rm.disposition == "accepted"
    assert explicit_rm.envelope_count == 2

    for cid, exp_disp in (
        ("identity-cross-tenant-isolation-rejected", "rejected_tenant_mismatch"),
        ("identity-untrusted-hostname-serial-rejected", "rejected_unverified_signal"),
        ("identity-recycled-host-id-unresolved-rejected", "rejected_unresolved_binding"),
        ("permission-non-readonly-admin-identity-rejected", "rejected_non_readonly_identity"),
        ("permission-os-tcc-denied-limited", "os_permission_limited"),
        ("os-gate-mobile-ios-unsupported", "unsupported_for_os"),
        ("edition-gate-free-teams-rejected", "rejected_edition_gated"),
        ("version-gate-fleet-drift-not-yet-verified", "not-yet-verified"),
        ("mutating-endpoint-post-live-query-blocked-prewire", "prohibited_write"),
        ("gate-phase1-not-passed-rejected", "rejected_gate_not_met"),
        ("gate-compute-opt-in-separation-rejected", "rejected_not_approved"),
        ("redirect-302-rejected", "rejected_redirect"),
        ("duplicate-cursor-loop-rejected", "rejected_duplicate_cursor"),
    ):
        res = _run_case_offline(CASES_BY_ID[cid])
        assert res.disposition == exp_disp, (cid, res.detail)
        assert res.mutating_endpoints_touched == 0
        assert all(_parse_request_entry(r)[0] == "GET" for r in res.requests_made)

    mut_blocked = _run_case_offline(CASES_BY_ID["mutating-endpoint-post-live-query-blocked-prewire"])
    assert mut_blocked.requests_made == ()


# ----------------------------------------------------------- edge cases against real modules


def test_edge_cases_mutating_transport_proxy_tamper_and_catalog_boundaries() -> None:
    class _FailIfCalledTransport:
        def request(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
            raise AssertionError("inner transport must not be called for mutating endpoints")

    for method, path in (
        ("POST", "/api/v1/fleet/queries/1/run"),
        ("POST", "/api/v1/fleet/scripts/run"),
        ("POST", "/api/v1/fleet/hosts/1/lock"),
        ("PUT", "/api/v1/fleet/policies/1"),
        ("PATCH", "/api/v1/fleet/users/1"),
        ("DELETE", "/api/v1/fleet/hosts/1"),
        ("GET", "/api/v1/fleet/enroll_secrets"),
        ("GET", "/api/v1/fleet/hosts/1/mdm/wipe"),
        ("GET", "/api/v1/fleet/unapproved_endpoint"),
    ):
        is_mut, _ = policy.is_mutating_fleet_request(method, path)
        assert is_mut is True, (method, path)
        proxy = harness.NoEgressTransportProxy(_FailIfCalledTransport())
        with pytest.raises(harness.ProhibitedMutatingEndpointError):
            proxy.request(method, path, {}, 5.0)
        assert proxy.mutating_endpoints_touched == 1

    # Read-only GET endpoints including /mdm read stay allowed.
    for path in (
        "/api/v1/fleet/version",
        "/api/v1/fleet/me",
        "/api/v1/fleet/hosts",
        "/api/v1/fleet/hosts/1/mdm",
        "/api/v1/fleet/software/versions",
        "/api/v1/fleet/teams",
    ):
        is_mut, reason = policy.is_mutating_fleet_request("GET", path)
        assert is_mut is False, (path, reason)

    # Provenance cross-tenant trace and payload tampering fail closed.
    store = harness.wp17.SanitizedPayloadStore()
    e2e_case = CASES_BY_ID["e2e-fleet-sync-identity-provenance-accepted"]
    prov_stage = e2e_case["provenance_stage"]
    prov_case = {
        "id": "tamper-edge-test",
        "kind": prov_stage["kind"],
        "config": e2e_case["config"],
        "device_binding": prov_stage["device_binding"],
        "request": prov_stage["request"],
        "recorded": prov_stage["recorded"],
        "expected": {},
        "tags": [],
    }
    prov_res = harness.wp17.collect_provenance(prov_case, payload_store=store)
    obs_id = prov_res.envelopes[0]["observation_id"]
    tenant_a = prov_case["config"]["tenant_id"]
    tenant_b = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"

    with pytest.raises(harness.wp17.ProvenanceAccessError):
        harness.wp17.trace_field(
            prov_res,
            observation_id=obs_id,
            normalized_field="hardware.vendor",
            payload_store=store,
            tenant_id=tenant_b,
        )

    location = prov_res.envelopes[0]["raw_ref"]["location"]
    store.tamper_for_test(location, b'{"tampered":true}')
    tampered = harness.wp17.trace_field(
        prov_res,
        observation_id=obs_id,
        normalized_field="hardware.vendor",
        payload_store=store,
        tenant_id=tenant_a,
    )
    assert tampered.verified is False
    assert tampered.reason == policy.wp17_policy.REASON_CONTENT_HASH_MISMATCH

    # Software catalog isolation rejects device/PII keys or wrong target.
    for bad_record, expected_frag in (
        (
            {"collection_target": "software_catalog", "name": "curl", "device_id": "11111111-1111-4111-8111-111111111111"},
            "device_id",
        ),
        (
            {"collection_target": "software_catalog", "name": "curl", "hardware_serial": "SYNTHETIC-1"},
            "hardware_serial",
        ),
        (
            {"collection_target": "hardware_catalog", "name": "curl"},
            "collection_target",
        ),
    ):
        violations = policy.check_software_catalog_isolation([bad_record])
        assert violations and expected_frag in violations[0]

    # Envelope validation fails closed if catalog_id leaks into user_data.
    valid_res = _run_case_offline(CASES_BY_ID["e2e-fleet-sync-identity-provenance-accepted"])
    bad_env = copy.deepcopy(valid_res.envelopes[0])
    bad_env["catalog_id"] = "11111111-1111-4111-8111-111111111111"
    bad_env["match_confidence"] = 0.95
    with pytest.raises(harness.EnvelopeContractViolationError):
        harness._validate_emitted_envelopes([bad_env])


def test_edge_cases_fixture_validation_fails_closed() -> None:
    raw = json.loads(FIXTURE_BYTES.decode("utf-8"))

    mutations: list[tuple[Any, str]] = [
        (lambda doc: doc.pop("license"), "invalid top-level keys"),
        (lambda doc: doc.__setitem__("schema_version", "2.0.0"), "schema_version"),
        (lambda doc: doc.__setitem__("synthetic", False), "synthetic: true"),
        (lambda doc: doc["pins"].__setitem__("fleet", "fleet-v4.63.0"), "pins mismatch"),
        (lambda doc: doc["license"].__setitem__("vendored_upstream_source", True), "vendored"),
        (lambda doc: doc["license"].__setitem__("selected_route", "mit"), "vendored"),
        (lambda doc: doc["capabilities"].__setitem__("no_egress", False), "capabilities"),
        (lambda doc: doc.__setitem__("test_tiers", []), "test_tiers"),
        (lambda doc: doc.__setitem__("untested_runtime_claims", []), "untested_runtime_claims"),
        (lambda doc: doc.__setitem__("cases", [doc["cases"][0]]), "missing required coverage tags"),
        (lambda doc: doc["cases"][0].__setitem__("id", "NotKebabCase"), "invalid case id"),
        (lambda doc: doc["cases"][0]["tags"].append("unsupported-tag"), "unknown tag"),
        (
            lambda doc: doc["cases"][0]["expected"].__setitem__("mutating_endpoints_touched", 1),
            "mutating_endpoints_touched",
        ),
        (
            lambda doc: doc["cases"][0]["expected"].__setitem__("runtime_acceptance_claimed", True),
            "runtime_acceptance_claimed",
        ),
        (
            lambda doc: doc["cases"][0]["expected"].__setitem__("creates_hardware_catalog_writes", True),
            "creates_hardware_catalog_writes",
        ),
    ]
    for mutator, expected_substr in mutations:
        mutated = copy.deepcopy(raw)
        mutator(mutated)
        with pytest.raises(harness.IntegrationTestingFixtureError) as exc_info:
            harness.validate_fixture(mutated)
        assert expected_substr in str(exc_info.value)

    with tempfile.TemporaryDirectory() as tmp:
        bad = Path(tmp) / "bad.json"
        bad.write_text("{not-json", encoding="utf-8")
        with pytest.raises(json.JSONDecodeError):
            harness.load_fixture(bad)
        with pytest.raises(FileNotFoundError):
            harness.load_fixture(Path(tmp) / "missing.json")
