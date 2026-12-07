"""Offline contract tests for UAD-E09-WP02-T01-ST01 (#671).

Replays every planned synthetic case in
``tests/fixtures/uad/fleet-osquery/fleet-server-integration.json`` against
``collectors/fleet/fleet-server-integration/e09_wp02_fleet_server_integration.py``
and ``e09_wp02_fleet_server_policy.py`` and verifies positive, negative/refusal,
and boundary invariants:

- Deliverable paths, globally unique basename, zero unwanted ``__init__.py``
  files, stdlib-only offline imports, zero secrets, and deterministic SHA-256
  fixture digest matching the planning doc
- All 21 documented ST01/T01 cases (``healthy-read`` through
  ``phase1-gate-not-passed``) replayed against the real connector and verified
  for exact disposition, handshake disposition, server version, edition,
  requests made, attempts, redacted health status, record counts, and dropped
  fields
- Stub TLS failure, wrong org/team scope, missing credentials, non-read-only
  identities, insecure transport, Phase 1 passive gate refusal, edition gate,
  unverified server version, bounded retries, and redacted health events
- Prohibition of enqueue, install, enrollment, and write operations pre-wire
- Three-collection separation (``user_data`` vs ``software_catalog`` vs
  ``hardware_catalog``) and ``schemas/observations/v1.json`` envelope conformance

Python stdlib-only (>= 3.12) + pytest; 100% offline, synthetic data only.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"
assert (ROOT / "collectors" / "fleet").is_dir(), "collectors/fleet marker missing"

FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "fleet-osquery" / "fleet-server-integration.json"
)
COLLECTOR_DIR = ROOT / "collectors" / "fleet" / "fleet-server-integration"
POLICY_MODULE_PATH = COLLECTOR_DIR / "e09_wp02_fleet_server_policy.py"
INTEGRATION_MODULE_PATH = COLLECTOR_DIR / "e09_wp02_fleet_server_integration.py"
PARENT_TEST_PATH = COLLECTOR_DIR / "test_e09_wp02_fleet_server_integration.py"
DOC_PATH = ROOT / "docs" / "planning" / "fleet-osquery" / "fleet-server-integration.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E09-WP02-T01-ST01.md"
OBSERVATION_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

EXPECTED_CASE_IDS = (
    "healthy-read",
    "healthy-read-recorded-osquery-redacted",
    "healthy-read-empty-hosts",
    "tls-failure",
    "insecure-http-rejected",
    "tls-verify-disabled-rejected",
    "raw-ip-endpoint-rejected",
    "credentials-missing",
    "wrong-org-scope",
    "wrong-team-scope",
    "non-readonly-identity-rejected",
    "auth-rejected-401",
    "prohibited-enroll-host",
    "prohibited-install-and-enqueue",
    "prohibited-enroll-secret-get",
    "edition-gated-teams-free",
    "permission-denied-403",
    "unverified-server-version",
    "bounded-retry-recovered",
    "bounded-retry-exhausted",
    "phase1-gate-not-passed",
)

FORBIDDEN_OFFLINE_IMPORTS = frozenset(
    {"socket", "http", "requests", "httpx", "subprocess", "ftplib", "ssl"}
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


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a Python module from path with sys.modules registered before exec_module."""
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


policy = _load_module("e09_wp02_fleet_server_policy", POLICY_MODULE_PATH)
integration = _load_module("e09_wp02_fleet_server_integration", INTEGRATION_MODULE_PATH)

FIXTURE_BYTES: bytes = FIXTURE_PATH.read_bytes()
RAW_FIXTURE: dict[str, Any] = json.loads(FIXTURE_BYTES.decode("utf-8"))
VALIDATED_FIXTURE: dict[str, Any] = integration.load_fixture(FIXTURE_PATH)
CASES: list[dict[str, Any]] = VALIDATED_FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["id"]: case for case in CASES}
OBSERVATION_SCHEMA: dict[str, Any] = json.loads(
    OBSERVATION_SCHEMA_PATH.read_text(encoding="utf-8")
)


def _markdown_block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _assert_result_matches_expected(
    case: dict[str, Any],
    result: Any,
) -> None:
    expected = case["expected"]
    case_id = case["id"]

    assert result.case_id == case_id
    assert result.disposition == expected["disposition"], case_id
    assert result.handshake_disposition == expected["handshake_disposition"], case_id
    assert result.server_version == expected["server_version"], case_id
    assert result.edition == expected["edition"], case_id
    assert list(result.requests_made) == expected["requests_made"], case_id
    assert result.attempts == expected["attempts"], case_id
    assert len(result.records) == expected["record_count"], case_id
    assert list(result.dropped_fields) == expected["dropped_fields"], case_id

    # All executed requests must be read-only GETs; zero writes/enrolls/installs.
    for req in result.requests_made:
        assert req.startswith("GET /api/v1/fleet/"), f"{case_id}: non-read request {req}"

    health = result.health_event
    assert health["connector"] == "fleet-server-integration", case_id
    assert health["pinned_version"] == policy.FLEET_PIN, case_id
    assert health["status"] == expected["health_status"], case_id
    assert health["disposition"] == expected["disposition"], case_id
    assert health["attempts"] == expected["attempts"], case_id
    assert health["redacted"] is True, case_id
    assert isinstance(health["detail"], str) and health["detail"], case_id

    # Token credentials must never appear unredacted in health events, detail, or records.
    serialized_health = json.dumps(health)
    serialized_records = json.dumps(result.records)
    token = case["credentials"].get("token")
    if isinstance(token, str) and token:
        assert token not in serialized_health, f"{case_id}: token leaked in health_event"
        assert token not in serialized_records, f"{case_id}: token leaked in records"
        assert token not in result.detail, f"{case_id}: token leaked in detail"

    if expected["disposition"] not in {
        policy.ACCEPTED,
        policy.ACCEPTED_EMPTY,
        policy.ACCEPTED_PARTIAL,
    }:
        assert result.records == (), f"{case_id}: failed/denied case emitted records"


# ------------------------------------------------------------ deliverables & hygiene


def test_deliverables_unique_basename_and_no_unwanted_init_files() -> None:
    for path in (
        FIXTURE_PATH,
        POLICY_MODULE_PATH,
        INTEGRATION_MODULE_PATH,
        PARENT_TEST_PATH,
        DOC_PATH,
        PROMPT_PATH,
        OBSERVATION_SCHEMA_PATH,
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
        COLLECTOR_DIR,
        ROOT / "apps",
    ):
        assert not (directory / "__init__.py").exists(), f"unexpected __init__.py in {directory}"

    this_basename = Path(__file__).name
    matches = [p for p in ROOT.rglob(this_basename) if ".git" not in p.parts]
    assert matches == [Path(__file__).resolve()]


def test_offline_stdlib_only_and_no_secrets_in_deliverables() -> None:
    for py_path in (POLICY_MODULE_PATH, INTEGRATION_MODULE_PATH, Path(__file__).resolve()):
        tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top_mod = alias.name.split(".")[0]
                    assert top_mod not in FORBIDDEN_OFFLINE_IMPORTS, (
                        f"forbidden import {alias.name} in {py_path}"
                    )
                    assert not alias.name.startswith("urllib.request"), (
                        f"forbidden import {alias.name} in {py_path}"
                    )
            elif isinstance(node, ast.ImportFrom) and node.module:
                top_mod = node.module.split(".")[0]
                assert top_mod not in FORBIDDEN_OFFLINE_IMPORTS, (
                    f"forbidden import {node.module} in {py_path}"
                )
                assert not node.module.startswith("urllib.request"), (
                    f"forbidden import {node.module} in {py_path}"
                )

    for text_path in (FIXTURE_PATH, Path(__file__).resolve()):
        content = text_path.read_text(encoding="utf-8")
        for pat in FORBIDDEN_SECRET_PATTERNS:
            assert not pat.search(content), f"secret-like pattern {pat.pattern} in {text_path}"


def test_fixture_metadata_digest_doc_sync_and_replay_determinism() -> None:
    assert VALIDATED_FIXTURE["schema_version"] == "1.0.0"
    assert VALIDATED_FIXTURE["fleet"] == {
        "pin": "fleet-v4.62.0",
        "commit": "0105dc68e6d702a911db54f99206d0dfff8f0d3f",
        "docs_url": "https://fleetdm.com/docs/api/rest-api",
        "osquery_pin": "5.14.1",
    }
    assert VALIDATED_FIXTURE["license"] == {
        "expression": "MIT AND CC-BY-SA-4.0 AND Fleet-EE-Proprietary",
        "selected_route": None,
        "vendored_upstream_source": False,
    }
    assert VALIDATED_FIXTURE["connector_boundary"] == {
        "phase": 2,
        "requires_phase1_passive_gate": True,
        "https_only": True,
        "tls_verify_required": True,
        "operator_dns_required": True,
        "read_only": True,
        "allowed_roles": ["observer", "observer_plus"],
        "allow_enrollment_or_writes": False,
        "max_retries_ceiling": 3,
        "retry_after_cap_seconds": 300,
        "redacted_health_events": True,
    }

    case_ids = [case["id"] for case in CASES]
    assert len(case_ids) == len(set(case_ids)), "duplicate case id in fixture"
    assert tuple(case_ids) == EXPECTED_CASE_IDS

    seen_tags = {tag for case in CASES for tag in case["tags"]}
    assert integration.REQUIRED_TAGS <= seen_tags

    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")

    assert "fleet-server-integration.json" in prompt_text
    assert "fleet-server-integration.json" in doc_text
    assert _markdown_block(doc_text, "BOUNDARY TABLE") == integration.render_boundary_table()
    assert _markdown_block(doc_text, "CASE TABLE") == integration.render_case_table(
        VALIDATED_FIXTURE
    )
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_col_text

    digest_1 = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    digest_2 = integration.fixture_digest(FIXTURE_PATH)
    assert digest_1 == digest_2
    assert len(digest_1) == 64 and re.fullmatch(r"[0-9a-f]{64}", digest_1)
    assert _markdown_block(doc_text, "FIXTURE DIGEST") == f"sha256: {digest_1}"

    run_a = integration.replay(VALIDATED_FIXTURE)
    run_b = integration.replay(VALIDATED_FIXTURE)
    assert run_a == run_b


# ----------------------------------------------------------- parametrized fixture replay


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_replay_fixture_case_matches_expected(case_id: str) -> None:
    case = copy.deepcopy(CASES_BY_ID[case_id])
    result = integration.collect(case)
    _assert_result_matches_expected(case, result)


# -------------------------------------------------------- ST01 invariant & edge checks


def test_healthy_read_handshake_capabilities_field_status_and_observations() -> None:
    healthy = integration.collect(copy.deepcopy(CASES_BY_ID["healthy-read"]))
    assert healthy.disposition == policy.ACCEPTED
    assert healthy.handshake_disposition == policy.ACCEPTED
    assert healthy.server_version == "4.62.0"
    assert healthy.edition == "free"
    assert healthy.capabilities["pinned_version"] == "fleet-v4.62.0"
    assert healthy.capabilities["read_only"] is True
    assert healthy.capabilities["write_operations_allowed"] is False

    ops = healthy.capabilities["operations"]
    assert ops["fleet-hosts-list"]["status"] == "supported"
    assert ops["fleet-hosts-count"]["status"] == "supported"
    assert ops["fleet-teams-list"]["status"] == policy.REJECTED_EDITION_GATED
    assert ops["fleet-host-mdm"]["status"] == "supported-with-gates"
    assert ops["fleet-software-titles"]["status"] == "supported-with-gates"

    # Explicit null / empty / omitted field status tracking without guessing values.
    host_1, host_2 = healthy.records
    assert host_1["collection_target"] == "user_data"
    assert host_1["field_status"]["build"] == "empty"
    assert host_1["field_status"]["team_id"] == "null"
    assert host_1["field_status"]["team_name"] == "null"
    assert host_1["field_status"]["os_version"] == "present"
    assert host_2["field_status"]["os_version"] == "omitted"
    assert "os_version" not in host_2["fields"]

    envelopes = integration.build_observations(
        healthy,
        source_id="10000000-0000-4000-8000-000000000001",
        device_id="10000000-0000-4000-8000-000000000002",
        observed_at="2026-01-01T00:00:00Z",
        ingested_at="2026-01-01T00:00:01Z",
    )
    assert len(envelopes) == 2
    allowed_keys = set(OBSERVATION_SCHEMA["properties"])
    required_keys = set(OBSERVATION_SCHEMA["required"])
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

    # Empty hosts read is valid accepted_empty with zero inferred deletions and no observations.
    empty_res = integration.collect(copy.deepcopy(CASES_BY_ID["healthy-read-empty-hosts"]))
    assert empty_res.disposition == policy.ACCEPTED_EMPTY
    assert empty_res.records == ()
    assert empty_res.health_event["status"] == "healthy"
    with pytest.raises(integration.IntegrationError):
        integration.build_observations(
            empty_res,
            source_id="10000000-0000-4000-8000-000000000001",
            device_id="10000000-0000-4000-8000-000000000002",
            observed_at="2026-01-01T00:00:00Z",
            ingested_at="2026-01-01T00:00:01Z",
        )


def test_redacted_health_and_recorded_osquery_scrub_sensitive_fields() -> None:
    res = integration.collect(copy.deepcopy(CASES_BY_ID["healthy-read-recorded-osquery-redacted"]))
    assert res.disposition == policy.ACCEPTED_PARTIAL
    assert res.edition == "premium"
    assert res.capabilities["operations"]["fleet-teams-list"]["status"] == "supported-with-gates"
    assert res.health_event["status"] == "degraded"
    assert res.health_event["redacted"] is True
    assert list(res.dropped_fields) == [
        "board_serial",
        "hardware_serial",
        "hostname",
        "primary_ip",
        "primary_mac",
    ]
    assert len(res.records) == 2
    assert res.records[0]["record_kind"] == "fleet_host"
    assert res.records[1]["record_kind"] == "osquery_system_info"

    assert "hostname" not in res.records[0]["fields"]
    serialized = json.dumps({"records": res.records, "health": res.health_event})
    for forbidden in (
        "synthetic-serial-placeholder",
        "synthetic-board-placeholder",
        "192.0.2.10",
        "00:00:5e:00:53:10",
        "synthetic-test-bearer-token-placeholder",
    ):
        assert forbidden not in serialized

    envelopes = integration.build_observations(
        res,
        source_id="10000000-0000-4000-8000-000000000001",
        device_id="10000000-0000-4000-8000-000000000002",
        observed_at="2026-01-01T00:00:00Z",
        ingested_at="2026-01-01T00:00:01Z",
    )
    assert len(envelopes) == 2
    assert all(env["quality"]["state"] == "partial" for env in envelopes)


def test_tls_failure_wrong_org_scope_and_missing_credentials_refusals() -> None:
    # 1. Stub TLS failure fails closed on first attempt and redacts bearer credentials.
    tls_res = integration.collect(copy.deepcopy(CASES_BY_ID["tls-failure"]))
    assert tls_res.disposition == policy.REJECTED_TLS_ERROR
    assert tls_res.handshake_disposition == policy.REJECTED_TLS_ERROR
    assert tls_res.attempts == 1
    assert tls_res.requests_made == ("GET /api/v1/fleet/version",)
    assert tls_res.health_event["status"] == "error"
    assert tls_res.health_event["redacted"] is True
    assert "[REDACTED]" in tls_res.health_event["detail"]
    assert {"authorization", "explicit_secret"} <= set(tls_res.health_event["redacted_fields"])
    assert "synthetic-test-bearer-token-placeholder" not in json.dumps(tls_res.health_event)

    # 2. Wrong org scope and wrong team scope never reach /hosts.
    org_res = integration.collect(copy.deepcopy(CASES_BY_ID["wrong-org-scope"]))
    assert org_res.disposition == policy.REJECTED_ORG_SCOPE
    assert org_res.handshake_disposition == policy.REJECTED_ORG_SCOPE
    assert org_res.health_event["status"] == "denied"
    assert not any("/hosts" in req for req in org_res.requests_made)

    team_res = integration.collect(copy.deepcopy(CASES_BY_ID["wrong-team-scope"]))
    assert team_res.disposition == policy.REJECTED_ORG_SCOPE
    assert team_res.handshake_disposition == policy.ACCEPTED
    assert team_res.health_event["status"] == "denied"
    assert not any("/hosts" in req for req in team_res.requests_made)

    # 3. Missing / blank / whitespace credentials fail closed pre-wire.
    creds_res = integration.collect(copy.deepcopy(CASES_BY_ID["credentials-missing"]))
    assert creds_res.disposition == policy.REJECTED_CREDENTIALS_MISSING
    assert creds_res.attempts == 0
    assert creds_res.requests_made == ()
    assert creds_res.health_event["status"] == "denied"

    for bad_token in (None, "", "   ", "bad token with space"):
        decision = policy.validate_credentials(bad_token)
        assert not decision.allowed
        assert decision.disposition == policy.REJECTED_CREDENTIALS_MISSING


def test_prohibited_writes_transport_boundaries_and_gates_fail_closed() -> None:
    for case_id in (
        "prohibited-enroll-host",
        "prohibited-install-and-enqueue",
        "prohibited-enroll-secret-get",
    ):
        res = integration.collect(copy.deepcopy(CASES_BY_ID[case_id]))
        assert res.disposition == policy.PROHIBITED_WRITE
        assert res.attempts == 0
        assert res.requests_made == ()
        assert res.health_event["status"] == "denied"

    for method, path in (
        ("POST", "/api/v1/fleet/hosts"),
        ("PUT", "/api/v1/fleet/hosts/1"),
        ("PATCH", "/api/v1/fleet/config"),
        ("DELETE", "/api/v1/fleet/hosts/1"),
        ("POST", "/api/v1/fleet/scripts/run"),
        ("POST", "/api/v1/fleet/queries/42/run"),
        ("POST", "/api/v1/fleet/software/install"),
        ("POST", "/api/v1/fleet/enrollment_profiles/automatic"),
        ("GET", "/api/v1/fleet/spec/enroll_secret"),
        ("GET", "/api/v1/fleet/enroll_secrets"),
        ("GET", "/api/v1/fleet/hosts/1/lock"),
        ("GET", "/api/v1/fleet/hosts/1/wipe"),
        ("GET", "/api/v1/fleet/users"),
    ):
        decision = policy.evaluate_request(method, path)
        assert not decision.allowed, (method, path)
        assert decision.disposition == policy.PROHIBITED_WRITE, (method, path)

    # Host search query and path traversal are rejected pre-wire.
    assert (
        policy.evaluate_request("GET", "/api/v1/fleet/hosts", {"query": "serial"}).disposition
        == policy.REJECTED_NOT_APPROVED
    )
    assert (
        policy.evaluate_request("GET", "/api/v1/fleet/../admin").disposition
        == policy.REJECTED_INVALID_REQUEST
    )

    # Pre-wire transport / operator DNS / Phase 1 gate checks.
    for case_id in ("insecure-http-rejected", "tls-verify-disabled-rejected", "raw-ip-endpoint-rejected"):
        res = integration.collect(copy.deepcopy(CASES_BY_ID[case_id]))
        assert res.disposition == policy.REJECTED_INSECURE_TRANSPORT
        assert res.attempts == 0
        assert res.requests_made == ()
        assert res.health_event["status"] == "denied"

    gate_res = integration.collect(copy.deepcopy(CASES_BY_ID["phase1-gate-not-passed"]))
    assert gate_res.disposition == policy.REJECTED_GATE_NOT_MET
    assert gate_res.attempts == 0
    assert gate_res.requests_made == ()
    assert gate_res.health_event["status"] == "denied"

    assert (
        policy.validate_operator_config(
            policy.OperatorConfig(
                "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                "org-synthetic-alpha",
                "https://fleet.example.internal",
                tenant_approved=False,
            )
        ).disposition
        == policy.REJECTED_NOT_APPROVED
    )
    assert (
        policy.validate_operator_config(
            policy.OperatorConfig(
                "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                "org-synthetic-alpha",
                "https://localhost",
            )
        ).disposition
        == policy.REJECTED_INSECURE_TRANSPORT
    )


def test_bounded_retries_and_handshake_refusal_edges() -> None:
    recovered = integration.collect(copy.deepcopy(CASES_BY_ID["bounded-retry-recovered"]))
    assert recovered.disposition == policy.ACCEPTED
    assert recovered.attempts == 5
    assert recovered.retry_waits_seconds == (2.0, 2.0)
    assert recovered.health_event["status"] == "healthy"
    assert recovered.health_event["retry_waits_seconds"] == [2.0, 2.0]

    exhausted = integration.collect(copy.deepcopy(CASES_BY_ID["bounded-retry-exhausted"]))
    assert exhausted.disposition == policy.RETRYABLE_UPSTREAM_ERROR
    assert exhausted.attempts == 5
    assert exhausted.retry_waits_seconds == (1.0, 2.0)
    assert exhausted.health_event["status"] == "error"
    assert exhausted.health_event["redacted"] is True
    assert "[REDACTED]" in exhausted.health_event["detail"]
    assert "synthetic-test-bearer-token-placeholder" not in json.dumps(exhausted.health_event)

    unverified = integration.collect(copy.deepcopy(CASES_BY_ID["unverified-server-version"]))
    assert unverified.disposition == policy.NOT_YET_VERIFIED
    assert unverified.handshake_disposition == policy.NOT_YET_VERIFIED
    assert unverified.health_event["status"] == "error"
    assert not any("/hosts" in req for req in unverified.requests_made)

    # Software catalog records are separated from user_data and skipped by build_observations.
    cfg = policy.OperatorConfig(
        tenant_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        org_id="org-synthetic-alpha",
        base_url="https://fleet-free.example.internal",
        expected_edition="free",
    )
    transport = integration.MockRestTransport(
        {
            "GET /api/v1/fleet/version": [
                {"status": 200, "body": {"version": "4.62.0", "edition": "free"}}
            ],
            "GET /api/v1/fleet/me": [
                {
                    "status": 200,
                    "body": {
                        "org_id": "org-synthetic-alpha",
                        "user": {
                            "id": 201,
                            "api_only": True,
                            "global_role": "observer_plus",
                            "teams": [],
                        },
                    },
                }
            ],
            "GET /api/v1/fleet/software/versions": [
                {
                    "status": 200,
                    "body": {
                        "software": [
                            {
                                "id": 7,
                                "name": "synthetic-agent",
                                "version": "1.2.3",
                                "source": "deb_packages",
                            }
                        ]
                    },
                }
            ],
        }
    )
    sw_res = integration.FleetServerConnector(
        cfg, lambda: "synthetic-test-bearer-token-placeholder", transport
    ).execute("software-catalog-split", [{"method": "GET", "path": "/api/v1/fleet/software/versions"}])
    assert sw_res.disposition == policy.ACCEPTED
    assert len(sw_res.records) == 1
    assert sw_res.records[0]["collection_target"] == "software_catalog"
    assert (
        integration.build_observations(
            sw_res,
            source_id="10000000-0000-4000-8000-000000000001",
            device_id="10000000-0000-4000-8000-000000000002",
            observed_at="2026-01-01T00:00:00Z",
            ingested_at="2026-01-01T00:00:01Z",
        )
        == []
    )


def test_fixture_validation_fails_closed_on_schema_and_coverage_drift() -> None:
    for mutator, expected_msg in (
        (lambda d: d.pop("fleet"), "missing required fields"),
        (lambda d: d["connector_boundary"].__setitem__("allow_enrollment_or_writes", True), "read-only"),
        (lambda d: d["cases"][0].__setitem__("id", "Bad_Case_Id"), "kebab-case"),
        (
            lambda d: d["cases"][0]["expected"].__setitem__("disposition", "unknown-disposition"),
            "unsupported disposition",
        ),
        (
            lambda d: d["cases"].__setitem__(
                0, {**d["cases"][0], "tags": ["healthy-read", "unknown-tag"]}
            ),
            "unsupported tag",
        ),
    ):
        mutated = copy.deepcopy(RAW_FIXTURE)
        mutator(mutated)
        with pytest.raises(integration.IntegrationError) as exc_info:
            integration.validate_fixture(mutated)
        assert expected_msg in str(exc_info.value)
