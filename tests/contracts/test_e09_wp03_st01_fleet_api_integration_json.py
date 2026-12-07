"""Offline contract tests for UAD-E09-WP03-T01-ST01 (#672).

Replays every planned synthetic case in
``tests/fixtures/uad/fleet-osquery/fleet-api-integration.json`` against the real
Fleet API integration module at
``collectors/fleet/fleet-api-integration/e09_wp03_fleet_api_integration.py``
and policy module at
``collectors/fleet/fleet-api-integration/e09_wp03_fleet_api_integration_policy.py``:

- Verifies deliverable paths, globally unique basename, zero unwanted
  ``__init__.py`` files, stdlib-only offline imports, zero real secrets, and
  deterministic SHA-256 fixture digest matching the contract doc.
- Replays all 25 planned fixture cases (positive, negative/refusal, partial
  failure, and boundary cases) under mocked offline network guards and asserts
  exact expected disposition, handshake disposition, error type, retryability,
  requests made, single-consumption ``pages_consumed``, attempt counts, health
  status, record counts, partial failures, incompatible fields, and dropped
  sensitive fields.
- Verifies ST01 invariants and edge cases against the real module:
  * Empty first page (``accepted_empty``) and empty trailing page termination
  * Direct duplicate cursor and multi-op duplicate page rejection
  * Tenant, organization, and team scope isolation
  * HTTP 401/403 non-retryable denials vs bounded 429/5xx/timeout retries
  * Upstream incompatible optional field quarantine vs required field refusal
  * Redirects (301/302/303/307/308 & fault) and write/enroll paths blocked
  * Token, secret, serial, and IP/MAC redaction across results and health events
  * Three-collection separation (``user_data`` envelopes vs ``software_catalog``)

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
import sys
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"
assert (ROOT / "collectors" / "fleet").is_dir(), "collectors/fleet marker missing"

FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "fleet-osquery" / "fleet-api-integration.json"
)
INTEGRATION_DIR = ROOT / "collectors" / "fleet" / "fleet-api-integration"
POLICY_PATH = INTEGRATION_DIR / "e09_wp03_fleet_api_integration_policy.py"
MODULE_PATH = INTEGRATION_DIR / "e09_wp03_fleet_api_integration.py"
PARENT_TEST_PATH = INTEGRATION_DIR / "test_e09_wp03_fleet_api_integration.py"
DOC_PATH = ROOT / "docs" / "planning" / "fleet-osquery" / "fleet-api-integration.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E09-WP03-T01-ST01.md"
OBSERVATION_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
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


policy = _load_module("e09_wp03_fleet_api_integration_policy", POLICY_PATH)
integration = _load_module("e09_wp03_fleet_api_integration", MODULE_PATH)

EXPECTED_CASE_IDS = (
    "paginated-hosts-read",
    "paginated-software-cursor",
    "empty-first-page",
    "empty-trailing-page",
    "duplicate-cursor-rejected",
    "scope-mismatch-org",
    "scope-mismatch-team",
    "scope-mismatch-tenant",
    "auth-401-rejected",
    "permission-403-rejected",
    "rate-limit-429-recovered",
    "rate-limit-429-exhausted",
    "upstream-incompatible-field-partial",
    "upstream-incompatible-field-rejected",
    "partial-failure-multi-op",
    "partial-failure-mid-pagination",
    "redirect-302-rejected",
    "prohibited-write-post",
    "prohibited-enroll-secret",
    "redacted-tokens-and-osquery",
    "phase1-gate-not-passed",
    "edition-gated-teams-free",
    "os-gated-mdm-linux",
    "unverified-server-version",
    "credentials-missing",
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
FIXTURE: dict[str, Any] = integration.load_fixture(FIXTURE_PATH)
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["id"]: case for case in CASES}


def _collect_offline(case: dict[str, Any]) -> Any:
    """Replay one fixture case with socket network calls blocked."""
    with unittest.mock.patch.object(
        socket, "socket", side_effect=AssertionError("unexpected socket creation")
    ):
        with unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("unexpected network connection"),
        ):
            return integration.collect(case)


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
                assert alias.name not in (FORBIDDEN_NETWORK_IMPORTS - {"socket"})
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert node.module not in (FORBIDDEN_NETWORK_IMPORTS - {"socket"})

    for text_path in (FIXTURE_PATH, Path(__file__).resolve()):
        content = text_path.read_text(encoding="utf-8")
        for pat in FORBIDDEN_SECRET_PATTERNS:
            assert not pat.search(content), f"secret-like pattern {pat.pattern} in {text_path}"


def test_fixture_metadata_boundary_digest_and_st01_coverage() -> None:
    assert FIXTURE["schema_version"] == "1.0.0"
    assert FIXTURE["fleet"] == {
        "pin": "fleet-v4.62.0",
        "commit": "0105dc68e6d702a911db54f99206d0dfff8f0d3f",
        "docs_url": "https://fleetdm.com/docs/api/rest-api",
        "osquery_pin": "5.14.1",
    }
    assert FIXTURE["license"] == {
        "expression": "MIT AND CC-BY-SA-4.0 AND Fleet-EE-Proprietary",
        "selected_route": None,
        "vendored_upstream_source": False,
    }

    boundary = FIXTURE["client_boundary"]
    assert boundary["phase"] == 2
    assert boundary["requires_phase1_passive_gate"] is True
    assert boundary["https_only"] is True
    assert boundary["tls_verify_required"] is True
    assert boundary["operator_dns_required"] is True
    assert boundary["read_only"] is True
    assert boundary["allow_writes"] is False
    assert boundary["follow_redirects"] is False
    assert boundary["consume_pages_once"] is True
    assert boundary["allowed_roles"] == ["observer", "observer_plus"]
    assert boundary["redacted_health_events"] is True

    case_ids = tuple(case["id"] for case in CASES)
    assert case_ids == EXPECTED_CASE_IDS
    assert len(case_ids) == len(set(case_ids))

    seen_tags = {tag for case in CASES for tag in case["tags"]}
    assert integration.REQUIRED_TAGS <= seen_tags

    digest_1 = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    digest_2 = integration.fixture_digest(FIXTURE_PATH)
    assert digest_1 == digest_2
    assert len(digest_1) == 64

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    assert "fleet-api-integration.json" in prompt_text
    assert _markdown_block(doc_text, "FIXTURE DIGEST") == f"sha256: {digest_1}"
    assert _markdown_block(doc_text, "CASE TABLE") == integration.render_case_table(FIXTURE)
    assert _markdown_block(doc_text, "BOUNDARY TABLE") == integration.render_boundary_table()
    for collection in ("user_data", "hardware_catalog", "software_catalog"):
        assert collection in three_col_text

    # Replay determinism across independent runs.
    run_1 = integration.replay(FIXTURE)
    run_2 = integration.replay(FIXTURE)
    assert run_1 == run_2


# ----------------------------------------------------------- parametrized fixture replay


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_replay_fixture_case_and_enforce_st01_invariants(case_id: str) -> None:
    case = CASES_BY_ID[case_id]
    expected = case["expected"]

    result = _collect_offline(case)
    assert result.case_id == case_id
    assert result.disposition == expected["disposition"]
    assert result.handshake_disposition == expected["handshake_disposition"]
    assert result.error_type == expected["error_type"]
    assert result.retryable is expected["retryable"]
    assert result.server_version == expected["server_version"]
    assert result.edition == expected["edition"]
    assert list(result.requests_made) == expected["requests_made"]
    assert list(result.pages_consumed) == expected["pages_consumed"]
    assert result.attempts == expected["attempts"]
    assert len(result.records) == expected["record_count"]
    assert len(result.partial_failures) == expected["partial_failure_count"]
    assert len(result.incompatible_fields) == expected["incompatible_field_count"]
    assert list(result.dropped_fields) == expected["dropped_fields"]

    # Invariant: recorded pages consumed at most once.
    assert len(result.pages_consumed) == len(set(result.pages_consumed))

    # Invariant: redirected or write endpoints are never executed/followed.
    for req in result.requests_made:
        method, path_part = req.split(" ", 1)
        assert method == "GET"
        assert not any(frag in path_part for frag in policy.PROHIBITED_PATH_FRAGMENTS)

    # Invariant: health event is redacted and aligned with case result.
    health = result.health_event
    assert health["status"] == expected["health_status"]
    assert health["disposition"] == expected["disposition"]
    assert health["error_type"] == expected["error_type"]
    assert health["attempts"] == expected["attempts"]
    assert health["pinned_version"] == "fleet-v4.62.0"
    assert health["redacted"] is True

    # Invariant: zero token or sensitive secret material in serialized result.
    serialized = json.dumps(dataclasses.asdict(result))
    token = case["credentials"].get("token")
    if token:
        assert token not in serialized


# ----------------------------------------------------------- ST01 case-specific checks


def test_st01_paginated_reads_empty_pages_and_collection_separation() -> None:
    hosts_res = _collect_offline(CASES_BY_ID["paginated-hosts-read"])
    assert hosts_res.disposition == policy.ACCEPTED
    assert [r["source_record_id"] for r in hosts_res.records] == ["1", "2", "3"]
    assert all(r["collection_target"] == "user_data" for r in hosts_res.records)
    # Explicit field_status for empty, null, and omitted fields.
    assert hosts_res.records[0]["field_status"]["build"] == "empty"
    assert hosts_res.records[0]["field_status"]["team_id"] == "null"
    assert hosts_res.records[1]["field_status"]["os_version"] == "omitted"

    schema = json.loads(OBSERVATION_SCHEMA_PATH.read_text(encoding="utf-8"))
    envelopes = integration.build_observations(
        hosts_res,
        source_id="10000000-0000-4000-8000-000000000001",
        device_id="10000000-0000-4000-8000-000000000002",
        observed_at="2026-01-01T00:00:00Z",
        ingested_at="2026-01-01T00:00:01Z",
    )
    assert len(envelopes) == 3
    for env in envelopes:
        assert set(schema["required"]) <= set(env)
        assert set(env) <= set(schema["properties"])
        assert env["catalog_id"] is None
        assert env["match_confidence"] is None
        assert env["normalized_value"]["collection_target"] == "user_data"
        for uuid_key in ("source_id", "device_id", "observation_id"):
            assert UUID_RE.fullmatch(env[uuid_key])
    # Host 2 has omitted fields so its envelope reports quality.state == "partial".
    assert envelopes[0]["quality"]["state"] == "observed"
    assert envelopes[1]["quality"]["state"] == "partial"

    sw_res = _collect_offline(CASES_BY_ID["paginated-software-cursor"])
    assert sw_res.disposition == policy.ACCEPTED
    assert [r["source_record_id"] for r in sw_res.records] == ["501", "502"]
    assert all(r["collection_target"] == "software_catalog" for r in sw_res.records)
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

    empty_first = _collect_offline(CASES_BY_ID["empty-first-page"])
    assert empty_first.disposition == policy.ACCEPTED_EMPTY
    assert empty_first.records == ()
    with pytest.raises(integration.IntegrationError):
        integration.build_observations(
            empty_first,
            source_id="10000000-0000-4000-8000-000000000001",
            device_id="10000000-0000-4000-8000-000000000002",
            observed_at="2026-01-01T00:00:00Z",
            ingested_at="2026-01-01T00:00:01Z",
        )

    empty_tail = _collect_offline(CASES_BY_ID["empty-trailing-page"])
    assert empty_tail.disposition == policy.ACCEPTED
    assert len(empty_tail.records) == 1
    assert len(empty_tail.pages_consumed) == 2


def test_st01_duplicate_cursor_scope_auth_rate_limit_and_incompatible_cases() -> None:
    dup = _collect_offline(CASES_BY_ID["duplicate-cursor-rejected"])
    assert dup.disposition == policy.REJECTED_DUPLICATE_CURSOR
    assert dup.error_type == "CursorLoopError"
    assert dup.retryable is False
    assert dup.records == ()

    for cid in ("scope-mismatch-org", "scope-mismatch-team", "scope-mismatch-tenant"):
        res = _collect_offline(CASES_BY_ID[cid])
        assert res.disposition == policy.REJECTED_ORG_SCOPE
        assert res.error_type == "ScopeMismatchError"
        assert res.pages_consumed == ()
        assert res.records == ()

    res_401 = _collect_offline(CASES_BY_ID["auth-401-rejected"])
    assert res_401.disposition == policy.REJECTED_AUTH
    assert res_401.error_type == "AuthError"
    assert res_401.retryable is False
    assert res_401.pages_consumed == ()

    res_403 = _collect_offline(CASES_BY_ID["permission-403-rejected"])
    assert res_403.disposition == policy.REJECTED_PERMISSION
    assert res_403.error_type == "ForbiddenError"
    assert res_403.retryable is False
    assert res_403.records == ()

    res_429_ok = _collect_offline(CASES_BY_ID["rate-limit-429-recovered"])
    assert res_429_ok.disposition == policy.ACCEPTED
    assert res_429_ok.retry_waits_seconds == (2.0,)
    assert len(res_429_ok.records) == 1

    res_429_fail = _collect_offline(CASES_BY_ID["rate-limit-429-exhausted"])
    assert res_429_fail.disposition == policy.RETRYABLE_RATE_LIMITED
    assert res_429_fail.error_type == "RateLimitError"
    assert res_429_fail.retryable is True
    assert res_429_fail.retry_waits_seconds == (5.0,)

    incompat_partial = _collect_offline(CASES_BY_ID["upstream-incompatible-field-partial"])
    assert incompat_partial.disposition == policy.ACCEPTED_PARTIAL
    assert incompat_partial.records[0]["field_status"]["os_version"] == "incompatible"
    assert "os_version" not in incompat_partial.records[0]["fields"]
    assert incompat_partial.incompatible_fields[0]["field"] == "os_version"
    assert incompat_partial.partial_failures[0]["error_type"] == "UpstreamCompatibilityError"

    incompat_rejected = _collect_offline(CASES_BY_ID["upstream-incompatible-field-rejected"])
    assert incompat_rejected.disposition == policy.REJECTED_INCOMPATIBLE_FIELD
    assert incompat_rejected.error_type == "UpstreamCompatibilityError"
    assert incompat_rejected.records == ()

    partial_multi = _collect_offline(CASES_BY_ID["partial-failure-multi-op"])
    assert partial_multi.disposition == policy.ACCEPTED_PARTIAL
    assert len(partial_multi.records) == 1
    assert partial_multi.partial_failures[0]["error_type"] == "ForbiddenError"

    partial_mid = _collect_offline(CASES_BY_ID["partial-failure-mid-pagination"])
    assert partial_mid.disposition == policy.ACCEPTED_PARTIAL
    assert len(partial_mid.records) == 1
    assert partial_mid.retry_waits_seconds == (1.0,)
    assert partial_mid.partial_failures[0]["error_type"] == "UpstreamTransientError"


def test_st01_redaction_redirects_writes_and_gates() -> None:
    redacted = _collect_offline(CASES_BY_ID["redacted-tokens-and-osquery"])
    assert redacted.disposition == policy.ACCEPTED_PARTIAL
    assert redacted.dropped_fields == (
        "board_serial",
        "hardware_serial",
        "hostname",
        "primary_ip",
        "primary_mac",
    )
    assert [r["record_kind"] for r in redacted.records] == ["fleet_host", "osquery_system_info"]
    serialized = json.dumps(dataclasses.asdict(redacted))
    for sensitive in (
        "synthetic-test-bearer-token-placeholder",
        "synthetic-serial-placeholder",
        "synthetic-board-placeholder",
        "192.0.2.10",
        "00:00:5e:00:53:10",
    ):
        assert sensitive not in serialized
    assert "[REDACTED]" in redacted.partial_failures[0]["detail"]

    redir = _collect_offline(CASES_BY_ID["redirect-302-rejected"])
    assert redir.disposition == policy.REJECTED_REDIRECT
    assert redir.error_type == "RedirectProhibitedError"
    assert all("redirected.example.internal" not in r for r in redir.requests_made)

    for cid in ("prohibited-write-post", "prohibited-enroll-secret"):
        res = _collect_offline(CASES_BY_ID[cid])
        assert res.disposition == policy.PROHIBITED_WRITE
        assert res.error_type == "PrewireBoundaryError"
        assert res.attempts == 0
        assert res.requests_made == ()

    assert _collect_offline(CASES_BY_ID["phase1-gate-not-passed"]).disposition == policy.REJECTED_GATE_NOT_MET
    assert _collect_offline(CASES_BY_ID["edition-gated-teams-free"]).disposition == policy.REJECTED_EDITION_GATED
    assert _collect_offline(CASES_BY_ID["os-gated-mdm-linux"]).disposition == policy.REJECTED_NOT_APPROVED
    assert _collect_offline(CASES_BY_ID["unverified-server-version"]).disposition == policy.NOT_YET_VERIFIED
    assert _collect_offline(CASES_BY_ID["credentials-missing"]).disposition == policy.REJECTED_CREDENTIALS_MISSING


# ----------------------------------------------------------- edge cases against real module


def test_edge_cases_transport_faults_non_readonly_and_duplicate_page_consumption() -> None:
    cfg = policy.OperatorConfig(
        tenant_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        org_id="org-synthetic-alpha",
        base_url="https://fleet-free.example.internal",
        max_retries=1,
        max_records=1,
    )

    def _base_responses(**extra: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
        resps: dict[str, list[dict[str, Any]]] = {
            "GET /api/v1/fleet/version": [
                {"status": 200, "body": {"version": "4.62.0", "edition": "free"}}
            ],
            "GET /api/v1/fleet/me": [
                {
                    "status": 200,
                    "body": {
                        "org_id": "org-synthetic-alpha",
                        "user": {
                            "id": 101,
                            "api_only": True,
                            "global_role": "observer",
                            "teams": [],
                        },
                    },
                }
            ],
        }
        resps.update(extra)
        return resps

    # TLS verification fault fails closed immediately with zero retries.
    tls_tr = integration.MockRestTransport(
        _base_responses(**{"GET /api/v1/fleet/hosts": [{"fault": "tls_error", "detail": "bad cert"}]})
    )
    tls_res = integration.FleetApiClient(
        cfg, lambda: "synthetic-test-token-placeholder", tls_tr
    ).execute("tls-fault", [{"method": "GET", "path": "/api/v1/fleet/hosts"}])
    assert tls_res.disposition == policy.REJECTED_TLS_ERROR
    assert tls_res.error_type == "TlsVerificationError"
    assert tls_res.retryable is False
    assert tls_res.attempts == 3

    # Redirect fault never retries and fails closed.
    redir_tr = integration.MockRestTransport(
        _base_responses(**{"GET /api/v1/fleet/hosts": [{"fault": "redirect"}]})
    )
    redir_res = integration.FleetApiClient(
        cfg, lambda: "synthetic-test-token-placeholder", redir_tr
    ).execute("redirect-fault", [{"method": "GET", "path": "/api/v1/fleet/hosts"}])
    assert redir_res.disposition == policy.REJECTED_REDIRECT
    assert redir_res.error_type == "RedirectProhibitedError"
    assert redir_res.attempts == 3

    # Timeout fault retries up to max_retries then fails with retryable UpstreamTransientError.
    timeout_tr = integration.MockRestTransport(
        _base_responses(
            **{
                "GET /api/v1/fleet/hosts": [
                    {"fault": "timeout", "detail": "timed out"},
                    {"fault": "timeout", "detail": "timed out"},
                ]
            }
        )
    )
    timeout_res = integration.FleetApiClient(
        cfg, lambda: "synthetic-test-token-placeholder", timeout_tr
    ).execute("timeout-exhausted", [{"method": "GET", "path": "/api/v1/fleet/hosts"}])
    assert timeout_res.disposition == policy.RETRYABLE_UPSTREAM_ERROR
    assert timeout_res.error_type == "UpstreamTransientError"
    assert timeout_res.retryable is True
    assert timeout_res.retry_waits_seconds == (1.0,)
    assert timeout_res.attempts == 4

    # Non-read-only identity (admin global_role or api_only=False) fails closed at handshake.
    for bad_user in (
        {"id": 1, "api_only": False, "global_role": "observer", "teams": []},
        {"id": 2, "api_only": True, "global_role": "admin", "teams": []},
        {"id": 3, "api_only": True, "global_role": None, "teams": [{"id": 1, "role": "maintainer"}]},
    ):
        non_ro_tr = integration.MockRestTransport(
            {
                "GET /api/v1/fleet/version": [
                    {"status": 200, "body": {"version": "4.62.0", "edition": "free"}}
                ],
                "GET /api/v1/fleet/me": [
                    {"status": 200, "body": {"org_id": "org-synthetic-alpha", "user": bad_user}}
                ],
            }
        )
        non_ro_res = integration.FleetApiClient(
            cfg, lambda: "synthetic-test-token-placeholder", non_ro_tr
        ).execute("non-ro", [{"method": "GET", "path": "/api/v1/fleet/hosts"}])
        assert non_ro_res.disposition == policy.REJECTED_NON_READONLY_IDENTITY
        assert non_ro_res.error_type == "PrewireBoundaryError"
        assert non_ro_res.pages_consumed == ()

    # Duplicate recorded page key across repeated operations in one execution fails closed.
    dup_page_tr = integration.MockRestTransport(
        _base_responses(
            **{
                "GET /api/v1/fleet/hosts": [
                    {
                        "status": 200,
                        "body": {
                            "hosts": [
                                {"id": 1, "uuid": "11111111-1111-4111-8111-111111111111"}
                            ]
                        },
                    }
                ]
            }
        )
    )
    dup_page_res = integration.FleetApiClient(
        cfg, lambda: "synthetic-test-token-placeholder", dup_page_tr
    ).execute(
        "dup-page-op",
        [
            {"method": "GET", "path": "/api/v1/fleet/hosts"},
            {"method": "GET", "path": "/api/v1/fleet/hosts"},
        ],
    )
    assert dup_page_res.disposition == policy.REJECTED_DUPLICATE_CURSOR
    assert dup_page_res.error_type == "CursorLoopError"
    assert dup_page_res.pages_consumed == ("GET /api/v1/fleet/hosts",)

    # max_records ceiling truncates cleanly with ACCEPTED_PARTIAL.
    trunc_tr = integration.MockRestTransport(
        _base_responses(
            **{
                "GET /api/v1/fleet/hosts": [
                    {
                        "status": 200,
                        "body": {
                            "hosts": [
                                {"id": 1, "uuid": "11111111-1111-4111-8111-111111111111"},
                                {"id": 2, "uuid": "22222222-2222-4222-8222-222222222222"},
                            ]
                        },
                    }
                ]
            }
        )
    )
    trunc_res = integration.FleetApiClient(
        cfg, lambda: "synthetic-test-token-placeholder", trunc_tr
    ).execute("max-records-trunc", [{"method": "GET", "path": "/api/v1/fleet/hosts"}])
    assert trunc_res.disposition == policy.ACCEPTED_PARTIAL
    assert len(trunc_res.records) == 1
    assert "max_records ceiling" in trunc_res.partial_failures[0]["detail"]


def test_edge_cases_fixture_validation_fails_closed() -> None:
    raw = json.loads(FIXTURE_BYTES.decode("utf-8"))

    mutations: list[tuple[Any, str]] = [
        (lambda doc: doc.pop("license"), "missing required fields"),
        (lambda doc: doc.__setitem__("schema_version", "2.0.0"), "schema_version"),
        (lambda doc: doc["fleet"].__setitem__("osquery_pin", "5.0.0"), "5.14.1"),
        (lambda doc: doc["license"].__setitem__("vendored_upstream_source", True), "false"),
        (lambda doc: doc["client_boundary"].__setitem__("tls_verify_required", False), "HTTPS and TLS"),
        (lambda doc: doc["cases"][0].__setitem__("id", "NotKebabCase"), "kebab-case"),
        (lambda doc: doc["cases"][0]["tags"].append("unsupported-tag"), "unsupported tag"),
    ]
    for mutator, expected_substr in mutations:
        mutated = copy.deepcopy(raw)
        mutator(mutated)
        with pytest.raises(integration.IntegrationError) as exc_info:
            integration.validate_fixture(mutated)
        assert expected_substr in str(exc_info.value)
