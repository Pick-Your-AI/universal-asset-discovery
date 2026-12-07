"""Offline contract tests for UAD-E09-WP08-T01-ST01 (#677).

Replays every planned synthetic case in
``tests/fixtures/uad/fleet-osquery/process-discovery.json`` against
``collectors/osquery/process-discovery/e09_wp08_process_discovery.py`` and
verifies all positive, negative/refusal, and boundary invariants:

- Deliverable layout, globally unique basename, zero unwanted ``__init__.py``
  files, stdlib-only offline imports, runtime socket/open/subprocess guards,
  zero secret patterns, and deterministic SHA-256 fixture digest matching the
  planning specification
- Complete replay of all 23 documented ST01/T01 cases
  (``approved-recorded-osquery-aggregates`` through ``malformed-path-in-name``)
  verifying exact disposition, observation_count, allowed output columns,
  dropped column names, and minimized aggregate rows
- Strict column minimization and secret-argument stripping: only
  ``process_name``, ``known_product_id``, ``identity_status``, and
  ``process_count`` exit provider; secret values never leak into rows, details,
  or ``schemas/observations/v1.json`` envelopes
- Unknown process identity never guessed (``known_product_id: None``,
  ``identity_status: "unknown"``)
- Fail-closed three-gate admission order: Phase 1 passive inventory gate,
  tenant isolation and separate ``process_discovery`` opt-in grant with
  half-open temporal bounds, and version / edition / OS / permission /
  GET-only Fleet REST / SQL allowlist gates
- ``user_data`` three-collections boundary enforcement and fail-closed fixture
  validation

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
import socket
import sys
import tempfile
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"
assert (ROOT / "collectors" / "osquery").is_dir(), "collectors/osquery marker missing"

FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "fleet-osquery" / "process-discovery.json"
)
COLLECTOR_DIR = ROOT / "collectors" / "osquery" / "process-discovery"
MODULE_PATH = COLLECTOR_DIR / "e09_wp08_process_discovery.py"
PARENT_TEST_PATH = COLLECTOR_DIR / "test_e09_wp08_process_discovery.py"
NOTICE_PATH = COLLECTOR_DIR / "NOTICE.md"
DOC_PATH = ROOT / "docs" / "planning" / "fleet-osquery" / "process-discovery.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E09-WP08-T01-ST01.md"
PARENT_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E09-WP08-T01.md"
OBSERVATION_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

EXPECTED_FIXTURE_SHA256 = (
    "904338748353d5f4f73bba09a7d830429629924e192906bfa040ec4bc4e3bce7"
)

EXPECTED_CASE_IDS = (
    "approved-recorded-osquery-aggregates",
    "approved-mock-rest-aggregates",
    "unknown-process-not-guessed",
    "secret-arguments-stripped-rest",
    "secret-arguments-stripped-osquery",
    "empty-process-result",
    "phase1-gate-not-satisfied",
    "unapproved-tenant",
    "cross-tenant-grant-isolated",
    "unapproved-collection-category",
    "inventory-grant-insufficient",
    "withdrawn-opt-in-boundary",
    "disallowed-cmdline-query",
    "disallowed-owner-path-query",
    "disallowed-env-table",
    "disallowed-wildcard-query",
    "prohibited-fleet-write-endpoint",
    "fleet-edition-gated-free",
    "unsupported-mobile-os",
    "unverified-os-freebsd",
    "unprivileged-scope-exceeded",
    "runtime-permission-denied",
    "malformed-path-in-name",
)

FORBIDDEN_OFFLINE_IMPORTS = frozenset(
    {"socket", "http", "requests", "httpx", "subprocess", "ftplib", "ssl", "urllib"}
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


pd = _load_module("e09_wp08_st01_process_discovery", MODULE_PATH)

FIXTURE_BYTES: bytes = FIXTURE_PATH.read_bytes()
RAW_FIXTURE: dict[str, Any] = json.loads(FIXTURE_BYTES.decode("utf-8"))
VALIDATED_FIXTURE: dict[str, Any] = pd.load_fixture(FIXTURE_PATH)
CASES: list[dict[str, Any]] = VALIDATED_FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["id"]: case for case in CASES}
OBSERVATION_SCHEMA: dict[str, Any] = json.loads(
    OBSERVATION_SCHEMA_PATH.read_text(encoding="utf-8")
)


def _markdown_block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _assert_result_matches_expected(case: dict[str, Any], result: Any) -> None:
    expected = case["expected"]
    case_id = case["id"]
    assert result.case_id == case_id
    assert result.disposition == expected["disposition"], (case_id, result.detail)
    assert result.observation_count == expected["observation_count"], case_id
    assert list(result.columns) == expected["columns"], case_id
    assert list(result.dropped_columns) == expected["dropped_columns"], case_id
    assert [dict(row) for row in result.rows] == expected["rows"], case_id
    assert len(result.rows) == result.observation_count, case_id

    for row in result.rows:
        assert tuple(row.keys()) == pd.ALLOWED_OUTPUT_COLUMNS, case_id
        assert isinstance(row["process_count"], int) and not isinstance(
            row["process_count"], bool
        )
        assert row["process_count"] >= 1, case_id
        assert row["identity_status"] in {"known_product", "unknown"}, case_id


def test_deliverable_layout_unique_basename_and_no_unwanted_init_py() -> None:
    """Verify required deliverables exist, basename is unique, and no __init__.py was added."""
    for path in (
        FIXTURE_PATH,
        MODULE_PATH,
        PARENT_TEST_PATH,
        NOTICE_PATH,
        DOC_PATH,
        PROMPT_PATH,
        PARENT_PROMPT_PATH,
        OBSERVATION_SCHEMA_PATH,
        THREE_COLLECTIONS_PATH,
    ):
        assert path.exists(), f"missing deliverable/contract path: {path}"

    this_file = Path(__file__).resolve()
    matches = [p for p in ROOT.rglob(this_file.name) if ".git" not in p.parts]
    assert matches == [this_file], f"duplicate basename detected: {matches}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "collectors" / "osquery" / "process-discovery",
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), f"unexpected __init__.py in {directory}"


def test_stdlib_only_offline_imports_and_no_secrets() -> None:
    """Ensure collector module uses stdlib-only offline imports and zero real secrets."""
    tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"), filename=str(MODULE_PATH))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])

    assert imported <= sys.stdlib_module_names, f"non-stdlib imports: {imported - sys.stdlib_module_names}"
    assert imported.isdisjoint(FORBIDDEN_OFFLINE_IMPORTS), (
        f"forbidden network/subprocess imports: {imported & FORBIDDEN_OFFLINE_IMPORTS}"
    )

    for artifact in (FIXTURE_PATH, MODULE_PATH, DOC_PATH, NOTICE_PATH, Path(__file__)):
        text = artifact.read_text(encoding="utf-8")
        for pattern in FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(text), f"secret-like pattern {pattern.pattern} in {artifact}"

    assert VALIDATED_FIXTURE["synthetic"] is True
    assert "example" in VALIDATED_FIXTURE["description"].lower()
    assert "placeholder" in VALIDATED_FIXTURE["description"].lower()


def test_fixture_digest_metadata_and_doc_sync() -> None:
    """Verify fixture metadata, SHA-256 digest, case inventory, and doc synchronization."""
    digest = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    assert digest == EXPECTED_FIXTURE_SHA256
    assert pd.fixture_digest(FIXTURE_PATH) == EXPECTED_FIXTURE_SHA256

    assert VALIDATED_FIXTURE["schema_version"] == pd.SCHEMA_VERSION == "1.0.0"
    assert VALIDATED_FIXTURE["pins"] == {"osquery": "5.14.1", "fleet": "fleet-v4.62.0"}
    assert VALIDATED_FIXTURE["license"] == {
        "expression": "Apache-2.0 OR GPL-2.0-only",
        "selected_route": None,
        "vendored_upstream_source": False,
    }
    assert VALIDATED_FIXTURE["capabilities"] == pd.capabilities()
    assert VALIDATED_FIXTURE["known_products"] == pd.KNOWN_PROCESS_PRODUCTS

    case_ids = tuple(case["id"] for case in CASES)
    assert case_ids == EXPECTED_CASE_IDS
    assert len(set(case_ids)) == len(EXPECTED_CASE_IDS)

    tags = {tag for case in CASES for tag in case["tags"]}
    assert pd.REQUIRED_TAGS <= tags

    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    parent_prompt_text = PARENT_PROMPT_PATH.read_text(encoding="utf-8")
    assert "tests/fixtures/uad/fleet-osquery/process-discovery.json" in prompt_text
    assert "tests/fixtures/uad/fleet-osquery/process-discovery.json" in parent_prompt_text

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    assert _markdown_block(doc_text, "CAPABILITY TABLE") == pd.render_capability_table()
    assert _markdown_block(doc_text, "CASE TABLE") == pd.render_case_table(VALIDATED_FIXTURE)
    assert _markdown_block(doc_text, "FIXTURE DIGEST") == f"sha256: {EXPECTED_FIXTURE_SHA256}"


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_planned_fixture_case_replay(case_id: str) -> None:
    """Replay every planned fixture case individually and verify exact outcome and immutability."""
    case = CASES_BY_ID[case_id]
    snapshot = copy.deepcopy(case)
    approved_tenants = tuple(VALIDATED_FIXTURE["approved_tenants"])
    opt_in_grants = tuple(VALIDATED_FIXTURE["opt_in_grants"])

    result = pd.collect(
        case,
        approved_tenants=approved_tenants,
        opt_in_grants=opt_in_grants,
    )
    _assert_result_matches_expected(case, result)
    assert case == snapshot, f"{case_id}: input case mutated during collect"

    # Re-running the same case must be strictly deterministic.
    replay_result = pd.collect(
        case,
        approved_tenants=approved_tenants,
        opt_in_grants=opt_in_grants,
    )
    assert replay_result == result


def test_full_replay_retains_case_ids_digest_and_no_runtime_io() -> None:
    """Replay the full fixture with open/socket/subprocess blocked and retain summary."""
    with unittest.mock.patch("builtins.open", side_effect=AssertionError("unexpected open")):
        with unittest.mock.patch.object(
            socket, "socket", side_effect=AssertionError("unexpected socket")
        ):
            with unittest.mock.patch.object(
                socket, "create_connection", side_effect=AssertionError("unexpected connect")
            ):
                with unittest.mock.patch(
                    "subprocess.run", side_effect=AssertionError("unexpected subprocess")
                ):
                    results = pd.replay(VALIDATED_FIXTURE)

    assert len(results) == len(EXPECTED_CASE_IDS)
    assert tuple(res.case_id for res in results) == EXPECTED_CASE_IDS
    for res in results:
        _assert_result_matches_expected(CASES_BY_ID[res.case_id], res)


def test_secret_arguments_stripped_and_never_exit_provider() -> None:
    """Verify secret args/env/owner/path/pid/uid are stripped; only allowed columns/counts exit."""
    approved = tuple(VALIDATED_FIXTURE["approved_tenants"])
    grants = tuple(VALIDATED_FIXTURE["opt_in_grants"])

    forbidden_secret_values = (
        "https://example.invalid",
        "example-secret-key-not-real",
        "fake-example-token-0000",
        "example-alice",
        "/Users/example/bin/boinc",
        "placeholder-pwd-123",
        "example-www",
        "/usr/sbin/nginx",
        "fake-example-secret-value",
        "placeholder-token-123",
        "example-operator",
        "/usr/bin/dockerd",
        "1234",
        "501",
    )

    for case_id in ("secret-arguments-stripped-rest", "secret-arguments-stripped-osquery"):
        case = CASES_BY_ID[case_id]
        result = pd.collect(case, approved_tenants=approved, opt_in_grants=grants)
        assert result.disposition == "accepted_partial"
        assert result.columns == pd.ALLOWED_OUTPUT_COLUMNS
        assert result.observation_count >= 1
        for col in result.dropped_columns:
            assert col not in pd.ALLOWED_RAW_COLUMNS

        serialized_rows = json.dumps([dict(r) for r in result.rows])
        for secret_val in forbidden_secret_values:
            assert secret_val not in serialized_rows
            assert secret_val not in (result.detail or "")

        for idx in range(result.observation_count):
            obs = pd.build_observation(
                result,
                idx,
                source_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                device_id=case["request"]["device_id"],
                observation_id=f"bbbbbbbb-bbbb-4bbb-8bbb-00000000000{idx}",
                observed_at="2026-06-15T12:00:00Z",
                ingested_at="2026-06-15T12:00:01Z",
                collector_version="process-discovery-1",
            )
            assert set(OBSERVATION_SCHEMA["required"]) <= set(obs)
            assert obs["raw_value"]["collection_target"] == "user_data"
            assert obs["normalized_value"]["collection_target"] == "user_data"
            assert obs["catalog_id"] is None
            assert obs["match_confidence"] is None
            assert obs["quality"]["state"] == "partial"
            assert obs["quality"]["reasons"]
            assert tuple(obs["raw_value"]["row"].keys()) == pd.ALLOWED_OUTPUT_COLUMNS
            assert tuple(obs["normalized_value"]["fields"].keys()) == pd.ALLOWED_OUTPUT_COLUMNS
            serialized_obs = json.dumps(obs)
            for secret_val in forbidden_secret_values:
                assert secret_val not in serialized_obs


def test_unknown_process_identity_never_guessed_and_user_data_envelopes() -> None:
    """Verify exact product lookup only, null known_product_id for unknown, and v1 envelope bounds."""
    approved = tuple(VALIDATED_FIXTURE["approved_tenants"])
    grants = tuple(VALIDATED_FIXTURE["opt_in_grants"])

    unknown_case = CASES_BY_ID["unknown-process-not-guessed"]
    unknown_res = pd.collect(unknown_case, approved_tenants=approved, opt_in_grants=grants)
    assert unknown_res.disposition == "accepted"
    by_name = {row["process_name"]: row for row in unknown_res.rows}
    assert by_name["boinc"] == {
        "process_name": "boinc",
        "known_product_id": "boinc-client",
        "identity_status": "known_product",
        "process_count": 1,
    }
    for unknown_proc in ("boinc-fork-example", "example-custom-daemon"):
        assert by_name[unknown_proc]["known_product_id"] is None
        assert by_name[unknown_proc]["identity_status"] == "unknown"
        assert by_name[unknown_proc]["process_count"] == 1

    # Accepted rows produce valid user_data observations; refused/empty raise ProcessDiscoveryError.
    accepted_res = pd.collect(
        CASES_BY_ID["approved-recorded-osquery-aggregates"],
        approved_tenants=approved,
        opt_in_grants=grants,
    )
    obs = pd.build_observation(
        accepted_res,
        0,
        source_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        device_id="11111111-1111-4111-8111-111111111111",
        observation_id="cccccccc-cccc-4ccc-8ccc-cccccccccccc",
        observed_at="2026-06-15T12:00:00Z",
        ingested_at="2026-06-15T12:00:01Z",
        collector_version="process-discovery-1",
    )
    assert set(OBSERVATION_SCHEMA["required"]) <= set(obs)
    assert obs["quality"] == {"state": "observed", "reasons": []}
    assert UUID_RE.fullmatch(obs["source_id"])
    assert UUID_RE.fullmatch(obs["device_id"])
    assert UUID_RE.fullmatch(obs["observation_id"])

    for refused_id in (
        "empty-process-result",
        "phase1-gate-not-satisfied",
        "unapproved-tenant",
        "unapproved-collection-category",
        "disallowed-cmdline-query",
        "prohibited-fleet-write-endpoint",
    ):
        res = pd.collect(CASES_BY_ID[refused_id], approved_tenants=approved, opt_in_grants=grants)
        assert res.observation_count == 0
        with pytest.raises(pd.ProcessDiscoveryError, match="zero observations"):
            pd.build_observation(
                res,
                0,
                source_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                device_id="11111111-1111-4111-8111-111111111111",
                observation_id="dddddddd-dddd-4ddd-8ddd-dddddddddddd",
                observed_at="2026-06-15T12:00:00Z",
                ingested_at="2026-06-15T12:00:01Z",
                collector_version="process-discovery-1",
            )


def test_gate_precedence_opt_in_boundaries_and_tenant_isolation() -> None:
    """Verify Phase 1 precedence, cross-tenant isolation, purpose isolation, and temporal bounds."""
    approved = tuple(VALIDATED_FIXTURE["approved_tenants"])
    grants = tuple(VALIDATED_FIXTURE["opt_in_grants"])
    base_case = copy.deepcopy(CASES_BY_ID["approved-recorded-osquery-aggregates"])

    # Phase 1 gate fails before tenant/category/query checks.
    phase1_and_bad_tenant = copy.deepcopy(base_case)
    phase1_and_bad_tenant["request"]["phase1_passed"] = False
    phase1_and_bad_tenant["request"]["tenant_id"] = "tenant-unapproved-example"
    phase1_and_bad_tenant["request"]["collection_category"] = "process_environment"
    assert (
        pd.collect(phase1_and_bad_tenant, approved_tenants=approved, opt_in_grants=grants).disposition
        == "phase1_gate_required"
    )

    # Tenant-wide grant (device_id=None) works for matching tenant only.
    tenant_wide_grant = [
        {
            "grant_id": "grant-tenant-wide-example",
            "tenant_id": "tenant-second-example",
            "purpose": "process_discovery",
            "category": "process_discovery",
            "status": "active",
            "effective_at": "2026-01-01T00:00:00Z",
            "withdrawn_at": None,
            "expires_at": "2026-07-01T00:00:00Z",
            "device_id": None,
        }
    ]
    second_tenant_case = copy.deepcopy(base_case)
    second_tenant_case["request"]["tenant_id"] = "tenant-second-example"
    assert (
        pd.collect(second_tenant_case, approved_tenants=approved, opt_in_grants=tenant_wide_grant).disposition
        == "accepted"
    )

    # Just before expiry is accepted; exactly at expiry is rejected.
    before_expiry = copy.deepcopy(second_tenant_case)
    before_expiry["request"]["evaluated_at"] = "2026-06-30T23:59:59Z"
    assert (
        pd.collect(before_expiry, approved_tenants=approved, opt_in_grants=tenant_wide_grant).disposition
        == "accepted"
    )
    at_expiry = copy.deepcopy(second_tenant_case)
    at_expiry["request"]["evaluated_at"] = "2026-07-01T00:00:00Z"
    assert (
        pd.collect(at_expiry, approved_tenants=approved, opt_in_grants=tenant_wide_grant).disposition
        == "rejected_opt_in_required"
    )

    # Inactive grant status is rejected.
    revoked_status_grant = copy.deepcopy(tenant_wide_grant)
    revoked_status_grant[0]["status"] = "revoked"
    assert (
        pd.collect(second_tenant_case, approved_tenants=approved, opt_in_grants=revoked_status_grant).disposition
        == "rejected_opt_in_required"
    )

    # Device-specific grant does not authorize a different device UUID.
    other_device_case = copy.deepcopy(base_case)
    other_device_case["request"]["device_id"] = "99999999-9999-4999-8999-999999999999"
    assert (
        pd.collect(other_device_case, approved_tenants=approved, opt_in_grants=grants).disposition
        == "rejected_opt_in_required"
    )


def test_sql_rest_os_version_and_runtime_refusal_edges() -> None:
    """Verify fail-closed SQL, Fleet REST, OS, version, runtime error, and malformed payload edges."""
    approved = tuple(VALIDATED_FIXTURE["approved_tenants"])
    grants = tuple(VALIDATED_FIXTURE["opt_in_grants"])
    base_osquery = copy.deepcopy(CASES_BY_ID["approved-recorded-osquery-aggregates"])
    base_rest = copy.deepcopy(CASES_BY_ID["approved-mock-rest-aggregates"])

    for bad_sql, expected_disp in (
        ("SELECT name FROM processes LIMIT 0;", "rejected_query_shape"),
        ("SELECT name FROM processes LIMIT 1001;", "rejected_query_shape"),
        ("SELECT name, name FROM processes;", "rejected_query_shape"),
        ("SELECT name FROM processes UNION SELECT name FROM processes;", "rejected_query_shape"),
        ("SELECT name FROM processes /* comment */", "rejected_query_shape"),
        ("SELECT name, args FROM processes;", "rejected_restricted_column"),
        ("SELECT name, cwd FROM processes;", "rejected_restricted_column"),
        ("SELECT name, euid FROM processes;", "rejected_restricted_column"),
        ("SELECT name, secret FROM processes;", "rejected_restricted_column"),
        ("SELECT name, token FROM processes;", "rejected_restricted_column"),
    ):
        assert pd.evaluate_sql_query(bad_sql).disposition == expected_disp, bad_sql

    for method in ("POST", "PUT", "PATCH", "DELETE"):
        assert (
            pd.evaluate_rest_request(f"{method} /api/v1/fleet/hosts/1/processes", "premium").disposition
            == "prohibited_write"
        )
    assert (
        pd.evaluate_rest_request("GET /api/v1/fleet/hosts?team_id=7", "free").disposition
        == "rejected_edition_gated"
    )
    assert (
        pd.evaluate_rest_request("GET /api/v1/fleet/hosts?team_id=7", "premium").disposition
        == "accepted"
    )

    for mobile_os in ("android", "ios", "ipados"):
        case = copy.deepcopy(base_osquery)
        case["request"]["os"] = mobile_os
        assert (
            pd.collect(case, approved_tenants=approved, opt_in_grants=grants).disposition
            == "unsupported_for_os"
        )

    null_os_case = copy.deepcopy(base_osquery)
    null_os_case["request"]["os"] = None
    assert (
        pd.collect(null_os_case, approved_tenants=approved, opt_in_grants=grants).disposition
        == "not-yet-verified"
    )

    privileged_case = copy.deepcopy(base_osquery)
    privileged_case["request"]["permission_scope"] = "privileged"
    assert (
        pd.collect(privileged_case, approved_tenants=approved, opt_in_grants=grants).disposition
        == "os_permission_limited"
    )

    # Runtime error classification on recorded osquery and mock REST payloads.
    for recorded, expected_disp in (
        ({"status": 1, "message": "no such table: processes"}, "unsupported_for_os"),
        ({"status": 1, "message": "query deadline exceeded timeout"}, "retryable_runtime_error"),
        ({"http_status": 403, "message": "forbidden"}, "os_permission_limited"),
        ({"http_status": 500, "error": "internal error"}, "rejected_unexpected_result"),
    ):
        case = copy.deepcopy(base_osquery)
        case["recorded"] = recorded
        res = pd.collect(case, approved_tenants=approved, opt_in_grants=grants)
        assert res.disposition == expected_disp
        assert res.observation_count == 0

    # Malformed process names and counts fail closed.
    for bad_rows in (
        [{"name": "boinc --attach_project example"}],
        [{"name": "C:\\Program Files\\boinc.exe"}],
        [{"name": ""}],
        [{"name": "boinc", "process_count": 0}],
        [{"name": "boinc", "process_count": True}],
        ["not-an-object"],
    ):
        case = copy.deepcopy(base_osquery)
        case["recorded"] = {"status": 0, "rows": bad_rows}
        res = pd.collect(case, approved_tenants=approved, opt_in_grants=grants)
        assert res.disposition == "rejected_unexpected_result"
        assert res.observation_count == 0

    # Mock REST aggregates identical process_name entries and caps at MAX_ROWS.
    agg_case = copy.deepcopy(base_rest)
    agg_case["recorded"] = {
        "processes": [
            {"process_name": "boinc", "process_count": 2},
            {"process_name": "boinc", "process_count": 3},
            {"process_name": "example-custom", "process_count": 1},
        ]
    }
    agg_res = pd.collect(agg_case, approved_tenants=approved, opt_in_grants=grants)
    assert agg_res.disposition == "accepted"
    assert list(agg_res.rows) == [
        {
            "process_name": "boinc",
            "known_product_id": "boinc-client",
            "identity_status": "known_product",
            "process_count": 5,
        },
        {
            "process_name": "example-custom",
            "known_product_id": None,
            "identity_status": "unknown",
            "process_count": 1,
        },
    ]


def test_fixture_validation_rejects_malformed_envelopes() -> None:
    """Verify validate_fixture and load_fixture fail closed on contract drift."""
    with pytest.raises(pd.ProcessDiscoveryError):
        pd.validate_fixture({**RAW_FIXTURE, "synthetic": False})

    extra_top = {**RAW_FIXTURE, "unexpected_field": True}
    with pytest.raises(pd.ProcessDiscoveryError, match="unknown fields"):
        pd.validate_fixture(extra_top)

    bad_known = copy.deepcopy(RAW_FIXTURE)
    bad_known["known_products"]["fake-guess"] = "guessed-product"
    with pytest.raises(pd.ProcessDiscoveryError, match="KNOWN_PROCESS_PRODUCTS"):
        pd.validate_fixture(bad_known)

    bad_grant = copy.deepcopy(RAW_FIXTURE)
    bad_grant["opt_in_grants"][0]["device_id"] = "NOT-A-UUID"
    with pytest.raises(pd.ProcessDiscoveryError, match="UUID"):
        pd.validate_fixture(bad_grant)

    with tempfile.TemporaryDirectory() as tmpdir:
        missing = Path(tmpdir) / "missing.json"
        with pytest.raises(pd.ProcessDiscoveryError, match="cannot read fixture"):
            pd.load_fixture(missing)
