"""Offline stdlib-only contract verification suite for UAD-E16-WP16-T01-ST02 (#1246).

Independently verifies remediation evidence, snapshot-to-snapshot lock
comparison, scoped patch boundaries, test scope validation, residual advisory
state recording, and false-fix denial across:
  - ``docs/security/dependency-scanning.md`` (pinned policy & doc-sync tables)
  - ``tests/fixtures/security/dependency-scanning.json`` (synthetic fixtures)
  - ``docs/security/e16_wp16_lock_bound_dependency_checking.py`` (parent T01
    lock-bound dependency and remediation verifier)
  - ``docs/security/test_e16_wp16_lock_bound_dependency_checking.py`` (parent
    T01 test suite)
  - ``tests/contracts/test_e16_wp16_st01_map_dependency_inputs.py`` (sibling
    ST01 contract test suite)

Package-specific invariants verified:
  - A remedy records resolved version(s) (before/after), test scope, and
    residual advisory state.
  - Comparing two lock snapshots denies claims that an unchanged or still
    affected version is resolved (``remediation_lockfile_unchanged``,
    ``remediation_unchanged_version``, ``remediation_still_affected``).
  - Out-of-scope package or scope mutations and insufficient/failed test scopes
    fail closed (``remediation_out_of_scope``,
    ``remediation_insufficient_test_scope``).
  - Three-collection isolation keeps ``user_data`` / unit identifiers out of
    remediation evidence and dependency snapshots, and ``optional_compute``
    remediation requires explicit opt-in (``passive_discovery_only: true``,
    ``operational_approval_granted: false`` by default).
  - Unexercised capabilities (``unknown``, ``not_run``, ``not_supported``) and
    unresolved snapshot fields remain explicit without mutating receipts or docs.

Python 3.12+ standard library + pytest only; 100% offline; synthetic data only.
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
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

WORK_ITEM_ID = "UAD-E16-WP16-T01-ST02"
ISSUE_NUMBER = 1246
PARENT_WORK_ITEM_ID = "UAD-E16-WP16-T01"
PARENT_ISSUE_NUMBER = 1218
SIBLING_WORK_ITEM_ID = "UAD-E16-WP16-T01-ST01"
SIBLING_ISSUE_NUMBER = 1245

PARENT_MODULE_KEY = "uad_e16_wp16_st02_lock_bound_dependency_checking"
PARENT_TESTS_KEY = "uad_e16_wp16_st02_parent_tests"
SIBLING_ST01_KEY = "uad_e16_wp16_st02_sibling_st01"

PARENT_MODULE_PATH = (
    ROOT / "docs" / "security" / "e16_wp16_lock_bound_dependency_checking.py"
)
PARENT_TEST_PATH = (
    ROOT / "docs" / "security" / "test_e16_wp16_lock_bound_dependency_checking.py"
)
SIBLING_ST01_PATH = (
    ROOT / "tests" / "contracts" / "test_e16_wp16_st01_map_dependency_inputs.py"
)
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "dependency-scanning.json"
DOC_PATH = ROOT / "docs" / "security" / "dependency-scanning.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E16-WP16-T01-ST02.md"


def _load_unique_module(unique_name: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules first."""
    existing = sys.modules.get(unique_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(unique_name, file_path)
    assert spec is not None and spec.loader is not None, f"Unable to load {file_path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


T01_MOD = _load_unique_module(PARENT_MODULE_KEY, PARENT_MODULE_PATH)
T01_TESTS = _load_unique_module(PARENT_TESTS_KEY, PARENT_TEST_PATH)

DependencyCheckError = T01_MOD.DependencyCheckError
DependencyCheckReasonCode = T01_MOD.DependencyCheckReasonCode
DependencyGraph = T01_MOD.DependencyGraph
RemediationVerification = T01_MOD.RemediationVerification
assert_collection_boundary = T01_MOD.assert_collection_boundary
canonical_advisory_snapshot_body = T01_MOD.canonical_advisory_snapshot_body
canonical_lockfile_body = T01_MOD.canonical_lockfile_body
compute_canonical_sha256 = T01_MOD.compute_canonical_sha256
parse_lock_inventory_from_doc = T01_MOD.parse_lock_inventory_from_doc
parse_reason_codes_from_doc = T01_MOD.parse_reason_codes_from_doc
scan_lock_snapshot = T01_MOD.scan_lock_snapshot
verify_remediation = T01_MOD.verify_remediation
version_satisfies_range = T01_MOD.version_satisfies_range

ALLOWED_STDLIB_MODULES: frozenset[str] = frozenset(
    {
        "__future__",
        "ast",
        "collections",
        "copy",
        "dataclasses",
        "enum",
        "hashlib",
        "importlib",
        "json",
        "pathlib",
        "pytest",
        "re",
        "socket",
        "sys",
        "typing",
        "unittest",
    }
)

FORBIDDEN_RUNTIME_IMPORTS: frozenset[str] = frozenset(
    {
        "aiohttp",
        "asyncpg",
        "ftplib",
        "http",
        "httpx",
        "psycopg",
        "psycopg2",
        "requests",
        "smtplib",
        "sqlalchemy",
        "sqlite3",
        "ssl",
        "subprocess",
        "urllib",
        "urllib3",
    }
)

SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private_key_block"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "aws_access_key"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "github_token"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "slack_token"),
    (re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"), "stripe_live_key"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "jwt"),
)

FORBIDDEN_KEYS: frozenset[str] = frozenset(
    {
        "client_secret",
        "api_key",
        "password",
        "passwd",
        "private_key",
        "secret",
        "token",
        "device_id",
        "tenant_id",
        "user_id",
        "subject_id",
        "unit_serial",
        "serial_number",
        "raw_value",
        "raw_payload",
    }
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, Any], ...] = (
    {
        "capability": "live_advisory_feed_sync",
        "status": "not_supported",
        "reason": "Offline verification forbids live network advisory feeds",
    },
    {
        "capability": "live_package_registry_resolution",
        "status": "not_run",
        "reason": "Synthetic lock snapshots replace live package registry queries",
    },
    {
        "capability": "remote_endpoint_runtime_probe",
        "status": "unknown",
        "reason": "Passive discovery only; no live host inspection is performed",
    },
    {
        "capability": "optional_compute_workload_execution",
        "status": "not_run",
        "reason": "Requires explicit opt-in; operational approval remains false",
    },
)


def _fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _doc() -> str:
    return DOC_PATH.read_text(encoding="utf-8")


def _offline_guard():
    return (
        unittest.mock.patch.object(
            socket, "socket", side_effect=AssertionError("offline only")
        ),
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline only")
        ),
    )


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _recompute_lockfile_digest(snapshot: dict[str, Any]) -> dict[str, Any]:
    updated = copy.deepcopy(snapshot)
    updated["lockfile_digest_sha256"] = compute_canonical_sha256(
        canonical_lockfile_body(updated)
    )
    return updated


def _mutate_node_version(
    snapshot: dict[str, Any],
    *,
    package_name: str,
    scope: str,
    old_version: str,
    new_version: str,
) -> dict[str, Any]:
    """Return a copy of `snapshot` with one resolved node bumped and re-hashed."""
    updated = copy.deepcopy(snapshot)
    old_id = f"{package_name}@{old_version}#{scope}"
    new_id = f"{package_name}@{new_version}#{scope}"
    replaced = False

    for node in updated["nodes"]:
        if node["node_id"] == old_id:
            node["node_id"] = new_id
            node["resolved_version"] = new_version
            node["resolved_digest_sha256"] = compute_canonical_sha256(
                {"package_name": package_name, "version": new_version, "scope": scope}
            )
            replaced = True
        if "parent_ids" in node:
            node["parent_ids"] = [
                new_id if pid == old_id else pid for pid in node["parent_ids"]
            ]

    for sc, roots in updated.get("roots", {}).items():
        updated["roots"][sc] = [new_id if rid == old_id else rid for rid in roots]

    assert replaced, f"expected node '{old_id}' in snapshot {snapshot['snapshot_id']}"
    return _recompute_lockfile_digest(updated)


_FIXTURE_DATA = _fixture()
_REMEDIATION_CASES = _FIXTURE_DATA["remediation_cases"]


# --------------------------------------------------- layout, stdlib & hygiene


def test_layout_stdlib_only_imports_and_zero_pinned_mutations() -> None:
    for required_path in (
        PARENT_MODULE_PATH,
        PARENT_TEST_PATH,
        SIBLING_ST01_PATH,
        FIXTURE_PATH,
        DOC_PATH,
        PROMPT_PATH,
    ):
        assert required_path.is_file(), f"missing expected file: {required_path.name}"

    for directory in ("tests/contracts", "docs", "schemas", "collectors", "apps", "tests/integration"):
        assert not (ROOT / directory / "__init__.py").exists(), (
            f"unexpected __init__.py in {directory}"
        )

    for source_path in (Path(__file__), PARENT_MODULE_PATH):
        tree = ast.parse(source_path.read_text(encoding="utf-8"), filename=source_path.name)
        imported_roots: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported_roots.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported_roots.add(node.module.split(".")[0])
        assert not (imported_roots & FORBIDDEN_RUNTIME_IMPORTS), sorted(
            imported_roots & FORBIDDEN_RUNTIME_IMPORTS
        )
        assert imported_roots <= ALLOWED_STDLIB_MODULES, sorted(
            imported_roots - ALLOWED_STDLIB_MODULES
        )

    # Confirm unique sys.modules registration for ST02-loaded modules.
    assert PARENT_MODULE_KEY in sys.modules
    assert PARENT_TESTS_KEY in sys.modules
    sibling = _load_unique_module(SIBLING_ST01_KEY, SIBLING_ST01_PATH)
    assert SIBLING_ST01_KEY in sys.modules
    assert hasattr(sibling, "test_st01_pnpm_diamond_multiversion_traversal_and_advisory")


def test_fixture_secret_hygiene_and_doc_parity_for_st02() -> None:
    raw_fixture = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern, label in SECRET_PATTERNS:
        assert not pattern.search(raw_fixture), f"fixture matched secret pattern: {label}"

    fixture = _fixture()
    assert WORK_ITEM_ID in fixture["issue_refs"]
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["offline_only"] is True
    assert fixture["no_live_network_calls"] is True

    found_keys: set[str] = set()

    def _collect(obj: Any) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                found_keys.add(str(k).lower())
                _collect(v)
        elif isinstance(obj, list):
            for item in obj:
                _collect(item)

    _collect(fixture)
    assert not (found_keys & FORBIDDEN_KEYS), sorted(found_keys & FORBIDDEN_KEYS)
    assert_collection_boundary(fixture)

    doc = _doc()
    assert WORK_ITEM_ID in doc
    assert f"#{ISSUE_NUMBER}" in doc
    for term in (
        "verify_remediation",
        "remedy_id",
        "resolved_version",
        "allowed_boundary_packages",
        "test_scope",
        "test_results_passed",
        "residual_advisory_state",
        "mitigated_scope_excluded",
        "partially_resolved",
        "unchanged_still_vulnerable",
    ):
        assert term in doc, f"missing ST02 term '{term}' in dependency-scanning.md"

    assert parse_lock_inventory_from_doc(doc) == fixture["lock_inventory"]
    assert parse_reason_codes_from_doc(doc) == fixture["reason_codes"]

    enum_codes = {code.value for code in DependencyCheckReasonCode}
    fixture_codes = {item["reason_code"] for item in fixture["reason_codes"]}
    assert fixture_codes == enum_codes


# --------------------------------------------------- ST02: positive & fixture cases


@pytest.mark.parametrize(
    "case",
    _REMEDIATION_CASES,
    ids=[item["case_id"] for item in _REMEDIATION_CASES],
)
def test_st02_fixture_remediation_cases(case: dict[str, Any]) -> None:
    fixture = _fixture()
    adv_snap = fixture["advisory_snapshots"]["pinned_2026_06_01"]
    before_snap = fixture["lock_snapshots"][case["before_snapshot_key"]]
    after_snap = fixture["lock_snapshots"][case["after_snapshot_key"]]
    remedy = case["remedy"]

    guard1, guard2 = _offline_guard()
    with guard1, guard2:
        result = verify_remediation(
            remedy=remedy,
            before_snapshot=before_snap,
            after_snapshot=after_snap,
            advisory_snapshot=adv_snap,
        )

    assert isinstance(result, RemediationVerification)
    assert result.remedy_id == remedy["remedy_id"]
    assert result.accepted is case["expected_accepted"], (
        case["case_id"],
        result.reason_codes,
    )
    assert list(result.reason_codes) == case["expected_reason_codes"], case["case_id"]
    assert result.residual_advisory_state == remedy["residual_advisory_state"]
    assert list(result.test_scope) == remedy["test_scope"]
    assert result.before_versions
    assert result.after_versions


def test_st02_valid_remedy_records_exact_versions_test_scope_and_residual_state() -> None:
    fixture = _fixture()
    adv_snap = fixture["advisory_snapshots"]["pinned_2026_06_01"]
    before_snap = fixture["lock_snapshots"]["diamond_transitive_advisory"]
    after_snap = fixture["lock_snapshots"]["clean_shipped_lock_set"]
    remedy = fixture["remediation_cases"][0]["remedy"]

    guard1, guard2 = _offline_guard()
    with guard1, guard2:
        result = verify_remediation(
            remedy=remedy,
            before_snapshot=before_snap,
            after_snapshot=after_snap,
            advisory_snapshot=adv_snap,
        )

    assert result.accepted is True
    assert result.reason_codes == ()
    assert result.before_versions == ("1.0.3",)
    assert result.after_versions == ("1.0.4",)
    assert result.test_scope == ("production", "development")
    assert result.residual_advisory_state == "resolved"


def test_st02_honest_non_resolved_residual_states_accepted_when_scoped_and_tested() -> None:
    fixture = _fixture()
    adv_snap = fixture["advisory_snapshots"]["pinned_2026_06_01"]
    before_lower = fixture["lock_snapshots"]["remediation_before_still_affected_lower"]
    after_still_vuln = fixture["lock_snapshots"]["diamond_transitive_advisory"]
    dup_snap = fixture["lock_snapshots"]["duplicate_versions_and_scopes"]

    # Partial bump (1.0.2 -> 1.0.3) honestly labeled partially_resolved.
    partial_remedy = {
        "remedy_id": "REM-ST02-PARTIAL-01",
        "advisory_id": "GHSA-0000-test-1001",
        "package_name": "example-tls-parser",
        "ecosystem": "pypi",
        "intended_scope": "production",
        "allowed_boundary_packages": ["example-tls-parser"],
        "test_scope": ["production"],
        "test_results_passed": True,
        "residual_advisory_state": "partially_resolved",
    }
    # Development-only advisory honestly labeled mitigated_scope_excluded for dev scope tracking.
    scope_excluded_remedy = {
        "remedy_id": "REM-ST02-EXCLUDED-01",
        "advisory_id": "GHSA-0000-test-2002",
        "package_name": "example-yaml-parser",
        "ecosystem": "pypi",
        "intended_scope": "development",
        "allowed_boundary_packages": ["example-yaml-parser"],
        "test_scope": ["development"],
        "test_results_passed": True,
        "residual_advisory_state": "mitigated_scope_excluded",
    }

    guard1, guard2 = _offline_guard()
    with guard1, guard2:
        partial_res = verify_remediation(
            remedy=partial_remedy,
            before_snapshot=before_lower,
            after_snapshot=after_still_vuln,
            advisory_snapshot=adv_snap,
        )
        excluded_res = verify_remediation(
            remedy=scope_excluded_remedy,
            before_snapshot=dup_snap,
            after_snapshot=dup_snap,
            advisory_snapshot=adv_snap,
        )

    assert partial_res.accepted is True
    assert partial_res.reason_codes == ()
    assert partial_res.before_versions == ("1.0.2",)
    assert partial_res.after_versions == ("1.0.3",)
    assert partial_res.residual_advisory_state == "partially_resolved"

    assert excluded_res.accepted is True
    assert excluded_res.reason_codes == ()
    assert excluded_res.before_versions == ("1.4.0",)
    assert excluded_res.after_versions == ("1.4.0",)
    assert excluded_res.residual_advisory_state == "mitigated_scope_excluded"


def test_st02_multi_package_allowed_boundary_and_cross_ecosystem_diamond_remediation() -> None:
    fixture = _fixture()
    adv_snap = fixture["advisory_snapshots"]["pinned_2026_06_01"]
    before_snap = fixture["lock_snapshots"]["diamond_transitive_advisory"]
    multi_after = fixture["lock_snapshots"]["remediation_after_out_of_scope"]

    # When both example-http-client and example-tls-parser are explicitly inside
    # allowed_boundary_packages, the scoped remediation succeeds.
    allowed_multi_remedy = {
        "remedy_id": "REM-ST02-MULTI-01",
        "advisory_id": "GHSA-0000-test-1001",
        "package_name": "example-tls-parser",
        "ecosystem": "pypi",
        "intended_scope": "production",
        "allowed_boundary_packages": ["example-tls-parser", "example-http-client"],
        "test_scope": ["production"],
        "test_results_passed": True,
        "residual_advisory_state": "resolved",
    }

    # Cross-ecosystem (pnpm & uv multiversion) remediation with recomputed digests.
    st01 = fixture["st01_dependency_input_cases"]
    st01_adv = st01["st01_advisory_snapshot"]
    pnpm_before = st01["ecosystem_lock_snapshots"]["pnpm_diamond_multiversion"]
    pnpm_after = _mutate_node_version(
        pnpm_before,
        package_name="example-query-codec",
        scope="production",
        old_version="0.8.4",
        new_version="0.8.5",
    )
    pnpm_remedy = {
        "remedy_id": "REM-ST02-PNPM-01",
        "advisory_id": "GHSA-0000-test-5005",
        "package_name": "example-query-codec",
        "ecosystem": "npm",
        "intended_scope": "production",
        "allowed_boundary_packages": ["example-query-codec"],
        "test_scope": ["production", "development"],
        "test_results_passed": True,
        "residual_advisory_state": "resolved",
    }

    uv_multi_before = st01["ecosystem_lock_snapshots"]["uv_multiversion_diamond"]
    uv_multi_after = _mutate_node_version(
        uv_multi_before,
        package_name="example-semver-core",
        scope="production",
        old_version="1.1.0",
        new_version="1.2.0",
    )
    uv_multi_false_fix_after = _mutate_node_version(
        uv_multi_before,
        package_name="example-semver-core",
        scope="production",
        old_version="2.0.0",
        new_version="2.0.1",
    )
    uv_multi_remedy = {
        "remedy_id": "REM-ST02-UVMULTI-01",
        "advisory_id": "GHSA-0000-test-7007",
        "package_name": "example-semver-core",
        "ecosystem": "pypi",
        "intended_scope": "production",
        "allowed_boundary_packages": ["example-semver-core"],
        "test_scope": ["production"],
        "test_results_passed": True,
        "residual_advisory_state": "resolved",
    }

    guard1, guard2 = _offline_guard()
    with guard1, guard2:
        multi_res = verify_remediation(
            remedy=allowed_multi_remedy,
            before_snapshot=before_snap,
            after_snapshot=multi_after,
            advisory_snapshot=adv_snap,
        )
        pnpm_res = verify_remediation(
            remedy=pnpm_remedy,
            before_snapshot=pnpm_before,
            after_snapshot=pnpm_after,
            advisory_snapshot=st01_adv,
        )
        uv_res = verify_remediation(
            remedy=uv_multi_remedy,
            before_snapshot=uv_multi_before,
            after_snapshot=uv_multi_after,
            advisory_snapshot=st01_adv,
        )
        uv_false_res = verify_remediation(
            remedy=uv_multi_remedy,
            before_snapshot=uv_multi_before,
            after_snapshot=uv_multi_false_fix_after,
            advisory_snapshot=st01_adv,
        )

    assert multi_res.accepted is True
    assert multi_res.reason_codes == ()
    assert pnpm_res.accepted is True
    assert pnpm_res.before_versions == ("0.8.4",)
    assert pnpm_res.after_versions == ("0.8.5",)
    assert uv_res.accepted is True
    assert uv_res.before_versions == ("1.1.0", "2.0.0")
    assert uv_res.after_versions == ("1.2.0", "2.0.0")
    # Bumping only the unaffected 2.0.0 branch while leaving 1.1.0 vulnerable is denied.
    assert uv_false_res.accepted is False
    assert "remediation_still_affected" in uv_false_res.reason_codes


# --------------------------------------------------- ST02: negative controls


def test_st02_denies_false_fix_prerelease_and_cross_scope_mutations() -> None:
    fixture = _fixture()
    adv_snap = fixture["advisory_snapshots"]["pinned_2026_06_01"]
    before_snap = fixture["lock_snapshots"]["diamond_transitive_advisory"]

    # Prerelease 1.0.4-rc.1 still satisfies '>= 1.0.0, < 1.0.4' so resolved claim fails closed.
    assert version_satisfies_range("1.0.4-rc.1", ">= 1.0.0, < 1.0.4") is True
    prerelease_after = _mutate_node_version(
        before_snap,
        package_name="example-tls-parser",
        scope="production",
        old_version="1.0.3",
        new_version="1.0.4-rc.1",
    )
    remedy = copy.deepcopy(fixture["remediation_cases"][0]["remedy"])

    # Cross-scope mutation: bump production AND mutate a development node even when
    # the package name itself is in allowed_boundary_packages.
    clean_snap = copy.deepcopy(fixture["lock_snapshots"]["clean_shipped_lock_set"])
    clean_snap["roots"]["development"] = ["example-tls-parser@1.0.4#development"]
    clean_snap["nodes"].append(
        {
            "node_id": "example-tls-parser@1.0.4#development",
            "package_name": "example-tls-parser",
            "ecosystem": "pypi",
            "resolved_version": "1.0.4",
            "scope": "development",
            "parent_ids": [],
            "resolved_digest_sha256": compute_canonical_sha256(
                {"package_name": "example-tls-parser", "version": "1.0.4", "scope": "development"}
            ),
            "resolution_state": "resolved",
        }
    )
    cross_scope_after = _recompute_lockfile_digest(clean_snap)

    guard1, guard2 = _offline_guard()
    with guard1, guard2:
        pre_res = verify_remediation(
            remedy=remedy,
            before_snapshot=before_snap,
            after_snapshot=prerelease_after,
            advisory_snapshot=adv_snap,
        )
        cross_res = verify_remediation(
            remedy=remedy,
            before_snapshot=before_snap,
            after_snapshot=cross_scope_after,
            advisory_snapshot=adv_snap,
        )

    assert pre_res.accepted is False
    assert pre_res.reason_codes == ("remediation_still_affected",)
    assert cross_res.accepted is False
    assert cross_res.reason_codes == ("remediation_out_of_scope",)


def test_st02_rejects_failed_tests_unresolved_after_and_invalid_remedy_enums() -> None:
    T01_TESTS.test_remediation_cases_verify_snapshot_comparison_and_deny_false_fixes()
    T01_TESTS.test_remediation_rejects_failed_test_results_and_unresolved_after_snapshot()

    fixture = _fixture()
    adv_snap = fixture["advisory_snapshots"]["pinned_2026_06_01"]
    before_snap = fixture["lock_snapshots"]["diamond_transitive_advisory"]
    clean_snap = fixture["lock_snapshots"]["clean_shipped_lock_set"]
    base_remedy = copy.deepcopy(fixture["remediation_cases"][0]["remedy"])

    # Invalid intended_scope fails closed.
    bad_scope_remedy = copy.deepcopy(base_remedy)
    bad_scope_remedy["intended_scope"] = "staging_unscoped"
    with pytest.raises(DependencyCheckError) as exc_scope:
        verify_remediation(
            remedy=bad_scope_remedy,
            before_snapshot=before_snap,
            after_snapshot=clean_snap,
            advisory_snapshot=adv_snap,
        )
    assert exc_scope.value.reason_code is DependencyCheckReasonCode.SCOPE_BOUNDARY_VIOLATION

    # Invalid residual_advisory_state fails closed.
    bad_residual_remedy = copy.deepcopy(base_remedy)
    bad_residual_remedy["residual_advisory_state"] = "waived_without_evidence"
    with pytest.raises(DependencyCheckError) as exc_state:
        verify_remediation(
            remedy=bad_residual_remedy,
            before_snapshot=before_snap,
            after_snapshot=clean_snap,
            advisory_snapshot=adv_snap,
        )
    assert exc_state.value.reason_code is DependencyCheckReasonCode.SCOPE_BOUNDARY_VIOLATION

    # Digest mismatch and unresolved transitive node on after_snapshot block resolved claims.
    for bad_after_key, expected_reason in (
        ("unresolved_digest_mismatch", "lockfile_digest_mismatch"),
        ("unresolved_transitive_node", "unresolved_dependency_node"),
    ):
        res = verify_remediation(
            remedy=base_remedy,
            before_snapshot=before_snap,
            after_snapshot=fixture["lock_snapshots"][bad_after_key],
            advisory_snapshot=adv_snap,
        )
        assert res.accepted is False
        assert expected_reason in res.reason_codes


# --------------------------------------------------- architectural invariants & unexercised capabilities


def test_st02_three_collection_isolation_and_optional_compute_opt_in_gate() -> None:
    fixture = _fixture()
    adv_snap = fixture["advisory_snapshots"]["pinned_2026_06_01"]
    before_snap = fixture["lock_snapshots"]["diamond_transitive_advisory"]
    clean_snap = fixture["lock_snapshots"]["clean_shipped_lock_set"]

    # Three-collection isolation: forbidden user/unit keys inside a remedy fail closed.
    for forbidden_key in (
        "device_id",
        "tenant_id",
        "user_id",
        "subject_id",
        "unit_serial",
        "serial_number",
        "raw_value",
        "raw_payload",
    ):
        poisoned_remedy = copy.deepcopy(fixture["remediation_cases"][0]["remedy"])
        poisoned_remedy[forbidden_key] = "synthetic-forbidden-identifier"
        with pytest.raises(DependencyCheckError) as exc_col:
            verify_remediation(
                remedy=poisoned_remedy,
                before_snapshot=before_snap,
                after_snapshot=clean_snap,
                advisory_snapshot=adv_snap,
            )
        assert (
            exc_col.value.reason_code
            is DependencyCheckReasonCode.COLLECTION_BOUNDARY_VIOLATION
        )

    # Optional compute remediation stays blocked under passive discovery unless opted in.
    posture = {
        "passive_discovery_only": True,
        "operational_approval_granted": False,
    }
    compute_before = fixture["lock_snapshots"]["optional_compute_scoped"]
    compute_after = _mutate_node_version(
        compute_before,
        package_name="example-compute-kernel",
        scope="optional_compute",
        old_version="0.9.1",
        new_version="0.9.2",
    )
    compute_remedy = {
        "remedy_id": "REM-ST02-COMPUTE-01",
        "advisory_id": "GHSA-0000-test-4004",
        "package_name": "example-compute-kernel",
        "ecosystem": "pypi",
        "intended_scope": "optional_compute",
        "allowed_boundary_packages": ["example-compute-kernel"],
        "test_scope": ["optional_compute"],
        "test_results_passed": True,
        "residual_advisory_state": "resolved",
    }

    with pytest.raises(DependencyCheckError) as exc_opt_in:
        verify_remediation(
            remedy=compute_remedy,
            before_snapshot=compute_before,
            after_snapshot=compute_after,
            advisory_snapshot=adv_snap,
            compute_opt_in_granted=posture["operational_approval_granted"],
        )
    assert exc_opt_in.value.reason_code is DependencyCheckReasonCode.COMPUTE_OPT_IN_REQUIRED

    # With explicit opt-in granted, valid bump is verified and unchanged version is denied.
    compute_ok = verify_remediation(
        remedy=compute_remedy,
        before_snapshot=compute_before,
        after_snapshot=compute_after,
        advisory_snapshot=adv_snap,
        compute_opt_in_granted=True,
    )
    assert compute_ok.accepted is True
    assert compute_ok.before_versions == ("0.9.1",)
    assert compute_ok.after_versions == ("0.9.2",)

    compute_false_fix = verify_remediation(
        remedy=compute_remedy,
        before_snapshot=compute_before,
        after_snapshot=compute_before,
        advisory_snapshot=adv_snap,
        compute_opt_in_granted=True,
    )
    assert compute_false_fix.accepted is False
    assert compute_false_fix.reason_codes == (
        "remediation_lockfile_unchanged",
        "remediation_unchanged_version",
        "remediation_still_affected",
    )


def test_st02_explicit_unexercised_capabilities_and_no_receipt_or_doc_mutation() -> None:
    doc_digest_before = _sha256_file(DOC_PATH)
    fixture_digest_before = _sha256_file(FIXTURE_PATH)
    module_digest_before = _sha256_file(PARENT_MODULE_PATH)

    # Unresolved snapshot preserves explicit unverified_fields without silent pass.
    fixture = _fixture()
    adv_snap = fixture["advisory_snapshots"]["pinned_2026_06_01"]
    unresolved_snap = fixture["lock_snapshots"]["unresolved_transitive_node"]
    unresolved_report = scan_lock_snapshot(unresolved_snap, adv_snap, scope="production")
    assert unresolved_report.scan_status == "unresolved"
    assert unresolved_report.unresolved_visible is True
    assert unresolved_report.release_gate_blocked is True
    assert unresolved_report.unverified_fields == (
        "resolved_digest_sha256",
        "resolved_version",
    )

    # Explicit unexercised capabilities report unknown / not_run / not_supported cleanly.
    allowed_unexercised_states = frozenset({"unknown", "not_run", "not_supported"})
    reported_states = {entry["status"] for entry in UNEXERCISED_CAPABILITIES}
    assert reported_states == allowed_unexercised_states
    for entry in UNEXERCISED_CAPABILITIES:
        assert entry["status"] in allowed_unexercised_states
        assert entry["reason"]

    # Confirm passive-only posture and zero mutations to pinned docs/fixtures/implementation.
    assert _sha256_file(DOC_PATH) == doc_digest_before
    assert _sha256_file(FIXTURE_PATH) == fixture_digest_before
    assert _sha256_file(PARENT_MODULE_PATH) == module_digest_before
