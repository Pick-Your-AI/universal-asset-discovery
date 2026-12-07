"""Offline stdlib-only contract verification suite for UAD-E16-WP19-T01-ST02 (#1252).

Verifies attribution drift detection, tracked source-pin and copied-path
enforcement, omission fail-closed checks, review-bound evidence restoration,
and architectural isolation across:
  - ``docs/security/attribution.md`` (pinned policy & doc-sync tables)
  - ``tests/fixtures/security/attribution.json`` (synthetic fixtures)
  - ``docs/security/e16_wp19_bind_upstream_attribution_to_exact_source.py``
    (parent T01 attribution binding & drift checker)
  - ``docs/security/test_e16_wp19_bind_upstream_attribution_to_exact_source.py``
    (parent T01 test suite)
  - ``tests/contracts/test_e16_wp19_st01_create_attribution_records.py``
    (sibling ST01 contract test suite)

Package-specific invariants verified:
  - Require attribution update whenever a tracked source pin or copied path
    changes (``source_pin_drift_detected``, ``copied_path_drift_detected``).
  - A changed component digest (including an isolated one-line fixture edit)
    raises ``digest_drift_detected`` and invalidates evidence
    (``invalidated_pending_review``, ``evidence_valid=False``,
    ``requires_review=True``) until a matching approved ``review_record``
    re-binds the updated digest.
  - Omitted required metadata, copyright/license references, derivative
    modification details, or mutable source revisions fail closed.
  - Three-collection isolation confines attribution records to
    ``software_catalog`` without ``user_data``, ``hardware_catalog``, unit
    serials, or secrets, and keeps execution strictly
    ``passive_metadata_only`` (``passive_discovery_only=True``,
    ``operational_approval_granted=False``).
  - Unexercised capabilities (``unknown``, ``not_run``, ``not_supported``) and
    explicit ``unverified_fields`` remain explicit without mutating receipts
    or docs.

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

WORK_ITEM_ID = "UAD-E16-WP19-T01-ST02"
ISSUE_NUMBER = 1252
PARENT_WORK_ITEM_ID = "UAD-E16-WP19-T01"
PARENT_ISSUE_NUMBER = 1221
SIBLING_WORK_ITEM_ID = "UAD-E16-WP19-T01-ST01"
SIBLING_ISSUE_NUMBER = 1251
WP_ID = "UAD-E16-WP19"
WP_ISSUE_NUMBER = 1205

PARENT_MODULE_KEY = "uad_e16_wp19_st02_attribution_module"
PARENT_TESTS_KEY = "uad_e16_wp19_st02_parent_tests"

PARENT_MODULE_PATH = (
    ROOT / "docs" / "security" / "e16_wp19_bind_upstream_attribution_to_exact_source.py"
)
PARENT_TEST_PATH = (
    ROOT / "docs" / "security" / "test_e16_wp19_bind_upstream_attribution_to_exact_source.py"
)
SIBLING_ST01_PATH = (
    ROOT / "tests" / "contracts" / "test_e16_wp19_st01_create_attribution_records.py"
)
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "attribution.json"
DOC_PATH = ROOT / "docs" / "security" / "attribution.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E16-WP19-T01-ST02.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
SECURITY_ARCH_DOC_PATH = ROOT / "docs" / "security" / "architecture.md"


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

AttributionCheckResult = T01_MOD.AttributionCheckResult
AttributionError = T01_MOD.AttributionError
AttributionErrorCode = T01_MOD.AttributionErrorCode
apply_review_update = T01_MOD.apply_review_update
audit_attribution_catalog = T01_MOD.audit_attribution_catalog
check_attribution_and_drift = T01_MOD.check_attribution_and_drift
compute_vendored_digest = T01_MOD.compute_vendored_digest
is_immutable_revision = T01_MOD.is_immutable_revision
is_sha256_digest = T01_MOD.is_sha256_digest
parse_attribution_fields_from_doc = T01_MOD.parse_attribution_fields_from_doc
parse_demo_catalog_from_doc = T01_MOD.parse_demo_catalog_from_doc
parse_failure_codes_from_doc = T01_MOD.parse_failure_codes_from_doc
require_valid_attribution_record = T01_MOD.require_valid_attribution_record
validate_attribution_record = T01_MOD.validate_attribution_record

ALLOWED_TEST_IMPORTS: frozenset[str] = frozenset(
    {
        "__future__",
        "ast",
        "copy",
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
        "os",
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
    (re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"), "stripe_restricted_key"),
    (re.compile(r"AIza[0-9A-Za-z_-]{20,}"), "google_api_key"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "jwt"),
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, Any], ...] = (
    {
        "capability_id": "UNEXERCISED-LIVE-UPSTREAM-VCS-FETCH",
        "area": "live_upstream_repository_pin_resolution",
        "status": "not_supported",
        "operational_approval_granted": False,
        "passive_discovery_only": True,
        "reason": (
            "Offline drift verification forbids live network fetches to upstream "
            "repositories or registries; pinned revisions come from synthetic fixtures."
        ),
        "evidence_ref": "docs/security/attribution.md",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-POSTGRES-SOFTWARE-CATALOG",
        "area": "live_postgresql_three_collection_rls",
        "status": "not_run",
        "operational_approval_granted": False,
        "passive_discovery_only": True,
        "reason": (
            "No live PostgreSQL instance or RLS enforcement across user_data, "
            "hardware_catalog, and software_catalog executes in offline stdlib tests."
        ),
        "evidence_ref": "docs/architecture/three-collections.md",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-VENDORED-CODE-EXECUTION",
        "area": "vendored_component_runtime_or_compute_opt_in",
        "status": "not_supported",
        "operational_approval_granted": False,
        "passive_discovery_only": True,
        "reason": (
            "Attribution verification operates strictly in passive_metadata_only mode "
            "and never executes vendored components or enables compute participation."
        ),
        "evidence_ref": "docs/security/attribution.md",
    },
    {
        "capability_id": "UNEXERCISED-PRODUCTION-DRIFT-CADENCE",
        "area": "production_vendored_drift_telemetry_and_deleted_tags",
        "status": "unknown",
        "operational_approval_granted": False,
        "passive_discovery_only": True,
        "reason": (
            "Real-world frequency of upstream force-pushes, deleted tags, or live "
            "third-party patch cadence cannot be observed from synthetic offline fixtures."
        ),
        "evidence_ref": "docs/security/attribution.md",
    },
)


def _fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _doc() -> str:
    return DOC_PATH.read_text(encoding="utf-8")


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _offline_guard():
    return (
        unittest.mock.patch.object(
            socket, "socket", side_effect=AssertionError("offline only")
        ),
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline only")
        ),
    )


def _top_level_imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    imports: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            imports.add(node.module.split(".", 1)[0])
    return imports


def _strip_files(entry: dict[str, Any]) -> dict[str, Any]:
    record = copy.deepcopy(entry)
    record.pop("artificial_vendored_files", None)
    return record


def _demo_by_id(component_id: str) -> tuple[dict[str, Any], dict[str, str]]:
    for entry in _fixture()["demo_entries"]:
        if entry["component_id"] == component_id:
            return _strip_files(entry), dict(entry["artificial_vendored_files"])
    raise KeyError(component_id)


def _st01_case_by_id(case_id: str) -> dict[str, Any]:
    for case in _fixture()["st01_attribution_record_cases"]["positive_cases"]:
        if case["case_id"] == case_id:
            return copy.deepcopy(case)
    raise KeyError(case_id)


def _pins_for_record(record: dict[str, Any]) -> dict[str, str]:
    return {
        origin["origin_id"]: origin["source_revision"]
        for origin in record["origins"]
    }


def _diff_digest(original_text: str, edited_text: str) -> str:
    return "sha256:" + hashlib.sha256(
        (original_text + edited_text).encode("utf-8")
    ).hexdigest()


_FIXTURE_SNAPSHOT = _fixture()
_DEMO_ENTRIES = _FIXTURE_SNAPSHOT["demo_entries"]
_ST01_POSITIVE_CASES = _FIXTURE_SNAPSHOT["st01_attribution_record_cases"]["positive_cases"]


# --- 1. Layout, stdlib purity, doc-sync, and non-mutation --------------------


def test_st02_artifacts_layout_and_stdlib_offline_purity() -> None:
    for path in (
        PARENT_MODULE_PATH,
        PARENT_TEST_PATH,
        SIBLING_ST01_PATH,
        FIXTURE_PATH,
        DOC_PATH,
        PROMPT_PATH,
        THREE_COLLECTIONS_PATH,
        SECURITY_ARCH_DOC_PATH,
    ):
        assert path.is_file(), path

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), directory

    this_imports = _top_level_imports(Path(__file__))
    assert this_imports <= ALLOWED_TEST_IMPORTS, this_imports - ALLOWED_TEST_IMPORTS
    assert not (this_imports & FORBIDDEN_RUNTIME_IMPORTS), (
        this_imports & FORBIDDEN_RUNTIME_IMPORTS
    )

    for source_path in (PARENT_MODULE_PATH, PARENT_TEST_PATH, SIBLING_ST01_PATH):
        imported = _top_level_imports(source_path)
        assert not (imported & FORBIDDEN_RUNTIME_IMPORTS), (
            source_path.name,
            imported & FORBIDDEN_RUNTIME_IMPORTS,
        )
    assert "socket" not in _top_level_imports(PARENT_MODULE_PATH)


def test_st02_doc_sync_drift_rules_failure_codes_and_parent_invariants() -> None:
    raw_fixture = FIXTURE_PATH.read_text(encoding="utf-8")
    raw_doc = _doc()
    for content in (raw_fixture, raw_doc):
        for pattern, label in SECRET_PATTERNS:
            assert not pattern.search(content), f"matched forbidden pattern: {label}"

    fixture = _fixture()
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["source_collection"] == "software_catalog"
    assert fixture["execution_mode"] == "passive_metadata_only"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    for ref in (WP_ID, PARENT_WORK_ITEM_ID, SIBLING_WORK_ITEM_ID, WORK_ITEM_ID):
        assert ref in fixture["issue_refs"]

    assert WORK_ITEM_ID in raw_doc
    assert f"#{ISSUE_NUMBER}" in raw_doc
    assert f"#{PARENT_ISSUE_NUMBER}" in raw_doc
    assert f"#{WP_ISSUE_NUMBER}" in raw_doc
    assert f"#{SIBLING_ISSUE_NUMBER}" in raw_doc
    assert "digest_drift_detected" in raw_doc
    assert "source_pin_drift_detected" in raw_doc
    assert "copied_path_drift_detected" in raw_doc
    assert "invalidated_pending_review" in raw_doc

    assert parse_attribution_fields_from_doc(raw_doc) == fixture["attribution_fields"]
    doc_failures = parse_failure_codes_from_doc(raw_doc)
    assert doc_failures == fixture["failure_codes"]
    by_code = {row["reason_code"]: row for row in doc_failures}
    for drift_code in (
        "digest_drift_detected",
        "source_pin_drift_detected",
        "copied_path_drift_detected",
    ):
        assert by_code[drift_code]["disposition"] == "invalidated"
        assert by_code[drift_code]["invalidates_evidence"] is True

    # Preserve all existing parent T01 doc-sync & baseline audit invariants.
    T01_TESTS.test_fixture_metadata_is_synthetic_and_software_catalog_scoped()
    T01_TESTS.test_doc_sync_attribution_fields_table_matches_fixture()
    T01_TESTS.test_doc_sync_demo_catalog_table_matches_fixture()
    T01_TESTS.test_doc_sync_failure_codes_table_matches_fixture()
    T01_TESTS.test_audit_three_demo_entries_passes_with_exact_lineage()


# --- 2. Positive cases: baseline verification & canonical digest invariants --


@pytest.mark.parametrize(
    "entry",
    _DEMO_ENTRIES,
    ids=[item["component_id"] for item in _DEMO_ENTRIES],
)
def test_st02_demo_entries_pass_with_matching_pins_and_paths(
    entry: dict[str, Any],
) -> None:
    record = _strip_files(entry)
    files = dict(entry["artificial_vendored_files"])
    pins = _pins_for_record(record)
    paths = list(record["copied_paths"])

    guard1, guard2 = _offline_guard()
    with guard1, guard2:
        require_valid_attribution_record(record)
        result = check_attribution_and_drift(
            record,
            files,
            tracked_source_pins=pins,
            tracked_copied_paths=paths,
        )

    assert isinstance(result, AttributionCheckResult)
    assert result.passed is True
    assert result.evidence_valid is True
    assert result.verification_status == "verified"
    assert result.requires_review is False
    assert result.findings == ()
    assert result.unverified_fields == ()
    assert result.computed_vendored_digest == result.recorded_vendored_digest
    assert is_sha256_digest(result.computed_vendored_digest)


@pytest.mark.parametrize(
    "case",
    _ST01_POSITIVE_CASES,
    ids=[case["case_id"] for case in _ST01_POSITIVE_CASES],
)
def test_st02_st01_positive_records_preserve_expected_drift_and_unverified_states(
    case: dict[str, Any],
) -> None:
    record = copy.deepcopy(case["record"])
    files = dict(case["artificial_vendored_files"])
    expected = case["expected"]

    guard1, guard2 = _offline_guard()
    with guard1, guard2:
        result = check_attribution_and_drift(
            record,
            files,
            tracked_source_pins=case["pinned_source_revisions"],
            tracked_copied_paths=case["tracked_copied_paths"],
        )

    assert result.passed is expected["evidence_valid"]
    assert result.evidence_valid is expected["evidence_valid"]
    assert result.verification_status == expected["verification_status"]
    assert result.requires_review is expected["requires_review"]
    assert result.findings == ()


def test_st02_canonical_digest_normalizes_line_endings_and_dict_order() -> None:
    case = _st01_case_by_id("st01_pos_sha256_pinned_single_origin_verbatim")
    record = case["record"]
    files = dict(case["artificial_vendored_files"])
    reversed_order_crlf = {
        path: text.replace("\n", "\r\n")
        for path, text in reversed(list(files.items()))
    }
    cr_only = {
        path: text.replace("\n", "\r")
        for path, text in files.items()
    }

    base_digest = compute_vendored_digest(files)
    assert compute_vendored_digest(reversed_order_crlf) == base_digest
    assert compute_vendored_digest(cr_only) == base_digest

    result = check_attribution_and_drift(
        record,
        reversed_order_crlf,
        tracked_source_pins=case["pinned_source_revisions"],
        tracked_copied_paths=case["tracked_copied_paths"],
    )
    assert result.passed is True
    assert result.evidence_valid is True


# --- 3. Digest drift, isolated one-line edit, and review-bound restoration ---


def test_st02_isolated_one_line_edit_invalidates_evidence_until_approved_review() -> None:
    fixture = _fixture()
    target_id = fixture["drift_scenarios"]["one_line_change_target"]
    record, original_files = _demo_by_id(target_id)
    edited_files = dict(fixture["drift_scenarios"]["one_line_edited_files"])
    target_path = next(iter(edited_files))

    # Confirm baseline passes before the one-line edit.
    baseline = check_attribution_and_drift(
        record,
        original_files,
        tracked_source_pins=_pins_for_record(record),
        tracked_copied_paths=record["copied_paths"],
    )
    assert baseline.passed is True
    assert baseline.evidence_valid is True

    # Isolated one-line edit without updating attribution invalidates evidence.
    guard1, guard2 = _offline_guard()
    with guard1, guard2:
        drifted = check_attribution_and_drift(
            record,
            edited_files,
            tracked_source_pins=_pins_for_record(record),
            tracked_copied_paths=record["copied_paths"],
        )

    assert drifted.passed is False
    assert drifted.evidence_valid is False
    assert drifted.requires_review is True
    assert drifted.verification_status == "invalidated_pending_review"
    assert drifted.computed_vendored_digest != drifted.recorded_vendored_digest
    assert [f["code"] for f in drifted.findings] == [
        AttributionErrorCode.DIGEST_DRIFT_DETECTED.value
    ]

    # Updating recorded_vendored_digest alone without updating review_record must still fail.
    digest_only_bump = copy.deepcopy(record)
    digest_only_bump["recorded_vendored_digest"] = drifted.computed_vendored_digest
    digest_only_bump["modification_status"] = "modified_derivative"
    digest_only_bump["local_modifications"] = "Lowercase parsed tokens."
    digest_only_bump["changed_files"] = [
        {
            "path": target_path,
            "change_summary": "Lowercase parsed tokens.",
            "diff_digest": _diff_digest(original_files[target_path], edited_files[target_path]),
            "retained_copyright_text": record["origins"][0]["retained_copyright_text"],
        }
    ]
    unreviewed_res = check_attribution_and_drift(digest_only_bump, edited_files)
    assert unreviewed_res.passed is False
    assert unreviewed_res.evidence_valid is False
    assert unreviewed_res.requires_review is True
    assert any(
        f["code"] == AttributionErrorCode.UNVERIFIED_FIELDS_CLAIM_CONFLICT.value
        for f in unreviewed_res.findings
    )

    # Non-approved review decisions keep evidence invalid and unverified.
    changed_files = copy.deepcopy(digest_only_bump["changed_files"])
    for decision in ("rejected", "needs_more_evidence", "pending"):
        non_approved = apply_review_update(
            record,
            edited_files,
            reviewer="compliance-reviewer-synthetic",
            reviewed_at="2026-06-03T10:00:00Z",
            review_decision=decision,
            updated_changed_files=changed_files,
            updated_local_modifications="Lowercase parsed tokens.",
            updated_modification_status="modified_derivative",
        )
        res = check_attribution_and_drift(non_approved, edited_files)
        assert res.passed is False
        assert res.evidence_valid is False
        assert res.requires_review is True
        assert res.verification_status == "unverified"

    # Approved review bound to the new digest restores verified evidence.
    approved = apply_review_update(
        record,
        edited_files,
        reviewer="compliance-reviewer-synthetic",
        reviewed_at="2026-06-03T10:05:00Z",
        review_decision="approved",
        updated_changed_files=changed_files,
        updated_local_modifications="Lowercase parsed tokens.",
        updated_modification_status="modified_derivative",
    )
    approved_res = check_attribution_and_drift(
        approved,
        edited_files,
        tracked_source_pins=_pins_for_record(approved),
        tracked_copied_paths=approved["copied_paths"],
    )
    assert approved_res.passed is True
    assert approved_res.evidence_valid is True
    assert approved_res.requires_review is False
    assert approved_res.verification_status == "verified"
    assert approved_res.findings == ()


def test_st02_multi_file_one_line_edit_invalidates_evidence() -> None:
    case = _st01_case_by_id("st01_pos_sha256_pinned_single_origin_verbatim")
    record = case["record"]
    edited_files = dict(case["artificial_vendored_files"])
    target_path = "third_party/synthetic/synth-schema-pack/validators.py"
    edited_files[target_path] = edited_files[target_path].replace(
        "return bool(value.strip())",
        "return bool(value and value.strip())",
    )

    result = check_attribution_and_drift(
        record,
        edited_files,
        tracked_source_pins=case["pinned_source_revisions"],
        tracked_copied_paths=case["tracked_copied_paths"],
    )
    assert result.passed is False
    assert result.evidence_valid is False
    assert result.requires_review is True
    assert result.verification_status == "invalidated_pending_review"
    assert {f["code"] for f in result.findings} == {
        AttributionErrorCode.DIGEST_DRIFT_DETECTED.value
    }


# --- 4. Tracked source pin & copied path drift controls --------------------


def test_st02_tracked_source_pin_change_invalidates_until_attribution_updated() -> None:
    fixture = _fixture()
    record, files = _demo_by_id("synth-parser-verbatim")
    new_pin = fixture["drift_scenarios"]["updated_pinned_source_revision"]
    origin_id = record["origins"][0]["origin_id"]

    # Pin drift without updating attribution record invalidates evidence.
    drifted = check_attribution_and_drift(
        record,
        files,
        tracked_source_pins={origin_id: new_pin},
        tracked_copied_paths=record["copied_paths"],
    )
    assert drifted.passed is False
    assert drifted.evidence_valid is False
    assert drifted.requires_review is True
    assert drifted.verification_status == "invalidated_pending_review"
    assert [f["code"] for f in drifted.findings] == [
        AttributionErrorCode.SOURCE_PIN_DRIFT_DETECTED.value
    ]

    # Updating attribution origin pin + review restores verified status.
    updated_origins = copy.deepcopy(record["origins"])
    updated_origins[0]["source_revision"] = new_pin
    updated_origins[0]["license_text_ref"] = (
        f"https://example.invalid/synthetic/synth-parser/blob/{new_pin}/LICENSE"
    )
    reviewed = apply_review_update(
        record,
        files,
        reviewer="compliance-reviewer-synthetic",
        reviewed_at="2026-06-03T11:00:00Z",
        review_decision="approved",
        updated_origins=updated_origins,
    )
    restored = check_attribution_and_drift(
        reviewed,
        files,
        tracked_source_pins={origin_id: new_pin},
        tracked_copied_paths=reviewed["copied_paths"],
    )
    assert restored.passed is True
    assert restored.evidence_valid is True
    assert restored.verification_status == "verified"
    assert restored.requires_review is False


def test_st02_multi_origin_contributing_pin_or_unlisted_origin_drift_fails() -> None:
    record, files = _demo_by_id("synth-bridge-multi-origin")
    pins = _pins_for_record(record)

    # Mutate only the contributing origin pin.
    contributing_pins = dict(pins)
    contributing_pins["origin-synth-bridge-beta"] = "c" * 40
    res_contrib = check_attribution_and_drift(
        record,
        files,
        tracked_source_pins=contributing_pins,
        tracked_copied_paths=record["copied_paths"],
    )
    assert res_contrib.passed is False
    assert res_contrib.evidence_valid is False
    assert res_contrib.verification_status == "invalidated_pending_review"
    assert any(
        f["code"] == AttributionErrorCode.SOURCE_PIN_DRIFT_DETECTED.value
        and "origin-synth-bridge-beta" in f["field"]
        for f in res_contrib.findings
    )

    # Introduce an unlisted tracked origin pin.
    extra_origin_pins = dict(pins)
    extra_origin_pins["origin-synth-bridge-gamma"] = "d" * 40
    res_extra = check_attribution_and_drift(
        record,
        files,
        tracked_source_pins=extra_origin_pins,
        tracked_copied_paths=record["copied_paths"],
    )
    assert res_extra.passed is False
    assert res_extra.verification_status == "invalidated_pending_review"
    assert any(
        f["code"] == AttributionErrorCode.SOURCE_PIN_DRIFT_DETECTED.value
        and "origin-synth-bridge-gamma" in f["field"]
        for f in res_extra.findings
    )


def test_st02_tracked_copied_path_addition_removal_rename_and_divergence_fail() -> None:
    fixture = _fixture()
    record, files = _demo_by_id("synth-parser-verbatim")
    updated_paths = list(fixture["drift_scenarios"]["updated_copied_paths"])

    # 1. Tracked copied paths gained a path without updating attribution.
    added_res = check_attribution_and_drift(
        record,
        files,
        tracked_source_pins=_pins_for_record(record),
        tracked_copied_paths=updated_paths,
    )
    assert added_res.passed is False
    assert added_res.evidence_valid is False
    assert added_res.verification_status == "invalidated_pending_review"
    assert [f["code"] for f in added_res.findings] == [
        AttributionErrorCode.COPIED_PATH_DRIFT_DETECTED.value
    ]

    # 2. Tracked copied paths renamed without updating attribution.
    renamed_paths = ["third_party/synthetic/synth-parser/parser_v2.py"]
    renamed_res = check_attribution_and_drift(
        record,
        files,
        tracked_source_pins=_pins_for_record(record),
        tracked_copied_paths=renamed_paths,
    )
    assert renamed_res.passed is False
    assert renamed_res.verification_status == "invalidated_pending_review"
    assert any(
        f["code"] == AttributionErrorCode.COPIED_PATH_DRIFT_DETECTED.value
        for f in renamed_res.findings
    )

    # 3. Multi-file component loses a tracked path.
    multi_case = _st01_case_by_id("st01_pos_sha256_pinned_single_origin_verbatim")
    removed_res = check_attribution_and_drift(
        multi_case["record"],
        multi_case["artificial_vendored_files"],
        tracked_source_pins=multi_case["pinned_source_revisions"],
        tracked_copied_paths=[multi_case["tracked_copied_paths"][0]],
    )
    assert removed_res.passed is False
    assert removed_res.verification_status == "invalidated_pending_review"
    assert any(
        f["code"] == AttributionErrorCode.COPIED_PATH_DRIFT_DETECTED.value
        for f in removed_res.findings
    )

    # 4. Vendored files on disk diverge from record["copied_paths"].
    extra_files = dict(files)
    extra_files["third_party/synthetic/synth-parser/extra_helper.py"] = (
        "# Copyright (c) 2026 Synthetic Upstream Authors (example.invalid)\n"
        "def helper() -> int:\n    return 1\n"
    )
    disk_diverge = check_attribution_and_drift(
        record,
        extra_files,
        tracked_source_pins=_pins_for_record(record),
        tracked_copied_paths=updated_paths,
    )
    assert disk_diverge.passed is False
    assert disk_diverge.evidence_valid is False
    assert disk_diverge.verification_status == "invalidated_pending_review"
    assert {f["code"] for f in disk_diverge.findings} == {
        AttributionErrorCode.COPIED_PATH_DRIFT_DETECTED.value,
        AttributionErrorCode.DIGEST_DRIFT_DETECTED.value,
    }

    # 5. Updating attribution copied_paths + derivative metadata + review restores pass.
    changed_files = [
        {
            "path": "third_party/synthetic/synth-parser/extra_helper.py",
            "change_summary": "Added extra_helper module from pinned upstream subpath.",
            "diff_digest": _diff_digest("", extra_files["third_party/synthetic/synth-parser/extra_helper.py"]),
            "retained_copyright_text": record["origins"][0]["retained_copyright_text"],
        }
    ]
    reviewed = apply_review_update(
        record,
        extra_files,
        reviewer="compliance-reviewer-synthetic",
        reviewed_at="2026-06-03T11:15:00Z",
        review_decision="approved",
        updated_changed_files=changed_files,
        updated_local_modifications="Added extra_helper.py alongside parser.py.",
        updated_modification_status="modified_derivative",
        updated_copied_paths=updated_paths,
    )
    restored = check_attribution_and_drift(
        reviewed,
        extra_files,
        tracked_source_pins=_pins_for_record(reviewed),
        tracked_copied_paths=updated_paths,
    )
    assert restored.passed is True
    assert restored.evidence_valid is True
    assert restored.verification_status == "verified"


@pytest.mark.parametrize(
    "bad_tracked_path",
    ["../outside/escape.py", "/etc/synthetic/passwd", "sub\\win.py", "./dot.py", ""],
)
def test_st02_invalid_tracked_copied_path_rejected_fail_closed(
    bad_tracked_path: str,
) -> None:
    record, files = _demo_by_id("synth-parser-verbatim")
    res = check_attribution_and_drift(
        record,
        files,
        tracked_source_pins=_pins_for_record(record),
        tracked_copied_paths=[bad_tracked_path],
    )
    assert res.passed is False
    assert res.evidence_valid is False
    assert res.requires_review is True
    assert any(
        f["code"] == AttributionErrorCode.INVALID_COPIED_PATH.value
        for f in res.findings
    )


def test_st02_catalog_audit_flags_drifted_entry_without_masking_clean_entries() -> None:
    entries = [_strip_files(entry) for entry in _DEMO_ENTRIES]
    files_by_id = {
        entry["component_id"]: dict(entry["artificial_vendored_files"])
        for entry in _DEMO_ENTRIES
    }
    pins_by_id = {
        entry["component_id"]: _pins_for_record(entry)
        for entry in _DEMO_ENTRIES
    }
    paths_by_id = {
        entry["component_id"]: list(entry["copied_paths"])
        for entry in _DEMO_ENTRIES
    }

    # Inject isolated one-line edit on synth-parser-verbatim and pin drift on synth-telemetry-derivative.
    fixture = _fixture()
    files_by_id["synth-parser-verbatim"] = dict(
        fixture["drift_scenarios"]["one_line_edited_files"]
    )
    pins_by_id["synth-telemetry-derivative"]["origin-synth-telemetry"] = (
        fixture["drift_scenarios"]["updated_pinned_source_revision"]
    )

    summary = audit_attribution_catalog(
        entries,
        files_by_id,
        tracked_pins_by_component=pins_by_id,
        tracked_paths_by_component=paths_by_id,
    )
    assert summary["total"] == 3
    assert summary["passed"] == 1
    assert summary["failed"] == 2
    assert summary["all_passed"] is False

    by_id = {res.component_id: res for res in summary["results"]}
    assert by_id["synth-parser-verbatim"].verification_status == "invalidated_pending_review"
    assert by_id["synth-telemetry-derivative"].verification_status == "invalidated_pending_review"
    assert by_id["synth-bridge-multi-origin"].verification_status == "verified"
    assert by_id["synth-bridge-multi-origin"].evidence_valid is True


# --- 5. Omission controls, collection boundary, and passive-only posture -----


@pytest.mark.parametrize(
    ("mutator_name", "expected_code"),
    [
        ("omit_component_id", AttributionErrorCode.MISSING_REQUIRED_FIELD),
        ("omit_component_name", AttributionErrorCode.MISSING_REQUIRED_FIELD),
        ("omit_upstream_repo_url", AttributionErrorCode.MISSING_REQUIRED_FIELD),
        ("omit_upstream_path", AttributionErrorCode.MISSING_REQUIRED_FIELD),
        ("omit_authorship", AttributionErrorCode.MISSING_REQUIRED_FIELD),
        ("omit_origin_copyright", AttributionErrorCode.MISSING_COPYRIGHT_RETENTION),
        ("omit_license_spdx", AttributionErrorCode.MISSING_LICENSE_TEXT_REFERENCE),
        ("omit_license_text_ref", AttributionErrorCode.MISSING_LICENSE_TEXT_REFERENCE),
        ("omit_license_text_digest", AttributionErrorCode.MISSING_LICENSE_TEXT_REFERENCE),
        ("mutable_branch_pin", AttributionErrorCode.NON_IMMUTABLE_SOURCE_REVISION),
        ("mutable_tag_pin", AttributionErrorCode.NON_IMMUTABLE_SOURCE_REVISION),
        ("unknown_verification_status", AttributionErrorCode.MISSING_REQUIRED_FIELD),
        ("unverified_claim_conflict", AttributionErrorCode.UNVERIFIED_FIELDS_CLAIM_CONFLICT),
    ],
)
def test_st02_omissions_and_invalid_claims_fail_closed(
    mutator_name: str,
    expected_code: AttributionErrorCode,
) -> None:
    record, files = _demo_by_id("synth-parser-verbatim")

    if mutator_name == "omit_component_id":
        record.pop("component_id")
    elif mutator_name == "omit_component_name":
        record["component_name"] = "   "
    elif mutator_name == "omit_upstream_repo_url":
        record["origins"][0].pop("upstream_repo_url")
    elif mutator_name == "omit_upstream_path":
        record["origins"][0]["upstream_path"] = ""
    elif mutator_name == "omit_authorship":
        record["origins"][0].pop("authorship")
    elif mutator_name == "omit_origin_copyright":
        record["origins"][0]["retained_copyright_text"] = ""
    elif mutator_name == "omit_license_spdx":
        record["origins"][0].pop("license_spdx")
    elif mutator_name == "omit_license_text_ref":
        record["origins"][0]["license_text_ref"] = ""
    elif mutator_name == "omit_license_text_digest":
        record["origins"][0]["license_text_digest"] = "not-a-sha256"
    elif mutator_name == "mutable_branch_pin":
        record["origins"][0]["source_revision"] = "refs/heads/main"
    elif mutator_name == "mutable_tag_pin":
        record["origins"][0]["source_revision"] = "v2.0.0"
    elif mutator_name == "unknown_verification_status":
        record["verification_status"] = "unknown"
    elif mutator_name == "unverified_claim_conflict":
        record["unverified_fields"] = ["upstream_source_digest"]

    guard1, guard2 = _offline_guard()
    with guard1, guard2:
        findings = validate_attribution_record(record)
        assert findings, mutator_name
        assert any(item["code"] == expected_code.value for item in findings), (
            mutator_name,
            findings,
        )
        with pytest.raises(AttributionError) as exc_info:
            require_valid_attribution_record(record)
        assert exc_info.value.to_sanitized_dict()["details"] == {}

        result = check_attribution_and_drift(record, files)
        assert result.passed is False
        assert result.evidence_valid is False
        assert result.requires_review is True


def test_st02_three_collection_isolation_and_passive_discovery_gate() -> None:
    base_record, files = _demo_by_id("synth-telemetry-derivative")

    for bad_collection in ("user_data", "hardware_catalog", "unknown", ""):
        bad_rec = copy.deepcopy(base_record)
        bad_rec["source_collection"] = bad_collection
        res = check_attribution_and_drift(bad_rec, files)
        assert res.passed is False
        assert res.evidence_valid is False
        assert any(
            f["code"] == AttributionErrorCode.COLLECTION_BOUNDARY_VIOLATION.value
            for f in res.findings
        )

    # Nested forbidden keys across origins, changed_files, or review_record fail closed.
    nested_poison_cases = [
        ("origins", 0, "tenant_id", "synthetic-tenant-01"),
        ("origins", 0, "unit_serial", "SYNTH-SERIAL-REDACTED"),
        ("changed_files", 0, "device_id", "00000000-0000-0000-0000-000000000001"),
        ("review_record", None, "api_key", "synthetic-placeholder-key"),
    ]
    for section, idx, key, value in nested_poison_cases:
        poisoned = copy.deepcopy(base_record)
        if idx is None:
            poisoned[section][key] = value
        else:
            poisoned[section][idx][key] = value
        with pytest.raises(AttributionError) as exc_col:
            require_valid_attribution_record(poisoned)
        assert exc_col.value.code is AttributionErrorCode.COLLECTION_BOUNDARY_VIOLATION
        assert exc_col.value.to_sanitized_dict()["details"] == {}

    # Execution outside passive_metadata_only requires separate compute opt-in.
    for bad_mode in ("active_compute", "compute_participation", "online_fetch"):
        compute_rec = copy.deepcopy(base_record)
        compute_rec["execution_mode"] = bad_mode
        res_mode = check_attribution_and_drift(compute_rec, files)
        assert res_mode.passed is False
        assert any(
            f["code"] == AttributionErrorCode.COMPUTE_OPT_IN_REQUIRED.value
            for f in res_mode.findings
        )


# --- 6. Unexercised capabilities, explicit unknown/not_run/not_supported -----


def test_st02_unexercised_capabilities_explicit_and_zero_file_mutations() -> None:
    tracked_files = (
        DOC_PATH,
        FIXTURE_PATH,
        PARENT_MODULE_PATH,
        PARENT_TEST_PATH,
        SIBLING_ST01_PATH,
        PROMPT_PATH,
    )
    digests_before = {path: _sha256_file(path) for path in tracked_files}

    # Explicit unverified_fields and "unknown" never coerce to verified.
    unverified_case = _st01_case_by_id("st01_pos_explicit_unverified_fields_pending_review")
    unverified_rec = copy.deepcopy(unverified_case["record"])
    unverified_files = dict(unverified_case["artificial_vendored_files"])
    unverified_res = check_attribution_and_drift(unverified_rec, unverified_files)
    assert unverified_res.verification_status == "unverified"
    assert unverified_res.evidence_valid is False
    assert unverified_res.requires_review is True
    assert unverified_res.unverified_fields == (
        "license_text_digest",
        "upstream_source_digest",
    )

    # apply_review_update never mutates the input record in place.
    snapshot_before = copy.deepcopy(unverified_rec)
    _ = apply_review_update(
        unverified_rec,
        unverified_files,
        reviewer="compliance-reviewer-synthetic",
        reviewed_at="2026-06-03T12:00:00Z",
        review_decision="approved",
    )
    assert unverified_rec == snapshot_before

    # Explicit unexercised-capability report covers unknown / not_run / not_supported
    # with passive_discovery_only=True and operational_approval_granted=False.
    allowed_statuses = frozenset({"unknown", "not_run", "not_supported"})
    observed_statuses = {entry["status"] for entry in UNEXERCISED_CAPABILITIES}
    assert observed_statuses == allowed_statuses
    for entry in UNEXERCISED_CAPABILITIES:
        assert entry["status"] in allowed_statuses
        assert entry["operational_approval_granted"] is False
        assert entry["passive_discovery_only"] is True
        assert entry["reason"]
        assert (ROOT / entry["evidence_ref"]).is_file()

    # Zero mutations to pinned docs, fixtures, parent module, or tests.
    digests_after = {path: _sha256_file(path) for path in tracked_files}
    assert digests_after == digests_before
