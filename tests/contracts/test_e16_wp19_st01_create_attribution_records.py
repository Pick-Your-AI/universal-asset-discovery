"""Offline stdlib-only contract tests for UAD-E16-WP19-T01-ST01 (#1251).

Exercises every synthetic attribution record scenario, multi-origin lineage case,
explicit unverified-field case, and negative control in
``tests/fixtures/security/attribution.json`` (``st01_attribution_record_cases``)
and ``docs/security/attribution.md`` against the parent T01 module
(``docs/security/e16_wp19_bind_upstream_attribution_to_exact_source.py``).
"""

from __future__ import annotations

import copy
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

PARENT_MODULE_PATH = (
    ROOT / "docs" / "security" / "e16_wp19_bind_upstream_attribution_to_exact_source.py"
)
PARENT_TEST_PATH = (
    ROOT / "docs" / "security" / "test_e16_wp19_bind_upstream_attribution_to_exact_source.py"
)
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "attribution.json"
DOC_PATH = ROOT / "docs" / "security" / "attribution.md"


def _load_module(module_name: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules first."""
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


T01_MOD = _load_module("uad_e16_wp19_t01_attribution", PARENT_MODULE_PATH)
T01_TESTS = _load_module("uad_e16_wp19_t01_attribution_tests", PARENT_TEST_PATH)

AttributionError = T01_MOD.AttributionError
AttributionErrorCode = T01_MOD.AttributionErrorCode

SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private_key_block"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "aws_access_key"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "github_token"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "slack_token"),
    (re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"), "stripe_live_key"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "jwt"),
)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _load_doc() -> str:
    return DOC_PATH.read_text(encoding="utf-8")


def _parse_st01_matrix_from_doc(markdown: str) -> list[dict[str, str]]:
    pattern = re.compile(
        r"<!--\s*BEGIN\s+st01-attribution-records-matrix\s*-->(.*?)<!--\s*END\s+st01-attribution-records-matrix\s*-->",
        re.DOTALL,
    )
    match = pattern.search(markdown)
    assert match is not None, "missing st01-attribution-records-matrix marker block"
    rows: list[list[str]] = []
    for raw_line in match.group(1).strip().splitlines():
        line = raw_line.strip()
        if not line.startswith("|"):
            continue
        cells = [cell.strip().strip("`") for cell in line.strip("|").split("|")]
        if all(set(cell) <= {"-", ":"} and cell for cell in cells):
            continue
        rows.append(cells)
    assert len(rows) >= 2
    parsed: list[dict[str, str]] = []
    for cells in rows[1:]:
        parsed.append(
            {
                "case_id": cells[0],
                "kind": cells[1],
                "valid_record": cells[2],
                "evidence_valid": cells[3],
                "expected_status": cells[4],
                "expected_reason": cells[5],
            }
        )
    return parsed


def _materialize_negative_control(
    cases_by_id: dict[str, dict[str, Any]],
    control: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, str]]:
    base = cases_by_id[control["base_case_id"]]
    record = copy.deepcopy(base["record"])
    files = dict(base["artificial_vendored_files"])

    for key, value in control.get("record_overrides", {}).items():
        record[key] = copy.deepcopy(value)

    if "truncate_origins_to" in control:
        limit = int(control["truncate_origins_to"])
        record["origins"] = record["origins"][:limit]

    for idx_str, overrides in control.get("origin_overrides", {}).items():
        idx = int(idx_str)
        for key, value in overrides.items():
            record["origins"][idx][key] = copy.deepcopy(value)

    for idx_str, overrides in control.get("changed_file_overrides", {}).items():
        idx = int(idx_str)
        for key, value in overrides.items():
            record["changed_files"][idx][key] = copy.deepcopy(value)

    if "inject_forbidden_origin_field" in control:
        spec = control["inject_forbidden_origin_field"]
        record["origins"][0][spec["field_name"]] = spec["field_value"]

    return record, files


_FIXTURE_SNAPSHOT = _load_fixture()
_ST01_BLOCK = _FIXTURE_SNAPSHOT["st01_attribution_record_cases"]
_ST01_POSITIVE_CASES = _ST01_BLOCK["positive_cases"]
_ST01_NEGATIVE_CONTROLS = _ST01_BLOCK["negative_controls"]
_ST01_CASES_BY_ID = {case["case_id"]: case for case in _ST01_POSITIVE_CASES}


# --------------------------------------------------- layout, hygiene & doc-sync


def test_layout_synthetic_markers_and_parent_t01_invariants() -> None:
    assert FIXTURE_PATH.is_file()
    assert DOC_PATH.is_file()
    assert PARENT_MODULE_PATH.is_file()

    for directory in ("tests/contracts", "docs", "schemas", "collectors", "apps", "tests/integration"):
        assert not (ROOT / directory / "__init__.py").exists(), f"unexpected __init__.py in {directory}"

    raw_fixture = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern, label in SECRET_PATTERNS:
        assert not pattern.search(raw_fixture), f"fixture matched secret pattern: {label}"

    fixture = _load_fixture()
    assert "UAD-E16-WP19-T01-ST01" in fixture["issue_refs"]
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False

    st01 = fixture["st01_attribution_record_cases"]
    assert st01["issue"] == 1251
    assert st01["parent_issue"] == 1221
    assert st01["work_item"] == "UAD-E16-WP19-T01-ST01"
    assert st01["source_collection"] == "software_catalog"
    assert st01["execution_mode"] == "passive_metadata_only"
    assert st01["synthetic_only"] is True
    assert st01["contains_real_pii_or_serials"] is False

    # Preserve all existing parent T01 guarantees unchanged.
    T01_TESTS.test_fixture_metadata_is_synthetic_and_software_catalog_scoped()
    T01_TESTS.test_doc_sync_attribution_fields_table_matches_fixture()
    T01_TESTS.test_doc_sync_demo_catalog_table_matches_fixture()
    T01_TESTS.test_doc_sync_failure_codes_table_matches_fixture()
    T01_TESTS.test_audit_three_demo_entries_passes_with_exact_lineage()


def test_doc_sync_st01_attribution_records_matrix_matches_fixture() -> None:
    fixture = _load_fixture()
    doc = _load_doc()

    assert "UAD-E16-WP19-T01-ST01" in doc
    assert "#1251" in doc
    assert "test_e16_wp19_st01_create_attribution_records.py" in doc

    doc_rows = _parse_st01_matrix_from_doc(doc)
    st01 = fixture["st01_attribution_record_cases"]

    expected_rows: list[dict[str, str]] = []
    for case in st01["positive_cases"]:
        exp = case["expected"]
        expected_rows.append(
            {
                "case_id": case["case_id"],
                "kind": case["kind"],
                "valid_record": str(exp["valid_record"]).lower(),
                "evidence_valid": str(exp["evidence_valid"]).lower(),
                "expected_status": exp["verification_status"],
                "expected_reason": exp["reason_codes"][0] if exp["reason_codes"] else "none",
            }
        )
    for control in st01["negative_controls"]:
        exp = control["expected"]
        expected_rows.append(
            {
                "case_id": control["case_id"],
                "kind": control["kind"],
                "valid_record": str(exp["valid_record"]).lower(),
                "evidence_valid": str(exp["evidence_valid"]).lower(),
                "expected_status": exp["expected_status"],
                "expected_reason": exp["expected_reason_codes"][0],
            }
        )

    assert doc_rows == expected_rows


# --------------------------------------------------- ST01 positive scenarios


@pytest.mark.parametrize(
    "case",
    _ST01_POSITIVE_CASES,
    ids=[c["case_id"] for c in _ST01_POSITIVE_CASES],
)
def test_st01_positive_attribution_record_cases(case: dict[str, Any]) -> None:
    record = copy.deepcopy(case["record"])
    files = dict(case["artificial_vendored_files"])
    expected = case["expected"]

    with (
        unittest.mock.patch.object(socket, "socket", side_effect=AssertionError("offline only")),
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline only")
        ),
    ):
        findings = T01_MOD.validate_attribution_record(record)
        assert findings == [], (case["case_id"], findings)
        T01_MOD.require_valid_attribution_record(record)

        result = T01_MOD.check_attribution_and_drift(
            record,
            files,
            tracked_source_pins=case["pinned_source_revisions"],
            tracked_copied_paths=case["tracked_copied_paths"],
        )

    assert result.component_id == record["component_id"]
    assert result.evidence_valid is expected["evidence_valid"]
    assert result.passed is expected["evidence_valid"]
    assert result.verification_status == expected["verification_status"]
    assert result.requires_review is expected["requires_review"]
    assert result.findings == ()
    assert result.computed_vendored_digest == result.recorded_vendored_digest

    # Verify primary immutable origin / multi-origin lineage and retention invariants.
    assert record["source_collection"] == "software_catalog"
    assert record["execution_mode"] == "passive_metadata_only"
    assert record["copied_paths"] == sorted(files.keys())
    for origin in record["origins"]:
        assert T01_MOD.is_immutable_revision(origin["source_revision"])
        assert "Copyright (c)" in origin["retained_copyright_text"]
        assert T01_MOD.is_sha256_digest(origin["license_text_digest"])
        assert T01_MOD.is_sha256_digest(origin["upstream_source_digest"])

    if record["lineage_kind"] == "single_origin":
        assert len(record["origins"]) == 1
        assert record["origins"][0]["origin_role"] == "primary"
    else:
        assert len(record["origins"]) >= 2
        roles = [o["origin_role"] for o in record["origins"]]
        assert "primary" in roles
        assert len({o["origin_id"] for o in record["origins"]}) == len(record["origins"])

    if record["modification_status"] == "verbatim":
        assert record["changed_files"] == []
        assert record["local_modifications"] == "none"
        assert record["recorded_vendored_digest"] == record["origins"][0]["upstream_source_digest"]
    else:
        assert len(record["changed_files"]) >= 1
        assert record["local_modifications"] != "none"
        for changed in record["changed_files"]:
            assert "Copyright (c)" in changed["retained_copyright_text"]
            assert T01_MOD.is_sha256_digest(changed["diff_digest"])


def test_st01_audit_verified_catalog_and_parent_demo_entries_together() -> None:
    fixture = _load_fixture()
    verified_st01 = [
        case
        for case in fixture["st01_attribution_record_cases"]["positive_cases"]
        if case["expected"]["evidence_valid"] is True
    ]
    assert len(verified_st01) == 4

    entries = [copy.deepcopy(case["record"]) for case in verified_st01]
    files_by_id = {
        case["record"]["component_id"]: dict(case["artificial_vendored_files"])
        for case in verified_st01
    }
    pins_by_id = {
        case["record"]["component_id"]: dict(case["pinned_source_revisions"])
        for case in verified_st01
    }
    paths_by_id = {
        case["record"]["component_id"]: list(case["tracked_copied_paths"])
        for case in verified_st01
    }

    for demo in fixture["demo_entries"]:
        rec = copy.deepcopy(demo)
        rec.pop("artificial_vendored_files", None)
        entries.append(rec)
        files_by_id[rec["component_id"]] = dict(demo["artificial_vendored_files"])
        pins_by_id[rec["component_id"]] = {
            o["origin_id"]: o["source_revision"] for o in rec["origins"]
        }
        paths_by_id[rec["component_id"]] = list(rec["copied_paths"])

    summary = T01_MOD.audit_attribution_catalog(
        entries,
        files_by_id,
        tracked_pins_by_component=pins_by_id,
        tracked_paths_by_component=paths_by_id,
    )
    assert summary["total"] == 7
    assert summary["passed"] == 7
    assert summary["failed"] == 0
    assert summary["all_passed"] is True


def test_st01_unverified_record_requires_approved_review_to_become_verified() -> None:
    case = _ST01_CASES_BY_ID["st01_pos_explicit_unverified_fields_pending_review"]
    record = copy.deepcopy(case["record"])
    files = dict(case["artificial_vendored_files"])

    pending = T01_MOD.check_attribution_and_drift(record, files)
    assert pending.passed is False
    assert pending.evidence_valid is False
    assert pending.verification_status == "unverified"
    assert pending.requires_review is True
    assert pending.unverified_fields == ("license_text_digest", "upstream_source_digest")

    rejected = T01_MOD.apply_review_update(
        record,
        files,
        reviewer="compliance-reviewer-synthetic",
        reviewed_at="2026-06-02T11:00:00Z",
        review_decision="rejected",
    )
    rejected_res = T01_MOD.check_attribution_and_drift(rejected, files)
    assert rejected_res.evidence_valid is False
    assert rejected_res.verification_status == "unverified"
    assert rejected_res.requires_review is True

    approved = T01_MOD.apply_review_update(
        record,
        files,
        reviewer="compliance-reviewer-synthetic",
        reviewed_at="2026-06-02T11:05:00Z",
        review_decision="approved",
    )
    approved_res = T01_MOD.check_attribution_and_drift(
        approved,
        files,
        tracked_source_pins=case["pinned_source_revisions"],
        tracked_copied_paths=case["tracked_copied_paths"],
    )
    assert approved_res.passed is True
    assert approved_res.evidence_valid is True
    assert approved_res.verification_status == "verified"
    assert approved_res.requires_review is False
    assert approved_res.unverified_fields == ()


# --------------------------------------------------- ST01 negative controls


@pytest.mark.parametrize(
    "control",
    _ST01_NEGATIVE_CONTROLS,
    ids=[c["case_id"] for c in _ST01_NEGATIVE_CONTROLS],
)
def test_st01_negative_controls_fail_closed(control: dict[str, Any]) -> None:
    record, files = _materialize_negative_control(_ST01_CASES_BY_ID, control)
    expected = control["expected"]
    expected_codes = set(expected["expected_reason_codes"])

    with (
        unittest.mock.patch.object(socket, "socket", side_effect=AssertionError("offline only")),
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline only")
        ),
    ):
        findings = T01_MOD.validate_attribution_record(record)
        found_codes = {item["code"] for item in findings}
        assert findings, control["case_id"]
        assert expected_codes <= found_codes, (control["case_id"], found_codes)

        with pytest.raises(AttributionError) as exc_info:
            T01_MOD.require_valid_attribution_record(record)
        assert exc_info.value.code.value in expected_codes
        assert exc_info.value.to_sanitized_dict()["details"] == {}

        result = T01_MOD.check_attribution_and_drift(record, files)
        assert result.passed is False
        assert result.evidence_valid is expected["evidence_valid"]
        assert result.requires_review is True
        assert result.verification_status == expected["expected_status"]
        drift_codes = {item["code"] for item in result.findings}
        assert expected_codes <= drift_codes, (control["case_id"], drift_codes)


def test_st01_crlf_normalization_preserves_canonical_digest() -> None:
    case = _ST01_CASES_BY_ID["st01_pos_single_origin_verbatim_commit_sha"]
    lf_files = dict(case["artificial_vendored_files"])
    crlf_files = {
        path: text.replace("\n", "\r\n") for path, text in lf_files.items()
    }
    assert T01_MOD.compute_vendored_digest(lf_files) == T01_MOD.compute_vendored_digest(crlf_files)
    res = T01_MOD.check_attribution_and_drift(copy.deepcopy(case["record"]), crlf_files)
    assert res.passed is True
    assert res.evidence_valid is True
