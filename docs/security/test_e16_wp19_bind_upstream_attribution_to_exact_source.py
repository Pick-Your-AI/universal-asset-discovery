"""Offline contract tests for upstream attribution binding and drift checks (#1221).

Covers UAD-E16-WP19 (#1205), UAD-E16-WP19-T01 (#1221), UAD-E16-WP19-T01-ST01
(#1251), and UAD-E16-WP19-T01-ST02 (#1252) using Python 3.12+ stdlib + pytest:
  - Doc-sync parity between docs/security/attribution.md and
    tests/fixtures/security/attribution.json for schema fields, demo catalog,
    and failure codes.
  - Three synthetic demo entries (verbatim single-origin, modified derivative,
    and multi-origin derivative) in software_catalog with passive metadata mode.
  - Artificial vendored text digest comparison, isolated one-line drift
    invalidation until reviewed, and tracked source-pin / copied-path drift.
  - Fail-closed validation of mutable revisions, missing copyright/license
    references, modification mismatches, unverified fields, and collection
    boundary violations.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

import pytest

HERE = Path(__file__).resolve().parent  # docs/security
ROOT = HERE.parents[1]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

MODULE_PATH = HERE / "e16_wp19_bind_upstream_attribution_to_exact_source.py"
SPEC = importlib.util.spec_from_file_location(
    "e16_wp19_bind_upstream_attribution_to_exact_source",
    MODULE_PATH,
)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MOD
SPEC.loader.exec_module(MOD)

AttributionError = MOD.AttributionError
AttributionErrorCode = MOD.AttributionErrorCode
apply_review_update = MOD.apply_review_update
audit_attribution_catalog = MOD.audit_attribution_catalog
check_attribution_and_drift = MOD.check_attribution_and_drift
compute_vendored_digest = MOD.compute_vendored_digest
is_immutable_revision = MOD.is_immutable_revision
parse_attribution_fields_from_doc = MOD.parse_attribution_fields_from_doc
parse_demo_catalog_from_doc = MOD.parse_demo_catalog_from_doc
parse_failure_codes_from_doc = MOD.parse_failure_codes_from_doc
require_valid_attribution_record = MOD.require_valid_attribution_record
validate_attribution_record = MOD.validate_attribution_record

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "attribution.json"
DOC_PATH = HERE / "attribution.md"


def _fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _doc() -> str:
    return DOC_PATH.read_text(encoding="utf-8")


def _strip_files(entry: dict) -> dict:
    record = copy.deepcopy(entry)
    record.pop("artificial_vendored_files", None)
    return record


def _demo_by_id(component_id: str) -> tuple[dict, dict[str, str]]:
    fixture = _fixture()
    for entry in fixture["demo_entries"]:
        if entry["component_id"] == component_id:
            return _strip_files(entry), dict(entry["artificial_vendored_files"])
    raise KeyError(component_id)


# --------------------------------------------------------------- doc-sync & meta

def test_fixture_metadata_is_synthetic_and_software_catalog_scoped() -> None:
    fixture = _fixture()
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["source_collection"] == "software_catalog"
    assert fixture["execution_mode"] == "passive_metadata_only"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["issue_refs"] == [
        "UAD-E16-WP19",
        "UAD-E16-WP19-T01",
        "UAD-E16-WP19-T01-ST01",
        "UAD-E16-WP19-T01-ST02",
    ]


def test_doc_sync_attribution_fields_table_matches_fixture() -> None:
    fixture = _fixture()
    doc_fields = parse_attribution_fields_from_doc(_doc())
    assert doc_fields == fixture["attribution_fields"]


def test_doc_sync_demo_catalog_table_matches_fixture() -> None:
    fixture = _fixture()
    doc_rows = parse_demo_catalog_from_doc(_doc())
    expected_rows = [
        {
            "component_id": entry["component_id"],
            "component_name": entry["component_name"],
            "lineage_kind": entry["lineage_kind"],
            "modification_status": entry["modification_status"],
            "origin_count": len(entry["origins"]),
            "changed_file_count": len(entry["changed_files"]),
            "verification_status": entry["verification_status"],
        }
        for entry in fixture["demo_entries"]
    ]
    assert doc_rows == expected_rows


def test_doc_sync_failure_codes_table_matches_fixture() -> None:
    fixture = _fixture()
    doc_rows = parse_failure_codes_from_doc(_doc())
    assert doc_rows == fixture["failure_codes"]
    doc_codes = {row["reason_code"] for row in doc_rows}
    enum_codes = {code.value for code in AttributionErrorCode}
    assert doc_codes == enum_codes


# ------------------------------------------------------- ST01: demo catalog audit

def test_audit_three_demo_entries_passes_with_exact_lineage() -> None:
    fixture = _fixture()
    entries = [_strip_files(item) for item in fixture["demo_entries"]]
    files_by_id = {
        item["component_id"]: dict(item["artificial_vendored_files"])
        for item in fixture["demo_entries"]
    }
    pins_by_id = {
        item["component_id"]: {
            origin["origin_id"]: origin["source_revision"]
            for origin in item["origins"]
        }
        for item in fixture["demo_entries"]
    }
    paths_by_id = {
        item["component_id"]: list(item["copied_paths"])
        for item in fixture["demo_entries"]
    }

    summary = audit_attribution_catalog(
        entries,
        files_by_id,
        tracked_pins_by_component=pins_by_id,
        tracked_paths_by_component=paths_by_id,
    )
    assert summary["total"] == 3
    assert summary["passed"] == 3
    assert summary["failed"] == 0
    assert summary["all_passed"] is True

    by_id = {res.component_id: res for res in summary["results"]}
    assert by_id["synth-parser-verbatim"].verification_status == "verified"
    assert by_id["synth-telemetry-derivative"].verification_status == "verified"
    assert by_id["synth-bridge-multi-origin"].verification_status == "verified"
    for res in summary["results"]:
        assert res.evidence_valid is True
        assert res.requires_review is False
        assert res.computed_vendored_digest == res.recorded_vendored_digest
        assert res.findings == ()


def test_demo_modified_and_multi_origin_entries_preserve_upstream_and_copyright() -> None:
    deriv, _ = _demo_by_id("synth-telemetry-derivative")
    assert deriv["modification_status"] == "modified_derivative"
    assert deriv["recorded_vendored_digest"] != deriv["origins"][0]["upstream_source_digest"]
    assert len(deriv["changed_files"]) == 1
    assert "Copyright (c)" in deriv["changed_files"][0]["retained_copyright_text"]

    multi, _ = _demo_by_id("synth-bridge-multi-origin")
    assert multi["lineage_kind"] == "multi_origin"
    assert multi["modification_status"] == "multi_origin_derivative"
    assert len(multi["origins"]) == 2
    assert {o["origin_role"] for o in multi["origins"]} == {"primary", "contributing"}


# -------------------------------------------- T01 & ST02: drift & pin/path checks

def test_isolated_one_line_fixture_change_detects_drift_and_invalidates_evidence() -> None:
    fixture = _fixture()
    target_id = fixture["drift_scenarios"]["one_line_change_target"]
    record, original_files = _demo_by_id(target_id)
    edited_files = dict(fixture["drift_scenarios"]["one_line_edited_files"])

    # Confirm the baseline passes first
    baseline = check_attribution_and_drift(record, original_files)
    assert baseline.passed is True
    assert baseline.evidence_valid is True

    # Apply the isolated one-line edit without updating attribution
    drifted = check_attribution_and_drift(record, edited_files)
    assert drifted.passed is False
    assert drifted.evidence_valid is False
    assert drifted.requires_review is True
    assert drifted.verification_status == "invalidated_pending_review"
    assert drifted.computed_vendored_digest != drifted.recorded_vendored_digest
    assert {f["code"] for f in drifted.findings} == {
        AttributionErrorCode.DIGEST_DRIFT_DETECTED.value
    }


def test_re_review_after_one_line_change_restores_evidence_only_when_approved() -> None:
    fixture = _fixture()
    record, original_files = _demo_by_id(fixture["drift_scenarios"]["one_line_change_target"])
    edited_files = dict(fixture["drift_scenarios"]["one_line_edited_files"])
    path = next(iter(edited_files))

    diff_digest = "sha256:" + hashlib.sha256(
        (original_files[path] + edited_files[path]).encode("utf-8")
    ).hexdigest()
    changed_files = [
        {
            "path": path,
            "change_summary": "Lowercase parsed tokens in isolated synthetic derivative.",
            "diff_digest": diff_digest,
            "retained_copyright_text": record["origins"][0]["retained_copyright_text"],
        }
    ]

    rejected = apply_review_update(
        record,
        edited_files,
        reviewer="compliance-reviewer-synthetic",
        reviewed_at="2026-06-02T10:00:00Z",
        review_decision="needs_more_evidence",
        updated_changed_files=changed_files,
        updated_local_modifications="Lowercase token normalization added locally.",
        updated_modification_status="modified_derivative",
    )
    rejected_result = check_attribution_and_drift(rejected, edited_files)
    assert rejected_result.passed is False
    assert rejected_result.evidence_valid is False
    assert rejected_result.verification_status == "unverified"
    assert rejected_result.requires_review is True

    approved = apply_review_update(
        record,
        edited_files,
        reviewer="compliance-reviewer-synthetic",
        reviewed_at="2026-06-02T10:05:00Z",
        review_decision="approved",
        updated_changed_files=changed_files,
        updated_local_modifications="Lowercase token normalization added locally.",
        updated_modification_status="modified_derivative",
    )
    approved_result = check_attribution_and_drift(approved, edited_files)
    assert approved_result.passed is True
    assert approved_result.evidence_valid is True
    assert approved_result.verification_status == "verified"
    assert approved_result.requires_review is False


def test_tracked_source_pin_change_without_attribution_update_invalidates_evidence() -> None:
    fixture = _fixture()
    record, files = _demo_by_id("synth-parser-verbatim")
    new_pin = fixture["drift_scenarios"]["updated_pinned_source_revision"]
    origin_id = record["origins"][0]["origin_id"]

    result = check_attribution_and_drift(
        record,
        files,
        tracked_source_pins={origin_id: new_pin},
    )
    assert result.passed is False
    assert result.evidence_valid is False
    assert result.verification_status == "invalidated_pending_review"
    assert any(
        f["code"] == AttributionErrorCode.SOURCE_PIN_DRIFT_DETECTED.value
        for f in result.findings
    )


def test_tracked_copied_path_change_without_attribution_update_invalidates_evidence() -> None:
    fixture = _fixture()
    record, files = _demo_by_id("synth-parser-verbatim")
    updated_paths = fixture["drift_scenarios"]["updated_copied_paths"]

    result = check_attribution_and_drift(
        record,
        files,
        tracked_copied_paths=updated_paths,
    )
    assert result.passed is False
    assert result.evidence_valid is False
    assert result.verification_status == "invalidated_pending_review"
    assert any(
        f["code"] == AttributionErrorCode.COPIED_PATH_DRIFT_DETECTED.value
        for f in result.findings
    )


# ---------------------------------------------- negative & boundary validations

@pytest.mark.parametrize(
    "bad_revision",
    ["main", "master", "HEAD", "latest", "v1.2.3", "1111111", "", "sha256:abcd"],
)
def test_mutable_or_short_source_revision_rejected(bad_revision: str) -> None:
    assert is_immutable_revision(bad_revision) is False
    record, files = _demo_by_id("synth-parser-verbatim")
    record["origins"][0]["source_revision"] = bad_revision
    res = check_attribution_and_drift(record, files)
    assert res.passed is False
    assert any(
        f["code"] == AttributionErrorCode.NON_IMMUTABLE_SOURCE_REVISION.value
        for f in res.findings
    )


def test_missing_copyright_and_license_reference_rejected() -> None:
    record, files = _demo_by_id("synth-parser-verbatim")
    record["origins"][0]["retained_copyright_text"] = ""
    record["origins"][0]["license_text_ref"] = ""
    record["origins"][0]["license_text_digest"] = "not-a-digest"

    codes = {f["code"] for f in validate_attribution_record(record)}
    assert AttributionErrorCode.MISSING_COPYRIGHT_RETENTION.value in codes
    assert AttributionErrorCode.MISSING_LICENSE_TEXT_REFERENCE.value in codes
    assert check_attribution_and_drift(record, files).evidence_valid is False


def test_verbatim_claiming_changed_files_or_digest_mismatch_rejected() -> None:
    record, _ = _demo_by_id("synth-parser-verbatim")
    record["changed_files"] = [
        {
            "path": "third_party/synthetic/synth-parser/parser.py",
            "change_summary": "Unrecorded tweak",
            "diff_digest": "sha256:" + "0" * 64,
            "retained_copyright_text": "Copyright (c) 2026 Synthetic Upstream Authors",
        }
    ]
    record["local_modifications"] = "tweak"
    record["recorded_vendored_digest"] = "sha256:" + "a" * 64
    record["review_record"]["reviewed_digest"] = record["recorded_vendored_digest"]

    codes = {f["code"] for f in validate_attribution_record(record)}
    assert AttributionErrorCode.VERBATIM_MODIFICATION_MISMATCH.value in codes


def test_derivative_missing_changed_files_or_diff_digest_rejected() -> None:
    record, _ = _demo_by_id("synth-telemetry-derivative")
    record["changed_files"] = []
    record["local_modifications"] = "none"
    codes = {f["code"] for f in validate_attribution_record(record)}
    assert AttributionErrorCode.MISSING_MODIFICATION_DETAILS.value in codes


def test_multi_origin_with_single_origin_or_missing_primary_rejected() -> None:
    record, _ = _demo_by_id("synth-bridge-multi-origin")
    record["origins"] = [record["origins"][1]]  # only contributing, count=1
    codes = {f["code"] for f in validate_attribution_record(record)}
    assert AttributionErrorCode.INCOMPLETE_MULTI_ORIGIN_LINEAGE.value in codes


def test_unverified_fields_conflict_with_verified_status_rejected() -> None:
    record, files = _demo_by_id("synth-parser-verbatim")
    record["unverified_fields"] = ["license_text_digest"]
    res = check_attribution_and_drift(record, files)
    assert res.passed is False
    assert res.evidence_valid is False
    assert res.unverified_fields == ("license_text_digest",)
    assert any(
        f["code"] == AttributionErrorCode.UNVERIFIED_FIELDS_CLAIM_CONFLICT.value
        for f in res.findings
    )


@pytest.mark.parametrize("bad_collection", ["user_data", "hardware_catalog", "unknown"])
def test_collection_boundary_rejects_non_software_catalog(bad_collection: str) -> None:
    record, _ = _demo_by_id("synth-parser-verbatim")
    record["source_collection"] = bad_collection
    with pytest.raises(AttributionError) as exc_info:
        require_valid_attribution_record(record)
    assert exc_info.value.code is AttributionErrorCode.COLLECTION_BOUNDARY_VIOLATION
    assert exc_info.value.to_sanitized_dict()["details"] == {}


@pytest.mark.parametrize(
    "forbidden_key",
    ["tenant_id", "device_id", "serial_number", "api_key", "token"],
)
def test_collection_boundary_rejects_userdata_or_secret_keys(forbidden_key: str) -> None:
    record, _ = _demo_by_id("synth-parser-verbatim")
    record["origins"][0][forbidden_key] = "synthetic-forbidden-value"
    codes = {f["code"] for f in validate_attribution_record(record)}
    assert AttributionErrorCode.COLLECTION_BOUNDARY_VIOLATION.value in codes


def test_non_passive_execution_mode_rejected() -> None:
    record, _ = _demo_by_id("synth-parser-verbatim")
    record["execution_mode"] = "active_compute"
    codes = {f["code"] for f in validate_attribution_record(record)}
    assert AttributionErrorCode.COMPUTE_OPT_IN_REQUIRED.value in codes


@pytest.mark.parametrize(
    "bad_path",
    ["../outside.py", "/etc/passwd", "dir\\win.py", "", "./rel.py"],
)
def test_invalid_copied_paths_rejected_in_digest_and_validation(bad_path: str) -> None:
    with pytest.raises(AttributionError) as exc_info:
        compute_vendored_digest({bad_path: "synthetic\n"})
    assert exc_info.value.code is AttributionErrorCode.INVALID_COPIED_PATH

    record, _ = _demo_by_id("synth-parser-verbatim")
    record["copied_paths"] = [bad_path]
    codes = {f["code"] for f in validate_attribution_record(record)}
    assert AttributionErrorCode.INVALID_COPIED_PATH.value in codes


def test_canonical_digest_normalizes_crlf_and_stays_sensitive_to_content() -> None:
    lf_digest = compute_vendored_digest({"a/file.py": "line1\nline2\n"})
    crlf_digest = compute_vendored_digest({"a/file.py": "line1\r\nline2\r\n"})
    edited_digest = compute_vendored_digest({"a/file.py": "line1\nline2-edited\n"})
    assert lf_digest == crlf_digest
    assert lf_digest != edited_digest
