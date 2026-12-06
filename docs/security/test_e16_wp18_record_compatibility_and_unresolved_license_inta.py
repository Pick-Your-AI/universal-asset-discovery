"""Offline contract tests for compatibility and unresolved license intake (#1220).

Covers UAD-E16-WP18 (#1204), UAD-E16-WP18-T01 (#1220),
UAD-E16-WP18-T01-ST01 (#1249), and UAD-E16-WP18-T01-ST02 (#1250) using
Python 3.12+ stdlib + pytest with zero network calls and synthetic fixtures only.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import sys

import pytest

HERE = Path(__file__).resolve().parent  # docs/security
ROOT = HERE.parents[1]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

MODULE_PATH = HERE / "e16_wp18_record_compatibility_and_unresolved_license_inta.py"
SPEC = importlib.util.spec_from_file_location(
    "e16_wp18_record_compatibility_and_unresolved_license_inta",
    MODULE_PATH,
)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MOD
SPEC.loader.exec_module(MOD)

InMemoryLicenseIntakeStore = MOD.InMemoryLicenseIntakeStore
LicenseErrorCode = MOD.LicenseErrorCode
LicenseIntakeError = MOD.LicenseIntakeError
classify_license_evidence = MOD.classify_license_evidence
parse_approval_transitions_from_doc = MOD.parse_approval_transitions_from_doc
parse_compatibility_rules_from_doc = MOD.parse_compatibility_rules_from_doc
parse_evidence_table_from_doc = MOD.parse_evidence_table_from_doc

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "licenses.json"
SECURITY_TESTS_FIXTURE = ROOT / "tests" / "fixtures" / "security" / "security-tests.json"
DOC_PATH = HERE / "licenses.md"


def _spec() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _doc() -> str:
    return DOC_PATH.read_text(encoding="utf-8")


def _record_by_id(spec: dict, evidence_id: str) -> dict:
    for rec in spec["intake_records"]:
        if rec["evidence_id"] == evidence_id:
            return copy.deepcopy(rec)
    raise KeyError(evidence_id)


def _collect_keys(obj: object, out: set[str]) -> None:
    if isinstance(obj, dict):
        for key, value in obj.items():
            out.add(str(key).lower())
            _collect_keys(value, out)
    elif isinstance(obj, list):
        for item in obj:
            _collect_keys(item, out)


# --------------------------------------------------- fixture & doc-sync


def test_fixture_is_synthetic_and_free_of_forbidden_keys() -> None:
    spec = _spec()
    assert spec["synthetic_only"] is True
    assert spec["contains_real_pii_or_serials"] is False
    rendered = json.dumps(spec)
    for marker in ("BEGIN PRIVATE KEY", "AKIA", "ghp_", "eyJ"):
        assert marker not in rendered, marker

    sec_spec = json.loads(SECURITY_TESTS_FIXTURE.read_text(encoding="utf-8"))
    forbidden_keys = {
        str(k).lower()
        for k in sec_spec["controls"]["secret_redaction"]["forbidden_key_names"]
    }
    found_keys: set[str] = set()
    _collect_keys(spec, found_keys)
    assert not (forbidden_keys & found_keys)


def test_doc_sync_evidence_table_compatibility_rules_and_transitions() -> None:
    spec = _spec()
    doc = _doc()
    assert parse_evidence_table_from_doc(doc) == spec["evidence_table"]
    assert parse_compatibility_rules_from_doc(doc) == spec["compatibility_rules"]
    assert parse_approval_transitions_from_doc(doc) == spec["approval_transitions"]


def test_evidence_table_covers_unknown_obsolete_and_conflicting_and_keeps_facts_separate() -> None:
    spec = _spec()
    conditions = {row["evidence_condition"] for row in spec["evidence_table"]}
    assert {
        "permissive_verified",
        "conflicting_dual_expression",
        "missing_license_text",
        "unknown_expression",
        "obsolete_expression",
        "copyleft_compatible",
    } <= conditions

    for row in spec["evidence_table"]:
        assert row["component_id"]
        assert row["version"]
        assert row["platform"]
        assert row["distribution_use"] in spec["distribution_uses"]
        assert row["source_ref"]
        assert row["decision_owner"]
        # Catalog fact rows never start cleared for release redistribution.
        assert row["release_gate_status"] == "hold"
        assert row["concluded_expression"] == "unknown"

    for rule in spec["compatibility_rules"]:
        assert rule["auto_clear_allowed"] is False
        assert rule["requires_authorized_approval"] is True
        assert rule["concluded_fallback"] == "unknown"


# --------------------------------------------------- intake & classification


def test_intake_records_classify_as_expected_without_permissive_default() -> None:
    spec = _spec()
    store = InMemoryLicenseIntakeStore(spec)
    for raw in spec["intake_records"]:
        stored = store.ingest(raw)
        assert stored["evidence_condition"] == raw["expected_condition"], raw["evidence_id"]
        assert stored["concluded_license"]["status"] == raw["expected_initial_concluded_status"]
        assert stored["concluded_license"]["expression"] is None
        assert stored["release_gate_status"] == raw["expected_initial_gate_status"]
        assert stored["source_collection"] == "software_catalog"
        assert stored["source_lineage"] == raw["source_lineage"]


def test_synthetic_permissive_starts_held_and_requires_explicit_review_and_clearance() -> None:
    spec = _spec()
    store = InMemoryLicenseIntakeStore(spec)
    perm = _record_by_id(spec, "lic-synth-0001")
    stored = store.ingest(perm)
    assert stored["declared_license"]["expression"] == "MIT"
    assert stored["detected_license"]["expressions"] == ["MIT"]
    assert stored["concluded_license"]["status"] == "unknown"
    assert stored["approval_state"] == "evidence_pending"
    assert stored["release_gate_status"] == "hold"

    verdict_before = store.evaluate_release_gate(
        "lic-synth-0001", evaluation_time_utc="2026-06-02T00:00:00Z"
    )
    assert verdict_before.cleared is False
    assert verdict_before.gate_status == "hold"
    assert verdict_before.catalog_fact_preserved is True

    store.transition_approval(
        "lic-synth-0001",
        to_state="compatibility_review",
        issuer_id="reviewer-synth-01",
        issuer_role="release_ops_reviewer",
        issued_at="2026-06-01T11:00:00Z",
    )
    concluded = store.record_conclusion(
        "lic-synth-0001",
        concluded_expression="MIT",
        reviewer_id="officer-synth-01",
        reviewer_role="license_compliance_officer",
        concluded_at="2026-06-01T11:30:00Z",
    )
    assert concluded["concluded_license"]["expression"] == "MIT"
    assert concluded["concluded_license"]["status"] == "concluded"
    # Declared and detected facts remain intact and unmutated.
    assert concluded["declared_license"] == perm["declared_license"]
    assert concluded["detected_license"] == perm["detected_license"]
    # Even after conclusion, release gate stays on hold until cleared.
    assert concluded["release_gate_status"] == "hold"

    cleared = store.transition_approval(
        "lic-synth-0001",
        to_state="cleared",
        issuer_id="officer-synth-01",
        issuer_role="license_compliance_officer",
        issued_at="2026-06-01T12:00:00Z",
        expires_at="2026-09-01T00:00:00Z",
    )
    assert cleared["approval_state"] == "cleared"
    assert cleared["release_gate_status"] == "cleared"

    verdict_after = store.evaluate_release_gate(
        "lic-synth-0001", evaluation_time_utc="2026-06-02T00:00:00Z"
    )
    assert verdict_after.cleared is True
    assert verdict_after.gate_status == "cleared"
    assert verdict_after.reason_code == "release_gate_cleared"


def test_conflicting_dual_expression_and_declared_detected_mismatch_produce_unknown_hold() -> None:
    spec = _spec()
    store = InMemoryLicenseIntakeStore(spec)
    dual = _record_by_id(spec, "lic-synth-0002")
    stored_dual = store.ingest(dual)
    assert stored_dual["evidence_condition"] == "conflicting_dual_expression"
    assert stored_dual["concluded_license"]["status"] == "unknown"
    assert stored_dual["release_gate_status"] == "hold"

    # Declared MIT vs single detected GPL-3.0-only also produces conflicting_dual_expression.
    mismatch = _record_by_id(spec, "lic-synth-0001")
    mismatch["evidence_id"] = "lic-synth-mismatch-01"
    mismatch["component_id"] = "comp-synth-mismatch-01"
    mismatch["detected_license"]["expressions"] = ["GPL-3.0-only"]
    stored_mismatch = store.ingest(mismatch)
    assert stored_mismatch["evidence_condition"] == "conflicting_dual_expression"
    assert stored_mismatch["concluded_license"]["status"] == "unknown"
    assert stored_mismatch["release_gate_status"] == "hold"


def test_missing_text_case_produces_unknown_hold_and_blocks_conclusion() -> None:
    spec = _spec()
    store = InMemoryLicenseIntakeStore(spec)
    missing = _record_by_id(spec, "lic-synth-0003")
    stored = store.ingest(missing)
    assert stored["evidence_condition"] == "missing_license_text"
    assert stored["concluded_license"]["status"] == "unknown"
    assert stored["release_gate_status"] == "hold"
    assert "source_lineage.license_text_ref" in stored["unverified_fields"]

    with pytest.raises(LicenseIntakeError) as exc_info:
        store.record_conclusion(
            "lic-synth-0003",
            concluded_expression="BSD-3-Clause",
            reviewer_id="officer-synth-01",
            reviewer_role="license_compliance_officer",
            concluded_at="2026-06-01T12:00:00Z",
        )
    assert exc_info.value.code is LicenseErrorCode.MISSING_LICENSE_TEXT


def test_obsolete_and_marketing_label_cases_fail_closed_to_unknown_hold() -> None:
    spec = _spec()
    for expr in spec["obsolete_spdx_ids"]:
        cond, unverified = classify_license_evidence(
            {"expression": expr, "status": "present"},
            {"expressions": [expr], "status": "single", "license_text_present": True},
            {"license_text_ref": "license-text://synthetic/obsolete/COPYING"},
            spec,
        )
        assert cond == "obsolete_expression", expr
        assert "detected_license.expressions" in unverified

    store = InMemoryLicenseIntakeStore(spec)
    obsolete_rec = store.ingest(_record_by_id(spec, "lic-synth-0005"))
    assert obsolete_rec["concluded_license"]["status"] == "unknown"
    assert obsolete_rec["release_gate_status"] == "hold"

    marketing_rec = store.ingest(_record_by_id(spec, "lic-synth-0006"))
    assert marketing_rec["concluded_license"]["status"] == "unknown"
    assert marketing_rec["release_gate_status"] == "hold"


def test_per_component_version_platform_isolation_and_duplicate_rejection() -> None:
    spec = _spec()
    store = InMemoryLicenseIntakeStore(spec)
    linux_rec = _record_by_id(spec, "lic-synth-0001")
    darwin_rec = copy.deepcopy(linux_rec)
    darwin_rec["evidence_id"] = "lic-synth-0001-darwin"
    darwin_rec["platform"] = "darwin-arm64"

    store.ingest(linux_rec)
    stored_darwin = store.ingest(darwin_rec)
    assert stored_darwin["platform"] == "darwin-arm64"

    dup_key = copy.deepcopy(linux_rec)
    dup_key["evidence_id"] = "lic-synth-0001-dup"
    with pytest.raises(LicenseIntakeError) as exc_info:
        store.ingest(dup_key)
    assert exc_info.value.code is LicenseErrorCode.DUPLICATE_EVIDENCE


# --------------------------------------------------- boundaries & rejections


@pytest.mark.parametrize(
    "bad_collection",
    ["user_data", "hardware_catalog", ""],
)
def test_collection_boundary_rejects_non_software_catalog(bad_collection: str) -> None:
    spec = _spec()
    store = InMemoryLicenseIntakeStore(spec)
    rec = _record_by_id(spec, "lic-synth-0001")
    rec["source_collection"] = bad_collection
    with pytest.raises(LicenseIntakeError) as exc_info:
        store.ingest(rec)
    assert exc_info.value.code is LicenseErrorCode.COLLECTION_BOUNDARY_VIOLATION


@pytest.mark.parametrize(
    "forbidden_key",
    ["tenant_id", "device_id", "installation_id", "serial_number", "user_id", "api_key"],
)
def test_forbidden_user_device_or_secret_keys_rejected_at_any_depth(forbidden_key: str) -> None:
    spec = _spec()
    store = InMemoryLicenseIntakeStore(spec)
    rec = _record_by_id(spec, "lic-synth-0001")
    rec["source_lineage"][forbidden_key] = "synthetic-forbidden-value"
    with pytest.raises(LicenseIntakeError) as exc_info:
        store.ingest(rec)
    assert exc_info.value.code is LicenseErrorCode.FORBIDDEN_PAYLOAD_FIELD
    sanitized = exc_info.value.to_sanitized_dict()
    assert sanitized["details"] == {}


def test_pre_cleared_intake_and_compute_without_opt_in_rejected() -> None:
    spec = _spec()
    store = InMemoryLicenseIntakeStore(spec)

    pre_cleared = _record_by_id(spec, "lic-synth-0001")
    pre_cleared["approval_state"] = "cleared"
    with pytest.raises(LicenseIntakeError) as exc_info:
        store.ingest(pre_cleared)
    assert exc_info.value.code is LicenseErrorCode.AUTO_CLEARANCE_FORBIDDEN

    compute_rec = _record_by_id(spec, "lic-synth-0007")
    compute_rec["compute_opt_in_required"] = False
    with pytest.raises(LicenseIntakeError) as exc_info:
        store.ingest(compute_rec)
    assert exc_info.value.code is LicenseErrorCode.INVALID_SCHEMA


# --------------------------------------------------- approval-state progression & gate


def test_negative_gate_cases_including_no_issuer_unknown_and_expired_cannot_clear() -> None:
    spec = _spec()
    store = InMemoryLicenseIntakeStore(spec)
    for case in spec["negative_gate_cases"]:
        verdict = store.evaluate_release_gate(
            case["entry"], evaluation_time_utc=case["evaluation_time_utc"]
        )
        assert verdict.cleared is case["expected_cleared"], case["case_id"]
        assert verdict.gate_status == case["expected_gate_status"], case["case_id"]
        assert verdict.reason_code == case["expected_reason_code"], case["case_id"]


def test_transition_rejects_missing_issuer_unauthorized_role_and_invalid_jumps() -> None:
    spec = _spec()
    store = InMemoryLicenseIntakeStore(spec)
    store.ingest(_record_by_id(spec, "lic-synth-0001"))

    # Cannot skip compatibility_review to clear directly.
    with pytest.raises(LicenseIntakeError) as skip_exc:
        store.transition_approval(
            "lic-synth-0001",
            to_state="cleared",
            issuer_id="officer-synth-01",
            issuer_role="license_compliance_officer",
            issued_at="2026-06-01T11:00:00Z",
            expires_at="2026-09-01T00:00:00Z",
        )
    assert skip_exc.value.code is LicenseErrorCode.INVALID_TRANSITION

    # Missing issuer fails closed.
    with pytest.raises(LicenseIntakeError) as no_issuer_exc:
        store.transition_approval(
            "lic-synth-0001",
            to_state="compatibility_review",
            issuer_id="",
            issuer_role="release_ops_reviewer",
            issued_at="2026-06-01T11:00:00Z",
        )
    assert no_issuer_exc.value.code is LicenseErrorCode.MISSING_ISSUER

    # Move into compatibility_review with authorized reviewer.
    store.transition_approval(
        "lic-synth-0001",
        to_state="compatibility_review",
        issuer_id="reviewer-synth-01",
        issuer_role="release_ops_reviewer",
        issued_at="2026-06-01T11:00:00Z",
    )

    # release_ops_reviewer cannot grant cleared or authorized_exception.
    with pytest.raises(LicenseIntakeError) as role_exc:
        store.transition_approval(
            "lic-synth-0001",
            to_state="cleared",
            issuer_id="reviewer-synth-01",
            issuer_role="release_ops_reviewer",
            issued_at="2026-06-01T11:30:00Z",
            expires_at="2026-09-01T00:00:00Z",
        )
    assert role_exc.value.code is LicenseErrorCode.UNAUTHORIZED_ROLE

    # Cannot clear while concluded_license is still unknown.
    with pytest.raises(LicenseIntakeError) as unresolved_exc:
        store.transition_approval(
            "lic-synth-0001",
            to_state="cleared",
            issuer_id="officer-synth-01",
            issuer_role="license_compliance_officer",
            issued_at="2026-06-01T11:30:00Z",
            expires_at="2026-09-01T00:00:00Z",
        )
    assert unresolved_exc.value.code is LicenseErrorCode.UNRESOLVED_LICENSE


def test_authorized_exception_progression_expiry_boundary_and_rejection() -> None:
    spec = _spec()
    store = InMemoryLicenseIntakeStore(spec)
    store.ingest(_record_by_id(spec, "lic-synth-0005"))  # obsolete GPL-2.0+

    store.transition_approval(
        "lic-synth-0005",
        to_state="compatibility_review",
        issuer_id="reviewer-synth-01",
        issuer_role="release_ops_reviewer",
        issued_at="2026-06-01T11:00:00Z",
    )

    # Missing rationale or exception_scope fails closed.
    with pytest.raises(LicenseIntakeError) as rationale_exc:
        store.transition_approval(
            "lic-synth-0005",
            to_state="authorized_exception",
            issuer_id="counsel-synth-01",
            issuer_role="legal_counsel",
            issued_at="2026-06-01T11:15:00Z",
            expires_at="2026-06-15T00:00:00Z",
            rationale="",
            exception_scope="linux-arm64:linked_library",
        )
    assert rationale_exc.value.code is LicenseErrorCode.MISSING_RATIONALE

    exc_rec = store.transition_approval(
        "lic-synth-0005",
        to_state="authorized_exception",
        issuer_id="counsel-synth-01",
        issuer_role="legal_counsel",
        issued_at="2026-06-01T11:15:00Z",
        expires_at="2026-06-15T00:00:00Z",
        rationale="Temporary exception while upstream updates SPDX header to GPL-2.0-or-later",
        exception_scope="linux-arm64:linked_library",
    )
    assert exc_rec["approval_state"] == "authorized_exception"
    assert exc_rec["release_gate_status"] == "hold"

    # Authorized exception alone does not clear release gate.
    gate_during_exc = store.evaluate_release_gate(
        "lic-synth-0005", evaluation_time_utc="2026-06-05T00:00:00Z"
    )
    assert gate_during_exc.cleared is False
    assert gate_during_exc.gate_status == "hold"

    # Conclude license after verifying copying text, then clear before exception expires.
    store.record_conclusion(
        "lic-synth-0005",
        concluded_expression="GPL-2.0-only",
        reviewer_id="counsel-synth-01",
        reviewer_role="legal_counsel",
        concluded_at="2026-06-02T09:00:00Z",
    )
    store.transition_approval(
        "lic-synth-0005",
        to_state="cleared",
        issuer_id="counsel-synth-01",
        issuer_role="legal_counsel",
        issued_at="2026-06-02T10:00:00Z",
        expires_at="2026-06-15T00:00:00Z",
    )

    # 1 second before expiry: cleared; exact boundary and after: expired -> hold.
    assert (
        store.evaluate_release_gate(
            "lic-synth-0005", evaluation_time_utc="2026-06-14T23:59:59Z"
        ).cleared
        is True
    )
    exact_boundary = store.evaluate_release_gate(
        "lic-synth-0005", evaluation_time_utc="2026-06-15T00:00:00Z"
    )
    assert exact_boundary.cleared is False
    assert exact_boundary.gate_status == "hold"
    assert exact_boundary.reason_code == "expired_approval"

    # Revoking a cleared record transitions to terminal rejected.
    rejected = store.transition_approval(
        "lic-synth-0005",
        to_state="rejected",
        issuer_id="counsel-synth-01",
        issuer_role="legal_counsel",
        issued_at="2026-06-10T00:00:00Z",
        rationale="Incompatible distribution terms discovered",
    )
    assert rejected["approval_state"] == "rejected"
    assert rejected["release_gate_status"] == "blocked"
    assert len(rejected["transition_history"]) == 4

    verdict_rejected = store.evaluate_release_gate(
        "lic-synth-0005", evaluation_time_utc="2026-06-11T00:00:00Z"
    )
    assert verdict_rejected.cleared is False
    assert verdict_rejected.gate_status == "blocked"

    # Rejected is terminal; cannot transition back to cleared.
    with pytest.raises(LicenseIntakeError) as term_exc:
        store.transition_approval(
            "lic-synth-0005",
            to_state="cleared",
            issuer_id="counsel-synth-01",
            issuer_role="legal_counsel",
            issued_at="2026-06-11T00:00:00Z",
            expires_at="2026-09-01T00:00:00Z",
        )
    assert term_exc.value.code is LicenseErrorCode.INVALID_TRANSITION


def test_expired_authorized_exception_cannot_transition_to_cleared() -> None:
    spec = _spec()
    store = InMemoryLicenseIntakeStore(spec)
    store.ingest(_record_by_id(spec, "lic-synth-0005"))
    store.transition_approval(
        "lic-synth-0005",
        to_state="compatibility_review",
        issuer_id="reviewer-synth-01",
        issuer_role="release_ops_reviewer",
        issued_at="2026-06-01T11:00:00Z",
    )
    store.transition_approval(
        "lic-synth-0005",
        to_state="authorized_exception",
        issuer_id="counsel-synth-01",
        issuer_role="legal_counsel",
        issued_at="2026-06-01T11:15:00Z",
        expires_at="2026-06-05T00:00:00Z",
        rationale="Short exception window",
        exception_scope="linux-arm64:linked_library",
    )
    store.record_conclusion(
        "lic-synth-0005",
        concluded_expression="GPL-2.0-only",
        reviewer_id="counsel-synth-01",
        reviewer_role="legal_counsel",
        concluded_at="2026-06-06T00:00:00Z",
    )
    with pytest.raises(LicenseIntakeError) as exp_exc:
        store.transition_approval(
            "lic-synth-0005",
            to_state="cleared",
            issuer_id="counsel-synth-01",
            issuer_role="legal_counsel",
            issued_at="2026-06-06T00:00:00Z",
            expires_at="2026-09-01T00:00:00Z",
        )
    assert exp_exc.value.code is LicenseErrorCode.EXPIRED_APPROVAL
