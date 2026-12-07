"""Offline contract tests for UAD-E18-WP20-T01 (#1362).

Verifies synthetic permission decisions (positive, missing, expired, revoked,
cross-tenant, demoted, fail-closed), safe initialization defaults with zero
external I/O, agreement with repository policy fixtures, consent passive-vs-
compute boundaries, audit redaction omitting test-only sensitive markers,
PostgreSQL three-collection separation, and explicit unsupported-input
recording.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from typing import Any
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

VERIFIER_PATH = ROOT / "tests" / "contracts" / "e18_wp20_verify_synthetic_permission_deci.py"
FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "security" / "e18-wp20-synthetic-policy-contracts.json"
)
AUTHORIZATION_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "authorization.json"

LOCAL_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)


def _load_verifier() -> Any:
    name = "e18_wp20_verify_synthetic_permission_deci"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, VERIFIER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


v = _load_verifier()
FIXTURE_TEXT = FIXTURE_PATH.read_text(encoding="utf-8")
FIXTURE: dict[str, Any] = json.loads(FIXTURE_TEXT)
AUTHORIZATION_FIXTURE: dict[str, Any] = json.loads(
    AUTHORIZATION_FIXTURE_PATH.read_text(encoding="utf-8")
)


def _fresh_verifier(execution_grade: str = "offline-synthetic") -> Any:
    return v.SyntheticPolicyContractVerifier(
        fixture=FIXTURE,
        authorization_fixture=AUTHORIZATION_FIXTURE,
        execution_grade=execution_grade,
    )


# ---------------------------------------------------------------------------
# 1. Fixture hygiene, repo invariants, and safe synthetic-only scope
# ---------------------------------------------------------------------------


def test_fixture_hygiene_and_repo_invariants() -> None:
    assert FIXTURE["work_item"] == "UAD-E18-WP20-T01"
    assert FIXTURE["issue"] == 1362
    assert FIXTURE["parent_work_item"] == "UAD-E18-WP20"
    assert FIXTURE["parent_issue"] == 1341
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["no_adversarial_workflows"] is True
    assert FIXTURE["no_live_target_tests"] is True
    assert FIXTURE["passive_discovery_only"] is True
    assert FIXTURE["compute_opt_in_granted"] is False
    assert FIXTURE["operational_approval_granted"] is False
    assert set(FIXTURE["allowed_execution_grades"]) == set(v.ALLOWED_EXECUTION_GRADES)

    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert LOCAL_PATH_RE.search(FIXTURE_TEXT) is None
    assert LOCAL_PATH_RE.search(VERIFIER_PATH.read_text(encoding="utf-8")) is None

    # Fixture JSON must carry zero forbidden key names or sensitive marker keys at any depth.
    leaks = v.audit_output_contains_sensitive_markers(FIXTURE, allow_operator_fields=True)
    assert leaks == [], leaks


# ---------------------------------------------------------------------------
# 2. Safe initialization defaults & zero external I/O recorder (T01 + ST01)
# ---------------------------------------------------------------------------


def test_safe_initialization_defaults_deny_by_default_with_zero_external_io() -> None:
    verifier = _fresh_verifier()
    with v.FixtureIoRecorder() as recorder:
        results = verifier.check_safe_initialization_defaults(recorder)

    assert recorder.external_io_count == 0
    assert recorder.network_attempts == []
    assert recorder.subprocess_attempts == []
    assert recorder.credential_file_reads == []
    assert recorder.production_endpoint_calls == []

    expected_checks = FIXTURE["safe_initialization_defaults"]["checks"]
    assert len(results) == len(expected_checks)
    for actual, expected in zip(results, expected_checks):
        assert actual["check_id"] == expected["check_id"]
        assert actual["decision"] == expected["expected_decision"]
        assert actual["reason"] == expected["expected_reason"]
        if "expected_code" in expected:
            assert actual["code"] == expected["expected_code"]
    assert recorder.missing_permission_reason_codes == [
        c["expected_reason"] for c in expected_checks
    ]


def test_fixture_io_recorder_blocks_and_records_external_io_attempts() -> None:
    with v.FixtureIoRecorder() as recorder:
        with pytest.raises(PermissionError, match="external network disabled"):
            socket.create_connection(("192.0.2.10", 443), timeout=1)
        with pytest.raises(PermissionError, match="external network disabled"):
            urllib.request.urlopen("https://prod.example.invalid/api/v1/health")
        with pytest.raises(PermissionError, match="subprocess execution disabled"):
            subprocess.run(["echo", "synthetic"], check=False)
        with pytest.raises(PermissionError, match="credential file read blocked"):
            open("/tmp/synthetic-id_rsa.pem", encoding="utf-8")

    assert recorder.external_io_count == 6
    assert len(recorder.network_attempts) == 2
    assert len(recorder.production_endpoint_calls) == 2
    assert len(recorder.subprocess_attempts) == 1
    assert len(recorder.credential_file_reads) == 1


# ---------------------------------------------------------------------------
# 3. Table-driven permission decisions (positive, missing, expired, revoked)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    FIXTURE["table_driven_permission_cases"],
    ids=[c["case_id"] for c in FIXTURE["table_driven_permission_cases"]],
)
def test_table_driven_permission_decision(case: dict[str, Any]) -> None:
    verifier = _fresh_verifier()
    with v.FixtureIoRecorder() as recorder:
        result = verifier.evaluate_permission_case(case)

    assert recorder.external_io_count == 0
    assert result.decision == case["expected_decision"], result
    assert result.code == case["expected_code"], result
    assert result.reason == case["expected_reason"], result

    if result.decision == "denied":
        assert result.problem_document is not None
        assert result.problem_document["details"] == {}
        rendered = json.dumps(result.problem_document)
        assert result.reason not in rendered
        assert v.audit_output_contains_sensitive_markers(result.problem_document) == []
    else:
        assert result.problem_document is None


def test_cross_tenant_and_missing_object_render_byte_identical_404_envelopes() -> None:
    verifier = _fresh_verifier()
    cases_by_id = {c["case_id"]: c for c in FIXTURE["table_driven_permission_cases"]}
    foreign = verifier.evaluate_permission_case(
        cases_by_id["neg_cross_tenant_member_read_returns_404"]
    )
    missing = verifier.evaluate_permission_case(
        cases_by_id["neg_missing_object_returns_identical_404"]
    )
    admin_foreign = verifier.evaluate_permission_case(
        cases_by_id["neg_cross_tenant_admin_delete_returns_404"]
    )

    assert foreign.code == missing.code == admin_foreign.code == "UAD_RESOURCE_NOT_FOUND"
    assert foreign.problem_document == missing.problem_document == admin_foreign.problem_document


def test_agreement_with_repository_authorization_policy_fixture() -> None:
    verifier = _fresh_verifier()
    verified_count = verifier.verify_authorization_fixture_alignment()
    assert verified_count == len(AUTHORIZATION_FIXTURE["cases"])
    assert verified_count >= 40


# ---------------------------------------------------------------------------
# 4. Consent policy & passive-discovery vs compute-participation boundary
# ---------------------------------------------------------------------------


def test_consent_policy_and_passive_vs_compute_separation() -> None:
    verifier = _fresh_verifier()
    verified_count = verifier.verify_consent_policy()
    assert verified_count == len(FIXTURE["consent_policy"]["cases"])


# ---------------------------------------------------------------------------
# 5. Audit redaction, sensitive-marker omission, and role/tenant isolation
# ---------------------------------------------------------------------------


def test_audit_redaction_and_role_tenant_isolation() -> None:
    verifier = _fresh_verifier()
    summary = verifier.verify_audit_redaction_and_isolation()
    assert summary["clean_events_appended"] == len(FIXTURE["audit_redaction"]["clean_events"])
    assert summary["exported_alpha_count"] == 2
    assert summary["rejected_markers"] == len(FIXTURE["audit_redaction"]["sensitive_marker_names"])
    assert summary["redacted_markers"] == len(FIXTURE["audit_redaction"]["sensitive_marker_names"])


def test_audit_redaction_strips_inline_secret_shapes_and_operator_fields() -> None:
    verifier = _fresh_verifier()
    sink = v.audit_mod.InMemoryAuditSink(verifier.audit_spec)
    writer = v.audit_mod.AuditPrincipal(
        role="audit_writer_service",
        actor_id="synthetic-writer-01",
    )

    # Construct synthetic secret-shaped strings dynamically so static fixtures hold none.
    synthetic_inline_samples = [
        "-----BEGIN " + "SYNTHETIC PRIVATE KEY-----",
        "ghp_" + "syntheticTestOnly0000000000001",
        "AKIA" + "0000SYNTHETIC001",
        "eyJ" + "syntheticHdr00.eyJ" + "syntheticPay00.syntheticSig00",
    ]

    base = copy.deepcopy(FIXTURE["audit_redaction"]["clean_events"][0])
    for idx, sample in enumerate(synthetic_inline_samples):
        tainted = copy.deepcopy(base)
        tainted["event_id"] = f"99999999-9999-4999-8999-99999999100{idx}"
        tainted["metadata"]["diagnostic_note"] = f"prefix {sample} suffix"

        with pytest.raises(v.audit_mod.AuditError) as exc_info:
            sink.append(writer, tainted)
        assert exc_info.value.code == v.audit_mod.AuditErrorCode.FORBIDDEN_PAYLOAD_FIELD
        assert sample not in json.dumps(exc_info.value.to_sanitized_dict())

        sanitized = v.redact_audit_output(tainted, include_operator_fields=False)
        assert sanitized["metadata"]["diagnostic_note"] == "[REDACTED]"
        assert "operator_metadata" not in sanitized
        assert sample not in json.dumps(sanitized)
        assert v.audit_output_contains_sensitive_markers(sanitized) == []


def test_audit_operator_access_requires_opt_in_and_logs_remain_immutable() -> None:
    verifier = _fresh_verifier()
    sink = v.audit_mod.InMemoryAuditSink(verifier.audit_spec)
    writer = v.audit_mod.AuditPrincipal(role="audit_writer_service", actor_id="synthetic-writer")
    for event in FIXTURE["audit_redaction"]["clean_events"]:
        sink.append(writer, event)

    operator_no_opt_in = v.audit_mod.AuditPrincipal(
        role="audit_operator_reader",
        actor_id="synthetic-operator",
        opt_in_signed=False,
    )
    with pytest.raises(v.audit_mod.AuditError) as exc_info:
        sink.query(operator_no_opt_in)
    assert exc_info.value.code == v.audit_mod.AuditErrorCode.OPERATOR_OPT_IN_REQUIRED

    operator_opted_in = v.audit_mod.AuditPrincipal(
        role="audit_operator_reader",
        actor_id="synthetic-operator",
        opt_in_signed=True,
    )
    all_records = sink.query(operator_opted_in)
    assert len(all_records) == 3
    assert any("operator_metadata" in rec for rec in all_records)

    reader_alpha = v.audit_mod.AuditPrincipal(
        role="tenant_audit_reader",
        actor_id="synthetic-reader-alpha",
        tenant_id=FIXTURE["tenants"]["tenant_alpha"],
    )
    tenant_records = sink.query(reader_alpha)
    assert len(tenant_records) == 2
    for rec in tenant_records:
        assert "operator_metadata" not in rec
        assert v.audit_output_contains_sensitive_markers(rec) == []

    # Ordinary tenant member and collector cannot read audit logs; no role can edit/delete.
    ordinary = v.audit_mod.AuditPrincipal(
        role="ordinary_tenant_member",
        actor_id="synthetic-member",
        tenant_id=FIXTURE["tenants"]["tenant_alpha"],
    )
    with pytest.raises(v.audit_mod.AuditError) as err_ordinary:
        sink.query(ordinary)
    assert err_ordinary.value.code == v.audit_mod.AuditErrorCode.UNAUTHORIZED_ROLE

    with pytest.raises(v.audit_mod.AuditError) as err_edit:
        sink.edit_event(operator_opted_in, all_records[0]["event_id"], {"outcome": "allowed"})
    assert err_edit.value.code == v.audit_mod.AuditErrorCode.AUDIT_LOGS_IMMUTABLE

    with pytest.raises(v.audit_mod.AuditError) as err_delete:
        sink.delete_event(operator_opted_in, all_records[0]["event_id"])
    assert err_delete.value.code == v.audit_mod.AuditErrorCode.AUDIT_LOGS_IMMUTABLE


# ---------------------------------------------------------------------------
# 6. Three-collection separation & explicit unsupported input recording
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("collection", ["hardware_catalog", "software_catalog"])
@pytest.mark.parametrize(
    "unit_key",
    ["device_id", "tenant_id", "owner_subject_id", "serial_number", "raw_payload"],
)
def test_catalog_collections_reject_unit_identifiers(collection: str, unit_key: str) -> None:
    record = {"catalog_id": "cat-synthetic-001", unit_key: "synthetic-unit-marker"}
    with pytest.raises(v.UnsupportedPolicyInputError) as exc_info:
        v.validate_collection_boundary(collection, record)
    assert exc_info.value.reason_code == "catalog_unit_identifier_prohibited"


def test_audit_event_rejects_catalog_source_collection() -> None:
    verifier = _fresh_verifier()
    sink = v.audit_mod.InMemoryAuditSink(verifier.audit_spec)
    writer = v.audit_mod.AuditPrincipal(role="audit_writer_service", actor_id="synthetic-writer")
    bad_event = copy.deepcopy(FIXTURE["audit_redaction"]["clean_events"][0])
    bad_event["source_collection"] = "hardware_catalog"

    with pytest.raises(v.audit_mod.AuditError) as exc_info:
        sink.append(writer, bad_event)
    assert exc_info.value.code == v.audit_mod.AuditErrorCode.COLLECTION_BOUNDARY_VIOLATION


@pytest.mark.parametrize(
    "bad_grade",
    ["live-production", "unapproved-external-runner", "offensive-probe"],
)
def test_unapproved_execution_grades_fail_closed(bad_grade: str) -> None:
    with pytest.raises(v.UnsupportedPolicyInputError) as exc_info:
        _fresh_verifier(execution_grade=bad_grade)
    assert exc_info.value.reason_code == "unsupported_execution_grade_or_live_target"
    assert exc_info.value.unverified_fields == ["execution_grade_attestation"]


def test_unsupported_inputs_are_explicitly_recorded() -> None:
    verifier = _fresh_verifier()
    recorded = [
        verifier.record_unsupported_input(entry) for entry in FIXTURE["unsupported_inputs"]
    ]
    assert len(recorded) == len(FIXTURE["unsupported_inputs"])
    for rec, expected in zip(recorded, FIXTURE["unsupported_inputs"]):
        assert rec.input_id == expected["input_id"]
        assert rec.disposition == "unsupported"
        assert rec.accepted is False
        assert rec.reason_code == expected["expected_reason"]
        assert list(rec.unverified_fields) == expected["unverified_fields"]


# ---------------------------------------------------------------------------
# 7. End-to-end verifier summary
# ---------------------------------------------------------------------------


def test_end_to_end_synthetic_policy_verifier_passes() -> None:
    verifier = _fresh_verifier(execution_grade="approved-isolated-runner")
    summary = verifier.verify_all()
    assert summary["valid"] is True, summary
    assert summary["errors"] == []
    assert summary["execution_grade"] == "approved-isolated-runner"
    assert summary["external_io_count"] == 0
    assert summary["init_checks_verified"] == len(FIXTURE["safe_initialization_defaults"]["checks"])
    assert summary["permission_cases_verified"] == len(FIXTURE["table_driven_permission_cases"])
    assert summary["authorization_matrix_cases_verified"] == len(AUTHORIZATION_FIXTURE["cases"])
    assert summary["consent_cases_verified"] == len(FIXTURE["consent_policy"]["cases"])
    assert summary["unsupported_inputs_recorded"] == len(FIXTURE["unsupported_inputs"])
