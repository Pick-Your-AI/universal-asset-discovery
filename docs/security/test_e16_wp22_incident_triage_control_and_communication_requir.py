"""Offline contract tests for incident triage, control, custody, and communications (#1224).

Covers UAD-E16-WP22 (#1208), UAD-E16-WP22-T01 (#1224), UAD-E16-WP22-T01-ST01
(#1299), and UAD-E16-WP22-T01-ST02 (#1300) using Python 3.12+ stdlib + pytest:
  - Doc-sync parity between docs/security/incident-response.md and
    tests/fixtures/security/incident-response.json.
  - Paper exercises for fictional duplicate enrollment, tampered backup
    notification, and suspected exposure dossier.
  - Time-bound severity matrix, SLA boundary enforcement, role gating,
    tenant-scope verification, and lifecycle transitions to review/closure.
  - Non-sensitive evidence provenance, hash-chained custody continuity,
    pre-action authorization, operator-gated credential rotation, and
    channel-isolated communications.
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

MODULE_PATH = HERE / "e16_wp22_incident_triage_control_and_communication_requir.py"
SPEC = importlib.util.spec_from_file_location(
    "e16_wp22_incident_triage_control_and_communication_requir",
    MODULE_PATH,
)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MOD
SPEC.loader.exec_module(MOD)

IncidentPolicyError = MOD.IncidentPolicyError
IncidentPolicyErrorCode = MOD.IncidentPolicyErrorCode
compute_receipt_sha256 = MOD.compute_receipt_sha256
evaluate_incident_dossier = MOD.evaluate_incident_dossier
parse_communication_channels_table = MOD.parse_communication_channels_table
parse_incident_classes_table = MOD.parse_incident_classes_table
parse_severity_matrix_table = MOD.parse_severity_matrix_table
parse_state_transitions_table = MOD.parse_state_transitions_table
validate_communications = MOD.validate_communications
validate_evidence_and_custody = MOD.validate_evidence_and_custody
validate_incident_classes = MOD.validate_incident_classes
validate_production_authorizations = MOD.validate_production_authorizations
validate_severity_matrix = MOD.validate_severity_matrix

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "incident-response.json"
DOC_PATH = HERE / "incident-response.md"
FORBIDDEN_FIXTURE_KEYS = frozenset(
    {
        "client_secret",
        "api_key",
        "password",
        "serial_number",
        "private_key",
        "secret",
        "token",
    }
)


def _fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _doc() -> str:
    return DOC_PATH.read_text(encoding="utf-8")


def _exercise(exercise_id: str) -> tuple[dict, dict]:
    fixture = _fixture()
    for ex in fixture["paper_exercises"]:
        if ex["exercise_id"] == exercise_id:
            return copy.deepcopy(ex), fixture
    raise KeyError(exercise_id)


# --------------------------------------------------------------- doc-sync & meta


def test_fixture_is_synthetic_and_free_of_forbidden_keys() -> None:
    fixture = _fixture()
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["source_collection"] == "user_data"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["no_key_material_committed"] is True
    assert fixture["issue_refs"] == [
        "UAD-E16-WP22",
        "UAD-E16-WP22-T01",
        "UAD-E16-WP22-T01-ST01",
        "UAD-E16-WP22-T01-ST02",
    ]

    def _collect_keys(obj: object, out: set[str]) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                out.add(str(k).lower())
                _collect_keys(v, out)
        elif isinstance(obj, list):
            for item in obj:
                _collect_keys(item, out)

    keys: set[str] = set()
    _collect_keys(fixture, keys)
    assert not (keys & FORBIDDEN_FIXTURE_KEYS), sorted(keys & FORBIDDEN_FIXTURE_KEYS)


def test_doc_sync_incident_classes_matches_fixture() -> None:
    fixture = _fixture()
    assert parse_incident_classes_table(_doc()) == fixture["incident_classes"]


def test_doc_sync_severity_matrix_matches_fixture() -> None:
    fixture = _fixture()
    assert parse_severity_matrix_table(_doc()) == fixture["severity_matrix"]


def test_doc_sync_state_transitions_matches_fixture() -> None:
    fixture = _fixture()
    assert parse_state_transitions_table(_doc()) == fixture["state_transitions"]


def test_doc_sync_communication_channels_matches_fixture() -> None:
    fixture = _fixture()
    assert parse_communication_channels_table(_doc()) == fixture["communication_channels"]


# ------------------------------------------- T01: incident classes & paper exercises


def test_all_three_incident_classes_have_responder_containment_escalation_and_channels() -> None:
    fixture = _fixture()
    channels = {c["channel_id"]: c for c in fixture["communication_channels"]}
    by_class = validate_incident_classes(fixture["incident_classes"], channels)
    assert set(by_class) == {"suspected_exposure", "key_failure", "lost_collector_identity"}
    for row in by_class.values():
        assert row["first_responder_role"]
        assert len(row["containment_decisions"]) >= 3
        assert len(row["escalation_path"]) >= 3
        assert row["disclosure_approval_role"] == "security_disclosure_approver"
        assert "public_issue_tracker" not in row["designated_channels"]
        assert "unauthenticated_status_page" not in row["designated_channels"]


@pytest.mark.parametrize(
    "exercise_id,expected_class,expected_final_severity",
    [
        ("exercise_duplicate_enrollment", "lost_collector_identity", "sev1_critical"),
        ("exercise_tampered_backup_notification", "key_failure", "sev1_critical"),
        ("exercise_suspected_exposure_dossier", "suspected_exposure", "sev1_critical"),
    ],
)
def test_paper_exercises_pass_full_triage_custody_and_communications(
    exercise_id: str,
    expected_class: str,
    expected_final_severity: str,
) -> None:
    dossier, policy = _exercise(exercise_id)
    summary = evaluate_incident_dossier(dossier, policy)
    assert summary["incident_class"] == expected_class
    assert summary["final_state"] == "CLOSED"
    assert summary["active_severity"] == expected_final_severity
    assert summary["evidence_count"] >= 1
    assert summary["custody_receipt_count"] >= 2
    assert summary["authorization_count"] >= 1
    assert summary["communication_count"] >= 2


def test_missing_required_incident_class_fails_closed() -> None:
    fixture = _fixture()
    channels = {c["channel_id"]: c for c in fixture["communication_channels"]}
    incomplete = [
        row for row in fixture["incident_classes"] if row["incident_class"] != "key_failure"
    ]
    with pytest.raises(IncidentPolicyError) as exc_info:
        validate_incident_classes(incomplete, channels)
    assert exc_info.value.code is IncidentPolicyErrorCode.INVALID_POLICY_DEFINITION


def test_public_channel_designated_for_sensitive_incident_fails_closed() -> None:
    fixture = _fixture()
    channels = {c["channel_id"]: c for c in fixture["communication_channels"]}
    bad_classes = copy.deepcopy(fixture["incident_classes"])
    bad_classes[0]["designated_channels"].append("public_issue_tracker")
    with pytest.raises(IncidentPolicyError) as exc_info:
        validate_incident_classes(bad_classes, channels)
    assert exc_info.value.code is IncidentPolicyErrorCode.SENSITIVE_INFO_CHANNEL_VIOLATION


# ----------------------------------------- ST01: severity matrix, SLAs & transitions


def test_severity_matrix_covers_all_severities_with_positive_slas() -> None:
    fixture = _fixture()
    matrix = validate_severity_matrix(fixture["severity_matrix"])
    assert set(matrix) == {"sev1_critical", "sev2_high", "sev3_medium", "sev4_low"}
    assert matrix["sev1_critical"]["acknowledge_sla_minutes"] == 15
    assert matrix["sev2_high"]["acknowledge_sla_minutes"] == 30
    assert matrix["sev3_medium"]["acknowledge_sla_minutes"] == 120
    assert matrix["sev4_low"]["acknowledge_sla_minutes"] == 480


def test_acknowledge_at_exact_sla_boundary_succeeds() -> None:
    dossier, policy = _exercise("exercise_duplicate_enrollment")
    # sev1_critical ack SLA is 15 min from detected_at (10:00:00Z -> 10:15:00Z)
    # Adjust subsequent timestamps to remain causally ordered.
    dossier["timeline"][0]["timestamp"] = "2026-12-01T10:15:00Z"
    dossier["timeline"][1]["timestamp"] = "2026-12-01T10:16:00Z"
    dossier["timeline"][2]["timestamp"] = "2026-12-01T10:20:00Z"
    summary = evaluate_incident_dossier(dossier, policy)
    assert summary["ack_elapsed_minutes"] == 15.0
    assert summary["final_state"] == "CLOSED"


def test_acknowledge_past_sla_without_escalation_fails_closed() -> None:
    dossier, policy = _exercise("exercise_duplicate_enrollment")
    # 16 minutes > 15m sev1_critical ack SLA
    dossier["timeline"][0]["timestamp"] = "2026-12-01T10:16:00Z"
    dossier["timeline"][1]["timestamp"] = "2026-12-01T10:17:00Z"
    with pytest.raises(IncidentPolicyError) as exc_info:
        evaluate_incident_dossier(dossier, policy)
    assert exc_info.value.code is IncidentPolicyErrorCode.SLA_BREACHED_WITHOUT_ESCALATION


def test_triage_past_sla_without_escalation_fails_closed() -> None:
    dossier, policy = _exercise("exercise_tampered_backup_notification")
    # detected_at is 02:00:00Z; sev1_critical triage SLA is 30m -> 02:31:00Z breaches
    dossier["timeline"][1]["timestamp"] = "2026-12-02T02:31:00Z"
    dossier["timeline"][2]["timestamp"] = "2026-12-02T02:32:00Z"
    dossier["timeline"][3]["timestamp"] = "2026-12-02T02:33:00Z"
    with pytest.raises(IncidentPolicyError) as exc_info:
        evaluate_incident_dossier(dossier, policy)
    assert exc_info.value.code is IncidentPolicyErrorCode.SLA_BREACHED_WITHOUT_ESCALATION


def test_unauthorized_role_cannot_approve_recovery_or_close() -> None:
    dossier, policy = _exercise("exercise_duplicate_enrollment")
    dossier["timeline"][3]["actor_role"] = "tenant_enrollment_responder"
    with pytest.raises(IncidentPolicyError) as exc_info:
        evaluate_incident_dossier(dossier, policy)
    assert exc_info.value.code is IncidentPolicyErrorCode.UNAUTHORIZED_ACTOR_ROLE


def test_containment_before_tenant_scope_verification_fails_closed() -> None:
    dossier, policy = _exercise("exercise_duplicate_enrollment")
    # Remove verify_tenant_scope step so execute_containment happens from ACKNOWLEDGED
    dossier["timeline"] = [dossier["timeline"][0], *dossier["timeline"][2:]]
    with pytest.raises(IncidentPolicyError) as exc_info:
        evaluate_incident_dossier(dossier, policy)
    assert exc_info.value.code is IncidentPolicyErrorCode.INVALID_TRANSITION


def test_incomplete_timeline_not_reaching_closed_fails_closed() -> None:
    dossier, policy = _exercise("exercise_tampered_backup_notification")
    dossier["timeline"].pop()  # stops at POST_INCIDENT_REVIEW
    with pytest.raises(IncidentPolicyError) as exc_info:
        evaluate_incident_dossier(dossier, policy)
    assert exc_info.value.code is IncidentPolicyErrorCode.INCOMPLETE_INCIDENT_CLOSURE


def test_naive_timestamp_in_timeline_fails_closed() -> None:
    dossier, policy = _exercise("exercise_duplicate_enrollment")
    dossier["timeline"][0]["timestamp"] = "2026-12-01T10:04:00"
    with pytest.raises(IncidentPolicyError) as exc_info:
        evaluate_incident_dossier(dossier, policy)
    assert exc_info.value.code is IncidentPolicyErrorCode.INVALID_TIMESTAMP


# -------------------------------- ST02: evidence custody, no secrets & operator renewal


@pytest.mark.parametrize(
    "bad_field,bad_value",
    [
        ("private_key", "placeholder-not-allowed"),
        ("api_key", "placeholder-not-allowed"),
        ("token", "placeholder-not-allowed"),
        ("unit_serial", "SYNTH-SERIAL-001"),
        ("raw_payload", "unredacted-raw-body"),
        ("notes", "-----BEGIN RSA PRIVATE KEY-----"),
        ("notes", "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart123"),
    ],
)
def test_evidence_with_credential_or_raw_secret_content_fails_closed(
    bad_field: str, bad_value: str
) -> None:
    dossier, _ = _exercise("exercise_tampered_backup_notification")
    dossier["evidence_items"][0][bad_field] = bad_value
    with pytest.raises(IncidentPolicyError) as exc_info:
        validate_evidence_and_custody(dossier["evidence_items"])
    assert exc_info.value.code is IncidentPolicyErrorCode.CREDENTIAL_CONTENT_FORBIDDEN_IN_EVIDENCE


def test_evidence_targeting_catalog_collection_fails_closed() -> None:
    dossier, policy = _exercise("exercise_duplicate_enrollment")
    dossier["evidence_items"][0]["collection"] = "hardware_catalog"
    with pytest.raises(IncidentPolicyError) as exc_info:
        evaluate_incident_dossier(dossier, policy)
    assert exc_info.value.code is IncidentPolicyErrorCode.COLLECTION_BOUNDARY_VIOLATION


def test_unverified_fields_claimed_verified_fails_closed() -> None:
    dossier, _ = _exercise("exercise_tampered_backup_notification")
    dossier["evidence_items"][0]["verification_status"] = "verified"
    with pytest.raises(IncidentPolicyError) as exc_info:
        validate_evidence_and_custody(dossier["evidence_items"])
    assert exc_info.value.code is IncidentPolicyErrorCode.UNVERIFIED_FIELDS_NOT_EXPLICIT


def test_custody_chain_breaks_on_sequence_gap_handoff_gap_and_digest_tamper() -> None:
    dossier, _ = _exercise("exercise_tampered_backup_notification")

    # 1. Sequence gap
    gap = copy.deepcopy(dossier["evidence_items"])
    gap[0]["custody_receipts"][1]["sequence"] = 3
    with pytest.raises(IncidentPolicyError) as exc_gap:
        validate_evidence_and_custody(gap)
    assert exc_gap.value.code is IncidentPolicyErrorCode.CUSTODY_CONTINUITY_BROKEN

    # 2. Custodian handoff gap
    handoff = copy.deepcopy(dossier["evidence_items"])
    handoff[0]["custody_receipts"][1]["from_custodian_role"] = "unknown_external_role"
    with pytest.raises(IncidentPolicyError) as exc_handoff:
        validate_evidence_and_custody(handoff)
    assert exc_handoff.value.code is IncidentPolicyErrorCode.CUSTODY_CONTINUITY_BROKEN

    # 3. Hash-chain / artifact digest tampering
    tampered = copy.deepcopy(dossier["evidence_items"])
    tampered[0]["custody_receipts"][1]["previous_receipt_sha256"] = "sha256:" + ("0" * 64)
    with pytest.raises(IncidentPolicyError) as exc_hash:
        validate_evidence_and_custody(tampered)
    assert exc_hash.value.code is IncidentPolicyErrorCode.CUSTODY_DIGEST_MISMATCH

    # 4. Backward timestamp
    backward = copy.deepcopy(dossier["evidence_items"])
    backward[0]["custody_receipts"][1]["timestamp"] = "2026-12-02T02:04:30Z"
    with pytest.raises(IncidentPolicyError) as exc_ts:
        validate_evidence_and_custody(backward)
    assert exc_ts.value.code is IncidentPolicyErrorCode.CUSTODY_CONTINUITY_BROKEN


def test_receipt_sha256_helper_matches_fixture_chain() -> None:
    dossier, _ = _exercise("exercise_duplicate_enrollment")
    receipts = dossier["evidence_items"][0]["custody_receipts"]
    assert receipts[0]["previous_receipt_sha256"] == "genesis"
    for i in range(1, len(receipts)):
        assert receipts[i]["previous_receipt_sha256"] == compute_receipt_sha256(receipts[i - 1])


def test_production_credential_rotation_without_operator_authority_fails_closed() -> None:
    dossier, policy = _exercise("exercise_tampered_backup_notification")
    dossier["production_authorizations"][1]["operator_authority_verified"] = False
    with pytest.raises(IncidentPolicyError) as exc_info:
        evaluate_incident_dossier(dossier, policy)
    assert exc_info.value.code is IncidentPolicyErrorCode.OPERATOR_AUTHORITY_REQUIRED


def test_production_action_without_prior_custody_receipt_fails_closed() -> None:
    dossier, policy = _exercise("exercise_duplicate_enrollment")
    # Receipt timestamp 10:12:00Z is after an artificially early execution at 10:11:00Z
    dossier["production_authorizations"][1]["authorized_at"] = "2026-12-01T10:10:00Z"
    dossier["production_authorizations"][1]["executed_at"] = "2026-12-01T10:11:00Z"
    with pytest.raises(IncidentPolicyError) as exc_info:
        evaluate_incident_dossier(dossier, policy)
    assert exc_info.value.code is IncidentPolicyErrorCode.PRE_ACTION_EVIDENCE_CUSTODY_REQUIRED

    # Empty custody_receipt_ids also fails closed
    dossier2, _ = _exercise("exercise_duplicate_enrollment")
    custody_index = validate_evidence_and_custody(dossier2["evidence_items"])
    dossier2["production_authorizations"][0]["custody_receipt_ids"] = []
    with pytest.raises(IncidentPolicyError) as exc_empty:
        validate_production_authorizations(
            dossier2["production_authorizations"],
            custody_index,
            incident_id=dossier2["incident_id"],
        )
    assert exc_empty.value.code is IncidentPolicyErrorCode.PRE_ACTION_EVIDENCE_CUSTODY_REQUIRED


# ------------------------------------ Communications, channels & collection safety


def test_public_channel_leaking_device_or_key_ref_fails_closed() -> None:
    dossier, policy = _exercise("exercise_duplicate_enrollment")
    channels = {c["channel_id"]: c for c in policy["communication_channels"]}
    inc_class = {c["incident_class"]: c for c in policy["incident_classes"]}[
        dossier["incident_class"]
    ]
    # Inject synthetic device_id string into public summary
    dossier["communications"][2]["summary"] = (
        "Incident affected device aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1."
    )
    with pytest.raises(IncidentPolicyError) as exc_info:
        validate_communications(
            dossier["communications"],
            channels=channels,
            incident_class_row=inc_class,
            restricted_identifiers=["aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1"],
        )
    assert exc_info.value.code is IncidentPolicyErrorCode.SENSITIVE_INFO_CHANNEL_VIOLATION


def test_external_disclosure_without_approval_fails_closed() -> None:
    dossier, policy = _exercise("exercise_duplicate_enrollment")
    dossier["communications"][1]["disclosure_approved"] = False
    with pytest.raises(IncidentPolicyError) as exc_info:
        evaluate_incident_dossier(dossier, policy)
    assert exc_info.value.code is IncidentPolicyErrorCode.DISCLOSURE_APPROVAL_REQUIRED


def test_containment_must_keep_compute_paused_and_catalogs_unmutated() -> None:
    dossier, policy = _exercise("exercise_duplicate_enrollment")
    dossier["compute_participation_state_after_containment"] = "active"
    with pytest.raises(IncidentPolicyError) as exc_compute:
        evaluate_incident_dossier(dossier, policy)
    assert exc_compute.value.code is IncidentPolicyErrorCode.COMPUTE_OPT_IN_VIOLATION

    dossier2, policy2 = _exercise("exercise_tampered_backup_notification")
    dossier2["catalog_schemas_mutated"] = True
    with pytest.raises(IncidentPolicyError) as exc_cat:
        evaluate_incident_dossier(dossier2, policy2)
    assert exc_cat.value.code is IncidentPolicyErrorCode.COLLECTION_BOUNDARY_VIOLATION


def test_error_sanitized_dict_emits_empty_details() -> None:
    err = IncidentPolicyError(
        IncidentPolicyErrorCode.OPERATOR_AUTHORITY_REQUIRED,
        "operator authority required",
    )
    assert err.to_sanitized_dict() == {
        "code": "operator_authority_required",
        "message": "operator authority required",
        "details": {},
    }
