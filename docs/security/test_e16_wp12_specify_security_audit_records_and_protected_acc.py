"""Offline contract tests for security audit records and protected access (#1214).

Covers UAD-E16-WP12 (#1198), UAD-E16-WP12-T01 (#1214), UAD-E16-WP12-T01-ST01
(#1237), and UAD-E16-WP12-T01-ST02 (#1238) using Python 3.12+ stdlib + pytest:
  - Doc-sync parity between docs/security/audit.md and
    tests/fixtures/security/audit.json for documented event types and roles.
  - Event schema v1.0.0, retention_class='audit_logs', user_data collection
    isolation, required UTC observed_at / ingested_at, and explicit
    allowed/denied/delayed distinctions.
  - Payload redaction rejecting credentials and raw source bodies.
  - Chronological ordering, event_id deduplication, conflict rejection, and
    denial visibility.
  - Role-separated in-memory sink with fake service roles, immutability (no
    edits/deletes by any role), tenant-scoped exports omitting operator-only
    fields, and fail-closed / bounded-retry sink outage behavior.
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

MODULE_PATH = HERE / "e16_wp12_specify_security_audit_records_and_protected_acc.py"
SPEC = importlib.util.spec_from_file_location(
    "e16_wp12_specify_security_audit_records_and_protected_acc",
    MODULE_PATH,
)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MOD
SPEC.loader.exec_module(MOD)

AuditEmitterWithRetry = MOD.AuditEmitterWithRetry
AuditError = MOD.AuditError
AuditErrorCode = MOD.AuditErrorCode
AuditPrincipal = MOD.AuditPrincipal
InMemoryAuditSink = MOD.InMemoryAuditSink
parse_event_catalog_from_doc = MOD.parse_event_catalog_from_doc
parse_role_permissions_from_doc = MOD.parse_role_permissions_from_doc
validate_audit_event = MOD.validate_audit_event

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "audit.json"
DOC_PATH = HERE / "audit.md"


def _spec() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _doc() -> str:
    return DOC_PATH.read_text(encoding="utf-8")


def _writer() -> AuditPrincipal:
    return AuditPrincipal(role="audit_writer_service", actor_id="writer-synth-01")


def _make_event(
    spec: dict,
    *,
    event_id: str = "e2000001-0000-4000-8000-000000000001",
    event_type: str = "auth.token_authenticated",
    operation_domain: str = "authentication",
    actor_category: str = "collector_service",
    actor_id: str = "collector-synth-01",
    action: str = "auth.authenticate",
    tenant_id: str | None = None,
    scope_kind: str = "device",
    device_id: str | None = None,
    outcome: str = "allowed",
    observed_at: str = "2026-06-01T12:00:00Z",
    ingested_at: str = "2026-06-01T12:00:01Z",
    ingestion_status: str = "timely",
    metadata: dict | None = None,
    operator_metadata: dict | None = None,
) -> dict:
    resolved_tenant = tenant_id or spec["tenants"]["alpha"]
    resolved_device = device_id if scope_kind != "device" else (device_id or spec["devices"]["alpha_device_1"])
    return {
        "event_id": event_id,
        "schema_version": spec["schema_version"],
        "retention_class": spec["retention_class"],
        "event_type": event_type,
        "operation_domain": operation_domain,
        "actor_category": actor_category,
        "actor_id": actor_id,
        "action": action,
        "tenant_scope": {
            "tenant_id": resolved_tenant,
            "scope_kind": scope_kind,
            "device_id": resolved_device,
        },
        "outcome": outcome,
        "observed_at": observed_at,
        "ingested_at": ingested_at,
        "ingestion_status": ingestion_status,
        "correlation_id": "corr-synth-test-01",
        "source_collection": "user_data",
        "metadata": metadata if metadata is not None else {"auth_method": "mtls_device_token"},
        "operator_metadata": (
            operator_metadata
            if operator_metadata is not None
            else {
                "internal_audit_reason": "ok",
                "sink_retry_count": 0,
                "source_ip_hash": "digest-synth-ip-test",
                "policy_rule_id": "rule-synth-01",
                "node_region": "synthetic-east",
            }
        ),
    }


# --------------------------------------------------- fixture & doc-sync


def test_fixture_is_synthetic_and_secret_free() -> None:
    spec = _spec()
    assert spec["synthetic_only"] is True
    assert spec["contains_real_pii_or_serials"] is False
    rendered = json.dumps(spec)
    for marker in ("BEGIN PRIVATE KEY", "BEGIN RSA PRIVATE KEY", "AKIA", "ghp_", "eyJ"):
        assert marker not in rendered, marker


def test_doc_sync_event_catalog_covers_all_five_domains_and_matches_fixture() -> None:
    spec = _spec()
    parsed = parse_event_catalog_from_doc(_doc())
    assert parsed == spec["event_catalog"]
    domains = {row["operation_domain"] for row in parsed}
    assert domains == {"authentication", "consent", "exports", "deletion", "admin"}
    for row in parsed:
        assert row["writer_role"] == "audit_writer_service"
        assert "tenant_audit_reader" in row["restricted_readers"]
        assert "audit_operator_reader" in row["restricted_readers"]


def test_doc_sync_role_permissions_matches_fixture() -> None:
    spec = _spec()
    parsed = parse_role_permissions_from_doc(_doc())
    assert parsed == spec["role_permissions"]


def test_three_collection_and_retention_invariants() -> None:
    spec = _spec()
    for bad_collection in ("hardware_catalog", "software_catalog", "unknown_collection"):
        ev = _make_event(spec)
        ev["source_collection"] = bad_collection
        with pytest.raises(AuditError) as exc_info:
            validate_audit_event(ev, spec)
        assert exc_info.value.code == AuditErrorCode.COLLECTION_BOUNDARY_VIOLATION

    ev_bad_ret = _make_event(spec)
    ev_bad_ret["retention_class"] = "raw_data"
    with pytest.raises(AuditError) as exc_info:
        validate_audit_event(ev_bad_ret, spec)
    assert exc_info.value.code == AuditErrorCode.INVALID_RETENTION_CLASS


# --------------------------------------------------- schema & timestamps (ST01)


def test_sample_events_distinguish_allowed_denied_and_delayed() -> None:
    spec = _spec()
    validated = [validate_audit_event(ev, spec) for ev in spec["sample_events"]]
    outcomes = {ev["outcome"] for ev in validated}
    statuses = {ev["ingestion_status"] for ev in validated}
    domains = {ev["operation_domain"] for ev in validated}
    assert {"allowed", "denied"} <= outcomes
    assert {"timely", "delayed"} == statuses
    assert domains == {"authentication", "consent", "exports", "deletion", "admin"}


@pytest.mark.parametrize(
    ("field", "value", "expected_code"),
    [
        ("observed_at", "__MISSING__", AuditErrorCode.MISSING_TIMESTAMP),
        ("ingested_at", "__MISSING__", AuditErrorCode.MISSING_TIMESTAMP),
        ("observed_at", None, AuditErrorCode.MISSING_TIMESTAMP),
        ("ingested_at", "", AuditErrorCode.MISSING_TIMESTAMP),
        ("observed_at", "2026-06-01T12:00:00", AuditErrorCode.INVALID_TIMESTAMP),
        ("ingested_at", "2026-06-01T12:00:00", AuditErrorCode.INVALID_TIMESTAMP),
        ("observed_at", "2026-06-01T12:00:00+02:00", AuditErrorCode.INVALID_TIMESTAMP),
        ("ingested_at", "not-a-timestamp", AuditErrorCode.INVALID_TIMESTAMP),
    ],
)
def test_missing_or_invalid_observed_and_ingested_timestamps_fail_closed(
    field: str, value: object, expected_code: AuditErrorCode
) -> None:
    spec = _spec()
    ev = _make_event(spec)
    if value == "__MISSING__":
        del ev[field]
    else:
        ev[field] = value
    with pytest.raises(AuditError) as exc_info:
        validate_audit_event(ev, spec)
    assert exc_info.value.code == expected_code


def test_ingested_before_observed_fails_closed() -> None:
    spec = _spec()
    ev = _make_event(
        spec,
        observed_at="2026-06-01T12:05:00Z",
        ingested_at="2026-06-01T12:04:59Z",
    )
    with pytest.raises(AuditError) as exc_info:
        validate_audit_event(ev, spec)
    assert exc_info.value.code == AuditErrorCode.INVALID_TIMESTAMP_ORDER


def test_delayed_ingestion_boundary_and_mismatch_rejected() -> None:
    spec = _spec()
    # Exactly 60s lag is still timely.
    ev_60 = _make_event(
        spec,
        observed_at="2026-06-01T12:00:00Z",
        ingested_at="2026-06-01T12:01:00Z",
        ingestion_status="timely",
    )
    assert validate_audit_event(ev_60, spec)["ingestion_status"] == "timely"

    # 61s lag must be marked delayed.
    ev_61 = _make_event(
        spec,
        observed_at="2026-06-01T12:00:00Z",
        ingested_at="2026-06-01T12:01:01Z",
        ingestion_status="delayed",
    )
    assert validate_audit_event(ev_61, spec)["ingestion_status"] == "delayed"

    # Mismatch: 120s lag claiming timely.
    ev_bad_timely = _make_event(
        spec,
        observed_at="2026-06-01T12:00:00Z",
        ingested_at="2026-06-01T12:02:00Z",
        ingestion_status="timely",
    )
    with pytest.raises(AuditError) as exc_info:
        validate_audit_event(ev_bad_timely, spec)
    assert exc_info.value.code == AuditErrorCode.INGESTION_STATUS_MISMATCH

    # Mismatch: 2s lag claiming delayed.
    ev_bad_delayed = _make_event(
        spec,
        observed_at="2026-06-01T12:00:00Z",
        ingested_at="2026-06-01T12:00:02Z",
        ingestion_status="delayed",
    )
    with pytest.raises(AuditError) as exc_info2:
        validate_audit_event(ev_bad_delayed, spec)
    assert exc_info2.value.code == AuditErrorCode.INGESTION_STATUS_MISMATCH


def test_unsupported_version_unknown_event_and_denied_without_reason() -> None:
    spec = _spec()

    ev_ver = _make_event(spec)
    ev_ver["schema_version"] = "2.0.0"
    with pytest.raises(AuditError) as exc_ver:
        validate_audit_event(ev_ver, spec)
    assert exc_ver.value.code == AuditErrorCode.UNSUPPORTED_VERSION

    ev_type = _make_event(spec, event_type="auth.unknown_action")
    with pytest.raises(AuditError) as exc_type:
        validate_audit_event(ev_type, spec)
    assert exc_type.value.code == AuditErrorCode.UNKNOWN_EVENT_TYPE

    ev_actor = _make_event(spec, actor_category="anonymous_guest")
    with pytest.raises(AuditError) as exc_actor:
        validate_audit_event(ev_actor, spec)
    assert exc_actor.value.code == AuditErrorCode.INVALID_ACTOR_CATEGORY

    ev_denied = _make_event(
        spec,
        event_type="auth.authentication_denied",
        outcome="denied",
        metadata={"key_id": "kid-synth-01"},  # missing denial_reason
    )
    with pytest.raises(AuditError) as exc_denied:
        validate_audit_event(ev_denied, spec)
    assert exc_denied.value.code == AuditErrorCode.INVALID_SCHEMA


# --------------------------------------------------- redaction (#1214)


@pytest.mark.parametrize(
    "forbidden_key",
    [
        "password",
        "secret",
        "api_key",
        "access_token",
        "private_key",
        "passkey",
        "cpid",
        "unit_serial",
        "serial_number",
        "raw_value",
        "raw_payload",
        "raw_body",
        "source_body",
        "raw_xml",
        "raw_json",
    ],
)
def test_payload_rejects_credentials_and_raw_source_bodies(forbidden_key: str) -> None:
    spec = _spec()
    ev = _make_event(
        spec,
        metadata={"nested": {forbidden_key: "synthetic-placeholder-value"}},
    )
    with pytest.raises(AuditError) as exc_info:
        validate_audit_event(ev, spec)
    assert exc_info.value.code == AuditErrorCode.FORBIDDEN_PAYLOAD_FIELD


def test_payload_rejects_inline_secrets_and_misplaced_operator_fields() -> None:
    spec = _spec()
    ev_pem = _make_event(
        spec,
        metadata={"note": "-----BEGIN PRIVATE KEY----- placeholder"},
    )
    with pytest.raises(AuditError) as exc_pem:
        validate_audit_event(ev_pem, spec)
    assert exc_pem.value.code == AuditErrorCode.FORBIDDEN_PAYLOAD_FIELD

    ev_op_leak = _make_event(
        spec,
        metadata={"internal_audit_reason": "should_not_be_in_tenant_metadata"},
    )
    with pytest.raises(AuditError) as exc_op:
        validate_audit_event(ev_op_leak, spec)
    assert exc_op.value.code == AuditErrorCode.FORBIDDEN_PAYLOAD_FIELD


# --------------------------------------------------- ordering, dedup, denials


def test_append_fictional_events_ordering_dedup_and_conflict_rejection() -> None:
    spec = _spec()
    sink = InMemoryAuditSink(spec)
    writer = _writer()
    reader = AuditPrincipal(
        role="tenant_audit_reader",
        actor_id="reader-synth-alpha",
        tenant_id=spec["tenants"]["alpha"],
    )

    ev_later = _make_event(
        spec,
        event_id="e3000001-0000-4000-8000-000000000002",
        event_type="consent.passive_discovery_granted",
        operation_domain="consent",
        actor_category="human_user",
        action="consent.grant_passive_discovery",
        observed_at="2026-06-01T12:10:00Z",
        ingested_at="2026-06-01T12:10:01Z",
        ingestion_status="timely",
        metadata={"capability": "passive_discovery"},
    )
    ev_earlier_delayed = _make_event(
        spec,
        event_id="e3000001-0000-4000-8000-000000000001",
        event_type="auth.token_authenticated",
        operation_domain="authentication",
        actor_category="collector_service",
        action="auth.authenticate",
        observed_at="2026-06-01T12:00:00Z",
        ingested_at="2026-06-01T12:12:00Z",
        ingestion_status="delayed",
        metadata={"auth_method": "mtls_device_token"},
    )
    ev_tie_a = _make_event(
        spec,
        event_id="e3000001-0000-4000-8000-000000000003",
        event_type="export.requested",
        operation_domain="exports",
        actor_category="tenant_admin",
        action="export.request",
        scope_kind="tenant",
        observed_at="2026-06-01T12:10:00Z",
        ingested_at="2026-06-01T12:10:01Z",
        ingestion_status="timely",
        metadata={"export_id": "exp-synth-tie"},
    )

    # Append out of chronological order (including delayed event arriving last).
    r1 = sink.append(writer, ev_tie_a)
    r2 = sink.append(writer, ev_later)
    r3 = sink.append(writer, ev_earlier_delayed)
    assert (r1.status, r2.status, r3.status) == ("appended", "appended", "appended")
    assert sink.total_events == 3

    # Exact replay of existing event_id deduplicates idempotently.
    r_dup = sink.append(writer, copy.deepcopy(ev_earlier_delayed))
    assert r_dup.status == "deduplicated"
    assert r_dup.stored_count == 3

    # Conflicting payload for an existing event_id fails closed.
    ev_conflict = copy.deepcopy(ev_earlier_delayed)
    ev_conflict["outcome"] = "denied"
    ev_conflict["event_type"] = "auth.authentication_denied"
    ev_conflict["metadata"] = {"denial_reason": "tamper_attempt"}
    with pytest.raises(AuditError) as exc_conflict:
        sink.append(writer, ev_conflict)
    assert exc_conflict.value.code == AuditErrorCode.CONFLICTING_EVENT_ID
    assert sink.total_events == 3

    # Query ordering is deterministic: (observed_at, ingested_at, event_id).
    queried = sink.query(reader)
    assert [ev["event_id"] for ev in queried] == [
        "e3000001-0000-4000-8000-000000000001",
        "e3000001-0000-4000-8000-000000000002",
        "e3000001-0000-4000-8000-000000000003",
    ]


def test_denial_visibility_across_security_sensitive_domains() -> None:
    spec = _spec()
    sink = InMemoryAuditSink(spec)
    writer = _writer()
    alpha = spec["tenants"]["alpha"]
    beta = spec["tenants"]["beta"]

    denial_events = [
        _make_event(
            spec,
            event_id="e4000001-0000-4000-8000-000000000001",
            event_type="auth.authentication_denied",
            operation_domain="authentication",
            actor_category="collector_service",
            action="auth.authenticate",
            tenant_id=alpha,
            outcome="denied",
            observed_at="2026-06-01T13:00:00Z",
            ingested_at="2026-06-01T13:00:01Z",
            metadata={"denial_reason": "credential_revoked"},
        ),
        _make_event(
            spec,
            event_id="e4000001-0000-4000-8000-000000000002",
            event_type="consent.execution_denied",
            operation_domain="consent",
            actor_category="system_worker",
            action="consent.authorize_execution",
            tenant_id=alpha,
            outcome="denied",
            observed_at="2026-06-01T13:01:00Z",
            ingested_at="2026-06-01T13:01:01Z",
            metadata={"denial_reason": "no_inventory_grant_authorizes_work_execution"},
        ),
        _make_event(
            spec,
            event_id="e4000001-0000-4000-8000-000000000003",
            event_type="export.denied",
            operation_domain="exports",
            actor_category="human_user",
            action="export.generate",
            tenant_id=alpha,
            scope_kind="tenant",
            outcome="denied",
            observed_at="2026-06-01T13:02:00Z",
            ingested_at="2026-06-01T13:02:01Z",
            metadata={"denial_reason": "failed_access_revoked"},
        ),
        _make_event(
            spec,
            event_id="e4000001-0000-4000-8000-000000000004",
            event_type="deletion.denied",
            operation_domain="deletion",
            actor_category="human_user",
            action="deletion.complete",
            tenant_id=alpha,
            scope_kind="tenant",
            outcome="denied",
            observed_at="2026-06-01T13:03:00Z",
            ingested_at="2026-06-01T13:03:01Z",
            metadata={"denial_reason": "reauth_evidence_missing"},
        ),
        _make_event(
            spec,
            event_id="e4000001-0000-4000-8000-000000000005",
            event_type="admin.change_denied",
            operation_domain="admin",
            actor_category="human_user",
            action="admin.change",
            tenant_id=beta,
            scope_kind="tenant",
            outcome="denied",
            observed_at="2026-06-01T13:04:00Z",
            ingested_at="2026-06-01T13:04:01Z",
            metadata={"denial_reason": "default_deny"},
        ),
    ]
    for ev in denial_events:
        sink.append(writer, ev)

    alpha_reader = AuditPrincipal(
        role="tenant_audit_reader", actor_id="reader-alpha", tenant_id=alpha
    )
    alpha_denials = sink.query(alpha_reader, outcome="denied")
    assert len(alpha_denials) == 4
    assert {ev["operation_domain"] for ev in alpha_denials} == {
        "authentication",
        "consent",
        "exports",
        "deletion",
    }

    operator = AuditPrincipal(
        role="audit_operator_reader", actor_id="operator-01", opt_in_signed=True
    )
    all_denials = sink.query(operator, outcome="denied")
    assert len(all_denials) == 5


# --------------------------------------------------- reader/writer separation (ST02)


def test_role_separation_matrix_enforced_with_fake_service_roles() -> None:
    spec = _spec()
    sink = InMemoryAuditSink(spec)
    writer = _writer()
    for ev in spec["sample_events"]:
        sink.append(writer, ev)

    alpha = spec["tenants"]["alpha"]
    beta = spec["tenants"]["beta"]

    non_writers = [
        AuditPrincipal(role="tenant_audit_reader", actor_id="r1", tenant_id=alpha),
        AuditPrincipal(role="ordinary_tenant_member", actor_id="m1", tenant_id=alpha),
        AuditPrincipal(role="audit_operator_reader", actor_id="op1", opt_in_signed=True),
        AuditPrincipal(role="collector_service", actor_id="c1", tenant_id=alpha),
        AuditPrincipal(role="catalog_maintainer", actor_id="cm1"),
        AuditPrincipal(role="unknown_role", actor_id="u1", tenant_id=alpha),
    ]
    fresh_ev = _make_event(spec, event_id="e5000001-0000-4000-8000-000000000001")
    for principal in non_writers:
        with pytest.raises(AuditError) as exc_append:
            sink.append(principal, fresh_ev)
        assert exc_append.value.code == AuditErrorCode.UNAUTHORIZED_ROLE

    non_readers = [
        writer,
        AuditPrincipal(role="ordinary_tenant_member", actor_id="m1", tenant_id=alpha),
        AuditPrincipal(role="collector_service", actor_id="c1", tenant_id=alpha),
        AuditPrincipal(role="catalog_maintainer", actor_id="cm1"),
        AuditPrincipal(role="unknown_role", actor_id="u1", tenant_id=alpha),
    ]
    for principal in non_readers:
        with pytest.raises(AuditError) as exc_query:
            sink.query(principal)
        assert exc_query.value.code == AuditErrorCode.UNAUTHORIZED_ROLE
        with pytest.raises(AuditError) as exc_export:
            sink.export_events(principal)
        assert exc_export.value.code == AuditErrorCode.UNAUTHORIZED_ROLE

    # Cross-tenant query/export denied for tenant_audit_reader.
    alpha_reader = AuditPrincipal(role="tenant_audit_reader", actor_id="r1", tenant_id=alpha)
    with pytest.raises(AuditError) as exc_xt_q:
        sink.query(alpha_reader, tenant_id=beta)
    assert exc_xt_q.value.code == AuditErrorCode.TENANT_MISMATCH
    with pytest.raises(AuditError) as exc_xt_e:
        sink.export_events(alpha_reader, tenant_id=beta)
    assert exc_xt_e.value.code == AuditErrorCode.TENANT_MISMATCH

    # Operator reader requires signed opt-in.
    op_unsigned = AuditPrincipal(
        role="audit_operator_reader", actor_id="op-unsigned", opt_in_signed=False
    )
    with pytest.raises(AuditError) as exc_op:
        sink.query(op_unsigned)
    assert exc_op.value.code == AuditErrorCode.OPERATOR_OPT_IN_REQUIRED


def test_ordinary_tenant_readers_and_all_roles_cannot_edit_or_delete() -> None:
    spec = _spec()
    sink = InMemoryAuditSink(spec)
    writer = _writer()
    ev = spec["sample_events"][0]
    sink.append(writer, ev)

    principals = [
        AuditPrincipal(role="ordinary_tenant_member", actor_id="member-01", tenant_id=spec["tenants"]["alpha"]),
        AuditPrincipal(role="tenant_audit_reader", actor_id="reader-01", tenant_id=spec["tenants"]["alpha"]),
        AuditPrincipal(role="audit_operator_reader", actor_id="op-01", opt_in_signed=True),
        writer,
    ]
    for principal in principals:
        with pytest.raises(AuditError) as exc_edit:
            sink.edit_event(principal, ev["event_id"], {"outcome": "allowed"})
        assert exc_edit.value.code == AuditErrorCode.AUDIT_LOGS_IMMUTABLE

        with pytest.raises(AuditError) as exc_del:
            sink.delete_event(principal, ev["event_id"])
        assert exc_del.value.code == AuditErrorCode.AUDIT_LOGS_IMMUTABLE


def test_tenant_export_omits_operator_only_fields() -> None:
    spec = _spec()
    sink = InMemoryAuditSink(spec)
    writer = _writer()
    for ev in spec["sample_events"]:
        sink.append(writer, ev)

    alpha = spec["tenants"]["alpha"]
    alpha_reader = AuditPrincipal(
        role="tenant_audit_reader", actor_id="reader-alpha", tenant_id=alpha
    )
    export_bundle = sink.export_events(alpha_reader)
    assert export_bundle["includes_operator_fields"] is False
    assert export_bundle["count"] == 6
    assert len(export_bundle["export_sha256"]) == 64

    serialized = json.dumps(export_bundle["events"])
    for op_field in spec["operator_only_fields"]:
        assert op_field not in serialized

    # Operator reader with signed opt-in receives operator_metadata.
    operator = AuditPrincipal(
        role="audit_operator_reader", actor_id="operator-01", opt_in_signed=True
    )
    op_export = sink.export_events(operator)
    assert op_export["includes_operator_fields"] is True
    assert op_export["count"] == len(spec["sample_events"])
    assert all("operator_metadata" in row for row in op_export["events"])


def test_sink_failure_fail_closed_and_bounded_delayed_retry() -> None:
    spec = _spec()
    sink = InMemoryAuditSink(spec)
    writer = _writer()
    emitter = AuditEmitterWithRetry(sink=sink, writer=writer, spec=spec)

    sink.sink_unavailable = True

    # Critical mutations fail closed immediately without buffering.
    critical_ev = _make_event(
        spec,
        event_id="e6000001-0000-4000-8000-000000000001",
        event_type="admin.role_changed",
        operation_domain="admin",
        actor_category="tenant_admin",
        action="admin.update_role",
        scope_kind="tenant",
        metadata={"target_subject_id": "subject-synth-02", "new_role": "admin"},
    )
    with pytest.raises(AuditError) as exc_crit:
        emitter.emit(critical_ev)
    assert exc_crit.value.code == AuditErrorCode.SINK_UNAVAILABLE
    assert len(emitter.pending_buffer) == 0

    # Retryable auth event buffers during outage and recovers as delayed.
    auth_ev = _make_event(
        spec,
        event_id="e6000001-0000-4000-8000-000000000002",
        event_type="auth.token_authenticated",
        operation_domain="authentication",
        actor_category="collector_service",
        action="auth.authenticate",
        observed_at="2026-06-01T14:00:00Z",
        ingested_at="2026-06-01T14:00:01Z",
        ingestion_status="timely",
    )
    assert emitter.emit(auth_ev) == "buffered_for_retry"
    assert len(emitter.pending_buffer) == 1

    # Sink recovers 5 minutes later -> flushed with preserved event_id & observed_at, marked delayed.
    sink.sink_unavailable = False
    flushed = emitter.flush_retries("2026-06-01T14:05:00Z")
    assert len(flushed) == 1
    assert flushed[0].status == "appended"
    assert flushed[0].ingestion_status == "delayed"
    assert len(emitter.pending_buffer) == 0

    operator = AuditPrincipal(
        role="audit_operator_reader", actor_id="op-01", opt_in_signed=True
    )
    stored = sink.query(operator)
    assert len(stored) == 1
    assert stored[0]["event_id"] == "e6000001-0000-4000-8000-000000000002"
    assert stored[0]["observed_at"] == "2026-06-01T14:00:00Z"
    assert stored[0]["ingested_at"] == "2026-06-01T14:05:00Z"
    assert stored[0]["ingestion_status"] == "delayed"
    assert stored[0]["operator_metadata"]["sink_retry_count"] == 1


def test_sink_retry_exhaustion_and_buffer_cap_fail_closed() -> None:
    spec = _spec()
    sink = InMemoryAuditSink(spec)
    writer = _writer()
    emitter = AuditEmitterWithRetry(sink=sink, writer=writer, spec=spec)
    sink.sink_unavailable = True

    ev = _make_event(
        spec,
        event_id="e7000001-0000-4000-8000-000000000001",
        observed_at="2026-06-01T15:00:00Z",
        ingested_at="2026-06-01T15:00:01Z",
    )
    assert emitter.emit(ev) == "buffered_for_retry"
    # Exceed max_retries (3): attempts 1 -> 2 -> 3 -> 4 fails closed.
    assert emitter.flush_retries("2026-06-01T15:00:10Z") == []
    assert emitter.flush_retries("2026-06-01T15:00:25Z") == []
    with pytest.raises(AuditError) as exc_exhaust:
        emitter.flush_retries("2026-06-01T15:02:00Z")
    assert exc_exhaust.value.code == AuditErrorCode.BUFFER_EXHAUSTED


def test_sanitized_errors_have_empty_details() -> None:
    err = AuditError(AuditErrorCode.FORBIDDEN_PAYLOAD_FIELD, "forbidden field rejected")
    rendered = err.to_sanitized_dict()
    assert rendered == {
        "code": "forbidden_payload_field",
        "message": "forbidden field rejected",
        "details": {},
    }
