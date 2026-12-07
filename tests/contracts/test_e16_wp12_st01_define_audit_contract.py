"""Offline stdlib-only contract tests for UAD-E16-WP12-T01-ST01 (#1237).

Exercises the audit event schema v1.0.0, retention class ``audit_logs``,
three-collection ``user_data`` boundary, redaction rules, bounded retry and
fail-closed sink outage behavior, repeated ``event_id`` deduplication vs.
conflict rejection, and missing/invalid ``observed_at`` / ``ingested_at``
negative controls in ``tests/fixtures/security/audit.json`` and
``docs/security/audit.md`` against the parent T01 module
(``docs/security/e16_wp12_specify_security_audit_records_and_protected_acc.py``)
and ``database/retention/retention_policy.py``.

Python 3.12+ stdlib only (+ pytest); 100% offline; synthetic data only.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

PARENT_T01_MODULE_PATH = (
    ROOT / "docs" / "security" / "e16_wp12_specify_security_audit_records_and_protected_acc.py"
)
RETENTION_MODULE_PATH = ROOT / "database" / "retention" / "retention_policy.py"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "audit.json"
DOC_PATH = ROOT / "docs" / "security" / "audit.md"


def _load_module(module_name: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules first."""
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module {module_name!r} from {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT_MOD = _load_module("uad_e16_wp12_t01_audit_contract_mod", PARENT_T01_MODULE_PATH)
RETENTION_MOD = _load_module("uad_e16_wp12_st01_retention_policy_mod", RETENTION_MODULE_PATH)

AuditEmitterWithRetry = PARENT_MOD.AuditEmitterWithRetry
AuditError = PARENT_MOD.AuditError
AuditErrorCode = PARENT_MOD.AuditErrorCode
AuditPrincipal = PARENT_MOD.AuditPrincipal
InMemoryAuditSink = PARENT_MOD.InMemoryAuditSink
REQUIRED_EVENT_FIELDS = PARENT_MOD.REQUIRED_EVENT_FIELDS
parse_event_catalog_from_doc = PARENT_MOD.parse_event_catalog_from_doc
parse_role_permissions_from_doc = PARENT_MOD.parse_role_permissions_from_doc
validate_audit_event = PARENT_MOD.validate_audit_event

SPEC: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
DOC_TEXT: str = DOC_PATH.read_text(encoding="utf-8")

ST01_CASES: list[dict[str, Any]] = SPEC["st01_contract_cases"]
ST01_NEGATIVE_CONTROLS: list[dict[str, Any]] = SPEC["st01_negative_controls"]

SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private_key_block"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "aws_access_key"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "github_token"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "slack_token"),
    (re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"), "stripe_live_key"),
    (re.compile(r"AIza[0-9A-Za-z_-]{20,}"), "google_api_key"),
    (
        re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
        "jwt_token",
    ),
)


def _writer() -> Any:
    return AuditPrincipal(role="audit_writer_service", actor_id="writer-synth-st01-01")


def _base_event(
    *,
    event_id: str = "f3000001-0000-4000-8000-000000000001",
    event_type: str = "auth.token_authenticated",
    operation_domain: str = "authentication",
    actor_category: str = "collector_service",
    actor_id: str = "collector-synth-st01-01",
    action: str = "auth.authenticate",
    tenant_id: str | None = None,
    scope_kind: str = "device",
    device_id: str | None = None,
    outcome: str = "allowed",
    observed_at: str = "2026-06-01T16:00:00Z",
    ingested_at: str = "2026-06-01T16:00:01Z",
    ingestion_status: str = "timely",
    metadata: dict[str, Any] | None = None,
    operator_metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    resolved_tenant = tenant_id or SPEC["tenants"]["alpha"]
    resolved_device = (
        device_id if scope_kind != "device" else (device_id or SPEC["devices"]["alpha_device_1"])
    )
    return {
        "event_id": event_id,
        "schema_version": SPEC["schema_version"],
        "retention_class": SPEC["retention_class"],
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
        "correlation_id": "corr-synth-st01-base",
        "source_collection": "user_data",
        "metadata": (
            copy.deepcopy(metadata)
            if metadata is not None
            else {"auth_method": "mtls_device_token", "key_id": "kid-synth-st01-v1"}
        ),
        "operator_metadata": (
            copy.deepcopy(operator_metadata)
            if operator_metadata is not None
            else {
                "internal_audit_reason": "ok",
                "sink_retry_count": 0,
                "source_ip_hash": "digest-synth-ip-st01",
                "policy_rule_id": "rule-synth-st01-01",
                "node_region": "synthetic-east",
            }
        ),
    }


def _apply_mutation(event: dict[str, Any], mutation: dict[str, Any]) -> dict[str, Any]:
    mutated = copy.deepcopy(event)
    op = mutation["op"]
    if op == "delete_field":
        mutated.pop(mutation["field"], None)
    elif op == "set_field":
        mutated[mutation["field"]] = copy.deepcopy(mutation["value"])
    elif op == "set_fields":
        for key, value in mutation["fields"].items():
            mutated[key] = copy.deepcopy(value)
    elif op == "set_metadata_key":
        mutated["metadata"][mutation["key"]] = copy.deepcopy(mutation["value"])
    else:
        raise AssertionError(f"Unsupported mutation op: {op!r}")
    return mutated


# ----------------------------------------------------------- layout & hygiene


def test_repo_layout_and_synthetic_fixture_hygiene() -> None:
    assert FIXTURE_PATH.is_file()
    assert DOC_PATH.is_file()

    # Forbidden __init__.py files and top-level db/ must not exist.
    for rel_dir in ("tests/contracts", "docs", "schemas", "collectors", "apps", "tests/integration"):
        assert not (ROOT / rel_dir / "__init__.py").exists(), rel_dir
    assert not (ROOT / "db").exists()

    # No .py files inside hyphenated directories under packages/.
    packages_dir = ROOT / "packages"
    for py_path in packages_dir.rglob("*.py"):
        rel_parts = py_path.relative_to(packages_dir).parts[:-1]
        assert not any("-" in part for part in rel_parts), py_path

    assert SPEC["synthetic_only"] is True
    assert SPEC["contains_real_pii_or_serials"] is False
    assert "UAD-E16-WP12-T01-ST01" in SPEC["issue_refs"]

    for path in (FIXTURE_PATH, DOC_PATH):
        text = path.read_text(encoding="utf-8")
        for pattern, label in SECRET_PATTERNS:
            assert not pattern.search(text), f"{path.name} leaked {label}"


def test_doc_sync_schema_retention_and_retry_contract() -> None:
    assert "UAD-E16-WP12-T01-ST01" in DOC_TEXT
    assert "#1237" in DOC_TEXT
    assert "test_e16_wp12_st01_define_audit_contract.py" in DOC_TEXT

    # Schema version, retention class, and three-collection isolation match retention policy.
    assert SPEC["schema_version"] == "1.0.0"
    assert SPEC["retention_class"] == RETENTION_MOD.RetentionClass.AUDIT_LOGS.value
    assert RETENTION_MOD.RetentionClass.AUDIT_LOGS not in RETENTION_MOD.CONSENT_SCOPED
    assert RETENTION_MOD.RetentionClass.AUDIT_LOGS not in RETENTION_MOD.TOMBSTONED

    # Every required field is documented in docs/security/audit.md.
    for field_name in REQUIRED_EVENT_FIELDS:
        assert f"`{field_name}`" in DOC_TEXT, f"missing field {field_name!r} in audit.md"
    assert "`operator_metadata`" in DOC_TEXT

    # Marker-delimited tables stay in exact parity with tests/fixtures/security/audit.json.
    assert parse_event_catalog_from_doc(DOC_TEXT) == SPEC["event_catalog"]
    assert parse_role_permissions_from_doc(DOC_TEXT) == SPEC["role_permissions"]

    # Bounded retry & delayed threshold constants align across doc and fixture.
    retry_policy = SPEC["sink_failure_modes"]["bounded_retry_policy"]
    assert retry_policy["max_buffer_events"] == 64
    assert retry_policy["max_retries"] == 3
    assert retry_policy["base_backoff_seconds"] == 5
    assert retry_policy["preserve_observed_at"] is True
    assert retry_policy["preserve_event_id"] is True
    assert retry_policy["mark_delayed_after_seconds"] == 60
    assert SPEC["delayed_ingestion_threshold_seconds"] == 60
    assert "max_buffer_events = 64" in DOC_TEXT
    assert "max_retries = 3" in DOC_TEXT
    assert "5s" in DOC_TEXT
    assert "60s" in DOC_TEXT


# ----------------------------------------------------------- sample & ST01 cases


def test_sample_events_distinguish_denied_allowed_and_delayed_records() -> None:
    validated = [validate_audit_event(ev, SPEC) for ev in SPEC["sample_events"]]
    assert len(validated) >= 7
    assert {ev["outcome"] for ev in validated} >= {"allowed", "denied"}
    assert {ev["ingestion_status"] for ev in validated} == {"timely", "delayed"}
    assert {ev["operation_domain"] for ev in validated} == {
        "authentication",
        "consent",
        "exports",
        "deletion",
        "admin",
    }
    assert all(ev["schema_version"] == "1.0.0" for ev in validated)
    assert all(ev["retention_class"] == "audit_logs" for ev in validated)
    assert all(ev["source_collection"] == "user_data" for ev in validated)


@pytest.mark.parametrize("case", ST01_CASES, ids=lambda item: item["case_id"])
def test_st01_contract_cases_against_parent_t01_module(case: dict[str, Any]) -> None:
    scenario = case["scenario"]
    expected = case["expected"]

    if scenario == "schema_validation":
        normalized = validate_audit_event(case["event"], SPEC)
        assert normalized["outcome"] == expected["outcome"]
        assert normalized["ingestion_status"] == expected["ingestion_status"]
        assert normalized["retention_class"] == expected["retention_class"]
        assert normalized["source_collection"] == expected["source_collection"]
        assert normalized["schema_version"] == expected["schema_version"]
        if "normalized_observed_at" in expected:
            assert normalized["observed_at"] == expected["normalized_observed_at"]
        if "normalized_ingested_at" in expected:
            assert normalized["ingested_at"] == expected["normalized_ingested_at"]

        sink = InMemoryAuditSink(SPEC)
        res = sink.append(_writer(), normalized)
        assert res.status == "appended"
        assert res.ingestion_status == expected["ingestion_status"]
        assert sink.total_events == 1

    elif scenario == "deduplication_idempotent":
        sink = InMemoryAuditSink(SPEC)
        writer = _writer()
        first = sink.append(writer, case["event"])
        replay = sink.append(writer, copy.deepcopy(case["event"]))
        assert first.status == expected["first_status"]
        assert replay.status == expected["replay_status"]
        assert replay.stored_count == expected["stored_count"]
        assert sink.total_events == expected["stored_count"]

    elif scenario == "bounded_retry_recovery":
        sink = InMemoryAuditSink(SPEC)
        writer = _writer()
        emitter = AuditEmitterWithRetry(sink=sink, writer=writer, spec=SPEC)

        sink.sink_unavailable = True
        assert emitter.emit(case["event"]) == expected["emit_result"]
        assert len(emitter.pending_buffer) == 1

        sink.sink_unavailable = False
        flushed = emitter.flush_retries(case["flush_at_utc"])
        assert len(flushed) == 1
        assert flushed[0].status == expected["flush_status"]
        assert flushed[0].ingestion_status == expected["ingestion_status"]
        assert len(emitter.pending_buffer) == 0

        operator = AuditPrincipal(
            role="audit_operator_reader", actor_id="op-synth-st01", opt_in_signed=True
        )
        records = sink.query(operator)
        assert len(records) == 1
        stored = records[0]
        assert stored["event_id"] == case["event"]["event_id"]
        assert stored["observed_at"] == expected["preserved_observed_at"]
        assert stored["ingested_at"] == expected["updated_ingested_at"]
        assert stored["ingestion_status"] == expected["ingestion_status"]
        assert stored["operator_metadata"]["sink_retry_count"] == expected["sink_retry_count"]

    else:
        raise AssertionError(f"Unknown ST01 contract scenario: {scenario!r}")


# ----------------------------------------------------------- negative controls


@pytest.mark.parametrize("control", ST01_NEGATIVE_CONTROLS, ids=lambda item: item["case_id"])
def test_st01_negative_controls_fail_closed(control: dict[str, Any]) -> None:
    kind = control["kind"]
    expected_error = control["expected_error"]

    if kind in ("schema_validation", "redaction"):
        candidate = _apply_mutation(_base_event(), control["mutation"])
        with pytest.raises(AuditError) as exc_info:
            validate_audit_event(candidate, SPEC)
        assert exc_info.value.code.value == expected_error
        sanitized = exc_info.value.to_sanitized_dict()
        assert sanitized["code"] == expected_error
        assert sanitized["details"] == {}
        assert "synthetic-placeholder" not in sanitized["message"]

    elif kind == "deduplication_conflict":
        sink = InMemoryAuditSink(SPEC)
        writer = _writer()
        original = _base_event(event_id=control["event_id"])
        assert sink.append(writer, original).status == "appended"

        conflicting = copy.deepcopy(original)
        conflicting["event_type"] = "auth.authentication_denied"
        conflicting["outcome"] = "denied"
        conflicting["metadata"] = {"denial_reason": "tampered_replay_rejected"}
        with pytest.raises(AuditError) as exc_info:
            sink.append(writer, conflicting)
        assert exc_info.value.code.value == expected_error
        assert sink.total_events == 1

    elif kind == "sink_outage_fail_closed":
        sink = InMemoryAuditSink(SPEC)
        writer = _writer()
        emitter = AuditEmitterWithRetry(sink=sink, writer=writer, spec=SPEC)
        sink.sink_unavailable = True

        critical = _base_event(
            event_id="f4000001-0000-4000-8000-000000000001",
            event_type=control["event_type"],
            operation_domain="admin",
            actor_category="tenant_admin",
            action="admin.update_role",
            scope_kind="tenant",
            metadata={"target_subject_id": "subject-synth-01", "new_role": "admin"},
        )
        with pytest.raises(AuditError) as exc_info:
            emitter.emit(critical)
        assert exc_info.value.code.value == expected_error
        assert len(emitter.pending_buffer) == 0

    elif kind == "retry_exhaustion":
        sink = InMemoryAuditSink(SPEC)
        writer = _writer()
        emitter = AuditEmitterWithRetry(sink=sink, writer=writer, spec=SPEC)
        sink.sink_unavailable = True

        ev = _base_event(event_id="f4000001-0000-4000-8000-000000000002")
        assert emitter.emit(ev) == "buffered_for_retry"
        # Initial emit counts as attempt 1; subsequent flushes up to max_retries fail closed after max_retries.
        for retry_idx in range(1, int(control["max_retries"])):
            ts = f"2026-06-01T16:0{retry_idx}:10Z"
            assert emitter.flush_retries(ts) == []
        with pytest.raises(AuditError) as exc_info:
            emitter.flush_retries("2026-06-01T16:05:00Z")
        assert exc_info.value.code.value == expected_error

    elif kind == "buffer_capacity_exhausted":
        sink = InMemoryAuditSink(SPEC)
        writer = _writer()
        emitter = AuditEmitterWithRetry(sink=sink, writer=writer, spec=SPEC)
        sink.sink_unavailable = True

        cap = int(control["max_buffer_events"])
        for idx in range(cap):
            ev = _base_event(event_id=f"f5000001-0000-4000-8000-{idx:012d}")
            assert emitter.emit(ev) == "buffered_for_retry"
        assert len(emitter.pending_buffer) == cap

        overflow = _base_event(event_id=f"f5000001-0000-4000-8000-{cap:012d}")
        with pytest.raises(AuditError) as exc_info:
            emitter.emit(overflow)
        assert exc_info.value.code.value == expected_error
        assert len(emitter.pending_buffer) == cap

    else:
        raise AssertionError(f"Unknown ST01 negative control kind: {kind!r}")


# ----------------------------------------------------------- exhaustive guards


@pytest.mark.parametrize("required_field", REQUIRED_EVENT_FIELDS)
def test_every_required_field_fails_closed_when_missing(required_field: str) -> None:
    ev = _base_event()
    del ev[required_field]
    with pytest.raises(AuditError) as exc_info:
        validate_audit_event(ev, SPEC)
    if required_field in ("observed_at", "ingested_at"):
        assert exc_info.value.code == AuditErrorCode.MISSING_TIMESTAMP
    else:
        assert exc_info.value.code == AuditErrorCode.INVALID_SCHEMA


@pytest.mark.parametrize("forbidden_key", SPEC["forbidden_payload_keys"])
def test_every_forbidden_payload_key_is_redacted_in_metadata_and_operator_metadata(
    forbidden_key: str,
) -> None:
    ev_meta = _base_event(metadata={"nested": {forbidden_key: "synthetic-placeholder-value"}})
    with pytest.raises(AuditError) as exc_meta:
        validate_audit_event(ev_meta, SPEC)
    assert exc_meta.value.code == AuditErrorCode.FORBIDDEN_PAYLOAD_FIELD

    ev_op = _base_event(
        operator_metadata={"nested": {forbidden_key: "synthetic-placeholder-value"}}
    )
    with pytest.raises(AuditError) as exc_op:
        validate_audit_event(ev_op, SPEC)
    assert exc_op.value.code == AuditErrorCode.FORBIDDEN_PAYLOAD_FIELD


@pytest.mark.parametrize("op_key", SPEC["operator_only_fields"])
def test_operator_only_fields_rejected_when_placed_in_tenant_metadata(op_key: str) -> None:
    ev = _base_event(metadata={op_key: "synthetic-placeholder-operator-detail"})
    with pytest.raises(AuditError) as exc_info:
        validate_audit_event(ev, SPEC)
    assert exc_info.value.code == AuditErrorCode.FORBIDDEN_PAYLOAD_FIELD


def test_inline_secret_material_constructed_in_memory_is_rejected() -> None:
    inline_samples = [
        "-----BEGIN " + "PRIVATE KEY----- synthetic-placeholder",
        "AKIA" + "0000000000000000",
        "ghp_" + "synthetic0123456789abcdef",
        "eyJ" + "syntheticHeader01.eyJsyntheticPayload02.syntheticSig03",
    ]
    for sample in inline_samples:
        ev = _base_event(metadata={"note": sample})
        with pytest.raises(AuditError) as exc_info:
            validate_audit_event(ev, SPEC)
        assert exc_info.value.code == AuditErrorCode.FORBIDDEN_PAYLOAD_FIELD


@pytest.mark.parametrize("critical_event_type", SPEC["sink_failure_modes"]["fail_closed_operations"])
def test_all_critical_operations_fail_closed_when_sink_unavailable(
    critical_event_type: str,
) -> None:
    catalog_entry = next(
        row for row in SPEC["event_catalog"] if row["event_type"] == critical_event_type
    )
    sink = InMemoryAuditSink(SPEC)
    emitter = AuditEmitterWithRetry(sink=sink, writer=_writer(), spec=SPEC)
    sink.sink_unavailable = True

    ev = _base_event(
        event_id="f6000001-0000-4000-8000-000000000001",
        event_type=critical_event_type,
        operation_domain=catalog_entry["operation_domain"],
        actor_category=catalog_entry["allowed_actor_categories"][0],
        action=catalog_entry["action"],
        scope_kind="tenant",
        outcome=catalog_entry["supported_outcomes"][0],
        metadata={"synthetic_note": "fail-closed-check"},
    )
    with pytest.raises(AuditError) as exc_info:
        emitter.emit(ev)
    assert exc_info.value.code == AuditErrorCode.SINK_UNAVAILABLE
    assert len(emitter.pending_buffer) == 0


def test_deterministic_ordering_and_tenant_export_omits_operator_fields() -> None:
    sink = InMemoryAuditSink(SPEC)
    writer = _writer()
    for ev in reversed(SPEC["sample_events"]):
        res = sink.append(writer, ev)
        assert res.status == "appended"

    alpha = SPEC["tenants"]["alpha"]
    reader = AuditPrincipal(role="tenant_audit_reader", actor_id="reader-synth-alpha", tenant_id=alpha)
    queried = sink.query(reader)
    assert [(item["observed_at"], item["ingested_at"], item["event_id"]) for item in queried] == sorted(
        (item["observed_at"], item["ingested_at"], item["event_id"]) for item in queried
    )
    assert any(item["outcome"] == "denied" for item in queried)
    assert any(item["ingestion_status"] == "delayed" for item in queried)

    exported = sink.export_events(reader)
    assert exported["includes_operator_fields"] is False
    serialized = json.dumps(exported["events"])
    for op_field in SPEC["operator_only_fields"]:
        assert op_field not in serialized
