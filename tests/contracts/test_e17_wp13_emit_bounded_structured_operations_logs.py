"""Offline contract and unit tests for bounded structured operations logs (UAD-E17-WP13-T01, #1290, #1313).

Covers:
  - ops/observability/log-schema.json Draft 2020-12 integrity and closed-set bounds.
  - Positive & negative schema validation (UTC timestamps, scoped correlation_id,
    error_code conditional enforcement, audit_ref collection boundary, byte bounds).
  - Malformed event and denied source cases with synthetic marker-bearing input,
    verifying schema conformance and zero marker/UUID/tenant/secret leakage.
  - Exception-path scrubbing (emit_exception) with marker-bearing exceptions.
  - ST01 separation of restricted lineage (auditref://user_data/...) from shared sink.
  - ST01 missing-logger and disabled/failing-sink resilience with safe fallback output.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCHEMA_PATH = ROOT / "ops" / "observability" / "log-schema.json"
MODULE_PATH = ROOT / "ops" / "observability" / "e17_wp13_emit_bounded_structured_operations_logs.py"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "observability" / "e17-wp13-operations-logs.json"
DOC_PATH = ROOT / "docs" / "release" / "emit-bounded-structured-operations-logs.md"

_SPEC = importlib.util.spec_from_file_location(
    "e17_wp13_emit_bounded_structured_operations_logs",
    MODULE_PATH,
)
assert _SPEC is not None and _SPEC.loader is not None
_MOD = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _MOD
_SPEC.loader.exec_module(_MOD)

FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
MARKERS = tuple(FIXTURE["synthetic_forbidden_markers"])
TEST_HMAC_KEY = b"synthetic-test-hmac-key-for-e17-wp13-offline-suite"


def _make_logger(*, sink=None, extra_markers=MARKERS):
    return _MOD.OperationsLogger(
        sink=sink if sink is not None else _MOD.InMemorySharedOpsSink(),
        hmac_key=TEST_HMAC_KEY,
        environment="local_lab_synthetic",
        extra_forbidden_markers=extra_markers,
    )


# ---------------------------------------------------------------------------
# 1. Schema and fixture contract verification
# ---------------------------------------------------------------------------


def test_deliverables_and_schema_contract() -> None:
    assert SCHEMA_PATH.is_file(), SCHEMA_PATH
    assert MODULE_PATH.is_file(), MODULE_PATH
    assert FIXTURE_PATH.is_file(), FIXTURE_PATH
    assert DOC_PATH.is_file(), DOC_PATH
    assert not (ROOT / "db").exists()

    schema = _MOD.load_schema(SCHEMA_PATH)
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["additionalProperties"] is False
    assert set(schema["required"]) == set(_MOD.REQUIRED_TOP_KEYS)
    assert schema["properties"]["schema_version"] == {"const": "1.0.0"}
    assert schema["properties"]["severity"]["enum"] == [
        "DEBUG",
        "INFO",
        "WARN",
        "ERROR",
        "CRITICAL",
    ]
    ctx_def = schema["$defs"]["bounded_context"]
    assert ctx_def["additionalProperties"] is False
    assert ctx_def["properties"]["passive_discovery_only"] == {"const": True}
    assert ctx_def["properties"]["byte_size"]["maximum"] == _MOD.MAX_LOG_ENTRY_BYTES
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["operational_approval_granted"] is False


@pytest.mark.parametrize("entry", FIXTURE["valid_log_entries"])
def test_fixture_valid_log_entries_conform_with_zero_markers(entry: dict) -> None:
    res = _MOD.validate_log_entry(copy.deepcopy(entry), extra_forbidden_markers=MARKERS)
    assert res.valid is True, res.issues
    assert 1 <= res.byte_size <= _MOD.MAX_LOG_ENTRY_BYTES


# ---------------------------------------------------------------------------
# 2. Negative schema & boundary tests
# ---------------------------------------------------------------------------


def test_negative_schema_validation_rejects_invalid_entries() -> None:
    base = copy.deepcopy(FIXTURE["valid_log_entries"][0])

    # Missing required field
    missing_ts = copy.deepcopy(base)
    del missing_ts["timestamp_utc"]
    assert not _MOD.validate_log_entry(missing_ts).valid

    # Non-UTC / naive timestamp
    naive_ts = copy.deepcopy(base)
    naive_ts["timestamp_utc"] = "2026-12-06T22:00:00+02:00"
    assert not _MOD.validate_log_entry(naive_ts).valid

    # Bare UUID in correlation_id
    raw_uuid_corr = copy.deepcopy(base)
    raw_uuid_corr["correlation_id"] = "00000000-0000-4000-8000-000000000101"
    assert not _MOD.validate_log_entry(raw_uuid_corr).valid

    # ERROR severity with NONE error_code fails conditional rule
    err_none = copy.deepcopy(base)
    err_none["severity"] = "ERROR"
    err_none["error_code"] = "NONE"
    assert not _MOD.validate_log_entry(err_none).valid

    # Non-null audit_ref must use user_data_ref_only collection boundary
    bad_boundary = copy.deepcopy(base)
    bad_boundary["bounded_context"]["collection_boundary"] = "hardware_catalog_read"
    assert not _MOD.validate_log_entry(bad_boundary).valid

    # Forbidden extra field (device_id / tenant_id / raw_value)
    for forbidden_key in ("device_id", "tenant_id", "raw_value"):
        extra = copy.deepcopy(base)
        extra[forbidden_key] = "synthetic-forbidden-extra"
        assert not _MOD.validate_log_entry(extra).valid

    # Multiline message rejected
    multiline = copy.deepcopy(base)
    multiline["message"] = "line1\nline2"
    assert not _MOD.validate_log_entry(multiline).valid

    # Boolean byte_size rejected (Python bool is int subclass)
    bool_size = copy.deepcopy(base)
    bool_size["bounded_context"]["byte_size"] = True
    assert not _MOD.validate_log_entry(bool_size).valid

    # Oversized message / entry > MAX_LOG_ENTRY_BYTES rejected
    oversized = copy.deepcopy(base)
    oversized["message"] = "x" * 300
    assert not _MOD.validate_log_entry(oversized).valid

    # Marker embedded in message rejected
    marker_leak = copy.deepcopy(base)
    marker_leak["message"] = f"leak {MARKERS[0]}"
    res = _MOD.validate_log_entry(marker_leak, extra_forbidden_markers=MARKERS)
    assert not res.valid
    assert any("synthetic forbidden marker leaked" in issue for issue in res.issues)


# ---------------------------------------------------------------------------
# 3. T01: Malformed event & denied source cases with marker-bearing input
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    FIXTURE["malformed_event_cases"],
    ids=lambda c: c["case_id"],
)
def test_malformed_events_with_markers_emit_clean_bounded_logs(case: dict) -> None:
    sink = _MOD.InMemorySharedOpsSink()
    store = _MOD.RestrictedLineageStore(hmac_key=TEST_HMAC_KEY)
    logger = _make_logger(sink=sink)

    result = _MOD.process_discovery_or_ingest_event(
        case["event"],
        logger=logger,
        restricted_store=store,
    )
    assert result["status"] == "rejected_malformed"
    assert result["persisted_schema"] is None
    assert result["emitted"] is True
    assert len(sink.entries) == 1

    entry = sink.entries[0]
    validation = _MOD.validate_log_entry(entry, extra_forbidden_markers=MARKERS)
    assert validation.valid is True, validation.issues
    assert entry["severity"] == "ERROR"
    assert entry["error_code"] == "MALFORMED_EVENT"
    assert entry["outcome"] == "rejected"
    assert entry["audit_ref"].startswith("auditref://user_data/malformed_event/")

    # Scan full serialized sink output for any forbidden markers or PII/secrets.
    violations = _MOD.scan_output_for_forbidden_markers(
        sink.as_jsonl(), extra_forbidden_markers=MARKERS
    )
    assert violations == []


def test_non_mapping_malformed_event_handled_safely() -> None:
    sink = _MOD.InMemorySharedOpsSink()
    store = _MOD.RestrictedLineageStore(hmac_key=TEST_HMAC_KEY)
    logger = _make_logger(sink=sink)

    result = _MOD.process_discovery_or_ingest_event(
        [MARKERS[0], "00000000-0000-4000-8000-000000000123"],
        logger=logger,
        restricted_store=store,
    )
    assert result["status"] == "rejected_malformed"
    assert len(sink.entries) == 1
    assert _MOD.validate_log_entry(sink.entries[0], extra_forbidden_markers=MARKERS).valid
    assert _MOD.scan_output_for_forbidden_markers(
        sink.as_jsonl(), extra_forbidden_markers=MARKERS
    ) == []


@pytest.mark.parametrize(
    "case",
    FIXTURE["denied_source_cases"],
    ids=lambda c: c["case_id"],
)
def test_denied_source_and_compute_opt_in_cases_never_leak_markers(case: dict) -> None:
    sink = _MOD.InMemorySharedOpsSink()
    store = _MOD.RestrictedLineageStore(hmac_key=TEST_HMAC_KEY)
    logger = _make_logger(sink=sink)
    denied_ids = (
        {case["event"]["source_id"]} if case.get("denied_source") else frozenset()
    )

    result = _MOD.process_discovery_or_ingest_event(
        case["event"],
        logger=logger,
        restricted_store=store,
        denied_sources=denied_ids,
    )
    assert result["status"] in {"denied", "denied_compute_opt_in"}
    assert result["persisted_schema"] is None
    assert result["emitted"] is True
    assert len(sink.entries) == 1

    entry = sink.entries[0]
    validation = _MOD.validate_log_entry(entry, extra_forbidden_markers=MARKERS)
    assert validation.valid is True, validation.issues
    assert entry["outcome"] == "denied"
    assert entry["error_code"] in {"DENIED_SOURCE", "COMPUTE_OPT_IN_REQUIRED"}
    assert entry["bounded_context"]["passive_discovery_only"] is True
    assert entry["bounded_context"]["compute_opt_in_granted"] is False

    violations = _MOD.scan_output_for_forbidden_markers(
        sink.as_jsonl(), extra_forbidden_markers=MARKERS
    )
    assert violations == []


# ---------------------------------------------------------------------------
# 4. T01: Exception-path scrubbing and size-bound enforcement
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    FIXTURE["exception_cases"],
    ids=lambda c: c["case_id"],
)
def test_exception_path_scrubs_markers_uuids_secrets_and_newlines(case: dict) -> None:
    sink = _MOD.InMemorySharedOpsSink()
    logger = _make_logger(sink=sink)

    try:
        raise ValueError(case["exception_message"])
    except ValueError as exc:
        res = logger.emit_exception(
            component=case["component"],
            exc=exc,
            stage=case["stage"],
            source_namespace=case["source_namespace"],
            correlation_raw_id="00000000-0000-4000-8000-000000000299",
        )

    assert res.emitted is True
    entry = sink.entries[0]
    validation = _MOD.validate_log_entry(entry, extra_forbidden_markers=MARKERS)
    assert validation.valid is True, validation.issues
    assert entry["severity"] == "ERROR"
    assert entry["error_code"] == "REDACTED_EXCEPTION"
    assert entry["bounded_context"]["redaction_applied"] is True
    assert "\n" not in entry["message"]
    assert _MOD.scan_output_for_forbidden_markers(
        sink.as_jsonl(), extra_forbidden_markers=MARKERS
    ) == []


def test_long_message_is_truncated_within_byte_bound() -> None:
    sink = _MOD.InMemorySharedOpsSink()
    logger = _make_logger(sink=sink)

    huge_payload = ("oversized-detail " * 400) + MARKERS[0]
    res = logger.emit(
        component="normalizer",
        severity="WARN",
        error_code="SIZE_BOUND_EXCEEDED",
        correlation_scope="normalizer",
        correlation_raw_id="synthetic-long-id",
        outcome="degraded",
        message=huge_payload,
        stage="normalize",
        source_namespace="osquery",
    )
    assert res.emitted is True
    entry = sink.entries[0]
    assert entry["bounded_context"]["truncated"] is True
    assert len(entry["message"]) <= _MOD.MAX_MESSAGE_LENGTH
    assert entry["bounded_context"]["byte_size"] <= _MOD.MAX_LOG_ENTRY_BYTES
    assert _MOD.validate_log_entry(entry, extra_forbidden_markers=MARKERS).valid


# ---------------------------------------------------------------------------
# 5. ST01: Restricted lineage separation & missing/disabled sink resilience
# ---------------------------------------------------------------------------


def test_st01_shared_sink_holds_audit_ref_only_while_user_data_keeps_lineage() -> None:
    sink = _MOD.InMemorySharedOpsSink()
    store = _MOD.RestrictedLineageStore(hmac_key=TEST_HMAC_KEY)
    logger = _make_logger(sink=sink)
    event = copy.deepcopy(FIXTURE["valid_passive_discovery_cases"][0])

    result = _MOD.process_discovery_or_ingest_event(
        event,
        logger=logger,
        restricted_store=store,
    )
    assert result["status"] == "completed_passive_only"
    assert result["persisted_schema"] == "user_data"
    assert result["compute_execution"] == "blocked_opt_in_required"
    assert result["unverified_fields_explicit"] is True

    audit_ref = result["audit_ref"]
    assert isinstance(audit_ref, str)
    assert audit_ref.startswith("auditref://user_data/passive_observation/")

    # Shared sink contains the audit_ref token and zero raw payload / device facts.
    entry = sink.entries[0]
    assert entry["audit_ref"] == audit_ref
    assert entry["bounded_context"]["collection_boundary"] == "user_data_ref_only"
    assert entry["bounded_context"]["unverified_fields_preserved"] is True
    assert _MOD.validate_log_entry(entry, extra_forbidden_markers=MARKERS).valid
    assert _MOD.scan_output_for_forbidden_markers(
        sink.as_jsonl(), extra_forbidden_markers=MARKERS
    ) == []

    # Authorized operator lookup in restricted user_data store still has full lineage.
    lineage = store.get_for_authorized_operator(audit_ref)
    assert lineage is not None
    assert lineage["schema"] == "user_data"
    assert lineage["facts"]["device_id"] == event["device_id"]
    assert lineage["facts"]["unverified_fields"] == ["cpu.stepping", "board.revision"]
    assert lineage["facts"]["catalog_id"] is None
    assert lineage["facts"]["match_confidence"] is None


def test_st01_missing_logger_cannot_crash_discovery() -> None:
    store = _MOD.RestrictedLineageStore(hmac_key=TEST_HMAC_KEY)
    event = copy.deepcopy(FIXTURE["valid_passive_discovery_cases"][0])

    result = _MOD.process_discovery_or_ingest_event(
        event,
        logger=None,
        restricted_store=store,
    )
    assert result["status"] == "completed_passive_only"
    assert result["persisted_schema"] == "user_data"
    assert result["log_status"] == "logger_missing_safe_noop"
    assert result["emitted"] is False
    assert store.count == 1


def test_st01_disabled_or_failing_sink_keeps_discovery_healthy_with_safe_fallback() -> None:
    sink = _MOD.InMemorySharedOpsSink()
    sink.disable()
    store = _MOD.RestrictedLineageStore(hmac_key=TEST_HMAC_KEY)
    logger = _make_logger(sink=sink)
    event = copy.deepcopy(FIXTURE["valid_passive_discovery_cases"][0])

    result = _MOD.process_discovery_or_ingest_event(
        event,
        logger=logger,
        restricted_store=store,
    )
    assert result["status"] == "completed_passive_only"
    assert result["persisted_schema"] == "user_data"
    assert result["emitted"] is False
    assert result["fallback_recorded"] is True
    assert result["sink_status"] == "disabled"
    assert len(sink.entries) == 0
    assert len(logger.fallback_buffer) == 1

    fallback_entry = logger.fallback_buffer[0]
    assert fallback_entry["outcome"] == "fallback"
    assert fallback_entry["error_code"] == "SINK_UNAVAILABLE"
    assert fallback_entry["bounded_context"]["sink_status"] == "disabled"
    assert _MOD.validate_log_entry(fallback_entry, extra_forbidden_markers=MARKERS).valid
    assert _MOD.scan_output_for_forbidden_markers(
        fallback_entry, extra_forbidden_markers=MARKERS
    ) == []

    # Also verify sink write exception falls back safely without crashing discovery.
    failing_sink = _MOD.InMemorySharedOpsSink(enabled=True, fail_on_write=True)
    logger_fail = _make_logger(sink=failing_sink)
    result_fail = _MOD.process_discovery_or_ingest_event(
        event,
        logger=logger_fail,
        restricted_store=store,
    )
    assert result_fail["status"] == "completed_passive_only"
    assert result_fail["emitted"] is False
    assert result_fail["fallback_recorded"] is True
    assert result_fail["sink_status"] == "unavailable"
    assert len(logger_fail.fallback_buffer) == 1
    assert _MOD.validate_log_entry(
        logger_fail.fallback_buffer[0], extra_forbidden_markers=MARKERS
    ).valid


def test_scanner_negative_controls_and_invalid_candidate_fallback() -> None:
    # Negative controls: scanner must detect forbidden keys, PII patterns, and markers.
    bad_payload = json.dumps(
        {
            "device_id": "00000000-0000-4000-8000-000000000777",
            "message": f"leak {MARKERS[0]} test@example.invalid 192.0.2.9",
        }
    )
    violations = _MOD.scan_output_for_forbidden_markers(
        bad_payload, extra_forbidden_markers=MARKERS
    )
    assert any("forbidden key 'device_id'" in v for v in violations)
    assert any("raw_uuid" in v for v in violations)
    assert any("email_address" in v for v in violations)
    assert any("ipv4_address" in v for v in violations)
    assert any("synthetic forbidden marker leaked" in v for v in violations)

    # Invalid candidate timestamp triggers fail-closed SCHEMA_VALIDATION_FAILED fallback.
    sink = _MOD.InMemorySharedOpsSink()
    logger = _make_logger(sink=sink)
    res = logger.emit(
        component="ingest",
        severity="INFO",
        error_code="NONE",
        correlation_scope="ingest",
        correlation_raw_id="synthetic-bad-ts",
        outcome="success",
        message="valid message",
        stage="receive",
        source_namespace="synthetic",
        timestamp_utc="not-a-utc-timestamp",
    )
    assert res.emitted is False
    assert res.fallback_recorded is True
    assert len(sink.entries) == 0
    assert logger.fallback_buffer[0]["error_code"] == "SCHEMA_VALIDATION_FAILED"
    assert _MOD.validate_log_entry(
        logger.fallback_buffer[0], extra_forbidden_markers=MARKERS
    ).valid
