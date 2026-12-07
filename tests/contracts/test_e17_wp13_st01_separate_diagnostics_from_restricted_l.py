"""Offline ST01 contract tests for separating diagnostics from restricted lineage (UAD-E17-WP13-T01-ST01, #1313).

Exercises the parent T01 module (`ops/observability/e17_wp13_emit_bounded_structured_operations_logs.py`)
and `ops/observability/log-schema.json` against the synthetic ST01 scenarios and negative controls in
`tests/fixtures/observability/e17-wp13-operations-logs.json`:
  - Shared ops sink receives only an opaque `auditref://user_data/...` token with
    `collection_boundary == "user_data_ref_only"` and zero device facts, raw payloads, UUIDs,
    tenant IDs, unit serials, secrets, or synthetic forbidden markers.
  - Unit-specific source lineage and unverified fields remain strictly inside `user_data`
    (`RestrictedLineageStore`) for authorized operator lookup, while fabricated/unauthorized
    `audit_ref` tokens return `None`.
  - Missing logger (`logger=None`), logger with `sink=None`, disabled sink (`sink.disable()`),
    and failing sink (`fail_on_write=True`) never crash passive discovery, preserve `user_data`
    lineage, and record schema-valid bounded fallback output with zero marker leaks.
  - Negative controls verify fail-closed rejection of mismatched `collection_boundary`, invalid
    `audit_ref` schemes/path traversal/UUID leakage, `passive_discovery_only=false`, raw payload
    fields, and leaked synthetic markers.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCHEMA_PATH = ROOT / "ops" / "observability" / "log-schema.json"
MODULE_PATH = ROOT / "ops" / "observability" / "e17_wp13_emit_bounded_structured_operations_logs.py"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "observability" / "e17-wp13-operations-logs.json"
DOC_PATH = ROOT / "docs" / "release" / "emit-bounded-structured-operations-logs.md"


def _load_parent_module():
    name = "e17_wp13_emit_bounded_structured_operations_logs"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_MOD = _load_parent_module()
SCHEMA = _MOD.load_schema(SCHEMA_PATH)
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
MARKERS = tuple(FIXTURE["synthetic_forbidden_markers"])
TEST_HMAC_KEY = b"synthetic-test-hmac-key-for-e17-wp13-st01-offline-suite"


def _make_logger(*, sink=None):
    return _MOD.OperationsLogger(
        sink=sink,
        hmac_key=TEST_HMAC_KEY,
        environment="local_lab_synthetic",
        extra_forbidden_markers=MARKERS,
        schema=SCHEMA,
    )


def _apply_dotted_mutation(target: dict, dotted_key: str, value) -> None:
    parts = dotted_key.split(".")
    cursor = target
    for key in parts[:-1]:
        cursor = cursor[key]
    cursor[parts[-1]] = value


# ---------------------------------------------------------------------------
# 1. Deliverables, schema, and doc-sync verification
# ---------------------------------------------------------------------------


def test_st01_deliverables_schema_and_doc_sync() -> None:
    assert SCHEMA_PATH.is_file(), SCHEMA_PATH
    assert MODULE_PATH.is_file(), MODULE_PATH
    assert FIXTURE_PATH.is_file(), FIXTURE_PATH
    assert DOC_PATH.is_file(), DOC_PATH
    assert not (ROOT / "db").exists()

    assert "UAD-E17-WP13-T01-ST01" in FIXTURE["subtasks"]
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["operational_approval_granted"] is False

    # Schema enforces audit_ref format and user_data_ref_only conditional boundary.
    audit_ref_schema = SCHEMA["properties"]["audit_ref"]
    assert audit_ref_schema["type"] == ["string", "null"]
    assert audit_ref_schema["pattern"] == (
        "^auditref://user_data/[a-z][a-z0-9_-]{1,31}/[0-9a-f]{16,32}$"
    )
    all_of = SCHEMA["allOf"]
    assert any(
        rule.get("if", {}).get("required") == ["audit_ref"]
        and rule.get("then", {})
        .get("properties", {})
        .get("bounded_context", {})
        .get("properties", {})
        .get("collection_boundary")
        == {"const": "user_data_ref_only"}
        for rule in all_of
    )

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    assert "#1313" in doc_text
    assert "UAD-E17-WP13-T01-ST01" in doc_text
    assert "auditref://user_data/" in doc_text
    assert "user_data_ref_only" in doc_text
    assert "test_e17_wp13_st01_separate_diagnostics_from_restricted_l.py" in doc_text


# ---------------------------------------------------------------------------
# 2. ST01 lineage separation cases (shared sink vs user_data restricted store)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    FIXTURE["st01_lineage_separation_cases"],
    ids=lambda c: c["case_id"],
)
def test_st01_lineage_separation_scenarios(case: dict) -> None:
    sink = _MOD.InMemorySharedOpsSink()
    store = _MOD.RestrictedLineageStore(hmac_key=TEST_HMAC_KEY)
    logger = _make_logger(sink=sink)
    event = copy.deepcopy(case["event"])

    result = _MOD.process_discovery_or_ingest_event(
        event,
        logger=logger,
        restricted_store=store,
    )

    assert result["status"] == "completed_passive_only"
    assert result["persisted_schema"] == case["expected_persisted_schema"]
    assert result["compute_execution"] == "blocked_opt_in_required"
    assert result["unverified_fields_explicit"] is True
    assert result["emitted"] is True
    assert result["fallback_recorded"] is False
    assert result["sink_status"] == "active"

    audit_ref = result["audit_ref"]
    assert isinstance(audit_ref, str)
    assert re.fullmatch(
        rf"^auditref://user_data/{case['expected_record_class']}/[0-9a-f]{{24}}$",
        audit_ref,
    )

    # Shared sink must hold only the opaque audit_ref token and bounded metadata.
    assert len(sink.entries) == 1
    entry = sink.entries[0]
    assert entry["audit_ref"] == audit_ref
    assert entry["bounded_context"]["collection_boundary"] == case["expected_collection_boundary"]
    assert entry["bounded_context"]["passive_discovery_only"] is True
    assert entry["bounded_context"]["compute_opt_in_granted"] is False
    assert entry["bounded_context"]["unverified_fields_preserved"] is True

    validation = _MOD.validate_log_entry(
        entry, schema=SCHEMA, extra_forbidden_markers=MARKERS
    )
    assert validation.valid is True, validation.issues

    serialized = sink.as_jsonl()
    assert _MOD.scan_output_for_forbidden_markers(
        serialized, extra_forbidden_markers=MARKERS
    ) == []
    # Confirm none of the unit-specific facts leaked into shared sink JSONL.
    assert event["device_id"] not in serialized
    assert event["tenant_id"] not in serialized
    assert event["source_record_id"] not in serialized
    for raw_key, raw_val in event["raw_value"].items():
        assert str(raw_val) not in serialized, f"raw_value[{raw_key!r}] leaked"

    # Authorized operator lookup retrieves full restricted lineage from user_data.
    lineage = store.get_for_authorized_operator(audit_ref)
    assert lineage is not None
    assert lineage["schema"] == "user_data"
    assert lineage["audit_ref"] == audit_ref
    assert lineage["record_class"] == case["expected_record_class"]
    facts = lineage["facts"]
    assert facts["device_id"] == event["device_id"]
    assert facts["tenant_id"] == event["tenant_id"]
    assert facts["source_id"] == event["source_id"]
    assert facts["source_record_id"] == event["source_record_id"]
    assert facts["raw_value"] == event["raw_value"]
    assert facts["unverified_fields"] == case["expected_unverified_fields"]
    assert facts["catalog_id"] == event["catalog_id"]
    assert facts["match_confidence"] == event["match_confidence"]

    # Fabricated or unknown audit_ref cannot resolve restricted lineage.
    assert (
        store.get_for_authorized_operator(
            "auditref://user_data/passive_observation/ffffffffffffffffffffffff"
        )
        is None
    )


# ---------------------------------------------------------------------------
# 3. ST01 sink & logger resilience cases (missing/disabled/failing/none sink)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    FIXTURE["st01_sink_resilience_cases"],
    ids=lambda c: c["case_id"],
)
def test_st01_sink_resilience_and_safe_fallback(case: dict) -> None:
    store = _MOD.RestrictedLineageStore(hmac_key=TEST_HMAC_KEY)
    event = copy.deepcopy(case["event"])
    mode = case["sink_mode"]

    sink = None
    logger = None
    if mode == "missing_logger":
        logger = None
    elif mode == "disabled_sink":
        sink = _MOD.InMemorySharedOpsSink(enabled=True)
        sink.disable()
        logger = _make_logger(sink=sink)
    elif mode == "failing_sink":
        sink = _MOD.InMemorySharedOpsSink(enabled=True, fail_on_write=True)
        logger = _make_logger(sink=sink)
    elif mode == "logger_none_sink":
        logger = _make_logger(sink=None)
    else:
        pytest.fail(f"Unknown sink_mode in fixture: {mode!r}")

    result = _MOD.process_discovery_or_ingest_event(
        event,
        logger=logger,
        restricted_store=store,
    )

    assert result["status"] == case["expected_status"]
    assert result["persisted_schema"] == case["expected_persisted_schema"]
    assert result["log_status"] == case["expected_log_status"]
    assert result["emitted"] is case["expected_emitted"]
    assert result["fallback_recorded"] is case["expected_fallback_recorded"]
    assert result.get("sink_status") == case["expected_sink_status"]
    assert store.count == 1

    audit_ref = result["audit_ref"]
    assert isinstance(audit_ref, str)
    assert audit_ref.startswith("auditref://user_data/passive_observation/")
    lineage = store.get_for_authorized_operator(audit_ref)
    assert lineage is not None
    assert lineage["facts"]["raw_value"] == event["raw_value"]

    if sink is not None:
        assert len(sink.entries) == 0

    if logger is not None:
        assert len(logger.fallback_buffer) == 1
        fallback_entry = logger.fallback_buffer[0]
        assert fallback_entry["severity"] == "WARN"
        assert fallback_entry["outcome"] == "fallback"
        assert fallback_entry["error_code"] == "SINK_UNAVAILABLE"
        assert fallback_entry["audit_ref"] == audit_ref
        assert fallback_entry["bounded_context"]["collection_boundary"] == "user_data_ref_only"
        assert fallback_entry["bounded_context"]["sink_status"] == case["expected_sink_status"]
        assert fallback_entry["bounded_context"]["passive_discovery_only"] is True

        validation = _MOD.validate_log_entry(
            fallback_entry, schema=SCHEMA, extra_forbidden_markers=MARKERS
        )
        assert validation.valid is True, validation.issues
        assert _MOD.scan_output_for_forbidden_markers(
            fallback_entry, extra_forbidden_markers=MARKERS
        ) == []
        fallback_json = json.dumps(fallback_entry, sort_keys=True)
        assert event["device_id"] not in fallback_json
        assert event["tenant_id"] not in fallback_json
        for raw_val in event["raw_value"].values():
            assert str(raw_val) not in fallback_json


def test_st01_disable_then_reenable_sink_recovers_cleanly() -> None:
    sink = _MOD.InMemorySharedOpsSink(enabled=True)
    store = _MOD.RestrictedLineageStore(hmac_key=TEST_HMAC_KEY)
    logger = _make_logger(sink=sink)
    first_event = copy.deepcopy(FIXTURE["st01_lineage_separation_cases"][0]["event"])
    second_event = copy.deepcopy(FIXTURE["st01_lineage_separation_cases"][1]["event"])

    sink.disable()
    disabled_res = _MOD.process_discovery_or_ingest_event(
        first_event, logger=logger, restricted_store=store
    )
    assert disabled_res["status"] == "completed_passive_only"
    assert disabled_res["emitted"] is False
    assert disabled_res["fallback_recorded"] is True
    assert disabled_res["sink_status"] == "disabled"
    assert len(sink.entries) == 0
    assert len(logger.fallback_buffer) == 1

    sink.enable()
    enabled_res = _MOD.process_discovery_or_ingest_event(
        second_event, logger=logger, restricted_store=store
    )
    assert enabled_res["status"] == "completed_passive_only"
    assert enabled_res["emitted"] is True
    assert enabled_res["fallback_recorded"] is False
    assert enabled_res["sink_status"] == "active"
    assert len(sink.entries) == 1
    assert sink.entries[0]["audit_ref"] == enabled_res["audit_ref"]
    assert store.count == 2
    assert _MOD.scan_output_for_forbidden_markers(
        sink.as_jsonl(), extra_forbidden_markers=MARKERS
    ) == []


# ---------------------------------------------------------------------------
# 4. ST01 negative controls & exception-path audit_ref separation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "control",
    FIXTURE["st01_negative_controls"],
    ids=lambda c: c["case_id"],
)
def test_st01_negative_controls_fail_closed(control: dict) -> None:
    candidate = copy.deepcopy(FIXTURE["valid_log_entries"][0])
    for dotted_key, value in control["mutation"].items():
        _apply_dotted_mutation(candidate, dotted_key, copy.deepcopy(value))

    validation = _MOD.validate_log_entry(
        candidate, schema=SCHEMA, extra_forbidden_markers=MARKERS
    )
    assert validation.valid is False, f"{control['case_id']} unexpectedly validated"
    expected_sub = control["expected_issue_substring"]
    assert any(expected_sub in issue for issue in validation.issues), (
        f"{control['case_id']}: expected {expected_sub!r} in {validation.issues}"
    )


def test_st01_exception_with_audit_ref_keeps_device_facts_out_of_shared_sink() -> None:
    sink = _MOD.InMemorySharedOpsSink()
    store = _MOD.RestrictedLineageStore(hmac_key=TEST_HMAC_KEY)
    logger = _make_logger(sink=sink)

    audit_ref = store.record_lineage(
        record_class="exception_lineage",
        lineage_key="synthetic-st01-exception-001",
        facts={
            "device_id": "00000000-0000-4000-8000-000000001999",
            "unit_serial": "synthetic-serial-exception-001",
            "raw_value": {"marker": MARKERS[0]},
        },
    )

    try:
        raise RuntimeError(
            f"normalize failed device_id=00000000-0000-4000-8000-000000001999 "
            f"unit_serial=synthetic-serial-exception-001 marker={MARKERS[0]}\nstack line"
        )
    except RuntimeError as exc:
        res = logger.emit_exception(
            component="normalizer",
            exc=exc,
            stage="normalize",
            source_namespace="osquery",
            correlation_raw_id="00000000-0000-4000-8000-000000001999",
            audit_ref=audit_ref,
        )

    assert res.emitted is True
    assert len(sink.entries) == 1
    entry = sink.entries[0]
    assert entry["audit_ref"] == audit_ref
    assert entry["bounded_context"]["collection_boundary"] == "user_data_ref_only"
    assert entry["bounded_context"]["redaction_applied"] is True
    assert entry["error_code"] == "REDACTED_EXCEPTION"
    assert _MOD.validate_log_entry(
        entry, schema=SCHEMA, extra_forbidden_markers=MARKERS
    ).valid
    assert _MOD.scan_output_for_forbidden_markers(
        sink.as_jsonl(), extra_forbidden_markers=MARKERS
    ) == []
    assert "synthetic-serial-exception-001" not in sink.as_jsonl()
    assert store.get_for_authorized_operator(audit_ref)["facts"]["unit_serial"] == (
        "synthetic-serial-exception-001"
    )


def test_st01_emit_blocks_non_conforming_candidate_to_fallback_without_writing_sink() -> None:
    sink = _MOD.InMemorySharedOpsSink()
    logger = _make_logger(sink=sink)

    # Attempt to emit with an invalid timestamp_utc and a non-user_data audit_ref;
    # logger must drop invalid audit_ref, block the candidate from sink, and record safe fallback.
    res = logger.emit(
        component="collector",
        severity="INFO",
        error_code="NONE",
        correlation_scope="discovery",
        correlation_raw_id="synthetic-bad-candidate",
        outcome="success",
        message=f"candidate message {MARKERS[0]}",
        stage="persist_raw",
        source_namespace="osquery",
        audit_ref="auditref://hardware_catalog/bad/0123456789abcdef",
        timestamp_utc="2026-12-07 01:00:00",
    )

    assert res.emitted is False
    assert res.fallback_recorded is True
    assert res.sink_status == "fallback_safe"
    assert len(sink.entries) == 0
    assert len(logger.fallback_buffer) == 1
    fb = logger.fallback_buffer[0]
    assert fb["audit_ref"] is None
    assert fb["bounded_context"]["collection_boundary"] == "ops_shared"
    assert fb["error_code"] == "SCHEMA_VALIDATION_FAILED"
    assert _MOD.validate_log_entry(
        fb, schema=SCHEMA, extra_forbidden_markers=MARKERS
    ).valid
    assert _MOD.scan_output_for_forbidden_markers(
        fb, extra_forbidden_markers=MARKERS
    ) == []
