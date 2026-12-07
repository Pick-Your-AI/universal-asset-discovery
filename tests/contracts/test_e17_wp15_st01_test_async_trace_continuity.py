"""Offline ST01 contract tests for async trace continuity (UAD-E17-WP15-T01-ST01, #1315).

Exercises the parent T01 module (`ops/observability/e17_wp15_scrubbed_trace_propagation.py`)
and policy (`ops/observability/trace-policy.yaml`) against the ST01 synthetic scenarios and
negative controls in `ops/observability/synthetic-trace-fixture.json`:
  - Parent/span links recorded across delayed queue handoff and redeliveries with zero
    duplicate parent links (`async_producer` deduplicated by `(trace_id, span_id)`).
  - Missing, empty, `ff`-version, all-zero, and malformed incoming `traceparent` headers
    create a new safe root (`parent_span_id: null`, `uad.root_reason:
    "missing_or_invalid_incoming_context"`), strip untrusted baggage, and preserve trace
    continuity across `collector_ingress -> queue_consumption -> database_work`.
  - Delaying the queue fixture and blocking export (`block_export=True`) keeps exporter
    failures bounded (`max_export_attempts: 1`), never retries ingestion
    (`ingestion_retry_count == 0`), and produces identical `committed_events_count` to
    unblocked runs; bounded queue overflow drops oldest without affecting ingestion commits.
  - Negative controls verify fail-closed rejection of duplicate parent links, invalid
    all-zero link IDs, leaked SQL/tenant/baggage fields, disallowed DB schemas/operations,
    and unsafe policy mutations.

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
POLICY_PATH = ROOT / "ops" / "observability" / "trace-policy.yaml"
MODULE_PATH = ROOT / "ops" / "observability" / "e17_wp15_scrubbed_trace_propagation.py"
FIXTURE_PATH = ROOT / "ops" / "observability" / "synthetic-trace-fixture.json"
DOC_PATH = ROOT / "docs" / "release" / "scrubbed-trace-propagation.md"


def _load_parent_module():
    name = "e17_wp15_scrubbed_trace_propagation"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_MOD = _load_parent_module()
LocalTraceRecorder = _MOD.LocalTraceRecorder
TracePolicyError = _MOD.TracePolicyError
extract_or_create_safe_context = _MOD.extract_or_create_safe_context
load_trace_policy = _MOD.load_trace_policy
parse_emitted_spans = _MOD.parse_emitted_spans
parse_traceparent = _MOD.parse_traceparent
run_synthetic_three_boundary_trace = _MOD.run_synthetic_three_boundary_trace
sanitize_span_attributes = _MOD.sanitize_span_attributes
validate_emitted_span = _MOD.validate_emitted_span
validate_trace_policy = _MOD.validate_trace_policy

FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
FORBIDDEN_MARKERS = tuple(FIXTURE["st01_synthetic_forbidden_markers"])
SINGLE_HANDOFF_CASES = [
    case
    for case in FIXTURE["st01_async_trace_continuity_cases"]
    if "invalid_traceparent_variants" not in case
]
VARIANT_CASES = [
    case
    for case in FIXTURE["st01_async_trace_continuity_cases"]
    if "invalid_traceparent_variants" in case
]
BLOCKED_BATCH = FIXTURE["st01_blocked_export_comparison_batch"]
NEGATIVE_CONTROLS = FIXTURE["st01_negative_controls"]


def _assert_no_forbidden_markers(payload_text: str) -> None:
    for marker in FORBIDDEN_MARKERS:
        assert marker not in payload_text, f"Leaked forbidden marker: {marker}"


def _clean_headers(raw_headers: dict | None) -> dict | None:
    if raw_headers is None:
        return None
    return {k: v for k, v in raw_headers.items() if k != "digest"}


# ---------------------------------------------------------------------------
# 1. Deliverables, policy async invariants, and doc parity
# ---------------------------------------------------------------------------


def test_st01_deliverables_policy_and_doc_parity() -> None:
    assert POLICY_PATH.is_file(), POLICY_PATH
    assert MODULE_PATH.is_file(), MODULE_PATH
    assert FIXTURE_PATH.is_file(), FIXTURE_PATH
    assert DOC_PATH.is_file(), DOC_PATH
    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()

    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["operational_approval_granted"] is False
    assert "UAD-E17-WP15-T01-ST01" in FIXTURE["subtasks"]
    assert FIXTURE["subtask_issue_refs"]["UAD-E17-WP15-T01-ST01"] == 1315

    policy = load_trace_policy(POLICY_PATH)
    assert validate_trace_policy(policy) == []

    # Async continuity & safe-root invariants in trace-policy.yaml
    boundaries = {b["boundary_id"]: b for b in policy["boundaries"]}
    assert boundaries["collector_ingress"]["missing_context_behavior"] == "new_safe_root"
    assert boundaries["queue_consumption"]["missing_context_behavior"] == "new_safe_root"
    assert boundaries["queue_consumption"]["async_link_on_handoff"] is True
    assert boundaries["queue_consumption"]["deduplicate_parent_links"] is True
    assert boundaries["database_work"]["missing_context_behavior"] == "new_safe_root"

    cp = policy["context_propagation"]
    assert cp["missing_or_invalid_incoming_context"]["action"] == "create_new_safe_root"
    assert cp["missing_or_invalid_incoming_context"]["parent_span_id"] is None
    assert cp["missing_or_invalid_incoming_context"]["clear_untrusted_links"] is True
    assert cp["async_continuity"]["record_producer_link_on_consumer_span"] is True
    assert cp["async_continuity"]["deduplicate_links_by"] == ["trace_id", "span_id"]
    assert cp["async_continuity"]["max_links_per_span"] >= 1

    exporter = policy["exporter"]
    assert exporter["fail_open_on_exporter_error"] is True
    assert exporter["retry_ingestion_on_export_failure"] is False
    assert exporter["max_export_attempts"] == 1
    assert exporter["drop_policy"] == "drop_oldest_and_count"

    inv = policy["architectural_invariants"]
    assert inv["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert inv["unit_records_confined_to"] == "user_data"
    assert inv["passive_discovery_only"] is True
    assert inv["compute_opt_in_required"] is True
    assert inv["compute_execution_controls_present"] is False

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    for token in (
        "UAD-E17-WP15-T01-ST01",
        "#1315",
        "test_e17_wp15_st01_test_async_trace_continuity.py",
        "ops/observability/synthetic-trace-fixture.json",
        "async_producer",
        "missing_or_invalid_incoming_context",
    ):
        assert token in doc_text, token


# ---------------------------------------------------------------------------
# 2. Delayed queue ingestion, deduplicated parent links, and safe roots
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("case", SINGLE_HANDOFF_CASES, ids=[c["case_id"] for c in SINGLE_HANDOFF_CASES])
def test_st01_delayed_handoff_and_missing_context_cases(case: dict) -> None:
    policy = load_trace_policy(POLICY_PATH)
    recorder = LocalTraceRecorder(policy=policy, block_export=case["block_export"])

    summary = run_synthetic_three_boundary_trace(
        policy=policy,
        recorder=recorder,
        synthetic_event=case["synthetic_event"],
        incoming_headers=_clean_headers(case["incoming_headers"]),
        environment=case["environment"],
        queue_delay_ms=case["queue_delay_ms"],
        redelivery_count=case["redelivery_count"],
    )

    assert summary["committed"] is True
    assert summary["committed_events_count"] == case["expected_committed_events_count"]
    assert summary["ingestion_retry_count"] == case["expected_ingestion_retry_count"]
    assert summary["dropped_baggage_count"] == case["expected_dropped_baggage_count"]
    assert summary["exported_span_count"] == case["expected_exported_span_count"]
    assert summary["ingress_trace_id"] == summary["queue_trace_id"] == summary["db_trace_id"]

    ndjson = recorder.export_ndjson()
    _assert_no_forbidden_markers(ndjson)
    _assert_no_forbidden_markers(json.dumps(summary["propagated_queue_headers"]))
    _assert_no_forbidden_markers(json.dumps(summary["propagated_db_headers"]))

    emitted = parse_emitted_spans(ndjson, policy)
    assert [s["boundary"] for s in emitted] == [
        "collector_ingress",
        "queue_consumption",
        "database_work",
    ]
    ingress_span, queue_span, db_span = emitted

    # Trace continuity across all three boundaries
    assert ingress_span["trace_id"] == queue_span["trace_id"] == db_span["trace_id"]
    assert ingress_span["attributes"]["uad.root_reason"] == case["expected_root_reason"]

    if case["expect_new_safe_root"]:
        assert ingress_span["parent_span_id"] is None
        assert ingress_span["links"] == []
    else:
        assert ingress_span["parent_span_id"] is not None

    # Queue consumption uses a single deduplicated async_producer SpanLink even across redeliveries
    assert queue_span["parent_span_id"] is None
    assert queue_span["attributes"]["uad.queue_delay_ms"] == case["queue_delay_ms"]
    assert queue_span["attributes"]["uad.root_reason"] == "async_queue_link"
    assert len(queue_span["links"]) == case["expected_link_count"] == 1
    assert queue_span["links"][0] == {
        "trace_id": ingress_span["trace_id"],
        "span_id": ingress_span["span_id"],
        "relationship": "async_producer",
    }

    # Database work links directly to queue consumption span without SQL values
    assert db_span["parent_span_id"] == queue_span["span_id"]
    assert db_span["attributes"]["db.schema"] == "user_data"
    assert db_span["attributes"]["db.table"] == case["synthetic_event"]["db_table"]


def test_st01_invalid_traceparent_variants_create_distinct_safe_roots_with_continuity() -> None:
    policy = load_trace_policy(POLICY_PATH)
    assert len(VARIANT_CASES) == 1
    case = VARIANT_CASES[0]

    seen_trace_ids: set[str] = set()
    for bad_traceparent in case["invalid_traceparent_variants"]:
        assert parse_traceparent(bad_traceparent) is None
        headers = {"baggage": case["baggage_header"]}
        if bad_traceparent is not None:
            headers["traceparent"] = bad_traceparent

        recorder = LocalTraceRecorder(policy=policy)
        summary = run_synthetic_three_boundary_trace(
            policy=policy,
            recorder=recorder,
            synthetic_event=case["synthetic_event"],
            incoming_headers=headers,
            environment=case["environment"],
            queue_delay_ms=case["queue_delay_ms"],
            redelivery_count=case["redelivery_count"],
        )

        ndjson = recorder.export_ndjson()
        _assert_no_forbidden_markers(ndjson)
        emitted = parse_emitted_spans(ndjson, policy)
        assert len(emitted) == 3

        ingress_span, queue_span, db_span = emitted
        assert ingress_span["parent_span_id"] is None
        assert ingress_span["links"] == []
        assert ingress_span["attributes"]["uad.root_reason"] == "missing_or_invalid_incoming_context"
        assert ingress_span["attributes"]["uad.baggage_dropped_count"] == 1
        assert summary["committed_events_count"] == 1
        assert summary["ingestion_retry_count"] == 0

        # Non-zero safe root trace_id propagated across delayed queue and database work
        assert ingress_span["trace_id"] != "0" * 32
        assert ingress_span["trace_id"] == queue_span["trace_id"] == db_span["trace_id"]
        assert len(queue_span["links"]) == 1
        assert queue_span["links"][0]["span_id"] == ingress_span["span_id"]
        assert db_span["parent_span_id"] == queue_span["span_id"]

        seen_trace_ids.add(ingress_span["trace_id"])

    assert len(seen_trace_ids) == len(case["invalid_traceparent_variants"])


def test_st01_recorded_delayed_missing_context_fixture_validates() -> None:
    policy = load_trace_policy(POLICY_PATH)
    raw_spans = [entry["span"] for entry in FIXTURE["st01_recorded_delayed_missing_context_spans"]]
    spans = parse_emitted_spans(raw_spans, policy)
    assert [s["boundary"] for s in spans] == [
        "collector_ingress",
        "queue_consumption",
        "database_work",
    ]

    ingress, queue, db = spans
    assert ingress["parent_span_id"] is None
    assert ingress["attributes"]["uad.root_reason"] == "missing_or_invalid_incoming_context"
    assert queue["parent_span_id"] is None
    assert queue["attributes"]["uad.queue_delay_ms"] == 15000
    assert queue["links"] == [
        {
            "trace_id": ingress["trace_id"],
            "span_id": ingress["span_id"],
            "relationship": "async_producer",
        }
    ]
    assert db["parent_span_id"] == queue["span_id"]
    assert db["attributes"]["db.schema"] == "user_data"
    _assert_no_forbidden_markers(json.dumps(spans))


# ---------------------------------------------------------------------------
# 3. Delay queue fixture, block export, and compare committed event counts
# ---------------------------------------------------------------------------


def test_st01_delayed_queue_blocked_export_preserves_committed_event_counts() -> None:
    policy = load_trace_policy(POLICY_PATH)
    unblocked = LocalTraceRecorder(policy=policy, block_export=False)
    blocked = LocalTraceRecorder(policy=policy, block_export=True)

    for event_spec in BLOCKED_BATCH["events"]:
        headers = _clean_headers(event_spec["incoming_headers"])
        res_ok = run_synthetic_three_boundary_trace(
            policy=policy,
            recorder=unblocked,
            synthetic_event=event_spec["synthetic_event"],
            incoming_headers=headers,
            environment=event_spec["environment"],
            queue_delay_ms=event_spec["queue_delay_ms"],
            redelivery_count=event_spec["redelivery_count"],
        )
        res_blocked = run_synthetic_three_boundary_trace(
            policy=policy,
            recorder=blocked,
            synthetic_event=event_spec["synthetic_event"],
            incoming_headers=headers,
            environment=event_spec["environment"],
            queue_delay_ms=event_spec["queue_delay_ms"],
            redelivery_count=event_spec["redelivery_count"],
        )
        assert res_ok["committed"] is True
        assert res_blocked["committed"] is True
        assert res_ok["committed_events_count"] == res_blocked["committed_events_count"]
        assert res_blocked["ingestion_retry_count"] == 0

    assert unblocked.committed_events_count == BLOCKED_BATCH["expected_committed_events_count"]
    assert blocked.committed_events_count == BLOCKED_BATCH["expected_committed_events_count"]
    assert blocked.committed_events_count == unblocked.committed_events_count

    assert blocked.ingestion_retry_count == BLOCKED_BATCH["expected_ingestion_retry_count"]
    assert blocked.export_attempts == BLOCKED_BATCH["expected_blocked_export_attempts"]
    assert blocked.exporter_error_count == BLOCKED_BATCH["expected_blocked_exporter_error_count"]
    assert blocked.dropped_export_count == BLOCKED_BATCH["expected_blocked_dropped_export_count"]
    assert len(blocked.recorded_spans) == BLOCKED_BATCH["expected_blocked_recorded_span_count"]

    unblocked_spans = parse_emitted_spans(unblocked.export_ndjson(), policy)
    assert len(unblocked_spans) == BLOCKED_BATCH["expected_unblocked_recorded_span_count"]
    _assert_no_forbidden_markers(unblocked.export_ndjson())


def test_st01_bounded_exporter_queue_drops_oldest_during_delayed_burst() -> None:
    policy = copy.deepcopy(load_trace_policy(POLICY_PATH))
    policy["exporter"]["max_queue_size"] = 4
    recorder = LocalTraceRecorder(policy=policy, block_export=False)

    for event_spec in BLOCKED_BATCH["events"][:2]:
        run_synthetic_three_boundary_trace(
            policy=policy,
            recorder=recorder,
            synthetic_event=event_spec["synthetic_event"],
            incoming_headers=_clean_headers(event_spec["incoming_headers"]),
            environment=event_spec["environment"],
            queue_delay_ms=event_spec["queue_delay_ms"],
            redelivery_count=event_spec["redelivery_count"],
        )

    assert recorder.committed_events_count == 2
    assert recorder.ingestion_retry_count == 0
    assert recorder.export_attempts == 6
    assert len(recorder.recorded_spans) == 4
    assert recorder.dropped_export_count == 2
    assert len(parse_emitted_spans(recorder.export_ndjson(), policy)) == 4


def test_st01_extract_safe_context_clears_untrusted_links_and_baggage_on_missing_parent() -> None:
    policy = load_trace_policy(POLICY_PATH)
    ctx, parent_id = extract_or_create_safe_context(
        {
            "traceparent": "00-00000000000000000000000000000000-1111222233334444-01",
            "baggage": "fake_private_st01_key=fake_val,uad.env=local_lab_synthetic",
            "tracestate": "uad_env=local_lab_synthetic,rogue_vendor_st01=drop_me",
        },
        environment="local_lab_synthetic",
        outcome="accepted",
        policy=policy,
    )
    assert parent_id is None
    assert ctx.is_new_safe_root is True
    assert ctx.root_reason == "missing_or_invalid_incoming_context"
    assert ctx.baggage == {"uad.env": "local_lab_synthetic"}
    assert ctx.tracestate == {"uad_env": "local_lab_synthetic"}
    assert ctx.dropped_baggage_count == 1


# ---------------------------------------------------------------------------
# 4. Negative controls (duplicate links, invalid IDs, leaks, unsafe policies)
# ---------------------------------------------------------------------------


def _apply_span_negative_mutation(span: dict, mutation_kind: str) -> None:
    if mutation_kind == "duplicate_parent_link":
        dup = {"trace_id": span["trace_id"], "span_id": "1020304050607080", "relationship": "async_producer"}
        span["links"] = [dup, dict(dup)]
    elif mutation_kind == "zero_link_trace_id":
        span["links"] = [{"trace_id": "0" * 32, "span_id": "1020304050607080", "relationship": "async_producer"}]
    elif mutation_kind == "zero_link_span_id":
        span["links"] = [{"trace_id": span["trace_id"], "span_id": "0" * 16, "relationship": "async_producer"}]
    elif mutation_kind == "forbidden_attr_db_statement":
        span["attributes"]["db.statement"] = "INSERT INTO user_data.raw_envelopes VALUES ('synthetic_leak')"
    elif mutation_kind == "forbidden_attr_tenant_id":
        span["attributes"]["tenant_id"] = "synthetic-tenant-placeholder-st01"
    elif mutation_kind == "untrusted_baggage":
        span["baggage"]["fake_private_st01_key"] = "fake_private_st01_value"
    else:
        raise AssertionError(f"Unknown span negative mutation_kind: {mutation_kind}")


def _apply_policy_negative_mutation(policy: dict, mutation_kind: str) -> None:
    if mutation_kind == "retry_ingestion_on_export_failure":
        policy["exporter"]["retry_ingestion_on_export_failure"] = True
    elif mutation_kind == "fail_open_on_exporter_error":
        policy["exporter"]["fail_open_on_exporter_error"] = False
    elif mutation_kind == "deduplicate_parent_links":
        policy["boundaries"][1]["deduplicate_parent_links"] = False
    elif mutation_kind == "missing_context_behavior":
        policy["boundaries"][0]["missing_context_behavior"] = "propagate_unsafe"
    else:
        raise AssertionError(f"Unknown policy negative mutation_kind: {mutation_kind}")


@pytest.mark.parametrize(
    "control",
    [c for c in NEGATIVE_CONTROLS if c["target"] == "span_validation"],
    ids=[c["control_id"] for c in NEGATIVE_CONTROLS if c["target"] == "span_validation"],
)
def test_st01_span_negative_controls_fail_closed(control: dict) -> None:
    policy = load_trace_policy(POLICY_PATH)
    base_span = copy.deepcopy(
        FIXTURE["st01_recorded_delayed_missing_context_spans"][control["span_index"]]["span"]
    )
    _apply_span_negative_mutation(base_span, control["mutation_kind"])

    expected = control["expected_error_fragment"]
    violations = validate_emitted_span(base_span, policy)
    assert any(expected in v for v in violations), (control["control_id"], violations)

    with pytest.raises(TracePolicyError, match=expected):
        parse_emitted_spans([base_span], policy)


@pytest.mark.parametrize(
    "control",
    [c for c in NEGATIVE_CONTROLS if c["target"] == "policy_validation"],
    ids=[c["control_id"] for c in NEGATIVE_CONTROLS if c["target"] == "policy_validation"],
)
def test_st01_policy_negative_controls_fail_validation(control: dict) -> None:
    policy = copy.deepcopy(load_trace_policy(POLICY_PATH))
    _apply_policy_negative_mutation(policy, control["mutation_kind"])
    violations = validate_trace_policy(policy)
    assert control["expected_violation"] in violations


def test_st01_three_collection_isolation_rejects_external_schema_and_ddl() -> None:
    policy = load_trace_policy(POLICY_PATH)
    with pytest.raises(TracePolicyError, match="Disallowed db.schema"):
        sanitize_span_attributes(
            {"db.schema": "untrusted_external_schema", "db.operation": "INSERT"},
            boundary_id="database_work",
            policy=policy,
        )
    with pytest.raises(TracePolicyError, match="Disallowed db.operation"):
        sanitize_span_attributes(
            {"db.schema": "user_data", "db.operation": "DROP"},
            boundary_id="database_work",
            policy=policy,
        )
