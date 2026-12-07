"""Contract and unit tests for scrubbed trace propagation (UAD-E17-WP15-T01, #1292).

Covers:
- Parsing and validating ops/observability/trace-policy.yaml and doc parity with
  docs/release/scrubbed-trace-propagation.md.
- Validating the recorded three-boundary synthetic fixture
  (collector_ingress -> queue_consumption -> database_work) for zero SQL values,
  zero raw source bodies, zero tenant identifiers, and zero untrusted baggage.
- Local recorder simulation with injected fake private baggage keys, parsing emitted
  NDJSON spans, and verifying strict allowlist filtering across all three boundaries.
- Missing/malformed incoming context creating a new safe root, delayed queue
  ingestion with deduplicated parent links, and bounded exporter failures that
  never retry ingestion or alter committed event counts.
- Fail-closed negative controls for leaked SQL, raw payloads, tenant/unit IDs,
  untrusted baggage, duplicate parent links, and invalid policy configurations.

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

_SPEC = importlib.util.spec_from_file_location(
    "e17_wp15_scrubbed_trace_propagation",
    MODULE_PATH,
)
assert _SPEC is not None and _SPEC.loader is not None
_MOD = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _MOD
_SPEC.loader.exec_module(_MOD)

LocalTraceRecorder = _MOD.LocalTraceRecorder
TracePolicyError = _MOD.TracePolicyError
evaluate_sampling_decision = _MOD.evaluate_sampling_decision
extract_or_create_safe_context = _MOD.extract_or_create_safe_context
filter_baggage = _MOD.filter_baggage
load_trace_policy = _MOD.load_trace_policy
parse_emitted_spans = _MOD.parse_emitted_spans
parse_traceparent = _MOD.parse_traceparent
run_synthetic_three_boundary_trace = _MOD.run_synthetic_three_boundary_trace
sanitize_span_attributes = _MOD.sanitize_span_attributes
scrub_text = _MOD.scrub_text
validate_emitted_span = _MOD.validate_emitted_span
validate_trace_policy = _MOD.validate_trace_policy


def _synthetic_event() -> dict:
    return {
        "source_namespace": "boinc",
        "schema_version": "v1",
        "outcome": "accepted",
        "db_schema": "user_data",
        "db_operation": "INSERT",
        "db_table": "user_data.raw_envelopes",
        "tenant_id": "synthetic-tenant-placeholder-999",
        "device_id": "11111111-2222-3333-4444-555555555555",
        "raw_body": '{"synthetic_host":"example-host","raw_value":"synthetic-raw-payload"}',
        "sql_values": "VALUES ('synthetic-tenant-placeholder-999', 'secret_bind_example')",
    }


# ---------------------------------------------------------------------------
# Policy, fixture, and documentation contracts
# ---------------------------------------------------------------------------


def test_trace_policy_yaml_exists_validates_and_matches_doc() -> None:
    assert POLICY_PATH.is_file(), POLICY_PATH
    assert DOC_PATH.is_file(), DOC_PATH
    policy = load_trace_policy(POLICY_PATH)
    assert validate_trace_policy(policy) == []
    assert policy["work_item"] == "UAD-E17-WP15-T01"
    assert policy["issue_ref"] == 1292
    assert policy["synthetic_only"] is True
    assert policy["operational_approval_granted"] is False
    assert [b["boundary_id"] for b in policy["boundaries"]] == [
        "collector_ingress",
        "queue_consumption",
        "database_work",
    ]
    assert policy["architectural_invariants"]["three_collections"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert policy["architectural_invariants"]["passive_discovery_only"] is True
    assert policy["architectural_invariants"]["compute_opt_in_required"] is True

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    for token in (
        "UAD-E17-WP15-T01",
        "#1292",
        "ops/observability/trace-policy.yaml",
        "collector_ingress",
        "queue_consumption",
        "database_work",
        "user_data",
        "hardware_catalog",
        "software_catalog",
        "strict_allowlist_fail_closed",
    ):
        assert token in doc_text, token


def test_recorded_fixture_spans_all_three_boundaries_without_sensitive_data() -> None:
    assert FIXTURE_PATH.is_file(), FIXTURE_PATH
    policy = load_trace_policy(POLICY_PATH)
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    assert fixture["synthetic_only"] is True
    assert fixture["operational_approval_granted"] is False

    raw_spans = [entry["span"] for entry in fixture["recorded_spans"]]
    spans = parse_emitted_spans(raw_spans, policy)
    assert [s["boundary"] for s in spans] == [
        "collector_ingress",
        "queue_consumption",
        "database_work",
    ]
    serialized = json.dumps(spans)
    for forbidden_marker in (
        "synthetic-tenant-placeholder-001",
        "synthetic-device-placeholder-001",
        "synthetic_raw_source_body_example_never_exported",
        "synthetic_sql_bind_value_example_never_exported",
        "fake_private_key",
        "fake_private_baggage_value",
        "other_vendor",
    ):
        assert forbidden_marker not in serialized


# ---------------------------------------------------------------------------
# Local recorder, fake private baggage injection, and span parsing
# ---------------------------------------------------------------------------


def test_local_recorder_strips_fake_private_baggage_and_sensitive_fields() -> None:
    policy = load_trace_policy(POLICY_PATH)
    recorder = LocalTraceRecorder(policy=policy)
    event = _synthetic_event()

    incoming = {
        "traceparent": "00-abcdef0123456789abcdef0123456789-0123456789abcdef-01",
        "tracestate": "uad_env=local_lab_synthetic,uad_policy_v=1.0.0,rogue_vendor=tenant-leak",
        "baggage": (
            "uad.env=local_lab_synthetic,"
            "uad.source_namespace=boinc,"
            "uad.schema_version=v1,"
            "fake_private_key=fake_private_secret_example,"
            "private.internal=fake_internal_value,"
            "tenant_id=synthetic-tenant-placeholder-999,"
            "sql_values=synthetic_sql_secret"
        ),
    }

    summary = run_synthetic_three_boundary_trace(
        policy=policy,
        recorder=recorder,
        synthetic_event=event,
        incoming_headers=incoming,
        environment="local_lab_synthetic",
        queue_delay_ms=42,
    )

    assert summary["committed"] is True
    assert summary["committed_events_count"] == 1
    assert summary["ingestion_retry_count"] == 0
    assert summary["dropped_baggage_count"] == 4
    assert summary["exported_span_count"] == 3
    assert summary["ingress_trace_id"] == summary["queue_trace_id"] == summary["db_trace_id"]
    assert summary["ingress_trace_id"] == "abcdef0123456789abcdef0123456789"

    # Parse emitted NDJSON spans through the fail-closed parser.
    ndjson = recorder.export_ndjson()
    emitted = parse_emitted_spans(ndjson, policy)
    assert [s["boundary"] for s in emitted] == [
        "collector_ingress",
        "queue_consumption",
        "database_work",
    ]
    assert emitted[0]["attributes"]["uad.baggage_dropped_count"] == 4
    assert emitted[0]["parent_span_id"] == "0123456789abcdef"
    assert emitted[1]["parent_span_id"] is None
    assert emitted[1]["links"] == [
        {
            "trace_id": "abcdef0123456789abcdef0123456789",
            "span_id": emitted[0]["span_id"],
            "relationship": "async_producer",
        }
    ]
    assert emitted[2]["parent_span_id"] == emitted[1]["span_id"]
    assert emitted[2]["attributes"]["db.schema"] == "user_data"
    assert emitted[2]["attributes"]["db.table"] == "user_data.raw_envelopes"
    assert emitted[2]["attributes"]["db.operation"] == "INSERT"

    for secret_fragment in (
        "fake_private_key",
        "fake_private_secret_example",
        "private.internal",
        "fake_internal_value",
        "rogue_vendor",
        "tenant-leak",
        "synthetic-tenant-placeholder-999",
        "11111111-2222-3333-4444-555555555555",
        "synthetic-raw-payload",
        "secret_bind_example",
    ):
        assert secret_fragment not in ndjson
        assert secret_fragment not in json.dumps(summary["propagated_queue_headers"])
        assert secret_fragment not in json.dumps(summary["propagated_db_headers"])


# ---------------------------------------------------------------------------
# Context continuity, missing context -> new safe root, and exporter isolation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_header",
    [
        None,
        "",
        "not-a-traceparent",
        "ff-abcdef0123456789abcdef0123456789-0123456789abcdef-01",
        "00-00000000000000000000000000000000-0123456789abcdef-01",
        "00-abcdef0123456789abcdef0123456789-0000000000000000-01",
        "00-short-0123456789abcdef-01",
    ],
)
def test_missing_or_invalid_context_creates_new_safe_root(bad_header: str | None) -> None:
    policy = load_trace_policy(POLICY_PATH)
    assert parse_traceparent(bad_header) is None
    recorder = LocalTraceRecorder(policy=policy)
    headers = {"baggage": "fake_private_key=fake_val"}
    if bad_header is not None:
        headers["traceparent"] = bad_header

    summary = run_synthetic_three_boundary_trace(
        policy=policy,
        recorder=recorder,
        synthetic_event=_synthetic_event(),
        incoming_headers=headers,
        environment="local_lab_synthetic",
    )
    emitted = parse_emitted_spans(recorder.export_ndjson(), policy)
    assert len(emitted) == 3
    assert emitted[0]["parent_span_id"] is None
    assert emitted[0]["attributes"]["uad.root_reason"] == "missing_or_invalid_incoming_context"
    assert summary["ingress_trace_id"] == emitted[0]["trace_id"] == emitted[1]["trace_id"] == emitted[2]["trace_id"]


def test_delayed_queue_redelivery_deduplicates_parent_links() -> None:
    policy = load_trace_policy(POLICY_PATH)
    recorder = LocalTraceRecorder(policy=policy)
    run_synthetic_three_boundary_trace(
        policy=policy,
        recorder=recorder,
        synthetic_event=_synthetic_event(),
        incoming_headers=None,
        environment="local_lab_synthetic",
        queue_delay_ms=4500,
        redelivery_count=4,
    )
    emitted = parse_emitted_spans(recorder.export_ndjson(), policy)
    queue_span = emitted[1]
    assert queue_span["boundary"] == "queue_consumption"
    assert queue_span["attributes"]["uad.queue_delay_ms"] == 4500
    assert len(queue_span["links"]) == 1
    assert queue_span["links"][0]["span_id"] == emitted[0]["span_id"]


def test_blocked_exporter_is_bounded_and_never_retries_ingestion() -> None:
    policy = load_trace_policy(POLICY_PATH)

    normal_recorder = LocalTraceRecorder(policy=policy, block_export=False)
    normal_res = run_synthetic_three_boundary_trace(
        policy=policy,
        recorder=normal_recorder,
        synthetic_event=_synthetic_event(),
        environment="local_lab_synthetic",
    )

    blocked_recorder = LocalTraceRecorder(policy=policy, block_export=True)
    blocked_res = run_synthetic_three_boundary_trace(
        policy=policy,
        recorder=blocked_recorder,
        synthetic_event=_synthetic_event(),
        environment="local_lab_synthetic",
    )

    assert normal_res["committed_events_count"] == 1
    assert blocked_res["committed_events_count"] == 1
    assert blocked_res["committed_events_count"] == normal_res["committed_events_count"]
    assert blocked_recorder.ingestion_retry_count == 0
    assert blocked_recorder.export_attempts == 3
    assert blocked_recorder.exporter_error_count == 3
    assert blocked_recorder.dropped_export_count == 3
    assert blocked_recorder.recorded_spans == []


def test_recorder_queue_bound_drops_oldest_without_unbounded_growth() -> None:
    policy = copy.deepcopy(load_trace_policy(POLICY_PATH))
    policy["exporter"]["max_queue_size"] = 2
    recorder = LocalTraceRecorder(policy=policy)
    run_synthetic_three_boundary_trace(
        policy=policy,
        recorder=recorder,
        synthetic_event=_synthetic_event(),
        environment="local_lab_synthetic",
    )
    assert len(recorder.recorded_spans) == 2
    assert recorder.dropped_export_count == 1
    assert recorder.committed_events_count == 1


# ---------------------------------------------------------------------------
# Sampling & baggage filtering edge cases
# ---------------------------------------------------------------------------


def test_sampling_respects_parent_flag_and_error_tail_override() -> None:
    policy = load_trace_policy(POLICY_PATH)
    unsampled_headers = {
        "traceparent": "00-11112222333344445555666677778888-9999aaaabbbbcccc-00"
    }

    recorder_unsampled = LocalTraceRecorder(policy=policy)
    res_unsampled = run_synthetic_three_boundary_trace(
        policy=policy,
        recorder=recorder_unsampled,
        synthetic_event=_synthetic_event(),
        incoming_headers=unsampled_headers,
        environment="production",
    )
    assert res_unsampled["exported_span_count"] == 0
    assert res_unsampled["committed_events_count"] == 1

    # Error/rejected outcome still captures tail-safe scrubbed spans.
    error_event = _synthetic_event()
    error_event["outcome"] = "rejected"
    recorder_err = LocalTraceRecorder(policy=policy)
    res_err = run_synthetic_three_boundary_trace(
        policy=policy,
        recorder=recorder_err,
        synthetic_event=error_event,
        incoming_headers=unsampled_headers,
        environment="production",
    )
    assert res_err["exported_span_count"] == 3
    assert evaluate_sampling_decision(
        parent_sampled=None,
        environment="dev",
        outcome="accepted",
        trace_id="11112222333344445555666677778888",
        policy=policy,
    ) is True


def test_baggage_filtering_enforces_allowed_values_and_entry_limits() -> None:
    policy = load_trace_policy(POLICY_PATH)
    filtered, dropped = filter_baggage(
        "uad.env=dev,uad.source_namespace=unknown_source,uad.synthetic_mode=true,private.k=v",
        policy,
    )
    assert filtered == {"uad.env": "dev", "uad.synthetic_mode": "true"}
    assert dropped == 2

    ctx, parent = extract_or_create_safe_context(
        {"baggage": "fake_private_x=1,uad.env=staging"},
        environment="staging",
        outcome="accepted",
        policy=policy,
    )
    assert parent is None
    assert ctx.is_new_safe_root is True
    assert ctx.baggage == {"uad.env": "staging"}
    assert ctx.dropped_baggage_count == 1


# ---------------------------------------------------------------------------
# Negative controls: fail-closed scrubbing and policy guards
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("mutator_label", "mutate_fn", "expected_fragment"),
    [
        (
            "sql_statement_in_attr",
            lambda s: s["attributes"].__setitem__("db.statement", "SELECT * FROM user_data"),
            "forbidden_attribute_key:db.statement",
        ),
        (
            "sql_literal_in_allowed_attr",
            lambda s: s["attributes"].__setitem__("uad.stage", "INSERT INTO user_data.observations VALUES ('x')"),
            "sql_literal_or_dml",
        ),
        (
            "raw_body_in_attr",
            lambda s: s["attributes"].__setitem__("raw_body", "example raw payload"),
            "forbidden_attribute_key:raw_body",
        ),
        (
            "tenant_id_in_attr",
            lambda s: s["attributes"].__setitem__("tenant_id", "synthetic-tenant"),
            "forbidden_attribute_key:tenant_id",
        ),
        (
            "uuid_in_allowed_attr",
            lambda s: s["attributes"].__setitem__("uad.stage", "11111111-2222-3333-4444-555555555555"),
            "sensitive_pattern_in_attributes.uad.stage:uuid",
        ),
        (
            "email_in_allowed_attr",
            lambda s: s["attributes"].__setitem__("uad.stage", "synthetic-user@example.invalid"),
            "sensitive_pattern_in_attributes.uad.stage:email",
        ),
        (
            "ipv4_in_allowed_attr",
            lambda s: s["attributes"].__setitem__("uad.stage", "192.0.2.10"),
            "sensitive_pattern_in_attributes.uad.stage:ipv4",
        ),
        (
            "untrusted_baggage",
            lambda s: s["baggage"].__setitem__("fake_private_key", "secret_val"),
            "untrusted_baggage_key:fake_private_key",
        ),
        (
            "duplicate_parent_link",
            lambda s: s.__setitem__(
                "links",
                [
                    {"trace_id": s["trace_id"], "span_id": "a1b2c3d4e5f60708", "relationship": "async_producer"},
                    {"trace_id": s["trace_id"], "span_id": "a1b2c3d4e5f60708", "relationship": "async_producer"},
                ],
            ),
            "duplicate_parent_link",
        ),
    ],
)
def test_validate_and_parse_emitted_spans_fail_closed_on_violations(
    mutator_label: str, mutate_fn, expected_fragment: str
) -> None:
    policy = load_trace_policy(POLICY_PATH)
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    bad_span = copy.deepcopy(fixture["recorded_spans"][0]["span"])
    mutate_fn(bad_span)

    violations = validate_emitted_span(bad_span, policy)
    assert any(expected_fragment in v for v in violations), (mutator_label, violations)

    with pytest.raises(TracePolicyError, match=expected_fragment):
        parse_emitted_spans([bad_span], policy)


def test_disallowed_db_schema_or_operation_fails_closed() -> None:
    policy = load_trace_policy(POLICY_PATH)
    with pytest.raises(TracePolicyError, match="Disallowed db.schema"):
        sanitize_span_attributes(
            {"db.schema": "private_rogue_schema", "db.operation": "INSERT"},
            boundary_id="database_work",
            policy=policy,
        )
    with pytest.raises(TracePolicyError, match="Disallowed db.operation"):
        sanitize_span_attributes(
            {"db.schema": "user_data", "db.operation": "DROP"},
            boundary_id="database_work",
            policy=policy,
        )


def test_scrub_text_redacts_secrets_and_truncates() -> None:
    raw = (
        "Failed for user example@example.invalid from 198.51.100.7 "
        "token=example-throwaway-token-12345 "
        "uuid=11111111-2222-3333-4444-555555555555 "
        "INSERT INTO user_data.observations VALUES ('sensitive')"
    )
    scrubbed = scrub_text(raw, max_length=120)
    assert len(scrubbed) <= 120
    for forbidden in ("example@example.invalid", "198.51.100.7", "example-throwaway-token-12345", "11111111-2222-3333-4444-555555555555", "sensitive"):
        assert forbidden not in scrubbed


def test_policy_validator_rejects_unsafe_policy_mutations() -> None:
    base = load_trace_policy(POLICY_PATH)

    p1 = copy.deepcopy(base)
    p1["exporter"]["retry_ingestion_on_export_failure"] = True
    assert "exporter_must_never_retry_ingestion" in validate_trace_policy(p1)

    p2 = copy.deepcopy(base)
    p2["operational_approval_granted"] = True
    assert "operational_approval_granted_must_be_false" in validate_trace_policy(p2)

    p3 = copy.deepcopy(base)
    p3["baggage_filtering"]["forbidden_keys"].append("uad.env")
    assert "baggage_allowed_and_forbidden_overlap" in validate_trace_policy(p3)
