# Scrubbed Trace Propagation Policy (`UAD-E17-WP15-T01`)

- **Issue:** [UAD-E17-WP15-T01 (#1292)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1292) · subtask [UAD-E17-WP15-T01-ST01 (#1315)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1315)
- **Parent:** [UAD-E17-WP15 (#1271)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1271)
- **Policy spec:** [`ops/observability/trace-policy.yaml`](../../ops/observability/trace-policy.yaml)
- **Evaluator & local recorder:** [`ops/observability/e17_wp15_scrubbed_trace_propagation.py`](../../ops/observability/e17_wp15_scrubbed_trace_propagation.py)
- **Synthetic fixture:** [`ops/observability/synthetic-trace-fixture.json`](../../ops/observability/synthetic-trace-fixture.json)
- **Contract tests:** [`tests/contracts/test_e17_wp15_scrubbed_trace_propagation.py`](../../tests/contracts/test_e17_wp15_scrubbed_trace_propagation.py)
- **ST01 async continuity contract tests (`#1315`):** [`tests/contracts/test_e17_wp15_st01_test_async_trace_continuity.py`](../../tests/contracts/test_e17_wp15_st01_test_async_trace_continuity.py)

> [!IMPORTANT]
> All trace examples, fixtures, and recorder outputs are **synthetic only** (`synthetic_only: true`, `operational_approval_granted: false`). No live network exporters, production credentials, SQL bind values, raw source bodies, tenant identifiers, or untrusted baggage are emitted.

## 1. Three-Boundary Context Propagation

Export-safe W3C Trace Context (`traceparent`, filtered `tracestate`) and strict allowlisted `baggage` link the three ingestion boundaries:

| Order | Boundary ID | Trust Zone | Span Kind | Role / Interface | Async Link Behavior |
| --- | --- | --- | --- | --- | --- |
| 1 | `collector_ingress` | `TZ-2` | `SERVER` | `role_collector_ingest` / `interface_ingest_submit` | Missing/invalid `traceparent` creates a new safe root (`parent_span_id: null`) |
| 2 | `queue_consumption` | `TZ-3` | `CONSUMER` | `role_normalization_matcher` / `durable_ingest_queue` | Records a single deduplicated `SpanLink` (`trace_id`, `span_id`) to the ingress producer |
| 3 | `database_work` | `TZ-5` | `CLIENT` | `role_user_data_writer` / `postgres_three_collections` | Emits coarse `db.system`, `db.schema`, `db.operation`, `db.table` only; never emits SQL values |

## 2. Sampling, Baggage Filtering, and Fail-Closed Scrubbing

1. **Parent-based head/tail-safe sampling:** Honors valid parent sampled flags, overrides on `error`/`rejected`/`dead_lettered` outcomes, and enforces per-environment ratios (`dev: 1.0`, `local_lab_synthetic: 1.0`, `staging: 0.25`, `production: 0.05`) and span/attribute caps (`max_spans_per_trace: 64`, `max_attributes_per_span: 16`, `max_attribute_value_length: 120`).
2. **Strict allowlist baggage filtering (`strict_allowlist_fail_closed`):** Only `uad.env`, `uad.source_namespace`, `uad.schema_version`, `uad.ingest_stage`, and `uad.synthetic_mode` with closed-set values pass across boundaries. Untrusted or forbidden keys (including `tenant_id`, `device_id`, `sql_values`, `raw_body`, `private.*`, `fake_private_*`) are stripped before propagation and export, incrementing `uad.baggage_dropped_count` without leaking dropped key names or values.
3. **Fail-closed export scrubbing:** `validate_emitted_span` and `parse_emitted_spans` reject any span containing SQL literals/DML, raw source bodies, tenant or unit identifiers, untrusted baggage, UUIDs, emails, IPv4 addresses, long hex digests outside `trace_id`/`span_id`, JWTs, or credential assignments.
4. **Bounded exporter failure isolation:** `LocalTraceRecorder` operates fail-open (`fail_open_on_exporter_error: true`, `retry_ingestion_on_export_failure: false`, `max_queue_size: 256`). Blocked or failing exports never block or retry ingestion and preserve committed event counts.

## 2A. Async Trace Continuity Verification (`UAD-E17-WP15-T01-ST01`)

The ST01 synthetic fixture extensions (`st01_async_trace_continuity_cases`, `st01_blocked_export_comparison_batch`, `st01_recorded_delayed_missing_context_spans`, and `st01_negative_controls`) in [`ops/observability/synthetic-trace-fixture.json`](../../ops/observability/synthetic-trace-fixture.json) verify:

1. **Delayed queue handoff & zero duplicate parent links:** Delayed queue consumption (`uad.queue_delay_ms`) and redelivery retries emit exactly one deduplicated `async_producer` `SpanLink` (`trace_id`, `span_id`) on `queue_consumption` and preserve `trace_id` continuity into `database_work`.
2. **Safe root on missing or invalid incoming context:** Missing, empty, `ff`-version, all-zero, or malformed `traceparent` headers generate a new safe root (`parent_span_id: null`, `uad.root_reason: "missing_or_invalid_incoming_context"`) while stripping untrusted baggage and maintaining downstream async link continuity.
3. **Blocked exporter parity & bounded failure:** Blocking exports (`block_export=True`) across delayed queue batches caps export attempts (`max_export_attempts: 1`), produces zero ingestion retries (`ingestion_retry_count: 0`), and commits the exact same `committed_events_count` as unblocked runs.

## 3. Architectural Constraints

- **Three independent PostgreSQL collections:** `user_data`, `hardware_catalog`, and `software_catalog` remain isolated; unit-specific records stay inside `user_data`.
- **Lineage & explicit unknowns:** Source payload lineage stays inside `user_data` and is never leaked into spans; unverified fields remain explicit.
- **Passive discovery only:** BOINC/Folding@home compute execution controls remain absent (`passive_discovery_only: true`, `compute_opt_in_required: true`).

## 4. Verification

```text
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e17_wp15_scrubbed_trace_propagation.py
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e17_wp15_st01_test_async_trace_continuity.py
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/
python3 -B scripts/validation/validate_artifacts.py
python3 -B /tmp/uad-preflight-audit.py <worktree> <base_sha>
```
