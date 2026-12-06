# E12-19: Ingest Observability Metrics and Protected Traces

Contract for `UAD-E12-WP19-T01` ([#911](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/911)). Defines aggregate health metrics and protected traces across the ingest stages, correlated by receipt without secrets or per-device labels. Implementation: `services/ingest/observability/metrics/ingest_metrics.py` (Python 3.12+ standard library). Test suite: `services/ingest/observability/metrics/test_ingest_observability_metrics.py`. Fixture: `services/ingest/observability/metrics/observability-metrics-fixtures.json`. Related: E12-01 pipeline stages, E12-12 durable queue (#904), E12-14 dead letter, `docs/operations/monitoring.md`.

## 1. Stages

`receive`, `validate_seal`, `persist_raw`, `queue_publish`, `normalize`, `project` (E12-01) and `dead_letter` (E12-14).

## 2. Metrics

| Metric | Type | Labels |
| --- | --- | --- |
| `uad_ingest_events_total` | counter | `stage`, `outcome`, `source_namespace` |
| `uad_ingest_errors_total` | counter | `stage`, `error_class` |
| `uad_ingest_stage_lag_seconds` | histogram (buckets 0.1, 0.5, 1, 5, 30, 120, 600, +Inf) | `stage` |

Lag is the time from receipt to the end of each stage. The number of new series refused at the bound is exported as `series_overflow` in the snapshot (it is not itself a labelled series). Rates computed from the counters:

| Rate | Definition |
| --- | --- |
| throughput | `project/projected` events |
| duplicate rate | `persist_raw/duplicate` ÷ all `persist_raw` outcomes |
| validation failure rate | `validate_seal/rejected` ÷ `receive/received` |
| dead-letter rate | `dead_letter/dead_lettered` ÷ `receive/received` |

## 3. Bounded cardinality

- Labels come only from closed sets: `stage` (above), `outcome` (`received`, `accepted`, `rejected`, `stored`, `duplicate`, `conflict_preserved`, `published`, `normalized`, `projected`, `retried`, `dead_lettered`), `source_namespace` (`boinc`, `fah`, `osquery`, `fleet`, `other`), `error_class` (`schema_violation`, `auth_failure`, `digest_mismatch`, `workload_key`, `retry_exhausted`, `store_unavailable`, `other`).
- Unknown namespace or error values become `other`; an unknown stage or outcome is refused.
- Label keys outside the allowlist, and in particular `device_id`, `device_uuid`, `tenant_id`, `receipt_id`, `envelope_id`, `source_record_id`, `source_id`, `observation_id`, `hostname`, `serial`, `user_id`, `email`, are refused.
- At most 256 series exist; new series beyond that are refused and counted in the snapshot's `series_overflow`.

## 4. Protected traces

- One trace per receipt. The trace id is the first 24 hex characters of HMAC-SHA256(receipt id) under a per-process key (random by default), so all stages of a receipt correlate while the receipt id is never exported.
- Span attributes are limited to `stage`, `outcome`, `source_namespace`, `duration_seconds`, `error_class` and `error`.
- `error` is scrubbed: UUIDs, e-mail addresses, IP addresses, hex digests of 32+ characters and `password`/`token`/`secret`/`api_key`/`authorization`/`bearer` values are replaced by placeholders, and the text is truncated to 120 characters. Error text never becomes a metric label.

## 5. In-process exporter

`InProcessExporter.snapshot()` returns counters, histograms, the overflow count and traces. `validate()` re-checks a snapshot: series bound, every label in its closed set, span attributes in the allowlist, and no UUID, e-mail, IP, long digest or unredacted secret anywhere in labels or spans.

## 6. Test evidence

| Requirement | Evidence |
| --- | --- |
| Throughput, lag, duplicate, validation and DLQ rates | scenarios `healthy-flow-with-one-duplicate` (duplicate rate 0.25), `validation-and-dead-letter-with-scrubbed-errors` (validation and dead-letter rates 0.5) |
| Correlated by receipt, without secrets or per-device labels | trace stage sequences per receipt; receipt ids absent from the export; `test_counters_rates_and_correlation_by_receipt`; `test_per_device_and_tenant_labels_are_refused` |
| In-process exporter validates counters | `test_counters_rates_and_correlation_by_receipt`; every fixture scenario runs `validate()` |
| Bounded cardinality | `test_cardinality_stays_bounded_under_a_flood` (5000 events with distinct namespaces and errors → at most 3 series); `test_series_limit_is_enforced` |
| Scrubbed errors | scenario `validation-and-dead-letter-with-scrubbed-errors`; `test_errors_are_scrubbed_and_truncated` |

Negative controls: an unscrubbed span, an identifying label value and disabled scrubbing are all reported.

## 7. Limits

In-process only: no network exporter, no OpenTelemetry or Prometheus wire format, no alert thresholds (to be set from observed data, as `docs/operations/monitoring.md` requires). The stage code does not yet call `record()`.
