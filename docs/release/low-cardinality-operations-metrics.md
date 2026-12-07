# Low-Cardinality Operations Metrics

- **Work item:** `UAD-E17-WP14-T01` ([#1291](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1291)) · subtask `UAD-E17-WP14-T01-ST01` ([#1314](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1314))
- **Parent:** `UAD-E17-WP14` ([#1270](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1270))
- **Primary deliverable:** [`ops/observability/metrics-registry.yaml`](../../ops/observability/metrics-registry.yaml)
- **Metrics engine & verifier:** [`ops/observability/e17_wp14_low_cardinality_operations_metrics.py`](../../ops/observability/e17_wp14_low_cardinality_operations_metrics.py)
- **Synthetic fixtures:** [`ops/observability/e17-wp14-low-cardinality-operations-metrics-fixtures.json`](../../ops/observability/e17-wp14-low-cardinality-operations-metrics-fixtures.json)
- **Contract tests:** [`tests/contracts/test_e17_wp14_low_cardinality_operations_metrics.py`](../../tests/contracts/test_e17_wp14_low_cardinality_operations_metrics.py)
- **ST01 cardinality verification fixtures (`#1314`):** [`tests/fixtures/observability/e17-wp14-st01-metrics-cardinality-verification.json`](../../tests/fixtures/observability/e17-wp14-st01-metrics-cardinality-verification.json)
- **ST01 contract tests (`#1314`):** [`tests/contracts/test_e17_wp14_st01_add_metrics_cardinality_verification.py`](../../tests/contracts/test_e17_wp14_st01_add_metrics_cardinality_verification.py)
- **Unit tests:** [`tests/unit/test_e17_low_cardinality_operations_metrics.py`](../../tests/unit/test_e17_low_cardinality_operations_metrics.py)

## 1. Metric Families and Bounded Labels

`ops/observability/metrics-registry.yaml` defines the operational metrics contract for ingestion outcomes, source capability categories, queue depth, stage latencies, and series liveness:

| Metric Family | Type | Allowed Bounded Labels | Series Cap |
| --- | --- | --- | --- |
| `uad_ops_ingestion_outcomes_total` | `counter` | `stage`, `outcome`, `source_namespace` | `128` |
| `uad_ops_source_capability_total` | `counter` | `source_namespace`, `capability_category`, `capability_state` | `64` |
| `uad_ops_queue_depth` | `gauge` | `queue_name`, `queue_state` | `32` |
| `uad_ops_stage_latency_seconds` | `histogram` | `stage`, `source_namespace` | `64` |
| `uad_ops_series_presence_state` | `gauge` | `metric_family`, `missingness_state` | `32` |

Global cardinality limits enforce `max_total_series: 512`, `max_labels_per_metric: 4`, `max_label_value_length: 64`, and strict closed-set `label_allowlist` membership (`allow_unknown_label_keys: false`, `allow_unknown_label_values: false`).

## 2. Identifier Prohibition and Architectural Separation

- **Three independent collections:** PostgreSQL keeps `user_data`, `hardware_catalog`, and `software_catalog` separate. Unit-specific records (`tenant_id`, `device_id`, `device_uuid`, `serial`, `receipt_id`, `source_record_id`, `observation_id`, `raw_value`) remain inside `user_data` and are forbidden as metric label keys (`forbidden_label_keys`) and identifying value patterns (`uuid`, `email`, `ipv4`, `hex_digest_32`, `credential_assignment`).
- **100 synthetic tenant invariance:** When `OperationsMetricsEngine.ingest_event` processes events across 100 distinct synthetic `tenant_id` values, unit identifiers are excluded from metric selectors, keeping exported series count constant while counter deltas match fixture outcomes.
- **Passive discovery vs. compute opt-in:** `compute_opt_in` capabilities without explicit `compute_opt_in: true` record `denied` outcomes rather than `supported` or `accepted`.
- **Source lineage and unverified fields:** Unverified capability observations stay explicit via `capability_state: unverified` and never overwrite verified state.

## 3. Missingness vs. Numerical Zero Semantics

Every metric family enforces `never_coerce_missing_to_zero: true`:

- **Observed zero (`observed_zero`):** An actively reported gauge/counter equal to `0` (such as an empty `dead_letter` queue) emits `0` in Prometheus exposition and triggers no missingness alert.
- **Missing never seen (`missing_never_seen`):** An expected baseline series that has never been reported is omitted from numeric samples and fires `OperationsMetricSeriesMissingNeverSeen`.
- **Lost stale (`lost_stale`):** A previously active series whose age exceeds `staleness_ttl_seconds` is omitted from numeric samples and fires `OperationsMetricSeriesLostStale`.

## 4. Offline Verification

```sh
python3 -B ops/observability/e17_wp14_low_cardinality_operations_metrics.py
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/unit/test_e17_low_cardinality_operations_metrics.py tests/contracts/test_e17_wp14_low_cardinality_operations_metrics.py tests/contracts/test_e17_wp14_st01_add_metrics_cardinality_verification.py
```
