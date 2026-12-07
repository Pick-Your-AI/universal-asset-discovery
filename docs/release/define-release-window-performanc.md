# Release-Window Performance Comparisons (`UAD-E17-WP21-T01`)

- **Work item:** `UAD-E17-WP21-T01` ([#1298](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1298)) · subtask `UAD-E17-WP21-T01-ST01` ([#1363](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1363))
- **Parent:** `UAD-E17-WP21` ([#1277](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1277))
- **Primary deliverable:** [`ops/observability/performance-dashboard.json`](../../ops/observability/performance-dashboard.json)
- **Evaluator & verifier:** [`ops/observability/e17_wp21_define_release_window_performanc.py`](../../ops/observability/e17_wp21_define_release_window_performanc.py)
- **Synthetic fixtures:** [`tests/fixtures/observability/e17-wp21-performance-dashboard-fixtures.json`](../../tests/fixtures/observability/e17-wp21-performance-dashboard-fixtures.json)
- **Contract tests:** [`tests/contracts/test_e17_wp21_define_release_window_performanc.py`](../../tests/contracts/test_e17_wp21_define_release_window_performanc.py)

## 1. Dashboard Panels and Metrics

`ops/observability/performance-dashboard.json` defines release-window performance comparisons across seven panels:

| Panel Key | Metric Domain | Quantiles / Fields | Unit | Collection Scope |
| --- | --- | --- | --- | --- |
| `ingestion_latency` | Ingestion Latency | `p50`, `p95`, `p99`, `sample_size`, `p99_status`, `baseline_version` | `seconds` | `user_data` |
| `query_latency` | Query Latency | `p50`, `p95`, `p99`, `sample_size`, `p99_status`, `baseline_version` | `seconds` | `cross_collection_read` |
| `throughput` | Throughput | `ingestion_events_per_second`, `query_requests_per_second`, `sample_size`, `baseline_version` | `ops_per_second` | `user_data` |
| `retry_ratio` | Retry Ratio | `ratio`, `retries_count`, `total_attempts`, `sample_size`, `baseline_version` | `ratio` | `user_data` |
| `queue_residence` | Queue Residence | `p50`, `p95`, `p99`, `sample_size`, `p99_status`, `baseline_version` | `seconds` | `user_data` |
| `sample_size` | Completeness & Floor | `sample_size`, `p99_min_sample_floor`, `p99_status`, `interval_status`, `data_completeness` | `count` | `user_data` |
| `baseline_comparison` | Provenance & Verdict | `baseline_version`, `workload`, `baseline_component_build`, `candidate_component_build`, `comparison_status` | `metadata` | `user_data` |

## 2. Sample Floor, Low-N, and Empty-Series Semantics

- **Recorded p99 floor (`sample_floors.p99_min_samples: 100`):** Whenever `sample_size < 100`, `p99` is explicitly labeled `"insufficient"` (`p99_status: "insufficient"`, `p99_label: "insufficient"`) and suppressed (`p99: null`) so sparse tail observations are never misrepresented as stable `p99` measurements.
- **Empty series (`sample_size == 0`):** Empty intervals report `series_state: "empty"`, `interval_status: "empty"`, `data_completeness: "unknown"`, and `null` quantiles/ratios rather than coercing missing data to `0.0`.
- **Sparse intervals (`0 < sample_size < 20`):** Sparse intervals report `interval_status: "sparse"` and `data_completeness: "unknown"`.
- **Baselines show exact workload and component build:** Every baseline and comparison output records `baseline_version`, exact `workload` (`workload_id`, `workload_profile`, `target_ingestion_rps`, `target_query_rps`, `window_seconds`), and exact `component_build` (`component`, `component_version`, `build_id`, `pinned_commit`, `pinned_image_digest`, `schema_version`, `collector_version`). Workload mismatches fail closed.

## 3. Architectural Boundaries

- **Three independent collections:** PostgreSQL separates `user_data`, `hardware_catalog`, and `software_catalog`. Unit-specific records remain in `user_data` and are never exported into dashboard labels or panels (`export_unit_identifiers_to_dashboard: false`).
- **Source lineage and explicit unknowns:** Source payload lineage stays inside `user_data` (`preserve_source_payload_lineage: true`, `keep_unverified_fields_explicit: true`).
- **Passive discovery vs. compute opt-in:** Passive discovery telemetry never triggers compute participation (`passive_discovery_only: true`, `compute_opt_in_required: true`).
- **Synthetic only & zero PII:** All fixtures and baselines are synthetic (`synthetic_only: true`, `operational_approval_granted: false`); forbidden identifier keys (`tenant_id`, `device_id`, `serial_number`, `receipt_id`, `raw_value`, etc.) and identifying patterns (UUID, email, IPv4, raw secrets) fail closed.

## 4. Offline Verification

```sh
python3 -B ops/observability/e17_wp21_define_release_window_performanc.py
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e17_wp21_define_release_window_performanc.py
python3 -B scripts/validation/validate_artifacts.py
python3 -B /tmp/uad-preflight-audit.py <worktree> 7913c38028d7b1c222f3640e37ac7b2806b836a4
```
