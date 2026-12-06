# Privacy-Safe Usage Telemetry and Operational Signals (`UAD-E16-WP08-T01`)

- **Issue:** [#1210](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1210) (Parent: [#1194](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1194); Subtasks: [#1229](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1229), [#1230](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1230))
- **Fixture:** `tests/fixtures/security/telemetry.json` (synthetic only, zero secrets or PII)
- **Test suite:** `docs/security/test_e16_wp08_constrain_usage_telemetry_to_privacy_safe_operat.py`
- **Grounding:** [Three independent collections](../architecture/three-collections.md), [security architecture](architecture.md), [tenant isolation](tenant-isolation.md), [E07 usage telemetry](../planning/tenant-device/usage-telemetry.md), [E12-19 observability metrics](../architecture/contracts/e12-19-observability-metrics.md)

## 1. Principles and Three-Collection Separation

1. **Product health counters stay separate from `user_data` and catalogs.** Operational telemetry measures aggregate product health (collector runs, ingest batch outcomes, matching outcomes, sparse-cohort suppression counts, stage latency) and never stores user/device inventory, `hardware_catalog` entries, or `software_catalog` entries.
2. **Zero unit identifiers or raw evidence in telemetry.** Emitted telemetry payloads must never contain UUIDs (`device_id`, `device_uuid`, `tenant_id`, `user_id`, `subject_id`, `observation_id`, `receipt_id`, `source_record_id`), physical serial numbers, hostnames, emails, IP addresses, raw evidence payloads (`raw_value`), command lines, window titles, or free-form labels.
3. **Telemetry state never blocks authorized inventory collection.** Passive discovery and authorized `user_data` inventory ingestion (`role_collector_client` -> `interface_ingest_submit` -> `role_collector_ingest` -> `user_data`) succeed independently whether telemetry is `disabled`, `missing`, `sampled`, or `enabled`. Source payload lineage and unverified fields remain inside `user_data`, and passive discovery remains strictly separate from compute opt-in.
4. **Fail-closed export gate.** Every candidate metric event and emitted payload is validated against the finite counter allowlist, finite label vocabulary, sparse-cohort threshold, series budget, and PII sentinel scanner before reaching any sink.

## 2. Counter Allowlist and Enabling Controls (`UAD-E16-WP08-T01-ST01`)

All telemetry counters default to **`disabled`**. Each allowlisted counter documents its purpose, default state, absence representation, aggregation interval, bucket definitions, and allowed label keys:

<!-- BEGIN counter-allowlist -->
| Counter | Purpose | Default state | Absence representation | Interval (s) | Buckets | Allowed labels |
| --- | --- | --- | --- | --- | --- | --- |
| `uad_telemetry_collector_runs_total` | Aggregate collector execution health by component, platform family, and outcome | `disabled` | `omitted_when_disabled_zero_when_enabled_no_events` | `300` | `none` | `component`, `platform_family`, `outcome`, `window_interval`, `cohort_size_bucket` |
| `uad_telemetry_ingest_batches_total` | Aggregate ingestion batch acceptance and validation health without tenant or device IDs | `disabled` | `omitted_when_disabled_zero_when_enabled_no_events` | `300` | `none` | `component`, `outcome`, `window_interval`, `cohort_size_bucket` |
| `uad_telemetry_match_outcomes_total` | Aggregate catalog matching resolution counts without unit identifiers or raw evidence | `disabled` | `omitted_when_disabled_zero_when_enabled_no_events` | `3600` | `none` | `component`, `outcome`, `window_interval`, `cohort_size_bucket` |
| `uad_telemetry_stage_latency_bucket` | Fixed-bucket stage latency distribution for aggregate pipeline health | `disabled` | `omitted_when_disabled_zero_bucket_counts_when_enabled` | `300` | `le_0.1s,le_0.5s,le_1s,le_5s,le_30s,le_120s,gt_120s` | `component`, `latency_bucket`, `window_interval`, `cohort_size_bucket` |
| `uad_telemetry_export_suppressed_total` | Count of candidate events suppressed due to sparse cohort threshold or budget limits | `disabled` | `omitted_when_disabled_zero_when_enabled_no_events` | `3600` | `none` | `component`, `outcome`, `window_interval` |
<!-- END counter-allowlist -->

### Enabling controls (`disabled`, `missing`, `sampled`, `enabled`)

| Control state | Effective behavior | Sink emission | Authorized inventory collection |
| --- | --- | --- | --- |
| `disabled` | Default state; telemetry collection and export are off | Zero payloads emitted | Unaffected (allowed) |
| `missing` | Absent or unconfigured control fails closed to `disabled` | Zero payloads emitted | Unaffected (allowed) |
| `sampled` | Deterministic cohort sampling at configured `sample_rate` (`0 < sample_rate <= 1`) subject to finite labels and cohort/series bounds | Bounded sampled aggregates only | Unaffected (allowed) |
| `enabled` | Full aggregate operational counters within configured intervals, finite labels, and privacy budget | Bounded aggregates only | Unaffected (allowed) |

## 3. Finite Label Vocabulary and Forbidden Labels

Only labels listed in the normative finite vocabulary below may appear on exported telemetry. Any unknown label key, forbidden identifying label key, or label value outside its finite domain is rejected fail-closed (`unsupported_label_key`, `forbidden_identifying_label`, or `unsupported_label_value`) and is never coerced into a free-form label.

<!-- BEGIN label-vocabulary -->
| Label key | Finite allowed values |
| --- | --- |
| `component` | `collector`, `ingest`, `matcher`, `exporter` |
| `platform_family` | `linux`, `macos`, `windows`, `android`, `other` |
| `outcome` | `success`, `partial`, `unknown`, `permission_denied`, `unavailable`, `rejected` |
| `latency_bucket` | `le_0.1s`, `le_0.5s`, `le_1s`, `le_5s`, `le_30s`, `le_120s`, `gt_120s` |
| `window_interval` | `300s`, `3600s` |
| `cohort_size_bucket` | `10-49`, `50-249`, `250+` |
<!-- END label-vocabulary -->

### Forbidden identifying and free-form labels

`device_id`, `device_uuid`, `tenant_id`, `user_id`, `subject_id`, `serial_number`, `unit_serial`, `hostname`, `mac_address`, `ip_address`, `email`, `username`, `raw_value`, `source_record_id`, `observation_id`, `receipt_id`, `window_title`, `command_line`, `free_form_label`.

## 4. Privacy Budget, Bounded Cardinality, and Sparse Cohort Suppression (`UAD-E16-WP08-T01-ST02`)

1. **Sparse cohort suppression (`min_cohort_size = 10`).** Any operational cohort with fewer than `10` contributing units (`cohort_size < 10`) is suppressed (`suppressed_sparse_cohort`) before emission so sample output never exposes device-level or small-group detail. Passing cohorts are coarse-bucketed into `10-49`, `50-249`, or `250+`.
2. **Bounded series cardinality (`max_series = 128`).** The total number of distinct `(counter, sorted_labels)` series retained or exported in a window is strictly capped at `128`. High-cardinality floods (e.g., `1,000` invented IDs) are rejected before series creation; if the cap is reached by valid label combinations, additional series are refused (`series_budget_exhausted`) and counted in a single unlabelled overflow counter (`series_overflow_count`).
3. **PII sentinel and pattern gate.** The exporter rejects any payload or label containing UUIDs, emails, RFC/public IPv4 addresses, long hex digests, serial markers, or raw evidence markers before writing to the sink.

## 5. Doc-sync Guarantee

`test_e16_wp08_constrain_usage_telemetry_to_privacy_safe_operat.py` parses both marker-delimited tables (`counter-allowlist` and `label-vocabulary`) in §2 and §3 and asserts exact parity with `tests/fixtures/security/telemetry.json`.

## 6. Verification

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q docs/security/test_e16_wp08_constrain_usage_telemetry_to_privacy_safe_operat.py
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q docs/security/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
python3 -B /tmp/uad-preflight-audit.py <worktree> main
```
