# Capacity Envelope and Staged Capacity Model (`UAD-E17-WP20-T01`)

**Branded copies:** [PDF, Word and web page](https://github.com/Pick-Your-AI/Knowledge-Base/tree/main/documents/asset-discovery-operations/capacity-envelope)

- **Issue:** [UAD-E17-WP20-T01 (#1297)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1297) · subtask [UAD-E17-WP20-T01-ST01 (#1320)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1320)
- **Parent:** [UAD-E17-WP20 (#1276)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1276)
- **Model & verifier:** [`ops/capacity/e17_wp20_fit_staged_capacity_model.py`](../../ops/capacity/e17_wp20_fit_staged_capacity_model.py)
- **Synthetic fixture:** [`tests/fixtures/operations/e17-wp20-capacity-envelope.json`](../../tests/fixtures/operations/e17-wp20-capacity-envelope.json)
- **Contract tests:** [`tests/contracts/test_e17_wp20_fit_staged_capacity_model.py`](../../tests/contracts/test_e17_wp20_fit_staged_capacity_model.py)
- **Grounding:** [Three independent collections](../architecture/three-collections.md), [Deployment topology](../architecture/deployment-topology.md), [ADR 0001](../adrs/0001-separate-collections.md), [ADR 0003](../adrs/0003-open-decisions.md), [Security architecture](../security/architecture.md), [Deletion & retention](../security/deletion.md), [Monitoring](monitoring.md)

## 1. Architectural Invariants and Scope

1. **Three independent PostgreSQL collections:** Unit-specific growth (raw observation envelopes, normalized projections, outbox rows, indexes, and encrypted backups) remains strictly inside `user_data` and scales with `devices * sources_per_device`. `hardware_catalog` and `software_catalog` remain tenant-free and unit-free (`catalog_gib = 0.3125 GiB` static curated seed + index baseline); injecting unit/tenant keys (`tenant_id`, `device_id`, `serial_number`, `raw_payload`) fails closed (`collection_boundary_violation`).
2. **Separated raw payload retention vs. normalized record growth:** Per [ADR 0003](../adrs/0003-open-decisions.md) (`3A`, `4A`), `raw_retention_days` (short-lived append-only encrypted raw envelopes capped at `262144` bytes / 256 KiB) is parameterized and retained independently from `normalized_retention_days` (longer-lived normalized `user_data` projections) and `backup_retention_days` (single platform backup schedule with deletion tombstones).
3. **Passive discovery only — separate compute opt-in required:** Capacity baselines cover passive discovery (`passive_discovery_only: true`, `compute_opt_in_default: false`, `boinc_fah_execution_controls: "absent"`). Modeling nonzero compute participation (`compute_opt_in_fraction > 0`) without explicit `compute_opt_in_enabled: true` fails closed (`compute_opt_in_required`).
4. **Epistemic label separation (`input`, `measured`, `estimate`):** Every planning input, synthetic lab measurement, and derived estimate carries an explicit `label_kind`, unit, source reference, and explicit `unverified_fields` list. Zero real tenant telemetry is used (`synthetic_only: true`, `real_tenant_telemetry_used: false`, `operational_approval_granted: false`).

## 2. Parameter Catalog (Inputs, Measured Values, Estimates)

<!-- BEGIN parameter-catalog -->
| Parameter ID | Label | Unit | Source Reference | Unverified |
| --- | --- | --- | --- | --- |
| `devices` | `input` | `devices` | `planning:tier-fleet-target` | `false` |
| `sources_per_device` | `input` | `sources/device` | `planning:roadmap-source-phase` | `false` |
| `steady_events_per_source_day` | `input` | `events/source/day` | `planning:collector-poll-cadence` | `false` |
| `peak_multiplier` | `input` | `dimensionless` | `planning:diurnal-burst-assumption` | `true` |
| `catchup_multiplier` | `input` | `dimensionless` | `planning:offline-buffer-replay-assumption` | `true` |
| `raw_retention_days` | `input` | `days` | `adr-0003:decision-4a-raw-schedule` | `false` |
| `normalized_retention_days` | `input` | `days` | `adr-0003:decision-4a-projected-schedule` | `false` |
| `backup_retention_days` | `input` | `days` | `docs/security/deletion.md:backup-ttl` | `false` |
| `index_overhead_ratio` | `input` | `ratio` | `planning:pg-btree-gin-rls-overhead` | `true` |
| `backup_overhead_ratio` | `input` | `ratio` | `planning:encrypted-backup-wal-overhead` | `true` |
| `raw_event_bytes` | `measured` | `bytes/event` | `synthetic-lab:envelope-size-measurement` | `false` |
| `normalized_record_bytes` | `measured` | `bytes/record` | `synthetic-lab:userdata-row-measurement` | `false` |
| `ingest_eps_ceiling` | `measured` | `events/s` | `synthetic-lab:gateway-saturation-ceiling` | `true` |
| `ingest_bytes_per_sec_ceiling` | `measured` | `bytes/s` | `synthetic-lab:gateway-bandwidth-ceiling` | `true` |
| `worker_eps_ceiling` | `measured` | `events/s` | `synthetic-lab:matcher-worker-ceiling` | `true` |
| `db_write_eps_ceiling` | `measured` | `events/s` | `synthetic-lab:pg-userdata-write-ceiling` | `true` |
| `storage_bytes_ceiling` | `input` | `bytes` | `planning:tier-storage-budget` | `false` |
| `steady_eps` | `estimate` | `events/s` | `model:e17-wp20-capacity-equations` | `false` |
| `combined_burst_catchup_eps` | `estimate` | `events/s` | `model:e17-wp20-capacity-equations` | `false` |
| `raw_retained_gib` | `estimate` | `GiB` | `model:e17-wp20-capacity-equations` | `false` |
| `normalized_retained_gib` | `estimate` | `GiB` | `model:e17-wp20-capacity-equations` | `false` |
| `index_gib` | `estimate` | `GiB` | `model:e17-wp20-capacity-equations` | `false` |
| `backup_gib` | `estimate` | `GiB` | `model:e17-wp20-capacity-equations` | `false` |
| `catalog_gib` | `estimate` | `GiB` | `model:e17-wp20-capacity-equations` | `false` |
| `saturation_constraint` | `estimate` | `constraint_id` | `model:e17-wp20-capacity-equations` | `false` |
| `headroom_pct` | `estimate` | `percent` | `model:e17-wp20-capacity-equations` | `false` |
<!-- END parameter-catalog -->

## 3. Measured Synthetic Source-Phase Baselines

Each source phase records `raw_event_bytes` (capped at `<= 262144` bytes) separately from `normalized_record_bytes`, preserving synthetic lineage and explicit `unverified_fields`:

<!-- BEGIN source-phase-rates -->
| Source Phase | Label | Raw Event Bytes | Normalized Record Bytes | Source ID | Unverified Fields |
| --- | --- | --- | --- | --- | --- |
| `m1_passive_boinc_fah` | `measured` | `4096` | `1024` | `synthetic-m1-boinc-fah-example-001` | `real_fleet_diurnal_peak_ratio, production_pg_toast_compression_ratio` |
| `m2_fleet_osquery` | `measured` | `16384` | `2048` | `synthetic-m2-fleet-osquery-example-001` | `osquery_differential_churn_rate, production_pg_toast_compression_ratio` |
| `m3_extended_unified` | `measured` | `24576` | `3072` | `synthetic-m3-unified-example-001` | `m4_mdm_payload_variance, production_pg_toast_compression_ratio` |
<!-- END source-phase-rates -->

## 4. Staged Capacity Equations

1. **Throughput without double counting:**
   - `steady_events_per_day = devices * sources_per_device * steady_events_per_source_day`
   - `steady_eps = steady_events_per_day / 86400`
   - `peak_eps = steady_eps * peak_multiplier`, `catchup_eps = steady_eps * catchup_multiplier`
   - `combined_burst_catchup_eps = steady_eps * (peak_multiplier + catchup_multiplier - 1.0)` (subtracts the shared `1.0x` steady baseline once)
   - `combined_raw_bytes_per_sec = combined_burst_catchup_eps * raw_event_bytes` (fan-out scales event rate linearly; payload size scales byte throughput linearly)
2. **Storage footprint (`user_data` separated from tenant-free catalogs):**
   - `raw_retained_bytes = steady_events_per_day * raw_event_bytes * raw_retention_days`
   - `normalized_retained_bytes = steady_events_per_day * normalized_record_bytes * normalized_retention_days`
   - `index_bytes = (raw_retained_bytes + normalized_retained_bytes) * index_overhead_ratio`
   - `userdata_indexed_bytes = raw_retained_bytes + normalized_retained_bytes + index_bytes`
   - `backup_bytes = 0` when `devices == 0` or `steady_events_per_day == 0`; otherwise `((userdata_indexed_bytes + (raw_daily_bytes + normalized_daily_bytes) * (1 + index_overhead_ratio) * backup_retention_days) * backup_overhead_ratio)`
   - `catalog_total_bytes = (hardware_catalog_base_bytes + software_catalog_base_bytes) * (1 + catalog_index_overhead_ratio)`
3. **Per-stage saturation & headroom:**
   - Evaluated across `ingest_eps`, `ingest_bytes_per_sec`, `worker_eps`, `db_write_eps`, and `storage_bytes`.
   - `headroom_pct = 100.0 - max_utilization_pct`; `saturation_constraint` identifies the stage with highest utilization.
   - `healthy` when `headroom_pct >= target_headroom_pct`; `warning_low_headroom` when `0.0 <= headroom_pct < target_headroom_pct`; `saturated` when `headroom_pct < 0.0` (triggers HTTP `429` backpressure and bounded local buffer pause per [deployment-topology.md](../architecture/deployment-topology.md)).

## 5. Scenario Worksheet (Low / Base / High + Boundary Cases)

<!-- BEGIN scenario-worksheet -->
| Scenario ID | Devices | Sources/Device | Steady EPS | Combined Burst+Catch-Up EPS | Raw Retained (GiB) | Normalized Retained (GiB) | Index (GiB) | Backup (GiB) | Catalog (GiB) | Saturation Constraint | Headroom (%) | Status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `low` | `250` | `2.0` | `0.1389` | `0.3472` | `0.6409` | `1.0300` | `0.5013` | `5.0642` | `0.3125` | `storage_bytes` | `84.90` | `healthy` |
| `base` | `5000` | `3.0` | `8.3333` | `29.1667` | `329.5898` | `247.1924` | `201.8738` | `1535.0647` | `0.3125` | `storage_bytes` | `43.51` | `healthy` |
| `high` | `50000` | `4.0` | `222.2222` | `1000.0000` | `13183.5938` | `20050.0488` | `13293.4570` | `84114.0747` | `0.3125` | `storage_bytes` | `12.91` | `warning_low_headroom` |
| `zero_traffic` | `0` | `2.0` | `0.0000` | `0.0000` | `0.0000` | `0.0000` | `0.0000` | `0.0000` | `0.3125` | `storage_bytes` | `99.38` | `healthy` |
| `burst_and_catchup` | `5000` | `3.0` | `8.3333` | `62.5000` | `329.5898` | `247.1924` | `201.8738` | `1535.0647` | `0.3125` | `db_write_eps` | `21.87` | `warning_low_headroom` |
| `saturated_overload` | `5000` | `3.0` | `8.3333` | `83.3333` | `329.5898` | `247.1924` | `201.8738` | `1535.0647` | `0.3125` | `db_write_eps` | `-4.17` | `saturated` |
<!-- END scenario-worksheet -->

## 6. Fail-Closed Validation & Boundary Error Codes

<!-- BEGIN failure-and-validation-codes -->
| Error Code | Trigger Condition | Fail-Closed Effect |
| --- | --- | --- |
| `invalid_parameter_unit` | Negative, non-numeric, out-of-range multiplier `< 1.0`, or missing parameter unit | Rejects scenario evaluation |
| `missing_label_classification` | Input, measured value, or parameter missing explicit `input`, `measured`, or `estimate` label | Rejects unlabeled quantity |
| `payload_cap_exceeded` | `raw_event_bytes` exceeds `262144` bytes (256 KiB intake limit) | Rejects oversized envelope model |
| `collection_boundary_violation` | Unit/tenant key (`tenant_id`, `device_id`, `serial_number`, `raw_payload`) found in catalog scope | Blocks catalog boundary leak |
| `compute_opt_in_required` | Compute fraction `> 0` without `compute_opt_in_enabled=true` or passive boundary violated | Blocks implicit compute modeling |
| `non_synthetic_fixture_rejected` | `synthetic_only != true`, `real_tenant_telemetry_used != false`, or `operational_approval_granted != false` | Rejects live/unredacted fixture |
| `missing_lineage_or_traceability` | Baseline or parameter omits `source_ref`, `lineage`, or explicit `unverified_fields` list | Rejects untraceable assumption |
| `saturation_ceiling_exceeded` | Demand exceeds stage ceiling (`headroom_pct < 0.0`, status `saturated`) | Signals admission/backpressure gate |
| `doc_parity_mismatch` | Markdown worksheet tables diverge from recomputed fixture values | Fails contract verification |
<!-- END failure-and-validation-codes -->

## 7. Offline Verification

```sh
python3 -B ops/capacity/e17_wp20_fit_staged_capacity_model.py
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e17_wp20_fit_staged_capacity_model.py
python3 -B scripts/validation/validate_artifacts.py
```
