# Owner-Routed Service and Privacy Alarms (`UAD-E17-WP17-T01`)

- **Work item:** [`UAD-E17-WP17-T01` (#1294)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1294) · parent [`UAD-E17-WP17` (#1273)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1273) · child [`UAD-E17-WP17-T01-ST01` (#1317)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1317)
- **Primary deliverable:** [`ops/observability/alerts.yaml`](../../ops/observability/alerts.yaml)
- **Offline evaluator & validator:** [`ops/observability/e17_wp17_create_owner_routed_service_priv.py`](../../ops/observability/e17_wp17_create_owner_routed_service_priv.py)
- **Synthetic fixtures:** [`ops/observability/e17-wp17-alerts-fixtures.json`](../../ops/observability/e17-wp17-alerts-fixtures.json)
- **Contract tests:** [`tests/contracts/test_e17_wp17_create_owner_routed_service_priv.py`](../../tests/contracts/test_e17_wp17_create_owner_routed_service_priv.py)

> [!IMPORTANT]
> All alert rules, fixtures, and evaluator runs in this contract use **synthetic inputs only** (`synthetic_only: true`, `operational_approval_granted: false`). Shared notifications never include `tenant_id`, `device_id`, physical serial numbers, raw source payloads, SQL values, or credentials.

## 1. Alert Rules Summary

Every rule in [`ops/observability/alerts.yaml`](../../ops/observability/alerts.yaml) defines `threshold`, `window`, `recovery`, `severity`, `owner`, `owner_route`, `runbook`, `idle_source_policy`, `no_data_policy`, and bounded `allowed_labels`:

| Rule ID | Category | Signal Type | Threshold | Window (`sustained_periods`) | Recovery | Severity | Owner |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `SustainedIngestionFailures` | `service` | `sustained_ingestion_failures` | `gt 0.05` (`min_active_events: 10`) | `300s` x `3` (`600s`) | `lte 0.02` (`2` OK windows) | `critical` | `DATA_INGESTION_ENGINEER` |
| `QueueSaturation` | `service` | `queue_saturation` | `gte 1000` items | `300s` x `3` (`600s`) | `lte 500` (`2` OK windows) | `high` | `SRE_ENGINEER` |
| `UnsafeExportMarkerDetected` | `privacy` | `unsafe_export_marker` | `gte 1` markers | `60s` x `1` (`60s`) | `eq 0` (`2` OK windows) | `critical` | `PRIVACY_ENGINEER` |
| `StaleBackupSignal` | `service` | `stale_backup` | `gt 93600` seconds | `900s` x `2` (`1800s`) | `lte 86400` (`1` OK window) | `high` | `DATABASE_ENGINEER` |

## 2. Privacy, Deduplication, Recovery, and No-Data Invariants

1. **Zero tenant or device data in shared notifications:** `forbidden_notification_keys` and `forbidden_value_patterns` reject fail-closed any label, summary, description, or metadata containing `tenant_id`, `device_id`, `serial_number`, `user_id`, UUIDs, emails, IPv4 addresses, long hex digests, JWTs, private keys, credentials, or SQL DML.
2. **Three-collection isolation:** PostgreSQL keeps `user_data`, `hardware_catalog`, and `software_catalog` separate. Unit-specific records remain in `user_data` and are never exported into shared notifications (`export_unit_identifiers_to_notifications: false`).
3. **Passive discovery separation:** `passive_discovery_only: true` and `compute_opt_in_required: true` remain enforced; no compute execution controls exist.
4. **Idle-source suppression:** Every rule sets `idle_source_policy.page_on_idle: false` and `suppress_when_source_idle: true`. Idle or below-minimum-activity sources enter `idle_suppressed` and never page.
5. **Short spike vs. sustained outage & deduplication:** Multi-period rules stay `pending` during short spikes and clear without paging. Sustained outages emit exactly one page with a deterministic `incident_id`, deduplicate repeat firing windows (`suppress_duplicate_pages: true`), and emit one recovery notice when cleared.
6. **No false healthy status on missing metrics:** `no_data_policy` enforces `never_coerce_missing_to_zero: true` and `treat_missing_as_healthy: false`, reporting `state: "no_data"` (`healthy: false`) when telemetry is missing or stale.

## 3. Component Runbooks

### Runbook: Sustained Ingestion Failures {#runbook-sustained-ingestion-failures}
- **Rule:** `SustainedIngestionFailures` (`owner: DATA_INGESTION_ENGINEER`, `route://ops/ingest-service-alerts`)
- **Action:** Inspect aggregate `uad_ops_ingestion_outcomes_total` and `uad_ops_stage_latency_seconds` grouped by bounded `stage` and `source_namespace`. Never inspect or copy `raw_value` or tenant/device identifiers into shared incident channels.

### Runbook: Queue Saturation {#runbook-queue-saturation}
- **Rule:** `QueueSaturation` (`owner: SRE_ENGINEER`, `route://ops/queue-service-alerts`)
- **Action:** Check bounded `uad_ops_queue_depth` by `queue_name` and `queue_state` (`pending`, `in_flight`, `retry_backoff`, `dead_lettered`). Scale or drain consumer workers and verify `user_data` write health without disclosing user payloads.

### Runbook: Unsafe Export Marker {#runbook-unsafe-export-marker}
- **Rule:** `UnsafeExportMarkerDetected` (`owner: PRIVACY_ENGINEER`, `route://ops/privacy-export-alerts`)
- **Action:** Confirm the fail-closed privacy scrubber halted emission at the flagged `export_boundary`. Quarantine offending synthetic/stage pipeline configuration and verify zero unit identifiers left `user_data` before clearing.

### Runbook: Stale Backup {#runbook-stale-backup}
- **Rule:** `StaleBackupSignal` (`owner: DATABASE_ENGINEER`, `route://ops/database-backup-alerts`)
- **Action:** Inspect encrypted backup manifest and isolated restore verification receipt for `postgres_three_collections` (`user_data`, `hardware_catalog`, `software_catalog`) per [backup-and-recovery.md](../operations/backup-and-recovery.md) without dumping `user_data` rows.

## 4. Offline Verification

```text
python3 -B ops/observability/e17_wp17_create_owner_routed_service_priv.py
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e17_wp17_create_owner_routed_service_priv.py
python3 -B scripts/validation/validate_artifacts.py
python3 -B /tmp/uad-preflight-audit.py <worktree> <base_sha>
```
