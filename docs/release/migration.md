# Migration & Reconciliation Runbook

- **Issue:** [UAD-E20-WP10-T01 (#1477)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1477) · subtasks [#1503](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1503), [#1504](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1504)
- **Parent:** [UAD-E20-WP10 (#1460)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1460)
- **Owner:** `RELEASE_MANAGER`
- **Version:** `0.1.0-alpha.0+synthetic` (`0001_three_schemas_and_rls + expand_contract_0001_to_0003`)
- **Receipt fixture:** [tests/fixtures/release/e20-wp10/receipt.json](../../tests/fixtures/release/e20-wp10/receipt.json)
- **Rehearsal harness:** [tests/contracts/e20_wp10_and_verify_migration_and_reconciliation_runbook.py](../../tests/contracts/e20_wp10_and_verify_migration_and_reconciliation_runbook.py)
- **Contract tests:** [tests/contracts/test_e20_wp10_and_verify_migration_and_reconciliation_runbook.py](../../tests/contracts/test_e20_wp10_and_verify_migration_and_reconciliation_runbook.py)

## 1. Evidence disposition states and decision

Every control in a migration rehearsal receipt carries an explicit disposition from a closed four-state vocabulary. Pass is never inferred from silence or from skipped steps, and any unknown or unrecognized disposition is rejected fail-closed (`UNKNOWN_DISPOSITION_REJECTED`).

| Disposition | Meaning | Operational gate effect |
| --- | --- | --- |
| `observed_pass` | Executed in an isolated disposable target against pinned inputs with verified row-count reconciliation and preserved lineage | Required for positive controls |
| `expected_fail_blocked` | Negative control executed and confirmed to fail closed before mutating state or crossing schema boundaries | Required for negative controls |
| `not_run` | Step skipped or deferred in the current environment (for example live PostgreSQL execution when `UAD_TEST_PG_CONTAINER` / `UAD_TEST_PG_DSN` is unset) | Blocks operational approval |
| `not_supported` | Target environment or capability explicitly out of scope for this release or synthetic rehearsal | Must be declared in `non_covered_cases` |

- **Overall decision:** `synthetic_rehearsal_recorded_no_operational_approval`
- **Operational approval:** `operational_approval_granted: false`, `implicit_deploy_allowed: false`, `compute_participation_opt_in: false`. Synthetic rehearsal evidence alone never grants operational approval and never authorizes workload starts.

## 2. Version and pinned input digests

- **Source repository:** `universal-asset-discovery`
- **Pinned source commit SHA:** `5355e5f887c586be973484cf47d84933de023852`

| Pinned input path | SHA-256 digest |
| --- | --- |
| `database/migrations/0001_three_schemas_and_rls.sql` | `sha256:55f67859f34e39bbe167aa2e1a012d6ed49743b28e384b72aca4d27a3805bd4c` |
| `database/migrations/0001_rollback.sql` | `sha256:494bbc723230b637bcaf9b95e3de17d5ec6a65d6007a104c7756015eb1269992` |
| `database/migrate/releases/bootstrap.sql` | `sha256:cf481246c7298042e0417f1e3e84334e1ec1cc765ef5c864ba5821aeafae8bba` |
| `database/migrate/releases/synthetic/readers.json` | `sha256:df722916c509457b43a6602a465c3cd552994fe3a155071d99cffee925f4d87d` |
| `database/migrate/releases/synthetic/seed.sql` | `sha256:ba4dfdba4346fbfff07fd492cd083c014441f9a63a8fd574fd6a65e4ce33d359` |
| `schemas/observations/v1.json` | `sha256:c7147eea501400f31445486aa0264b14b460fb93c7e19858c33b109c35a9c417` |
| `tests/fixtures/observations/dual-source.json` | `sha256:2c652692c4446eb7a79cf6760e07f4d3ab87e14adff575a43e92143ea48d4cf6` |

## 3. Three-schema isolation and lineage invariants

PostgreSQL maintains three logically independent schemas (`user_data`, `hardware_catalog`, `software_catalog`):

1. **`user_data`**: Owns tenant identities, device UUIDs (`device_id`), `raw_envelopes`, `observations`, `device_labels`, and `quarantined_rows`. Every observation backfill preserves `device_id`, `observation_id`, `envelope_id`, `source_id`, `source_record_id`, `observed_at`, `ingested_at`, `collector_version`, `schema_version`, and `payload_sha256`. Unverified catalog matches remain explicit (`catalog_id: null`, `match_confidence: null`, `quality.state: "partial"`).
2. **`hardware_catalog`**: Owns hardware product records only (`hardware_products`). Rejects unit/tenant fields (`serial_number`, `device_id`, `tenant_id`, `raw_payload`) at any JSON depth.
3. **`software_catalog`**: Owns software release records only (`software_releases`). Rejects unit/tenant fields (`serial_number`, `device_id`, `tenant_id`, `raw_payload`) at any JSON depth.
4. **Passive discovery boundary**: Migrations and evidence backfills keep discovery strictly passive (`compute_participation_opt_in: false`); compute workloads require a separate explicit opt-in.

## 4. Rehearsal and reconciliation procedure

1. **Verify pinned digests and SQL invariants**: Confirm every pinned input matches its SHA-256 digest and run `database/verify_postgres.py --check-sql-only` plus `database/migrate/releases/migrate.py check`.
2. **Initialize disposable target**: Provision an isolated disposable target containing separate `user_data`, `hardware_catalog`, and `software_catalog` tables, `public.uad_migration_ledger`, and `user_data.quarantined_rows`. Record `before_counts` by schema.
3. **Execute forward migration and backfill**: Apply `0001` and expand-phase backfill (`0002` `display_name` backfill and observation envelope ingestion) inside atomic transactions:
   - Valid rows preserve `device_id` UUID, original `observed_at` and `ingested_at` timestamps, and raw source lineage.
   - Replays of identical `(tenant_id, source_id, source_record_id)` with matching lineage and `payload_sha256` are idempotently skipped (zero duplication). Replays attempting to mutate `device_id`, timestamps, or payload raise `LINEAGE_MUTATION_REJECTED`.
   - Malformed rows (invalid UUID, missing/invalid timestamp, missing lineage, or unsupported schema version) are routed to `user_data.quarantined_rows` with an explicit `quarantine_reason` and `payload_sha256`, never dropped silently and never polluting `observations` or catalog schemas.
4. **Rehearse interruption recovery**: Inject a mid-transaction failure during expand backfill and batch ingestion; verify `ROLLBACK` leaves zero partial mutations and unchanged counts before re-running cleanly.
5. **Reconcile by schema**: Compute `before_counts`, `mutations` (`inserted`, `updated`, `deleted`, `quarantined`, `deduplicated_skips`), and `after_counts` separately for `user_data`, `hardware_catalog`, and `software_catalog`, verifying `before + inserted - deleted + quarantined == after` and zero unit records in either catalog schema.

## 5. Observed outcomes

| Control ID | Kind | Expected | Actual | Outcome summary |
| --- | --- | --- | --- | --- |
| `pos-forward-migration-and-backfill` | `positive` | `observed_pass` | `observed_pass` | Three schemas reconciled (`user_data`: 11 rows, `hardware_catalog`: 1, `software_catalog`: 1); UUIDs, timestamps, and lineage preserved |
| `pos-interruption-rollback-recovery` | `positive` | `observed_pass` | `observed_pass` | Mid-transaction failure rolled back cleanly with zero partial rows; subsequent retry succeeded |
| `pos-idempotent-replay-no-duplication` | `positive` | `observed_pass` | `observed_pass` | Replayed observations produced 2 deduplicated skips and 0 duplicate rows |
| `pos-malformed-row-quarantine` | `positive` | `observed_pass` | `observed_pass` | Malformed row quarantined in `user_data.quarantined_rows` with explicit reason; valid rows remained intact |
| `neg-cross-schema-unit-leakage` | `negative_control` | `expected_fail_blocked` | `expected_fail_blocked` | Catalog unit-data insertion blocked (`CROSS_SCHEMA_UNIT_DATA_REJECTED`) |
| `neg-lineage-or-timestamp-mutation` | `negative_control` | `expected_fail_blocked` | `expected_fail_blocked` | Replay mutating `device_id`/timestamps/payload blocked (`LINEAGE_MUTATION_REJECTED`) |
| `neg-unknown-disposition-rejected` | `negative_control` | `expected_fail_blocked` | `expected_fail_blocked` | Unknown disposition rejected fail-closed (`UNKNOWN_DISPOSITION_REJECTED`) |
| `live-postgres-container-execution` | `deferred_live` | `not_run` | `not_run` | Skipped in offline CI without `UAD_TEST_PG_CONTAINER` / `UAD_TEST_PG_DSN`; blocks operational approval |
| `live-prod-cluster-migration` | `out_of_scope` | `not_supported` | `not_supported` | Out of scope for synthetic rehearsal |

## 6. Explicit non-covered cases

- Live PostgreSQL 16+ container execution when `UAD_TEST_PG_CONTAINER` / `UAD_TEST_PG_DSN` is unset (`not_run` in offline CI; blocks operational approval)
- Live production database migration and real user/device telemetry (`not_supported` per 1A/2A; disposable/synthetic fixtures only)
- BOINC or Folding@home compute participation or workload execution (`not_supported`; requires separate explicit opt-in)
- Multi-region HA failover and live traffic cutover (`not_supported`; deferred to M6)

## 7. Live PostgreSQL rehearsal (CI PostgreSQL job)

The offline contract lane above uses stdlib `sqlite3`, so its receipt keeps `live-postgres-container-execution` as `not_run`. The same three fixture families also run on a disposable PostgreSQL 16 database in [database/migrations/test_e20_wp10_rehearsal_live.py](../../database/migrations/test_e20_wp10_rehearsal_live.py):

- The test creates a scratch database, applies [0001_three_schemas_and_rls.sql](../../database/migrations/0001_three_schemas_and_rls.sql), runs the rehearsal, then drops the scratch database.
- **Interruption:** a batch that fails in the middle leaves zero partial rows; a clean retry inserts every valid row once.
- **Replay:** a second run of the same batch adds zero rows and keeps `device_id`, `observed_at`, `ingested_at` and `payload_sha256` unchanged. A replay that changes a timestamp or moves a record to another device is refused and changes nothing.
- **Malformed rows:** rows with an invalid UUID, an invalid timestamp, missing lineage or an unsupported schema version go to a scratch quarantine table with an explicit reason. They never reach `user_data.observations` or a catalog schema.
- **Reconciliation:** row counts are compared per schema (`user_data`, `hardware_catalog`, `software_catalog`). The catalog schemas refuse unit data at any JSON depth.

The test runs only when `UAD_TEST_PG_DSN` is set (the `Verify PostgreSQL 16 storage matrix and database tests` CI job sets it). Without it the test is skipped, never counted as passed. This section does not change the receipt and does not grant operational approval.
