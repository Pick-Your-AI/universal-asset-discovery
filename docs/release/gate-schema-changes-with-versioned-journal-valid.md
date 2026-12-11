# Gate Schema Changes with Versioned Journal Validation

- **Work items:** `UAD-E17-WP09-T01` ([#1286](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1286)) · parent `UAD-E17-WP09` ([#1265](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1265)) · subtask `UAD-E17-WP09-T01-ST01` ([#1309](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1309))
- **Deliverable directory:** [`migrations/checks/`](../../migrations/checks/)
- **Policy contract:** [`migrations/checks/policy.json`](../../migrations/checks/policy.json)
- **Verifier & disposable runner:** [`migrations/checks/e17_wp09_gate_schema_changes_with_versioned_journal_valid.py`](../../migrations/checks/e17_wp09_gate_schema_changes_with_versioned_journal_valid.py)
- **Contract tests:** [`tests/contracts/test_e17_wp09_gate_schema_changes_with_versioned_journal_valid.py`](../../tests/contracts/test_e17_wp09_gate_schema_changes_with_versioned_journal_valid.py)

## 1. Checksummed Numbered Migrations & Journal Integrity

1. Every migration release uses a contiguous 4-digit directory prefix `NNNN_lowercase_name` (for example `0001_initial_three_schemas`, `0002_display_name_expand`, `0003_drop_label_contract`).
2. Each release computes a deterministic SHA-256 checksum over sorted filenames and contents (`manifest.json`, `up.sql`, optional `down.sql`, `up_archive.sql`, `down_archive.sql`).
3. Applied steps are recorded atomically in `public.uad_migration_ledger` at the end of the migration transaction.
4. Any post-apply edit to migration files, missing release gap, or journal mismatch fails closed with `CHECKSUM_DRIFT_DETECTED` (`ChecksumDriftError`) and requires a new forward-repair release rather than mutating history.
5. Repeat invocations after a successful upgrade plan zero steps (`[]`) and write zero duplicate journal rows while preserving all synthetic `device_id` UUIDs and source lineage.

## 2. Migration Role & Single-Run Lease

- **Role separation:** Only `uad_migrator` (`NOLOGIN`, `BYPASSRLS`, schema/table/journal owner) may execute DDL and write `public.uad_migration_ledger` or `public.uad_migration_lease`. Application/service roles (`uad_app_reader`, `uad_tenant_reader`, `uad_ingest_writer`, `uad_hw_catalog_writer`, `uad_sw_catalog_writer`, `uad_catalog_reader`, `uad_raw_envelope_reader`, `uad_backup_reader`) remain `NOBYPASSRLS` (except `uad_backup_reader` for `pg_dump`) with zero `CREATE` privileges.
- **Single-run lease:** Every execution step acquires both a PostgreSQL transaction-scoped advisory lock (`pg_try_advisory_xact_lock(hashtext('uad_migration_lease'))`) and a lease row in `public.uad_migration_lease` (`default_ttl_seconds: 300`, bounded `30..3600`). Concurrent runners fail closed immediately with `SINGLE_RUN_LEASE_HELD` (`LeaseContentionError`), and leases are always released on commit, rollback, or error. Expired leases can be reclaimed cleanly after TTL expiry.

## 3. Lock & Statement Deadlines

| Setting | Default | Allowed Policy Bounds | Behavior on Breach |
| --- | --- | --- | --- |
| `lock_timeout` | `5s` (`5000ms`) | `100ms..30000ms` | Blocked DDL aborts (`LOCK_TIMEOUT_EXCEEDED`), rolls back atomically, and leaves zero partial DDL or version mark |
| `statement_timeout` | `30s` (`30000ms`) | `500ms..300000ms` | Runaway backfill/DDL aborts and rolls back atomically |
| `idle_in_transaction_session_timeout` | `15s` (`15000ms`) | `15000ms` | Stalled migration session terminates without leaving open locks |

`validate_policy` checks each `*_ms` value and requires the matching duration string (the value rendered into `SET LOCAL`, for example `5s` or `5000ms`) to state the same duration, so a string such as `0` (which disables the timeout in PostgreSQL) fails closed.

Any mid-transaction interruption (`TRANSACTION_INTERRUPTED`) or lock timeout rolls back the single transaction (`BEGIN ... ROLLBACK`), preserving the pre-migration schema, row data, and journal state with zero partial version marks.

## 4. Expand/Contract Compatibility Window (`N-1` to `N`)

| Release | Phase | Supported Readers | Destructive Up | Gate Requirement |
| --- | --- | --- | --- | --- |
| `0001_initial_three_schemas` | `expand` | `[1]` (`1.0.0`) | No | Baseline three-schema + `user_data.device_labels.label` |
| `0002_display_name_expand` | `expand` | `[1, 2]` (`1.0.0` + `1.1.0`) | No | Must preserve all previous readers; both old (`1`) and new (`2`) readers succeed simultaneously |
| `0003_drop_label_contract` | `contract` | `[2]` (`1.1.0`) | Yes | Blocked while reader `1` is active; requires content-bound token `up:0003:<checksum16>` and `up_archive.sql` before dropping `label` |

A `contract` release must retire at least one reader of the release before it (`contract_requires_retired_old_readers`); a contract release that still lists every previous reader, or that has no previous release, fails `load_releases` with `RELEASE_VALIDATION_FAILED`.

## 5. Three-Schema Isolation, Duplicate Ingestion, and Unknown Source Fields

- **Three independent schemas:** `user_data` owns tenant/device UUIDs, `raw_envelopes`, `observations`, `device_labels`, and `quarantined_rows`; `hardware_catalog` and `software_catalog` hold product/release metadata only and reject unit fields (`serial_number`, `device_id`, `tenant_id`, `raw_payload`).
- **Duplicate ingestion:** Replaying an identical `(tenant_id, source_id, source_record_id)` with matching `device_id`, `observed_at`, and `payload_sha256` is deduplicated idempotently (`deduplicated_skips`). Replays attempting to mutate `device_id`, timestamps, or `payload_sha256` fail closed (`LINEAGE_MUTATION_REJECTED`).
- **Unknown source fields:** Unrecognized keys inside `raw_value` are preserved verbatim in `user_data.raw_envelopes`, hashed into `payload_sha256`, and explicitly flagged in `user_data.observations` (`quality_reasons` includes `unknown_source_fields_preserved`; unverified `catalog_id: null` and `match_confidence: null` stay explicit). Malformed payloads are routed to `user_data.quarantined_rows`.
- **Passive discovery:** Migrations and snapshot upgrades keep `compute_participation_opt_in: false` at all times.

## 6. Verification

```sh
python3 -B migrations/checks/e17_wp09_gate_schema_changes_with_versioned_journal_valid.py --check-only
python3 -B migrations/checks/e17_wp09_gate_schema_changes_with_versioned_journal_valid.py --check-only --json
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e17_wp09_gate_schema_changes_with_versioned_journal_valid.py
```

When a disposable PostgreSQL 16 instance is available (`UAD_TEST_PG_CONTAINER` or `UAD_TEST_PG_DSN`), omitting `--check-only` verifies the live SQL transaction sequence without printing connection strings or credentials.
