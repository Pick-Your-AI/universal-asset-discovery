# E14-15 backup strategy contract

- Work item: `UAD-E14-WP15-T01` ([#1082](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1082)); no blocking dependency
- Builds on, all on `main`:
  - [e14-01 storage](e14-01-architecture-storage.md) (#1014)
  - [e14-14 retention policy](e14-14-retention-policy.md) (#1081): restore-time tombstones and legal holds
  - [ADR 0003](../../adrs/0003-open-decisions.md) proposal 4A: one platform backup schedule with restore-time deletion tombstones
- Contract version: `1.0.0`
- Implementation: [`database/backup/strategy/`](../../../database/backup/strategy/)
- Fixtures: [`tests/fixtures/uad/e14/backup/strategy/`](../../../tests/fixtures/uad/e14/backup/strategy/) (synthetic)

## Path mapping

The work item names `db/backup/strategy/`. This repository has no top-level `db/` directory: PostgreSQL work lives under `database/` ([database/README.md](../../../database/README.md)), and the pre-flight audit rejects new `db/` paths. So:

| Work item path | Repository path |
|---|---|
| `db/backup/strategy/` | `database/backup/strategy/` |

## 1. Scope

This contract describes encrypted, least-privilege backup coverage and how a backup is checked: its manifest, its receipt, checksums, encryption metadata, and reconciliation at restore time.

**There is no production backup operation in this work.** No job, schedule, archive command, upload or server setting is created. The code refuses to dump anything except a database explicitly named `uad_backup_test_*` in the `local_test` environment.

| File | Purpose |
|---|---|
| `backup_strategy.py` | manifest and receipt builders and validators, secret scanner, encryption metadata validation, checksum and table-digest checks, restore reconciliation through the #1081 engine, local dummy dump (SQLite), local-test guard |
| `backup_role.sql`, `backup_role_rollback.sql` | the least-privilege role `uad_backup_reader` |
| `verify_db_backup_strategy.py` | live check on a disposable PostgreSQL 16: a real `pg_dump` as the backup role, restore, checksum, least privilege, reconciliation |
| `test_db_backup_strategy.py` | pytest; offline tests always run; the live test is skipped unless `UAD_TEST_PG_CONTAINER` or `UAD_TEST_PG_DSN` is set |
| `manifest_valid.json`, `cases.json` | a valid production-class manifest; negative controls as mutations; the restore scenario |

## 2. Storage boundaries

- **Coverage.** A backup covers exactly `user_data`, `hardware_catalog` and `software_catalog`. The manifest lists every table with its row count and SHA-256, and a manifest naming any other schema or table is invalid.
- **One artifact.** Backups are one platform artifact under retention class `platform_backups` (#1081, proposal 4A). There are no per-tenant backup schedules. Tenant deletions reach restored data through restore-time reconciliation (section 5).
- **Least-privilege role `uad_backup_reader`:**
  - `NOLOGIN`, with `USAGE` on the three schemas and `SELECT` on their tables and sequences; no write privilege of any kind.
  - `BYPASSRLS`, because `pg_dump` sets `row_security = off` and refuses to dump a table whose row-level security would hide rows. Without it, a backup of `user_data` would fail.
  - A backup job logs in as its own login role that is granted this group, from the backup host only.
  - Physical base backups need a separate `REPLICATION` role, which this work does not create.
- **Other roles cannot dump.** The tenant reader can't read raw envelopes, so its `pg_dump` fails (checked live).

## 3. Recovery points

| Method | Recovery point in the manifest | Notes |
|---|---|---|
| `base_backup_with_wal` (production design) | `start_lsn`, `stop_lsn` (format `X/X`, stop not before start), `wal_archive_ref` | point-in-time recovery: restore the base backup, then replay archived WAL to a target time or LSN (PostgreSQL 16 continuous archiving) |
| `logical_dump` (tests and portable exports) | `snapshot_at`, `lsn_at_start` | a consistent `pg_dump` snapshot; no point-in-time replay |

A backup counts as verified only after a restore rehearsal in an isolated environment: the artifact checksum, the per-table digests after restore, and reconciliation (section 5), recorded in a receipt ([backup and recovery](../../operations/backup-and-recovery.md)).

## 4. Manifest and encryption metadata

A manifest has these fields: `manifest_version`, `backup_id`, `environment` (`local_test`, `staging`, `production`), `created_at`, `server_version`, `method`, `retention_class`, `recovery_point`, `coverage` (`schemas` and `tables` with `rows` and `sha256`), `artifact` (`bytes` and `sha256` of the stored bytes) and `encryption`.

**Encryption metadata holds references only, never keys:**

- `encrypted: true` is required for `staging` and `production`.
- `scheme` must be an AEAD scheme: `aes-256-gcm`, `chacha20-poly1305` or `age-x25519`.
- `kms.key_ref` must be a reference like `kms://<provider>/<alias>` (or `vault://…`), and `kms.key_version` is required. An optional `kms.wrapped_key_ref` points to the stored wrapped data key; it is not the key.
- `ciphertext_sha256` is the digest of the encrypted artifact.
- Only `local_test` may be unencrypted, and then it must state a `reason` and carry no key references.

**Secret scanner.** `find_secrets()` runs on every manifest and receipt and rejects:

- field names suggesting secrets (`password`, `passphrase`, `secret`, `private_key`, `access_key`, `api_key`, `token`, `dek`, `data_key`, `key_material`, `credential`), at any depth;
- PEM key blocks, cloud access key IDs, connection strings with a password, and long opaque strings outside digest or reference fields.

No key, PEM file or `.gitleaksignore` is committed. The negative-control samples are built at runtime by the test, never stored in a fixture.

## 5. Restore-time tombstone and legal-hold reconciliation

Before a restored dataset is promoted, `reconcile()` passes the restored records to the #1081 engine's `RetentionEngine.reconcile_restore`:

- **`removed`:** records with a tombstone, or that the current policy now expires. They are never promoted.
- **`held`:** records that would be removed but are covered by an active legal hold. The hold wins.
- **`kept`:** all other records.

The receipt records the counts. The restore scenario in `cases.json` covers all three outcomes: a record tombstoned after the backup, one tombstoned and then held, one that expired between backup and restore, and one kept.

## 6. Receipt

A receipt has these fields: `receipt_version`, `backup_id`, `manifest_sha256` (the canonical JSON digest of the manifest, which binds the receipt to it), `verified_at`, `checks` (a name, `pass` or `fail`, and the problems), `promotable`, and `restore_reconciliation` (counts).

`validate_receipt()` rejects:

- a receipt for another manifest;
- a promotable receipt with a failed check;
- any secret-shaped content.

## 7. Acceptance traceability

| Requirement | Sections | Evidence |
|---|---|---|
| Document storage boundaries | 2 | the coverage rule in `validate_manifest`; live: dump as `uad_backup_reader`, the tenant reader refused, the backup role unable to write |
| Document recovery points | 3 | recovery-point validation (`stop-lsn-before-start`, `no-wal-archive-for-pitr`) |
| Document the manifest | 4 | `manifest_valid.json`; 14 negative controls |
| Exclude secrets from receipts | 4, 6 | `test_receipt_is_secret_free_and_bound_to_its_manifest`, the secret negative controls, the committed-files scan |
| No production backup operation | 1 | `dump_target` guard; `test_no_production_backup_operation_and_no_committed_key_material` |
| Local dummy DB dump (testing requirement) | 3 | `test_local_dummy_dump_restores_with_matching_digests`; live `pg_dump` and restore |
| Checksum mismatch (testing requirement) | 4 | `test_checksum_mismatch_is_detected`; live one-byte tamper |
| Encryption metadata validation (testing requirement) | 4 | the encryption negative controls, `test_unencrypted_backup_is_allowed_only_for_local_tests_with_a_reason` |
| Tombstone and legal-hold reconciliation | 5 | `test_restore_reconciliation_with_tombstones_and_legal_hold`; live reconciliation |

## 8. Open items

- **Production backup job.** Not part of this work: the base backup, WAL archiving, the KMS integration, the storage location and the backup login role. It needs an operations owner and a restore rehearsal with measured recovery point and recovery time.
- **Scope of the logical dump.** `pg_dump --schema` does not include database-wide event triggers (#1016, #1019) or extensions such as `btree_gist`. A full restore applies those migrations before loading data.
- **Retention of backup artifacts.** Expiry of backup artifacts uses the `platform_backups` TTL. The duration is not decided (ADR 0003).
