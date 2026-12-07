# Generate Encrypted Database Backups and Manifests (`UAD-E17-WP18-T01`)

- **Issue:** [UAD-E17-WP18-T01 (#1295)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1295) · subtask [UAD-E17-WP18-T01-ST01 (#1318)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1318)
- **Parent:** [UAD-E17-WP18 (#1274)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1274)
- **Policy spec:** [`ops/backup/backup-policy.yaml`](../../ops/backup/backup-policy.yaml)
- **Backup engine:** [`ops/backup/e17_wp18_generate_encrypted_database_back.py`](../../ops/backup/e17_wp18_generate_encrypted_database_back.py)
- **Synthetic fixture:** [`ops/backup/e17-wp18-backup-fixtures.json`](../../ops/backup/e17-wp18-backup-fixtures.json)
- **Contract tests:** [`tests/contracts/test_e17_wp18_generate_encrypted_database_back.py`](../../tests/contracts/test_e17_wp18_generate_encrypted_database_back.py)

> [!IMPORTANT]
> All policy examples, disposable database backups, and fixtures are **synthetic only** (`synthetic_only: true`, `operational_approval_granted: false`). Real `user_data` records and production encryption keys never enter fixture artifacts, manifests, logs, or verification receipts.

## 1. Scope and Required Manifest Metadata

Every encrypted database backup generated under [`ops/backup/backup-policy.yaml`](../../ops/backup/backup-policy.yaml) captures:

- **Consistency point:** `base_backup_with_wal` (`start_lsn`, `stop_lsn`, `wal_archive_ref`, `consistent_at_utc`) or `logical_dump` (`snapshot_at_utc`, `lsn_at_start`, `snapshot_txid`).
- **Migration version & source revision:** `migration_version` queried from `public.uad_migration_ledger` and `source_revision` of the database schema/release.
- **Encrypted backup digest:** `artifact.ciphertext_sha256`, `artifact.ciphertext_bytes`, `artifact.plaintext_sha256`, `artifact.plaintext_bytes`, plus per-table SHA-256 digests and row counts across all three collections.
- **Retention class & UTC timestamps:** `retention_class: platform_backups` (single platform backup schedule; no per-tenant backup schedules) and strict UTC `created_at_utc`, `completed_at_utc`, and `verification.verified_at_utc` (`Z` or `+00:00`).
- **Key custody separation:** `encryption.kms` records `provider`, `key_ref`, `key_version`, and optional `wrapped_key_ref` without embedding raw key bytes in manifests, audit logs, or receipts.

## 2. Atomic Snapshot Promotion & Failure Preservation

`BackupStore.generate_encrypted_backup` stages encrypted archives and manifests inside `staging/`, verifies `ciphertext_sha256`, performs a full AEAD test decryption (`chacha20-poly1305`, RFC 8439) with metadata bound into Additional Authenticated Data (AAD), and verifies per-table digests before atomically committing to `snapshots/<backup_id>/` and updating `latest_known_good.json`.

If an export is interrupted (`interrupted_export`), ciphertext or checksum verification fails, or key custody checks fail:

1. Staging files are aborted and removed.
2. A scrubbed failure entry (containing zero key bytes and zero `user_data`) is recorded in `audit_log.jsonl`.
3. The prior known-good snapshot, encrypted archive, and last retained manifest remain completely intact.

## 3. Three-Collection Isolation & Role Boundaries

- **Independent schemas:** Every backup covers `user_data`, `hardware_catalog`, and `software_catalog`. Unit-specific identifiers (`device_id`, `tenant_id`, `raw_digest`, observations) remain inside `user_data`; catalog tables exclude unit columns.
- **Least-privilege role:** Exports execute under `uad_backup_reader` (`NOLOGIN`, `BYPASSRLS`, `SELECT`-only). Other roles (`uad_tenant_reader`, `uad_ingest_writer`, `uad_app_reader`, `uad_migrator`) are rejected fail-closed.
- **Passive discovery preserved:** Backup policies and disposable test targets contain no BOINC/Folding@home compute execution controls (`passive_discovery_only: true`, `compute_opt_in_required: true`).

## 4. Verification

```text
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e17_wp18_generate_encrypted_database_back.py
python3 -B scripts/validation/validate_artifacts.py
python3 -B /tmp/uad-preflight-audit.py <worktree> <base_sha>
```
