# E14-15 Synthetic Backup Strategy Fixtures (`UAD-E14-WP15-T01-ST01`)

Synthetic-only offline test fixtures, expected outcomes, and negative controls for
[UAD-E14-WP15-T01-ST01](../../../../../../prompts/work-items/UAD-E14-WP15-T01-ST01.md) (#1101),
enforcing the contract in `docs/architecture/contracts/e14-15-backup-strategy.md`
against `database/backup/strategy/backup_strategy.py`,
`database/backup/strategy/backup_role.sql`, and
`database/backup/strategy/backup_role_rollback.sql`.

## Files

- `manifest_valid.json` (parent T01 #1082, preserved unchanged): valid synthetic
  `production` `base_backup_with_wal` manifest covering `user_data`,
  `hardware_catalog`, and `software_catalog` with AEAD encryption metadata
  (`kms://` references only, no key material).
- `cases.json` (parent T01 #1082, preserved unchanged): 14 manifest negative
  controls as JSON-pointer mutations of `manifest_valid.json` plus the 4-record
  restore reconciliation scenario (`kept`, `removed`, `held`).
- `expected-output.json` (ST01 #1101): synthetic positive test scenarios and
  expected outputs covering:
  - **Local dummy DB dump**: SQLite stand-in dump/restore across multiple row
    counts (`5`, `2`, `0`) under `local_test` `uad_backup_test_*` targets,
    logical dump manifest building, per-table SHA-256 verification, and
    secret-free promotable receipts.
  - **Encryption metadata validation**: valid AEAD schemes (`aes-256-gcm`,
    `chacha20-poly1305`, `age-x25519`), `kms://` and `vault://` key references,
    optional `wrapped_key_ref`, and `local_test` unencrypted reason allowance.
  - **Restore reconciliation & SQL role contract**: expected reconciliation
    counts (`kept`, `removed`, `held`) and least-privilege `uad_backup_reader`
    DDL/rollback invariants without any production backup operation.
- `negative-controls.json` (ST01 #1101): synthetic negative controls covering:
  - **Local dummy dump target guard**: refusal of non-`local_test`
    environments and non-`uad_backup_test_*` database names.
  - **Checksum mismatches**: artifact single-byte flip, artifact size
    append/truncation, per-table row tampering across all three schemas, missing
    table after restore, and unexpected extra table not in the manifest.
  - **Encryption & manifest structure validation**: unencrypted `local_test`
    without `reason` or carrying key references, unencrypted `staging`, non-dict
    `encryption`, missing `kms`, invalid `wrapped_key_ref`, unexpected `kms`
    fields, malformed `ciphertext_sha256`, missing required fields, invalid
    `manifest_version`/`method`/`environment`/`LSN`/`coverage`/`artifact`.
  - **Receipts & secret scanning**: manifest-mismatch receipts, forged
    promotable receipts, empty checks, failed-check non-promotable receipts, and
    runtime-constructed secret-shaped leaks (never stored in committed JSON).

All backup IDs, tenant IDs, digests, KMS/Vault references, and records are
strictly synthetic (`"synthetic": true`, `"synthetic_only": true`,
`"contains_real_pii_or_serials": false`).
