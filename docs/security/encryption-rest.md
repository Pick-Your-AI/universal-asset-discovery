# At-Rest Encryption and Keys by Data Class (`UAD-E16-WP09-T01`)

- **Issue:** [#1211](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1211) (`UAD-E16-WP09-T01`)
- **Parent:** [#1195](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1195) (`UAD-E16-WP09`)
- **Subtasks:** [#1231](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1231) (`UAD-E16-WP09-T01-ST01` — map encrypted stores and key custody), [#1232](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1232) (`UAD-E16-WP09-T01-ST02` — verify rotation and recovery design)
- **Fixture:** `tests/fixtures/security/encryption-rest.json` (synthetic only, zero secrets or key material)
- **Test suite:** `docs/security/test_e16_wp09_at_rest_encryption_and_keys_by_data_class.py`
- **Grounding:** [Three independent collections](../architecture/three-collections.md), [Security architecture](architecture.md), [Threat model](threat-model.md), [Tenant isolation](tenant-isolation.md), [E14-15 backup strategy](../architecture/contracts/e14-15-backup-strategy.md), [Local observation buffering](../planning/e03/buffer.md), [Offline operation](../planning/e03/offline.md)

## 1. Principles and Collection Separation

1. **Collection isolation holds at rest.** PostgreSQL separates `user_data`, `hardware_catalog`, and `software_catalog`. Unit-specific records (`device_id`, physical serial numbers when lawfully permitted, observations, enrollments, consent, audit history) remain inside `user_data`. Neither `hardware_catalog` nor `software_catalog` ever stores unit-specific or tenant-scoped identifiers.
2. **Source lineage and passive-first boundaries stay intact.** Local durable collector queues buffer only `user_data` observations and preserve source payload lineage (`source_id`, `source_record_id`, `observed_at`, `collector_version`, `schema_version`, `raw_value`) under encrypted storage until verified upstream ingestion. Passive discovery remains strictly isolated from compute participation (separate explicit opt-in required).
3. **Every durable sensitive copy is controlled or explicitly dispositioned.** Every durable sensitive copy has either an active encryption control (`encrypted_controlled`) or an explicit `unsupported` / `not_admitted` disposition. Unverified or missing encryption claims remain explicit (`unverified` / `unknown` — never inferred as encrypted) and **block rollout**.
4. **Missing backup or local queue claims block rollout.** A storage inventory missing an encryption claim on any backup store (`backup_storage`) or any local durable collector queue (`local_durable_queue`) fails the rollout gate (`rollout_blocked`), even if primary database encryption is configured.
5. **Status reports emit custody references, never key material.** Every store reports encryption state, cipher suite, custody owner, `key_ref`, `key_version`, and evidence reference without exposing key material, raw data encryption keys, PEM blocks, or passphrases.
6. **Fail closed with zero plaintext fallback.** Missing key custody metadata, missing or revoked recovery keys during restore, or unreadable/tampered ciphertext fail closed and **never fall back to plaintext**.

## 2. Encrypted Stores and Key Custody Matrix (`UAD-E16-WP09-T01-ST01`)

The table below defines every durable store, its data class, encryption disposition, key owner, nonproduction reference metadata, failure behavior, and verification evidence.

<!-- BEGIN store-matrix -->
| Store ID | Data Class | Store Kind | Collection | Disposition | Key Owner | Key Reference | Failure Behavior | Evidence |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `pg_user_data` | `user_data_restricted` | `database` | `user_data` | `encrypted_controlled` | `platform_kms_operator` | `kms://synthetic-example/uad-user-data-primary` | `fail_closed_refuse_mount_and_queries` | `kms_attestation_and_pg_tablespace_metadata` |
| `pg_hardware_catalog` | `catalog_public_curated` | `database` | `hardware_catalog` | `encrypted_controlled` | `platform_kms_operator` | `kms://synthetic-example/uad-catalog-shared` | `fail_closed_refuse_catalog_writes_and_unverified_reads` | `kms_attestation_and_pg_tablespace_metadata` |
| `pg_software_catalog` | `catalog_public_curated` | `database` | `software_catalog` | `encrypted_controlled` | `platform_kms_operator` | `kms://synthetic-example/uad-catalog-shared` | `fail_closed_refuse_catalog_writes_and_unverified_reads` | `kms_attestation_and_pg_tablespace_metadata` |
| `backup_object_storage` | `platform_backup_snapshot` | `backup_storage` | `all_collections_platform_artifact` | `encrypted_controlled` | `backup_kms_custodian` | `kms://synthetic-example/uad-backup-archive` | `fail_closed_block_backup_and_restore` | `signed_backup_manifest_ciphertext_sha256_and_kms_audit` |
| `backup_wal_archive` | `platform_backup_wal` | `backup_storage` | `all_collections_platform_artifact` | `encrypted_controlled` | `backup_kms_custodian` | `kms://synthetic-example/uad-backup-wal` | `fail_closed_halt_wal_archiving_and_pitr` | `wal_segment_aead_header_and_kms_audit` |
| `collector_queue_macos` | `collector_local_queue` | `local_durable_queue` | `user_data` | `encrypted_controlled` | `endpoint_os_keychain_custodian` | `keychain://synthetic-example/uad-collector-queue-macos` | `fail_closed_stop_buffering_preserve_prior_records` | `filevault_posture_and_keychain_seal_status` |
| `collector_queue_linux` | `collector_local_queue` | `local_durable_queue` | `user_data` | `encrypted_controlled` | `endpoint_tpm_or_keyring_custodian` | `tpm2://synthetic-example/uad-collector-queue-linux` | `fail_closed_stop_buffering_no_plaintext_spool` | `luks2_or_tpm2_seal_attestation` |
| `collector_queue_windows` | `collector_local_queue` | `local_durable_queue` | `user_data` | `encrypted_controlled` | `endpoint_dpapi_tpm_custodian` | `dpapi://synthetic-example/uad-collector-queue-windows` | `fail_closed_stop_buffering_no_plaintext_spool` | `bitlocker_and_dpapi_seal_status` |
| `collector_queue_unmanaged_host` | `collector_local_queue` | `local_durable_queue` | `user_data` | `unsupported` | `none_untrusted_host` | `none` | `not_admitted_fail_closed_refuse_durable_spool` | `explicit_unsupported_disposition_record` |
| `export_staging_encrypted` | `user_data_export_staging` | `object_staging` | `user_data` | `encrypted_controlled` | `platform_kms_operator` | `kms://synthetic-example/uad-export-staging` | `fail_closed_block_export_download` | `kms_wrapped_object_metadata_and_ttl_policy` |
| `scratch_unencrypted_spool` | `user_data_restricted` | `local_durable_queue` | `user_data` | `not_admitted` | `none_disallowed` | `none` | `not_admitted_fail_closed_block_rollout` | `explicit_not_admitted_disposition_record` |
<!-- END store-matrix -->

## 3. Platform Responsibility Split (Where Platform Facilities Differ)

| Facility / Environment | Platform Encryption Responsibility | Application / UAD Encryption Responsibility | When Facilities Differ or Are Absent |
| --- | --- | --- | --- |
| `server_managed_pg` (PostgreSQL `user_data`, `hardware_catalog`, `software_catalog`) | Block/tablespace encryption backed by platform KMS (`aes-256-gcm` / XTS volume encryption) and IAM-scoped KMS access | Enforce per-collection schema isolation, RLS tenant boundaries, optional tenant CMEK wrapping for `user_data`, and custody verification before mount | If KMS custody cannot be verified at startup, refuse queries and writes fail-closed (`custody_unverified`) |
| `backup_storage` (snapshots + WAL archive, aligned with [E14-15](../architecture/contracts/e14-15-backup-strategy.md)) | Object storage SSE-KMS and WORM/object-lock retention | AEAD envelope (`aes-256-gcm` / `chacha20-poly1305` / `age-x25519`), signed manifest with `ciphertext_sha256`, `kms.key_ref`, `kms.key_version`, and restore-time tombstone reconciliation | Only `local_test` may run unencrypted with an explicit `reason` and zero key references; `staging`/`production` without backup encryption claim blocks rollout |
| `macos` endpoint (`local_durable_queue`) | FileVault APFS volume encryption + macOS Keychain / Secure Enclave key sealing | Encrypt buffered `user_data` side-store payloads (`packages/uad_buffer/`) with AEAD sealed under the Keychain wrapping key (`keychain://...`) | If Keychain sealing fails or FileVault posture is disabled/unavailable under policy, mark `unsupported` or `not_admitted` and refuse durable spooling |
| `linux` endpoint (`local_durable_queue`) | LUKS2 full-disk encryption + TPM2 / kernel keyring sealing | Encrypt buffered `user_data` side-store payloads with AEAD sealed under TPM2 or user-keyring handle (`tpm2://...`) | On hosts lacking both TPM2/keyring sealing and verified LUKS2 storage, mark `unsupported` and refuse durable local queueing fail-closed |
| `windows` endpoint (`local_durable_queue`) | BitLocker volume encryption + DPAPI/CNG (TPM-backed) key protection | Encrypt buffered `user_data` side-store payloads with AEAD sealed under DPAPI/CNG wrapping key (`dpapi://...`) | If DPAPI/TPM sealing or BitLocker posture is unavailable, mark `unsupported` and refuse durable local queueing fail-closed |
| `unmanaged_no_hw_keystore` (ephemeral container or locked-down host without OS keystore) | None guaranteed by host | Do not fall back to obfuscated or plaintext local queues; emit explicit `unsupported` disposition and refuse admission | Only memory-bounded transient delivery (no durable sensitive copy on disk) or fail-closed refusal (`not_admitted_fail_closed_refuse_durable_spool`) |

## 4. Non-Leaking State Reporting and Rollout Gate (`UAD-E16-WP09-T01-ST01`)

1. **Non-leaking provider reports.** Storage providers expose a deterministic status summary per store containing `store_id`, `data_class`, `store_kind`, `encrypted`, `disposition`, `key_owner`, `key_ref`, `key_version`, `custody_verified`, and `evidence`. Raw key bytes, wrapped key blobs, PEM blocks, and secret-shaped field names are forbidden in provider output and rejected by the secret scanner.
2. **Rollout inventory gate.** Before promoting any environment to staging or production, the inventory evaluator reviews every declared store:
   - Any `backup_storage` store missing an encryption claim (`encrypted` absent/`null` or `custody_verified` false) blocks rollout (`missing_backup_encryption_claim`).
   - Any `local_durable_queue` store missing an encryption claim (and not explicitly marked `unsupported` or `not_admitted` with `admitted_for_rollout: false`) blocks rollout (`missing_local_queue_encryption_claim`).
   - Any durable sensitive copy with `encrypted: false` lacking an explicit `unsupported` or `not_admitted` disposition blocks rollout (`unprotected_sensitive_store`).
   - Any store marked `unsupported` or `not_admitted` that is still marked `admitted_for_rollout: true` blocks rollout (`unsupported_store_admitted`).
   - Any `encrypted_controlled` store missing `key_owner`, `key_ref`, `key_version`, or `evidence` blocks rollout (`missing_key_custody_metadata`).
   - Any catalog store (`hardware_catalog`, `software_catalog`) declaring unit-specific fields (`device_id`, `unit_serial`, `tenant_id`, `raw_value`) blocks rollout (`catalog_boundary_violation`).

## 5. Key Rotation, Two-Key Restore, and Fail-Closed Recovery (`UAD-E16-WP09-T01-ST02`)

1. **Authorized two-key state during rotation.** Rotating an active key (`v2026-05-01` -> `v2026-06-01`) transitions the previous version to `decrypt_only_authorized` while the new version becomes `active`. New backups and queue entries use `v2026-06-01`; historical backups encrypted under `v2026-05-01` remain recoverable throughout their `platform_backups` retention window and continue to pass restore-time tombstone reconciliation (`E14-15`).
2. **Missing or revoked key material fails closed.** If a snapshot references a `key_version` that is missing from the key custody ring (`restore_failed_missing_key`) or marked `revoked_unavailable` (`restore_failed_key_revoked`), recovery halts immediately and emits zero plaintext bytes.
3. **Unreadable or tampered ciphertext fails closed.** Corrupted ciphertext, truncated authentication tags, or key-version/AAD mismatches fail AEAD verification (`restore_failed_unreadable_ciphertext`) without emitting partial records.
4. **No plaintext fallback.** Recovery refuses any `allow_plaintext_fallback` override or unencrypted production/staging snapshot (`plaintext_fallback_forbidden`).

## 6. Doc-Sync Guarantee

The store matrix in §2 is normative. `docs/security/test_e16_wp09_at_rest_encryption_and_keys_by_data_class.py` parses `<!-- BEGIN store-matrix -->` through `<!-- END store-matrix -->` and asserts exact alignment with `tests/fixtures/security/encryption-rest.json` (`stores`).

## 7. Verification

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q docs/security/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 -B /tmp/uad-preflight-audit.py <worktree> main
```
