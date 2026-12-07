# Isolated Database Restore Drill (`UAD-E17-WP19-T01`)

- **Work item:** [UAD-E17-WP19-T01 (#1296)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1296) — Restore only into an explicitly isolated target
- **Parent:** [UAD-E17-WP19 (#1275)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1275) — Recovery automation
- **Verification subtask:** [UAD-E17-WP19-T01-ST01 (#1319)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1319) — Independently verify restored data
- **Architecture & schema references:**
  - [`docs/architecture/three-collections.md`](../../docs/architecture/three-collections.md)
  - [`deploy/postgres/bootstrap.sql`](../../deploy/postgres/bootstrap.sql)
  - [`deploy/postgres/access_matrix.json`](../../deploy/postgres/access_matrix.json)
- **Drill implementation:** [`ops/backup/e17_wp19_restore_only_into_explicitly_iso.py`](e17_wp19_restore_only_into_explicitly_iso.py)
- **Synthetic drill fixtures:** [`ops/backup/e17-wp19-restore-drill-fixtures.json`](e17-wp19-restore-drill-fixtures.json)
- **Contract tests:** [`tests/contracts/test_e17_wp19_restore_only_into_explicitly_iso.py`](../../tests/contracts/test_e17_wp19_restore_only_into_explicitly_iso.py)

> [!IMPORTANT]
> All drill manifests, encryption key references, recovery-point logs, UUIDs, and verification receipts are **synthetic only** (`synthetic_only: true`, `operational_approval_granted: false`). This drill never restores into production or staging databases and never grants automatic promotion.

## 1. Explicitly Isolated Target Policy

A restore drill MUST fail closed before any target mutation (`target_mutated: false`) unless **all** target-isolation conditions hold:

1. **Isolated environment:** `target.environment == "local_test"`. Targets labeled `production`, `staging`, or any non-scratch environment are rejected (`non_scratch_target`).
2. **Explicit scratch flag and naming guard:** `target.is_scratch is True` and `target.name` matches `^uad_restore_(?:scratch|test)_[a-z0-9_]+$`.
3. **Fresh empty target:** `target.table_count() == 0` across `user_data`, `hardware_catalog`, `software_catalog`, and `public`. Any pre-existing table or row causes immediate rejection (`target_not_empty`).

## 2. Pre-Import Validation Gates

Gates run in strict sequential order. Any failure stops execution immediately, marks later gates `not_run`, and sets `promotable: false`:

| Order | Gate | Required Check | Fail-Closed Rejection |
| --- | --- | --- | --- |
| 1 | `target_isolation` | `environment == "local_test"`, `is_scratch == true`, scratch name regex, zero pre-existing tables | `non_scratch_target` / `target_not_empty` |
| 2 | `schema_and_manifest` | `manifest_version == "1.0.0"`, `schema_version == "1.0.0"`, `postgres_version_num` in `160000..169999`, `migration_release_id` present in `public.uad_migration_ledger`, three-collections contract, `passive_discovery_only: true`, `compute_opt_in_required: true` | `schema_version_mismatch` / `unsupported_postgres_version` / `unapproved_migration_release` |
| 3 | `digest_and_key` | Ciphertext byte length and `ciphertext_sha256` match manifest; authenticated decryption succeeds with expected `key_ref` and `key_version`; decrypted payload matches `plaintext_sha256` | `wrong_decryption_key` / `corrupt_artifact_digest` |
| 4 | `recovery_log_validation` | Recovery-point log has `approved: true`, non-empty `approval_ref`, `snapshot_ref` matching manifest, valid `log_sha256`, monotonic `seq` (`1..N` with zero gaps), and `replay_until_utc <= approved_recovery_cutoff` | `unapproved_recovery_log` / `snapshot_ref_mismatch` / `corrupt_recovery_log` / `recovery_log_sequence_gap` / `recovery_cutoff_exceeded` |
| 5 | `load_and_replay` | Loads base snapshot in one transaction and replays **only** approved log entries with `timestamp_utc <= approved_recovery_cutoff`; measures `measured_rto_seconds` | `load_or_replay_failed` |
| 6 | `integrity_and_parity` | Verifies per-table `sha256` digests, row/lineage counts, synthetic UUID parity, UTC timestamp parity, `raw_envelopes` -> `observations` provenance parity, and absence of deleted records past `approved_recovery_cutoff` | `table_digest_mismatch` / `lineage_parity_mismatch` / `deleted_data_reintroduced` |
| 7 | `roles_and_tenant_isolation` | Verifies role attributes and table grants against `deploy/postgres/access_matrix.json`, forced RLS on all `user_data` tables, and cross-tenant isolation probes | `role_grant_drift` / `cross_tenant_isolation_breach` |
| 8 | `rpo_rto_bounds` | Verifies `measured_rto_seconds <= max_rto_seconds` and `0 <= measured_rpo_seconds <= max_rpo_seconds` | `rto_breach` / `rpo_breach` |
| 9 | `independent_verification` | Compares `source_report` vs `restore_report` (`snapshot_ref`, `migration_release_id`, `approved_recovery_cutoff`, `lineage_counts`, `uuid_time_lineage_parity`, `cross_tenant_probe_passed`) and requires `independent_verifier != operator` | `source_restore_report_mismatch` / `self_approval_denied` |

## 3. Architectural, Provenance & Privacy Invariants

- **Three independent collections:** `user_data` (`tenants`, `devices`, `raw_envelopes`, `observations`), `hardware_catalog` (`hardware_products`), and `software_catalog` (`software_releases`) remain strictly separated.
- **Unit records stay in `user_data`:** Catalog tables never contain `serial_number`, `device_id`, `tenant_id`, or `raw_payload` columns or JSON keys.
- **Lineage and explicit unknowns:** Every restored observation preserves `source_id`, `source_record_id`, `device_id`, `envelope_id`, `observed_at`, `ingested_at`, `collector_version`, and `schema_version`. Unverified matches remain explicit (`catalog_id: null`, `match_confidence: null`, `quality_state: "unknown"`).
- **Passive discovery separation:** Passive asset discovery does not enable BOINC or Folding@home compute participation (`passive_discovery_only: true`, `compute_opt_in_required: true`).

## 4. Independent Post-Restore Verification (`UAD-E17-WP19-T01-ST01`)

Before any restored state could ever be considered for promotion, an independent verifier (`independent_verifier != operator`) validates:

1. **Tenant permissions & cross-tenant read probe:**
   - `uad_tenant_reader` scoped to `tenant_a` sees only `tenant_a` devices/observations, zero `tenant_b` rows, and is denied `SELECT` on `user_data.raw_envelopes`.
   - `uad_tenant_reader` with an unset tenant context sees zero rows across all `user_data` tables.
   - `uad_raw_envelope_reader` reads only `user_data.raw_envelopes` for its scoped tenant.
   - `uad_catalog_reader` reads `hardware_catalog.hardware_products` and `software_catalog.software_releases`, and is denied access to `user_data`.
   - `uad_ingest_writer` is denied `SELECT` on `user_data` tables.
2. **Deletion cutoff enforcement:**
   - Synthetic records deleted at or before `approved_recovery_cutoff` remain absent after replay.
   - Post-cutoff log entries (`timestamp_utc > approved_recovery_cutoff`) that attempt to reintroduce deleted synthetic records are fenced and never replayed.
3. **Source vs restore report parity:**
   - `snapshot_ref`, `migration_release_id`, `approved_recovery_cutoff`, per-table `lineage_counts`, synthetic UUID sets, UTC timestamps, and `payload_sha256` digests match the expected post-cutoff state exactly.

## 5. Offline Verification Commands

```text
python3 -B ops/backup/e17_wp19_restore_only_into_explicitly_iso.py
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e17_wp19_restore_only_into_explicitly_iso.py
python3 -B scripts/validation/validate_artifacts.py
python3 -B /tmp/uad-preflight-audit.py <worktree> <base_sha>
```
