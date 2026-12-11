# E14-14 Synthetic Retention Policy Fixtures (`UAD-E14-WP14-T01-ST01`)

Synthetic-only offline test fixtures, expected outcomes, and negative controls for
[UAD-E14-WP14-T01-ST01](../../../../../../prompts/work-items/UAD-E14-WP14-T01-ST01.md) (#1099),
enforcing the contract in `docs/architecture/contracts/e14-14-retention-policy.md`
against `database/retention/retention_policy.py`,
`database/retention/retention_schema.sql`, and
`database/retention/retention_schema_rollback.sql`.

## Files

- `cases.json`: Synthetic policies, records, consents, legal holds, virtual-clock
  sweeps, restore snapshots, and expected-outcome assertions covering:
  - **Virtual-clock dry run & commit parity**: multi-step `VirtualClock` dry-run
    rehearsal returning deterministic decisions, `(tenant_id, record_class, action)`
    audit counts, and UUIDv5 tombstones with zero state mutation until `dry_run=False`.
  - **Per-class TTL exact boundaries**: `created_at + ttl - 1s` (`retained`) vs
    `created_at + ttl` (`expired_ttl`) across `raw_data`, `projected_history`,
    `audit_logs`, and `platform_backups`, plus zero-day TTL boundary.
  - **Synthetic legal hold precedence & scope**: active `record`, `device`, and
    `tenant` holds overriding both TTL expiry and consent revocation while leaving
    unscoped tenant/device/record items and other tenants unprotected; lifecycle
    activation at `placed_at` and expiry after `release_hold()`.
  - **Tenant expiry & consent separation**: independent tenant policies,
    device-scoped vs tenant-wide consent revocation with `consent_grace` boundary,
    `audit_logs` / `platform_backups` immunity to consent revocation, and
    aggregate count preservation for `audit_logs` with no per-record tombstone.
  - **Lineage tombstones & restore reconciliation**: deterministic UUIDv5
    `tombstone_id`, provenance preservation without `payload` / `raw_value` /
    `normalized_value`, and `reconcile_restore()` classification into `kept`,
    `removed`, and `held`.
- `negative-controls.json`: Synthetic negative controls covering:
  - **Engine validation (`engine_validation`)**: missing-policy fail-closed
    behavior on `sweep()` and `reconcile_restore()`, incomplete `TenantPolicy`,
    empty `tenant_id`, negative/non-timedelta TTL, negative `consent_grace`, naive
    datetimes, backwards `VirtualClock.advance()`, invalid `LegalHold` scopes and
    targets, duplicate `record_id`, cross-tenant hold isolation, catalog schema
    exclusion (`hardware_catalog`, `software_catalog`), and future-effective
    tombstone handling.
  - **SQL constraint checks (`sql_constraint_check`) & DDL mutations (`ddl_mutation`)**:
    schema CHECK/UNIQUE/RLS/role constraints and forward/rollback DDL mutations.
  - **Module mutations (`module_mutation`)**: mutated `retention_policy.py`
    invariants caught by the contract checks.

All tenants, devices, sources, records, digests, holds, and backup IDs are
strictly synthetic (`"synthetic": true`, `"synthetic_only": true`,
`"contains_real_pii_or_serials": false`).
