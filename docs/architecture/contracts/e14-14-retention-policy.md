# E14-14 retention policy contract

- Work item: `UAD-E14-WP14-T01` ([#1081](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1081)), parent `UAD-E14-WP14` ([#1065](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1065))
- Contract version: `1.0.0`
- Implementation: [`database/retention/`](../../../database/retention/). The work item names `db/retention/policy/`; this repository keeps all PostgreSQL work under `database/` ([database/README.md](../../../database/README.md)), so the deliverable lives in `database/retention/` and `database/retention/policy/`. The work item names `tests/contracts/uad/e14/retention/policy/`; the offline contract checks for the SQL decision function live there.
- Related: [ADR 0001](../../adrs/0001-separate-collections.md), [ADR 0003](../../adrs/0003-open-decisions.md), [data lifecycle](../../privacy/data-lifecycle.md), [backup and recovery](../../operations/backup-and-recovery.md)

## 1. Scope

This contract covers expiry of tenant-owned material in `user_data` and of platform backup artifacts. It separates raw retention, projected history, consent and legal hold.

`hardware_catalog` and `software_catalog` hold no unit, device, tenant or raw payload data (ADR 0001). Tenant retention never expires catalog records.

Retention is a control-plane storage action. It never schedules collectors or compute work.

## 2. Retention classes

Each managed item belongs to exactly one class. Each tenant policy sets an explicit TTL for every class.

| Class | Covers | When it expires | Tombstone |
|---|---|---|---|
| `raw_data` | raw observation envelopes (`user_data.raw_envelopes`) | TTL, or consent revocation plus grace | yes |
| `projected_history` | normalized observations and derived history (`user_data.observations`) | TTL, or consent revocation plus grace | yes |
| `audit_logs` | audit events | TTL only | no: aggregate counts stay |
| `platform_backups` | backup artifacts in the backup catalog | TTL only; restores are reconciled (section 5) | yes |

There are no default durations. ADR 0003 assigns numeric retention targets only after user and operational evidence. A tenant policy that does not set all four TTLs is invalid.

## 3. Decision order

For a record at time `at`, the engine applies these rules in order and stops at the first match:

1. **Legal hold.** An active hold of the record's tenant covers it (scope `tenant`, `device` by `device_id`, or `record` by `record_id`): `held`. The hold wins over TTL and consent. A hold is active from `placed_at` until `released_at`.
2. **Consent.** For `raw_data` and `projected_history` only: the device consent or the tenant-wide consent was revoked and `revoked_at + consent_grace <= at`: `expired_consent`.
3. **TTL.** `created_at + ttl[class] <= at`: `expired_ttl`.
4. Otherwise: `retained`.

The engine fails closed. A record whose tenant has no policy stops the whole sweep or restore with `PolicyError`, and nothing is expired. Naive datetimes are rejected.

A hold protects only what it covers. Records of the same tenant outside the hold, and records of other tenants, still expire.

## 4. Sweep, dry run and audit counts

`RetentionEngine.sweep(dry_run)` decides every record at `clock.now()`:

- **Dry run (the default).** Returns the decisions, the counts and the tombstones that a commit would write. It changes no state.
- **Commit.** Gives the same decisions for the same clock and state. It removes expired records, appends the tombstones, and appends the run counts.

Counts are keyed by `(tenant_id, record_class, action)`. They are the audit evidence that remains after expiry. They hold no record content. In SQL they are `user_data.retention_audit_counts`.

Time comes from an injected clock. `VirtualClock` makes dry runs and rehearsals deterministic, and it cannot move backwards.

## 5. Lineage tombstones and restore

Expiry of a `raw_data`, `projected_history` or `platform_backups` item writes a tombstone with these fields: `tombstone_id`, `tenant_id`, `record_class`, `record_id`, `device_id`, `source_id`, `source_record_id`, `payload_sha256`, `reason` (`expired_ttl` or `expired_consent`) and `effective_at`. A tombstone has no payload or normalized value. `tombstone_id` is a UUIDv5 of the tenant and record, so the same record always maps to the same tombstone.

`reconcile_restore(backup_id, snapshot)` runs before a restored dataset is promoted. For each restored record:

- **`removed`**: there is a tombstone with `effective_at <= now`, or the current policy expires the record. This second test catches records that expired between the backup and the restore before any sweep ran. Removed records are never promoted.
- **`held`**: the record meets the `removed` test, but an active legal hold covers it now. It is kept for the hold.
- **`kept`**: all other records.

## 6. SQL schema

[`database/retention/retention_schema.sql`](../../../database/retention/retention_schema.sql) and its rollback create these tables in `user_data`:

- `retention_policies`: one row per tenant and class
- `consents`
- `legal_holds`: a CHECK that the target matches the scope
- `retention_tombstones`
- `retention_audit_counts`

All five tables have forced row-level security on the session setting `uad.tenant_id`, and none has a payload column. The role `uad_retention_worker` reads policies, consents and holds, and only inserts tombstones and counts.

These tables are now in the migration sequence, in `database/migrations/consolidated/0005_expand_raw_and_retention.sql`.

### 6.1 SQL decision function

[`database/retention/policy/retention_decision.sql`](../../../database/retention/policy/retention_decision.sql) and its rollback create `user_data.retention_decide(tenant_id, record_class, record_id, device_id, created_at, at)`. It returns the section 3 action for one record at one time, from the rows in `retention_policies`, `consents` and `legal_holds`:

- It is `STABLE` and `SECURITY INVOKER`, with a fixed `search_path`. It only reads those three tables. It never reads or changes a payload.
- Forced RLS applies. If the caller cannot see a TTL for all four classes of the tenant (no policy, an incomplete policy, or another tenant in `uad.tenant_id`), it raises an error and gives no decision.
- For consent, the latest row by `granted_at` for the device, then for the tenant (`device_id IS NULL`), is the current consent. The `purpose` column does not change the decision. [gap] Which consent purposes control retention is not decided.
- Durations compare in seconds, so the result does not depend on the session time zone and matches the engine.
- Only `uad_retention_worker` can execute it.

The snippet is not numbered yet. It applies after `0012`. It does not delete rows: a worker that deletes expired rows and writes tombstones and counts in one transaction is follow-up work.

## 7. Acceptance traceability

| Requirement | Section | Test in `database/retention/test_retention_policy.py` |
|---|---|---|
| Expire eligible material per tenant policy | 2, 3 | `test_tenant_policies_expire_independently`, `test_each_class_expires_on_its_own_ttl_boundary` |
| Fail closed without a complete policy | 2, 3 | `test_missing_or_incomplete_policy_fails_closed`, `test_restore_fails_closed_for_tenant_without_policy` |
| Legal hold precedence without retaining excluded data | 3 | `test_legal_hold_wins_over_ttl_and_consent_and_covers_only_its_scope`, `test_hold_of_another_tenant_does_not_protect` |
| Consent separated from TTL | 3 | `test_consent_revocation_expires_raw_and_projected_only_after_grace` |
| Preserve audit counts | 4 | `test_lineage_tombstone_keeps_provenance_without_payload` |
| Virtual-clock dry run | 4 | `test_virtual_clock_dry_run_changes_nothing_and_matches_commit` |
| Lineage tombstone | 5 | `test_lineage_tombstone_keeps_provenance_without_payload` |
| Restore-time tombstones with hold precedence | 5 | `test_restore_removes_tombstoned_and_newly_expired_records_unless_held` |
| SQL matches the engine; forced RLS; no payload columns | 6 | `test_sql_tables_force_rls_and_have_no_payload_columns`, `test_sql_enumerations_match_engine`, `test_sql_applies_rolls_back_and_reapplies_on_postgres` (live, needs `UAD_TEST_PG_CONTAINER`) |
| SQL decision equals the engine for every record at every virtual-clock step (legal hold, consent grace, tenant expiry, TTL boundaries); fails closed under RLS; execute only for the worker | 6.1 | `test_retention_decide_matches_engine_on_postgres_16` in `database/retention/policy/test_retention_decision_sql.py` (live, needs `UAD_TEST_PG_DSN` or `UAD_TEST_PG_CONTAINER`); offline checks in `tests/contracts/uad/e14/retention/policy/test_e14_wp14_retention_decision_contract.py` |

## 8. Open items

- Retention durations per tenant are not decided (ADR 0003).
- Who places and releases legal holds, and how that is authorized, is not decided.
- Subject deletion requests and deletion receipts belong to the lifecycle issues that own them.
- Deleting expired rows in PostgreSQL is not done here. `retention_decide` gives the decision; the delete, tombstone and count writes still need one transactional worker.
- Removing data from inside backup artifacts is out of scope. Backups expire by TTL, and restores are reconciled before promotion.
