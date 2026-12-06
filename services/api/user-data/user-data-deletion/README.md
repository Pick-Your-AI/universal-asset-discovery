# Verified user_data deletion (#522 / UAD-E07-WP17-T01)

Status: proposed contract, version 1.0.0. Standard library only, Python 3.12+. Depends on scoped user_data access (#519). Uses the retention engine (`database/retention/retention_policy.py`, #1081) for legal holds, the tombstone format and restore reconciliation, and follows user-device association (#512) for shared devices.

- [`user_data_deletion.py`](user_data_deletion.py): deletion service.
- [`test_user_data_deletion.py`](test_user_data_deletion.py): tests, including negative controls.

## States

`requested` → `verified` → `completed` or `completed_with_holds`. A retry of an executed request returns the same report and writes nothing new.

## Rules (all fail closed)

| Rule | Detail |
|---|---|
| Scope | `principal`, `device` or `tenant`, always inside the caller's tenant |
| Who may request | a tenant admin; or a principal for its own data |
| Verification | a different tenant admin; or, for a principal's own request, that principal with re-authentication evidence |
| Cross-tenant | another tenant's target, request or record gives the same `not_found` as a missing one |
| What is deleted | in-scope `user_data` records, from active views, each with a tombstone; their derived views (projections, search entries); exports that contain them are invalidated |
| What is never deleted | records under an active legal hold (reported with the hold id); `audit_logs` records (immutable; reported); other principals' records on a shared device (reported); any catalog entity |
| Tombstones | the #1081 format: payload-free, `tombstone_id` = UUIDv5 of tenant and record, reason `deleted_on_request` |
| Replay safety | a late delivery of a deleted record (same record id, or the same source record under a new id) is refused; restoring a backup removes deleted records again through `reconcile_restore` |
| Backups | every backup still holding deleted data is reported with its expiry (`backups_pending`); deletion never claims backups are already cleared |

## Report

`request_id`, `state`, `deleted`, `tombstones`, `held` (`record_id`, `hold_id`), `audit_retained`, `shared_device_retained`, `derived_removed`, `exports_invalidated`, `backups_pending` (`backup_id`, `expires_at`).

## Verification

```sh
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q services/api/user-data/user-data-deletion/
python3 -B services/api/user-data/user-data-deletion/user_data_deletion.py
```

Synthetic and in memory. No database. Fixture tests verify contract mechanics only and claim no policy or legal compliance.
