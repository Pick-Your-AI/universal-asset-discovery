# Retention management (#523 / UAD-E07-WP18-T01)

Status: proposed contract, version 1.0.0. Standard library only, Python 3.12+. A management layer over the retention engine (`database/retention/retention_policy.py`, #1081), whose precedence it keeps: active legal hold, then consent revocation, then `created_at + TTL <= now`. Related: verified deletion (#522) and device observations (#514).

- [`retention_management.py`](retention_management.py): policies, dry runs, authorized execution, scheduler.
- [`test_retention_management.py`](test_retention_management.py): tests, including negative controls.

## Policies

- Versioned per tenant with `effective_from`; a dry run at time t uses the version in force at t.
- A version must give a whole number of days for every retention class (`raw_data`, `projected_history`, `audit_logs`, `platform_backups`), each inside the configured `platform_bounds` for that class. Unknown or missing classes and out-of-bounds or negative values are refused (`invalid_policy`). No retention numbers are built in.
- A tenant without a policy in force cannot be planned (`no_policy`).

## Dry run (no deletion)

`dry_run(tenant, planner, plan_id, at)` (owner or admin) runs the engine on a copy of the tenant's records only and returns a plan:

- per record: `action` (`retained`, `held`, `expired_ttl`, `expired_consent`), the exact `expires_at` in UTC, and the `hold_id` when held;
- `would_tombstone`: the records a run would tombstone (held records never are);
- `backups`: reported separately from the backup catalog, each with its own expiry (`platform_backups` TTL) and state;
- `policy_version` and a `record_digest` of the tenant's records.

Timestamps must carry an offset and are compared in UTC, so the expiry boundary is exact whatever offset the record or the clock uses.

## Execution (separately authorized)

`execute(tenant, plan_id, approver, at)` needs: a plan from a dry run; an approver who is an **owner** and **not the planner**; the same policy version and record digest as at planning time (`stale_plan` otherwise). It runs the engine for that tenant only, removes the expired records and emits the tombstones (the #1081 format). Running it again emits nothing new.

## Scheduler

`scheduled(at)` creates dry-run plans for every tenant with a policy in force. It never executes.

## Cross-tenant

Another tenant's plan gives `not_found`; a planner or approver outside the tenant is `forbidden`; a plan only ever contains its own tenant's records.

## Verification

```sh
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q services/api/user-data/retention-management/
python3 -B services/api/user-data/retention-management/retention_management.py
```

Synthetic and in memory. No database. Fixture TTLs and bounds are test configuration, not proposed production values. Fixture tests verify contract mechanics only and claim no policy or legal compliance.
