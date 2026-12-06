# E02 planning: user data model (#237, UAD-E02-WP03-T01)

Dependency: [UAD-E02-WP02-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/235) (three-collection contract). Deliverable: [`schemas/user-data/user-data-collection-model/`](../../../schemas/user-data/user-data-collection-model/README.md).

## Scope

Tenants, device UUIDs, tenant members, device associations, software installation observations and consent history, with tenant-scoped keys, in the `user_data` schema.

Out of scope: hardware observations and the full observation envelope (#251), canonical device identity (#243), roles, grants and row-level security, retention and erasure.

## Acceptance criteria and evidence

| Criterion | Evidence |
|---|---|
| PK/FK constraints, collection purpose and visibility for each relation | `README.md` relation table; `model.json`; `test_model_and_sql_agree` compares `model.json` with the keys SQLite reads from `user_data.sql` |
| The contract passes the named fixture cases | `tests/fixtures/planning/e02/user-data.json`: 4 accepted cases, 7 rejected cases; `test_all_fixture_cases_behave_as_declared` |
| Testing requirement: reject a cross-tenant association and destructive consent rewrite in synthetic SQL | `test_cross_tenant_association_and_destructive_consent_rewrite_rejected` (device and member variants; `UPDATE` and `DELETE`) |

## Decisions for review

1. Composite keys `(tenant_id, …)` instead of global surrogate keys, so cross-tenant links fail in the database itself.
2. `device_id` unique across tenants: a device moves between tenants by a lifecycle action, not by sharing a row.
3. Consent append-only, enforced by triggers. Erasure needs a separate authorized path in the retention work.

## Follow-up

- Run `user_data.sql` on PostgreSQL 16 in CI (the trigger and DDL are not executed here).
- Hardware observations once the observation envelope (#251) is accepted.
