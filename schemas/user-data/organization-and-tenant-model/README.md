# Organization and tenant model (UAD-E07-WP02-T01, #496)

Status: proposed, version 1.0.0. Sources: [three collections](../../../docs/architecture/three-collections.md), [ADR 0001](../../../docs/adrs/0001-separate-collections.md).

- [`organization_and_tenant.sql`](organization_and_tenant.sql): PostgreSQL 16 DDL and row-level security policies for `user_data`.
- [`model.json`](model.json): keys, role and service ownership per relation.
- [`tenant_model.py`](tenant_model.py): SQL checks and a reference model of the row policy and a connection pool (standard library, Python 3.12+).
- [`test_organization_and_tenant_model.py`](test_organization_and_tenant_model.py): tests, including negative controls.

## Tenant is the data boundary; organization is a relationship

- Every `user_data` row carries `tenant_id`. Every primary key starts with it, and every foreign key inside `user_data` includes it.
- An organization exists only as a `tenant_organization` row inside one tenant (`owner`, `member_organization` or `managed_service_provider`). It owns no data. The same real organization working with two tenants appears as two unrelated rows.
- `tenant_membership` links a member to one tenant, optionally through an organization. Observations reference `(tenant_id, device_id)`, never a member, so membership changes do not move observations.
- `device` and `observation` here carry only the columns the policy tests need. Their full definitions belong to the user data model (#237) and the observation envelope (#251).

## Service ownership

| Relation | Owner service (writes) | Readers |
|---|---|---|
| `tenant`, `tenant_organization`, `tenant_membership` | `tenant-admin-api` | `tenant-admin-api`, `uad-api` |
| `device` | `enrollment-service` | `uad-api`, `ingest-service` |
| `observation` | `ingest-service` | `uad-api` |

Service names are placeholders. Roles, grants and authorization are for the PostgreSQL and API owners to settle.

## Row policy and pooled sessions

Every relation has `ENABLE` and `FORCE ROW LEVEL SECURITY` and one policy:

```sql
USING      (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid)
WITH CHECK (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid)
```

- The tenant context is set per transaction only: `SELECT set_config('uad.tenant_id', '<tenant>', true)` (the same as `SET LOCAL`). It ends at commit.
- Pools run `DISCARD ALL` when a connection is returned, so a session-level `SET` cannot leak to the next request.
- No context means the setting is NULL, or `''` after a reset. `NULLIF` turns `''` into NULL, so no row matches and writes fail the check: fail closed.
- `FORCE` applies the policy to the table owner as well.

## Fixture cases

`tests/fixtures/uad/tenant-device/organization-and-tenant-model.json` states, for each case, the input, the expected output and the disposition. The fixture also states the input contract (seed rows and step ops) and the output shape (visible rows, affected row count, or `RowPolicyViolation`).

| Case | Disposition |
|---|---|
| `same-logical-and-entity-ids-two-tenants` | isolated: the same `device_id` and `logical_device_id` in two tenants; each tenant reads, updates and deletes only its own rows |
| `cross-tenant-write-rejected` | rejected: insert of another tenant's row, or moving a row to another tenant |
| `no-tenant-context-fails-closed` | fail closed: no rows, no writes |
| `transaction-local-context-ends-at-commit` | context cleared at commit |
| `pooled-session-reset` | reset on check-in: the next request on the same physical connection sees nothing |
| `membership-change-keeps-observations` | observations stay in their tenant |

## Verification

```sh
PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q schemas/user-data/organization-and-tenant-model/
python3 -B schemas/user-data/organization-and-tenant-model/tenant_model.py
```

The cases run against the reference model in `tenant_model.py`, which applies the same rule as the PostgreSQL policy. Not verified: the policies on a PostgreSQL server, `DISCARD ALL` in a real pooler, roles and grants. These tests do not show policy or legal compliance.
