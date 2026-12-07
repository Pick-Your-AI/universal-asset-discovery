# Bootstrap PostgreSQL Roles and Schemas

- **Work item:** `UAD-E17-WP08-T01` ([#1285](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1285)) · parent `UAD-E17-WP08` ([#1264](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1264)) · subtask `UAD-E17-WP08-T01-ST01` ([#1308](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1308))
- **Deliverable:** [`deploy/postgres/bootstrap.sql`](../../deploy/postgres/bootstrap.sql)
- **Access matrix contract:** [`deploy/postgres/access_matrix.json`](../../deploy/postgres/access_matrix.json)
- **Verifier & synthetic matrix tool:** [`deploy/postgres/e17_wp08_bootstrap_postgresql_roles_and_schemas.py`](../../deploy/postgres/e17_wp08_bootstrap_postgresql_roles_and_schemas.py)
- **Contract tests:** [`tests/contracts/test_e17_wp08_bootstrap_postgresql_roles_and_schemas.py`](../../tests/contracts/test_e17_wp08_bootstrap_postgresql_roles_and_schemas.py)

## 1. Pinned PostgreSQL Release

`deploy/postgres/bootstrap.sql` targets the repository's pinned PostgreSQL 16 release (`postgres:16.8-alpine`, matching `dev/compose.yaml` and `.github/workflows/validate.yml`). On execution, a fail-closed guard checks `server_version_num` in `160000..169999` and aborts if executed on an unsupported version.

## 2. Three Independent Schemas and Lineage Invariants

Bootstrap creates and enforces ownership (`uad_migrator`) on exactly three logical schemas:

| Schema | Responsibility | Boundary Invariant |
| --- | --- | --- |
| `user_data` | `tenants`, `devices`, `raw_envelopes`, `observations` | Tenant-aware `ENABLE` + `FORCE ROW LEVEL SECURITY` on `uad.tenant_id`; source lineage preserved; nullable `catalog_id` / `match_confidence`; zero cross-schema foreign keys |
| `hardware_catalog` | `hardware_products` | Product/model specifications only; no `serial_number`, `device_id`, `tenant_id`, or `raw_payload` columns or JSON keys at any depth |
| `software_catalog` | `software_releases` | Software release metadata only; no `serial_number`, `device_id`, `tenant_id`, or `raw_payload` columns or JSON keys at any depth |

Passive discovery remains strictly separated from compute workloads; no compute participation or execution role is provisioned by bootstrap.

## 3. Separated Migration, Application, and Backup Roles

All roles are `NOLOGIN`, `NOSUPERUSER`, `NOCREATEDB`, `NOCREATEROLE` group roles. Service roles cannot create schemas (`REVOKE CREATE ON DATABASE` and `REVOKE CREATE ON SCHEMA`) and cannot execute migration DDL.

| Role | Category | `BYPASSRLS` | Privileges |
| --- | --- | --- | --- |
| `uad_migrator` | Migration | Yes (backfills/DDL) | Owns the three schemas, baseline tables, and `public.uad_migration_ledger`; runs all DDL |
| `uad_backup_reader` | Backup | Yes (`pg_dump` compatibility) | Read-only `USAGE` + `SELECT` on all tables/sequences (and default `SELECT` on future `uad_migrator` tables/sequences) across the three schemas; zero writes or DDL |
| `uad_ingest_writer` | Application | No | `USAGE` on `user_data`; `INSERT` only on `devices`, `raw_envelopes`, `observations` (no `SELECT`, no catalogs, no DDL) |
| `uad_tenant_reader` | Application | No | `USAGE` on all three schemas; `SELECT` on `user_data.devices`, `user_data.observations`, `hardware_catalog.hardware_products`, `software_catalog.software_releases`; denied `user_data.raw_envelopes` |
| `uad_raw_envelope_reader` | Application | No | `USAGE` on `user_data`; `SELECT` on `user_data.raw_envelopes` (tenant-scoped via RLS) |
| `uad_hw_catalog_writer` | Application | No | `USAGE` on `hardware_catalog`; `SELECT, INSERT, UPDATE` on `hardware_catalog.hardware_products`; denied `user_data` |
| `uad_sw_catalog_writer` | Application | No | `USAGE` on `software_catalog`; `SELECT, INSERT, UPDATE` on `software_catalog.software_releases`; denied `user_data` |
| `uad_catalog_reader` | Application | No | `USAGE` on both catalogs; `SELECT` on `hardware_products` and `software_releases`; denied `user_data` |
| `uad_app_reader` | Application | No | Compatibility runtime reader (`USAGE` only on the three schemas, never `CREATE`) |

## 4. Idempotent Reruns and Verification

`bootstrap.sql` uses `IF NOT EXISTS` schemas/tables/ledgers, idempotent role and `pg_policies` blocks, explicit `REVOKE` reconciliation before `GRANT`, and idempotent `ALTER DEFAULT PRIVILEGES FOR ROLE uad_migrator`.

```sh
python3 -B deploy/postgres/e17_wp08_bootstrap_postgresql_roles_and_schemas.py --check-sql-only
python3 -B deploy/postgres/e17_wp08_bootstrap_postgresql_roles_and_schemas.py --check-sql-only --json
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e17_wp08_bootstrap_postgresql_roles_and_schemas.py
```

When a disposable PostgreSQL 16 instance is available (`UAD_TEST_PG_CONTAINER` or `UAD_TEST_PG_DSN`), omitting `--check-sql-only` runs `bootstrap.sql` twice, inspects `pg_catalog`, and executes allowed/denied statements with synthetic fixture identities without printing connection data.

## 5. ST01 Role Isolation Verification Evidence (#1308)

- **Subtask:** `UAD-E17-WP08-T01-ST01` ([#1308](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1308))
- **Synthetic fixture matrix:** [`tests/fixtures/release/e17-wp08-st01/role-isolation-cases.json`](../../tests/fixtures/release/e17-wp08-st01/role-isolation-cases.json)
- **ST01 contract tests:** [`tests/contracts/test_e17_wp08_st01_isolation_of_bootstrap_roles.py`](../../tests/contracts/test_e17_wp08_st01_isolation_of_bootstrap_roles.py)

The ST01 offline suite compares parsed `pg_catalog` facts (`pg_namespace` schema ownership, `pg_roles` attributes, `pg_default_acl` default grants, `rls_enforced_tables`) and the 252-cell synthetic role matrix against expected grants, confirms `uad_ingest_writer` cannot execute migration DDL or read unrelated tenant rows under tenant-aware RLS, verifies cross-schema read boundaries across all 9 roles, and checks connection-data redaction without printing actual DSNs or credentials:

```sh
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e17_wp08_st01_isolation_of_bootstrap_roles.py tests/contracts/test_e17_wp08_bootstrap_postgresql_roles_and_schemas.py
```
