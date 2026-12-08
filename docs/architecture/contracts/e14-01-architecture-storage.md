# E14-01 storage ownership and access roles contract

- Work item: `UAD-E14-WP01-T01` ([#1014](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1014))
- Contract version: `1.0.0` (the `version` in `access_matrix.json`)
- Implementation: [`database/architecture/storage/`](../../../database/architecture/storage/)
- Related: [three collections](../three-collections.md), [ADR 0001](../../adrs/0001-separate-collections.md), [security](../security.md)

## Path mapping

The work item names `db/architecture/storage/`. This repository has no top-level `db/` directory: PostgreSQL work lives under `database/` ([database/README.md](../../../database/README.md)), and the pre-flight audit rejects new `db/` paths. So:

| Work item path | Repository path |
|---|---|
| `db/architecture/storage/` | `database/architecture/storage/` |

## 1. Scope

This contract covers:

- the ownership of exactly three logical PostgreSQL schemas;
- the least-privilege group roles that may use them;
- tenant row-level security;
- the boundaries between user data and the two catalogs.

Retention, raw envelope encryption and the migration release process have their own contracts and issues.

| File | Purpose |
|---|---|
| `storage.sql` | schemas, roles, tables, RLS, catalog CHECKs, grants (PostgreSQL 16; superuser, one transaction) |
| `storage_rollback.sql` | drops the three schemas and the seven roles |
| `access_matrix.json` | the allowed operations: schema USAGE and table grants per role; everything not listed is denied |
| `verify_storage.py` | static checks, and the live checks including the full matrix sweep (Python 3.12+ standard library) |
| `test_storage.py` | pytest; the live test is skipped unless `UAD_TEST_PG_CONTAINER` or `UAD_TEST_PG_DSN` is set |

## 2. Exactly three schemas

| Schema | Holds | Never holds |
|---|---|---|
| `user_data` | tenants, devices, raw envelopes, normalized observations: everything unit-specific | catalog definitions |
| `hardware_catalog` | hardware products and their specs | serial numbers, device IDs, tenant IDs, raw payloads |
| `software_catalog` | software releases and their metadata | installations, device IDs, tenant IDs, raw payloads |

`storage.sql` creates these three schemas and no other. The static check fails on any other `CREATE SCHEMA`.

## 3. Roles

All roles are `NOLOGIN` groups. Services log in as their own login roles, which are granted one of these groups.

| Role | Purpose |
|---|---|
| `uad_migrator` | **migration owner**: owns the three schemas and every object in them, and runs all DDL; `BYPASSRLS` so that backfills see all tenants; the only role with `BYPASSRLS` |
| `uad_ingest_writer` | **ingest**: inserts devices, raw envelopes and observations for the session tenant; cannot read them back; no catalog access |
| `uad_tenant_reader` | **tenant access**: reads devices and observations of the session tenant and both catalogs; no raw envelopes |
| `uad_raw_envelope_reader` | **raw observation isolation**: the only runtime role that can read `user_data.raw_envelopes`; still tenant-scoped by RLS, and it may only read `user_data.tenant_members` / `user_data.device_associations` to resolve the exporting subject's devices (no association, no export) |
| `uad_hw_catalog_writer` | **catalog writer**: hardware products only |
| `uad_sw_catalog_writer` | **catalog writer**: software releases only |
| `uad_catalog_reader` | reads both catalogs; no `user_data` |

`PUBLIC` has no rights on the three schemas.

## 4. Access matrix (allowed vs denied)

S = SELECT, I = INSERT, U = UPDATE, D = DELETE. "denied" means no privilege. A test requires this table to equal `access_matrix.json`, and a static check requires the GRANTs in `storage.sql` to equal the same file.

| Role | `user_data.tenants` | `user_data.devices` | `user_data.raw_envelopes` | `user_data.observations` | `user_data.tenant_members` | `user_data.device_associations` | `hardware_catalog.hardware_products` | `software_catalog.software_releases` | CREATE in schemas |
|---|---|---|---|---|---|---|---|---|---|
| `uad_migrator` | S I U D (owner) | S I U D (owner) | S I U D (owner) | S I U D (owner) | S I U D (owner) | S I U D (owner) | S I U D (owner) | S I U D (owner) | all three |
| `uad_ingest_writer` | denied | I | I | I | denied | denied | denied | denied | denied |
| `uad_tenant_reader` | denied | S | denied | S | denied | denied | S | S | denied |
| `uad_raw_envelope_reader` | denied | denied | S | denied | S | S | denied | denied | denied |
| `uad_hw_catalog_writer` | denied | denied | denied | denied | denied | denied | S I U | denied | denied |
| `uad_sw_catalog_writer` | denied | denied | denied | denied | denied | denied | denied | S I U | denied |
| `uad_catalog_reader` | denied | denied | denied | denied | denied | denied | S | S | denied |

The live verifier runs all 245 cells for real:

- 7 roles × 8 tables × 4 operations;
- plus `CREATE TABLE` in each of the 3 schemas.

Each probe runs as that role in a rolled-back transaction. A cell is denied when PostgreSQL reports `permission denied for`. Any other outcome, including a constraint error from the probe's empty row, means the privilege check passed. Each expected result must match.

## 5. Row-level security

Every `user_data` table has `ENABLE` and `FORCE ROW LEVEL SECURITY`, with the policy `tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid` for both `USING` and `WITH CHECK`. With no tenant set, no rows match.

Grants decide which tables a role may touch; RLS decides which rows. Superusers and `uad_migrator` (`BYPASSRLS`) are not limited by RLS, so neither may serve tenant traffic.

## 6. Cross-schema boundaries

- **No foreign keys between schemas.** `observations.catalog_id` is a plain UUID, because resolving catalog references needs explicit authorization (ADR 0001). The live check counts cross-schema foreign keys and requires 0.
- **No unit details in the catalogs:**
  - The catalogs have no columns named `serial_number`, `device_id`, `tenant_id` or `raw_payload`; the live check requires 0 such columns.
  - The CHECK constraints `hardware_products_no_unit_data` and `software_releases_no_unit_data` reject those keys at any depth of the JSON, as a top-level key and nested.
- **Catalog roles reach no `user_data` table,** and ingest and raw roles reach no catalog table. This is enforced by the matrix, statically and live.
- **Ownership.** The three schemas and every relation in them are owned by `uad_migrator`; the live check requires this.

## 7. Acceptance traceability

| Requirement | Sections | Evidence |
|---|---|---|
| Tenant access roles | 3, 4, 5 | matrix rows for `uad_tenant_reader` and `uad_ingest_writer`; live: cross-tenant read gives 0 rows, a write for another tenant is denied |
| Catalog writers | 3, 4, 6 | matrix rows for the catalog writers; live: the CHECK rejects unit keys in both catalogs |
| Migration owner | 3, 6 | static: `AUTHORIZATION uad_migrator` and the BYPASSRLS rule; live: ownership check, and only the owner can CREATE |
| Raw observation isolation | 3, 4 | `test_matrix_shape` (only the owner and `uad_raw_envelope_reader` read raw envelopes); live: `uad_tenant_reader` is denied raw envelopes |
| No shared catalog unit details | 2, 6 | catalog CHECKs, the column check, no cross-schema foreign keys |
| Matrix of allowed vs denied cross-schema queries (testing requirement) | 4 | `access_matrix.json`, `test_sql_grants_equal_the_access_matrix`, `test_contract_contains_the_matrix_table_verbatim`; live: all 245 cells |

## 8. Open items

- Login roles for each service, and how they are issued, belong to the deployment and security issues.
- The migration release process (#1018) uses the same `uad_migrator` name. Both PRs create it only when absent, with the same attributes.
- Encryption of raw envelopes at rest is not part of this contract.
- The overlapping `user_data` tables in other open PRs (raw observations, retention) must be reconciled with this base when they are numbered.
