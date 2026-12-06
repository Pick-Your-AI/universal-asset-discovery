# E14-04: Software Catalog Tables

Contract for `UAD-E14-WP04-T01` ([#1017](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1017)). Defines the normalized `software_catalog` schema tables that model software product, edition, release, platform, package and license evidence. Implementation: `database/software_catalog/tables/software_catalog_tables.sql` (DDL, target PostgreSQL 16), rollback `software_catalog_tables_rollback.sql`, static contract helpers `software_catalog_tables.py`, and the test suite `test_software_catalog_tables.py`.

## 1. Path mapping

The work-item deliverable path `db/software_catalog/tables/` **maps to `database/software_catalog/tables/`**. The repository convention forbids a top-level `db/` directory (enforced by the advisory pre-flight audit); all database artifacts live under `database/`. Tests assert that no top-level `db/` path exists.

## 2. Model

The tables extend migration `0001_three_schemas_and_rls.sql` (which provides the `software_catalog` schema and the flat legacy `software_releases` table, left untouched). Catalog tables describe **products, never units**: no tenant ids, device ids, serials or raw payloads; installations remain in `user_data`.

| Table | Models | Identity / uniqueness |
| --- | --- | --- |
| `software_catalog.software_products` | publisher, product name, family, lifecycle state | `UNIQUE NULLS NOT DISTINCT (publisher, product_name, family)` |
| `software_catalog.software_product_aliases` | ecosystem-scoped aliases | `PRIMARY KEY (product_id, ecosystem, alias)` |
| `software_catalog.software_editions` | product editions | `UNIQUE (product_id, edition_name)` |
| `software_catalog.software_release_versions` | version, version scheme, build, release date, lifecycle | `UNIQUE NULLS NOT DISTINCT (edition_id, version_scheme, version, build)` |
| `software_catalog.software_release_platforms` | platform + architecture compatibility | `PRIMARY KEY (release_id, platform, architecture)` |
| `software_catalog.software_packages` | package identifiers/managers, canonical PURL | `UNIQUE (canonical_purl)` |
| `software_catalog.software_licenses` | SPDX ids / LicenseRefs | `UNIQUE NULLS NOT DISTINCT (spdx_id, license_ref)` |
| `software_catalog.software_release_licenses` | per-release license evidence | `UNIQUE NULLS NOT DISTINCT (release_id, license_id, license_expression)` |

Every evidence-bearing row carries `source_id`, `source_record_id` and a `verification_state` of `verified` / `unverified` / `unknown` (default `unverified`).

## 3. Semantics

1. **Aliases and ecosystems stay distinct.** An alias is scoped to its ecosystem; the same alias string in different ecosystems is a different row and is never merged across ecosystems.
2. **Version scheme is part of release identity.** `version_scheme` ∈ `semver` / `calver` / `custom` / `unknown`; the same version string under a different scheme (or a different `build`) is a different fact.
3. **Package identity is canonical PURL.** Package collisions on the same `canonical_purl` violate the uniqueness constraint and are rejected.
4. **Unknown license is a valid unresolved state.** `software_release_licenses.license_state` ∈ `declared` / `inferred` / `unknown` / `unresolved`; `unknown`/`unresolved` rows carry `NULL` `license_id` and `NULL` `license_expression`. Multi-license evidence is one row per (release, license, expression) — several declared licenses per release are normal.
5. **No unit data in catalogs.** Package `qualifiers` are guarded by a `jsonb_path_exists` CHECK rejecting `serial_number`, `device_id`, `tenant_id` and `raw_payload` at any depth; none of these appear as columns in any table.

## 4. Access

Least-privilege grants extend migration 0001:

- `uad_sw_catalog_writer`: `SELECT, INSERT, UPDATE` on all eight tables (no `DELETE`, no `user_data`).
- `uad_catalog_reader`, `uad_tenant_reader`: `SELECT` only.

## 5. Static contract checks

`software_catalog_tables.static_checks(forward, rollback)` verifies offline:

- every table is created in `software_catalog` and dropped by the rollback;
- `canonical_purl` uniqueness, ecosystem-scoped alias primary key, scheme+build release identity;
- `version_scheme` and `license_state` enumerations include `unknown`;
- the unknown-license row shape (`license_id` / `license_expression` nullable);
- no forbidden unit-identity columns;
- the least-privilege grant fragments.

## 6. Live verification

`test_software_catalog_tables.test_live_postgres` runs only when `UAD_TEST_PG_CONTAINER` (a running PostgreSQL 16+ container; `psql` runs via `docker exec`) or `UAD_TEST_PG_DSN` (a host `psql` DSN) is set; otherwise it **skips cleanly**. Against a disposable scratch database it applies migration 0001 plus this DDL and exercises: alias/ecosystem distinctness, version-scheme identity (duplicate scheme+build → SQLSTATE `23505`), package collision on canonical PURL (`23505`), qualifier unit-data rejection (`23514`), the `unknown` license state, and multi-license evidence — then rolls back and drops the scratch database.

## 7. Enforcement

```sh
PYTHONPATH=packages pytest -p no:cacheprovider -q database/software_catalog/tables/
```
