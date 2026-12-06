# E14-06 referential and temporal invariants contract

- Work item: `UAD-E14-WP06-T01` ([#1019](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1019))
- Depends on three issues, all merged on `main`:
  - `UAD-E14-WP02-T01` (#1015): [user_data tables](e14-02-user_data-tables.md)
  - `UAD-E14-WP03-T01` (#1016): [hardware catalog tables](e14-03-hardware_catalog-tables.md)
  - `UAD-E14-WP04-T01` (#1017): software catalog tables in [`database/software_catalog/tables/`](../../../database/software_catalog/tables/)
- Contract version: `1.0.0`
- Implementation: [`database/constraints/invariants/`](../../../database/constraints/invariants/)
- Fixtures: [`tests/fixtures/uad/e14/constraints/invariants/cases.json`](../../../tests/fixtures/uad/e14/constraints/invariants/cases.json) (synthetic)

## Path mapping

The work item names `db/constraints/invariants/`. This repository has no top-level `db/` directory: PostgreSQL work lives under `database/` ([database/README.md](../../../database/README.md)), and the pre-flight audit rejects new `db/` paths. So:

| Work item path | Repository path |
|---|---|
| `db/constraints/invariants/` | `database/constraints/invariants/` |

## 1. Scope

This contract encodes referential and temporal invariants at the database boundary for the deployable stack. `invariants.sql` applies last, as a superuser, because the event trigger and the `btree_gist` extension need one. It runs after:

1. `database/architecture/storage/storage.sql` (#1014 base);
2. `database/user_data/tables/user_data_tables.sql` (#1015);
3. `database/hardware_catalog/tables/hardware_catalog_tables.sql` (#1016);
4. `database/software_catalog/tables/software_catalog_tables.sql` (#1017).

It creates no schema: its functions live in `public` with the prefix `uad_inv_`, so the #1014 three-schema rule holds.

| File | Purpose |
|---|---|
| `invariants.sql` | guards, triggers, constraints, event trigger |
| `invariants_rollback.sql` | removes all of them; tables and data stay; `btree_gist` stays |
| `enumerations.json` | registry of every IN-list enumeration in the three schemas |
| `verify_db_invariants.py` | static checks; live stack introspection, negative SQL cases and concurrent races; reuses the psql runner of `database/architecture/storage/verify_storage.py` |
| `test_db_invariants.py` | pytest; the live test is skipped unless `UAD_TEST_PG_CONTAINER` or `UAD_TEST_PG_DSN` is set |

## 2. Referential invariants

| Invariant | Enforcement |
|---|---|
| A foreign key inside `user_data` whose target has `tenant_id` carries `tenant_id` on both sides | `public.uad_inv_foreign_key_violations()`, checked by the event trigger `uad_inv_ddl` after every `CREATE TABLE`, `ALTER TABLE`, `CREATE TABLE AS` and `CREATE TYPE`; violations fail with SQLSTATE `42830` |
| No foreign key crosses `user_data`, `hardware_catalog` and `software_catalog` | the same function and trigger |
| A row cannot reference another tenant's row | the existing composite foreign keys (#1014, #1015); the event trigger keeps future DDL in line |

The live verifier requires that `uad_inv_foreign_key_violations()` returns no rows for the whole stack.

## 3. Temporal invariants

| Invariant | Enforcement |
|---|---|
| Every `timestamptz`, `timestamp` and `date` column in the three schemas is finite (no `infinity` or `-infinity`) | `<table>_<column>_finite` CHECK on each such column; the live verifier requires every time column to have one |
| Server-assigned `ingested_at` lies in [2020-01-01, now() + 5 minutes] | `BEFORE INSERT OR UPDATE OF ingested_at` trigger on every `user_data` table with `ingested_at`; SQLSTATE `22008` |
| Device-reported `observed_at` is **not** bounded: unsynchronized or wrong clocks are kept as reported, and a missing time stays NULL | no constraint, by design (#251); a static check forbids comparisons on `observed_at` |
| A consent event supersedes only an earlier event of the same member and purpose | `consent_events_supersedes_order` trigger; SQLSTATE `23514` |
| No lifecycle event follows `retired`, and none predates enrollment | `device_lifecycle_events_order` trigger with a transaction advisory lock per device, so concurrent inserts are serialized; SQLSTATE `23514` |
| One primary user per device at any moment (half-open ranges; NULL end means open) | exclusion constraint `device_associations_one_primary_user` (GiST, `btree_gist`); SQLSTATE `23P01` |
| `effective_to` is later than `effective_from` | existing CHECKs (#237, #1015) |

## 4. Enumerations without erasing unknown semantics

- **CHECK lists, not ENUM types.** Enumerations are CHECK lists. PostgreSQL ENUM types are refused in the three schemas (`uad_inv_enum_type_violations()`, SQLSTATE `42P16`), because their values cannot be removed or renamed, which pushes unknown cases into NULL.
- **A registry of every list.** `enumerations.json` classifies every IN-list CHECK:
  - **observational:** the value describes the world as a source reported it, so the list must keep an explicit unknown token;
  - **closed:** the platform or a person sets the value, so every valid value is known.
- **Kept in step three ways.** The static test extracts the lists from the four DDL files, and the live test reads them from `pg_constraint`. In both, the set of lists must equal the registry, and each observational list must contain its unknown token.

| Enumeration | Kind | Unknown token or reason |
|---|---|---|
| `user_data.observations.quality_state` | observational | `unknown` |
| `user_data.tenant_members.role` | closed | assigned by a tenant admin |
| `user_data.device_associations.role` | closed | assigned by a tenant admin |
| `user_data.device_lifecycle_events.event` | closed | platform lifecycle action |
| `user_data.consent_events.purpose` | closed | purposes are defined by policy |
| `user_data.consent_events.decision` | closed | a person's explicit choice; no decision means no row |
| `hardware_catalog.products.category` | closed | catalog curation; 'other' is the catch-all |
| `hardware_catalog.revisions.revision_status` | observational | `unresolved` |
| `hardware_catalog.identifiers.namespace` | closed | governed identifier namespaces |
| `hardware_catalog.specifications.value_status` | observational | `unknown` |
| `software_catalog.software_products.lifecycle_state` | observational | `unknown` |
| `software_catalog.software_products.verification_state` | observational | `unknown` |
| `software_catalog.software_editions.verification_state` | observational | `unknown` |
| `software_catalog.software_release_versions.version_scheme` | observational | `unknown` |
| `software_catalog.software_release_versions.lifecycle_state` | observational | `unknown` |
| `software_catalog.software_release_versions.verification_state` | observational | `unknown` |
| `software_catalog.software_packages.verification_state` | observational | `unknown` |
| `software_catalog.software_release_licenses.license_state` | observational | `unknown` |

## 5. Negative SQL fixtures

Each case runs in its own rolled-back transaction after the synthetic seed. The live verifier matches the SQLSTATE and the constraint name or message exactly.

| Group | Case | Expected |
|---|---|---|
| Referential | `fk-without-tenant-is-refused` | SQLSTATE `42830`, message contains `tenant-scoped target without tenant_id` |
| Referential | `fk-across-schemas-is-refused` | SQLSTATE `42830`, message contains `crosses user_data -> hardware_catalog` |
| Referential | `tenant-qualified-fk-is-allowed` | succeeds |
| Referential | `cross-tenant-row-reference-is-refused` | SQLSTATE `23503`, constraint `device_associations_device_id_tenant_id_fkey` |
| Temporal | `infinite-observed-at-is-refused` | SQLSTATE `23514`, constraint `raw_envelopes_observed_at_finite` |
| Temporal | `infinite-effective-to-is-refused` | SQLSTATE `23514`, constraint `device_associations_effective_to_finite` |
| Temporal | `infinite-catalog-time-is-refused` | SQLSTATE `23514`, constraint `software_products_created_at_finite` |
| Temporal | `ingested-in-the-future-is-refused` | SQLSTATE `22008`, message contains `ingested_at` |
| Temporal | `ingested-before-2020-is-refused` | SQLSTATE `22008`, message contains `ingested_at` |
| Temporal | `skewed-device-clock-is-kept-as-reported` | succeeds; then reads `1970-01-01 00:00:00` |
| Temporal | `missing-observed-time-stays-null` | succeeds; then reads `1` |
| Temporal | `inverted-effective-range-is-refused` | SQLSTATE `23514` |
| Temporal | `consent-superseding-an-earlier-event-is-allowed` | succeeds |
| Temporal | `consent-superseding-a-later-event-is-refused` | SQLSTATE `23514`, message contains `does not follow` |
| Temporal | `consent-superseding-another-purpose-is-refused` | SQLSTATE `23514`, message contains `another member or purpose` |
| Temporal | `event-after-retirement-is-refused` | SQLSTATE `23514`, message contains `is retired` |
| Temporal | `event-before-enrollment-is-refused` | SQLSTATE `23514`, message contains `predates the enrollment` |
| Temporal | `overlapping-primary-user-is-refused` | SQLSTATE `23P01`, constraint `device_associations_one_primary_user` |
| Temporal | `handover-of-primary-user-is-allowed` | succeeds |
| Temporal | `overlapping-shared-users-are-allowed` | succeeds |
| Enumerations | `enum-type-is-refused` | SQLSTATE `42P16`, message contains `not ENUM type` |
| Enumerations | `explicit-unknown-token-is-accepted` | succeeds |
| Enumerations | `value-outside-enumeration-is-refused` | SQLSTATE `23514`, constraint `software_products_lifecycle_state_check` |

## 6. Concurrent uniqueness

Each race uses two real sessions:

1. The first runs `BEGIN; <insert>; pg_sleep(2)`, then commits or rolls back.
2. The second runs its insert 0.5 s later.

The second must **wait** (at least 1.2 s), and then:

- **fail** with the expected SQLSTATE if the first committed;
- **succeed** if the first rolled back.

The rollback variant runs first.

| Race | Second session after commit | After rollback |
|---|---|---|
| `race-same-device-identifier` | SQLSTATE `23505`, constraint `device_identifiers_pkey` | succeeds |
| `race-same-device-uuid-two-tenants` | SQLSTATE `23505`, constraint `devices_pkey` | succeeds |
| `race-two-primary-users` | SQLSTATE `23P01`, constraint `device_associations_one_primary_user` | succeeds |
| `race-two-unknown-revisions` | SQLSTATE `23505`, constraint `revisions_one_unresolved_per_product` | succeeds |
| `race-retirement-and-later-event` | SQLSTATE `23514`, message contains `is retired` | succeeds |

## 7. Acceptance traceability

| Requirement | Sections | Evidence |
|---|---|---|
| Reject cross-tenant references | 2 | cases `fk-without-tenant-is-refused`, `fk-across-schemas-is-refused`, `cross-tenant-row-reference-is-refused`; live introspection (0 violations) |
| Reject invalid dates | 3 | the temporal cases; live check that every time column is finite-checked |
| Constrain enumerations without erasing unknown semantics | 4 | registry checks (static and live), `enum-type-is-refused`, `explicit-unknown-token-is-accepted`, `skewed-device-clock-is-kept-as-reported`, `missing-observed-time-stays-null` |
| Negative SQL fixtures (testing requirement) | 5 | the 23 cases |
| Concurrent uniqueness tests (testing requirement) | 6 | the 5 races, each with commit and rollback |
| Expected output and negative controls, labelled synthetic (ST01) | 5, 6 | `test_every_case_and_race_has_an_explicit_expected_outcome` |

## 8. Open items

- **Snippets outside the stack.** `database/raw_observations/` and `database/retention/` are separate unnumbered snippets and are not part of the stack verified here.
- **#1017 table ownership.** #1017 creates its tables without `SET ROLE uad_migrator`, so they are owned by the applying superuser. This contract does not change that.
- **Clock skew allowance.** The 5-minute allowance on `ingested_at` is provisional.
- **Migration numbering.** The invariants should move into the #1018 release format after the table migrations.
