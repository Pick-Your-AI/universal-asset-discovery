# E14-03 hardware catalog tables contract

- Work item: `UAD-E14-WP03-T01` ([#1016](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1016))
- Depends on:
  - `UAD-E02-WP04-T01` (#239), the universal hardware catalog model in [`schemas/hardware-catalog/universal-hardware-catalog-model/`](../../../schemas/hardware-catalog/universal-hardware-catalog-model/)
  - `UAD-E14-WP01-T01` (#1014), storage ownership and roles in [`e14-01-architecture-storage.md`](e14-01-architecture-storage.md)

  Both are merged on `main`.
- Contract version: `1.0.0`
- Implementation: [`database/hardware_catalog/tables/`](../../../database/hardware_catalog/tables/)
- Fixtures: [`tests/fixtures/uad/e14/hardware_catalog/tables/cases.json`](../../../tests/fixtures/uad/e14/hardware_catalog/tables/cases.json) (synthetic)

## Path mapping

The work item names `db/hardware_catalog/tables/`. This repository has no top-level `db/` directory: PostgreSQL work lives under `database/` ([database/README.md](../../../database/README.md)), and the pre-flight audit rejects new `db/` paths. So:

| Work item path | Repository path |
|---|---|
| `db/hardware_catalog/tables/` | `database/hardware_catalog/tables/` |

## 1. Scope

The hardware catalog models product, revision, specification and source identities, independently of any device sighting. It describes products and evidenced revisions, never physical units.

This PR turns the #239 model into PostgreSQL 16 tables in `hardware_catalog`, applied on top of the #1014 base (`database/architecture/storage/storage.sql`). That base creates the schemas, the roles and the minimal `hardware_catalog.hardware_products`.

| File | Purpose |
|---|---|
| `hardware_catalog_tables.sql` | six tables, evidence and unit-key check functions, the no-unit-columns event trigger, grants; tables run as `uad_migrator`, and the event trigger is created by the superuser |
| `hardware_catalog_tables_rollback.sql` | drops the event trigger, the six tables and the functions; the #1014 base stays |
| `verify_hardware_catalog_tables.py` | static checks against the #239 `contract.json`, schema introspection, the live run of every fixture case, and role checks; reuses the psql runner of `database/architecture/storage/verify_storage.py` |
| `test_hardware_catalog_tables.py` | pytest; the live test is skipped unless `UAD_TEST_PG_CONTAINER` or `UAD_TEST_PG_DSN` is set |

## 2. Tables

| Table | Key | Rules |
|---|---|---|
| `vendors` | `vendor_id` (`uad-hw-ven:`) | unique name |
| `products` | `product_id` (`uad-hw-prod:`) | unique `(vendor_id, title)`; `category` from the #239 list |
| `revisions` | `revision_id` (`uad-hw-rev:`) | `evidenced` needs a label; `unresolved` has a NULL label; at most one `unresolved` per product; unique `(product_id, revision_label)` |
| `identifiers` | `identifier_id` (`uad-hw-idf:`) | exactly one of `product_id`, `revision_id`; unique `(namespace, value)`; value format per namespace (`pci`, `usb`, `smbios_product`), as in #239 |
| `aliases` | `alias_id` (`uad-hw-als:`) | unique per vendor, case-insensitive |
| `specifications` | `specification_id` (`uad-hw-spec:`) | on a product **or** a revision; one value per subject and name; unit fixed per name (#239 units); `unknown` has a NULL value; `published` needs `publisher_document` evidence and `measured` needs `measurement` evidence |

Every table has an `evidence` column: a non-empty array of `{kind, source, rights, terms, retrieved_at}` items. Each item's `rights` must be `cleared` (with `terms`) or `synthetic`.

There are no foreign keys out of `hardware_catalog`, and none into it from `user_data`. Catalog IDs are referenced from user data by value (ADR 0001).

## 3. Unknown revision is explicit

A revision the evidence does not settle is a row with `revision_status = 'unresolved'` and `revision_label = NULL`:

- never a guessed label (`revisions_label_matches_status`);
- at most one per product (`revisions_one_unresolved_per_product`).

A missing specification value is likewise an explicit `unknown` row with a NULL value, never an absent row.

## 4. No serial, MAC, unit identifier or tenant ownership field

The rule is enforced in the database at three levels:

1. **Columns.** The event trigger `hardware_catalog_no_unit_columns` (on `ddl_command_end`) refuses any DDL that leaves a column in `hardware_catalog` matching the #239 `forbidden_fields` (`tenant_id`, `user_id`, `device_id`, `device_uuid`, `enrollment_id`, `observation_id`, `installation_id`, `hostname`, `mac_address`, `asset_tag`, `system_uuid`, `smbios_uuid`, `raw_value`, `raw_payload`) or containing `serial`. This applies even to the owner, and refusals use SQLSTATE `42P16`.
2. **JSON.** `hardware_catalog.no_unit_keys()` rejects those keys, and any key containing `serial` (case-insensitive), at any depth of the evidence JSON. It runs inside each table's evidence CHECK.
3. **Introspection.** The live verifier reads `information_schema.columns` for `hardware_catalog` and requires that no forbidden column exists, including in the #1014 `hardware_products`. It also requires that no foreign key crosses the schema boundary and that every relation is owned by `uad_migrator`.

The static checks compare the SQL with the #239 `contract.json`: categories, units, identifier namespaces and patterns, and the forbidden fields and substrings. A change to either side without the other fails the tests.

## 5. Roles

| Role | Rights on the six tables |
|---|---|
| `uad_migrator` | owner |
| `uad_hw_catalog_writer` | SELECT, INSERT, UPDATE (no DELETE: corrections keep IDs) |
| `uad_catalog_reader`, `uad_tenant_reader` | SELECT |
| all other roles | none |

The catalog holds no tenant data, so these tables have no RLS.

## 6. Fixture cases

The fixture has one vendor and one CPU product:

- **two evidenced revisions with conflicting specifications:** A0 has 3.0 GHz and 65 W published; B1 has 3.2 GHz published and 95 W measured;
- **one explicit unresolved revision;**
- **product-level `cores` and `threads`,** and an explicit `unknown` `base_frequency`;
- **one PCI identifier.**

Each case runs in its own rolled-back transaction, and the live verifier matches the SQLSTATE and the constraint name or message exactly.

| Group | Case | Expected |
|---|---|---|
| Two revisions, conflicting specs | `two-revisions-keep-conflicting-specs` | succeeds; then reads `A0:max_frequency=3000000000,A0:tdp=65,B1:max_frequency=3200000000,B1:tdp=95` |
| Two revisions, conflicting specs | `second-value-for-same-revision-spec` | SQLSTATE `23505`, constraint `specifications_one_value_per_subject` |
| Unknown revision | `unknown-revision-is-an-explicit-row` | succeeds; then reads `unresolved,NULL` |
| Unknown revision | `second-unknown-revision-for-product` | SQLSTATE `23505`, constraint `revisions_one_unresolved_per_product` |
| Unknown revision | `unknown-revision-with-guessed-label` | SQLSTATE `23514`, constraint `revisions_label_matches_status` |
| Unknown revision | `evidenced-revision-without-label` | SQLSTATE `23514`, constraint `revisions_label_matches_status` |
| Unknown revision | `duplicate-evidenced-label` | SQLSTATE `23505`, constraint `revisions_product_id_revision_label_key` |
| Units and values | `missing-value-is-explicit-unknown` | succeeds; then reads `unknown,NULL` |
| Units and values | `unknown-spec-with-a-value` | SQLSTATE `23514`, constraint `specifications_unknown_is_null` |
| Units and values | `spec-in-wrong-unit` | SQLSTATE `23514`, constraint `specifications_unit` |
| Units and values | `measured-spec-without-measurement-evidence` | SQLSTATE `23514`, constraint `specifications_value_evidence` |
| Provenance | `evidence-not-rights-cleared` | SQLSTATE `23514`, constraint `vendors_evidence` |
| Provenance | `cleared-evidence-without-terms` | SQLSTATE `23514`, constraint `vendors_evidence` |
| No unit fields | `evidence-with-serial-key` | SQLSTATE `23514`, constraint `vendors_evidence` |
| No unit fields | `evidence-with-nested-mac-address` | SQLSTATE `23514`, constraint `vendors_evidence` |
| No unit fields | `evidence-with-tenant-owner` | SQLSTATE `23514`, constraint `vendors_evidence` |
| No unit fields | `add-serial-column-is-refused` | SQLSTATE `42P16`, message contains `forbidden column` |
| No unit fields | `add-mac-column-is-refused` | SQLSTATE `42P16`, message contains `forbidden column` |
| No unit fields | `new-table-with-tenant-owner-is-refused` | SQLSTATE `42P16`, message contains `forbidden column` |
| No unit fields | `harmless-column-is-allowed` | succeeds |
| Identifiers | `duplicate-identifier` | SQLSTATE `23505`, constraint `identifiers_namespace_value_key` |
| Identifiers | `identifier-in-wrong-format` | SQLSTATE `23514`, constraint `identifiers_value_format` |
| Identifiers | `identifier-on-product-and-revision` | SQLSTATE `23514`, constraint `identifiers_one_subject` |

## 7. Acceptance traceability

| Requirement | Sections | Evidence |
|---|---|---|
| Unknown revision is explicit | 3 | cases in group *Unknown revision*, `missing-value-is-explicit-unknown` |
| No serial, MAC, unit identifier or tenant ownership field | 4 | cases in group *No unit fields*; live introspection; static `contract.json` comparison |
| Schema introspection (testing requirement) | 4 | `introspect()` in the live test |
| Fixture with two revisions and conflicting specs (testing requirement) | 6 | `two-revisions-keep-conflicting-specs`, `second-value-for-same-revision-spec` |
| Fixtures with explicit expected outcomes, labelled synthetic (ST01) | 6 | `test_every_fixture_case_has_an_explicit_expected_outcome` |

## 8. Open items

- **Alias versus title.** The #239 rule that an alias may not equal another product's title within the vendor crosses rows. It is still checked by the #239 validator, not by the database.
- **Required specifications.** The #239 required specifications per category (CPU: `cores`, `threads`, `base_frequency`; GPU: `memory_size`, `compute_units`) are not enforced by the database. Rows may arrive in any order, so a deferred check or a load-time validation is needed.
- **`hardware_products`.** The minimal `hardware_catalog.hardware_products` from #1014 remains. It should be reconciled with `products` when the migrations are numbered in the #1018 release format.
- **Rights-cleared evidence.** The evidence rule implements decision 5A as #239 proposed it; that decision is not yet accepted on `main`.
