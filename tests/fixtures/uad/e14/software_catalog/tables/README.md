# E14-04 Synthetic Software Catalog Table Fixtures (`UAD-E14-WP04-T01-ST01`)

Synthetic-only offline test fixtures, expected outcomes, and negative controls for
[UAD-E14-WP04-T01-ST01](../../../../../../prompts/work-items/UAD-E14-WP04-T01-ST01.md) (#1047),
enforcing the contract in `docs/architecture/contracts/e14-04-software_catalog-tables.md`
against `database/software_catalog/tables/software_catalog_tables.py` and
`database/software_catalog/tables/software_catalog_tables.sql`.

## Files

- `cases.json`: Synthetic seed records across all eight `software_catalog.*` tables
  and expected-outcome test cases covering:
  - **Product aliases & ecosystem isolation**: same alias string (`synth-workbench`)
    across distinct ecosystems (`debian`, `rpm`, `homebrew`, `winget`) and distinct
    products (`Synthetic Workbench`, `Synthetic Agent`) without merging across ecosystems.
  - **Version scheme & build identity**: `semver`, `calver`, `custom`, and `unknown`
    version schemes and `build` disambiguation under `UNIQUE NULLS NOT DISTINCT`.
  - **Platform compatibility**: multiple `(platform, architecture)` rows per release.
  - **Canonical PURL packages**: distinct ecosystem PURLs and safe object qualifiers.
  - **Multi-license & unknown-license evidence**: multiple `declared`/`inferred` rows
    per release (SPDX IDs and `LicenseRef-*`) plus valid `unknown` and `unresolved`
    states carrying `NULL` `license_id` and `NULL` `license_expression`.
- `negative-controls.json`: Synthetic negative controls covering:
  - **Constraint violations (`constraint_violation`)**: canonical PURL package collisions
    (`23505`), duplicate ecosystem aliases (`23505`), duplicate version-scheme/build
    releases (`23505`), invalid `version_scheme` (`23514`), duplicate multi-license or
    duplicate `unknown` license rows (`23505`), invalid `license_state` (`23514`),
    missing SPDX/LicenseRef (`23514`), unit-data keys (`serial_number`, `device_id`,
    `tenant_id`, `raw_payload`) nested in package `qualifiers` (`23514`), non-object
    `qualifiers` (`23514`), and dangling foreign keys (`23503`).
  - **DDL contract mutations (`ddl_mutation`)**: mutated forward/rollback SQL verified
    to fail `software_catalog_tables.static_checks`.
  - **Module mutations (`module_mutation`)**: mutated `software_catalog_tables.py`
    verified to fail invariant detection.

All publishers, products, editions, releases, PURLs, license references, UUIDs,
source IDs, and SQL examples are strictly synthetic (`"synthetic": true`,
`"synthetic_only": true`, `"contains_real_pii_or_serials": false`).
