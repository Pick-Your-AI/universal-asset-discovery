# E14-13 Synthetic Catalog Update Management Fixtures (`UAD-E14-WP13-T01-ST01`)

Synthetic-only offline test fixtures, expected outcomes, rollback checks, and
negative controls for
[UAD-E14-WP13-T01-ST01](../../../../../../prompts/work-items/UAD-E14-WP13-T01-ST01.md)
(#1097), enforcing the contract in
`docs/architecture/contracts/e14-13-catalog-updates.md` against
`database/catalog/updates/verify_db_catalog_updates.py`,
`database/catalog/updates/catalog_updates.sql`, and
`database/catalog/updates/catalog_updates_rollback.sql`.

## Files

- `cases.json`: Synthetic seed records (`hardware_catalog.vendors`,
  `hardware_catalog.products`, `software_catalog.software_products`), expected
  update scenarios compatible with `verify_db_catalog_updates.check_static()`,
  and reproducible rollback/replay expectations covering:
  - **Provenance-preserving promotions**: `approved` + `verified` hardware and
    software product assertions promoted atomically into live catalog tables,
    appending `catalog_update` evidence entries and immutable `applied_updates`
    history rows.
  - **Synthetic conflicting patches**: competing claims for the same
    `(target, target_id, assertion_version)` with differing canonical assertions
    failing closed (`23505`, `catalog_update_conflict`) while remaining
    source-tagged in `staged_updates`.
  - **Rejected updates**: unapproved (`23514`, `not approved`) and unverified
    (`23514`, `not verified`) updates leaving live catalogs and
    `applied_updates` unchanged.
  - **Rollback and reproducible fixture**: transaction rollback on failed
    promotions plus full DDL rollback (`catalog_updates_rollback.sql`) and
    second-pass re-apply + replay yielding identical deterministic outcomes.
- `negative-controls.json`: Synthetic negative controls covering:
  - **Conflicting patches (`conflicting_patches`)**: conflicts against `staged`,
    `approved`, and `applied` claims across hardware and software schemas.
  - **Rejected updates (`rejected_update`)**: `staged`/`rejected` approval
    failures, `unverified`/`unknown` verification failures, unsupported
    assertion keys, `NULL` new-subject refusals, unknown subject foreign-key
    refusals (`23503`), and non-staged `approve_update` refusals.
  - **Unit-data & provenance guards (`unit_data_and_provenance`)**: nested
    `serial_number`, `device_id`, `tenant_id`, `raw_payload`, `raw_value`
    rejections (`23514`), missing provenance keys, and invalid `rights_basis`.
  - **Rollback & immutability (`rollback_and_immutability`)**: append-only
    trigger enforcement (`42501`) refusing `UPDATE`/`DELETE` on
    `applied_updates` and pre/post-failure state invariance.
  - **DDL & module mutations (`ddl_mutation`, `module_mutation`)**: mutated
    forward/rollback SQL and mutated `verify_db_catalog_updates.py` invariants.

All vendor IDs, product IDs, titles, UUIDs, provenance records, checksums, and
SQL fragments are strictly synthetic (`"synthetic": true`,
`"synthetic_only": true`, `"contains_real_pii_or_serials": false`).
