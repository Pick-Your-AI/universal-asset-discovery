# E14-10 Synthetic Query Optimization Fixtures (`UAD-E14-WP10-T01-ST01`)

Synthetic-only offline benchmark fixtures, expected outcomes, and negative controls
for [UAD-E14-WP10-T01-ST01](../../../../../../prompts/work-items/UAD-E14-WP10-T01-ST01.md) (#1059),
supporting the parent contract `docs/architecture/contracts/e14-10-query-plans.md`
against `database/query/plans/verify_db_query_plans.py`,
`database/query/plans/query_plans.sql`, and
`database/query/plans/query_plans_rollback.sql`.

## Files

- `queries.json`: Existing parent `T01` representative query definitions, keyset
  order keys, page sizes, budgets, and expected `index_after` targets
  (preserved unchanged).
- `seed.sql`: Existing deterministic `md5(...)`-derived synthetic seed (27,000
  `observation_history` rows, 15,000 `software_installations` rows, 2,000
  `hardware_catalog` products/identifiers; preserved unchanged).
- `cases.json`: Explicit expected outcomes for every representative query
  (`authorized_timeline`, `many_installs`, `catalog_devices`,
  `catalog_identifier_lookup`), `#1020` legacy shape preservation, and rollback
  restoration.
- `negative-controls.json`: Synthetic negative controls covering runtime plan,
  sort-budget, and RLS-bypass failures from contract section 6 plus static
  DDL, rollback, fixture, and module mutations caught by
  `verify_db_query_plans.check_static`.

All tenants, devices, observations, installations, catalog items, plans, and SQL
snippets are strictly synthetic (`"synthetic": true`, `"synthetic_only": true`,
`"contains_real_pii_or_serials": false`).
