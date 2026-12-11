# E14-18 Synthetic Data Consistency Testing Fixtures (`UAD-E14-WP18-T01-ST01`)

Synthetic-only offline test fixtures, expected outputs, and negative controls for
[UAD-E14-WP18-T01-ST01](../../../../../../prompts/work-items/UAD-E14-WP18-T01-ST01.md) (#1107),
exercising the transactional consistency contract in
`docs/architecture/contracts/e14-18-testing-consistency.md` against the parent
`UAD-E14-WP18-T01` (#1085) harness in `database/testing/consistency/`.

## Files

- `cases.json`: Synthetic consistency scenario (`"synthetic": true`,
  `"synthetic_only": true`, `"contains_real_pii_or_serials": false`) preserving the
  parent `T01` deterministic scenario (`tenants`, `devices`, `seed.expected_counts`,
  `append_only_tables`, `forbidden_catalog_columns`, `rls_expectations`) and adding
  structured test cases for:
  - Snapshot integrity across full stack apply, seed, rollback, reapply, and reseed
  - Cross-schema boundary checks (zero cross-schema FKs, zero PG ENUM types, zero
    tenant/unit columns in `hardware_catalog` and `software_catalog`)
  - Append-only history triggers (`UPDATE`, `DELETE`, `TRUNCATE` refused with `42501`)
  - SQL isolation tests (RLS tenant-scoped reads, unset `uad.tenant_id` fail-closed
    reads, cross-tenant write refusal as `uad_ingest_writer`, shared identifier
    namespace isolation across tenants, and concurrent transaction visibility isolation)
- `expected-output.json`: Explicit deterministic expected outputs (`"synthetic": true`,
  `"synthetic_only": true`, `"contains_real_pii_or_serials": false`) for snapshot
  reconciliation, boundary invariants, append-only enforcement, SQL isolation tests,
  negative-control verdicts, and the full `verify_db_testing_consistency.run_live`
  report contract.
- `negative-controls.json`: Explicit synthetic negative controls (`"synthetic": true`,
  `"synthetic_only": true`, `"contains_real_pii_or_serials": false`) covering:
  - Race rollback (single-statement and multi-table atomic `ROLLBACK`, concurrent
    unique-key race rollback)
  - Orphan foreign-key refusals (`23503`: unknown device, cross-tenant device FK,
    unknown envelope)
  - Duplication refusals (`23505`: duplicate `(tenant_id, source_id, source_record_id)`
    raw envelope, duplicate observation per envelope, duplicate tenant device identifier)
  - SQL isolation and append-only refusals (`42501` cross-tenant write, unset-tenant
    zero readback, history rewrite attempts)
  - Static contract/fixture mutation detections (`check_static`)

All tenant IDs, device IDs, observation IDs, envelope IDs, source IDs, payloads, and
SQL probes are strictly synthetic (`"synthetic": true`,
`"contains_real_pii_or_serials": false`).
