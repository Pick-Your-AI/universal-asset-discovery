# E14-01 Synthetic PostgreSQL Architecture Fixtures (`UAD-E14-WP01-T01-ST01`)

Synthetic-only offline test fixtures, expected outcomes, and negative controls for [UAD-E14-WP01-T01-ST01](../../../../../../prompts/work-items/UAD-E14-WP01-T01-ST01.md) (#1041), verifying the PostgreSQL storage ownership and role-isolation contract in `docs/architecture/contracts/e14-01-architecture-storage.md` against the parent `UAD-E14-WP01-T01` (#1014) deliverables in `database/architecture/storage/`.

## Files

- `cases.json`: Canonical synthetic fixture dataset (`synthetic: true`, `synthetic_only: true`, `contains_real_pii_or_serials: false`) covering:
  - All 189 cells of the role/schema/table/operation access matrix (`7 roles x (6 tables x 4 operations + 3 schema CREATE)` = 43 allowed, 146 denied), matching `database/architecture/storage/access_matrix.json` and `storage.sql`.
  - Schema-separation boundaries across `user_data`, `hardware_catalog`, and `software_catalog`, owned exclusively by `uad_migrator`.
  - Allowed cross-schema read review (`uad_tenant_reader` reading `user_data.devices`/`observations` and both catalogs without `raw_envelopes`), ingest write-only intake (`uad_ingest_writer`), isolated raw envelope replay (`uad_raw_envelope_reader`), single-catalog writers (`uad_hw_catalog_writer`, `uad_sw_catalog_writer`), and read-only catalog access (`uad_catalog_reader`).
  - Source payload lineage and explicit unverified fields (`catalog_id: null`, `match_confidence: null`, `quality.state: "partial"`) alongside separate passive-discovery vs compute-participation opt-in isolation.
- `negative-controls.json`: Synthetic negative controls (`synthetic: true`, `synthetic_only: true`, `contains_real_pii_or_serials: false`) covering:
  - Cross-schema and least-privilege matrix denials (`42501` permission denied), including raw observation isolation, ingest read-back denial, catalog isolation from `user_data`, cross-catalog write isolation, and non-owner DDL `CREATE` denials.
  - DDL/SQL and rollback invariant-removal mutation controls tested through `verify_storage.check_sql` and `verify_storage.check_matrix`.
  - Catalog unit-data rejection controls (`serial_number`, `device_id`, `tenant_id`, `raw_payload` at top level and nested in JSONB, plus forbidden catalog column names).
  - RLS cross-tenant write/read and unset-session fail-closed controls, `PUBLIC` revocation, zero cross-schema foreign keys, and `observations_confidence_needs_catalog` enforcement.

All tenant IDs, device IDs, source IDs, envelope IDs, catalog IDs, payloads, and SQL probes are strictly synthetic (`"synthetic": true`, `"contains_real_pii_or_serials": false`).
