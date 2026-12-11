# E14-07 Synthetic Indexing and Access Fixtures (`UAD-E14-WP07-T01-ST01`)

Synthetic-only offline test fixtures, expected EXPLAIN and ingestion-throughput
outputs, and negative controls for
[UAD-E14-WP07-T01-ST01](../../../../../../prompts/work-items/UAD-E14-WP07-T01-ST01.md)
(#1053), verifying the measured query-shape indexing contract in
`docs/architecture/contracts/e14-07-indexing-access.md` against the parent
`UAD-E14-WP07-T01` (#1020) deliverables in `database/indexing/access/`.

## Files

- `shapes.json`: Existing parent T01 query-shape specification (`synthetic: true`)
  pinning the 10 measured query shapes (`6` new indexes, `4` existing constraint
  indexes), deterministic parameters, pinned scale (`10` tenants x `40` devices
  x `60` observations, `2000` catalog items), budgets (`max_new_indexes: 6`,
  `new_index_cost_ratio_max: 0.5`, `new_index_buffers_must_not_grow: true`,
  `ingest_wal_ratio_max: 1.75`), and the unjustified-index negative control.
- `seed.sql`: Existing parent T01 deterministic SQL seed (`md5`-derived IDs,
  `generate_series`, zero `random()`) with synthetic provenance.
- `cases.json`: Synthetic positive scenarios and expected outputs
  (`synthetic: true`, `synthetic_only: true`, `contains_real_pii_or_serials: false`)
  covering:
  - Pinned-scale table row counts keeping every table below PostgreSQL's
    `30,000`-row `ANALYZE` sample threshold.
  - Before/after `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)` evidence for all 10
    query shapes (`device_timeline`, `tenant_recent_ingest`,
    `device_installations`, `variable_history`, `tenant_catalog_reverse`,
    `release_packages`, `raw_dedupe`, `hardware_identifier_lookup`,
    `software_purl_lookup`, `hardware_subject_specs`).
  - Synthetic ingestion throughput and WAL write-cost evidence under the pinned
    40-device batch (`before` 2,960,464 bytes / 76.5 ms -> `after` 3,747,352 bytes /
    84.3 ms; WAL ratio `1.266 <= 1.75`).
  - Rollback index restoration, `coalesce(product_id, revision_id)` expression
    index reuse, and three-collection (`user_data`, `hardware_catalog`,
    `software_catalog`) boundary isolation.
- `negative-controls.json`: Synthetic negative controls (`synthetic: true`,
  `synthetic_only: true`, `contains_real_pii_or_serials: false`) covering:
  - Unjustified index static detection and live 0-scan / extra-WAL control
    (`observations_collector_version_idx`).
  - Missing justified index, wrong-table index, exceeded `max_new_indexes`
    budget, exceeded `30,000`-row `ANALYZE` sample, incomplete rollback,
    unresolved SQL parameter, missing `synthetic` marker, and missing fixture
    sections.
  - Live budget and plan regressions: cost ratio exceeding `0.5`, shared
    buffers growth, ingest WAL ratio exceeding `1.75`, zero scans on a new
    index, existing constraint index bypass, and row-count drift.

All tenant IDs, device IDs, source IDs, envelope IDs, catalog IDs, PURLs, and
measurements are strictly synthetic (`"synthetic": true`,
`"contains_real_pii_or_serials": false`).
