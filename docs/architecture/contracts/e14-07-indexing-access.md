# E14-07 indexing for measured query shapes contract

- Work item: `UAD-E14-WP07-T01` ([#1020](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1020)); no blocking dependency
- Builds on the deployable stack on `main`: #1014 storage, [#1015 user_data tables](e14-02-user_data-tables.md), [#1016 hardware catalog tables](e14-03-hardware_catalog-tables.md), #1017 software catalog tables
- Contract version: `1.0.0`
- Implementation: [`database/indexing/access/`](../../../database/indexing/access/)
- Fixtures: [`tests/fixtures/uad/e14/indexing/access/`](../../../tests/fixtures/uad/e14/indexing/access/) (synthetic, deterministic)

## Path mapping

The work item names `db/indexing/access/`. This repository has no top-level `db/` directory: PostgreSQL work lives under `database/` ([database/README.md](../../../database/README.md)), and the pre-flight audit rejects new `db/` paths. So:

| Work item path | Repository path |
|---|---|
| `db/indexing/access/` | `database/indexing/access/` |

## 1. Scope

This contract indexes the measured query shapes for tenant/device timelines and catalog lookups, and no others.

| File | Purpose |
|---|---|
| `indexes.sql` | the six indexes, each tied to one shape |
| `indexes_rollback.sql` | drops the six indexes |
| `verify_db_indexing.py` | static checks, and the live measurement before and after; `--report PATH` writes the measurements as JSON |
| `test_db_indexing.py` | pytest; the live test is skipped unless `UAD_TEST_PG_CONTAINER` or `UAD_TEST_PG_DSN` is set |
| `tests/fixtures/…/shapes.json` | shapes, parameters, expected index per shape, pinned scale, budgets, negative control |
| `tests/fixtures/…/seed.sql` | deterministic seed: md5-derived IDs, `generate_series`, no `random()` |

## 2. Query shapes

Every query names the tenant explicitly (tenant scope comes from the API, #979), so every `user_data` index leads with `tenant_id`.

| Shape | Purpose | Index | Kind |
|---|---|---|---|
| `device_timeline` | latest observations of one device in one tenant | `observations_tenant_device_observed_idx` | new |
| `tenant_recent_ingest` | what one tenant ingested since a time (monitoring, export) | `observations_tenant_ingested_idx` | new |
| `device_installations` | latest software installations of one device | `software_installations_tenant_device_observed_idx` | new |
| `variable_history` | history of one variable on one device | `device_variables_tenant_device_name_observed_idx` | new |
| `tenant_catalog_reverse` | which observations in one tenant matched one catalog id | `observations_tenant_catalog_idx` | new |
| `release_packages` | packages of one software release (also the ON DELETE CASCADE path) | `software_packages_release_idx` | new |
| `raw_dedupe` | idempotent intake: is this source record already sealed | `raw_envelopes_tenant_id_source_id_source_record_id_key` | existing constraint index |
| `hardware_identifier_lookup` | catalog match by PCI identifier | `identifiers_namespace_value_key` | existing constraint index |
| `software_purl_lookup` | catalog match by canonical package URL | `software_packages_canonical_purl_unique` | existing constraint index |
| `hardware_subject_specs` | specifications of one product or revision (query must use the coalesce form) | `specifications_one_value_per_subject` | existing constraint index |

**Rule: the index count is limited to justified shapes.**

- The set of indexes in `indexes.sql` must equal the indexes of the shapes marked new; the static check and the live check both enforce this.
- The count may not exceed `max_new_indexes` (6).
- Live, every new index must be scanned by its shape (`pg_stat_user_indexes.idx_scan > 0`).
- A shape that a constraint index already serves gets no new index. `hardware_subject_specs` must use the `coalesce(product_id, revision_id)` form, so that it uses the #1016 expression index instead of needing another one.

## 3. Deterministic fixture at a pinned scale

- **Scale:** 10 tenants × 40 devices × 60 observations, and 2000 catalog items.
- **Rows loaded:** device_variables 12000, identifiers 2000, observations 24000, raw_envelopes 24000, software_installations 12000, software_packages 6000, specifications 4000.
- **Statistics from every row:** every table stays under the 30,000 rows that `ANALYZE` samples (300 × `default_statistics_target`), so the planner statistics come from all rows. The static check enforces this limit.
- **Stable measurement settings:** parallel query and JIT are off for every measurement.
- **Reproducibility:** in two runs on the same server, plans, estimated costs, shared buffers and row counts were identical. Ingest WAL medians differed by at most 24 bytes, and the WAL ratio was the same (1.266). Timings vary and are reported, not asserted.

## 4. Budgets

The budgets were fixed in `shapes.json` before the first measurement.

| Budget | Value |
|---|---|
| new indexes | at most `6` |
| estimated cost of a new-index shape after / before | at most `0.5` |
| shared buffers of a new-index shape | must not grow |
| ingest WAL after / before (pinned batch) | at most `1.75` |

## 5. Measurements (PostgreSQL 16.16, throwaway container)

These were recorded with `verify_db_indexing.py --report`. The numbers come from `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)`: the top plan node, the indexes used, the estimated total cost, and the shared hit plus read blocks.

| Shape | Index | Kind | Before | After |
|---|---|---|---|---|
| `device_timeline` | `observations_tenant_device_observed_idx` | new | Limit, none, cost 1015.09, 658 blocks | Limit, cost 27.14, 66 blocks |
| `tenant_recent_ingest` | `observations_tenant_ingested_idx` | new | Limit, none, cost 1034.89, 658 blocks | Limit, cost 309.30, 9 blocks |
| `device_installations` | `software_installations_tenant_device_observed_idx` | new | Limit, `software_installations_pkey`, cost 334.32, 67 blocks | Limit, cost 15.55, 6 blocks |
| `variable_history` | `device_variables_tenant_device_name_observed_idx` | new | Limit, `device_variables_pkey`, cost 281.30, 74 blocks | Limit, cost 8.43, 5 blocks |
| `tenant_catalog_reverse` | `observations_tenant_catalog_idx` | new | Seq Scan, none, cost 1015.00, 655 blocks | Bitmap Heap Scan, cost 48.28, 10 blocks |
| `release_packages` | `software_packages_release_idx` | new | Seq Scan, none, cost 265.00, 165 blocks | Bitmap Heap Scan, cost 72.99, 38 blocks |
| `raw_dedupe` | `raw_envelopes_tenant_id_source_id_source_record_id_key` | existing | Index Scan, `raw_envelopes_tenant_id_source_id_source_record_id_key`, cost 8.43, 4 blocks | Index Scan, cost 8.43, 4 blocks |
| `hardware_identifier_lookup` | `identifiers_namespace_value_key` | existing | Index Scan, `identifiers_namespace_value_key`, cost 8.30, 3 blocks | Index Scan, cost 8.30, 3 blocks |
| `software_purl_lookup` | `software_packages_canonical_purl_unique` | existing | Index Scan, `software_packages_canonical_purl_unique`, cost 8.30, 3 blocks | Index Scan, cost 8.30, 3 blocks |
| `hardware_subject_specs` | `specifications_one_value_per_subject` | existing | Bitmap Heap Scan, `specifications_one_value_per_subject`, cost 11.54, 4 blocks | Bitmap Heap Scan, cost 11.54, 4 blocks |

**Write cost.** The pinned ingest batch adds 40 devices with 2,400 envelopes, 2,400 observations, 1,200 installations and 1,200 variables. It runs in a rolled-back transaction, 3 repetitions, median.

| | WAL bytes | Time |
|---|---|---|
| Before | 2960464 | 76.5 ms |
| After | 3747352 | 84.3 ms |
| Ratio | **1.266** (budget 1.75) | |

**Negative control.** The unjustified index `observations_collector_version_idx` is flagged as unjustified and is scanned by no shape (0 scans). It raises the batch's WAL from 3747352 to 3915448 bytes. The verifier then drops it, and the rollback restores the baseline index set.

## 6. Applying in production

`indexes.sql` uses plain `CREATE INDEX` so that the tests run it in one transaction. On a populated database, each index is created with `CREATE INDEX CONCURRENTLY`, one statement per step, outside a transaction, through the #1018 release runner. The plan checks are then rerun with `verify_db_indexing.py` against a restored copy at production scale before the indexes are relied on.

## 7. Acceptance traceability

| Requirement | Sections | Evidence |
|---|---|---|
| Compare plan and write cost on a deterministic fixture | 3, 5 | the before/after plan table and the write-cost table; identical plans and costs across runs |
| Constrain index count to justified shapes | 2, 4 | static and live set equality, `max_new_indexes`, each new index scanned; negative control flagged |
| EXPLAIN evidence (testing requirement) | 5 | `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)` per shape, before and after |
| Synthetic ingestion throughput under a pinned scale (testing requirement) | 3, 5 | the pinned batch, WAL bytes and time before and after |
| Expected output and negative controls, labelled synthetic (ST01) | 2, 5 | `shapes.json` (expected index per shape, budgets, negative control) |

## 8. Open items

- **Measured at a small, pinned scale.** The shapes were measured at this scale only. Production scale needs the same verifier run on a restored copy.
- **Other workloads.** Read patterns from the API and search work are not measured yet. A new shape must add itself to `shapes.json` together with its index.
- **Other snippets.** `database/raw_observations/`, `database/retention/` and the #1019 invariants are not part of the measured stack.
