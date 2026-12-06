# E14-10 query plans for high-cardinality read paths

- Work item: `UAD-E14-WP10-T01` ([#1023](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1023))
- Depends on: `UAD-E14-WP07-T01` (#1020), [indexing for measured query shapes](e14-07-indexing-access.md), on `main`
- Builds on, all on `main`:
  - [#1021 observation history](e14-08-history-records.md)
  - [#1022 partition plan](e14-09-partition-observations.md)
  - #1024 search indexes
- Contract version: `1.0.0`
- Implementation: [`database/query/plans/`](../../../database/query/plans/)
- Fixtures: [`tests/fixtures/uad/e14/query/plans/`](../../../tests/fixtures/uad/e14/query/plans/) (synthetic, deterministic)

## Path mapping

The work item names `db/query/plans/`. This repository has no top-level `db/` directory: PostgreSQL work lives under `database/` ([database/README.md](../../../database/README.md)), and the pre-flight audit rejects new `db/` paths. So:

| Work item path | Repository path |
|---|---|
| `db/query/plans/` | `database/query/plans/` |

## 1. Scope

This contract optimizes high-cardinality read paths using agreed representative queries. It records plans and latency before and after, and gives up neither tenant semantics nor pagination semantics.

| File | Purpose |
|---|---|
| `query_plans.sql` | the index changes, each tied to a query in `queries.json` |
| `query_plans_rollback.sql` | removes the new indexes and restores the #1020 and #1021 indexes it replaced |
| `verify_db_query_plans.py` | static checks; the live measurement before and after; `--report PATH` writes the measurements as JSON |
| `test_db_query_plans.py` | pytest; the live test is skipped unless `UAD_TEST_PG_CONTAINER` or `UAD_TEST_PG_DSN` is set |
| `queries.json`, `seed.sql` | the representative queries with keyset order, page size, expected index and budgets; the deterministic seed (md5 IDs, no `random()`) |

**Measured stack:** #1014, #1015, #1016, #1017, the #1019 invariants, #1021 and the #1020 indexes ("before"), then `query_plans.sql` ("after").

**Rows:** 27000 history, 15000 installations. These include one device with 3,000 `cpu.load` readings, and the same device with 3,000 installations from one inventory snapshot, all observed at the same instant.

**Steady state:** the benchmark runs `VACUUM ANALYZE` after loading, as autovacuum would.

## 2. Representative queries

Every query runs as **`uad_tenant_reader` with `uad.tenant_id` set**, so the RLS policy is part of every plan. Pages use **keyset pagination** on a total order key: the next page starts after the previous page's last row. `OFFSET` is never used.

| Query | Purpose | Order | Page | Change |
|---|---|---|---|---|
| `authorized_timeline` | one attribute of one device with 3,000 readings, 24-hour window (1,440 rows), oldest first, by the #1021 stable order key | `observed_at, ingested_at, source_id, source_record_id, revision` | 50 | replaces the #1021 index (same name and key) with INCLUDE (history_id, value) for an ordered index-only scan |
| `many_installs` | installations of a device with 3,000 installs from one snapshot (all tied on observed_at), newest first | `observed_at DESC NULLS LAST, installation_id DESC` | 100 | replaces the #1020 index with one that adds installation_id as tie-breaker |
| `catalog_devices` | which devices in the tenant have one catalog release installed | `device_id, installation_id` | 50 | new partial index |
| `catalog_identifier_lookup` | shared catalog match by PCI identifier (no tenant data) | `identifier_id` | 1 | none: the #1016 unique key serves it |

## 3. Plans and latency, before and after

Recorded on PostgreSQL 16.16 in a throwaway container with `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)`, page 1, median of 5 runs. "Sorts N rows" counts the rows fed **into** a sort.

| Query | Before | After | Index after |
|---|---|---|---|
| `authorized_timeline` | Bitmap Heap Scan+Bitmap Index Scan+Sort; 89 blocks; sorts 1440 rows; 0.361 ms | Index Only Scan; 5 blocks; sorts 0 rows; 0.037 ms | `observation_history_device_order_idx` |
| `many_installs` | Incremental Sort+Index Scan; 89 blocks; sorts 3000 rows; 0.523 ms | Index Only Scan; 5 blocks; sorts 0 rows; 0.036 ms | `software_installations_tenant_device_observed_id_idx` |
| `catalog_devices` | Incremental Sort+Index Scan; 158 blocks; sorts 181 rows; 0.476 ms | Index Only Scan; 4 blocks; sorts 0 rows; 0.031 ms | `software_installations_tenant_catalog_idx` |
| `catalog_identifier_lookup` | Index Scan+Sort; 6 blocks; sorts 1 rows; 0.024 ms | Index Scan+Sort; 6 blocks; sorts 1 rows; 0.026 ms | `identifiers_namespace_value_key` |

**Why the changes:**

- **`authorized_timeline`:** the window holds 1,440 rows. The ordered scan of #1021's index needed a heap visit per row for `history_id`, so the planner read the whole window and sorted it. The same key with `INCLUDE (history_id, value)` gives an ordered index-only scan.
- **`many_installs`:** the snapshot ties 3,000 rows on `observed_at`. #1020's index left the tie unordered, so every page sorted the whole tie group. The index with `installation_id` as tie-breaker still serves #1020's `device_installations` shape (checked live), so it replaces #1020's index instead of adding a second one.
- **`catalog_devices`:** this query had no index. The new partial index covers only matched installations.

**Determinism:** a second full run gave identical plan nodes, indexes, block counts, sorted-row counts and pages. Latency is recorded but not asserted.

## 4. Budgets

| Budget | Value |
|---|---|
| node | no `Seq Scan` in an AFTER plan |
| sorting | no sort of more rows than one page |
| index | the AFTER plan uses the query's expected index |
| blocks | at most 40 shared blocks per page |
| semantics | page 1 and page 2 identical before and after, and equal to a superuser reference in the same order; the full keyset walk has no gap and no duplicate (`authorized_timeline` 1440, `many_installs` 3000, `catalog_devices` 183, `catalog_identifier_lookup` 1 rows) |
| tenant | the RLS predicate appears in every `user_data` plan; the other tenant gets 0 rows |

**Revised during the work, disclosed:**

- **The sort budget.** The first budget forbade every sort node, which was wrong for bounded top-N sorts, such as the 1-row identifier lookup. It is now "no sort of more rows than one page".
- **The sorted-rows metric.** It first counted the rows a sort *returns*, which hid the timeline's 1,440-row sort. It now counts the rows fed in. The stricter metric is what found the timeline problem.
- **The `many_installs` query.** It first ordered by `observed_at DESC`, which means `NULLS FIRST` and did not match the index's `DESC NULLS LAST`. Each query now carries its exact `ORDER BY`.

## 5. Tenant and pagination semantics are not traded away

- **RLS untouched.** No RLS setting, policy or grant is changed (static check). The RLS predicate stays in the plans (as a one-time filter, alongside the explicit tenant condition), and the other tenant still gets nothing.
- **Order key unchanged.** Keyset order keys are total and unchanged from before, so pages and full walks are identical before and after.
- **Rows without an observed time.** The timeline and installs queries page rows that have an observed time. Rows without one are paged separately, as in #1021.

## 6. Negative controls

| Mutation | Result |
|---|---|
| `many_installs` ordered by `observed_at DESC` (NULLS FIRST) | sorts 3,000 rows: fails |
| no catalog index | `catalog_devices` sorts 181 rows on another index: fails |
| RLS disabled on `software_installations` | the other tenant sees 100 and 50 rows; the RLS predicate is missing from the plan: fails |

## 7. Acceptance traceability

| Requirement | Sections | Evidence |
|---|---|---|
| Record latency and execution plans before and after | 3 | the before/after table, from `--report` |
| Do not trade away tenant semantics | 5, 6 | the RLS predicate in the plans; the other tenant gets 0 rows; the RLS-disabled control |
| Do not trade away pagination semantics | 4, 5 | pages and keyset walks identical before and after, and equal to the reference |
| Fixture benchmark for authorized timeline, catalog lookup and many installs (testing requirement) | 2, 3 | `authorized_timeline`, `catalog_devices`, `catalog_identifier_lookup`, `many_installs` |
| Expected output and negative controls, labelled synthetic (ST01) | 2, 6 | `queries.json`, `seed.sql` |

## 8. Open items

- **#1020's shape registry.** It still names `software_installations_tenant_device_observed_idx`, which this change replaces. Update it when the migrations are numbered in the #1018 release format, where production applies the index changes with `CREATE INDEX CONCURRENTLY`.
- **Partitioned history.** The partitioned history from #1022 is not switched over yet. Once it is, the timeline query should be measured against it.
- **Production scale.** Measure again on a restored copy at production scale before relying on these plans.
