# E14-09 bounded partition plan for observation history

- Work item: `UAD-E14-WP09-T01` ([#1022](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1022))
- Depends on: `UAD-E14-WP08-T01` (#1021), the [observation history](e14-08-history-records.md), on `main`
- Uses:
  - [#1019 invariants](e14-06-constraints-invariants.md): `ingested_at` bounds and finite times
  - #1081 retention engine: detach dry run
  - #1020 indexing rule: every index serves a named query shape
- Contract version: `1.0.0`
- Implementation: [`database/partition/observations/`](../../../database/partition/observations/)
- Fixtures: [`tests/fixtures/uad/e14/partition/observations/scenario.json`](../../../tests/fixtures/uad/e14/partition/observations/scenario.json) (synthetic)

## Path mapping

The work item names `db/partition/observations/`. This repository has no top-level `db/` directory: PostgreSQL work lives under `database/` ([database/README.md](../../../database/README.md)), and the pre-flight audit rejects new `db/` paths. So:

| Work item path | Repository path |
|---|---|
| `db/partition/observations/` | `database/partition/observations/` |

## 1. Scope

This contract evaluates a bounded partition plan for high-volume observation history. `partition_observations.sql` creates `user_data.observation_history_monthly`, the partitioned form of #1021's `observation_history`, next to it for evaluation. Switching ingest and reads over is a later, separate migration.

| File | Purpose |
|---|---|
| `partition_observations.sql` | the partitioned table, the revision trigger, append-only triggers, RLS, the rollover function, the observed-time window function, grants |
| `partition_observations_rollback.sql` | drops the table, its partitions, any detached monthly partitions, and the functions |
| `verify_db_partition_observations.py` | static checks; the live run (rollover, late event, pruning, policy parity, tenant access, detach dry run and one real detach); reuses the psql runner of `database/architecture/storage/verify_storage.py` |
| `test_db_partition_observations.py` | pytest; the live test is skipped unless `UAD_TEST_PG_CONTAINER` or `UAD_TEST_PG_DSN` is set |

## 2. Layout: monthly ranges on ingest time

- **Partition key:** `PARTITION BY RANGE (ingested_at)`, one partition per calendar month in UTC, named `observation_history_mYYYY_MM`.
- **Why ingest time.** `ingested_at` is server time: never NULL, and bounded to [2020-01-01, now() + 5 minutes] by #1019 and by the table's own CHECK. `observed_at` cannot be the key: it may be NULL or skewed far into the past or future (#251), which would force an unbounded catch-all partition.
- **Bounded rollover.** `user_data.ensure_observation_history_partitions(from, through)` creates the missing months, is idempotent, and refuses months before 2020-01 or more than 2 months ahead. It is `SECURITY DEFINER`, owned by `uad_migrator`, and not executable by `PUBLIC`.
- **There is no DEFAULT partition.** A row whose month has no partition is refused (`23514`, "no partition of relation"), so rollover must run ahead of time. Nothing silently lands in a catch-all.
- **Retention alignment.** Rows age in #1081 by their creation (ingest) time, so a whole month becomes expirable at once.

## 3. Late arrivals are explicit

The stored generated column `late` is true when either:

- the source gave no observed time; or
- ingest is more than 7 days after the observed time; or
- the observed time is more than 1 day after ingest (a clock ahead).

A late row is stored in the partition of its **ingest** month, like every row. Observed-time windows use `user_data.observation_history_observed_between(tenant, device, from, to)`, which has two branches:

- **Non-late rows:** `NOT late`, with `ingested_at` in [from − 1 day, to + 7 days) and `observed_at` in [from, to). By the definition of `late`, every non-late row observed in the window was ingested in that range, so this branch is **pruned**.
- **Late rows:** `late`, with `observed_at` in [from, to), read from the partial index `observation_history_monthly_late_idx` on each partition, never by a sequential scan.

Rows without an observed time are never in an observed-time window, the same rule as #1021.

## 4. Pruning is required for time-window queries

Every time-window query must carry an `ingested_at` bound: either an ingest window directly, or the derived bound in the non-late branch above. The live verifier checks `EXPLAIN`:

| Query | Partitions scanned |
|---|---|
| ingest window 2026-02-01 to 2026-03-01 | `observation_history_m2026_02` only |
| observed window 2026-01-01 to 2026-02-01, non-late branch | `observation_history_m2026_01`, `observation_history_m2026_02` only |
| the same window, late branch | the partial late index only (no sequential scan) |

The negative control removes the ingest bound: the branch then scans all five partitions, and the check fails.

## 5. Tenant access controls across partitions

**Partitions do not inherit RLS.** Enablement and policies belong to each table. A query through the parent uses the parent's policies, but a partition queried directly uses only its own. The live run demonstrates this: a partition attached without its own RLS, once granted, shows tenant B's row to a reader in tenant A. The plan prevents it in three ways:

- **Policy parity.** The parent and every partition created by the rollover function have RLS enabled and forced, and the identical `tenant_isolation` policy (`USING` and `WITH CHECK`). The live run compares them in `pg_policies`.
- **No grants on partitions.** Runtime roles get privileges on the parent only (`INSERT` for ingest, `SELECT` for the tenant reader). A direct read of a partition is denied.
- **Detached partitions keep forced RLS.** A detached partition keeps its forced RLS and gets no grants.

Through the parent, tenant B sees none of tenant A's rows.

## 6. Keys, revisions and append-only

- **Keys include the partition key.** PostgreSQL requires a unique key on a partitioned table to include the partition key. The primary key is therefore `(tenant_id, history_id, ingested_at)`. #1021's revision key `(tenant_id, source_id, source_record_id, attribute, revision)` and its self-referencing supersession foreign key cannot be declared.
- **A trigger replaces them.** The `BEFORE INSERT` trigger `observation_history_monthly_revision` takes an advisory lock per source record and attribute, refuses duplicate revisions and duplicate history IDs (`23505`), requires the superseded row to exist (`23503`), and requires the same source record, attribute and device, the previous revision, and a transaction time that isn't earlier.
- **Append-only.** #1015's `reject_history_rewrite()` refuses UPDATE and DELETE (a row trigger, cloned onto every partition) and TRUNCATE (a statement trigger on the parent, plus one per partition, because statement triggers are not cloned).
- **Foreign keys to devices and raw envelopes** stay tenant-qualified, and partitions inherit them.

## 7. Safe detach aligned with retention

The **detach dry run** classifies every partition with the #1081 engine (tenant policies, legal holds) and detaches nothing:

| Verdict | When |
|---|---|
| `partition range not closed` | the month's upper bound is after now |
| `legal hold` | any row is held |
| `rows within retention` | any row is still retained |
| `all rows expired` | detachable |

In the scenario (60-day TTL, clock 2026-04-20, a hold on one February row): January is detachable, February is held, March is retained, and April and June are not closed. The live run then detaches January for real: the parent no longer returns its rows, and the detached table keeps forced RLS and no grants.

In production, `DETACH PARTITION … CONCURRENTLY` runs outside a transaction through the #1018 runner. A detached month is backed up (#1082) before it is dropped. There is no archive schema, because the platform has exactly three schemas.

## 8. Acceptance traceability

| Requirement | Sections | Evidence |
|---|---|---|
| Require pruning for time-window queries | 4 | the live `EXPLAIN` checks; the negative control without the ingest bound |
| Explicit handling of late arrivals | 3 | the `late` column; the late event observed in January and ingested in March is returned by the January window; negative control without the late branch |
| Preserve tenant access controls | 5 | policy parity on every partition; direct partition read denied; the RLS leak demonstration; tenant B sees 1 row and tenant A 9 through the parent |
| Ephemeral partition rollover (testing requirement) | 2 | four months created, idempotent, bounded; a missing month refused, then accepted after rollover |
| Late event (testing requirement) | 3 | `mar-late-event`, `mar-clock-ahead`, `feb-no-time` |
| Policy parity (testing requirement) | 5 | `policy_parity()`; negative control without per-partition RLS |
| Detach dry run (testing requirement) | 7 | `detach_dry_run()` with all four verdicts, then one real detach |

## 9. Open items

- **Switch-over.** Moving ingest and reads from `observation_history` to the partitioned table, and copying the existing rows, is a later migration.
- **Thresholds.** The 7-day and 1-day lateness thresholds are provisional. Measured arrival delays should set them, and changing them means rewriting the stored column.
- **Scheduling.** The alpha live-lab ingest worker (`serve-ingest-worker` in `services/runtime/pg_backend.py`) calls the rollover function as `uad_migrator` at start and then hourly, for the current month through two months ahead (the window of the 0008 seed), and logs a failed run without stopping. A deployment whose worker cannot `SET ROLE uad_migrator` still needs its own scheduled rollover; alerting when rollover has not run belongs to operations.
- **Uniqueness by trigger.** The revision uniqueness is enforced by a trigger with an advisory lock, not by a constraint. A bulk load that bypasses triggers would also bypass it.
