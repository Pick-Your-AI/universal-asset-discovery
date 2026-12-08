# E14-08 time-versioned observation history contract

- Work item: `UAD-E14-WP08-T01` ([#1021](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1021))
- Depends on: `UAD-E14-WP02-T01` (#1015), [user_data tables](e14-02-user_data-tables.md), merged on `main`
- Compatible with: the [#1019 invariants](e14-06-constraints-invariants.md); the live run applies them first
- Contract version: `1.0.0`
- Implementation: [`database/history/records/`](../../../database/history/records/)
- Fixtures: [`tests/fixtures/uad/e14/history/records/timeline.json`](../../../tests/fixtures/uad/e14/history/records/timeline.json) (synthetic)

## Path mapping

The work item names `db/history/records/`. This repository has no top-level `db/` directory: PostgreSQL work lives under `database/` ([database/README.md](../../../database/README.md)), and the pre-flight audit rejects new `db/` paths. So:

| Work item path | Repository path |
|---|---|
| `db/history/records/` | `database/history/records/` |

## 1. Scope

This contract persists time-versioned observations with separate observed and ingest times, in `user_data.observation_history`. The table applies after #1014 `storage.sql` and #1015 `user_data_tables.sql`, and complies with the #1019 invariants.

| File | Purpose |
|---|---|
| `history_records.sql` | the table, the supersession trigger, the append-only triggers (reusing #1015's `user_data.reject_history_rewrite()`), the stable-order view, the as-of function, RLS, grants |
| `history_records_rollback.sql` | drops what it created; the #1015 function stays |
| `verify_db_history_records.py` | static checks; the live bitemporal run; reuses the psql runner of `database/architecture/storage/verify_storage.py` |
| `test_db_history_records.py` | pytest; the live test is skipped unless `UAD_TEST_PG_CONTAINER` or `UAD_TEST_PG_DSN` is set |

## 2. Two times

| Time | Column | Meaning |
|---|---|---|
| valid time | `observed_at` | when the source says the fact held; NULL when the source gave no time, never filled in |
| transaction time | `ingested_at` | when the platform recorded it; bounded by #1019 (2020-01-01 to now() + 5 minutes) |

Both columns have finite CHECKs (`observation_history_observed_at_finite` and `observation_history_ingested_at_finite`, named as in #1019).

A value the source reported as unknown is JSON `null` in `value`. It is still a stored fact, never a missing row.

## 3. Late arrival and supersession preserve original provenance

The table is append-only: `UPDATE`, `DELETE` and `TRUNCATE` are refused (`42501`).

- **Late arrival.** An observation that arrives after later-observed ones is a new row. Its `observed_at` places it in valid time, and no other row changes.
- **Supersession.** A correction from the same source is a new row with `revision = n + 1` and `supersedes_history_id` naming revision `n`. The trigger `observation_history_supersession` requires:
  - the same `source_id`, `source_record_id`, `attribute` and `device_id`;
  - exactly the previous revision;
  - `ingested_at` not earlier than the superseded row.

  Revision 1 supersedes nothing (CHECK). Two rows cannot share a revision (`observation_history_revision_key`), so two concurrent corrections cannot both become revision `n + 1`.
  The trigger function is `SECURITY DEFINER` with a pinned `search_path`, so it runs as its owner `uad_migrator` and reads history past the caller's grants; `uad_migrator`'s `BYPASSRLS` is what carries that read through the forced tenant policy, so the function must stay owned by that role. It revokes `EXECUTE` from `PUBLIC`; PostgreSQL checks `EXECUTE` when the trigger is created, not on each insert, so `uad_ingest_writer` keeps working without the grant. The partitioned counterpart `check_monthly_history_revision` follows the same rule.
- **Provenance.** Every row keeps its own `envelope_id`, through a tenant-qualified foreign key to `user_data.raw_envelopes`, and its own times, collector version and schema version. The superseded row keeps its value, envelope and times.

## 4. Stable ordering

History order is `observed_at ASC NULLS LAST, ingested_at, source_id, source_record_id, attribute, revision`, in the view `user_data.observation_history_ordered`, which also marks `is_current`.

- **Unique key.** That key is unique per tenant and device, so the order is total. It never depends on insert order, physical row order or the query plan.
- **Ties across two sources.** Equal `observed_at` is decided by `ingested_at`. Equal `observed_at` and `ingested_at` is decided by `source_id`.
- **Unknown times last.** Rows without an observed time come last.

## 5. Bitemporal as-of

`user_data.observation_history_as_of(tenant, device, valid_at, known_at)`:

1. For each source record and attribute, take the latest revision with `ingested_at <= known_at`.
2. Of those, return the rows with `observed_at <= valid_at`, in the stable order.

A row without an observed time is never assumed to be valid at `valid_at`. The function is `SECURITY INVOKER`, so RLS applies.

## 6. Synthetic timeline and ties across two sources

One device, attribute `cpu.logical_processors`, on 2026-02-01 UTC. The sources are BOINC (`b418a908-…`) and Folding@home (`cd62f310-…`).

| Event | Source | Record | Rev | Supersedes | Observed | Ingested | Value | Note |
|---|---|---|---|---|---|---|---|---|
| `e1` | boinc | `boinc-r1` | 1 |  | 10:00 | 10:01 | 8 |  |
| `e2` | fah | `fah-r1` | 1 |  | 10:00 | 10:02 | 8 |  |
| `e3` | boinc | `boinc-r2` | 1 |  | 12:00 | 12:01 | 16 |  |
| `e4` | fah | `fah-r0` | 1 |  | 09:00 | 13:00 | 4 | late arrival |
| `e5` | boinc | `boinc-r2` | 2 | e3 | 12:00 | 14:00 | 12 | correction of e3 |
| `e6` | fah | `fah-r3` | 1 |  | NULL | 15:00 | 8 | source gave no time |
| `e7` | boinc | `boinc-r4` | 1 |  | 16:00 | 16:01 | 8 | full tie with e8 |
| `e8` | fah | `fah-r4` | 1 |  | 16:00 | 16:01 | 8 | full tie with e7 |
| `e9` | fah | `fah-r5` | 1 |  | 17:00 | 17:01 | null | source reported the value as unknown |

- **Expected history order:** e4, e1, e2, e3, e5, e7, e8, e9, e6.
- **Expected current timeline:** e4, e1, e2, e5, e7, e8, e9, e6 (e3 is superseded by e5).
- **Provenance after the correction:** e3 keeps value 16, revision 1, ingest time 12:01 and its own envelope.

| Known at | Valid at | Rows | Why |
|---|---|---|---|
| 12:30 | 23:59 | e1, e2, e3 | before the late arrival and the correction |
| 14:30 | 23:59 | e4, e1, e2, e5 | late arrival known; e5 replaces e3 |
| 14:30 | 09:30 | e4 | what was true at 09:30, as known at 14:30 |
| 12:30 | 09:30 | none | at 12:30 nothing observed by 09:30 was known yet |
| 23:59 | 23:59 | e4, e1, e2, e5, e7, e8, e9 | e6 has no observed time, so it is never assumed valid |

**Two insertion orders.** The timeline is loaded once in arrival order and once shuffled (`e9, e8, e7, e6, e4, e2, e1, e3, e5`). Both must give the same results.

**Plan independence.** Every readout runs twice: with the default plan, and with index, bitmap and index-only scans disabled. Both must agree.

**Tie block.** A separate device gets 30 full ties (the same observed and ingest time) from both sources, inserted in reverse. Their positions must follow `source_id`, then `source_record_id`.

## 7. Negative cases

Each case runs after the arrival-order load, in a rolled-back transaction, and the live verifier matches the SQLSTATE and the constraint name or message exactly.

| Case | Expected |
|---|---|
| `revision-skips-a-number` | SQLSTATE `23514`, message contains `does not follow` |
| `supersedes-another-source-record` | SQLSTATE `23514`, message contains `same source record` |
| `supersedes-on-another-device` | SQLSTATE `23514`, message contains `same source record, attribute and device` |
| `second-revision-2-of-the-same-record` | SQLSTATE `23505`, constraint `observation_history_revision_key` |
| `revision-2-without-supersedes` | SQLSTATE `23514`, constraint `observation_history_first_revision_supersedes_nothing` |
| `correction-ingested-before-the-original` | SQLSTATE `23514`, message contains `ingested before` |
| `infinite-observed-time` | SQLSTATE `23514`, constraint `observation_history_observed_at_finite` |
| `envelope-of-another-tenant` | SQLSTATE `23503`, constraint `observation_history_envelope_id_tenant_id_fkey` |
| `rewrite-of-history-is-refused` | SQLSTATE `42501`, message contains `append-only` |
| `delete-of-history-is-refused` | SQLSTATE `42501`, message contains `append-only` |

## 8. Acceptance traceability

| Requirement | Sections | Evidence |
|---|---|---|
| Late arrival preserves original provenance | 3, 6 | e4 placed by valid time; other rows unchanged; as-of before and after it is known |
| Supersession preserves original provenance | 3, 6 | e5 supersedes e3; e3's value, envelope and times unchanged; the supersession negative cases |
| History uses stable ordering | 4, 6 | identical results for two insertion orders and two plans; the 30-row tie block |
| Synthetic bitemporal timeline and ties across two sources (testing requirement) | 6 | the timeline table, the as-of table, the e1/e2 and e7/e8 ties, the tie block |
| Expected output and negative controls, labelled synthetic (ST01) | 6, 7 | `timeline.json` |

## 9. Open items

- **Corrected re-sends.** `user_data.raw_envelopes` (#1014) is unique on `(tenant_id, source_id, source_record_id)`, so a corrected re-send of the same source record cannot be stored as its own envelope under the same record ID. The fixture gives correction envelopes a revision-qualified record ID (`;rev=2`). This should be reconciled with the revision model of the #853 pipeline.
- **Envelopes without an observed time.** `user_data.raw_envelopes.observed_at` (#1014) is `NOT NULL`, while #251 allows an unknown observed time. In the fixture, the envelope of the event without a time carries the ingest time, and the history row keeps NULL.
- **Projections.** Projection from `observation_history` into `user_data.observations` (current values) belongs to the ingest pipeline work.
