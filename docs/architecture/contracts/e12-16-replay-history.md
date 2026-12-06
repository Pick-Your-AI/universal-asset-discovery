# E12-16 replay into isolated projection versions

- Work item: `UAD-E12-WP16-T01` ([#908](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/908)); subtasks ST01 (#933, fixtures) and ST02 (#934, checks)
- Depends on: #858 (provenance lineage, [e12-06-provenance-lineage.md](e12-06-provenance-lineage.md)), on `main`
- Also builds on, all on `main` and unchanged by this work:
  - #857 canonical normalizer ([e12-05-normalize-canonical.md](e12-05-normalize-canonical.md))
  - #856 envelope validation ([e12-04-validate-envelope.md](e12-04-validate-envelope.md)): its passive-only control keys
- Contract version: `1.0.0`
- Implementation: [`services/ingest/replay/history/`](../../../services/ingest/replay/history/)

## Path mapping

ST01 names `tests/fixtures/uad/e12/replay/history/` for the fixtures, and ST02 names `tests/contracts/uad/e12/replay/history/` for the checks. Neither directory exists. As assigned, both live next to the code:

| Work item path | Repository path |
|---|---|
| `tests/fixtures/uad/e12/replay/history/` | `services/ingest/replay/history/replay-history-fixtures.json` |
| `tests/contracts/uad/e12/replay/history/` | `services/ingest/replay/history/test_ingest_replay_history.py` |

## 1. Scope

A replay re-runs normalization and lineage over a pinned set of raw observations, or of sanitized observations a data owner approved, and writes the result to an **isolated projection version**. It never touches the live projection, and it starts no work on any device.

| File | Purpose |
|---|---|
| `replay_history.py` | `ReplaySpec`, `input_digest()`, `plan()` (pure), `replay()` (batched, checkpointed), `output_digest()`, `ProjectionStore` (SQLite reference store) |
| `test_ingest_replay_history.py` | runs every fixture case, plus the negative controls |
| `replay-history-fixtures.json` | 17 synthetic input items, the pinned spec, the expected statuses, counts and output digest, and 20 cases |
| `__init__.py` | package marker |

## 2. The pinned replay: `ReplaySpec`

| Field | Meaning |
|---|---|
| `tenant_id` | only this tenant's items are in scope |
| `window_start`, `window_end` | `ingested_at` in `[window_start, window_end)`; the end is exclusive |
| `input_digest` | `input_digest(items)`: SHA-256 over the sorted canonical items. It does not depend on item order. Any change to the input after pinning refuses the replay (`input_not_pinned`) |
| `normalizer_version` | must be an available #857 version (`1.0.0`), else `normalizer_version_unavailable` |
| `schema_versions` | accepted envelope schema versions; must be supported (`1.0.0`), else `schema_version_unsupported` |
| `projection_version` | target; must match `^replay-[a-z0-9][a-z0-9-]{0,62}$`, so `live` can never be a target (`projection_version_not_isolated`) |
| `batch_size` | rows per committed batch, 1 to 500 (provisional, not measured) |
| `approvals` | approval IDs of sanitized inputs a data owner approved for this replay; pinned like the input, because they decide which sanitized items are projected |

`input_fingerprint()` hashes every field that decides the output: all of them except `projection_version` and `batch_size`.

**Each input item** is `{"source_class": "raw" | "sanitized", "approval_id": ..., "envelope": {...}}`. A sanitized item is replayed only if its `approval_id` is in the spec's `approvals`, otherwise `sanitized_not_approved`. Raw items need no approval.

## 3. Determinism and lineage

`plan(spec, items, approvals)` is a pure function and reads no clock:

1. **Select.** Keep in-scope items (tenant and window). Out-of-scope items get no status.
2. **Order.** Sort by `(ingested_at, source_id, source_record_id, raw digest, canonical item)`. This is a total order: items tied on the first four fields are ordered by their content, never by input order.
3. **Give each item one status:**
   - `sanitized_not_approved`;
   - `schema_mismatch`;
   - `passive_only` (workload control keys from #856 anywhere in `raw_value` or `normalized_value`);
   - `duplicate` (same source record and same content as an earlier one, by the #251/#854 content rule: `raw_value`, `raw_ref`, `normalized_value`, `observed_at`, `payload_schema`);
   - `conflict` (same source record with other content, including the same raw value with another `normalized_value`: the first in replay order is kept, never overwritten, as in #858);
   - `lineage_failed` (for example a missing `observed_at`, which is reported, never invented);
   - `normalize_failed`;
   - `projected`.
4. **Build the row.** Every projected row holds:
   - the #857 typed observation and catalog projection, with the #858 attributable lineage added as `provenance`;
   - the full #858 lineage record;
   - a `replay` block: contract version, `input_fingerprint`, `input_digest`, `normalizer_version`, the pinned `approvals`, `source_class`, `approval_id`.

`output_digest(rows)` hashes the rows sorted by key and does not include the projection version. **The same pinned input and versions therefore give the same output digest in every projection version**, whatever the input order or batch size.

## 4. Checkpoint and restart

- **One transaction per batch.** `replay()` writes rows in batches. Each batch's rows and the checkpoint's `next_row` commit in one SQLite transaction (`BEGIN IMMEDIATE`, WAL, `synchronous = FULL`). A fault inside a batch rolls that batch back.
- **Resume.** A later `replay()` with the same `input_fingerprint` resumes at `next_row`. The plan is pure, so the remaining rows are the same as in an uninterrupted run.
- **Refusals.** A different spec on a version that has a checkpoint is refused (`checkpoint_spec_mismatch`). Rows without a checkpoint are refused (`projection_version_not_empty`).
- **Completion.** At the end, the checkpoint is marked `complete`. Replaying the same spec again writes nothing (`already_complete`).

## 5. No outbound workload

- **No outbound code.** `replay_history.py` imports no network, process or queue code. It loads only the #857 normalizer, the #858 lineage module and the #856 control-key list, and writes only to the projection store.
- **No workload in the output.** Records that carry workload control keys are not projected.
- **Tests.** With `socket.create_connection`, `socket.socket.connect`, `subprocess.Popen` and `urllib.request.urlopen` made to raise, a full replay completes with zero such calls. No row contains a control key.

## 6. Expected plan for the fixture (ST01)

Spec: tenant A, window 2026-03-01T00:00Z to 2026-03-02T00:00Z, normalizer `1.0.0`, schema `1.0.0`, batch size 2, approvals `appr-synthetic-1`.

- **Item 16** repeats item 1's envelope as an approved sanitized input. It ties with item 1 on the first four sort fields; the canonical item breaks the tie, so the kept row is the same for any input order.
- **Item 17** has item 3's raw value with another `normalized_value`, so it is a conflict, not a duplicate.

| # | Record | Status |
|---|---|---|
| 1 | `replay-0001` | `projected` |
| 2 | `replay-0001` | `duplicate` |
| 3 | `replay-0001` | `duplicate` |
| 4 | `replay-0002` | `projected` |
| 5 | `replay-0003` | `projected` |
| 6 | `replay-0003` | `conflict` |
| 7 | `replay-0004` | `projected` |
| 8 | `replay-0005` | `projected` |
| 9 | `replay-0006` | `projected` |
| 10 | `replay-0007` | `projected` |
| 11 | `replay-0008` | `sanitized_not_approved` |
| 12 | `replay-0009` | `schema_mismatch` |
| 13 | `replay-0002` | `conflict` |
| 14 | `replay-0012` | `passive_only` |
| 15 | `replay-0013` | `lineage_failed` |

**Out of scope:** `replay-0014` (tenant B) and `replay-0015` (ingested exactly at `window_end`).

**Totals:** 7 rows, output digest `sha256:437ee3d558bb59ccab72a2dceeefab8d443340d7e688b6a7077a6b79205911b5`.

## 7. Cases

Every case is in the fixture with an explicit expected result, and the suite runs each one.

| Case | Run | Expected |
|---|---|---|
| `full-replay` | replay into replay-synthetic-a | rows_written = 7, batches_committed = 4, output_digest = the pinned output digest, store_rows = 7 |
| `dry-run` | dry_run=True | rows_written = 0, store_rows = 0, checkpoint = null, output_digest = the pinned output digest |
| `nonmatching-schema-record` | item replay-0009 has schema_version 2.0.0 | status = "schema_mismatch", projected = false |
| `nonmatching-schema-spec` | spec pins schema_versions [2.0.0] | refused = "schema_version_unsupported", store_rows = 0 |
| `interrupted-window-stop` | stop after 1 committed batch, then resume with the same spec | rows_after_stop = 2, resumed_from_row = 2, output_digest = the pinned output digest, store_rows = 7 |
| `interrupted-window-fault-inside-batch` | fault inside batch 1 after its rows are inserted, then resume | rows_after_fault = 2, resumed_from_row = 2, output_digest = the pinned output digest, store_rows = 7 |
| `resume-with-other-spec` | after the stop, resume with another window into the same version | refused = "checkpoint_spec_mismatch" |
| `resume-with-other-approvals` | after the stop, resume with no approvals into the same version | refused = "checkpoint_spec_mismatch" |
| `duplicate-replay-same-version` | replay the completed spec again | already_complete = true, rows_written = 0, store_rows = 7 |
| `duplicate-replay-other-version` | same pinned input and versions into replay-synthetic-b | output_digest = the pinned output digest, store_rows = 7 |
| `duplicate-record-in-input` | replay-0001 appears twice with identical content | status_second = "duplicate", rows_for_key = 1 |
| `conflicting-record-in-input` | replay-0002 appears again with other raw content, ingested later | status_second = "conflict", kept_raw_value = {"gpu_mem_mb": 8192} |
| `input-order-does-not-matter` | items reversed | output_digest = the pinned output digest |
| `tie-in-sort-key` | item 1 and item 16 tie on the sort key; items reversed | output_digest = the pinned output digest, kept_source_class_for_replay-0001 = "sanitized" |
| `same-raw-other-normalized-value` | item 17 repeats item 3's raw value with another normalized_value | status_second = "conflict" |
| `live-target-refused` | projection_version live | refused = "projection_version_not_isolated" |
| `unpinned-input-refused` | one item changed after pinning | refused = "input_not_pinned" |
| `unavailable-normalizer-refused` | normalizer_version 9.9.9 | refused = "normalizer_version_unavailable" |
| `invalid-window-refused` | window_start after window_end | refused = "invalid_window" |
| `no-outbound-workload` | full replay with sockets, subprocesses and urlopen made to raise | outbound_calls = 0, output_digest = the pinned output digest |

## 8. Negative controls

Each mutation removes one guard from a copy of the module, and the test shows the result changes.

| Removed guard | Effect |
|---|---|
| ordering by key | reversed input gives other statuses |
| batch and checkpoint in one transaction | a fault inside a batch leaves its rows behind |
| checkpoint fingerprint check | resuming with another window mixes two replays into one version |
| isolation pattern | `live` becomes a target |
| passive-only check | the record with `run_benchmarks` is projected |
| canonical-item tiebreak | the kept row for `replay-0001` depends on input order |
| approvals in the fingerprint | a resume with other approvals is not refused and mixes two plans into one version |

## 9. Acceptance traceability

| Requirement | Evidence |
|---|---|
| Same pinned input and version give the same output | `test_plan_matches_the_expected_statuses_counts_and_output_digest`; `duplicate-replay-other-version`; `input-order-does-not-matter`; `tie-in-sort-key`; `unpinned-input-refused` |
| With lineage | `test_every_row_carries_lineage_and_the_pinned_replay_inputs` |
| No outbound workload | `no-outbound-workload`; `test_module_imports_no_network_process_or_queue_code`; the `passive_only` record |
| Checkpoint supports restart | `interrupted-window-stop`, `interrupted-window-fault-inside-batch`, `resume-with-other-spec`, `resume-with-other-approvals`; restart across a new store connection |
| Dry run, nonmatching schema, interrupted window and duplicate replay (testing requirement) | `dry-run`, `nonmatching-schema-record`, `nonmatching-schema-spec`, the interrupted cases, `duplicate-replay-same-version`, `duplicate-replay-other-version`, `duplicate-record-in-input` |
| Expected output and negative controls, labelled synthetic (ST01) | the fixture (`"synthetic": true`), sections 6 to 8 |

## 10. Open items

- **Durable store.** The projection store is SQLite. Production per-version projection tables in `user_data`, with RLS, are a follow-up, as is promoting a verified replay version to live (an explicit, separate operation).
- **Approvals.** The approval IDs for sanitized inputs are pinned in the spec by the caller. Their source of truth belongs to the redaction and approval work items.
- **Dead-letter replay.** Replay of quarantined dead-letter items is a separate contract and is not on `main`.
- **Measured bounds.** The batch-size bound is provisional.
