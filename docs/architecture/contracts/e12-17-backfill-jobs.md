# E12-17 bounded backfill jobs

- Work item: `UAD-E12-WP17-T01` ([#909](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/909)); subtasks ST01 (#935, fixtures) and ST02 (#936, checks)
- Depends on: #908 (replay, [e12-16-replay-history.md](e12-16-replay-history.md)), on `main`
- Also builds on, all on `main` and unchanged by this work:
  - #904 durable queue ([e12-12-queue-durable.md](e12-12-queue-durable.md))
  - #859 idempotency ([e12-07-dedup-idempotency.md](e12-07-dedup-idempotency.md))
- Contract version: `1.0.0`
- Implementation: [`services/ingest/backfill/jobs/`](../../../services/ingest/backfill/jobs/)

## Path mapping

ST01 names `tests/fixtures/uad/e12/backfill/jobs/` and ST02 names `tests/contracts/uad/e12/backfill/jobs/`; neither exists. As assigned, both live next to the code:

| Work item path | Repository path |
|---|---|
| `tests/fixtures/uad/e12/backfill/jobs/` | `services/ingest/backfill/jobs/backfill-jobs-fixtures.json` |
| `tests/contracts/uad/e12/backfill/jobs/` | `services/ingest/backfill/jobs/test_ingest_backfill_jobs.py` |

## 1. Scope

A backfill brings a source's history for one tenant and time window **into** ingestion, through the #904 durable queue. A #908 replay re-projects what ingestion already holds; a backfill never writes projections.

| File | Purpose |
|---|---|
| `backfill_jobs.py` | `BackfillApproval`, `BackfillJob`, `check()`, `plan()` (the dry run), `run()` (enqueue or resume), `ProgressStore` (SQLite: job state, per-period progress and the stored record payloads), `envelope_id()` |
| `test_ingest_backfill_jobs.py` | runs every fixture case against the real #904 queue, plus the negative controls |
| `backfill-jobs-fixtures.json` | a synthetic source of four daily periods (one missing), one held newer observation, the approval and jobs, the expected counts and 20 cases |
| `__init__.py` | package marker |

## 2. Bounds: the owner's approval

A job runs only under a `BackfillApproval`.

| Field | Rule |
|---|---|
| `approved_by` | must hold the `owner` role in `tenant_id`, else `approval_not_by_owner` |
| `tenant_id`, `source_namespace` | the job fetches and enqueues for this tenant and namespace only |
| `window_start`, `window_end` | the job's window must lie inside, else `window_outside_approval`; both ISO-8601 UTC, end exclusive |
| `max_records` | cumulative over every job, resume and retry under this approval: the records already stored for it plus the dry run's `enqueue` count must not exceed it, else `exceeds_approved_volume` (ceiling 1,000,000, provisional) |
| `max_records_per_period` | no period may enqueue more, else `exceeds_period_ceiling` |
| `allow_older_than_current` | default `false`; see section 4 |

A `BackfillJob` names its approval, its window and a period length, with at most 366 periods (provisional). Every refusal happens before anything is enqueued or recorded.

## 3. Dry run before enqueue

`plan()` fetches every period still to do and gives each record one outcome, writing nothing:

| Outcome | Meaning |
|---|---|
| `enqueue` | will be enqueued |
| `already_enqueued` | its envelope ID is already in the queue (an earlier or overlapping backfill) |
| `newer_exists` | older than a held observation of the same device and field (section 4) |
| `duplicate_in_source` | the source returned the same record twice |
| `outside_period` | the source returned a record observed outside the requested period |

The report also counts `missing_periods`, `older_than_current_enqueued` and `approval_used_before` (records already stored under the approval), and carries a `plan_digest` over the job, the approval, every period's outcomes and that used count.

`run()` refuses without a dry-run report (`dry_run_required`). It re-plans and refuses if the digest differs (`dry_run_stale`), so **the counts the owner reviewed are exactly what gets enqueued**. A resume has its own dry run: `plan(..., progress)` covers the pending periods only.

**Payloads.** The #904 queue carries identifiers only; its contract maps `raw_receipts` to the raw envelope table. So before each `enqueue`, `run()` stores the record (tenant, namespace, #859 idempotency key and the source record) in `backfill_payloads`, keyed by envelope ID (`INSERT OR IGNORE`). Every queued message therefore has its payload, whose digest is the receipt's `raw_sha256` (tested).

**Envelope IDs.** Each is a UUIDv5 of the #859 tenant-scoped idempotency key and canonical payload digest. The same record always gets the same envelope ID, and another tenant's identical record gets a different one. The queue's `enqueue` is idempotent on it.

## 4. No overwrite of newer observations, by default

- **Skipped by default.** A record observed before the latest observation already held for the same `(tenant_id, device_id, source_namespace, field_name)` is `newer_exists` and is not enqueued.
- **Only with explicit approval.** Only an approval with `allow_older_than_current = true` enqueues such records, and the dry run counts them as `older_than_current_enqueued`.
- **Scoped per source namespace.** Observations from different sources are distinct facts (#858, #903). A backfill from one source does not hide another source's history.

## 5. Resumable progress, cancel and resume

- **Checkpoint per period.** `ProgressStore` keeps the job's state (`running`, `cancelled`, `complete`, `complete_with_gaps`) and one row per finished period (`done` or `missing`). A period is marked done after its records are enqueued.
- **Crash between enqueue and checkpoint.** The resumed dry run re-plans that period. Its records are then `already_enqueued` and are not enqueued again; were they, the queue would return the same messages.
- **Cancel.** `cancel()` takes effect at the next period boundary. `run()` on a cancelled job resumes at the first period not done.
- **Same definition required.** A resume with a changed job or approval is refused (`job_definition_changed`).
- **Completion.** A `complete` job is not run again.

## 6. Missing source period

If the source has no data retained for a period (`PeriodMissing`):
- the period is recorded as `missing`, never as done;
- the job ends `complete_with_gaps`, and the report lists the missing periods;
- a later dry run and run retry **only** the missing periods. When the source has them, the job becomes `complete`.

## 7. Expected dry run for the fixture (ST01)

Full job, 2026-01-01 to 2026-01-05, daily periods; the held observation is `os_name` of device A at 2026-01-10.

| Count | Value |
|---|---|
| `enqueue` | 6 |
| `already_enqueued` | 0 |
| `newer_exists` | 1 |
| `duplicate_in_source` | 1 |
| `outside_period` | 1 |
| `missing_periods` | 1 |
| `older_than_current_enqueued` | 0 |
| `approval_used_before` | 0 |

Per period: 0 and 1 enqueue 2 each, 2 (2026-01-03) is missing, 3 enqueues 2.

## 8. Cases

Every case is in the fixture with an explicit expected result, and the suite runs each one.

| Case | Run | Expected |
|---|---|---|
| `dry-run-counts-before-enqueue` | plan() on the full job | counts = the expected dry-run counts, queue_receipts = 0, job_state = null |
| `run-without-dry-run` | run() with no dry-run report | refused = "dry_run_required", queue_receipts = 0 |
| `stale-dry-run` | dry run, then the source gains a record in period 0, then run() | refused = "dry_run_stale", queue_receipts = 0 |
| `full-run` | dry run, then run() | enqueued = 6, state = "complete_with_gaps", missing_now = [2], queue_receipts = 6 |
| `no-overwrite-of-newer-by-default` | bf-0004 (os_name 2026-01-02) is older than the held os_name of 2026-01-10 | outcome = "newer_exists", enqueued = false |
| `older-than-current-only-with-approval` | same job under an approval with allow_older_than_current | outcome = "enqueue", older_than_current_enqueued = 1 |
| `incremental-backfill` | first job for 2026-01-01..03, then the full job | first_enqueued = 4, second_already_enqueued = 4, second_enqueued = 2, queue_receipts = 6 |
| `cancel-and-resume` | cancel after period 0 is done, then run() again | state_after_cancel = "cancelled", done_after_cancel = [0], resumed_periods = [1, 2, 3], queue_receipts = 6 |
| `crash-after-enqueue-before-checkpoint` | fault after period 1's records are enqueued, then run() again | receipts_after_fault = 4, period_1_outcome_on_resume = "already_enqueued", queue_receipts = 6 |
| `missing-source-period` | period 2 (2026-01-03) is not retained by the source | period_2_status = "missing", state = "complete_with_gaps" |
| `missing-period-retried-later` | after the full run the source has period 2; run() again | retried_periods = [2], enqueued = 1, state = "complete", queue_receipts = 7 |
| `completed-job-not-rerun` | run() on a complete job | already_complete = true, enqueued = 0 |
| `member-approval-refused` | approval made by a member, not an owner | refused = "approval_not_by_owner" |
| `window-outside-approval-refused` | job window ends 2026-01-06, after the approved window | refused = "window_outside_approval" |
| `volume-over-approval-refused` | approval max_records 5, plan would enqueue 6 | refused = "exceeds_approved_volume" |
| `cumulative-volume-bound` | approval max_records 6; full run enqueues 6; the missing period becomes available; run again | refused = "exceeds_approved_volume", queue_receipts = 6 |
| `every-queued-message-has-its-payload` | full run; each receipt's envelope id has a stored payload whose digest is the receipt's | payloads = 6 |
| `period-ceiling-refused` | approval max_records_per_period 1 | refused = "exceeds_period_ceiling" |
| `job-definition-changed-on-resume` | cancel, then resume with another period length | refused = "job_definition_changed" |
| `other-tenant-untouched` | full run; no record names another tenant | queue_tenants = ["7d1f0c52-3e8a-4b6e-9f21-0a5c3b7e8d14"] |

## 9. Negative controls

Each mutation removes one guard from a copy of the module, and the test shows the result changes.

| Removed guard | Effect |
|---|---|
| newer-observation check | the older `os_name` record is enqueued |
| dry-run digest check | a run enqueues counts the owner never saw |
| cancel check | periods after the cancel are still processed |
| pending periods | a resume redoes a period already done |
| missing status | a gap is recorded as done and the job reports `complete` |
| approved window check | a job outside the approved window starts |
| cumulative ceiling | retrying a missing period takes the queue to 7 records under a ceiling of 6 |

## 10. Acceptance traceability

| Requirement | Evidence |
|---|---|
| Dry-run counts before enqueue | `dry-run-counts-before-enqueue`, `run-without-dry-run`, `stale-dry-run`, `full-run` |
| Resumable progress | `cancel-and-resume`, `crash-after-enqueue-before-checkpoint`, `job-definition-changed-on-resume`; progress across a new store connection |
| Default no overwrite of newer observations | `no-overwrite-of-newer-by-default`, `older-than-current-only-with-approval` |
| Synthetic incremental backfill, cancel/resume and missing source period (testing requirement) | `incremental-backfill`, `cancel-and-resume`, `missing-source-period`, `missing-period-retried-later` |
| Owner-approved tenant and time filter (description) | `member-approval-refused`, `window-outside-approval-refused`, `volume-over-approval-refused`, `cumulative-volume-bound`, `period-ceiling-refused`, `other-tenant-untouched` |
| Queued messages are backed by stored records | `every-queued-message-has-its-payload` |
| Expected output and negative controls, labelled synthetic (ST01) | the fixture (`"synthetic": true`), sections 7 to 9 |

## 11. Open items

- **Durable stores.** The progress and payload store is SQLite. Production writes the payload to the `user_data` raw envelope table, in the same transaction as the receipt, and keeps progress in `user_data` with RLS; that is a follow-up.
- **Where the inputs come from.** The held-observation index and the owner roles are passed in by the caller. Their source is the observation store and the membership service.
- **Source adapters.** Real history sources (BOINC, Folding@home exports) belong to the collector work items. Here the source is a synthetic fixture.
- **Rate limiting.** Pacing beyond the per-period ceiling is left to the #904 queue's tenant fairness.
- **Measured bounds.** The bounds are provisional.
