# E12-17 Synthetic Backfill Job Fixtures (`UAD-E12-WP17-T01-ST01`)

Synthetic-only offline test fixtures, expected outputs, and negative controls for
[UAD-E12-WP17-T01-ST01](../../../../../../prompts/work-items/UAD-E12-WP17-T01-ST01.md) (#935),
enforcing the contract in `docs/architecture/contracts/e12-17-backfill-jobs.md` against
`services/ingest/backfill/jobs/backfill_jobs.py` and the #904 durable queue.

## Files

- `cases.json`: Synthetic baseline dataset (four daily periods with one missing source
  period, duplicate-in-source, outside-period, held newer observation, and cross-namespace
  isolation) and canonical test cases covering dry-run counts before enqueue, incremental
  backfill, no overwrite of newer observations by default (with explicit override),
  cancel/resume across connections, crash-before-checkpoint idempotency, missing source
  period handling and later retry, completed-job idempotency, payload-to-receipt lineage,
  and tenant-scoped envelope IDs.
- `negative-controls.json`: Synthetic negative controls covering both domain boundary
  refusals (non-owner approval, approval mismatch, out-of-bounds windows, invalid windows,
  too many periods, missing/stale dry run, per-period and cumulative record ceilings,
  changed job definition on resume, cancel on non-running job, cross-tenant isolation) and
  module-guard mutations proving each contract guard alters outcomes when removed.

All tenants, principals, devices, source records, and values are strictly synthetic
(`"synthetic": true`, `"contains_real_pii_or_serials": false`).
