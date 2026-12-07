# E12-12 Synthetic Durable Queue Fixtures (`UAD-E12-WP12-T01-ST01`)

Synthetic-only offline test fixtures and negative controls for
`UAD-E12-WP12-T01-ST01` (#925), enforcing the contract in
`docs/architecture/contracts/e12-12-queue-durable.md` (#904) against
`services/ingest/queue/durable/durable_queue.py`.

## Files

- `cases.json`: Synthetic scenario fixtures with explicit expected outputs covering:
  - Simulated DB crash (mid-transaction crash before `outbox` insert, crash right after `enqueue` commit, worker crash while holding a lease)
  - Slow tenant (in-flight cap enforcement preventing worker starvation, failing tenant non-starvation, least-recently-served fairness)
  - Lost lease (stale worker expiry/takeover, lease renewal extension, poison message repeated lease expiry dead-lettering)
  - Repeated delivery (idempotent `enqueue`, `apply_once` deduplication on redelivery, rollback on consumer effect failure, exponential backoff + dead-letter lineage + operator `requeue_dead`)
- `negative-controls.json`: Synthetic fail-closed negative controls covering non-observation `kind` rejection at `enqueue`, conflicting `envelope_id` content rejection, malformed identifiers/digests, SQLite `CHECK` constraint enforcement, tampered `outbox` row fail-closed dead-lettering, stale lease `LeaseLost`/no-op semantics, and unknown `requeue_dead` lookup failure.

All identifiers, digests, timestamps, and error strings are strictly synthetic (`"synthetic": true`).
