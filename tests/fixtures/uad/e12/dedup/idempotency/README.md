# E12-07 Synthetic Idempotency Fixtures (`UAD-E12-WP07-T01-ST01`)

Synthetic-only offline test fixtures and negative controls for [UAD-E12-WP07-T01-ST01](../../../../../../prompts/work-items/UAD-E12-WP07-T01-ST01.md) (#883), enforcing the contract in `docs/architecture/contracts/e12-07-dedup-idempotency.md` against `services/ingest/dedup/idempotency/ingest_idempotency.py` (#859).

## Files

- `cases.json`: Synthetic scenarios with explicit expected outcomes covering identical retry and canonical JSON digest equivalence, two tenants sharing the same source and record key without collision, multi-source isolation within a tenant, concurrent identical and key-reordered batches, crash replay from append-only `StoreEvent` logs, and byte-for-byte binary payload conflict variant preservation.
- `negative-controls.json`: Synthetic negative controls verifying fail-closed rejection of invalid namespace/record/payload inputs (`IdempotencyError`), rejection of client-supplied tenant/source/key spoofing, preservation of `first_receipt` across conflicts, strict cross-tenant non-collision, and crash replay truncation safety.

All tenant IDs, source IDs, source record IDs, and payloads are strictly synthetic (`"synthetic": true`).
