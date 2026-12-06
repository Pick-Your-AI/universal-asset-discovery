# E12-07: Ingest Idempotency & Content Digest Binding

Contract for `UAD-E12-WP07-T01` ([#859](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/859)). Defines how every ingest delivery is bound to its authenticated tenant/source namespace and to the SHA-256 digest of its canonical payload, so retries are idempotent, content conflicts preserve variants, and cross-tenant records never collide. Implementation: `services/ingest/dedup/idempotency/ingest_idempotency.py` (Python 3.12+ standard library plus the repo's stdlib-only `uad_deduplication` and `uad_provenance` packages). Test suite: `services/ingest/dedup/idempotency/test_ingest_dedup_idempotency.py`.

## 1. Authenticated namespace

`AuthenticatedNamespace(tenant_id, source_id)` is produced by the authentication boundary. The idempotency layer accepts **only** this authenticated namespace and recomputes every identifier from it — client-supplied tenant, source or key values are never trusted. Empty values are rejected (`IdempotencyError`).

## 2. Binding

`bind(namespace, source_record_id, payload)` returns an `IdempotencyBinding`:

- **Idempotency key**: the tenant-scoped key `uad-idem-v1/<tenant_id>/<sha256(source_id ␟ source_record_id)>` from `uad_deduplication`. The tenant is part of the key, so **cross-tenant deliveries with identical source records never collide** — they are distinct facts with distinct keys and receipts.
- **Payload digest**: the SHA-256 digest of the **canonical** payload. JSON objects are canonicalized (sorted keys, compact separators, via `uad_provenance`) before hashing, so reordered or respaced payloads share one identity; binary payloads are digested byte-for-byte. Non-JSON, non-bytes payloads are rejected.
- **Receipt id**: `uad-receipt-v1/<sha256(key ␟ digest)>` — stable and derivable from the binding alone.

## 3. Delivery outcomes

`IngestIdempotencyStore.deliver(binding)` returns a `Receipt`:

| Condition | Outcome | Semantics |
| --- | --- | --- |
| first delivery for the key | `accepted` | record created with one variant and a first receipt |
| same key, same digest | `duplicate` | **idempotent replay: the identical receipt is returned**, nothing else changes except the delivery count |
| same key, different digest | `conflict` | the new variant is preserved with its own stable receipt; the first receipt is never overwritten and retries of the first variant still return it |

Every variant is retained in arrival order (`variants` on the record and receipt). Resolving a conflict is a separate, versioned decision — never performed here.

## 4. Durability: concurrency and crash replay

- **Concurrent retry**: the store is guarded by a re-entrant lock; N concurrent deliveries of the same binding produce **exactly one durable record** and one receipt id (all threads receive the same receipt; the delivery count equals N; one variant).
- **Crash replay**: every delivery appends an immutable `StoreEvent` (sequence, key, digest, outcome). `IngestIdempotencyStore.replay(events)` rebuilds the exact record state — including first receipts, variants and delivery counts — deterministically, so post-crash retries still return the original receipts.

The store is an in-process reference implementation of the durable contract; persistence (e.g. the `user_data` ledger table) follows the same event shape.

## 5. Error codes

| Error | Trigger |
| --- | --- |
| `IdempotencyError` | empty namespace fields, empty `source_record_id`, or a payload that is neither a JSON object nor bytes |

## 6. Testing

The suite covers: namespace/digest scoping, canonical-digest stability under key reordering, identical-retry receipt stability, conflict variant preservation without overwrite, two tenants sharing the same source record (no collision), 16-thread concurrent identical delivery (one record, one receipt), crash replay with identical rebuilt state, and deterministic replay equivalence.

## 7. Enforcement

```sh
PYTHONPATH=packages pytest -p no:cacheprovider -q services/ingest/dedup/idempotency/
```
