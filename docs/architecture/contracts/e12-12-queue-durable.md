# E12-12 durable queue adapter contract

- Work item: `UAD-E12-WP12-T01` ([#904](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/904))
- Depends on: `UAD-E12-WP01-T01` ([#853](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/853)), the six-stage pipeline contract (`e12-01-architecture-pipeline.md`, in the #853 PR). This adapter makes that contract's `persist_raw` and `queue_publish` boundary durable.
- Contract version: `1.0.0`
- Implementation: [`services/ingest/queue/durable/durable_queue.py`](../../../services/ingest/queue/durable/durable_queue.py), tests in [`test_durable_queue.py`](../../../services/ingest/queue/durable/test_durable_queue.py)
- Related: [three collections](../three-collections.md), [data flow](../data-flow.md)

## 1. Scope

The ingest pipeline uses this adapter to:

- store a raw receipt and its queue message together;
- hand messages to workers under leases;
- survive crashes of the database writer and of workers;
- isolate failing messages in dead letters;
- keep one tenant from starving the others.

The queue carries only observation messages. The adapter is the interface; the store behind it can change.

- **Reference store:** SQLite through the standard library `sqlite3` module (WAL, `synchronous = FULL`, `BEGIN IMMEDIATE` per operation). It gives real transactions on a real file, so the crash tests kill real processes.
- **Production store:** PostgreSQL `user_data`, with the same tables (section 7).

Payloads never enter the queue. Messages carry identifiers only: `envelope_id`, `tenant_id`, `device_id`, `source_namespace`.

## 2. Operations

| Operation | Transaction | Effect |
|---|---|---|
| `enqueue(envelope_id, tenant_id, device_id, source_namespace, raw_sha256, kind)` | one | inserts the raw receipt **and** its outbox row, or neither; the same receipt again returns the existing message id; the same `envelope_id` with different content is rejected |
| `lease(worker_id)` | one | picks the next deliverable message under the fairness rules (section 5), increments `attempts`, and sets a fresh random `lease_token` and `lease_expires_at = now + lease_seconds` |
| `renew(lease)` | one | extends a live lease; `LeaseLost` if the token is no longer current or the lease expired |
| `ack(lease)` | one | marks `done` only if the token is current and live; otherwise returns `False` and changes nothing |
| `nack(lease, error)` | one | records the error; backs off `min(cap, base × 2^(attempts−1))`; at `max_attempts` moves the message to dead letters |
| `requeue_dead(message_id)` | one | operator action: moves a dead letter back to `ready` with `attempts = 0` |
| `apply_once(consumer, lease, effect)` | one | inserts `(consumer, envelope_id)` into `processed` and runs `effect` in the **same** transaction; returns `False` without running `effect` if the pair exists |

Defaults: `lease_seconds = 30`, `max_attempts = 5`, `max_inflight_per_tenant = 1`, `backoff_base = 1 s`, `backoff_cap = 300 s`. These are provisional values, not measured ones.

## 3. Delivery semantics

Delivery is **at least once**:

- A message is deliverable when it is `ready` and visible, or when it is `leased` with an expired lease.
- A worker that dies, or stalls past its lease, loses the message to the next `lease`.
- The stale worker's `renew` raises `LeaseLost`, and its `ack` and `nack` return `False`.

Effects are **applied once** per consumer and envelope. The effect and the `processed` marker commit together. A repeated delivery therefore finds the marker and skips the effect, and an effect that fails rolls back the marker too.

The ordering is per-message, not strict FIFO per tenant: a message in backoff does not block younger messages of the same tenant.

## 4. Failure table

| Failure | Durable state | Recovery | Test |
|---|---|---|---|
| Database writer dies between the receipt insert and the outbox insert | nothing (the transaction never committed) | collector retries; stored once | `test_crash_between_receipt_and_outbox_insert_leaves_neither` |
| Process dies right after the `enqueue` commit | receipt and outbox row | relay or worker leases it normally | `test_crash_right_after_commit_keeps_receipt_and_outbox` |
| Worker dies holding a lease | `leased`, lease running | redelivered after `lease_expires_at`, `attempts` + 1 | `test_worker_crash_holding_a_lease_redelivers_after_expiry` |
| Worker stalls past its lease (lost lease); a second worker processes it | second token is current | stale worker: `renew` raises `LeaseLost`, `ack` and `nack` return `False`, `apply_once` skips | `test_lost_lease_and_repeated_delivery_apply_the_effect_once` |
| Effect fails inside `apply_once` | marker rolled back with the effect | next delivery runs the effect | `test_failed_apply_rolls_back_the_marker` |
| A message keeps failing | backoff, then a dead letter with tenant, device, namespace, attempts and last error; the raw receipt stays | operator `requeue_dead` | `test_failures_back_off_then_dead_letter_with_lineage_and_can_be_requeued` |
| A message keeps killing workers (poison) | lease expiries count as attempts; dead letter at `max_attempts` | operator | `test_repeated_lease_expiry_dead_letters_a_poison_message` |

## 5. Tenant fairness

`lease` orders deliverable messages by:

1. **The least recently served tenant first.** A served sequence per tenant is updated on every lease, and a tenant never served goes first.
2. **The oldest message** within that tenant.

It also skips any tenant that already holds `max_inflight_per_tenant` live leases. As a result:

- **A failing tenant does not starve others.** Its messages back off and alternate with other tenants' messages (`test_failing_tenant_does_not_starve_others`: tenant B's five messages are served at positions 2, 4, 6, 8 and 10 although tenant A enqueued first and fails every time).
- **A slow tenant cannot hold every worker.** At its in-flight cap, other workers get other tenants' messages, or nothing (`test_slow_tenant_cannot_hold_every_worker`).
- **With no failures, tenants alternate** (`test_least_recently_served_tenant_goes_first`).

## 6. Passive-only observation kind (fail closed)

The queue carries `kind = "observation"` only. Nothing in it can start, schedule or configure a workload. Compute participation needs a separate opt-in service (AGENTS.md). The kind is enforced in three layers:

1. **`enqueue`** refuses any other kind before writing (`test_non_observation_kind_is_refused_at_enqueue`).
2. **The schema** has `CHECK (kind = 'observation')` on `outbox` (`test_schema_check_refuses_other_kinds`).
3. **`lease`** checks the kind of the selected row. A row of any other kind, for example one written around the adapter, is moved to dead letters with a `fail closed` reason and never delivered, and `requeue_dead` refuses to requeue it (`test_tampered_row_is_dead_lettered_never_delivered`).

## 7. Mapping to PostgreSQL

| Reference (SQLite) | Production (PostgreSQL `user_data`) |
|---|---|
| `raw_receipts` | the raw envelope table of the raw observations contract (`envelope_id`, tenant, device, namespace, digest) |
| `outbox` | `user_data.ingest_outbox`, forced tenant RLS; the queue worker role bypasses RLS only through a narrow definer function or runs per tenant |
| `BEGIN IMMEDIATE` + selection query | `SELECT … FOR UPDATE SKIP LOCKED` in the same ordering, so concurrent workers never lease the same row |
| `tenant_service.served_seq` | the same table, or a sequence value per tenant |
| `processed` | a consumer inbox table in the consumer's schema, written in the consumer's transaction |
| `dead_letters` | `user_data.ingest_dead_letters`, kept under the retention policy |

The PostgreSQL DDL is not part of this PR. It belongs with the base `user_data` migration and the migration release process (#1018).

## 8. Acceptance traceability

| Requirement | Sections | Tests |
|---|---|---|
| Outbox persists with the raw receipt | 2, 4 | `test_enqueue_writes_receipt_and_outbox_together_and_is_idempotent`, `test_crash_between_receipt_and_outbox_insert_leaves_neither`, `test_crash_right_after_commit_keeps_receipt_and_outbox` |
| Duplicate deliveries are safe | 3, 4 | `test_lost_lease_and_repeated_delivery_apply_the_effect_once`, `test_failed_apply_rolls_back_the_marker`, `test_renewal_keeps_the_lease` |
| First failing tenant does not starve others | 5 | `test_failing_tenant_does_not_starve_others`, `test_least_recently_served_tenant_goes_first` |
| Simulated DB crash | 4 | the two crash tests: a child process dies with `os._exit` inside or right after the transaction |
| Slow tenant | 5 | `test_slow_tenant_cannot_hold_every_worker` |
| Lost lease and repeated delivery | 3, 4 | `test_lost_lease_and_repeated_delivery_apply_the_effect_once`, `test_worker_crash_holding_a_lease_redelivers_after_expiry` |
| Dead letters | 2, 4 | `test_failures_back_off_then_dead_letter_with_lineage_and_can_be_requeued`, `test_repeated_lease_expiry_dead_letters_a_poison_message` |
| Passive-only observation kind, fail closed | 6 | `test_non_observation_kind_is_refused_at_enqueue`, `test_schema_check_refuses_other_kinds`, `test_tampered_row_is_dead_lettered_never_delivered` |

## 9. Open items

- PostgreSQL DDL and a live PostgreSQL test of `SKIP LOCKED` concurrency (with the base migration).
- Tuning the defaults (lease length, attempts, backoff, in-flight cap) from measurements.
- Who may run `requeue_dead`, and the alerting on dead letters.
- Retention of `done` rows and dead letters (retention policy).
