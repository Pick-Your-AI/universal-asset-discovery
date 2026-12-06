# E05-WP16: Folding@home Synchronization

Contract for `UAD-E05-WP16-T01` ([#436](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/436)). Defines passive ingestion replay from the UAD agent to the UAD service only: immutable envelope IDs, consent checks, duplicate-ACK handling, ordered delivery, reconnect checkpoints, quarantine and bounded backoff. Implementation: `collectors/foldingathome/synchronization/fah_sync.py` (Python 3.12+ stdlib only). Test suite: `collectors/foldingathome/synchronization/test_fah_sync.py`. Fixtures: `tests/fixtures/planning/e05/fah-sync.json`.

## 1. Transport boundary

The engine talks only to an injected transport (`MockSyncServer` in the contract; the real deployment is the UAD service transport). It **never contacts Folding@home work servers**, never imports socket/HTTP/websocket libraries, and never submits work. The server is purely a record/ACK endpoint.

## 2. Envelopes and ordering

- `Envelope{sequence, envelope_id, consent_event_id}` — the envelope id is immutable; the engine never rewrites it.
- Delivery is strictly ordered by `sequence`: the next expected sequence is `last_acked_sequence + 1`.
  - A lower sequence than expected is already acked → `duplicate_ack` (idempotent, no resend).
  - A higher sequence is **buffered** (`buffered`, `awaiting_sequence_N`) until the gap fills; filling the gap flushes the buffer automatically in order.

## 3. Consent checks

- `consent_event_id` missing → `quarantined` (`consent_not_provided`).
- Consent state other than `active` (e.g. `revoked`, `expired`) → `quarantined` (`consent_<state>`); the envelope never reaches the server.

## 4. Duplicate ACK, checkpoint, quarantine and backoff

- **Dropped ACK**: if the server records the envelope but its ACK is lost, the client retries with backoff; the retry resolves as `duplicate_ack` (`server_already_has_record`), the checkpoint advances exactly once, and no duplicate record is created.
- **Reconnect checkpoint**: `checkpoint() -> {"last_acked_sequence": N}`; `SyncEngine.reconnect(...)` resumes at `N + 1`. Already-acked sequences become duplicates; unsent higher sequences are resubmitted by the caller.
- **Quarantine**: consent violations and `max_attempts_exceeded` put the envelope in quarantine with a reason; quarantined envelopes are never retried and never sent.
- **Backoff**: capped exponential (`min(cap, base * 2^(attempt-1))`, defaults base 1 s / cap 60 s), returned as `delay_seconds` on `retry_wait`; the caller owns the timer (the engine never sleeps). Transient failures retry up to `max_attempts` (default 5).

## 5. Fixture cases (`tests/fixtures/planning/e05/fah-sync.json`)

| Case | Asserts |
| --- | --- |
| `sync-01-happy-path` | sequences 1-3 acked in order; checkpoint `{3}` |
| `sync-02-dropped-ack-retry` | dropped ACK → `retry_wait`, retry → `duplicate_ack`, checkpoint `{1}`, exactly one server record |
| `sync-03-revoked-consent` | revoked consent → `quarantined` (`consent_revoked`), never reaches the server |
| `sync-04-out-of-order` | sequence 3 buffered, then flushed after 1 and 2; checkpoint `{3}`, all three server records |
| `sync-05-reconnect-checkpoint` | ack 1-2, reconnect from checkpoint, resume 3 → `acked`; replayed sequence 1 → `duplicate_ack` |
| `sync-06-transient-backoff` | two transient failures with delays 2 s then 4 s, then `acked` |
| `sync-07-max-attempts-quarantine` | persistent failures → `quarantined` (`max_attempts_exceeded`), zero server records, no further retries |

## 6. Enforcement

```sh
PYTHONPATH=packages pytest -p no:cacheprovider -q collectors/foldingathome/synchronization/
```

Runs the full table-driven suite offline: the mock server only, no network, no workload submission.
