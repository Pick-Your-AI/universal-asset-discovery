# Local Observation Buffering (`UAD-E03-WP09-T01`)

Status: Versioned contract `1.0.0` — implementation in [`packages/uad_buffer/`](../../../packages/uad_buffer/). The path [`packages/agent-runtime/local-observation-buffering/`](../../../packages/agent-runtime/local-observation-buffering/README.md) is a pointer only (hyphenated directories under `packages/` cannot hold importable Python, preflight finding `F6`).

## 1. Purpose

The local observation buffering contract defines the bounded local queue
between a passive collector and the upstream sink: a recoverable queue
record, atomic journal writes, an invalid-record quarantine, stable
observation IDs, minimized raw storage, and payload-free logging. It is a
standard-library-only Python 3.12+ contract (issue
[#308](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/308),
parent [#103](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/103))
aligned with the observation envelope v1 of
[#251](../../../packages/uad_runtime/output_validator.py) and the lifecycle
contract of [#296](../../../packages/uad_lifecycle/lifecycle.py).

## 2. Queue record and stable IDs

Every buffered observation is a journal entry:

```json
{
  "observation_id": "<uuid>",
  "status": "ready | in_flight",
  "envelope": { "..observation envelope v1 fields.." },
  "payload_fingerprint": "<sha256 hex>"
}
```

- `observation_id` is either the envelope's own ID or a deterministic
  `uuid5` over the canonical envelope JSON (`stable_observation_id`).
  Re-appending an identical observation yields the same ID and is refused
  with `already_buffered` — no duplicate entries.
- `status` is `ready` or `in_flight`; recovery restores `in_flight` entries
  whose ack never arrived (crash during dequeue without blind loss).

## 3. Atomic writes and recovery

- The journal is rewritten via write-temp-then-`os.replace`; a crash before
  the replace leaves the previous journal intact (no partial record).
- `recover()` flips unacked `in_flight` entries back to `ready` and moves
  broken entries (missing payload, fingerprint mismatch, unreadable
  envelope) into the quarantine list with a reason — never silently
  dropped and never re-queued.
- `dequeue()` hands out an entry with an `ack_token`; `ack()` removes it.
  Unknown acks are refused (`unknown_ack`), so an ack can never delete a
  different record.

## 4. Bounded queue and failure handling

- `max_records` bounds the queue; an append to a full queue is refused with
  `buffer_full` (explicit backpressure, no silent eviction).
- A full disk (`ENOSPC`) during payload or journal write is refused with
  `buffer_write_failed`; prior records stay intact and recoverable.

## 5. Minimized raw storage

Payloads are stored once per content in a fingerprint-addressed side store;
identical payloads share one copy. The journal envelope holds no
`raw_value`; dequeue reassembles it by fingerprint. This keeps the journal
compact and gives recovery a verification anchor: a truncated payload fails
the fingerprint check and is quarantined as `truncated_record` /
`payload_fingerprint_mismatch`.

## 6. Logging

The buffer log sink records observation IDs, counts and reasons only.
Payload content never appears in log lines (asserted per fixture case).

## 7. Collection boundary

Buffered observations target `user_data` only; `hardware_catalog` and
`software_catalog` are refused with `forbidden_target_collection` per the
three-collections architecture.

## 8. Fixture cases

| Case ID | Scenario | Outcome |
| --- | --- | --- |
| `BUF-001` | two appends with a payload marker | accepted; stable IDs; logs payload-free |
| `BUF-002` | fill to `max_records=2`, append a third | third refused `buffer_full`; queue size 2 |
| `BUF-003` | full disk on append | refused `buffer_write_failed`; prior records intact |
| `BUF-004` | crash before journal replace | refused `buffer_write_failed`; reload sees the prior state only |
| `BUF-005` | truncated payload on disk | recovery quarantines it; survivors stay queued |
| `BUF-006` | dequeue, crash before ack | recovery restores; redelivery returns the same observation ID |
| `BUF-007` | dequeue then ack | accepted; unknown ack refused; nothing quarantined |
| `BUF-008` | two records sharing one payload | one stored copy; journal has no `raw_value`; dequeue reassembles |
| `BUF-009` | append/dequeue/recover with a payload marker | marker never appears in logs |
| `BUF-010` | append a non-object | refused `invalid_observation_record` |
| `BUF-011` | append the same observation twice | second refused `already_buffered`; size stays 1 |
