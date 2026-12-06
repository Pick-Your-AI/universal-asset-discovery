# BOINC UAD-Store Synchronization (`UAD-E04-WP14-T01`)

Status: Versioned contract `1.0.0` — implementation in [`collectors/boinc/synchronization/`](../../../collectors/boinc/synchronization/).

## 1. Purpose

Synchronize observations to the **UAD store only** — idempotent, bounded, and
consent-aware. The adapter never contacts BOINC projects and never synchronizes
BOINC client state.

## 2. Checkpoint / replay contract

`SyncCheckpoint` records **explicitly ACKed** observation IDs within a source
namespace (`boinc`). `sync_observations()` replays from the checkpoint:

- an un-ACKed observation is uploaded and `mark_acked`ed (explicit ACK);
- an already-ACKed observation is reported as a `duplicate` (idempotent);
- a replayed pass over the same checkpoint therefore re-syncs nothing.

`snapshot()` / `restore()` persist and resume the checkpoint across restarts.

## 3. Consent-aware and bounded

- **Opt-out before upload:** an observation whose consent is `False` is
  reported in `skipped` and never uploaded.
- **Bounded:** `max_batch` (default 100) caps each pass; observations beyond
  the ceiling are deferred and the result reports `bounded=True`.

## 4. Passive boundary

`FORBIDDEN_OPERATIONS` (`contact_project`, `project_attach`,
`sync_client_state`, `run_benchmarks`, `set_run_mode`) are never performed, and
`SyncResult.contacted_projects` is always empty.

## 5. Synthetic verification

The fixture [`tests/fixtures/planning/e04/boinc-sync.json`](../../../tests/fixtures/planning/e04/boinc-sync.json)
covers a duplicated reply, late offline data, opt-out before upload, and a
bounded batch, verified by
[`collectors/boinc/synchronization/test_boinc_sync.py`](../../../collectors/boinc/synchronization/test_boinc_sync.py):

```bash
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q collectors/boinc/synchronization/
```

## 6. Dependencies

- **#372 (BOINC source attribution)** — the attributed observation envelopes
  this synchronization ships to the UAD store.
