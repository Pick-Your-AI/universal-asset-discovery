# Agent Lifecycle (`UAD-E03-WP03-T01`)

Status: Versioned contract `1.0.0` — implementation in [`packages/uad_lifecycle/`](../../../packages/uad_lifecycle/).

## 1. Purpose

Define the collector agent lifecycle: **start**, **ready**, **drain**,
**suspend**, and **teardown**, with deterministic interrupted-restart
recovery. A stop or opt-out arriving mid-batch preserves allowed buffered data
and discards disallowed records, so discovery never leaks un-consented data
and never loses consented data on a clean shutdown.

## 2. Lifecycle states

| State | Meaning |
| --- | --- |
| `new` | Not yet started |
| `starting` | `start()` accepted; initialization in progress |
| `ready` | Accepting and buffering records |
| `draining` | Flushing allowed buffered data; no new records accepted |
| `suspended` | Paused (cancel during I/O); buffered data preserved |
| `stopped` | Cleanly stopped (after drain or stop) |
| `terminated` | `teardown()` complete; resources released |

## 3. Operations and transition rules

`AgentLifecycle` enforces the transitions in
[`lifecycle.py`](../../../packages/uad_lifecycle/lifecycle.py):

- `start()` — `new -> starting`; a second `start()` raises `LifecycleError`
  (double start rejected deterministically).
- `ready()` — `starting -> ready`.
- `ingest(payload, allowed=...)` — buffers a record while `ready`; `allowed`
  records may be preserved, disallowed records are dropped on stop/opt-out.
- `suspend()` / `resume()` — `ready <-> suspended` (buffer preserved).
- `drain()` — `ready -> draining -> stopped`, flushing only `allowed` records.
- `stop(opt_out=False)` — `ready|draining -> stopped`, preserving allowed and
  discarding disallowed records (opt-out mid-batch behaves identically).
- `teardown()` — any state -> `terminated`, releasing all buffered data.

## 4. Mid-batch stop, opt-out, and buffered data

- `stop()` and `stop(opt_out=True)` both preserve only `allowed` records and
  discard `disallowed` records, so an opt-out mid-batch never retains
  un-consented data.
- `cancel_during_io()` returns `CancelResult(state=SUSPENDED,
  in_flight_intact=True, preserved=<allowed records>)` — the in-flight I/O
  record is never left corrupt and allowed buffered data is intact.

## 5. Deterministic interrupted-restart recovery

`snapshot()` serializes `{state, buffer}` and `restore(snapshot)` rebuilds the
lifecycle deterministically. A mid-drain crash (`drain(crash_after=N)` raises
`DrainCrash` before mutating the buffer) is recovered by restoring the snapshot
and re-running `drain()` — the same allowed records flush to `stopped` every
time.

## 6. Synthetic verification

The fixture [`tests/fixtures/planning/e03/lifecycle.json`](../../../tests/fixtures/planning/e03/lifecycle.json)
records the states, operations, and the five boundary cases (double start,
cancel during I/O, drain crash, clean stop, opt-out mid-batch), verified by
[`packages/uad_lifecycle/tests/test_lifecycle.py`](../../../packages/uad_lifecycle/tests/test_lifecycle.py):

```bash
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q packages/uad_lifecycle/tests/
```

## 7. Dependencies

- **#292 (Plugin architecture contract)** — `uad_runtime` governs manifest
  load/deny and passive-permission guarding for the agents this lifecycle wraps.
- **#294 (Common collector interface)** — the `probe` / `collect` / `cancel` /
  `health` surface (the work-item's declared dependency) that the lifecycle
  state machine coordinates.
