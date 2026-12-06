# E03-WP08: Resource Controls

Contract for `UAD-E03-WP08-T01` ([#306](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/306)). Enforces documented worker concurrency, time, I/O and queue bounds with cancellation and observable budget exhaustion; no compute workloads — passive discovery only. Implementation: `packages/uad_resource_controls/resource_controls.py` (Python 3.12+ stdlib only). Test suite: `packages/uad_resource_controls/tests/test_resource_controls.py`. Fixtures: `tests/fixtures/planning/e03/resource-controls.json`.

> **Path note:** the deliverable path `packages/agent-runtime/resource-controls/` holds a pointer README only — hyphenated directories under `packages/` must not contain Python modules. The real stdlib package is `packages/uad_resource_controls/`.

## 1. Bounds: platform enforcement vs best-effort measurement

| Bound | Kind | Enforcement |
| --- | --- | --- |
| `max_workers` | concurrency | **platform-enforced** (hard): `acquire_slot` fails closed (`concurrency_exhausted`) and records an exhaustion event |
| `timeout_seconds` | time | **platform-enforced** (hard): a slow adapter is cancelled (`timeout_cancelled`) and recorded; the worker slot is released |
| `max_queue_depth` | queue | **platform-enforced** (hard): `enqueue` fails closed (`queue_exhausted`) and records an event |
| workload/compute adapters | workload | **platform-enforced** (hard): `refused_workload` — never scheduled; no compute workloads |
| `max_io_bytes`, `max_cpu_percent`, `max_rss_mb` | io/cpu/rss | **best-effort** (measured): threshold crossings are recorded as observable `BudgetExhaustion` events and never crash the run |

Every exhaustion event is observable via `exhaustion_log()` with `kind`, `limit`, `observed` and a timestamp from the injectable clock.

## 2. Behavior

- **Slow adapter times out**: elapsed time (injectable clock) beyond `timeout_seconds` → cancellation outcome plus a `time` exhaustion record.
- **Backoff triggers**: `TransientAdapterError` → `retry_wait` with capped exponential delay `min(60 s, 2^(n-1))`; the caller owns the timer — the controller never sleeps.
- **Hot / battery-constrained modes skip safely**: `skipped_hot` / `skipped_battery` before the adapter runs; no budget consumed, no exhaustion events.
- Model CPU/RSS/I/O thresholds on fixtures (`rc-04`, `rc-05`): measured, recorded, non-blocking.

## 3. Fixture cases (`tests/fixtures/planning/e03/resource-controls.json`)

| Case | Disposition |
| --- | --- |
| `rc-01-worker-concurrency` | 2 workers complete; the 3rd slot raises `concurrency_exhausted` with a recorded event |
| `rc-02-slow-adapter-timeout` | 40 s adapter vs 30 s budget → `timeout_cancelled`, `time` exhaustion with observed 40.0, slot released |
| `rc-03-backoff-triggers` | transient failures → `retry_wait` 2.0 s then 4.0 s; then `completed` |
| `rc-04-io-budget-best-effort` | 700+500 bytes vs 1000 limit → both runs complete, one `io` exhaustion event |
| `rc-05-cpu-rss-thresholds` | 95% CPU / 4096 MB RSS → `cpu` + `rss` exhaustion events, run completes |
| `rc-06-queue-bound` | 3rd enqueue beyond depth 2 → `queue_exhausted` |
| `rc-07-hot-mode-skips-safely` | hot mode → `skipped_hot`, adapter never called, zero exhaustion |
| `rc-08-battery-constrained-skips-safely` | battery mode → `skipped_battery`, adapter never called |
| `rc-09-workload-refused` | `kind: workload` → `refused_workload`, adapter never called, `workload` exhaustion recorded |

## 4. Enforcement

```sh
PYTHONPATH=packages pytest -p no:cacheprovider -q packages/uad_resource_controls/
```

Runs the full table-driven suite offline on synthetic data only.
