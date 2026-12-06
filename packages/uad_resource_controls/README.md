# uad_resource_controls

Resource controls for the UAD agent runtime (E03-WP08, issue #306): documented worker concurrency, time, I/O and queue bounds with cancellation and observable budget exhaustion; no compute workloads.

## Bounds

| Bound | Kind | Enforcement |
| --- | --- | --- |
| `max_workers` | concurrency | platform-enforced (hard): `acquire_slot` raises `concurrency_exhausted` and records an exhaustion event |
| `timeout_seconds` | time | platform-enforced (hard): a slow adapter is cancelled and recorded (`timeout_cancelled`) |
| `max_queue_depth` | queue | platform-enforced (hard): `enqueue` raises `queue_exhausted` and records an event |
| workload/compute adapters | workload | platform-enforced (hard): `refused_workload`, never scheduled |
| `max_io_bytes` / `max_cpu_percent` / `max_rss_mb` | io/cpu/rss | best-effort (measured): threshold crossings are recorded as observable exhaustion events and never crash the run |

Hot and battery-constrained modes skip adapters safely before any budget is consumed. Transient adapter failures produce `retry_wait` outcomes with capped exponential backoff (`min(cap, base * 2^(n-1))`, defaults 1 s / 60 s); the caller owns the timer — the controller never sleeps. The clock is injectable, so every behavior is deterministic in tests.

## Usage

```python
from uad_resource_controls import AdapterMetrics, ResourceBudget, ResourceController, TransientAdapterError

clock = [0.0]
controller = ResourceController(ResourceBudget(max_workers=2, timeout_seconds=30.0), clock=lambda: clock[0])

def slow_adapter():
    clock[0] += 40.0  # simulate work
    return AdapterMetrics()

outcome = controller.run_adapter("slow", slow_adapter)
assert outcome.kind == "timeout_cancelled"
assert controller.exhaustion_log()[-1].kind == "time"
```

Tests: `PYTHONPATH=packages pytest -p no:cacheprovider -q packages/uad_resource_controls/`.
