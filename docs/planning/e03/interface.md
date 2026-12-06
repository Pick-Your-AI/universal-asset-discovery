# Common Collector Interface (`UAD-E03-WP02-T01`)

Status: Versioned contract `1.0.0` — implementation in [`packages/uad_collector_interface/`](../../../packages/uad_collector_interface/).

## 1. Purpose

The common collector interface defines the versioned operation surface every
passive collector adapter must implement: **probe**, **collect**, **cancel**,
and **health**. It is a standard-library-only Python 3.12+ contract that sits
above the plugin loading contract of [#292](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/292)
and emits records shaped as [#251](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/251)
Observation Envelope v1 objects.

The interface enforces the passive-discovery boundaries of [ADR 0002](../../adrs/0002-passive-source-contract.md):
probe is side-effect free, collection is bounded, and every failure mode is
typed and explicit rather than guessed.

## 2. Operations

| Operation | Method | Contract |
| --- | --- | --- |
| Probe | `probe(ctx) -> ProbeResult` | Discover supported/unsupported capabilities. **Zero side effects** — must not write, mutate config, start workloads, or emit records. |
| Collect | `collect(ctx, bounds) -> CollectResult` | Emit bounded observation records honoring deadline, cancellation, and backpressure. |
| Cancel | `cancel() -> CancelResult` | Request cancellation of an in-flight collect; idempotent. |
| Health | `health() -> HealthResult` | Report lifecycle state (`idle`, `collecting`, `cancelled`, `unhealthy`). |

## 3. Bounded typed results

Every operation returns a frozen, typed result object rather than an ad-hoc
mapping. Collection is bounded by [`Bounds`](../../../packages/uad_collector_interface/interface.py)
(`max_records` default 100, `max_payload_bytes` default 1 MiB); exceeding the
record ceiling yields a `PARTIAL` result with `truncated=True`.

| Result | Fields |
| --- | --- |
| `ProbeResult` | `status`, `supported`, `unsupported`, `side_effects` (must be `False`) |
| `CollectResult` | `status`, `records`, `partial`, `truncated`, `record_count` |
| `CancelResult` | `status`, `acknowledged` |
| `HealthResult` | `state`, `status`, `detail` |

## 4. Context, deadline, and cancellation

[`CollectorContext`](../../../packages/uad_collector_interface/interface.py) carries a
monotonic-clock `deadline` and a `cancelled` flag for a single operation:

- `CollectorContext.with_deadline(seconds)` builds a deadline context.
- `ctx.expired` reports deadline expiry; `ctx.remaining()` reports time left.
- `ctx.raise_if_cancelled()` raises `CollectorCancelledError`.

## 5. Backpressure and partial data

- **Backpressure:** a saturated downstream sink is reported as
  `OperationStatus.BACKPRESSURE` (and `BackpressureError` via
  `raise_for_status`), telling the caller to retry after a drain — never to
  silently drop records.
- **Partial data:** a collection that emits a bounded subset reports
  `OperationStatus.PARTIAL` with `partial=True` and `truncated=True`; the
  un-emitted tail is never fabricated.

## 6. Timeout vs unsupported

These two are deliberately distinct statuses and distinct exception types:

| Condition | Status | Exception | Retryable |
| --- | --- | --- | --- |
| Deadline/resource exceeded | `TIMEOUT` | `CollectorTimeoutError` (subclass of `TimeoutError`) | Yes |
| Adapter does not implement the capability | `UNSUPPORTED` | `UnsupportedOperationError` | No |

`raise_for_status()` maps each status to its canonical exception so callers can
branch on the same crisp distinction without string comparison.

## 7. Synthetic verification

The fixture [`tests/fixtures/planning/e03/interface.json`](../../../tests/fixtures/planning/e03/interface.json)
records the statuses, timeout-vs-unsupported distinction, bounds, and the eight
synthetic case ids exercised by
[`packages/uad_collector_interface/tests/test_collector_interface.py`](../../../packages/uad_collector_interface/tests/test_collector_interface.py):

```bash
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q packages/uad_collector_interface/tests/
```

## 8. Dependencies

- **#251 (Observation Envelope v1)** — collected records conform to
  [`schemas/observations/v1.json`](../../../schemas/observations/v1.json).
- **#292 (Plugin architecture contract)** — `uad_runtime` governs manifest
  validation, passive-permission guarding, and load/deny registration; this
  package defines the runtime operation surface a loaded adapter exposes.
