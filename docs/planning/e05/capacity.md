# E05-WP09: Folding@home Computational Resource Information

Contract for `UAD-E05-WP09-T01` ([#422](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/422)). Defines how the passive Bastet state snapshot's publicly reported resource/availability hints are normalized into capacity claims with provenance — kept strictly distinct from configured controls and benchmark claims, and never treated as authorization. Implementation: `collectors/foldingathome/computational-resource-information/fah_capacity.py` (Python 3.12+ stdlib only). Test suite: `collectors/foldingathome/computational-resource-information/test_fah_capacity.py`. Fixtures: `tests/fixtures/planning/e05/capacity.json`.

## 1. Passive-only boundary

- The adapter is receive-only: command frames (`{"cmd": ...}`) are rejected via the sibling client contract (#384), the input snapshot is never mutated, and `workload_executed` is always `False`.
- Nothing here mutates slots, changes options, or starts folding. Battery, sleep, stale-metric and unknown-limit reports **never imply resources are authorized** — there is no authorization signal anywhere in the normalized output.

## 2. Snapshot schema

`normalize_capacity(snapshot)` returns a `CapacitySnapshot`:

| Field | Meaning |
| --- | --- |
| `captured_at` | reported snapshot time, carried verbatim — never invented (missing → `CapacityError`) |
| `expiry` | reported expiry, or absent (the default TTL of `300` seconds applies from `captured_at`) |
| `ttl_seconds` | freshness policy applied when `expiry` is absent |
| `source_classification` | `agent_reported` when `info.source` is an authoritative Bastet state report (`bastet-websocket-state-v8`); `unclassified` otherwise |
| `claims` | typed entries with provenance (below) |
| `unknown_fields` | `info` keys outside the known set — explicit, never dropped |
| `workload_executed` | always `False` |

`is_stale(snapshot, reference_time)` compares the reference time against `expiry` (or `captured_at + ttl`) — deterministic, no wall clock.

## 3. Claim classification

Every claim carries `category`, `kind`, `field`, `value`, `unit`, `source_field` (exact snapshot path), `source_value`, and `unverified: true` — all claims are **unverified**.

| Category | Kinds | Source |
| --- | --- | --- |
| `hint` | `cpu_count`, `cpu_threads` (slot `cpu:N`), `gpu_allocation` (slot `gpu:N`), `memory_limit`, `vram_limit` (per GPU), `compute_capability`, `power_state`, `idle_state`, `slot_state` | reported values |
| `configured_control` | `slot_option` (each `units[i].options.<key>`) | user configuration — recorded, **never** capacity |
| `benchmark_claim` | `ppd`, `tpf`, `eta` | estimates — recorded, **never** capacity |

Hints are the publicly exposed resource/availability information; controls and benchmarks are captured for completeness and are distinct from (and never promoted to) capacity.

## 4. Explicit unknown and failure cases

- **Unknown limits**: a missing `info.memory` (or GPU memory) yields a `memory_limit`/`vram_limit` claim with `value: None` — an explicit unknown, never a guessed limit.
- **Battery / sleep**: `power_state: OnBattery` and `idle_state: Sleeping` are recorded as unverified state hints only.
- **Stale metrics**: an expired snapshot is reported stale by `is_stale`; its claims remain unverified and are never treated as authorized.
- **Malformed input**: non-object snapshots, missing `info`, missing/non-UTC `captured_at`, and command frames raise `CapacityError` (fail closed).

## 5. Fixture cases (`tests/fixtures/planning/e05/capacity.json`)

| Case | Asserts |
| --- | --- |
| `cap-01-normal` | typed hints with provenance, controls and benchmarks classified separately, agent-reported source, verbatim timestamps |
| `cap-02-battery` | `power_state: OnBattery` recorded; no authorization, no benchmarks |
| `cap-03-sleep` | `idle_state: Sleeping` recorded; no authorization |
| `cap-04-stale` | stale after expiry, fresh before it; claims stay unverified |
| `cap-05-unknown-limit` | `memory_limit` explicit null — never implies a limit |

## 6. Enforcement

```sh
PYTHONPATH=packages pytest -p no:cacheprovider -q collectors/foldingathome/computational-resource-information/
```

Runs the full table-driven suite offline: synthetic snapshots only, no network, no Bastet connection, no workload submission.
