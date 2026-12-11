# Resource controls — package pointer

This directory exists for the `packages/agent-runtime/resource-controls` deliverable path of [UAD-E03-WP08-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/306). Per the repo package convention, hyphenated directories under `packages/` must not contain Python modules.

**The real implementation lives in [`packages/uad_resource_controls/`](../../uad_resource_controls/):**

- `resource_controls.py` — the versioned contract: documented worker concurrency, time, I/O and queue bounds with cancellation and observable budget exhaustion; platform-enforced vs best-effort-measured bounds; hot/battery-constrained safe skips; no compute workloads; injectable clock.
- `tests/test_resource_controls.py` — the table-driven suite.
- `README.md` — usage notes.

Contract documentation: `docs/planning/e03/limits.md`. Fixtures: `tests/fixtures/planning/e03/resource-controls.json`.
