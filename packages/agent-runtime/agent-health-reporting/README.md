# Agent health reporting — package pointer

This directory exists for the `packages/agent-runtime/agent-health-reporting` deliverable path of [UAD-E03-WP15-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/342). Per the repo package convention, hyphenated directories under `packages/` must not contain Python modules.

**The real implementation lives in [`packages/uad_agent_health_reporting/`](../../uad_agent_health_reporting/):**

- `agent_health_reporting.py` — the versioned contract: minimized local health report (collector running, last success, backlog, error taxonomy), redacted status export, degraded modes, no permission versus no assets, fail-closed input.
- `tests/test_agent_health_reporting.py` — the table-driven suite, with sentinel redaction checks and negative controls.
- `README.md` — usage notes.

Contract documentation: `docs/planning/e03/health.md`. Fixtures: `tests/fixtures/planning/e03/agent-health-reporting.json`.
