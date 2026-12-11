# Agent rollback — package pointer

This directory exists for the `packages/agent-runtime/agent-rollback` deliverable path of [UAD-E03-WP14-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/318). Per the repo package convention, hyphenated directories under `packages/` must not contain Python modules.

**The real implementation lives in [`packages/uad_agent_rollback/`](../../uad_agent_rollback/):**

- `agent_rollback.py` — the versioned contract: journaled install/commit/rollback transaction, crash recovery without duplicate send, quarantine of incompatible records (never deletion), provenance/consent preservation, strict semver.
- `tests/test_agent_rollback.py` — the table-driven suite.
- `README.md` — usage notes.

Contract documentation: `docs/planning/e03/rollback.md`. Fixtures: `tests/fixtures/planning/e03/agent-rollback.json`.
