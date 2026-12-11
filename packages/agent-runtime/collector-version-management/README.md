# Collector version management — package pointer

This directory exists for the `packages/agent-runtime/collector-version-management` deliverable path of [UAD-E03-WP16-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/344). Per the repo package convention, hyphenated directories under `packages/` must not contain Python modules.

**The real implementation lives in [`packages/uad_collector_version_management/`](../../uad_collector_version_management/):**

- `collector_version_management.py` — the versioned contract: semver parsing, the published compatibility matrix (upgrade / fallback / compatible / quarantine), unknown-version quarantine, and the provenance-preserving record ledger.
- `tests/test_collector_version_management.py` — the table-driven suite.
- `README.md` — usage notes.

Contract documentation: `docs/planning/e03/versions.md`. Fixtures: `tests/fixtures/planning/e03/e03-collector-versions.json`.
