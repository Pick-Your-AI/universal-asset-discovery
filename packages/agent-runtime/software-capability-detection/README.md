# Software capability detection — package pointer

This directory exists for the `packages/agent-runtime/software-capability-detection` deliverable path of [UAD-E03-WP06-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/302). Per the repo package convention, hyphenated directories under `packages/` must not contain Python modules.

**The real implementation lives in [`packages/uad_software_capability_detection/`](../../uad_software_capability_detection/):**

- `software_capability_detection.py` — the versioned contract: passive source adapter fixture for package, platform and installation occurrences; authorized-source reads, duplicate collapse, side-by-side versions with public roots, private-path redaction, absent-API empty result, inaccessible-source/alias handling without removal inference.
- `tests/test_software_capability_detection.py` — the table-driven suite.
- `README.md` — usage notes.

Contract documentation: `docs/planning/e03/software-detection.md`. Fixtures: `tests/fixtures/planning/e03/software-detection.json`.
