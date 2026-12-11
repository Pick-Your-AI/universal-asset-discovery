# Capability registration — package pointer

This directory exists for the `packages/agent-runtime/capability-registration` deliverable path of [UAD-E03-WP17-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/346). Per the repo package convention, hyphenated directories under `packages/` must not contain Python modules.

**The real implementation lives in [`packages/uad_capability_registration/`](../../uad_capability_registration/):**

- `capability_registration.py` — the versioned contract: explicit manifest + consent registration of platform, plugin version, permissions and observable source features; fail-closed validation (unapproved/version-incompatible collectors, unsigned descriptors, read denials, revoked consent, unapproved or workload capabilities); static+runtime states (supported/unsupported/unknown) and update rules.
- `tests/test_capability_registration.py` — the table-driven suite.
- `README.md` — usage notes.

Contract documentation: `docs/planning/e03/registration.md`. Fixtures: `tests/fixtures/planning/e03/capability-registration.json`.
