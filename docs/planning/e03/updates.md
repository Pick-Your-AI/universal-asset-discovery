# Agent Updates Specification (`UAD-E03-WP13-T01`)

- **Issue**: `#316` (`UAD-E03-WP13-T01`), Parent `#107` (`UAD-E03-WP13`)
- **Role**: `COLLECTOR_RUNTIME_ENGINEER`
- **Importable Package**: [`packages/uad_agent_updates/`](../../../packages/uad_agent_updates/README.md)
- **Pointer Location (work item path)**: [`packages/agent-runtime/agent-updates/README.md`](../../../packages/agent-runtime/agent-updates/README.md) — zero Python files there.
- **Synthetic Fixture**: [`tests/fixtures/planning/e03/agent-updates.json`](../../../tests/fixtures/planning/e03/agent-updates.json)
- **Dependency**: E03 platform abstraction (#292) — the update contract is scoped to the UAD agent runtime, never upstream client software.

## Core Invariants

1. **Agent-Scoped Artifacts Only**: every manifest declares `agent_scope: "uad_agent"`; artifacts for upstream clients (Folding@home, BOINC, ...) are refused with `out_of_scope_artifact`.
2. **Signed Artifact Verification**: each manifest carries an HMAC-SHA256 signature over the canonical manifest body (manifest id, scope, version, schema version, channel, artifact digest, artifact size, key id). Synthetic key material derives deterministically from the key id — no key bytes live in fixtures or manifests. Missing, unknown-key or mismatched signatures refuse with `invalid_signature`.
3. **Staged Installation**: `stage_update` verifies the version, schema and channel gates plus the artifact SHA-256 before staging anything; the current agent version stays active until a successful `commit_update`.
4. **Version And Schema Gates**: an older or equal version refuses with `version_not_newer_refused`; a manifest schema lower than the current schema refuses with `backwards_schema_rejected`.
5. **Channel Gates Without Widening**: a stable agent never accepts a beta manifest (`channel_gate_refused`); a beta agent accepts stable and beta. The agent's channel never changes on its own — there is no automatic policy widening.
6. **Interrupted Update Recovery**: a staged artifact is re-hashed at commit; a tampered stage fails with `tampered_artifact`, and `recover_interrupted` discards it (`discarded_tampered_stage`) or reports it `recoverable`. Throughout, the prior version remains active and recoverable.

## Input Contract

`AgentUpdateStore.apply(operation)` accepts:

- `submit_manifest`: `{manifest: {manifest_id, agent_scope, version, schema_version, channel, artifact_digest, artifact_size, key_id, signature}}`
- `stage_update`: `{manifest_id, artifact_bytes, current?}` — `current` defaults to the store's current state.
- `commit_update`: no parameters.
- `tamper_staged`: `{artifact_bytes}` — test hook simulating attacker replacement.
- `recover_interrupted`: no parameters.
- `status`: no parameters.

Refusals: `invalid_manifest_shape`, `duplicate_manifest`, `out_of_scope_artifact`, `invalid_channel`, `invalid_version_format`, `invalid_schema_version`, `invalid_digest_shape`, `invalid_signature`, `unknown_manifest`, `version_not_newer_refused`, `backwards_schema_rejected`, `channel_gate_refused`, `invalid_artifact_bytes`, `tampered_artifact`, `nothing_staged`, `unknown_operation`.

## Expected Output Shape

- **Accepted**: `{disposition: "accepted", reason: "ok", record: {manifest: {...}}}` (submit), `{..., staged: {manifest_id, digest}}` (stage), `{..., current: {...}}` (commit), `{..., outcome}` (recover), `{..., status: {...}}` (status).
- **Refused**: `{disposition: "refused", reason: <refusal_code>}`.

## Fixture Case Evidence and Dispositions

| Case ID | Input Summary | Key Expected Result |
| --- | --- | --- |
| `AU-001` | valid signed manifest | accepted, verified |
| `AU-002` | upstream client artifact scope | refused `out_of_scope_artifact` |
| `AU-003` | wrong signature | refused `invalid_signature` |
| `AU-004` | tampered bytes at stage | refused `tampered_artifact`; prior version active |
| `AU-005` | stage + commit | current advances to 1.1.0, schema 2, stage cleared |
| `AU-006` | manifest schema below current | refused `backwards_schema_rejected` |
| `AU-007` | same version | refused `version_not_newer_refused` |
| `AU-008` | beta manifest on stable agent | refused `channel_gate_refused`; channel stays stable |
| `AU-009` | stable manifest on beta agent | accepted stage |
| `AU-010` | interrupted update, tampered, commit, recover | commit `tampered_artifact`; recover `discarded_tampered_stage`; prior version active |
| `AU-011` | interrupted update, valid, recover, commit | recover `recoverable`; commit advances to 1.2.0 |
| `AU-012` | commit without stage | refused `nothing_staged` |
| `AU-013` | stage unknown manifest | refused `unknown_manifest` |
| `AU-014` | channel outside vocabulary | refused `invalid_channel` |
| `AU-015` | signed manifest with a different key | accepted with the bound key id |
| `AU-016` | unsigned manifest | refused `invalid_signature` |
| `AU-017` | leading-zero version | refused `invalid_version_format` |

## Traceability to Acceptance Criteria

| Criterion | Artifact Evidence | Verification |
| --- | --- | --- |
| Provide update manifest, version/channel gates and interrupted update recovery; no automatic policy widening | `AU-001`..`AU-017`; `test_no_automatic_policy_widening`, `test_signature_verification_is_deterministic_and_tamper_evident` | `pytest -q packages/uad_agent_updates/` |
| The implementation passes the named fixture cases | `tests/fixtures/planning/e03/agent-updates.json` (17 cases) | `test_fixture_cases_replay` |
| Testing requirement: tampered fixture or backwards schema is rejected and prior version remains recoverable | `AU-004`, `AU-006`, `AU-010`; `test_tampered_fixture_and_backwards_schema_keep_prior_version` | `test_fixture_cases_replay` |
