# E02 planning: schema versioning (#255, UAD-E02-WP12-T01)

Dependency: [UAD-E02-WP10-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/251) (observation envelope), merged on `main`.

## Path mapping

| Work-item path | Delivered at | Why |
|---|---|---|
| `packages/common-contracts/schema-versioning` | [`packages/uad_schema_versioning/`](../../../packages/uad_schema_versioning/README.md) | Python cannot import a folder with a hyphen in its name. The work-item folder keeps only a pointer README, no code. |

## Scope

Schema identifiers, writer and reader windows, compatibility rules and bounded conversion logs, with no silent coercion. Out of scope: durable queues, registry storage, migrating existing envelopes.

## Acceptance criteria and evidence

| Criterion | Evidence |
|---|---|
| Rollback and forward-compatibility plan for fixture versions N-1/N/N+1 | README "Rollback and forward compatibility"; cases `reader-n-processes-mixed-queue`, `rollback-reader-to-n-minus-1-preserves-newer-fields`, `replay-parked-after-registry-learns-major-2`; `test_n_minus_1_n_n_plus_1_rollback_plan` |
| The contract passes the named fixture cases | `tests/fixtures/planning/e02/schema-versions.json`, 7 cases; `test_all_cases_behave_as_declared` |
| Testing requirement: reject unknown incompatible versions without losing queued envelopes; verify known defaults | `test_incompatible_versions_parked_without_loss_and_defaults_applied` |

## Decisions for review

1. Same-major newer fields are preserved, not dropped or rejected.
2. Cross-major reads need a declared converter of `rename` and `default` steps only.
3. Type mismatches are rejected; no coercion.
4. The conversion log is capped at 16 entries; longer conversions are rejected.
5. Envelope v1 → v2 stays unconvertible: no tenant is invented.

## Follow-up

- Durable parked-envelope queue and replay job in ingest.
- Registry storage and publication of writer and reader windows.
