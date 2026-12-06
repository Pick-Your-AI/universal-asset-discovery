# E02 planning: deduplication (#280, UAD-E02-WP14-T01)

Dependencies: [#251](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/251) (observation envelope) and [#253](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/253) (source provenance), both merged on `main`.

## Path mapping

| Work-item path | Delivered at | Why |
|---|---|---|
| `packages/deduplication/deduplication` | [`packages/uad_deduplication/`](../../../packages/uad_deduplication/README.md) | Importable package following the `packages/uad_*` convention. The work-item folder keeps only a pointer README, no code. |

## Scope

Deduplicate retries by scoped identity and content digest without merging independent claims from different sources. Out of scope: conflict resolution, durable storage, retention of evidence.

## Acceptance criteria and evidence

| Criterion | Evidence |
|---|---|
| Same-ID same-bytes idempotence | README "Outcomes"; scenario `replay-twice-then-inconsistent-payload` (deliveries 2 and 3 are `duplicate`) and `conflict-variants-are-each-idempotent` |
| Same-ID different-bytes conflict handling | same scenarios (`conflict`, first payload kept, both variants stored) |
| The contract passes the named fixture cases | `tests/fixtures/planning/e02/dedup.json`, 5 scenarios; `test_every_scenario_behaves_as_declared` |
| Testing requirement: replay twice, deliver an inconsistent payload with the same ID, verify preserved forensic evidence | `test_replay_twice_then_inconsistent_payload_keeps_forensic_evidence` |

## Decisions for review

1. A conflicting payload is kept as another variant; the first payload is never overwritten.
2. Identical bytes from two sources or two tenants are two claims, never one.
3. A delivery with a key that does not match its own tenant, source and record is rejected.

## Follow-up

- Durable, append-only storage of events and payloads in `user_data`.
- Versioned conflict resolution records.
- Retention and deletion of preserved payloads.
