# E02 planning: conflict resolution (#282, UAD-E02-WP15-T01)

Dependencies: [#278](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/278) (catalog identity resolution) and [#280](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/280) (deduplication), both merged on `main`. Uses #284 (confidence tiers), also merged.

## Path mapping

| Work-item path | Delivered at | Why |
|---|---|---|
| `packages/normalization/conflict-resolution` | [`packages/uad_conflict_resolution/`](../../../packages/uad_conflict_resolution/README.md) | Python cannot import a folder with a hyphen in its name. The work-item folder keeps only a pointer README, no code. |

## Scope

Keep disagreeing claims and a stable history; compute the current preferred view by confidence, source authority, precision and freshness with deterministic tie-breaks; reversible adjudication. Out of scope: tables, reviewer UI and authorization, per-field authority tuning.

## Acceptance criteria and evidence

| Criterion | Evidence |
|---|---|
| Conflict record | README "Conflict record"; every conflict scenario checks the competing claims, preferred claim, status and deciding criterion |
| Reversible adjudication without destroying losing evidence | scenarios `explicit-user-choice-then-revert`, `explicit-user-correction-adds-a-claim`; `test_losing_evidence_is_never_removed` |
| The contract passes the named fixture cases | `tests/fixtures/planning/e02/conflict.json`, 10 scenarios; `test_every_scenario_behaves_as_declared` |
| Testing requirement: newer low-confidence versus older authoritative claim, tie, explicit user correction | `test_newer_low_confidence_tie_and_user_correction`; `test_tie_break_ignores_input_order` |

## Decisions for review

1. Criteria order: confidence tier, source authority, precision, freshness, then smallest claim id.
2. Authority values per source kind are a starting proposal.
3. A user correction is a claim of its own (`user_correction`), so it is traceable and reversible like any other.
4. Agreeing claims never produce a conflict record.

## Follow-up

- Tables for claims, conflict records and adjudications in `user_data`.
- Reviewer workflow and authorization for adjudication.
- Per-field authority overrides if measurements show the need.
