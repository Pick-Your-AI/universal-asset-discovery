# Confidence and Verification Specification (`UAD-E02-WP16-T01`)

- **Issue**: `#284` (`UAD-E02-WP16-T01`), Parent `#91` (`UAD-E02-WP16`)
- **Role**: `DATA_ARCHITECT`
- **Importable Package**: [`packages/uad_confidence/`](../../../packages/uad_confidence/README.md)
- **Pointer Location (work item path)**: [`packages/common-contracts/confidence-and-verification/README.md`](../../../packages/common-contracts/confidence-and-verification/README.md)
- **Synthetic Fixture**: [`tests/fixtures/planning/e02/confidence.json`](../../../tests/fixtures/planning/e02/confidence.json)
- **Dependency**: source provenance (`UAD-E02-WP11-T01`, #253) — evidence entries and source ids follow its origin rules.

## Core Invariants

1. **Evidence Tiers, Never Probability**: confidence is one of four ordered tiers — `unknown`, `evidence_backed`, `public_spec`, `verified`. There is no numeric probability anywhere in the model; derivation is an explicit deterministic rule, not an estimate.
2. **No Evidence Cannot Become Verified**: an empty evidence set derives `unknown` with verification state `unknown`; `verified` requires a public specification AND an independent confirmation.
3. **Independence Is Checked, Not Assumed**: two dependent reports do not count as independent. A confirmation is dependent when its `source_id` equals a specification entry's source, or when it lists a specification entry's `evidence_id` in `derived_from` — it then cannot promote the field past `public_spec`. Two independent observations without any specification stay `evidence_backed`, never `verified`.
4. **Source and Field Granularity**: assessment happens per field (`field_id`); one source reporting one field counts once regardless of duplicates; a record assessment is an independent assessment per field with no cross-field influence.
5. **Unverified Claims Distinct From Verified Facts**: claims carry `claim_origin` (`submitted`, `observed`, `inferred`) and a source; they are reported as `unverified_claims` and never influence the tier. Only `verified` fields appear in `verified_fields`.
6. **Calibration Ownership Is Tier-Based**: `unknown` and `evidence_backed` are calibrated by the collecting agent; `public_spec` and `verified` are calibrated by the catalog data architect. The ownership table is machine-readable via the `calibration_owners` operation.

## Tier Criteria

| tier | criterion | verification state | calibration owner | derived rule |
| --- | --- | --- | --- | --- |
| `unknown` | no evidence entries | `unknown` | agent | `no_evidence` |
| `evidence_backed` | one or more observation entries (or an unpaired confirmation), no public spec | `unverified` | agent | `observations_without_public_spec` |
| `public_spec` | at least one `public_spec` entry, no independent confirmation | `unverified` | data_architect | `public_spec_without_independent_confirmation` |
| `verified` | `public_spec` entry plus at least one independent confirmation | `verified` | data_architect | `public_spec_with_independent_confirmation` |

## Input Contract

`apply(operation)` accepts:

- `assess_field`: `{field_id, evidence[], claims[]}` — one field, one deterministic assessment.
- `assess_record`: `{fields: [{field_id, evidence[], claims[]}]}` — independent per-field assessments.
- `calibration_owners`: no parameters — returns the tier-to-owner table.

Evidence entries: `{evidence_id, source_id, kind, field?, derived_from?}` with `kind` in `observation | public_spec | independent_confirmation`. Refusals: `missing_field_id`, `invalid_evidence_shape`, `invalid_evidence_kind`, `invalid_claim_shape`, `unknown_operation`.

## Expected Output Shape

- **Accepted**: `{disposition: "accepted", reason: "ok", assessment: {field_id, tier, verification_state, calibration_owner, derived_rule, evidence_count, independent_sources, verified_fields, unverified_claims}}` (or `assessments` for `assess_record`).
- **Refused**: `{disposition: "refused", reason: <refusal_code>, field_id?}`.

## Fixture Case Evidence and Dispositions

| Case ID | Input Summary | Expected Disposition / Tier | Key Invariant Verified |
| --- | --- | --- | --- |
| `CONF-001` | no evidence | accepted / `unknown` | No evidence cannot become verified. |
| `CONF-002` | one observation | accepted / `evidence_backed` | Single observation backs, does not verify. |
| `CONF-003` | two entries, same source | accepted / `evidence_backed`, evidence_count 1 | Same source counts once. |
| `CONF-004` | public spec only | accepted / `public_spec` | Spec without confirmation is unverified. |
| `CONF-005` | spec + independent confirmation | accepted / `verified` | Independent confirmation verifies. |
| `CONF-006` | spec + confirmation, same source | accepted / `public_spec` | Same source is not independent. |
| `CONF-007` / `CONF-008` | confirmation `derived_from` a spec entry | accepted / `public_spec` | Dependent reports do not verify. |
| `CONF-009` | two independent observations, no spec | accepted / `evidence_backed` | Independent observations alone never verify. |
| `CONF-010` | confirmation without any spec | accepted / `evidence_backed` | Unpaired confirmation cannot verify. |
| `CONF-011` | spec + submitted claim | accepted / `public_spec` | Claims never raise the tier. |
| `CONF-012` | record with verified + empty fields | accepted / tiers `[verified, unknown]` | Field granularity, no cross-field bleed. |
| `CONF-013`..`CONF-016` | bad kind / bad shape / bad claim origin / missing field id | refused | Shape and kind refusals. |
| `CONF-017` | calibration owners op | accepted | Tier-based calibration ownership. |

## Traceability to Acceptance Criteria

| Criterion | Artifact Evidence | Verification |
| --- | --- | --- |
| Define criteria for verified/public spec/evidence-backed observation/unknown and calibration owner | Tier table above; `confidence_model.py` tier/state/owner tables; `CONF-017` | `test_tier_tables_are_consistent` |
| The implementation passes the named fixture cases | `tests/fixtures/planning/e02/confidence.json` (17 cases) | `test_fixture_replay_expectations` |
| Testing requirement: no evidence cannot become verified; two dependent reports do not count as independent | `CONF-001`, `CONF-006`..`CONF-009`; `test_no_evidence_can_never_become_verified`, `test_two_dependent_reports_do_not_count_as_independent` | `pytest -q packages/uad_confidence/` |
