# User Data Correction Specification (`UAD-E07-WP16-T01`)

- **Issue**: `#521` (`UAD-E07-WP16-T01`), Parent `#489` (`UAD-E07-WP16`), Subtask `#553` (`UAD-E07-WP16-T01-ST01`)
- **Role**: `USER_DATA_API_ENGINEER`
- **Contract Directory**: [`services/api/user-data/user-data-correction/`](../../services/api/user-data/user-data-correction/README.md)
- **Contract Module**: [`services/api/user-data/user-data-correction/user_data_correction.py`](../../services/api/user-data/user-data-correction/user_data_correction.py)
- **Synthetic Fixture**: [`tests/fixtures/uad/tenant-device/user-data-correction.json`](../../tests/fixtures/uad/tenant-device/user-data-correction.json)
- **Dependencies**: device observations (#514, immutable observations with lineage), scoped user_data access (#519, tenant boundary and roles), conflict resolution (#282, append-only superseding decisions).

## Core Invariants

1. **Append-Only Superseding Corrections**: a correction never overwrites the original observation; it records `previous_value`, `corrected_value`, `base_version`, `new_version`, actor, role, reason, evidence and time. The original value and seeding metadata stay on the record.
2. **Authorized Scope Only**: `owner`, `admin` and `operator` may correct; `member` is refused with `unauthorized_role`. The corrected value becomes current only within the authorized tenant's view.
3. **Fail Closed On Cross-Tenant And Unknown**: a record outside the caller's tenant and an unknown record give the identical refusal `cross_tenant_or_unknown`; the detail goes to the internal audit path, never to the caller.
4. **Concurrent Edits Never Overwrite**: every correction names the base version it supersedes; a stale base version refuses with `stale_version`, so the first writer's value survives.
5. **Rollback Preserves Evidence**: a rollback is itself a superseding correction restoring the previous value; the original correction and the rollback both remain on record. Only the current correction can be rolled back: if a later correction superseded it, the rollback refuses with `stale_version` so the later value is never silently discarded; a correction that was already rolled back refuses with `already_rolled_back`.
6. **As-Of Queries Are Deterministic**: `as_of` returns the value current at the asked time — the original value before the correction, the corrected value after.
7. **Shared Catalogs Untouched**: no operation in this contract can mutate hardware_catalog or software_catalog records (`unknown_operation` for anything else).

## Input Contract

`CorrectionStore.apply(operation)` accepts:

- `seed_observation`: `{observation: {observation_id, tenant_id, device_uuid, subject, value, observed_at?}}`
- `correct_observation`: `{claim: {tenant_id, role}, observation_id, correction_id?, field, corrected_value, base_version, actor, reason, evidence: [{source_id, recorded_at}], corrected_at}`
- `rollback_correction`: `{claim, correction_id, rollback_id?, actor, reason, rolled_back_at}`
- `view_observation`: `{claim, observation_id}`
- `as_of`: `{claim, observation_id, at}`

Refusals: `invalid_observation_shape`, `duplicate_observation`, `invalid_claim_shape`, `unauthorized_role`, `cross_tenant_or_unknown`, `invalid_correction_shape`, `stale_version`, `missing_evidence`, `invalid_evidence_shape`, `duplicate_correction_id`, `unknown_correction`, `already_rolled_back`, `unknown_operation`.

## Expected Output Shape

- **Accepted**: `{disposition: "accepted", reason: "ok", record|correction|...}`.
- **Refused**: `{disposition: "refused", reason: <refusal_code>}`.

## Fixture Case Evidence and Dispositions

| Case ID | Input Summary | Key Expected Result |
| --- | --- | --- |
| `UC-001` | owner corrects | version 2, corrected value current |
| `UC-002` | as-of before/after correction | original before, corrected after |
| `UC-003` | second correction on stale base | refused `stale_version`; first value survives |
| `UC-004` | other tenant corrects | refused `cross_tenant_or_unknown`; value unchanged |
| `UC-005` | unknown observation | identical refusal as cross-tenant |
| `UC-006` | member corrects | refused `unauthorized_role` |
| `UC-007` | no evidence | refused `missing_evidence` |
| `UC-008` | rollback | value restored, version 3, `rollback_of` linked, evidence retained |
| `UC-009` | member rolls back | refused `unauthorized_role` |
| `UC-010` | unknown correction rollback | refused `unknown_correction` |
| `UC-011` | original never overwritten | original via as-of, corrected current |
| `UC-012` | catalog mutation op | refused `unknown_operation` |
| `UC-013` | missing actor/reason | refused `invalid_correction_shape` |
| `UC-014` | cross-tenant view | refused `cross_tenant_or_unknown` |
| `UC-015` | concurrent writers | first accepted, second `stale_version` |
| `UC-016` | evidence missing recorded_at | refused `invalid_evidence_shape` |

## Traceability to Acceptance Criteria

| Criterion | Artifact Evidence | Verification |
| --- | --- | --- |
| Corrected value becomes current only in authorized scope; concurrent edits do not overwrite and rollback preserves evidence | `UC-001`, `UC-004`/`UC-006`/`UC-014`, `UC-003`/`UC-015`, `UC-008`; `test_concurrent_corrections_never_overwrite`, `test_original_observation_is_never_overwritten` | `pytest -q services/api/user-data/user-data-correction/ services/api/` |
| The spec names the exact input contract, expected output shape and evidence/disposition per case | Input contract and output shape sections above; 16-row evidence table | Reviewer diff against the fixture |
| The implementation passes the named fixture cases | `tests/fixtures/uad/tenant-device/user-data-correction.json` (16 cases) | `test_fixture_cases_replay` |
| Testing requirement: valid correction, stale version, cross-tenant denial and as-of queries preceding correction | `UC-001`, `UC-003`, `UC-004`, `UC-002` | `test_fixture_cases_replay` |
