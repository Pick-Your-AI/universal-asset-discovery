# Architecture Decision Records Specification (`UAD-E02-WP19-T01`)

- **Issue**: `#290` (`UAD-E02-WP19-T01`), Parent `#94` (`UAD-E02-WP19`)
- **Role**: `DATA_ARCHITECT`
- **Contract Directory**: [`docs/data-model/architecture-decision-records/`](../../data-model/architecture-decision-records/README.md)
- **Reference Module**: [`docs/data-model/architecture-decision-records/adr_registry.py`](../../data-model/architecture-decision-records/adr_registry.py)
- **Synthetic Fixture**: [`tests/fixtures/planning/e02/adrs.json`](../../../tests/fixtures/planning/e02/adrs.json)
- **Existing ADRs (kept intact)**: [`docs/adrs/0001-separate-collections.md`](../../adrs/0001-separate-collections.md), [`0002-passive-source-contract.md`](../../adrs/0002-passive-source-contract.md), [`0003-open-decisions.md`](../../adrs/0003-open-decisions.md)

## Core Invariants

1. **Strict Status Lifecycle**: `draft -> proposed -> accepted | rejected` and `accepted -> superseded`. Rejected and superseded are terminal. Any other transition is refused with `invalid_status_transition`.
2. **Decisions Stay Open Until Named Owners Agree**: acceptance requires `decision_owners` (recorded at creation) and a non-empty `approvers` list at acceptance time; accepting without named approvers is refused with `acceptance_requires_named_owners`.
3. **Complete Decision Records**: every record must carry alternatives, consequences, migration cost, approval fields and reversibility; a record missing any of them is refused at creation.
4. **Immutability Once Accepted**: an accepted, rejected or superseded record cannot be edited (`adr_immutable`). Replacing an accepted decision requires a NEW record that supersedes it; the old record records `superseded_by`, the new one records `supersedes`, and self-supersession is refused.
5. **Cross-Links To The Architecture**: references to `docs/architecture/three-collections.md`, the separate-collections ADR and the passive-source-contract ADR resolve directly. Any other target (e.g. a schema contract not yet merged) is kept as an explicit link and recorded as an unresolved dependency with an owner — never silently dropped.
6. **Cross-Check Against Schema Contracts**: `cross_check` verifies every `schemas/` link against the repository's actual contract ids; anything missing becomes an unresolved dependency owned by the record's first decision owner (or the named owner) and fails the check with `unresolved_dependency`.
7. **Existing ADRs Stay Intact**: the registry reads the `Status:` lines of `docs/adrs/*.md` without modifying them; 0001 and 0002 load as `accepted`, 0003 as `proposed`.

## Input Contract

`AdrRegistry.apply(operation)` accepts:

- `create_adr`: `{adr: {adr_id, title, decision, alternatives[], consequences[], migration_cost, reversibility, decision_owners[]}}`
- `propose_adr` / `reject_adr`: `{adr_id}`
- `accept_adr`: `{adr_id, approvers[]}`
- `supersede_adr`: `{adr_id, replacement_id}`
- `edit_adr`: `{adr_id, decision}`
- `link_adr`: `{adr_id, target, owner?}`
- `record_dependency`: `{adr_id, dependency, owner}`
- `cross_check`: `{contract_ids[]}`

Refusals: `invalid_adr_shape`, `missing_adr_id`, `duplicate_adr_id`, `missing_title`, `missing_alternatives`, `missing_consequences`, `missing_migration_cost`, `missing_reversibility`, `missing_decision_owners`, `unknown_adr`, `invalid_status_transition`, `acceptance_requires_named_owners`, `self_supersession_refused`, `unknown_replacement`, `adr_immutable`, `invalid_link_shape`, `invalid_dependency_shape`, `duplicate_dependency`, `unresolved_dependency`, `unknown_operation`.

## Expected Output Shape

- **Accepted**: `{disposition: "accepted", reason: "ok", record: {adr_id, title, status, decision, alternatives, consequences, migration_cost, reversibility, decision_owners, approvers, links, unresolved_dependencies, superseded_by, supersedes}}`.
- **Refused**: `{disposition: "refused", reason: <refusal_code>}` (`cross_check` also carries `violations`).

## Fixture Case Evidence and Dispositions

| Case ID | Input Summary | Key Expected Result |
| --- | --- | --- |
| `ADR-001` | create -> propose -> accept with approvers | `draft -> proposed -> accepted` |
| `ADR-002`..`ADR-006` | records missing alternatives / consequences / migration cost / reversibility / owners | refused `missing_<field>` |
| `ADR-007` | accept without approvers | refused `acceptance_requires_named_owners` |
| `ADR-008` | edit an accepted record | refused `adr_immutable` |
| `ADR-009` | edit a draft | accepted; draft edits allowed |
| `ADR-010` | supersede an accepted record | old `superseded` with `superseded_by`, still immutable |
| `ADR-011` | supersede itself | refused `self_supersession_refused` |
| `ADR-012` | accept straight from draft | refused `invalid_status_transition` |
| `ADR-013` | reject then accept | refused; rejected is terminal |
| `ADR-014` | link three-collections + passive discovery | both links accepted |
| `ADR-015` | link an unmerged schema contract | recorded as unresolved dependency with owner |
| `ADR-016` | cross-check with a missing contract | refused `unresolved_dependency`, owner recorded |
| `ADR-017` | cross-check with the contract present | accepted |
| `ADR-018` | add a link to an accepted record | refused `adr_immutable` |
| `ADR-019` | duplicate adr_id | refused `duplicate_adr_id` |

## Traceability to Acceptance Criteria

| Criterion | Artifact Evidence | Verification |
| --- | --- | --- |
| Record alternatives, consequences, migration cost, approval fields and reversibility | `create_adr` required fields; `ADR-002`..`ADR-006`, `ADR-007` | `test_fixture_replay_expectations` |
| The implementation passes the named fixture cases | `tests/fixtures/planning/e02/adrs.json` (19 cases) | `test_fixture_replay_expectations` |
| Testing requirement: cross-check decisions against schema contracts and record every unresolved dependency with owner | `cross_check`, `ADR-015`..`ADR-017`; `test_unresolved_dependencies_carry_an_owner`, `test_existing_repo_adrs_load_with_correct_statuses` | `pytest -q docs/data-model/architecture-decision-records/` |
