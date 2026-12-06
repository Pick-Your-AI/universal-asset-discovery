# Planning: verified user_data deletion (#522, UAD-E07-WP17-T01)

Dependency: [#519](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/519) (scoped user_data access), merged on `main`. Uses #1081 (retention engine: holds, tombstones, restore reconciliation) and #512 (user-device association). Deliverable: [`services/api/user-data/user-data-deletion/`](../../../services/api/user-data/user-data-deletion/README.md).

## Scope

Verified tenant and principal deletion states, explicit governed holds, replay-safe tombstones and propagation to derived views and exports; no deletion of global catalog entities. Out of scope: DDL, the API endpoint, physical purge of backups (handled by retention expiry and restore reconciliation).

## Input contract, output shape and disposition

The fixture `tests/fixtures/uad/tenant-device/user-data-deletion.json` defines:
- **Input** (`input_contract`): `request`, `verify`, `execute`, `ingest` and `restore` with the fields listed there; members, records, derived views, exports, holds, backups, retention days and a catalog sample are given up front.
- **Output** (`output_shape`): the execution report, refusal codes, ingest outcome and restore reconciliation.
- **Disposition:** each of the 7 cases states `input`, `expected_output` and `disposition`.

## Acceptance criteria and evidence

| Criterion | Evidence |
|---|---|
| Allowed deletion removes tenant data from active views | case `principal-self-deletion-on-shared-device` (active records, derived views, export states checked) |
| Prevents replay resurrection | cases `late-duplicate-cannot-resurrect`, `restore-does-not-resurrect` |
| Holds and lawful backup limits reported accurately | case `held-record-is-kept-and-reported` (hold id); `backups_pending` with expiry in the self-deletion case |
| The spec names the input contract, output shape and disposition | section above; `test_each_case_names_input_output_and_disposition` |
| The contract passes the named fixture cases | `test_all_cases_behave_as_declared` |
| Testing requirement: delete/retry after late duplicate, held record, shared device, foreign tenant | `test_delete_retry_late_duplicate_held_shared_and_foreign_tenant` |

## Decisions for review

1. Execution needs a separate verification step (second admin, or principal re-authentication).
2. Audit records are never deleted by a deletion request; they follow audit retention.
3. On a shared device, a principal's deletion removes only that principal's records.
4. Backups are not edited; they are reported with their expiry and filtered at restore by tombstones.

## Follow-up

- DDL and API endpoint for deletion requests (with the PostgreSQL and API owners).
- Wire `ingest` refusal into the ingest pipeline before persistence.
