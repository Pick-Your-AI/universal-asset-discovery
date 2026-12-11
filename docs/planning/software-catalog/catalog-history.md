# Catalog History Specification (`UAD-E10-WP24-T01`)

- **Issue**: `#733` (`UAD-E10-WP24-T01`), Parent `#712` (`UAD-E10-WP24`), Subtask `#754` (`UAD-E10-WP24-T01-ST01`)
- **Role**: `SOFTWARE_CATALOG_ENGINEER`
- **Contract Directory**: [`schemas/software-catalog/catalog-history/`](../../../schemas/software-catalog/catalog-history/README.md) — zero `__init__.py` (flat unique basenames)
- **Synthetic Fixture**: [`tests/fixtures/uad/software-catalog/catalog-history.json`](../../../tests/fixtures/uad/software-catalog/catalog-history.json)
- **Dependencies**: #727 (lifecycle information), #729 (deduplication), #731 (catalog ingestion).

## Core Invariants

1. **Append-only ledger**: ingest, transition, correction, supersession, source release, redirect, dedup merge and dedup rollback append events; earlier events never mutate.
2. **As-of correctness**: historical and current views fold events from the ingest snapshot up to the requested as-of timestamp. Redirects resolve only at or after the as-of date they were recorded; supersession and corrections follow the same rule.
3. **No loss of prior assertions**: a license correction appends a new value; the prior license and advisory assertions stay reachable in history and are never dropped from later views.
4. **Distinct claim origins**: `submitted`, `observed` and `inferred` are recorded per event.
5. **No device installations**: tenant, device, installation, serial and user keys are refused at any depth.

## Input Contract

`CatalogHistoryStore.apply(operation)` accepts:

- `ingest`: `{entry: {entry_id, kind, product_id, state?, license?, advisories?}, source, at}`
- `transition`: `{entry_id, from_state?, to_state, at}`
- `correct`: `{entry_id, field: license|product_id|state, new_value, at}`
- `supersede`: `{entry_id, replaced_by, at}`
- `release_source`: `{entry_id, source_release: {...}, at}`
- `redirect`: `{entry_id, redirect_to, at}`
- `dedup_merge`: `{entry_id, merge_into, at}`
- `rollback_dedup`: `{entry_id, at}`
- `current_view`: `{entry_id}`
- `historical_view`: `{entry_id, as_of}`

Refusals: `invalid_shape`, `invalid_source`, `forbidden_keys_found`, `duplicate_entry`, `unknown_entry`, `invalid_transition`, `unknown_operation`.

## Expected Output Shape

- **Event operations**: `{disposition: "accepted", reason: "ok", event: {seq, at, type, entry_id, data}}`.
- **current_view**: `{disposition: "accepted", reason: "ok", entry_id, current: <folded record>, history_event_count}`.
- **historical_view**: `{disposition: "accepted", reason: "ok", entry_id, as_of, view: <folded record>, history_event_count}`.
- **Refused**: `{disposition: "refused", reason: <refusal_code>[, keys]}`.

## Fixture Case Evidence and Dispositions

| Case ID | Input Summary | Key Expected Result |
| --- | --- | --- |
| `CH-001` | two ingestions | both accepted; current views distinct |
| `CH-002` | released then retracted | historical released; current retracted |
| `CH-003` | license correction | historical MIT; current GPL-3.0 |
| `CH-004` | supersession | historical no superseded_by; current set |
| `CH-005` | source release | recorded on current view |
| `CH-006` | redirect as-of | absent before, present after and current |
| `CH-007` | dedup merge + rollback | merged_into set, then cleared |
| `CH-008` | correction after advisories | advisory assertions retained in both views |
| `CH-009` | device key in entry | `forbidden_keys_found` |
| `CH-010` | three claim origins | events record distinct sources |
| `CH-011` | unknown entry view | `unknown_entry` |
| `CH-012` | wrong from_state | `invalid_transition` |
| `CH-013` | correction appends | two events, earlier event untouched |
| `CH-014` | delete_entry op | `unknown_operation` |

## Traceability to Acceptance Criteria

| Criterion | Artifact Evidence | Verification |
| --- | --- | --- |
| Old redirects and observations resolve at correct as-of date; no loss of prior license/advisory assertions on later updates | `CH-002`, `CH-003`, `CH-006`, `CH-008`; dedicated tests `test_retracted_release_historical_and_current`, `test_license_correction_keeps_prior_assertions` | `pytest -q schemas/software-catalog/` |
| Spec names the exact input contract, expected output shape and evidence/disposition per case | Sections above; 14-row evidence table | Reviewer diff against the fixture |
| Implementation passes the named fixture cases | 14 fixture cases replayed | `test_fixture_cases_replay` |
| Testing requirement: two ingestions plus retracted release, license correction and dedup rollback; historical and current views | `CH-001`, `CH-002`, `CH-003`, `CH-007`; dedicated tests `test_dedup_rollback_splits_again`, `test_append_only_ledger_immutability` | `pytest -q schemas/software-catalog/` |
