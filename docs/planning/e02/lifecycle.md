# Data Lifecycle Architecture Specification (`UAD-E02-WP18-T01`)

- **Issue**: `#288` (`UAD-E02-WP18-T01`), Parent `#93` (`UAD-E02-WP18`)
- **Role**: `DATA_ARCHITECT`
- **Contract Directory**: [`docs/data-model/data-lifecycle-architecture/`](../../data-model/data-lifecycle-architecture/README.md)
- **Reference Module**: [`docs/data-model/data-lifecycle-architecture/data_lifecycle.py`](../../data-model/data-lifecycle-architecture/data_lifecycle.py)
- **Synthetic Fixture**: [`tests/fixtures/planning/e02/lifecycle.json`](../../../tests/fixtures/planning/e02/lifecycle.json)
- **Dependencies**: historical observation model (#286), source provenance (#253), envelope (#245), retention policy engine (#1081).

## Core Invariants

1. **Sealed Ingest**: every record enters as `ingest` with a verified payload SHA-256 digest and auth tag computed on read; an unsealed record never activates.
2. **Linear State Machine**: `ingest -> active -> archived -> tombstoned -> reconciled`. `reconciled` is terminal. No state is skipped and no transition reverses deletion.
3. **Legal Hold Is An Overlay, Not A State**: holds apply to `ingest`/`active`/`archived`; `HELD` has the highest precedence, suppresses deletion (refusal `legal_hold_precedence`), and a hold on a tombstoned or reconciled record is refused (`hold_after_deletion_refused`).
4. **Deletion Emits Receipts**: deletion (consent revoke `erasure` or `retention_expiry`) purges the value but keeps ids, digest, reason and times, and emits a LineageTombstone plus a scoped deletion receipt. `RECONCILED_DELETED` is reached only after the restore drill confirms the record is absent from the restored dataset.
5. **Restore-Time Reconciliation Gate**: `gate_m6_restore_deletion_drill` fails a restored dataset when a held record is missing (`legal_hold_violation`), a tombstoned record is present (`deletion_drill_violation`), or a tombstone has no receipt (`missing_deletion_receipt`).
6. **Three-Collection Isolation With Domain Owners**: collection owners follow the three-collection contract (`uad_user_data_owner`, `uad_hardware_catalog_owner`, `uad_software_catalog_owner`); user_data retention-class owners follow the retention policy contract (tenant data owner for `raw_data`/`projected_history`, platform operator for `audit_logs`/`platform_backups`). Catalog records are products/releases, never tenant traces.
7. **Tenant-Scoped Erasure**: deleting one tenant's traces tombstones only that tenant's records, keeps other tenants' records active, leaves both catalogs untouched, and exports a receipt scoped to exactly that tenant's record ids.

## State Table

| state | meaning | owner | exits |
| --- | --- | --- | --- |
| `ingest` | sealed raw envelope; digest + auth tag verified on read | per collection owner | `active` |
| `active` | serves current reads | per collection owner | `archived`, `tombstoned` |
| `archived` | offloaded (detached partitions / 3B offload) | per collection owner | `active` (restore), `tombstoned` |
| `tombstoned` | value purged; lineage tombstone + receipt emitted | per collection owner | `reconciled` |
| `reconciled` | terminal; `RECONCILED_DELETED` confirmed by the restore drill | data platform operator | — |

## Input Contract

`DataLifecycleStore.apply(operation)` accepts:

- `ingest_record`: `{record: {record_id, collection, tenant_id? (user_data), payload}}`
- `activate` / `archive` / `restore`: `{record_id}`
- `place_hold` / `release_hold`: `{record_id, hold_id?}`
- `delete_record`: `{record_id, reason (erasure|retention_expiry), deleted_at?}`
- `reconcile_deletion`: `{record_id, restored_dataset_ids[]}`
- `delete_tenant_traces`: `{tenant_id, deleted_at?}`
- `validate_restore_drill`: `{restored_dataset_ids[]}`

Refusals: `invalid_record_shape`, `missing_record_id`, `duplicate_record_id`, `unknown_collection`, `missing_tenant`, `unknown_record`, `invalid_state_transition`, `unsealed_record`, `hold_after_deletion_refused`, `legal_hold_precedence`, `invalid_deletion_reason`, `missing_deletion_receipt`, `deletion_receipt_mismatch`, `hold_not_present`, `legal_hold_violation`, `deletion_drill_violation`, `unknown_operation`.

## Expected Output Shape

- **Accepted**: `{disposition: "accepted", reason: "ok", record: {...}}` (state transitions), `{..., receipt: {...}}` (deletions), `{..., gate, status: "PASS"}` (restore drill).
- **Refused**: `{disposition: "refused", reason: <refusal_code>}` (drill refusals also carry `violations`).

## Fixture Case Evidence and Dispositions

| Case ID | Input Summary | Key Expected Result |
| --- | --- | --- |
| `LC-001` | ingest then activate | `ingest` -> `active` |
| `LC-002` | activate unknown record | refused `unknown_record` |
| `LC-003` | active -> archived -> restore | full archive round-trip |
| `LC-004` | ingest -> archive | refused `invalid_state_transition` |
| `LC-005` | active -> delete `erasure` | `tombstoned` with receipt |
| `LC-006` | archived -> delete `retention_expiry` | `tombstoned` |
| `LC-007` | hold then delete | refused `legal_hold_precedence`, state unchanged |
| `LC-008` | hold, release, delete | `tombstoned` |
| `LC-009` | delete then reconcile (absent) | `reconciled` `RECONCILED_DELETED` |
| `LC-010` | reconcile while record present | refused `deletion_receipt_mismatch` |
| `LC-011` | reconcile without tombstone | refused `missing_deletion_receipt` |
| `LC-012` | hold after tombstone | refused `hold_after_deletion_refused` |
| `LC-013` | restore a reconciled record | refused `invalid_state_transition` (terminal) |
| `LC-014` | tenant-scoped erasure with catalogs | tenant A tombstoned, tenant B active, both catalogs active, receipt ids exactly tenant A |
| `LC-015` | drill: held present, tombstone absent, receipt exists | `PASS` |
| `LC-016` | drill: held record missing | refused `legal_hold_violation` |
| `LC-017` | drill: tombstoned record present | refused `deletion_drill_violation` |
| `LC-018` | duplicate record id | refused `duplicate_record_id` |
| `LC-019` | unknown collection | refused `unknown_collection` |
| `LC-020` | user_data without tenant | refused `missing_tenant` |
| `LC-021` | unknown deletion reason | refused `invalid_deletion_reason` |

## Traceability to Acceptance Criteria

| Criterion | Artifact Evidence | Verification |
| --- | --- | --- |
| Document queues, blob retention and catalog independence; schedule durations only after owner review | State table and domain-owner table above; `data_lifecycle.py` `COLLECTION_OWNERS`/`CLASS_OWNERS`; no numeric TTLs are invented here (retention policy #1081 owns durations, ADR 0003) | `test_domain_owners_cover_every_collection_and_class` |
| The implementation passes the named fixture cases | `tests/fixtures/planning/e02/lifecycle.json` (21 cases) | `test_fixture_replay_expectations` |
| Testing requirement: deletion fixture removes one tenant's traces, keeps unrelated product records, and exports a scoped receipt | `LC-014`; `test_tenant_scoped_deletion_keeps_unrelated_records`, `test_deletion_emits_scoped_receipt_with_lineage_ids` | `pytest -q docs/data-model/data-lifecycle-architecture/` |
