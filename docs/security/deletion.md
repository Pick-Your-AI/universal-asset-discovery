# Subject Deletion Across Storage, Views, Copies, and Backups (`UAD-E16-WP14-T01`)

- **Issue:** [#1216](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1216) (Parent: `UAD-E16-WP14` / [#1200](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1200); Subtasks: `UAD-E16-WP14-T01-ST01` / [#1241](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1241), `UAD-E16-WP14-T01-ST02` / [#1242](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1242))
- **Fixture:** [`tests/fixtures/security/deletion.json`](../../tests/fixtures/security/deletion.json) (synthetic only, zero real PII, serials, or credentials)
- **Contract implementation & tests:** [`e16_wp14_specify_subject_deletion_across_storage_and_back.py`](e16_wp14_specify_subject_deletion_across_storage_and_back.py), [`test_e16_wp14_specify_subject_deletion_across_storage_and_back.py`](test_e16_wp14_specify_subject_deletion_across_storage_and_back.py), [`test_e16_wp14_st01_define_deletion_state_machine.py`](../../tests/contracts/test_e16_wp14_st01_define_deletion_state_machine.py)
- **Grounding:** [Three independent collections](../architecture/three-collections.md), [Security architecture](architecture.md), [Consent](consent.md), [Audit](audit.md), [Minimization](minimization.md), [E14-14 retention policy](../architecture/contracts/e14-14-retention-policy.md), [E14-15 backup strategy](../architecture/contracts/e14-15-backup-strategy.md), [E14-16 restore procedure](../architecture/contracts/e14-16-restore-procedure.md)

## 1. Architectural Invariants and Three-Collection Isolation

1. **Delete tenant/device data without touching independent catalogs.** PostgreSQL isolates `user_data`, `hardware_catalog`, and `software_catalog`. Subject, device, and tenant deletions purge only tenant-scoped rows in `user_data`, permitted derived views (`derived_views`), and asynchronous copies (`async_copies`). Independent catalog facts in `hardware_catalog` and `software_catalog` are **never** deleted—even when deleted observations or installations held `catalog_id` references shared across tenants or left unreferenced after deletion.
2. **Unit-specific records and lineage remain inside `user_data`.** Unit-specific device records, raw envelopes, normalized observations (with unverified fields kept explicit), software installations, compute telemetry, and consents reside strictly inside `user_data`. Deletion replaces purged records with payload-free `user_data.deletion_tombstones` preserving source lineage references (`source_id`, `source_record_id`, `payload_sha256`) without raw observation payloads or serials.
3. **Passive discovery vs. compute participation.** Deleting `user_data.telemetry` or withdrawing `user_data.consents` respects the explicit separation between `passive_discovery` and `compute_participation` (`consent.md`). Deletion does not grant or activate compute execution.
4. **Identifier-free verifiable receipts.** Deletion receipts and restore reconciliation receipts (`receipt_version = "1.0.0"`) are bound by canonical SHA-256 `receipt_digest` values and aggregate counts, and **never** expose raw `tenant_id`, `subject_id`, `device_id`, `actor_id`, `unit_serial`, `username`, `email`, or raw payload values.
5. **Explicit reporting of blocked backup classes and legal holds.** Immutable backup snapshots (`immutable_worm_snapshot`) and active legal holds (`legal_hold_backup_archive`, `active_legal_hold`) cannot be purged in-place and are never silently omitted: every receipt explicitly lists them under `blocked_backup_classes` and `blocked_legal_holds` using opaque SHA-256 reference digests.

## 2. Deletion State Machine (`UAD-E16-WP14-T01-ST01`)

The deletion workflow separates five distinct phases so rejected, unauthenticated, or mismatched requests never mutate requested subjects, derived views, async copies, or tombstones:

```mermaid
stateDiagram-v2
  [*] --> RECEIVED
  RECEIVED --> AUTHENTICATED : request_authentication ok
  RECEIVED --> REJECTED_AUTH : unauthenticated / unauthorized / no step-up (zero mutations)
  AUTHENTICATED --> SCOPE_VERIFIED : scope_verification ok
  AUTHENTICATED --> REJECTED_SCOPE : tenant_mismatch / unknown_scope / idempotency_conflict (zero mutations)
  AUTHENTICATED --> IDEMPOTENT_REPLAY : duplicate idempotency_key + identical scope (return prior receipt)
  SCOPE_VERIFIED --> PURGING : install in-flight DeletionFence
  PURGING --> PURGE_COMPLETE : all mutable targets purged
  PURGING --> PURGE_PARTIAL : transient async/view purge failure
  PURGE_PARTIAL --> RETRYING : retry within max_purge_retries
  RETRYING --> PURGE_COMPLETE : retry succeeded
  RETRYING --> FAILED_RETRY_EXHAUSTED : retry budget exhausted (fail closed)
  PURGE_COMPLETE --> ACKNOWLEDGED : emit identifier-free receipt + audit record
```

<!-- BEGIN state-machine -->
| Phase | Entry State | Success State | Failure State | Rejection Codes | Mutates Subject Data |
| --- | --- | --- | --- | --- | --- |
| `request_authentication` | `RECEIVED` | `AUTHENTICATED` | `REJECTED_AUTH` | `unauthenticated_request, unauthorized_role, step_up_required` | `false` |
| `scope_verification` | `AUTHENTICATED` | `SCOPE_VERIFIED` | `REJECTED_SCOPE` | `tenant_mismatch, unknown_subject_scope, idempotency_key_conflict` | `false` |
| `purge` | `SCOPE_VERIFIED` | `PURGE_COMPLETE` | `PURGE_PARTIAL` | `transient_copy_purge_failure, audit_sink_unavailable` | `true` |
| `retry` | `PURGE_PARTIAL` | `PURGE_COMPLETE` | `FAILED_RETRY_EXHAUSTED` | `retry_budget_exhausted` | `true` |
| `final_acknowledgement` | `PURGE_COMPLETE` | `ACKNOWLEDGED` | `FAILED_RECEIPT_GENERATION` | `receipt_redaction_violation, audit_sink_unavailable` | `false` |
<!-- END state-machine -->

### Phase Rules

1. **Request authentication (`request_authentication`):** Requires an authenticated caller (`tenant_admin`, self-scoped `human_user`, or signed-opt-in `platform_operator`) with `step_up_verified = true`. `collector_service` and `catalog_maintainer` roles are rejected fail-closed (`REJECTED_AUTH`).
2. **Scope verification & idempotency (`scope_verification`):**
   - Enforces `principal.tenant_id == request.tenant_id` and verifies the target tenant exists. A fictional or mismatched tenant fails closed (`tenant_mismatch`, `REJECTED_SCOPE`) with zero mutations.
   - Enforces `(tenant_id, idempotency_key)` uniqueness: replaying the exact same `(tenant_id, scope_kind, target_id)` returns the cached verifiable receipt (`IDEMPOTENT_REPLAY`) without re-mutating stores or duplicating tombstones; reusing an `idempotency_key` for a different target fails closed (`idempotency_key_conflict`, `REJECTED_SCOPE`) with zero mutations.
3. **Purge & in-flight ingestion fencing (`purge`):**
   - Installs an active `DeletionFence` before deleting records so concurrent or in-flight observation ingestion for the deleted scope fails closed (`rejected_subject_deleted`) and cannot resurrect purged rows.
   - Legal holds take strict precedence within their exact scope (`tenant`, `device`, or `record`). Held records remain protected while unheld records in scope are purged and tombstoned.
4. **Bounded retry (`retry`):** Transient failures in derived views or asynchronous copies transition to `PURGE_PARTIAL` and retry idempotently up to `max_purge_retries = 3`. Exhausting retries fails closed (`FAILED_RETRY_EXHAUSTED`) and emits no acknowledgement receipt.
5. **Final acknowledgement (`final_acknowledgement`):** Emits an identifier-free `DeletionReceipt` (`receipt_version = "1.0.0"`, `receipt_digest` SHA-256) and appends a payload-free `deletion.completed` event to `user_data.audit_logs`.

### State Machine Contract & Invariants (`UAD-E16-WP14-T01-ST01`)

- **ST01 fixture block:** `state_machine_contract` in [`tests/fixtures/security/deletion.json`](../../tests/fixtures/security/deletion.json)
- **ST01 contract test suite:** [`tests/contracts/test_e16_wp14_st01_define_deletion_state_machine.py`](../../tests/contracts/test_e16_wp14_st01_define_deletion_state_machine.py)
- **Strict phase separation:** `request_authentication` executes before `scope_verification`, which executes before `purge`, `retry`, and `final_acknowledgement`. Consequently, an unauthenticated or unauthorized request fails at `REJECTED_AUTH` even if scope fields are invalid, and no `DeletionFence` or `DeletionTombstone` is written.
- **Zero-mutation guarantee on rejection or replay:** `REJECTED_AUTH`, `REJECTED_SCOPE`, and `IDEMPOTENT_REPLAY` never alter `user_data`, `derived_views`, `async_copies`, `hardware_catalog`, `software_catalog`, `tombstones`, or `fences`.
- **Tenant-scoped idempotency:** `(tenant_id, idempotency_key)` binds strictly to the canonical `(tenant_id, scope_kind, target_id)` tuple. Identical replays return the cached receipt (`IDEMPOTENT_REPLAY`) without adding `deletion.completed` audit events; conflicting targets under the same tenant fail closed (`idempotency_key_conflict`, `REJECTED_SCOPE`); distinct tenants may reuse the same idempotency key string independently.
- **Fail-closed acknowledgement:** `FAILED_RETRY_EXHAUSTED` emits no receipt and does not populate the idempotency cache, while `verify_receipt_redaction` and `verify_receipt_digest` guard `final_acknowledgement` against identifier leaks or digest tampering.

## 3. Storage Targets Across Collections, Views, and Copies

<!-- BEGIN storage-targets -->
| Target Store | Collection | Kind | Deletion Action | Preserved On Deletion |
| --- | --- | --- | --- | --- |
| `user_data.raw_envelopes` | `user_data` | `primary_raw_lineage` | `purge_and_tombstone` | `payload_free_tombstone_lineage` |
| `user_data.observations` | `user_data` | `primary_normalized` | `purge_and_tombstone` | `payload_free_tombstone_lineage` |
| `user_data.installations` | `user_data` | `primary_normalized` | `purge_and_tombstone` | `payload_free_tombstone_lineage` |
| `user_data.telemetry` | `user_data` | `primary_compute_telemetry` | `purge_and_tombstone` | `payload_free_tombstone_lineage` |
| `user_data.devices` | `user_data` | `primary_device_registry` | `purge_and_tombstone` | `payload_free_tombstone_lineage` |
| `user_data.enrollments` | `user_data` | `primary_enrollment` | `revoke_and_purge` | `payload_free_tombstone_lineage` |
| `user_data.consents` | `user_data` | `primary_consent_history` | `withdraw_and_tombstone_scope` | `payload_free_withdrawn_state` |
| `user_data.deletion_tombstones` | `user_data` | `tombstone_lineage` | `append_time_bound_tombstone` | `time_bound_restore_reconciliation_evidence` |
| `user_data.audit_logs` | `user_data` | `immutable_audit_trail` | `append_payload_free_event` | `immutable_audit_record_and_counts` |
| `derived_views.device_inventory_view` | `user_data` | `permitted_derived_view` | `purge_derived_projection` | `aggregate_count_only` |
| `derived_views.search_index_docs` | `user_data` | `permitted_derived_view` | `purge_search_document` | `none` |
| `async_copies.export_staging` | `user_data` | `asynchronous_copy` | `purge_staged_artifact` | `none` |
| `async_copies.replication_queue` | `user_data` | `asynchronous_copy` | `drop_and_fence_inflight` | `deletion_fence_until_ttl` |
| `async_copies.cache_entries` | `user_data` | `asynchronous_copy` | `evict_cache_entry` | `none` |
| `hardware_catalog.products` | `hardware_catalog` | `independent_catalog_fact` | `never_delete_preserve_facts` | `full_catalog_fact_and_provenance` |
| `software_catalog.releases` | `software_catalog` | `independent_catalog_fact` | `never_delete_preserve_facts` | `full_catalog_fact_and_provenance` |
<!-- END storage-targets -->

## 4. Backup Classes, Legal Holds, and Restore Reconciliation (`UAD-E16-WP14-T01-ST02`)

<!-- BEGIN backup-hold-classes -->
| Backup / Hold Class | In-Place Purge Supported | Receipt Reporting Status | Restore Behavior | Explicit Receipt Flag |
| --- | --- | --- | --- | --- |
| `mutable_backup_index` | `true` | `purged_from_index` | `excluded_before_restore_and_tombstone_checked` | `false` |
| `immutable_worm_snapshot` | `false` | `blocked_immutable_requires_restore_reconciliation` | `reapply_tombstones_before_promotion_until_ttl` | `true` |
| `legal_hold_backup_archive` | `false` | `blocked_active_legal_hold` | `retain_under_hold_isolation_until_hold_released` | `true` |
| `active_legal_hold` | `false` | `blocked_active_legal_hold` | `hold_wins_over_deletion_until_released_at` | `true` |
<!-- END backup-hold-classes -->

### Time-Bound Evidence and Restore Promotion Gate

1. **No unreconciled promotion:** Restoring a backup snapshot without running tombstone and legal-hold reconciliation is rejected fail-closed (`unreconciled_restore_blocked`), ensuring deleted records are never re-exposed.
2. **Time-bound evidence window:** Tombstones, deletion fences, and deletion receipts carry `evidence_expires_at` (`evidence_retention_days = 90`, covering the active backup TTL window). Restores attempted past an expired backup/evidence horizon fail closed (`evidence_window_expired`).
3. **Before vs. after visibility invariant:** Before reconciliation, a restored snapshot still contains pre-deletion records (`visible_before`). `restore_and_reconcile_snapshot` evaluates every record in `user_data`, `derived_views`, and `async_copies`:
   - Records covered by an active `LegalHold` at `reconcile_at` remain isolated under hold (`held_count`).
   - Unheld records covered by an active `DeletionTombstone` or `DeletionFence` are purged across `user_data`, `derived_views`, and `async_copies` (`removed_count`) before promotion (`visible_after`).
   - Non-deleted tenant records (`kept_count`) and `hardware_catalog` / `software_catalog` facts (`catalog_facts_preserved`) remain intact.
   - An identifier-free `restore_reconciliation` receipt is emitted and digest-verified.

## 5. Verification

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q docs/security/test_e16_wp14_specify_subject_deletion_across_storage_and_back.py
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e16_wp14_st01_define_deletion_state_machine.py
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 -B /tmp/uad-preflight-audit.py <worktree> main
```
