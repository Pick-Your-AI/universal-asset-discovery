# Enforceable Retention by Data Class (`UAD-E16-WP13-T01`)

- **Issue:** [#1215](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1215) (Parent: `UAD-E16-WP13` / [#1199](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1199); Subtasks: `UAD-E16-WP13-T01-ST01` / [#1239](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1239), `UAD-E16-WP13-T01-ST02` / [#1240](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1240))
- **Fixture:** [`tests/fixtures/security/retention.json`](../../tests/fixtures/security/retention.json) (synthetic only, zero secrets, credentials, or real serials)
- **Contract implementation & tests:** [`e16_wp13_enforceable_retention_by_data_class.py`](e16_wp13_enforceable_retention_by_data_class.py), [`test_e16_wp13_enforceable_retention_by_data_class.py`](test_e16_wp13_enforceable_retention_by_data_class.py)
- **Grounding:** [Three independent collections](../architecture/three-collections.md), [ADR 0001](../adrs/0001-separate-collections.md), [ADR 0003](../adrs/0003-open-decisions.md), [E14-14 retention policy](../architecture/contracts/e14-14-retention-policy.md), [E14-15 backup strategy](../architecture/contracts/e14-15-backup-strategy.md), [Field allowlist & minimization](minimization.md), [Security audit records](audit.md), [At-rest encryption](encryption-rest.md), [Consent](consent.md)

## 1. Architectural Invariants and Three-Collection Isolation

1. **PostgreSQL three-collection separation holds across retention.** `user_data`, `hardware_catalog`, and `software_catalog` remain isolated ([ADR 0001](../adrs/0001-separate-collections.md)). Tenant-owned `raw_lineage`, `device_observations`, `normalized_catalog_references`, `audit_logs`, legal holds, consents, and deletion tombstones reside strictly inside `user_data` under tenant Row-Level Security (RLS).
2. **Unit-specific references stay in `user_data`; curated catalog definitions never expire by tenant retention.** `normalized_catalog_references` (device-level `device_id` -> `catalog_id` bindings, `match_confidence`, and explicit `unverified` state) live inside `user_data` and expire with the tenant's policy. Shared product/revision/version facts (`catalog_curated`) in `hardware_catalog` and `software_catalog` carry zero `tenant_id`, `device_id`, `unit_serial`, or raw payloads, and are **exempt from tenant TTL expiry and consent revocation**.
3. **Source lineage and explicit unknowns are preserved until expiry.** Source-derived records preserve `source_id`, `source_record_id`, `device_id`, `observed_at`, `ingested_at`, `collector_version`, `schema_version`, and `raw_digest`. Unverified claims remain explicitly marked (`unverified: true`, `catalog_id: null`, `match_confidence: null`) and never gain silent promotion or retention extension.
4. **Retention is storage lifecycle control only.** Expiry scans and restore reconciliations never initiate passive discovery probes or compute participation workloads (compute participation remains strictly behind separate explicit opt-in per [Consent](consent.md)).
5. **Fail closed on missing policy or invalid timestamps.** A tenant lacking an explicit complete policy (covering every tenant-governed data class without hidden defaults per [ADR 0003](../adrs/0003-open-decisions.md)) or any record/request carrying naive timestamps halts without expiring data (`policy_error` / `invalid_timestamp`).

## 2. Stored Data Classes, Ownership, Clocks, and Backup Policy (`UAD-E16-WP13-T01`)

Every stored data class declares an accountable owner, canonical retention class aligned with [`database/retention/retention_policy.py`](../../database/retention/retention_policy.py) and [`minimization.json`](../../tests/fixtures/security/minimization.json), explicit expiry rule, specific expiry clock, consent scope, tombstone behavior, and backup/restore policy.

<!-- BEGIN data-class-matrix -->
| Data Class | Canonical Class | Collection | Owner | Expiry Clock | Consent Scoped | Tombstone on Expiry | Backup & Restore Policy |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `raw_lineage` | `raw_data` | `user_data` | `ingestion_and_lineage_owner` | `observed_at` | `true` | `true` | `platform_backup_with_restore_tombstone_reconciliation` |
| `device_observations` | `projected_history` | `user_data` | `user_data_platform_owner` | `observed_at` | `true` | `true` | `platform_backup_with_restore_tombstone_reconciliation` |
| `normalized_catalog_references` | `projected_history` | `user_data` | `normalization_matcher_owner` | `observed_at` | `true` | `true` | `platform_backup_with_restore_tombstone_reconciliation` |
| `catalog_curated` | `catalog_curated` | `hardware_catalog, software_catalog` | `catalog_curation_owner` | `none_exempt_from_tenant_ttl` | `false` | `false` | `platform_backup_preserved_unaffected_by_tenant_expiry` |
| `audit_logs` | `audit_logs` | `user_data` | `security_audit_owner` | `ingested_at` | `false` | `false` | `platform_backup_ttl_reconciled_counts_retained` |
| `platform_backups` | `platform_backups` | `all_collections_platform_artifact` | `backup_and_recovery_owner` | `created_at` | `false` | `true` | `single_platform_schedule_ttl_expiry_no_in_place_edit` |
<!-- END data-class-matrix -->

### Class-by-Class Retention Rules

1. **`raw_lineage` (`user_data.raw_envelopes`, canonical `raw_data`):**
   - **Rule:** Expires at `cutoff_at >= observed_at + ttl["raw_lineage"]` or when device/tenant consent is revoked (`cutoff_at >= revoked_at + consent_grace`), unless covered by an active legal hold.
   - **Expiry action:** Removes raw envelope payload, emits deterministic UUIDv5 lineage tombstone (`tombstone_id`, `tenant_id`, `record_id`, `device_id`, `source_id`, `source_record_id`, `payload_sha256`, `reason`, `effective_at`) with zero raw payload, and increments `retention_audit_counts`.
2. **`device_observations` (`user_data.observations`, canonical `projected_history`):**
   - **Rule:** Expires at `cutoff_at >= observed_at + ttl["device_observations"]` or on consent revocation plus grace, unless held.
   - **Expiry action:** Removes observation row, emits payload-free lineage tombstone, and increments `retention_audit_counts`.
3. **`normalized_catalog_references` (`user_data.catalog_match_refs`, canonical `projected_history`):**
   - **Rule:** Tenant/device-scoped `catalog_id` bindings and match confidence in `user_data` expire at `cutoff_at >= observed_at + ttl["normalized_catalog_references"]` or on consent revocation plus grace, unless held.
   - **Collection boundary:** Deleting an expired `normalized_catalog_references` row removes only the unit-level binding in `user_data`; the referenced product definition in `hardware_catalog` or `software_catalog` remains untouched.
4. **`catalog_curated` (`hardware_catalog.*`, `software_catalog.*`, canonical `catalog_curated`):**
   - **Rule:** Shared product/revision/version/SPDX catalog entries have **no tenant TTL** (`none_exempt_from_tenant_ttl`) and are never affected by tenant expiry sweeps, legal holds, or consent revocations. Catalog deprecation/merging is governed solely by catalog curation history.
5. **`audit_logs` (`user_data.audit_logs`, canonical `audit_logs`):**
   - **Rule:** Append-only immutable security audit events expire **by TTL only** (`cutoff_at >= ingested_at + ttl["audit_logs"]`, unless held). Consent revocation and subject deletion never delete `audit_logs` early.
   - **Clock exception (explicit):** Uses `ingested_at` (when the audit sink durably committed the record, bounded by sink retry policy) rather than `observed_at` so buffered sink recovery cannot silently shorten the required compliance window.
   - **No per-record tombstone:** Expired `audit_logs` preserve only aggregate `retention_audit_counts`; writing per-record tombstones for expired audit events would recreate an audit trail of the same event.
6. **`platform_backups` (`backup_object_storage` & `backup_wal_archive`, canonical `platform_backups`):**
   - **Rule:** Single encrypted platform backup schedule ([ADR 0003 4A](../adrs/0003-open-decisions.md), [E14-15](../architecture/contracts/e14-15-backup-strategy.md)). Backup artifacts expire **by TTL only** (`cutoff_at >= created_at + ttl["platform_backups"]`, unless held) and emit a `platform_backups` tombstone without mutating immutable archive blobs in place.
   - **Restore-time reconciliation:** Before any restored snapshot is promoted, `reconcile_restore` evaluates every restored row at `cutoff_at`:
     - Covered by an active legal hold -> `held` (kept for the hold)
     - Covered by an effective `retention_tombstones` entry (`effective_at <= cutoff_at`) or expired under current tenant policy/consent -> `removed` (never promoted)
     - Remaining valid `user_data` and all `catalog_curated` records -> `kept`

## 3. Expiry Clocks, Late Ingestion, Future-Dated Inputs, and Reprocessing (`UAD-E16-WP13-T01-ST01`)

### Dual-Timestamp Preservation and Clock Selection

Every source-derived record (`raw_lineage`, `device_observations`, `normalized_catalog_references`) preserves **both** `observed_at` (when the collector observed host state) and `ingested_at` (when the ingestion gateway persisted the envelope). Both fields MUST be timezone-aware UTC timestamps.

| Condition | Handling | Rationale |
| --- | --- | --- |
| **At boundary** (`cutoff_at == expiry_at - 1s`) | `retained` | Half-open interval `[expiry_anchor, expiry_anchor + ttl)` protects records until exact expiry instant |
| **At boundary** (`cutoff_at == expiry_at`) | `expired_ttl` (unless held) | Matches `database/retention/retention_policy.py` (`at >= anchor + ttl`) |
| **Late ingestion** (`ingested_at > observed_at`) | `expiry_anchor = observed_at` (`silently_extend_retention = false`) | Offline buffering or delayed delivery never silently extends retention; if `observed_at + ttl <= cutoff_at` on arrival, the record expires immediately on sweep |
| **Late ingestion on `audit_logs`** (`ingested_at > observed_at`) | `expiry_anchor = ingested_at` (explicitly documented rule) | Explicitly documented sink-commit compliance clock; never applies to `raw_lineage`, `device_observations`, or `normalized_catalog_references` |
| **Future-dated `observed_at`** (`observed_at > ingested_at + max_future_skew_seconds`) | Rejected fail-closed at intake (`future_dated_timestamp_rejected`); if ever evaluated, clamped to `min(observed_at, ingested_at)` | Prevents skewed or spoofed endpoint clocks (e.g., `2099-01-01`) from extending retention indefinitely |
| **Post-cutoff ingestion** (`ingested_at > cutoff_at`) | Excluded from the current scan (`excluded_after_cutoff`) | Keeps the scan's `cutoff_at` snapshot deterministic and repeatable |
| **Reprocessing** (`reprocessed_at > ingested_at`) | Preserves original `observed_at` and `ingested_at`; `reprocessed_at` never resets or extends TTL | Re-normalizing or rematching `catalog_id` cannot refresh retention clocks; reprocessing expired/tombstoned `raw_lineage` fails closed (`source_expired_or_tombstoned`) |

### Schedule and Documented Exceptions by Class (`UAD-E16-WP13-T01-ST01`)

The mapping below is normative for `schedule_and_exceptions.clock_schedule_matrix` in [`tests/fixtures/security/retention.json`](../../tests/fixtures/security/retention.json) and is verified by [`tests/contracts/test_e16_wp13_st01_map_schedule_and_exceptions.py`](../../tests/contracts/test_e16_wp13_st01_map_schedule_and_exceptions.py):

<!-- BEGIN schedule-and-exceptions -->
| Data Class | Collection | Preserves Both Time Fields | Expiry Clock | Silently Extend on Late Ingestion | Documented Exception | Exception Justification |
| --- | --- | --- | --- | --- | --- | --- |
| `raw_lineage` | `user_data` | `true` | `observed_at` | `false` | `none` | `source_derived_anchor_min_observed_ingested` |
| `device_observations` | `user_data` | `true` | `observed_at` | `false` | `none` | `source_derived_anchor_min_observed_ingested` |
| `normalized_catalog_references` | `user_data` | `true` | `observed_at` | `false` | `none` | `source_derived_anchor_min_observed_ingested` |
| `catalog_curated` | `hardware_catalog, software_catalog` | `false` | `none_exempt_from_tenant_ttl` | `false` | `exempt_curated_catalog` | `shared_product_definitions_exempt_from_tenant_ttl` |
| `audit_logs` | `user_data` | `true` | `ingested_at` | `false` | `sink_commit_compliance_clock` | `sink_commit_compliance_window_from_ingested_at` |
| `platform_backups` | `all_collections_platform_artifact` | `false` | `created_at` | `false` | `immutable_archive_created_at` | `single_platform_schedule_ttl_expiry_from_created_at` |
<!-- END schedule-and-exceptions -->

- **No silent retention extension:** `silently_extend_retention` is `false` globally. Source-derived observations (`raw_lineage`, `device_observations`, `normalized_catalog_references`) preserve both `observed_at` and `ingested_at` and anchor expiry at `min(observed_at, ingested_at)`.
- **Explicit documented exceptions only:** Only `audit_logs` (`ingested_at` sink-commit compliance window), `platform_backups` (`created_at` immutable archive schedule), and `catalog_curated` (shared `hardware_catalog` / `software_catalog` product definitions exempt from tenant TTL) deviate from `observed_at`.
- **Skew and intake boundaries:** `validate_intake_timestamps` allows `observed_at <= ingested_at + 300s` (5-minute clock-skew tolerance) and rejects `observed_at > ingested_at + 300s` fail-closed (`future_dated_timestamp_rejected`). Even within skew, `resolve_expiry_anchor` clamps to `min(observed_at, ingested_at)` so future timestamps never push expiry forward.

## 4. Precedence Order, Legal Holds, and Hold Release

For every tenant-governed record at `cutoff_at`, evaluation stops at the first matching rule:

1. **Active legal hold (`held`):** A hold belonging to the same `tenant_id` (`scope = "tenant"`, `"device"` matching `device_id`, or `"record"` matching `record_id`) with `placed_at <= cutoff_at < released_at` (or `released_at is null`). Active holds override both TTL expiry and consent revocation. Cross-tenant holds and out-of-scope holds never match.
2. **Consent revocation (`expired_consent`):** Applies only to consent-scoped classes (`raw_lineage`, `device_observations`, `normalized_catalog_references`). Triggers when device consent or tenant-wide consent has `revoked_at` and `cutoff_at >= revoked_at + consent_grace`.
3. **TTL expiry (`expired_ttl`):** Triggers when `cutoff_at >= expiry_anchor + ttl[data_class]`.
4. **Retained (`retained`):** Kept until a later cutoff, hold release, or consent grace expiry.

**Hold release boundary:** At `cutoff_at == released_at - 1s`, the hold remains active (`held`). At `cutoff_at == released_at`, the hold is inactive; any record whose TTL or consent grace already elapsed while held transitions immediately to `expired_ttl` or `expired_consent` on the next sweep.

## 5. Safe Idempotent Expiry Jobs and Restart Safety (`UAD-E16-WP13-T01-ST02`)

1. **Repeatable `cutoff_at`:** Every expiry job freezes a single UTC `cutoff_at` before scanning. Records with `ingested_at > cutoff_at` are excluded so rerunning or resuming the job never shifts its target set.
2. **Deterministic keyset batching:** Candidate records in `user_data` are ordered deterministically by `(tenant_id ASC, data_class ASC, record_id ASC)` and processed in bounded batches (`batch_size >= 1`) with an explicit checkpoint (`job_id`, `cutoff_at`, `last_cursor`, `completed_batches`, `status`).
3. **Idempotent rerun guarantee:** Rerunning the same scan with the same `cutoff_at` (or resuming a completed job) modifies **zero additional rows**, writes **zero duplicate tombstones** (tombstone IDs are deterministic UUIDv5 keys over `(tenant_id, record_id)`), and avoids double-counting `retention_audit_counts`.
4. **Crash / restart midway through multiple tenants:** If a worker stops after committing Batch 1 (for example, midway through `tenant_alpha` before `tenant_beta` is processed), resuming from the checkpoint (or restarting with the same `cutoff_at`) completes only the remaining expired items across `tenant_alpha` and `tenant_beta`, while leaving:
   - all active `held` records protected,
   - all within-TTL `retained` records untouched, and
   - all `catalog_curated` definitions in `hardware_catalog` and `software_catalog` completely unaffected.

## 6. Doc-Sync Guarantee

`docs/security/test_e16_wp13_enforceable_retention_by_data_class.py` parses `<!-- BEGIN data-class-matrix -->` through `<!-- END data-class-matrix -->` in §2 and asserts exact parity with `tests/fixtures/security/retention.json` (`data_classes`).

## 7. Verification

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q docs/security/test_e16_wp13_enforceable_retention_by_data_class.py
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e16_wp13_st01_map_schedule_and_exceptions.py
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 -B /tmp/uad-preflight-audit.py <worktree> main
```
