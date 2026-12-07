# Rollback Decision Tree & Evidence Contract

- **Issue:** [UAD-E20-WP11-T01 (#1478)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1478) · subtasks [#1505](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1505), [#1506](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1506)
- **Parent:** [UAD-E20-WP11 (#1461)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1461)
- **Role:** `RELEASE_MANAGER`
- **Architecture:** [docs/architecture/three-collections.md](../architecture/three-collections.md) · [docs/release/automation.md](./automation.md)
- **Evidence receipt:** [tests/fixtures/release/e20-wp11/receipt.json](../../tests/fixtures/release/e20-wp11/receipt.json)
- **Contract tests:** [tests/contracts/test_e20_wp11_and_verify_rollback_decision_tree_and_evidence.py](../../tests/contracts/test_e20_wp11_and_verify_rollback_decision_tree_and_evidence.py)

> [!IMPORTANT]
> This runbook and its accompanying receipt use **disposable synthetic evidence only**.
> Passing the synthetic controls **never grants operational approval** (`operational_approval_granted: false`, `implicit_approval_allowed: false`).
> Destructive database reversals always require explicit, independent human approval separate from the operator.

## 1. Evidence Disposition States

Every check in `tests/fixtures/release/e20-wp11/receipt.json` carries both `expected_disposition` and `actual_disposition` using four mutually exclusive states. A pass is never inferred from silence or missing entries.

| Disposition | Meaning | Receipt & Gate Effect |
| --- | --- | --- |
| `observed_pass` | Control executed in a disposable synthetic environment against pinned inputs with verified output | Required for every positive control |
| `expected_fail_blocked` | Negative control executed and confirmed to fail closed before mutation, restore, or approval | Required for every negative control; a failed negative control blocks the entire receipt |
| `not_run` | Step skipped or deferred in the current phase (e.g., live multi-node HA failover) | Must appear in `non_covered_cases`; blocks operational approval |
| `not_supported` | Target environment or capability out of scope for this release (e.g., production cluster or live device cohorts) | Must appear in `non_covered_cases`; rejected if executed |

### Required Evidence Format

A valid rollback evidence receipt must pin:

1. **Identity & ownership:** `work_item`, `subtasks`, `dry_run_id`, `version`, `owner` (`RELEASE_MANAGER`), `environment` (`staging_disposable` / `local_lab_synthetic`), `operational_approval_granted: false`, `implicit_approval_allowed: false`.
2. **Version & input digests:** `source.commit_sha` (40-hex), `input_digests` mapping pinned repo paths (`schemas/observations/v1.json`, `tests/fixtures/observations/dual-source.json`, `docs/architecture/three-collections.md`) to `sha256:<64 hex>` digests verified on read.
3. **Last compatible digest & recovery anchor:**
   - `rollback_anchor.last_compatible_digest` (`sha256:<64 hex>` of the last known-compatible application artifact) and `rollback_anchor.last_compatible_version`.
   - `rollback_anchor.backup` (`backup_id`, `backup_digest` in `sha256:<64 hex>`, `verified: true`, `disposable: true`).
   - `rollback_anchor.recovery_point` (`recovery_point_id`, `lsn`, `captured_at`, `verified: true`).
4. **Approvals:** `destructive_reversal_approval` recording independent human sign-off (`approver_role` separate from `operator_role`, scoped to synthetic/disposable staging only, never self-approved).
5. **Checks & reconciliation:** Named controls with `expected_disposition`, `actual_disposition`, `expected_decision`, `observed_decision`, and `reconciliation` comparing pre-upgrade vs post-restore row counters and schema versions across `user_data`, `hardware_catalog`, and `software_catalog`.
6. **Explicit exclusions:** `non_covered_cases` listing every `not_run` and `not_supported` case.

## 2. Rollback Decision Tree

The decision evaluator processes inputs in deterministic priority order and fails closed on any unknown, unverified, or out-of-scope condition.

```mermaid
flowchart TD
    S["Start: Upgrade Smoke Check / Incident Fact Set"] --> G0{"Environment disposable<br/>and non-production?"}
    G0 -- "no (production / live)" --> B0["block_out_of_scope (not_supported)"]
    G0 -- "yes" --> G1{"last_compatible_digest valid<br/>and input digests match?"}
    G1 -- "no" --> B1["block_invalid_input"]
    G1 -- "yes" --> G2{"schema_compatibility<br/>recognized?"}
    G2 -- "unknown / unrecognized" --> B2["block_unknown_compatibility"]
    G2 -- "known" --> G3{"smoke_check_passed == true<br/>and not incompatible_contract?"}
    G3 -- "yes" --> H0["no_action_healthy"]
    G3 -- "no" --> G4{"schema_compatibility in<br/>(compatible, additive_expand)?"}
    G4 -- "yes" --> R1["app_rollback_only<br/>(revert app to last_compatible_digest;<br/>keep additive DB schema inert)"]
    G4 -- "no (incompatible_contract)" --> G5{"roll_forward_available and<br/>roll_forward_verified and<br/>approval if destructive?"}
    G5 -- "yes" --> R2["db_roll_forward<br/>(apply verified fix-forward patch;<br/>reconcile counters and schema versions)"]
    G5 -- "no" --> G6{"destructive_reversal_required<br/>without independent human approval?"}
    G6 -- "yes" --> B3["block_awaiting_human_approval"]
    G6 -- "no" --> G7{"backup_verified and<br/>backup_digest valid and<br/>recovery_point.verified?"}
    G7 -- "no" --> B4["block_unverified_recovery_point"]
    G7 -- "yes" --> R3["app_rollback_and_db_restore<br/>(restore verified disposable backup,<br/>revert app to last_compatible_digest,<br/>reconcile counters & schema versions)"]
```

### Decision Matrix

| Priority | Rule | Condition | Resulting Decision | Disposition Class |
| --- | --- | --- | --- | --- |
| 1 | `scope_guard` | `environment` is `production` or targets live telemetry | `block_out_of_scope` | `not_supported` |
| 2 | `input_integrity` | Missing/malformed `last_compatible_digest` or input digest mismatch | `block_invalid_input` | `expected_fail_blocked` |
| 3 | `unknown_compatibility` | `schema_compatibility` is `"unknown"` or unrecognized | `block_unknown_compatibility` | `expected_fail_blocked` |
| 4 | `healthy_release` | `smoke_check_passed` is `true` and `schema_compatibility != "incompatible_contract"` | `no_action_healthy` | `observed_pass` |
| 5 | `compatible_app_rollback` | `smoke_check_passed` is `false` and `schema_compatibility` in `("compatible", "additive_expand")` | `app_rollback_only` | `observed_pass` |
| 6 | `explicit_roll_forward` | `incompatible_contract`, `roll_forward_available`, `roll_forward_verified`, and (not `destructive_reversal_required` or valid human approval) | `db_roll_forward` | `observed_pass` |
| 7 | `human_approval_gate` | `destructive_reversal_required` is `true` and valid independent human approval is absent or self-approved | `block_awaiting_human_approval` | `expected_fail_blocked` |
| 8 | `backup_recovery_gate` | Restore branch needed and `backup_verified` is `false`, `backup_digest` invalid/mismatched, or `recovery_point.verified` is `false` | `block_unverified_recovery_point` | `expected_fail_blocked` |
| 9 | `verified_restore_branch` | `incompatible_contract`, valid `last_compatible_digest`, verified backup & recovery point, and human approval (when destructive) | `app_rollback_and_db_restore` | `observed_pass` |

## 3. Application Rollback vs. Database Roll-Forward or Restore

1. **Application rollback (`app_rollback_only`):**
   - Used when the database schema did not change or used backward-compatible `expand` migrations (new nullable columns or additive tables).
   - Redeploys the artifact pinned at `last_compatible_digest` without modifying database state.
2. **Explicit database roll-forward (`db_roll_forward`):**
   - Used for an incompatible schema/contract regression where a forward SQL fix patch has been verified in an isolated sandbox without destroying raw observations or catalog provenance.
   - If the roll-forward step drops or mutates data destructively, human approval is mandatory before execution.
3. **Verified backup restore (`app_rollback_and_db_restore`):**
   - Used when an incompatible `contract` migration fails staging smoke checks and no non-destructive roll-forward patch is verified.
   - Requires: (a) `last_compatible_digest` verified, (b) disposable backup checksum verified against `backup_digest`, (c) verified `recovery_point` (ID + LSN + timestamp), and (d) explicit independent human approval when destructive reversal is required.

## 4. Three-Schema & Architectural Invariants During Restore

Every restore and reconciliation check enforces the repository boundaries from [three-collections.md](../architecture/three-collections.md):

- **Schema separation:** PostgreSQL keeps `user_data`, `hardware_catalog`, and `software_catalog` logically independent. Unit-specific records (device UUIDs, observations, physical serials if lawfully collected) remain strictly inside `user_data` and never enter `hardware_catalog` or `software_catalog`.
- **Lineage & unverified fields:** Restoring or rolling back never strips `source_id`, `source_record_id`, `raw_value`, or explicit `unverified_fields` markers.
- **Passive discovery opt-in:** Restoring state preserves `passive_discovery_only` defaults; compute participation (BOINC / Folding@home) remains disabled unless a separate explicit opt-in record exists in `user_data`.
- **Synthetic fixtures only:** All rehearsal targets and receipts use synthetic or sanitized data (`staging_disposable` / `local_lab_synthetic`).

## 5. Forced Smoke-Check Failure & Restore Reconciliation Drill

The contract test suite (`tests/contracts/test_e20_wp11_and_verify_rollback_decision_tree_and_evidence.py`) executes an offline disposable staging rehearsal:

1. Seed a disposable SQLite staging database representing `user_data`, `hardware_catalog`, and `software_catalog` at known baseline schema versions (`1.2.0`, `1.1.0`, `1.1.0`) and baseline row counters (`2`, `1`, `1`).
2. Capture a verified disposable backup digest (`sha256:<64 hex>`) and verified recovery point (`rp-staging-synthetic-001`, LSN `0/16B4A80`).
3. Apply an incompatible staging upgrade (`2.0.0` across all three schemas) that alters schema versions and mutates row state.
4. Force a failed post-upgrade smoke check (`FORCED_SMOKE_CHECK_FAILURE_SCHEMA_READER_INCOMPATIBLE`).
5. Confirm that omitting independent human approval blocks the destructive reversal (`block_awaiting_human_approval`), and tampering with backup bytes blocks restore (`block_unverified_recovery_point`).
6. With independent human approval and verified backup digest, restore into an isolated target, revert the application artifact to `last_compatible_digest`, and assert exact reconciliation:
   - Post-restore row counters match pre-upgrade baseline counters across all three schemas.
   - Post-restore schema versions match pre-upgrade baseline versions across all three schemas.
   - Raw payload lineage, `unverified_fields`, `user_data` isolation, and `compute_opt_in = false` remain intact.

## 6. Explicit Non-Covered Cases

The following cases are explicitly outside this synthetic verification receipt and remain unapproved for production operations:

- Live production cluster deployment or production database failover (`not_supported` per `1A`/`2A` and work-item scope).
- Real user accounts, enrolled physical devices, or BYOD telemetry (`not_supported` per `1A`/`2A`).
- Multi-region PostgreSQL physical streaming replication / HA failover drill (`not_run` in offline synthetic phase; deferred to M6 live environment verification).
- Operational release sign-off (`operational_approval_granted` remains `false`).
