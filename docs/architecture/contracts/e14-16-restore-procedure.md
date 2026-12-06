# E14-16 restore procedure contract

- Work item: `UAD-E14-WP16-T01` ([#1083](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1083))
- Depends on: `UAD-E14-WP15-T01` (#1082), the [backup strategy](e14-15-backup-strategy.md), on `main`
- Uses: the [retention policy](e14-14-retention-policy.md) (#1081): `RetentionEngine.reconcile_restore`, tombstones and legal holds
- Contract version: `1.0.0`
- Implementation: [`database/restore/procedure/`](../../../database/restore/procedure/)
- Fixtures: [`tests/fixtures/uad/e14/restore/procedure/`](../../../tests/fixtures/uad/e14/restore/procedure/) (synthetic)

## Path mapping

The work item names `db/restore/procedure/`. This repository has no top-level `db/` directory: PostgreSQL work lives under `database/` ([database/README.md](../../../database/README.md)), and the pre-flight audit rejects new `db/` paths. So:

| Work item path | Repository path |
|---|---|
| `db/restore/procedure/` | `database/restore/procedure/` |

## 1. Scope

This contract exercises a restore from a disposable backup, without real data. The drill restores a #1082 backup artifact into an isolated, empty target and accepts it only if every gate passes.

The procedure never restores into a real database: a target must be named `uad_restore_test_*` and be in the `local_test` environment, otherwise the `isolated_target` gate refuses it.

| File | Purpose |
|---|---|
| `restore_procedure.py` | the drill: plan validation, the gates in fixed order, fail-closed stop, receipt (through #1082), and an offline SQLite target |
| `verify_db_restore_procedure.py` | live drills on a disposable PostgreSQL 16 with a `PostgresTarget` |
| `test_db_restore_procedure.py` | pytest; offline scenarios always run; the live drills are skipped unless `UAD_TEST_PG_CONTAINER` or `UAD_TEST_PG_DSN` is set |
| `plan.json` | required roles, extensions and post-load objects; recovery targets; expected grants (offline) |
| `cases.json` | the offline scenarios with their expected failing gate, and the reconciliation expectation |

## 2. Gates

The gates run in this order. **The first failing gate stops the drill:** every later gate is recorded as `not run: an earlier gate failed`, the receipt has `promotable: false`, and a check that crashes counts as failed.

| Gate | Passes when |
|---|---|
| `manifest_valid` | the #1082 manifest is valid and secret-free, and the restore plan is complete (recovery targets, prerequisites, the three schemas) |
| `artifact_checksum` | the artifact's size and SHA-256 equal the manifest. A corrupt archive stops here, before anything touches the target |
| `isolated_target` | the target is a `local_test` database named `uad_restore_test_*` with no tables in the three schemas |
| `prerequisites_pre_load` | every role and extension the plan requires exists, so that the dump's owners and grants can be applied |
| `load` | the artifact loads in one transaction. Its duration is the measured recovery time |
| `prerequisites_post_load` | the objects that `pg_dump --schema` does not carry exist after the procedure's post-load step, such as the #1016 event trigger `hardware_catalog_no_unit_columns` |
| `schema_counts` | the tables per schema and the rows per table equal the manifest |
| `integrity` | every table digest equals the manifest; every constraint is validated |
| `role_mappings` | table grants to `uad_*` roles, table owners and forced-RLS flags equal the expected set. Live, that set is read from the backed-up source at drill time |
| `reconciliation` | the #1081 engine classifies the restored records. `removed` ones (tombstoned, or expired by the current policy) are deleted from the target and must be absent; `held` ones (legal hold) must be present |
| `recovery_targets` | the measured recovery time is within `rto_seconds`, and the recovery point age is within `rpo_seconds` (and not in the future) |

The receipt (#1082 format) lists every gate as a check. It adds a `drill` section with the failing gate, the measured RTO and RPO, and the agreed targets. `validate_receipt` binds it to the manifest and rejects secrets.

## 3. Missing migrations

A logical dump of the three schemas carries their tables, functions, constraints, RLS and grants. It does **not** carry cluster-wide roles, extensions or database-wide event triggers. A restore therefore has two migration steps:

- **Before the load:** the roles and extensions in `required_roles` and `required_extensions`. If one is missing, the drill stops at `prerequisites_pre_load`.
- **After the load:** `post_load_sql` recreates the event triggers in `post_load_objects`. If that step is omitted, the drill stops at `prerequisites_post_load`.

## 4. Recovery targets

`plan.json` holds `rto_seconds = 120` and `rpo_seconds = 86400`. These are **synthetic drill values, not agreed production targets**. The agreed values come from the operations owner (ADR 0003 keeps service levels open), and the drill fails when a measurement exceeds them.

## 5. Offline scenarios

These run on the #1082 SQLite dummy backup, with a target that simulates roles, post-load objects and grants.

| Scenario | First failing gate | Problem contains |
|---|---|---|
| `clean-drill` | none (promotable) |  |
| `corrupt-archive` | `artifact_checksum` | artifact sha256 mismatch |
| `invalid-manifest` | `manifest_valid` | staging backups must be encrypted |
| `plan-without-recovery-targets` | `manifest_valid` | recovery_targets.rto_seconds |
| `target-not-empty` | `isolated_target` | is not empty |
| `target-not-disposable` | `isolated_target` | refused |
| `missing-migration-roles` | `prerequisites_pre_load` | missing role: uad_migrator |
| `missing-migration-post-load` | `prerequisites_post_load` | missing post-load migration object |
| `row-lost-after-load` | `schema_counts` | rows restored, manifest has |
| `row-changed-after-load` | `integrity` | sha256 mismatch after restore |
| `grant-drift` | `role_mappings` | unexpected grant |
| `held-record-lost` | `reconciliation` | held record missing |
| `recovery-time-exceeded` | `recovery_targets` | agreed RTO |
| `recovery-point-too-old` | `recovery_targets` | agreed RPO |

**Reconciliation, offline.** The dummy records `devices-0` to `devices-4` are used as `raw_data` records:

- the backup was taken 2026-02-01, with a 30-day TTL;
- `devices-0` and `devices-1` are tombstoned on 2026-02-20, and `devices-1` is then held;
- `devices-2` expires before the restore on 2026-03-05.

Expected: removed `devices-0` and `devices-2`, held `devices-1`, kept `devices-3` and `devices-4`.

## 6. Live drills

Each live drill restores a real `pg_dump` (taken as the #1082 `uad_backup_reader`) of a scratch source built from the stack (#1014, #1015, #1016, #1017) into a fresh scratch target.

| Drill | Expected |
|---|---|
| clean | every gate passes; the tombstoned envelope is deleted; the held envelope is kept; the receipt is promotable |
| corrupt archive | stops at `artifact_checksum`; later gates not run; the target stays empty |
| missing post-load migration | stops at `prerequisites_post_load` (the event trigger is missing) |
| row changed after load | stops at `integrity` (`user_data.raw_envelopes` digest) |
| grant drift after load | stops at `role_mappings` (an unexpected grant on raw envelopes) |

## 7. Acceptance traceability

| Requirement | Sections | Evidence |
|---|---|---|
| Verify role mappings before acceptance | 2 | the `role_mappings` gate; `grant-drift`; the live grant-drift drill |
| Verify schema counts before acceptance | 2 | the `schema_counts` gate; `row-lost-after-load` |
| Verify consistency before acceptance | 2 | the `integrity` and `reconciliation` gates; `row-changed-after-load`, `held-record-lost`; the live tamper drill |
| Verify agreed recovery targets before acceptance | 2, 4 | the `recovery_targets` gate; `recovery-time-exceeded`, `recovery-point-too-old` |
| Isolated restore with a corrupt archive (testing requirement) | 2 | `corrupt-archive`; the live corrupt drill (target stays empty) |
| Missing migration (testing requirement) | 3 | `missing-migration-roles`, `missing-migration-post-load`; the live drill without the post-load step |
| Integrity checks (testing requirement) | 2 | the `integrity` gate, offline and live |
| Expected output and negative controls, labelled synthetic (ST01) | 5 | `plan.json`, `cases.json` |

## 8. Open items

- **Agreed targets.** Agreed RTO and RPO values, and the production restore runbook, belong to the operations owner.
- **Physical restores.** A restore from a base backup with WAL replay (#1082 design) is not exercised here, because it needs a backup job, which is out of scope.
- **Promotion.** Promoting a drilled restore to serve traffic is a separate, approved operation. This procedure only decides whether a restore would be acceptable.
