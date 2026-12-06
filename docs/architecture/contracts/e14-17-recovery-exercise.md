# E14-17 disaster recovery exercise contract

- Work item: `UAD-E14-WP17-T01` ([#1084](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1084))
- Depends on: `UAD-E14-WP16-T01` (#1083), the [restore procedure](e14-16-restore-procedure.md), on `main`
- Uses: the #1082 [backup strategy](e14-15-backup-strategy.md) (manifests, secret scanner) and the #1081 retention engine (through #1083)
- Contract version: `1.0.0`
- Implementation: [`database/recovery/exercise/`](../../../database/recovery/exercise/)
- Fixtures: [`tests/fixtures/uad/e14/recovery/exercise/`](../../../tests/fixtures/uad/e14/recovery/exercise/) (synthetic)

## Path mapping

The work item names `db/recovery/exercise/`. This repository has no top-level `db/` directory: PostgreSQL work lives under `database/` ([database/README.md](../../../database/README.md)), and the pre-flight audit rejects new `db/` paths. So:

| Work item path | Repository path |
|---|---|
| `db/recovery/exercise/` | `database/recovery/exercise/` |

## 1. Scope

This contract specifies a deterministic disaster recovery decision tree and the receipts of recovery exercises. The decision tree compares the **requested** RPO and RTO of an incident with the **measured** values of a restore, and decides what happens next.

**It never promotes anything, and nothing fails over on a real system.** The exercises are a tabletop, and an offline local lost-node simulation on SQLite files.

| File | Purpose |
|---|---|
| `recovery_exercise.py` | `decide()`, `approve()`, decision and receipt validation, `LocalNode` and `replay()` for the lost-node simulation |
| `test_db_recovery_exercise.py` | the tabletop, the rollback-authority controls, receipts, the lost-node simulations, and a live test feeding the real #1083 drills (skipped unless `UAD_TEST_PG_CONTAINER` or `UAD_TEST_PG_DSN` is set) |
| `tabletop.json` | 12 synthetic incidents with their expected disposition and rule |
| `lost_node.json` | the simulation: base backup, three archived change segments, incident time, requested targets, expected results |

## 2. Decision tree

The inputs are a #1083 drill report (the gate results, the measured RTO, whether reconciliation ran), the recovery point reached, optional WAL facts (`complete` and `achieved_point`), and the incident (requested RTO and RPO, occurrence time, rollback target, operator).

**Measured RPO** = incident time − recovery point reached: the WAL `achieved_point` if WAL was replayed, otherwise the backup's snapshot time. **Measured RTO** comes from the drill's `load` gate.

The rules run in this order, and the first match decides:

| # | Rule | Matches when | Disposition |
|---|---|---|---|
| 1 | `backup_unusable` | `manifest_valid` or `artifact_checksum` failed | `restore_from_previous_backup` |
| 2 | `unsafe_target` | `isolated_target` failed | `stop_unsafe_target` |
| 3 | `schema_drift` | `prerequisites_pre_load`, `prerequisites_post_load`, `schema_counts` or `role_mappings` failed | `apply_migrations_and_redrill` |
| 4 | `integrity_failure` | `load` or `integrity` failed | `restore_from_previous_backup` |
| 5 | `reconciliation_incomplete` | `reconciliation` failed, or no reconciliation ran (tombstones and holds not applied) | `hold_until_reconciled` |
| 6 | `wal_gap_beyond_rpo` | WAL replay stopped at a gap and the measured RPO exceeds the requested RPO | `escalate_rpo_breach` |
| 7 | `rpo_breach` | measured RPO above requested (or unknown) | `escalate_rpo_breach` |
| 8 | `rto_breach` | measured RTO above requested (or unknown) | `escalate_rto_breach` |
| — | `all_checks_passed` | none of the above | `eligible_pending_approval` |

- **Recorded:** the decision keeps the path of every rule evaluated (`matched` or `passed`) and the comparison of requested and measured values.
- **Requested targets, not the drill's own verdict:** the tree compares with the incident's requested targets and does not use the drill's `recovery_targets` gate verdict, because an incident's targets can differ from the drill plan.
- **Not-run gates:** a gate that #1083 recorded as `not run` (because an earlier gate failed) never counts as failed, so the gate that actually failed decides. A live drill found this case, and an offline regression test now covers it.
- **Partial WAL within the RPO:** a WAL gap that still meets the requested RPO (`tabletop-04`) passes rule 6 and can become eligible, but only after approval.

## 3. Rollback authority and promotion blocks

- **Never auto-promoted.** Every disposition has `promotion_blocked: true` and `requires_approval_from: rollback_authority`. Even `eligible_pending_approval` stays blocked.
- **Approval.** `approve()` unblocks only when the disposition is `eligible_pending_approval`, the approver's role is `rollback_authority`, the approver is not the operator who ran the recovery, and a rollback target is retained. Anything else raises `PermissionError`.
- **Rollback target retained.** Every decision carries `rollback.retain`, a reference to the pre-incident state, which must be kept until the authority decides. A decision or receipt without one is invalid. This preserves the authority's ability to roll back.

## 4. Exercise receipts

An exercise receipt records:

- the exercise type (`tabletop`, `lost_node_simulation`, or a live drill), the incident and its kind;
- the decision: disposition, rule, path, promotion block and approval;
- the requested and measured RPO and RTO;
- the rollback target and authority;
- `no_real_failover: true`;
- the SHA-256 of the #1083 drill receipt it is based on.

`validate_exercise_receipt()` rejects:

- secrets (the #1082 scanner);
- an unblocked promotion without an approval;
- a missing rollback target;
- a missing comparison field;
- a receipt not bound to its drill receipt;
- `no_real_failover` other than true.

## 5. Tabletop

These incidents are facts only; no system is touched. Requested targets: RTO 900 s, RPO 3600 s; incident at 03:00.

| Incident | Kind | Facts | Rule | Disposition |
|---|---|---|---|---|
| `tabletop-01` | lost_node | RTO 300 s; point 02-01T02:30 | `all_checks_passed` | `eligible_pending_approval` |
| `tabletop-02` | corrupt_backup | failed: artifact_checksum; RTO 300 s; point 02-01T02:30 | `backup_unusable` | `restore_from_previous_backup` |
| `tabletop-03` | partial_wal | WAL incomplete, reached 00:00; RTO 300 s; point 02-01T02:30 | `wal_gap_beyond_rpo` | `escalate_rpo_breach` |
| `tabletop-04` | partial_wal | WAL incomplete, reached 02:45; RTO 300 s; point 02-01T02:30 | `all_checks_passed` | `eligible_pending_approval` |
| `tabletop-05` | schema_drift | failed: prerequisites_post_load; RTO 300 s; point 02-01T02:30 | `schema_drift` | `apply_migrations_and_redrill` |
| `tabletop-06` | missing_reconciliation | no reconciliation; RTO 300 s; point 02-01T02:30 | `reconciliation_incomplete` | `hold_until_reconciled` |
| `tabletop-07` | legal_hold_lost | failed: reconciliation; RTO 300 s; point 02-01T02:30 | `reconciliation_incomplete` | `hold_until_reconciled` |
| `tabletop-08` | rto_breach | RTO 1800 s; point 02-01T02:30 | `rto_breach` | `escalate_rto_breach` |
| `tabletop-09` | rpo_breach | RTO 300 s; point 01-31T01:00 | `rpo_breach` | `escalate_rpo_breach` |
| `tabletop-10` | unsafe_target | failed: isolated_target; RTO 300 s; point 02-01T02:30 | `unsafe_target` | `stop_unsafe_target` |
| `tabletop-11` | integrity | failed: integrity; RTO 300 s; point 02-01T02:30 | `integrity_failure` | `restore_from_previous_backup` |
| `tabletop-12` | corrupt_backup_and_slow | failed: artifact_checksum; RTO 5000 s; point 02-01T02:30 | `backup_unusable` | `restore_from_previous_backup` |

## 6. Offline local lost-node simulation

This runs on local SQLite files only:

1. A primary node (the #1082 dummy schema) takes a base backup at 00:00.
2. Three change segments are archived: 00:20, 00:40 and 01:00.
3. At 01:10 the node file is deleted.
4. Recovery runs the #1083 drill into a new local node (`uad_restore_test_*`), then replays the archived segments in order up to the first gap.

Requested targets: RTO 900 s, RPO 1800 s.

| Simulation | Result |
|---|---|
| clean | all segments replayed; measured RPO 600 s; `eligible_pending_approval`; the recovered node's table digests equal the lost node's last state |
| corrupt newest backup | the newest backup fails its checksum → `restore_from_previous_backup`; recovery from the older backup with all segments → `eligible_pending_approval`, and the state equals the lost node |
| archive gap | segment 2 was never archived: replay stops after segment 1; measured RPO 3000 s → `escalate_rpo_breach` (`wal_gap_beyond_rpo`); the missing writes are really missing; approval is refused |

## 7. Acceptance traceability

| Requirement | Sections | Evidence |
|---|---|---|
| Compare requested vs measured RPO/RTO for synthetic incidents | 2, 4, 5, 6 | every decision's `comparison`; the tabletop incidents; the simulations' measured RPO |
| Preserve rollback authority | 3 | `test_only_a_different_rollback_authority_can_unblock_an_eligible_recovery`, `test_blocked_dispositions_cannot_be_approved`, `test_rollback_target_must_be_retained` |
| Tabletop (testing requirement) | 5 | `test_tabletop_decisions` (12 incidents, all 7 dispositions) |
| Offline local lost-node simulation; no failover on real systems (testing requirement) | 6 | the three simulation tests; `test_no_real_failover_and_unique_module_names` |
| Expected output and negative controls, labelled synthetic (ST01) | 5, 6 | `tabletop.json`, `lost_node.json` |

## 8. Open items

- **Agreed values.** The agreed RTO and RPO, and who holds the `rollback_authority` role in production, belong to the operations owner (ADR 0003 service levels; ADR 0003 proposal 6A for release approval).
- **Real WAL.** Real WAL archiving and point-in-time replay are designed in #1082 and not exercised here, because they need a backup job.
- **Failover.** Failover of real systems, and the runbook to execute a disposition, are out of scope.
