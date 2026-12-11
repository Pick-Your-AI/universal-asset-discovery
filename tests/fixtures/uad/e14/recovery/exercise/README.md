# E14-17 Synthetic Disaster Recovery Exercise Fixtures (`UAD-E14-WP17-T01-ST01`)

Synthetic-only offline test fixtures, expected outcomes, and negative controls for
[UAD-E14-WP17-T01-ST01](../../../../../../prompts/work-items/UAD-E14-WP17-T01-ST01.md) (#1105),
enforcing the contract in `docs/architecture/contracts/e14-17-recovery-exercise.md`
against `database/recovery/exercise/recovery_exercise.py`.

## Files

- `tabletop.json`: 12 synthetic tabletop incidents (`tabletop-01` .. `tabletop-12`)
  with expected dispositions and rules covering all 7 dispositions, partial WAL
  within/beyond RPO, reconciliation/legal-hold holds, RPO/RTO breaches, unsafe
  target stop, schema drift, integrity failure, and rule precedence
  (`tabletop-12`: `backup_unusable` before `rto_breach`).
- `lost_node.json`: Offline local SQLite lost-node simulation specification (base
  backup at `00:00`, 3 archived change segments across `user_data`,
  `hardware_catalog`, and `software_catalog` at `00:20`/`00:40`/`01:00`, node file
  deletion at `01:10`) with expected results for `clean`, `corrupt_newest_backup`,
  and `wal_gap`.
- `negative-controls.json`: 30 synthetic negative controls (`NC-DR-001` .. `NC-DR-030`)
  covering:
  - **Decision-tree precedence and unknown metrics (`decision_tree`)**:
    `manifest_valid` / `isolated_target` / `prerequisites_pre_load` /
    `schema_counts` / `role_mappings` / `load` failures, `None` RPO/RTO
    escalation, `NOT_RUN` gate ignoring, and drill `recovery_targets` isolation.
  - **Rollback authority and decision validation (`approval_and_validation`)**:
    self-approval refusal, non-authority role refusal, missing rollback target
    refusal, refusal across all 6 blocked dispositions, and forged-decision
    detection.
  - **Exercise receipt validation and secret scanning (`receipt_validation`)**:
    `no_real_failover` enforcement, unblocked-without-approval refusal, drill
    digest binding mismatch, missing rollback target, missing RPO/RTO comparison
    fields, and secret-scanner detections.
  - **Offline simulation isolation and archive gaps (`simulation_control`)**:
    non-`uad_restore_test_*` target name, non-`local_test` environment, non-empty
    target, missing first segment (`applied=[]`), invalid manifest, and missing
    post-load migration objects.

All incidents, operators, rollback targets, backup manifests, SQLite records, and
receipts are strictly synthetic (`"synthetic": true`, `"synthetic_only": true`,
`"contains_real_pii_or_serials": false`). Zero failover occurs on real systems.
