# E14-16 Synthetic Restore Procedure Fixtures (`UAD-E14-WP16-T01-ST01`)

Synthetic-only offline test fixtures, expected outcomes, and negative controls for
[UAD-E14-WP16-T01-ST01](../../../../../../prompts/work-items/UAD-E14-WP16-T01-ST01.md) (#1103),
enforcing the contract in `docs/architecture/contracts/e14-16-restore-procedure.md`
against `database/restore/procedure/restore_procedure.py` and
`database/restore/procedure/verify_db_restore_procedure.py`.

## Files

- `plan.json` (parent T01): Synthetic restore plan defining the three collections
  (`user_data`, `hardware_catalog`, `software_catalog`), required roles, required
  extensions, post-load event trigger (`hardware_catalog_no_unit_columns`), synthetic
  drill recovery targets (`rto_seconds=120`, `rpo_seconds=86400`), and expected grants.
- `cases.json` (parent T01): Baseline offline scenarios (`clean-drill` through
  `recovery-point-too-old`) and reconciliation expectations for synthetic records
  `devices-0`..`devices-4`.
- `expected-output.json` (ST01 #1103): Explicit gate-by-gate expected outputs for
  every baseline scenario in `cases.json` (passed gates, failing gate, `not run`
  tail gates, post-drill table/row counts, reconciliation totals, RPO measurements)
  plus additive synthetic positive cases (reconciliation-free restore, exact RTO/RPO
  boundary equality, encrypted `local_test` KMS URI manifest, and catalog/device
  reconciliation parity).
- `negative-controls.json` (ST01 #1103): 32 synthetic negative controls (`NC-RP-001`
  through `NC-RP-032`) covering:
  - **Plan & manifest validation**: missing required keys, non-positive RTO/RPO, wrong
    schema tuple, runtime-built secret fields, and missing `snapshot_at`.
  - **Corrupt archive & isolated target**: truncated and bit-flipped archives leaving
    target empty (`table_count == 0`), non-`local_test` environments, and disallowed
    target names.
  - **Missing migrations & load crashes**: omitted extensions/roles, omitted post-load
    event triggers, and failing `load` payloads.
  - **Post-load gates & receipt binding**: unexpected tables, extra rows, `PRAGMA
    integrity_check` errors, unlisted table digests, missing `expected_grants`, missing
    grants, undeleted tombstoned records, future recovery points, crashing checks, and
    invalid receipts.
  - **`PostgresTarget` adapter & module mutations**: offline SQL adapter checks for
    unvalidated constraints and in-memory mutations verifying fail-closed invariants.

All target names, backup IDs, manifests, KMS URIs, and records are strictly synthetic
(`"synthetic": true`, `"synthetic_only": true`, `"contains_real_pii_or_serials": false`).
No secret-shaped values are committed; secret-detection controls use symbolic `SAMPLE:*`
markers constructed only in memory during test execution.
