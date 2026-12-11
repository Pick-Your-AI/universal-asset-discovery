# E14-05 Synthetic Database Migration Fixtures (`UAD-E14-WP05-T01-ST01`)

Synthetic-only offline test fixtures, expected outcomes, and negative controls for [UAD-E14-WP05-T01-ST01](../../../../../../prompts/work-items/UAD-E14-WP05-T01-ST01.md) (#1049), verifying the migration release, reversible gate, and role-separation contract in `docs/architecture/contracts/e14-05-migrate-releases.md` against the parent `UAD-E14-WP05-T01` (#1018) deliverables in `database/migrate/releases/`.

## Files

- `cases.json`: Canonical synthetic fixture dataset (`synthetic: true`, `synthetic_only: true`, `contains_real_pii_or_serials: false`) covering:
  - Baseline verification of `database/migrate/releases/synthetic/` (`0001_device_labels`, `0002_display_name_expand`, `0003_drop_label_contract`, `readers.json`, and `seed.sql` synthetic device snapshots).
  - Snapshot state machine across `S0` (bootstrapped empty schemas), `S1` (populated synthetic snapshot with 3 `user_data.device_labels` rows across two synthetic tenants), `S2` (expand window serving readers 1 and 2), `S3` (contracted schema with `archive_0003_device_labels_label` and reader 2 only), `S2_restored` (rollback of `0003` restoring exact original `label` snapshot values), and `S4` (additive forward-repair release `0004_forward_repair_note`).
  - Dry-run `BEGIN ... ROLLBACK` execution on populated synthetic snapshot leaving schema, snapshot rows, and `public.uad_migration_ledger` unchanged.
  - Repeated invocation idempotency returning an empty plan and writing zero ledger rows.
  - Explicit content-bound destructive approvals (`<action>:<id>:<checksum[:16]>`) and `uad_migrator` vs `uad_app_reader` role separation.
- `negative-controls.json`: Synthetic negative controls (`synthetic: true`, `synthetic_only: true`, `contains_real_pii_or_serials: false`) covering:
  - Static load rules (`ReleaseError`): invalid directory naming, unknown extra files, missing `up.sql`/`manifest.json`, invalid `phase`, empty or unknown `readers`, non-boolean `destructive`, destructive steps missing `*_archive.sql`, destructive `expand` releases, expand releases dropping previous readers, and duplicate release IDs.
  - Ledger & drift rules (`DriftError`): modified applied release checksum, missing release gap in ledger, ledger ahead of release directory, and invalid `down` ledger event ordering.
  - Gate rules (`GateError`): missing or stale/tampered approval tokens for destructive `up`/`down`, mixed-version reader window blocks on upgrade and rollback, and rollback over a release without `down.sql` requiring forward repair.
  - Role separation & transactional atomicity controls: granting `CREATE` to `uad_app_reader` or creating relations not owned by `uad_migrator` rolls back cleanly without recording a ledger row; failing SQL rolls back atomically before apply and remains fixable in place prior to apply.

All tenant IDs, device IDs, labels, release payloads, checksums, and approval tokens in these fixtures are strictly synthetic (`"synthetic": true`, `"contains_real_pii_or_serials": false`).
