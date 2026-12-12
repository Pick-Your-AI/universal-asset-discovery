# E14-05 migration releases contract

- Work item: `UAD-E14-WP05-T01` ([#1018](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1018)), parent `UAD-E14-WP05` ([#1005](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1005))
- Contract version: `1.0.0`
- Implementation: [`database/migrate/releases/`](../../../database/migrate/releases/)
- Related: [three collections](../three-collections.md), [ADR 0001](../../adrs/0001-separate-collections.md), [deployment](../../operations/deployment.md)

## Path mapping

The work item names `db/migrate/releases/`. This repository has no top-level `db/` directory: PostgreSQL work lives under `database/` ([database/README.md](../../../database/README.md)), and the pre-flight audit rejects new `db/` paths. So:

| Work item path | Repository path |
|---|---|
| `db/migrate/releases/` | `database/migrate/releases/` |

## 1. Scope

This contract defines how schema changes ship:

- forward releases in an expand and contract pattern;
- a gate that each step must pass;
- rollback and forward repair;
- dry runs;
- separation between the role that changes the schema and the roles that use it.

The release set in `database/migrate/releases/synthetic/` is a synthetic example that the tests use. Real releases (for example the base three-schema migration) belong to their own issues. They use the same format in their own release directory.

## 2. Files

| Path | Purpose |
|---|---|
| `migrate.py` | loader, planner, gate, SQL renderer, psql executor, CLI (Python 3.12+ standard library) |
| `bootstrap.sql` | one-time, idempotent, superuser: roles `uad_migrator` and `uad_app_reader`, the three schemas owned by `uad_migrator`, the ledger `public.uad_migration_ledger` |
| `<root>/readers.json` | reader version to the query that reader version runs |
| `<root>/NNNN_name/manifest.json` | `phase` (`expand` or `contract`), `readers` (versions that work after this release), `up.destructive`, `down.destructive` |
| `<root>/NNNN_name/up.sql` | required forward step |
| `<root>/NNNN_name/down.sql` | optional rollback step; without it, only forward repair is possible |
| `<root>/NNNN_name/up_archive.sql`, `down_archive.sql` | required when that direction is destructive; runs first, in the same transaction |
| `synthetic/seed.sql` | populated synthetic snapshot for dry runs and tests |

A release checksum is the SHA-256 over all of its files, names included.

## 3. Static rules (checked on load)

- Directory names are `NNNN_lowercase_name`, and ids strictly increase.
- Only the files listed above are allowed. `manifest.json` and `up.sql` are required.
- `readers` must be a non-empty subset of `readers.json`.
- A destructive direction must have its archive file.
- **Expand releases** are never destructive going up, and they keep every reader of the previous release. This is what holds the mixed-version reader window open.
- **Contract releases** may drop readers and may be destructive.

## 4. Gate (checked on every plan)

1. **Ledger matches files.** The applied releases must be the first N releases, in order, with unchanged checksums. A changed applied release, a gap, or a ledger ahead of the files is `DriftError`. The fix is a new forward-repair release, never an edit.
2. **Approval for destructive steps.** The person approves with the token `<action>:<id>:<first 16 hex of checksum>`. Any change to the release files changes the token, so an old approval no longer matches. The ledger records the token.
3. **Archive before destruction.** The step's archive SQL runs before the destructive SQL, in the same transaction.
4. **Reader window.** The operator passes the reader versions now deployed (`--active-readers`). A step is refused if the schema after it would not serve one of them. For upgrades this is the release's `readers`; for rollbacks it is the previous release's `readers`.
5. **Rollback needs `down.sql`.** Without it, the plan is refused with an instruction to use forward repair.
6. **Known target.** `--target` must be the id of a release in the release directory; for rollback, `0000` means before the first release. Any other value is refused (exit 1) instead of being compared as text. Steps stop at the target by release order.

## 5. Executing a step

Each step runs in **one transaction** (`psql --single-transaction`, `ON_ERROR_STOP`), in this order:

1. `SET LOCAL lock_timeout = '5s'`
2. `SET LOCAL ROLE uad_migrator`
3. archive SQL, if the step is destructive
4. the step SQL
5. `SET LOCAL ROLE uad_app_reader`, then every reader query that must work after the step (the reader window, checked inside the transaction)
6. `SET LOCAL ROLE uad_migrator`, then the **role separation check**: `uad_app_reader` has no CREATE on any of the three schemas, and every relation in them is owned by `uad_migrator`
7. append `(release_id, action, checksum, approval)` to the ledger

Any failure rolls back the whole step, ledger row included.

## 6. Roles

| Role | Login | Rights |
|---|---|---|
| bootstrap superuser | yes | runs `bootstrap.sql` once; runs the runner, which switches role for each step |
| `uad_migrator` | no | owns the schemas, every object and the ledger; `BYPASSRLS` so that backfills and archives see all tenants |
| `uad_app_reader` | no | `USAGE` on the schemas plus the grants that releases give; never `CREATE`; subject to RLS |

Runtime service roles from other issues take the `uad_app_reader` position. The role separation check is written for `uad_app_reader`. Extending it to each new runtime role is part of the issue that adds that role.

## 7. Operations

```sh
R=database/migrate/releases/synthetic
python3 database/migrate/releases/migrate.py check --releases $R
python3 database/migrate/releases/migrate.py bootstrap --releases $R
python3 database/migrate/releases/migrate.py plan --releases $R --active-readers 1
python3 database/migrate/releases/migrate.py dry-run --releases $R --active-readers 2 --approve up:0003:<token>
python3 database/migrate/releases/migrate.py upgrade --releases $R --active-readers 1 --target 0002
python3 database/migrate/releases/migrate.py rollback --releases $R --active-readers 2 --target 0002
```

The database is chosen by `UAD_TEST_PG_CONTAINER` (`docker exec psql`) or `UAD_TEST_PG_DSN` (host psql).

- **Dry run.** All planned steps render into one `BEGIN … ROLLBACK` script. It runs archive SQL, step SQL, reader checks and role checks against the real data, then discards everything, ledger included.
- **Repeated invocation.** Running again plans no steps and writes nothing.
- **Forward repair:**
  - A release that fails is rolled back and never recorded, so it may be fixed in place and run again.
  - A release that was applied is never edited (`DriftError`). A defect is fixed by a new release.

## 8. Synthetic example: an expand and contract cycle

| Release | Phase | Readers after | Up | Down |
|---|---|---|---|---|
| `0001_device_labels` | expand | 1 | create `user_data.device_labels` (forced RLS) | destructive: archive, then drop the table |
| `0002_display_name_expand` | expand | 1, 2 | add and backfill `display_name`; writers write both columns | drop `display_name` (not destructive while writers write both) |
| `0003_drop_label_contract` | contract | 2 | destructive: archive `label`, then drop it | restore `label` from the newest archive rows |

Reader 1 reads `label` and reader 2 reads `display_name`. Between 0002 and 0003 both work: this is the mixed-version reader window. 0003 is refused while reader 1 is deployed.

## 9. Acceptance traceability

Tests are in `database/migrate/releases/test_migrate.py`. The live test runs on PostgreSQL 16 only when `UAD_TEST_PG_CONTAINER` or `UAD_TEST_PG_DSN` is set; otherwise it is skipped.

| Requirement | Sections | Tests |
|---|---|---|
| Dry run on a populated fixture | 7, 8 | `test_dry_run_script_always_rolls_back`; live: dry run of 0002 and 0003 on `seed.sql` leaves schema, data and ledger unchanged |
| Mixed-version reader window | 3, 4, 5 | `test_static_rules`, `test_reader_window_blocks_contract_while_reader_1_is_deployed`; live: readers 1 and 2 both work after 0002, reader 1 fails after 0003 |
| Destructive steps need archival and explicit approval | 3, 4, 5 | `test_destructive_step_needs_approval_bound_to_content`, `test_rollback_plan_and_destructive_down_needs_approval`, `test_rendered_step_order_role_separation_and_ledger`; live: archive rows, approval in the ledger |
| Upgrade, rollback, forward repair on synthetic snapshots | 4, 7 | `test_upgrade_plan_and_repeated_invocation_is_a_no_op`, `test_release_without_down_needs_forward_repair`, `test_drift_after_apply_is_refused`; live: upgrade, rollback of 0003 restores the original labels, a failing release changes nothing, fix-in-place before apply, drift after apply |
| Repeated invocation | 7 | `test_upgrade_plan_and_repeated_invocation_is_a_no_op`, `test_ledger_replay`; live: rerun writes no ledger row; bootstrap twice |
| Role separation | 5, 6 | live: a release that grants CREATE to `uad_app_reader` is rolled back by the role check |

## 10. Open items

- The base three-schema migration and the real runtime roles (separate issues) must move into this release format.
- The ledger has no append-only trigger yet; only `uad_migrator` and superusers can write it.
- Who may give approval tokens, and where approvals are recorded beyond the ledger, is not decided.
- Retention of archive tables belongs to the retention policy.
- `lock_timeout` is fixed at 5 s, with no tuning from measurements yet.
