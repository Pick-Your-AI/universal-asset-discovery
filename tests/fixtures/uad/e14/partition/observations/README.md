# E14-09 Synthetic Partitioning Fixtures (`UAD-E14-WP09-T01-ST01`)

Synthetic-only offline test fixtures, expected outcomes, and negative controls for
[UAD-E14-WP09-T01-ST01](../../../../../../prompts/work-items/UAD-E14-WP09-T01-ST01.md) (#1057),
exercising the bounded monthly partition plan in
`docs/architecture/contracts/e14-09-partition-observations.md` against the parent
`UAD-E14-WP09-T01` (#1022) deliverables in `database/partition/observations/`.

## Files

- `scenario.json`: Preserved parent `T01` synthetic scenario (`"synthetic": true`)
  defining synthetic tenants (`tenant_a`, `tenant_b`), devices, source, rollover
  range (`2026-01` .. `2026-04`), 9 synthetic rows (including month boundaries,
  `feb-no-time`, `mar-late-event`, `mar-clock-ahead`, `b-feb`), `missing_partition_row`
  (`jun-before-rollover`), pruning queries, observed-time windows, and `detach_dry_run`.
- `expected-output.json`: Explicit synthetic expected outputs (`"synthetic": true`,
  `"synthetic_only": true`, `"contains_real_pii_or_serials": false`) covering:
  - **Ephemeral partition rollover**: `2026-01` .. `2026-04` creation, idempotent
    re-run (`[]`), late rollover for `2026-06`, month-boundary placement, and all row
    partition/lateness expectations.
  - **Late event & pruning**: `late` rule (`observed_at IS NULL`, `> 7 days` late,
    `> 1 day` ahead) including exact threshold boundaries, pruned `EXPLAIN` partition
    sets, partial late index usage (`observation_history_monthly_late_idx`), and
    observed-time window readback.
  - **Policy parity**: identical `ENABLE`/`FORCE ROW LEVEL SECURITY` and
    `tenant_isolation` policy on parent and every partition, zero grants on partitions,
    parent-only tenant readback counts, and detached partition RLS retention.
  - **Detach dry run**: all four `#1081` verdicts (`all rows expired`, `legal hold`,
    `rows within retention`, `partition range not closed`) plus real detach outcome.
- `negative-controls.json`: Synthetic negative controls (`"synthetic": true`,
  `"synthetic_only": true`, `"contains_real_pii_or_serials": false`) covering
  missing-partition `23514` refusal, bounded rollover out-of-range refusals,
  unpruned/missing-late-branch query controls, direct partition read `42501` denial,
  unpoliced-partition RLS leak demonstration, unset-session fail-closed RLS, retention
  fail-closed `PolicyError` controls, append-only `42501` / revision-trigger controls,
  and static DDL/rollback mutation controls.

All tenant IDs, device IDs, source IDs, timestamps, payloads, and SQL probes are
strictly synthetic (`"synthetic": true`, `"contains_real_pii_or_serials": false`).
