# Staged Upgrade Runbook & Verification Contract

- **Issue:** [UAD-E20-WP09-T01 (#1476)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1476) · subtasks [#1501](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1501), [#1502](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1502)
- **Parent:** [UAD-E20-WP09 (#1459)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1459)
- **Owner:** `RELEASE_MANAGER`
- **Receipt fixture:** [tests/fixtures/release/e20-wp09/receipt.json](../../tests/fixtures/release/e20-wp09/receipt.json)
- **Contract tests:** [tests/contracts/test_e20_wp09_and_verify_staged_upgrade_runbook.py](../../tests/contracts/test_e20_wp09_and_verify_staged_upgrade_runbook.py)
- **Upstream contracts:** [three-collections.md](../architecture/three-collections.md), [e14-05-migrate-releases.md](../architecture/contracts/e14-05-migrate-releases.md), [e13-17-versions-compat.md](../architecture/contracts/e13-17-versions-compat.md), [automation.md](./automation.md), [ADR 0003](../adrs/0003-open-decisions.md)

> **Evidence boundary:** All evidence in this runbook and its receipt fixture is **disposable and synthetic only**. Passing synthetic checks never grants operational approval (`operational_approval_granted: false`, `implicit_deploy_allowed: false`).

---

## 1. Evidence disposition states and decision rule

Every check recorded in `tests/fixtures/release/e20-wp09/receipt.json` MUST use one of four explicit dispositions. A pass is never inferred from silence or omission:

| Disposition | Meaning | Runbook decision effect |
| --- | --- | --- |
| `observed_pass` | Executed against disposable/synthetic pinned inputs with verified expected output | Required for every positive control |
| `expected_fail_blocked` | Negative control executed and confirmed to block before mutating release or database state | Required for every negative control |
| `not_run` | Step skipped or deferred in the current offline/synthetic phase (e.g., live PostgreSQL container execution) | Allowed only for declared deferred infrastructure checks; any `not_run` positive control blocks the receipt |
| `not_supported` | Target capability or version combination outside the declared compatibility window or scope | Must be listed in `non_covered_cases` (or rejected by the compatibility window check); undocumented `not_supported` blocks the receipt |

An independent evaluator compares this runbook's rules against `receipt.json`:
- If `operational_approval_granted` is not `false` or `implicit_deploy_allowed` is not `false`, the receipt is **rejected** (`operational_approval_not_permitted`).
- If any required input or release digest fails re-verification against the repository files, the receipt is **rejected** (`digest_mismatch`).
- If any negative control fails to block (`actual_disposition != "expected_fail_blocked"` or `state_mutated != false`), the receipt is **rejected** (`negative_control_failed`).
- If any positive control is not `observed_pass`, or an undocumented `not_supported` / unknown disposition is present, the receipt is **rejected** (`unknown_or_rejected_outcome`).
- Only when all controls match expected dispositions and all non-covered cases are explicit does the receipt record `disposable_synthetic_runbook_verified_no_operational_approval`.

---

## 2. Exact before/after versions, compatibility window, and digests

### 2.1 Version transitions (`N-1` → expand → `N`)

| Stage | Schema release (`database/migrate/releases/synthetic`) | Active DB readers | API / App version | Collector / Client version | Observation envelope |
| --- | --- | --- | --- | --- | --- |
| **Before (`N-1`)** | `0001_device_labels` (`expand`) | `[1]` | `1.0.0` | `1.0.0` | `1.0.0` |
| **Intermediate (partial rollout)** | `0002_display_name_expand` (`expand`) | `[1, 2]` | `1.0.0` + `1.1.0` | `1.0.0` + `1.1.0` | `1.0.0` |
| **After (`N`)** | `0003_drop_label_contract` (`contract`) | `[2]` | `1.1.0` | `1.1.0` | `1.0.0` |

### 2.2 Declared compatibility window

- **Supported window during partial rollout (`0002_display_name_expand`):** `[N-1, N]` = application/collector versions `1.0.0` (reader `1`) and `1.1.0` (reader `2`). Additive fields in `1.1.0` (`device_label`) are ignored by `1.0.0` (`ignored_additive_fields`); enum extensions (`status="deleted"`) are rejected explicitly (`unknown_enum`) for `1.0.0` clients.
- **Sunset (`N-2`):** `0.9.0` is outside the declared window (`SUNSET_VERSIONS`). Negotiation returns `status: "sunset"` with an explicit migration map (`name` → `device_name`) and is blocked from live rollout traffic.
- **Unknown versions:** Any version outside `{"0.9.0", "1.0.0", "1.1.0"}` (e.g., `0.8.0`, `9.9.9`) returns `status: "unknown"` (`error: "unknown_version"`) and fails closed.
- **Post-contract window (`0003_drop_label_contract`):** Only `N` (`1.1.0`, reader `2`) remains supported. Stale `N-1` (`1.0.0`, reader `1`) is outside the closed window and is refused both by schema reader gating and API rollout policy.

### 2.3 Pinned repository input digests and release checksums

Source commit SHA pinned in `tests/fixtures/release/e20-wp09/receipt.json`: `5355e5f887c586be973484cf47d84933de023852`.

| Pinned artifact | SHA-256 digest / release checksum |
| --- | --- |
| `schemas/observations/v1.json` | `sha256:c7147eea501400f31445486aa0264b14b460fb93c7e19858c33b109c35a9c417` |
| `database/migrate/releases/synthetic/readers.json` | `sha256:df722916c509457b43a6602a465c3cd552994fe3a155071d99cffee925f4d87d` |
| `database/migrate/releases/synthetic/0001_device_labels/manifest.json` | `sha256:4712dbd21fb073305f5c1d238f699c176cd02e5c6adc30319d38d609585f954c` |
| `database/migrate/releases/synthetic/0002_display_name_expand/manifest.json` | `sha256:a80930598227bbccd3d7954651f4afeba36f1617412c285af985af87bd73f2a1` |
| `database/migrate/releases/synthetic/0003_drop_label_contract/manifest.json` | `sha256:25c6b78d3c33b853822352927d4365871b6773c279130cd3e443a1c6c9952c69` |
| `services/api/versions/compat/versions_compat.py` | `sha256:cee20daba911c390c4d7edd57c0209f25641929842158815874955fdda8d7e61` |
| Release `0001_device_labels` (full release checksum) | `sha256:5becd63b5fdb3f491a664e89e963ebfa9cf2a7f91aac8b609017e991f8ec4310` |
| Release `0002_display_name_expand` (full release checksum) | `sha256:da999c434ed447599b19e4d96758a668b93482d07824c3b867ada5f52af1eba2` |
| Release `0003_drop_label_contract` (full release checksum) | `sha256:c87883f59e3924d125029a285c062780bb5b6512e28d90279f9261ba76729f5e` |

---

## 3. Architectural & schema readiness invariants

Before any migration or rollout step begins, preflight and schema readiness verify:

1. **Three independent collections:** PostgreSQL keeps `user_data`, `hardware_catalog`, and `software_catalog` logically separated. Unit-specific device records, observations, and installations remain inside `user_data`.
2. **Source lineage & unverified fields:** Every observation conforms to `schemas/observations/v1.json`, preserving `source_id`, `source_record_id`, `observed_at`, `ingested_at`, `collector_version`, `schema_version`, `raw_value`, and `normalized_value`. Unmatched observations keep `catalog_id: null` and `match_confidence: null` explicitly.
3. **Passive discovery:** Collector upgrades remain passive-only; BOINC / Folding@home compute participation requires a separate explicit opt-in and is never triggered by an upgrade or smoke check.
4. **Migration role separation & ledger integrity:** `uad_migrator` owns the three schemas and `public.uad_migration_ledger`; `uad_app_reader` has no `CREATE` privilege. Ledger checksums must match release files (`DriftError` refuses edited applied releases and requires forward repair).

---

## 4. Ordered staged upgrade procedure

### Step 1 — Preflight
1. Verify pinned source commit SHA (`40-hex`) and re-compute SHA-256 digests for all pinned inputs and release checksums. Any mismatch aborts with `INPUT_DIGEST_MISMATCH` before touching state.
2. Run static migration checks (`database/migrate/releases/migrate.py check`) to confirm monotonically increasing `NNNN_name` releases, valid `readers.json` subsets, non-destructive `expand` steps, and archive scripts for destructive steps.
3. Verify compatibility window declaration (`N-1` `1.0.0`, `N` `1.1.0`) and reject `N-2` (`0.9.0`) or unknown client versions.
4. Verify target `lock_timeout = '5s'` and role separation policy.

### Step 2 — Schema readiness & Expand dry run (`0001` → `0002`)
1. Run `migrate.py dry-run --target 0002 --active-readers 1` (`BEGIN; ... ROLLBACK;`) to verify `0002_display_name_expand` executes cleanly against synthetic data without mutating schema or ledger.
2. Apply `0002_display_name_expand` as `uad_migrator` (`expand`, `destructive: false`, readers `[1, 2]`).
3. Verify both reader `1` (`label`) and reader `2` (`display_name`) queries pass as `uad_app_reader`, and role separation holds.

### Step 3 — Partial rollout (`1.0.0` + `1.1.0` mixed window) & bounded retry
1. Roll out application instances (`1.0.0` → `1.1.0`) and collector cohort (`1.0.0` → `1.1.0`) incrementally while `0002_display_name_expand` keeps readers `[1, 2]` open.
2. **Bounded retry policy** for transient readiness/handshake checks during rollout:
   - `max_attempts`: `3`
   - `initial_delay_seconds`: `2`
   - `backoff_factor`: `2` (delays: `2s`, `4s`, `8s`)
   - `max_delay_seconds`: `8`
   - `max_total_wait_seconds`: `14`
   - `on_exhaustion`: `abort_and_rollback_to_checkpoint` (`RETRY_BUDGET_EXHAUSTED` — infinite retry is forbidden).
3. Verify stale client enforcement during partial rollout:
   - `1.0.0` (`N-1`) succeeds within the declared `[1.0.0, 1.1.0]` window.
   - `0.9.0` (`N-2`) and unknown versions (`0.8.0`, `9.9.9`) are blocked (`STALE_CLIENT_OUTSIDE_WINDOW` / `UNKNOWN_VERSION_REJECTED`).
   - Attempting `0003_drop_label_contract` while `active_readers` still includes `1` is blocked by `GateError` (`READER_WINDOW_VIOLATION`).

### Step 4 — Explicit rollback point
- **Safe rollback checkpoint:** `0002` (`0002_display_name_expand`).
  - Rolling back `0003` → `0002` is valid while `active_readers` is a subset of `{1, 2}` (and restores `label` from archive if `0003` was applied).
  - Rolling back `0002` → `0001` is **blocked** while any `N-1`/`N` reader `2` client remains active (`GateError: breaks deployed readers [2]`).
  - Any release lacking `down.sql` or already past an irreversible state requires a **forward-repair release** (`NNNN+1`) rather than editing applied files.

### Step 5 — Smoke checks
Execute disposable smoke checks after expand, during partial rollout, and after contract:
1. `smoke-schema-readers`: verify active reader queries (`1` and `2` during `0002`; `2` after `0003`) succeed without privilege escalation.
2. `smoke-api-compat`: verify `negotiate("1.0.0")` / `negotiate("1.1.0")` return `ok`, additive fields are ignored by `1.0.0`, and `0.9.0` / unknown versions are rejected.
3. `smoke-envelope-lineage`: verify synthetic observation validates against `schemas/observations/v1.json` with `catalog_id: null` and `match_confidence: null` preserved explicitly.
4. `smoke-passive-only`: verify zero compute workloads are started during collector upgrade smoke check.

### Step 6 — Contract phase (`0002` → `0003`)
1. Confirm zero `N-1` (`1.0.0` / reader `1`) clients remain in `active_readers` (`active_readers == [2]`).
2. Supply the content-bound destructive approval token `up:0003:c87883f59e3924d1` (`up:0003:<checksum[:16]>`).
3. Run `0003_drop_label_contract` (`contract`, `up.destructive: true`): archives `label` first, drops `label`, verifies reader `2` and role separation, and records the approval token in `public.uad_migration_ledger`.
4. Confirm stale `1.0.0` (`N-1` / reader `1`) clients are now outside the supported window and rejected.

---

## 5. Observed outcomes & explicit non-covered cases

- **Owner:** `RELEASE_MANAGER`
- **Observed outcomes fixture:** [tests/fixtures/release/e20-wp09/receipt.json](../../tests/fixtures/release/e20-wp09/receipt.json) records expected vs actual dispositions, artifact hashes, and exact failure reasons for all positive and negative controls.
- **Explicit non-covered cases:**
  1. Production cluster or live multi-node database upgrade execution (deferred until M6 with verified operational approvals).
  2. Live enrolled user devices or BYOD collector fleet upgrades (deferred per ADR 0003 `1A`/`2A`).
  3. Live PostgreSQL container SQL execution in the offline contract lane (`not_run` unless `UAD_TEST_PG_CONTAINER` or `UAD_TEST_PG_DSN` is explicitly configured in the PostgreSQL CI job).
  4. Direct `N-2` (`0.9.0`) or skipped-version upgrades bypassing `N-1` (`1.0.0`) expand-contract staging.
  5. Compute workload participation (BOINC / Folding@home execution requires separate opt-in outside passive discovery upgrades).
