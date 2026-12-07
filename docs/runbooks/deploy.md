# Repeatable Staged Rollout Runbook (`UAD-E19-WP10-T01`)

- **Work items:** `UAD-E19-WP10-T01` ([#1419](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1419)) · parent `UAD-E19-WP10` ([#1397](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1397)) · subtask `UAD-E19-WP10-T01-ST01` ([#1440](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1440))
- **Role / Owner:** `DOCUMENTATION_ENGINEER` (handoff to `DEVOPS_ENGINEER` / `RELEASE_MANAGER` for execution)
- **Architecture & Upstream Contracts:** [three-collections.md](../architecture/three-collections.md) · [ADR 0001](../adrs/0001-separate-collections.md) · [ADR 0002](../adrs/0002-passive-source-contract.md) · [ADR 0003](../adrs/0003-open-decisions.md) · [e14-05-migrate-releases.md](../architecture/contracts/e14-05-migrate-releases.md) · [e13-17-versions-compat.md](../architecture/contracts/e13-17-versions-compat.md) · [e14-16-restore-procedure.md](../architecture/contracts/e14-16-restore-procedure.md)
- **Related Runbooks & Tooling:** [deployment.md](../operations/deployment.md) · [upgrade.md](../release/upgrade.md) · [rollback.md](../release/rollback.md) · [`check_artifact_identity.py`](../../scripts/build-release/check_artifact_identity.py) · [`e17_wp07_validate_environment_overlays_at_startup.py`](../../infrastructure/validate-environment-overlays-at-startup/e17_wp07_validate_environment_overlays_at_startup.py) · [`migrate.py`](../../database/migrate/releases/migrate.py)
- **Executable Verifier:** [`ops/deployment/e19_wp10_write_repeatable_staged_rollout.py`](../../ops/deployment/e19_wp10_write_repeatable_staged_rollout.py)
- **Synthetic Fixtures & Receipts:** [`tests/fixtures/release/e19-wp10/`](../../tests/fixtures/release/e19-wp10/) (`clean-rollout-receipt.json`, `incompatible-migration-receipt.json`, `environment-markers-dry-run.json`, `rollout-cases.json`)
- **Contract Tests:** [`tests/contracts/test_e19_wp10_write_repeatable_staged_rollout.py`](../../tests/contracts/test_e19_wp10_write_repeatable_staged_rollout.py)

> **Disposable Synthetic Scope Only:** Every staged rollout walkthrough, environment dry-run, and receipt in this runbook uses **synthetic fixtures** and **scratch/disposable selectors** (`environment` in `{"staging_disposable", "local_lab_synthetic"}`, fixture namespace `uad-staging-fixture`, isolated restore target `uad_restore_test_*`). It **never** targets `production`, `main`, live user/device data, or production credentials. Passing synthetic checks **never** grants operational approval (`operational_approval_granted: false`, `implicit_approval_allowed: false`).

---

## 1. Architectural Invariants Preserved Across Rollout

1. **PostgreSQL three-collection separation:** `user_data`, `hardware_catalog`, and `software_catalog` remain independent PostgreSQL schemas ([three-collections.md](../architecture/three-collections.md)). Unit-specific device UUIDs, observations, idempotency receipts, enrollment consent, and physical serial numbers stay strictly inside `user_data`. `hardware_catalog` and `software_catalog` forbid unit/tenant fields (`serial_number`, `device_id`, `tenant_id`, `raw_payload`, `raw_value`).
2. **Source payload lineage and explicit unverified fields:** Every observation preserves `source_id`, `source_record_id`, `observed_at`, `ingested_at`, `collector_version`, `schema_version`, `raw_value`, and `normalized_value` per [schemas/observations/v1.json](../../schemas/observations/v1.json). Unmatched or unverified entries keep `catalog_id: null` and `match_confidence: null` explicitly.
3. **Passive discovery before compute opt-in:** Staged rollouts, config overlays, and smoke checks preserve `passive_discovery_only: true` and `compute_opt_in_default: false`. Compute participation requires a separate explicit opt-in record in `user_data`.
4. **Least-privilege role separation:** DDL and ledger writes run only as `uad_migrator`; reader queries run as `uad_app_reader` (zero `CREATE` privilege per [access_matrix.json](../../deploy/postgres/access_matrix.json)); exports run as `uad_backup_reader`.

---

## 2. Pinned Artifact IDs, Migration Digests, and Pre-Promotion Recovery Choice

Floating tags (`:latest`, unpinned branches) and implicit `main` references fail closed. Before promotion or database mutation, the operator records both the **candidate (`N`)** and **exact previous (`N-1`)** artifact identities, source-pinned repository digests, migration release checksums, and explicit recovery choice.

### 2.1 Pinned Container Images & Component Versions

<!-- BEGIN pinned-artifacts -->
| Component | Previous (`N-1`) Version & Image | Previous (`N-1`) Pinned Digest | Candidate (`N`) Version & Image | Candidate (`N`) Pinned Digest | Digest Status & Source Manifest |
| --- | --- | --- | --- | --- | --- |
| `uad-api` | `uad-api:1.0.0` (reader `1`) | `sha256:1111111111111111111111111111111111111111111111111111111111111111` | `uad-api:1.1.0` (reader `2`) | `sha256:2222222222222222222222222222222222222222222222222222222222222222` | `synthetic_pinned_example` ([image-manifest.json](../../deploy/images/image-manifest.json), [api/rollout.yaml](../../deploy/api/rollout.yaml)) |
| `uad-dashboard` | `release-a` (`cand-a`, `1.0.0`) | `sha256:261494d3c0c6463815e5b998f43bafcd3aea576cdca00a2d406f83c92811afc6` | `release-b` (`cand-b`, `1.1.0`) | `sha256:9a669b4a9c260d72faef1c50c2ce132751d88f6160c2dc946a3554ba6bd59f00` | `synthetic_pinned_example` ([dashboard/rollout.yaml](../../deploy/dashboard/rollout.yaml) `index_sha256`; runtime image `sha256:2222222222222222222222222222222222222222222222222222222222222222`) |
| `uad-collector` | `uad-collector:1.0.0` (Wave 1 passive) | `sha256:34763f43f48cbe3520df471b15109f5bb683f47f3dd27696c8206281318bd86f` | `uad-collector:1.1.0` (Wave 1 passive) | `sha256:34763f43f48cbe3520df471b15109f5bb683f47f3dd27696c8206281318bd86f` | `synthetic_pinned_example` ([collector/manifest.yaml](../../deploy/collector/manifest.yaml)) |
| `postgres` | `postgres:16.8-alpine` (`160000..169999`) | `sha256:06fd3a44641e56db29e6f6d08c0da8119766a4a33f72fdb4510d56f72d8173f4` | `postgres:16.8-alpine` (`160000..169999`) | `sha256:06fd3a44641e56db29e6f6d08c0da8119766a4a33f72fdb4510d56f72d8173f4` | `synthetic_pinned_example` ([access_matrix.json](../../deploy/postgres/access_matrix.json), [bootstrap.sql](../../deploy/postgres/bootstrap.sql)) |
<!-- END pinned-artifacts -->

### 2.2 Pinned Migration Releases & Deterministic Checksums

Migration checksums are computed deterministically by `migrate.py` (`checksum(files)`) over all files in each `database/migrate/releases/synthetic/NNNN_name/` directory:

<!-- BEGIN pinned-migrations -->
| Release ID | Directory | Phase | Active Readers | Up / Down Destructive | Release Checksum (`sha256`) |
| --- | --- | --- | --- | --- | --- |
| `0001` | `0001_device_labels` | `expand` | `[1]` | `up: false`, `down: true` (`down_archive.sql`) | `sha256:5becd63b5fdb3f491a664e89e963ebfa9cf2a7f91aac8b609017e991f8ec4310` |
| `0002` | `0002_display_name_expand` | `expand` | `[1, 2]` | `up: false`, `down: false` | `sha256:da999c434ed447599b19e4d96758a668b93482d07824c3b867ada5f52af1eba2` |
| `0003` | `0003_drop_label_contract` | `contract` | `[2]` | `up: true` (`up_archive.sql`), `down: false` | `sha256:c87883f59e3924d125029a285c062780bb5b6512e28d90279f9261ba76729f5e` |
<!-- END pinned-migrations -->

### 2.3 Source-Pinned Repository Inputs

| Repository Path | Verified SHA-256 Digest |
| --- | --- |
| `docs/architecture/three-collections.md` | `sha256:384c479961941709c692fffdb858b4394788a87c440ce097c9b04bdd3eebabd6` |
| `schemas/observations/v1.json` | `sha256:c7147eea501400f31445486aa0264b14b460fb93c7e19858c33b109c35a9c417` |
| `tests/fixtures/observations/dual-source.json` | `sha256:2c652692c4446eb7a79cf6760e07f4d3ab87e14adff575a43e92143ea48d4cf6` |
| `config/overlays/staging.json` | `sha256:fcece9064e5756fdae40cb0a6d9aad9fcc4eaef9f8cd063c5cd07c52c66e5300` |
| `config/overlays/dev.json` | `sha256:50e2034feca8e041d0a985787cca66209cfd8040cce33b956b6a456976857de5` |
| `deploy/images/image-manifest.json` | `sha256:7e7dc0834aa305482e72c0e9f632785dd76e8ea019e5d5df676d520473d753f7` |
| `deploy/api/rollout.yaml` | `sha256:141ac2597b38f86bc548dc4c86900a216fb89c37499fdc45727160ed7d088a26` |
| `deploy/dashboard/rollout.yaml` | `sha256:5c17e6be7a2ec8e85de5cfe0505eba42221c414ef8f75e5fcfd97ab37d8ce60c` |
| `deploy/collector/manifest.yaml` | `sha256:34763f43f48cbe3520df471b15109f5bb683f47f3dd27696c8206281318bd86f` |
| `deploy/postgres/access_matrix.json` | `sha256:69ca22b1e493fba42c3736449af70ec6fe73a6a8cfecdf654eb1b03272b011fd` |
| `database/migrate/releases/synthetic/readers.json` | `sha256:df722916c509457b43a6602a465c3cd552994fe3a155071d99cffee925f4d87d` |
| `services/api/versions/compat/versions_compat.py` | `sha256:cee20daba911c390c4d7edd57c0209f25641929842158815874955fdda8d7e61` |

### 2.4 Explicit Pre-Promotion Rollback Baseline (`UAD-E19-WP10-T01-ST01`)

Before promoting any candidate release, the receipt **must** explicitly bind:

- `previous_release_id`: `"0.1.0-alpha.0+synthetic"`
- `last_compatible_image`: `"uad-api:1.0.0@sha256:1111111111111111111111111111111111111111111111111111111111111111"` (and `uad-dashboard` `release-a` / `uad-collector:1.0.0`)
- `last_compatible_migration`: `"0001_device_labels"` (`sha256:5becd63b5fdb3f491a664e89e963ebfa9cf2a7f91aac8b609017e991f8ec4310`) or safe expand checkpoint `"0002_display_name_expand"` (`sha256:da999c434ed447599b19e4d96758a668b93482d07824c3b867ada5f52af1eba2`)
- `migration_recovery_choice`: Explicit choice selected **before** promotion from:
  - `app_rollback_only` — valid when `0002_display_name_expand` is applied and `active_readers` still includes `1` (keep additive column inert, revert app image to `last_compatible_image`).
  - `db_roll_forward` — valid only with a verified non-destructive forward-repair release (`NNNN+1`).
  - `app_rollback_and_db_restore` — valid only for `incompatible_contract` with verified `backup_digest`, verified `recovery_point` (`id`, `lsn`, `captured_at`), isolated `uad_restore_test_*` target, and independent human approval (`approver_role != operator_role`).

Missing or ambiguous `last_compatible_image`, `last_compatible_migration`, or `migration_recovery_choice` blocks promotion immediately (`STOP-MISSING-ROLLBACK-CHOICE`).

---

## 3. Environment Markers & What Must Never Target Production (`ST01`)

During any staged rollout test or dry-run against the fixture namespace (`uad-staging-fixture`), **all environment selectors must resolve strictly to scratch/disposable targets**. Any production selector fails closed with disposition `not_supported` (`STOP-ENV-NOT-SCRATCH`).

<!-- BEGIN environment-markers -->
| Selector / Marker | Allowed Scratch / Fixture Values | Must NEVER Target Production During Test | Fail-Closed Guardrail |
| --- | --- | --- | --- |
| `environment` | `staging_disposable`, `local_lab_synthetic` | `production`, `prod`, `live` | `STOP-ENV-NOT-SCRATCH` (`not_supported`) |
| `namespace` | `uad-staging-fixture`, `uad-scratch-*` | `uad-prod`, `uad-production`, `default` | Fixture dry-run asserts `target_class == "scratch"` |
| `git_branch` | Non-default branch / isolated worktree (`bnext/*`, `staging/*`) | `main`, `master` | `git rev-parse --abbrev-ref HEAD` checked in Step 0 |
| `overlay_path` | `config/overlays/staging.json`, `config/overlays/dev.json` | `config/overlays/production.json` | Production overlay blocked in dry-run & walkthrough |
| `secret_refs` | `secretref://staging/...`, `secretref://local-test/...` | `secretref://production/...`, inline secrets/keys | Startup validator & secret scan fail closed |
| `database_target` | `uad_dev`, `uad_staging_scratch_*`, `uad_restore_test_*` | `uad_prod`, `db.prod.uad.example` | Restores and dry-runs restricted to `uad_restore_test_*` / scratch |
| `endpoint_hosts` | `127.0.0.1`, `*.staging.uad.example` | `*.prod.uad.example`, live customer domains | Host allowlist enforced before smoke checks |
| `collector_cohort` | `cohort-synthetic-canary-01` (`synthetic_only: true`) | Live enrolled user/device cohorts | Rejects real serials/PII (`contains_real_pii_or_serials: false`) |
| `operational_approval` | `operational_approval_granted: false`, `implicit_approval_allowed: false` | `operational_approval_granted: true` | Synthetic tests never grant production approval |
<!-- END environment-markers -->

Dry-run all environment selectors against the fixture namespace:

```sh
python3 -B ops/deployment/e19_wp10_write_repeatable_staged_rollout.py --dry-run-env-markers tests/fixtures/release/e19-wp10/environment-markers-dry-run.json --json
```

---

## 4. Config Validation & Pre-Unpack Artifact Verification

Before touching any database or starting candidate workloads, validate the environment overlay and candidate artifact identity offline:

1. **Validate environment overlay (fail-closed, zero secret printing):**
   ```sh
   python3 -B infrastructure/validate-environment-overlays-at-startup/e17_wp07_validate_environment_overlays_at_startup.py --overlay config/overlays/staging.json --json
   python3 -B infrastructure/validate-environment-overlays-at-startup/e17_wp07_validate_environment_overlays_at_startup.py --overlay config/overlays/dev.json --json
   ```
   - Staging requires `tls.enabled: true`, `tls.min_version: "TLSv1.3"`, `tls.verify_certificates: true`, `tls.require_mtls_for_collectors: true`, `tenant_defaults.isolation_mode: "strict"`, `tenant_defaults.default_tenant_id: null`, `passive_discovery_only: true`, `compute_opt_in_default: false`, and all three `collections` (`user_data`, `hardware_catalog`, `software_catalog`).
   - Any unresolved `${...}` / `{{...}}` placeholder, inline credential, `secretref://production/...`, or missing key fails closed (`exit 1`, `STOP-CONFIG-INVALID`).
2. **Verify pre-unpack candidate artifact SHA-256 & source commit SHA:**
   ```sh
   python3 -B scripts/build-release/check_artifact_identity.py verify --archive <synthetic_archive.tar.gz> --expected-sha256 <expected_sha256> --expected-commit <expected_40_hex_sha>
   ```
   - Uses constant-time `hmac.compare_digest`, blocks path traversal/symlinks, confirms `entry_points_executed: false`, and aborts on `archive_sha256_mismatch` or `commit_claim_mismatch` (`STOP-ARTIFACT-DIGEST-MISMATCH`).

---

## 5. Database Preflight & Schema-Mismatch Gate

Commands **must prevent proceeding on schema mismatch** and record verifiable image and migration digests before any promotion occurs:

1. **Static migration & checksum verification (no DB mutation):**
   ```sh
   python3 -B database/migrate/releases/migrate.py check --releases database/migrate/releases/synthetic
   ```
   - Confirms monotonic `NNNN_name` releases, valid `readers.json` subsets, non-destructive `expand` releases, and presence of `up_archive.sql`/`down_archive.sql` for every destructive step.
2. **Plan & transactional dry-run (`BEGIN ... ROLLBACK`, `lock_timeout = '5s'`):**
   ```sh
   python3 -B database/migrate/releases/migrate.py plan --releases database/migrate/releases/synthetic --active-readers 1 --target 0002
   python3 -B database/migrate/releases/migrate.py dry-run --releases database/migrate/releases/synthetic --active-readers 1 --target 0002
   ```
   - `migrate.py` executes `SET LOCAL lock_timeout = '5s'`, switches to `uad_migrator` for DDL, switches to `uad_app_reader` to run every active reader query in `readers.json`, checks `ROLE_SEPARATION_CHECK` (`uad_app_reader` lacks `CREATE`), and rolls back cleanly on dry-run.
3. **Fail-closed schema mismatch & drift blocks (`promoted: false`, `state_mutated: false`):**
   - **Reader window violation (`READER_WINDOW_VIOLATION`):** Running `0003_drop_label_contract` (`readers: [2]`) while `active_readers` still includes `1` raises `GateError` (`exit 1`) and prevents proceeding. Likewise, rolling back `0002` -> `0001` while reader `2` is active raises `GateError`.
   - **API readiness mismatch (`SCHEMA_MISMATCH_BLOCKED`):** `uad-api` `1.1.0` `/readyz` checks `public.uad_migration_ledger` and refuses traffic (`503 Service Unavailable`, `0` routed requests) on `old_schema_revision` (`0001`), `missing_schema_revision`, `pending_migrations`, `schema_revision_blocked` (`0003` before drain), `ledger_checksum_mismatch`, or `schema_window_mismatch`. Note `/healthz` remains independent so DB/migration gates do not trigger crash loops.
   - **Ledger checksum drift (`CHECKSUM_DRIFT_DETECTED`):** Modifying an already-applied release directory raises `DriftError` (`exit 1`); applied defects require a forward-repair release (`NNNN+1`), never editing history.
   - **Missing content-bound approval (`MISSING_APPROVAL_TOKEN`):** Destructive steps (`0003` `up` or `0001` `down`) block unless `--approve <action>:<id>:<checksum16>` is explicitly supplied.

---

## 6. Ordered Repeatable Staged Rollout Sequence

Execute stages strictly in order; skipping or reordering fails closed:

<!-- BEGIN rollout-stages -->
| Order | Stage | Command / Gate Action | Recorded Digests & Outputs | Failure / Stop Point |
| --- | --- | --- | --- | --- |
| `0` | `env_and_branch_guard` | Verify non-`main` branch, `environment` in scratch set, and fixture namespace selectors (`--dry-run-env-markers`) | `environment`, `namespace`, `branch_name`, `production_targeted: false` | `STOP-ENV-NOT-SCRATCH` (`not_supported`) |
| `1` | `config_and_artifact_preflight` | Run `e17_wp07_validate_environment_overlays_at_startup.py` & `check_artifact_identity.py verify` | `overlay_sha256`, `archive_sha256`, `source.commit_sha`, `entry_points_executed: false` | `STOP-CONFIG-INVALID` / `STOP-ARTIFACT-DIGEST-MISMATCH` |
| `2` | `recovery_baseline_lock` | Record `last_compatible_image`, `last_compatible_migration`, `migration_recovery_choice`, disposable backup & `recovery_point` | `last_compatible_image`, `last_compatible_migration`, `backup_digest`, `recovery_point` | `STOP-MISSING-ROLLBACK-CHOICE` |
| `3` | `database_preflight_and_expand` | Run `migrate.py check`, `migrate.py dry-run --target 0002`, and `migrate.py upgrade --target 0002` as `uad_migrator` | `migration_id: "0002"`, `migration_checksum`, `active_readers: [1, 2]`, `lock_timeout: "5s"` | `STOP-SCHEMA-MISMATCH` / `STOP-LEDGER-DRIFT` |
| `4` | `staged_service_rollout` | Stage `uad-api:1.1.0` (`max_unavailable: 0`, `max_surge: 1`), `uad-dashboard:release-b`, and `uad-collector:1.1.0` (Wave 1 passive canary) | `candidates.api.digest`, `candidates.dashboard.digest`, `candidates.collector.digest`, `/readyz == 200` | `STOP-FAILED-HEALTH-CHECK` / `STOP-SCHEMA-MISMATCH` |
| `5` | `synthetic_smoke_and_receipt` | Run `smoke-schema-readers`, `smoke-api-compat`, `smoke-envelope-lineage`, `smoke-passive-only`, `smoke-three-collections`; emit receipt | Verified smoke checks + complete receipt JSON | `STOP-SMOKE-FAILED` |
| `6` | `contract_gate_optional` | **Only after** `active_readers == [2]` (`1.0.0` drained to `0`), supply `up:0003:<checksum16>` + independent approval, run `0003_drop_label_contract` | `0003` checksum, `approver_role != operator_role` | `STOP-SCHEMA-MISMATCH` / `STOP-MISSING-HUMAN-APPROVAL` |
<!-- END rollout-stages -->

---

## 7. Synthetic Smoke Checks (Source-Pinned & Passive-Only)

After staging `uad-api:1.1.0`, `uad-dashboard:release-b`, and `uad-collector:1.1.0` in the `0002` expand window (`readers: [1, 2]`), execute five offline-reproducible smoke checks:

1. **`smoke-schema-readers`:** Execute both reader `1` (`label`) and reader `2` (`display_name`) queries as `uad_app_reader`, confirming both succeed during the `0002` expand window and `uad_app_reader` has zero `CREATE` privileges.
2. **`smoke-api-compat`:** Verify `negotiate("1.0.0")` and `negotiate("1.1.0")` return `ok` (`X-UAD-API-Version`), additive fields are ignored by `1.0.0`, and sunset `0.9.0` or unknown versions fail closed (`426` / `unknown_version`).
3. **`smoke-envelope-lineage`:** Validate synthetic observation from [tests/fixtures/observations/dual-source.json](../../tests/fixtures/observations/dual-source.json) against [schemas/observations/v1.json](../../schemas/observations/v1.json), preserving `source_id`, `source_record_id`, `observed_at`, `ingested_at`, `raw_value`, `normalized_value`, `catalog_id: null`, and `match_confidence: null`.
4. **`smoke-passive-only`:** Verify `passive_discovery_only: true`, `compute_opt_in_default: false`, `jobs_launched: 0`, and that Wave 2/3 adapters remain `gated_separate_approval`.
5. **`smoke-three-collections`:** Verify unit/tenant keys (`device_id`, `tenant_id`, `serial_number`, `raw_payload`, `raw_value`) are confined strictly to `user_data` and rejected from `hardware_catalog` and `software_catalog`.

---

## 8. Rollback Stop Points & Escalation Matrix

Every stop point fails closed (`promoted: false`, `state_mutated: false` when blocked) without touching production or assuming approval:

<!-- BEGIN rollback-stop-points -->
| Stop Point ID | Trigger Condition | Gate Phase | Expected Disposition | Owner | Escalation Path (No Assumed Approval) | Recovery / Resume Action |
| --- | --- | --- | --- | --- | --- | --- |
| `STOP-ENV-NOT-SCRATCH` | `environment == "production"`, `branch == "main"`, `secretref://production/...`, or non-scratch namespace/DB | `env_and_branch_guard` | `not_supported` | `SECURITY_ENGINEER` | `PLATFORM_SECURITY_LEAD -> RELEASE_MANAGER` | Re-target strictly to `staging_disposable` / `uad-staging-fixture` scratch branch |
| `STOP-MISSING-ROLLBACK-CHOICE` | Missing/unpinned `last_compatible_image`, `last_compatible_migration`, or `migration_recovery_choice` | `recovery_baseline_lock` | `expected_fail_blocked` | `RELEASE_MANAGER` | `DEVOPS_ENGINEER -> RELEASE_MANAGER` | Pin `N-1` image & migration digests and select explicit recovery choice before promotion |
| `STOP-ARTIFACT-DIGEST-MISMATCH` | Archive SHA-256 mismatch, floating tag (`:latest`), commit SHA mismatch, or unsafe archive member | `config_and_artifact_preflight` | `expected_fail_blocked` | `DEVOPS_ENGINEER` | `RELEASE_MANAGER -> SECURITY_ENGINEER` | Rebuild/re-pin archive from verified source SHA; never unpack mismatched archive |
| `STOP-CONFIG-INVALID` | Overlay fails `e17_wp07` schema/TLS/collection checks, unresolved `${...}`, or inline secret | `config_and_artifact_preflight` | `expected_fail_blocked` | `DEVOPS_ENGINEER` | `PLATFORM_OPERATOR -> SECURITY_ENGINEER` | Fix overlay in scratch branch and re-run startup validator |
| `STOP-SCHEMA-MISMATCH` | `READER_WINDOW_VIOLATION` (`0003` with reader `1` active), `/readyz` `503` (`old_schema_revision`, `pending_migrations`), or `LOCK_TIMEOUT_EXCEEDED` | `database_preflight_and_expand` / `staged_service_rollout` | `expected_fail_blocked` | `DATABASE_ENGINEER` | `RELEASE_MANAGER -> SRE_ENGINEER` | Halt promotion; drain `N-1` readers or execute `app_rollback_only` to `last_compatible_image` |
| `STOP-LEDGER-DRIFT` | `DriftError` / `ledger_checksum_mismatch` after modifying an applied migration | `database_preflight_and_expand` | `expected_fail_blocked` | `DATABASE_ENGINEER` | `RELEASE_MANAGER -> SRE_ENGINEER` | Never edit applied releases; author verified forward-repair release `NNNN+1` (`db_roll_forward`) |
| `STOP-SMOKE-FAILED` | Any of the 5 synthetic smoke checks fails, or `RETRY_BUDGET_EXHAUSTED` (`3` attempts: `2s`, `4s`, `8s`) | `synthetic_smoke_and_receipt` | `expected_fail_blocked` | `DEVOPS_ENGINEER` | `SRE_ENGINEER -> RELEASE_MANAGER` | Execute pre-selected `migration_recovery_choice` (`app_rollback_only` if `0002` expand; restore if incompatible) |
| `STOP-MISSING-HUMAN-APPROVAL` | Destructive contract (`0003`) or `app_rollback_and_db_restore` lacks `up:<id>:<checksum16>` or `approver_role != operator_role` | `contract_gate_optional` / `rollback_decision` | `expected_fail_blocked` | `RELEASE_MANAGER` | `PLATFORM_OPERATOR / SRE_ENGINEER` | Obtain explicit independent human approval bound to exact digest & recovery point |
<!-- END rollback-stop-points -->

---

## 9. Disposable Deployment Walkthroughs & Offline Verification

Synthetic receipts and cases live in [`tests/fixtures/release/e19-wp10/`](../../tests/fixtures/release/e19-wp10/):

1. **Success walkthrough (`clean-rollout-receipt.json`):** Walks stages `0..5` in `staging_disposable` (`uad-staging-fixture`), validates overlays and pinned SHA-256 digests, locks `last_compatible_image` + `last_compatible_migration` + `migration_recovery_choice: "app_rollback_only"`, runs `0002_display_name_expand` preflight (`readers: [1, 2]`), stages `uad-api:1.1.0` / `uad-dashboard:release-b` / `uad-collector:1.1.0`, passes all 5 smoke checks, and records `promoted: true` (for disposable staging only; `operational_approval_granted: false`).
2. **Incompatible migration walkthrough (`incompatible-migration-receipt.json`):** Attempts promotion while schema/reader state is incompatible (`0003_drop_label_contract` requested with `active_readers: [1, 2]` and `/readyz` reporting `503 schema_revision_blocked`), triggers `STOP-SCHEMA-MISMATCH` (`GateError: breaks deployed readers [1]`), blocks promotion (`promoted: false`, `state_mutated: false`, `actual_disposition: "expected_fail_blocked"`), and surfaces the pre-bound `last_compatible_image` + `last_compatible_migration` recovery path.
3. **Environment selector dry-run (`environment-markers-dry-run.json`):** Dry-runs all environment selectors against `uad-staging-fixture` and asserts every selector resolves to scratch while rejecting production markers (`not_supported`).

Run all checks 100% offline from `<worktree>` using Python 3.12+ stdlib and pytest:

```sh
cd <worktree>
python3 -B ops/deployment/e19_wp10_write_repeatable_staged_rollout.py --verify-receipt tests/fixtures/release/e19-wp10/clean-rollout-receipt.json --json
python3 -B ops/deployment/e19_wp10_write_repeatable_staged_rollout.py --verify-receipt tests/fixtures/release/e19-wp10/incompatible-migration-receipt.json --json
python3 -B ops/deployment/e19_wp10_write_repeatable_staged_rollout.py --dry-run-env-markers tests/fixtures/release/e19-wp10/environment-markers-dry-run.json --json
python3 -B ops/deployment/e19_wp10_write_repeatable_staged_rollout.py --verify-all --json
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e19_wp10_write_repeatable_staged_rollout.py
python3 -B scripts/validation/validate_artifacts.py
```
