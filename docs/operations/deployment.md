# Operator Deployment and Rollback Walkthrough

**Branded copies:** [PDF, Word and web page](https://github.com/Pick-Your-AI/Knowledge-Base/tree/main/documents/asset-discovery-operations/deployment)

- **Work items:** `UAD-E17-WP22-T01` ([#1342](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1342)) · parent `UAD-E17-WP22` ([#1321](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1321)) · subtask `UAD-E17-WP22-T01-ST01` ([#1364](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1364))
- **Role / Owner:** `DEVOPS_ENGINEER`
- **Architecture & Upstream Contracts:** [three-collections.md](../architecture/three-collections.md) · [ADR 0003](../adrs/0003-open-decisions.md) · [e14-05-migrate-releases.md](../architecture/contracts/e14-05-migrate-releases.md) · [e14-16-restore-procedure.md](../architecture/contracts/e14-16-restore-procedure.md) · [e13-17-versions-compat.md](../architecture/contracts/e13-17-versions-compat.md)
- **Related Runbooks & Manifests:** [backup-and-recovery.md](./backup-and-recovery.md) · [monitoring.md](./monitoring.md) · [troubleshooting.md](./troubleshooting.md) · [stage-a-compatible-api-rollout.md](../release/stage-a-compatible-api-rollout.md) · [an-opt-in-passive-collector-rollout.md](../release/an-opt-in-passive-collector-rollout.md) · [gate-schema-changes-with-versioned-journal-valid.md](../release/gate-schema-changes-with-versioned-journal-valid.md) · [rollback.md](../release/rollback.md) · [upgrade.md](../release/upgrade.md)
- **Walkthrough Verifier:** [`ops/deployment/e17_wp22_write_operator_deployment_rollba.py`](../../ops/deployment/e17_wp22_write_operator_deployment_rollba.py)
- **Synthetic Fixtures & Receipts:** [`tests/fixtures/release/e17-wp22/`](../../tests/fixtures/release/e17-wp22/) (`walkthrough-cases.json`, `clean-deployment-receipt.json`, `blocked-rollback-receipt.json`)
- **Contract Tests:** [`tests/contracts/test_e17_wp22_write_operator_deployment_rollba.py`](../../tests/contracts/test_e17_wp22_write_operator_deployment_rollba.py)

> **Disposable Synthetic Scope Only:** A second operator executes this exercise using synthetic fixtures, dummy secret references (`secretref://local-test/...` or `secretref://staging/...`), and an isolated non-default branch/worktree (`staging_disposable` or `local_lab_synthetic`). It **never** touches production credentials, live user/device workloads, or the default branch (`main`). Passing synthetic dry-runs **never** grants operational approval (`operational_approval_granted: false`, `implicit_approval_allowed: false`).

---

## 1. Architectural Invariants Preserved Across Deploy and Rollback

1. **PostgreSQL three-collection separation:** `user_data`, `hardware_catalog`, and `software_catalog` remain logically independent schemas. Unit-specific device UUIDs, observations, idempotency receipts, enrollment consent, and deletion tombstones stay strictly inside `user_data`. `hardware_catalog` and `software_catalog` reject unit/tenant fields (`serial_number`, `device_id`, `tenant_id`, `raw_payload`, `raw_value`).
2. **Source payload lineage and explicit unverified fields:** Every observation preserves `source_id`, `source_record_id`, `observed_at`, `ingested_at`, `collector_version`, `schema_version`, `raw_value`, `normalized_value`, and `payload_sha256`. Unmatched or unverified values keep `catalog_id: null`, `match_confidence: null`, and explicit `unknown_fields` / `unverified_fields`.
3. **Passive discovery before compute opt-in:** Rollouts, dry-runs, and restores keep `passive_discovery_only: true` and `compute_opt_in_default: false`. BOINC / Folding@home workload execution requires a separate explicit opt-in record in `user_data`.
4. **Least privilege and tenant isolation:** Service roles remain `NOLOGIN`, `NOSUPERUSER`, `NOCREATEDB`, `NOCREATEROLE`, and `NOBYPASSRLS` (except `uad_migrator` for schema DDL/archives and `uad_backup_reader` for `pg_dump` read-only exports).

---

## 2. Exact Candidate Identities

Every candidate and baseline artifact must be pinned by version, source SHA, and SHA-256 digest before staging dry-run. Floating tags (`:latest`, unpinned branch refs) and implicit `main` checkouts fail closed.

### 2.1 Release, Source, and Branch Identity

| Field | Baseline (`N-1`) | Candidate (`N`) | Verification Rule |
| --- | --- | --- | --- |
| `release_id` | `0.1.0-alpha.0+synthetic` | `0.2.0-rc.1+synthetic` | Distinct SemVer + `+synthetic` build marker |
| `source.name` | `universal-asset-discovery` | `universal-asset-discovery` | Matches `scripts/build-release/build_release.py` |
| `source.commit_sha` | 40-hex pinned SHA | 40-hex pinned SHA | Must match `build-metadata.json` (`check_artifact_identity.py`) |
| `branch_policy` | Isolated non-default branch | Isolated non-default branch | `main` / default branch prohibited for exercise |
| `environment` | `staging_disposable` / `local_lab_synthetic` | `staging_disposable` / `local_lab_synthetic` | `production` rejected fail-closed |

### 2.2 Runtime Component & Migration Identities

| Component | Baseline Identity (`N-1`) | Candidate Identity (`N`) | Runtime & Digest Contract |
| --- | --- | --- | --- |
| `uad-api` | `uad-api` `1.0.0` (`reader: 1`) | `uad-api` `1.1.0` (`reader: 2`) | `deploy/images/api/Containerfile`, `deploy/api/rollout.yaml`; UID/GID `65532:65532` (`nonroot`), read-only rootfs, tmpfs `/tmp` & `/run/uad-api`, `127.0.0.1:8080`, probes `/healthz` & `/readyz`, pinned `sha256:<64-hex>` (`digest_status: synthetic_pinned_example`) |
| `uad-dashboard` | `release-a` (`cand-a`, `1.0.0`, `>=1.0.0 <1.2.0`) | `release-b` (`cand-b`, `1.1.0`, `>=1.1.0 <2.0.0`) | `deploy/images/dashboard/Containerfile`, `deploy/dashboard/rollout.yaml`; UID/GID `65532:65532` (`nonroot`), read-only rootfs, tmpfs `/tmp` & `/run/uad-dashboard`, port `8081`, preview route `/preview/{candidate_id}/`, pinned `sha256:<64-hex>` |
| `uad-collector` | `uad-collector` `1.0.0` (Wave 1 passive) | `uad-collector` `1.1.0` (Wave 1 passive) | `deploy/collector/manifest.yaml`; Wave 1 (`boinc`, `foldingathome`) `opt_in_eligible` (`default_enabled: false`); Waves 2 & 3 (`fleet`, `osquery`, `apple-mdm`, `android`, `network`) remain `gated_separate_approval`; `compute_opt_in_default: false` |
| `postgres` | `postgres:16.8-alpine` (`160000..169999`) | `postgres:16.8-alpine` (`160000..169999`) | `dev/compose.yaml` (`127.0.0.1:54329/uad_dev`) or isolated `staging_disposable` / `uad_restore_test_*` target (`deploy/postgres/bootstrap.sql`) |
| `schema_migration` | `0001_device_labels` (`expand`, readers `[1]`) | `0002_display_name_expand` (`expand`, readers `[1, 2]`) -> `0003_drop_label_contract` (`contract`, readers `[2]`) | `database/migrate/releases/synthetic/`; release checksums `0001`: `sha256:5becd63b...`, `0002`: `sha256:da999c43...`, `0003`: `sha256:c87883f5...` |

### 2.3 Environment Overlays & Secret Reference Boundaries

| Environment | Overlay File | Allowed Endpoints | Secret Reference Scheme | Synthetic Exercise Status |
| --- | --- | --- | --- | --- |
| `dev` / `local_lab_synthetic` | `config/overlays/dev.json` | `http://127.0.0.1:*` | `secretref://local-test/...` | Allowed (`default_tenant_id: tenant-dev-example`) |
| `staging` / `staging_disposable` | `config/overlays/staging.json` | `https://*.staging.uad.example` (`TLSv1.3`, mTLS) | `secretref://staging/...` | Allowed (`default_tenant_id: null`, synthetic only) |
| `production` | `config/overlays/production.json` | `https://*.prod.uad.example` (`TLSv1.3`, mTLS) | `secretref://production/...` | **Blocked (`not_supported`)** in operator walkthrough |

---

## 3. Operator Prerequisites: Required Grants, Sign-Offs, and Reversibility Boundary

### 3.1 Required Grants and Sign-Off by Environment

| Environment | Branch / Target Rule | CI / Operator Grants | PostgreSQL Roles Required | Sign-Off & Approval Policy |
| --- | --- | --- | --- | --- |
| `dev` (`local_lab_synthetic`) | Non-default branch or disposable local worktree; target DB `uad_dev` or `uad_restore_test_*` | `contents: read` for validation; `secretref://local-test/...` dummy refs only | `uad_migrator` (DDL), `uad_app_reader` (reader probe), `uad_backup_reader` (export), service roles (`uad_ingest_writer`, `uad_tenant_reader`, `uad_catalog_reader`) | Operator (`DEVOPS_ENGINEER`) may run non-destructive `check` / `dry-run` / `expand`; destructive `contract` or restore still requires explicit content-bound token `up:<id>:<checksum16>` |
| `staging` (`staging_disposable`) | Non-default branch; disposable staging DB / isolated `uad_restore_test_*` target | Staging operator token scoped strictly to `staging_disposable`; zero `production` credentials | `uad_migrator` (leased single-run DDL with `lock_timeout = 5s`), `uad_backup_reader` (`pg_dump` before change), `uad_app_reader` (post-step smoke) | `DEVOPS_ENGINEER` runs dry-run & expand; destructive `contract` or destructive DB reversal/restore requires **independent human approval** (`RELEASE_MANAGER` or `PLATFORM_OPERATOR`, `approver_role != operator_role`, never assumed or self-approved) |
| `production` | **Forbidden in this exercise** (default `main` release workflow only) | Separate protected release pipeline (`.github/workflows/release-publish.yml`); never accessible from PRs or synthetic exercises | Least-privilege split per `deploy/postgres/access_matrix.json`; zero shared superuser credentials | Requires full ADR 0003 `6A` human sign-off bundle (`RELEASE_MANAGER`, `SRE_ENGINEER`, `PRIVACY_ENGINEER`, `SECURITY_ENGINEER`, `LICENSE_COMPLIANCE_ENGINEER`, `TECHNICAL_REVIEWER`) bound to exact artifact & image SHA-256 digests |

### 3.2 Safe Replay and Rollback vs. Irreversible Data Changes

| Operation Class | Operations | Reversibility & Guardrail |
| --- | --- | --- |
| **Safe Replay (Idempotent)** | `migrate.py check`; `migrate.py dry-run` (`BEGIN ... ROLLBACK`); repeated `bootstrap.sql`; repeated `migrate.py upgrade` at target revision (plans `[]` steps); `POST /v1/observations:batch` retry with identical `Idempotency-Key` (`202 duplicate`, 1 logical record, identical `receipt_id`) | Zero side effects on dry-run or duplicate idempotent retry; lineage mismatch on same `Idempotency-Key` fails closed (`409 idempotency_conflict` / `LINEAGE_MUTATION_REJECTED`). |
| **Safe Reversible Rollback** | `app_rollback_only` (`uad-api` `1.1.0` -> `1.0.0`, `uad-dashboard` `release-b` -> `release-a`) while `0002_display_name_expand` window (`readers: [1, 2]`) is open; rolling back `0002` -> `0001` **only** when zero `reader 2` instances remain active (`active_readers == [1]`) | Preserves additive schema columns inertly; zero data loss; does not touch `user_data.raw_envelopes`. |
| **Controlled Reversible (Archive + Independent Sign-Off)** | Rolling back `0003_drop_label_contract` -> `0002` via `down.sql` + `down_archive.sql` (restores archived `label`), or `app_rollback_and_db_restore` from a verified encrypted backup into an isolated `uad_restore_test_*` target | Mandatory prerequisites: verified `backup_digest`, verified `recovery_point` (`id` + `lsn` + UTC timestamp), `up_archive`/`down_archive` present, and **independent human approval** (`approver_role != operator_role`). |
| **Irreversible / Prohibited Changes (Fail Closed)** | Editing an already-applied migration release (`CHECKSUM_DRIFT_DETECTED`); running `0003` contract while `reader 1` is active (`READER_WINDOW_VIOLATION`); dropping/truncating `user_data.raw_envelopes` without archive; restoring onto a non-isolated or non-empty target; deleting legal-hold records | **Blocked immediately.** Applied defects require a **forward-repair release** (`NNNN+1`), never history mutation or unapproved destructive reversal. |

---

## 4. Staging Dry-Run Walkthrough (Second-Operator Exercise)

A second operator runs these steps sequentially on a non-default branch/worktree using synthetic fixtures only:

1. **Step 0 — Branch, Environment & Credential Guard:**
   - Verify current branch is **not** `main` (`git rev-parse --abbrev-ref HEAD != main`).
   - Select `environment: "staging_disposable"` (or `"local_lab_synthetic"`). Reject any `production` overlay or `secretref://production/...` reference.
   - Validate environment overlay: `python3 -B infrastructure/validate-environment-overlays-at-startup/e17_wp07_validate_environment_overlays_at_startup.py --overlay config/overlays/staging.json`.
2. **Step 1 — Verify Candidate Artifact Identity Before Unpack:**
   - Run `check_artifact_identity.py` (`scripts/build-release/check_artifact_identity.py`) against the candidate archive: confirm constant-time SHA-256 match, `build-metadata.json` `source.sha == expected_commit_sha`, pinned toolchain (`python 3.12.9`), valid dependency locks, zero path traversal/symlinks, and `entry_points_executed: false`.
3. **Step 2 — Capture Pre-Deployment Verified Backup Anchor:**
   - Export disposable backup via `uad_backup_reader` (`SELECT` only), encrypt, compute `backup_digest` (`sha256:<64-hex>`), and record `recovery_point_id`, `lsn`, and UTC `captured_at` (`verified: true`, `disposable: true`).
   - Record `last_compatible_version` (`0.1.0-alpha.0+synthetic`) and `last_compatible_digest` (`sha256:<64-hex>`).
4. **Step 3 — Static Migration Check & Transactional Dry-Run:**
   - Run `python3 -B database/migrate/releases/migrate.py check --releases database/migrate/releases/synthetic`.
   - Run `python3 -B database/migrate/releases/migrate.py dry-run --releases database/migrate/releases/synthetic --active-readers 1 --target 0002` (`BEGIN ... ROLLBACK` with `lock_timeout = '5s'`, single-run lease, and `uad_app_reader` role separation check).
   - Confirm schema, row counters, and `public.uad_migration_ledger` remain unchanged after dry-run.

---

## 5. Compatibility Order

Deployments execute strictly in this six-stage order. Out-of-order steps fail closed:

| Order | Stage | Action & Window | Gate / Failure Mode if Out of Order |
| --- | --- | --- | --- |
| `1` | `schema_expand` | Apply `0002_display_name_expand` (`phase: expand`, `destructive: false`, `readers: [1, 2]`) as `uad_migrator` | API `1.1.0` `/readyz` fails with `503 old_schema_revision` or `pending_migrations` if run before `0002` |
| `2` | `api_rollout` | Stage `uad-api` `1.1.0` (`max_unavailable: 0`, `max_surge: 1`), wait for `/readyz == 200`, drain `1.0.0`, verify `negotiate("1.0.0")` & `negotiate("1.1.0")` | Unready candidate receives `0` routed requests; `0.9.0` (`sunset`) & unknown versions refused |
| `3` | `dashboard_rollout` | Stage `uad-dashboard` `release-b` (`cand-b`) with allowlisted public `runtime-config.json` only and `api_compat_range` matched | Stale cached index returns `409 stale_index_mismatch`; API mismatch returns `426 incompatible_api_version`; secrets/tenant keys fail closed (`403`) |
| `4` | `collector_rollout` | Roll Wave 1 passive canary (`boinc` / `foldingathome`, `passive_discovery_only: true`, `compute_opt_in_default: false`); keep Waves 2 & 3 gated | Revoked/disabled/unavailable sources fail closed without re-prompting; compute workloads remain `false` |
| `5` | `smoke_and_receipt` | Execute `smoke-schema-readers`, `smoke-api-compat`, `smoke-envelope-lineage`, `smoke-passive-only`; emit deployment receipt and compare against runbook | Missing receipt, digest mismatch, or failed smoke triggers stop condition and rollback decision |
| `6` | `schema_contract_optional` | **Only after** `active_readers == [2]` (`1.0.0` drained to 0), supply content-bound token `up:0003:<checksum16>` + independent approval, archive `label`, run `0003_drop_label_contract` | Blocked by `GateError` (`READER_WINDOW_VIOLATION`) if `reader 1` remains active, or missing/invalid approval token |

---

## 6. Readiness, Drain, and Bounded Retry

### 6.1 Liveness (`/healthz`) vs. Readiness (`/readyz`)

- **`/healthz` (liveness):** Checks process health only. A database outage or pending migration **never** fails `/healthz`, preventing mass container restarts.
- **`/readyz` (readiness):** Verifies DB reachability, `current_revision` in `["0002"]`, `pending_migrations == []`, `ledger_checksum_valid == true`, `active_readers` in window, and `not draining`.
- **Fail-closed `/readyz` codes (`503 Service Unavailable`, `0` routed traffic):** `old_schema_revision`, `missing_schema_revision`, `pending_migrations`, `schema_revision_blocked`, `ledger_checksum_mismatch`, `schema_window_mismatch`, `database_unavailable`, `instance_draining`.

### 6.2 Graceful Drain & Idempotency (`deploy/api/rollout.yaml`)

- Strategy: `max_unavailable: 0`, `max_surge: 1`, `drain_deadline_ms: 5000`, `graceful_shutdown_timeout_ms: 10000`.
- New ingest requests arriving at a draining `1.0.0` instance fail closed immediately with `503 Service Unavailable` (`error: "instance_draining"`, `retryable: true`, `Retry-After: 2`).
- In-flight requests completing before `drain_deadline_ms` commit once in `user_data.idempotency_receipts`; client retries with the same `Idempotency-Key` against `1.1.0` return `202` (`outcome: "duplicate"`, `committed_now: false`, identical `receipt_id`, `commit_count: 1`).
- In-flight requests exceeding `drain_deadline_ms` abort uncommitted work (`aborted_in_flight_count: 1`, `commit_count: 0`) and return retryable `503` (`error: "drain_deadline_exceeded"`, `retryable: true`); client retry against ready `1.1.0` commits cleanly once.

### 6.3 Bounded Retry Policy

- `max_attempts: 3`, `initial_delay_seconds: 2`, `backoff_factor: 2` (delays `2s`, `4s`, `8s`), `max_delay_seconds: 8`, `max_total_wait_seconds: 14`.
- On exhaustion: fail closed with `RETRY_BUDGET_EXHAUSTED` and execute `abort_and_rollback_to_checkpoint` (infinite retry loops are prohibited).

---

## 7. Backup/Restore Decision Matrix & Rollback Triggers

### 7.1 Explicit Rollback Triggers

1. `/readyz` remains `503` past bounded retry (`RETRY_BUDGET_EXHAUSTED`) or reports `ledger_checksum_mismatch`.
2. Pre-unpack artifact verification fails (`archive_sha256_mismatch`, `commit_claim_mismatch`, `unsafe_archive_member`).
3. Migration fails lock deadline (`LOCK_TIMEOUT_EXCEEDED` at `5s`), single-run lease contention (`SINGLE_RUN_LEASE_HELD`), checksum drift (`CHECKSUM_DRIFT_DETECTED`), or reader window (`READER_WINDOW_VIOLATION`).
4. Post-deploy smoke checks fail (`smoke-schema-readers`, `smoke-api-compat`, `smoke-envelope-lineage`, `smoke-passive-only`).
5. Dashboard compatibility/cache failure (`409 stale_index_mismatch`, `426 incompatible_api_version`, or secret marker leak) or idempotency conflict spike.
6. Architectural violation: unit/tenant record found in `hardware_catalog` or `software_catalog`, stripped source lineage, or unintended `compute_opt_in: true`.

### 7.2 Deterministic Backup/Restore & Rollback Decision Order

| Priority | Rule | Condition | Decision | Disposition | DB Mutation |
| --- | --- | --- | --- | --- | --- |
| `1` | `scope_guard` | `environment` is `production`, branch is `main`, or live workloads/creds referenced | `block_out_of_scope` | `not_supported` | None |
| `2` | `receipt_presence` | Required deployment/evidence receipt missing or empty | `block_missing_receipt` | `expected_fail_blocked` | None |
| `3` | `input_integrity` | Missing/malformed `last_compatible_digest` or `input_digests` mismatch | `block_invalid_input` | `expected_fail_blocked` | None |
| `4` | `unknown_compatibility` | `schema_compatibility` unrecognized or `"unknown"` | `block_unknown_compatibility` | `expected_fail_blocked` | None |
| `5` | `healthy_release` | `smoke_check_passed == true` and `health_check_passed == true` and `schema_compatibility != "incompatible_contract"` | `no_action_healthy` | `observed_pass` | None |
| `6` | `compatible_app_rollback` | Failure with `schema_compatibility` in `("compatible", "additive_expand")` | `app_rollback_only` | `observed_pass` | None (additive DB kept inert) |
| `7` | `explicit_roll_forward` | `incompatible_contract`, `roll_forward_available == true`, `roll_forward_verified == true`, and (not destructive or valid independent human approval) | `db_roll_forward` | `observed_pass` | Verified forward patch only |
| `8` | `human_approval_gate` | Destructive reversal required without independent human approval (`approver_role != operator_role`) | `block_awaiting_human_approval` | `expected_fail_blocked` | None |
| `9` | `backup_and_target_gate` | Restore branch with `backup_verified == false`, invalid/mismatched `backup_digest`, `recovery_point.verified == false`, or target not `uad_restore_test_*` | `block_unverified_or_non_isolated_restore` | `expected_fail_blocked` | None |
| `10` | `verified_restore_branch` | `incompatible_contract`, valid `last_compatible_digest`, verified backup & recovery point, isolated target `uad_restore_test_*`, and valid independent human approval | `app_rollback_and_db_restore` | `observed_pass` | Isolated target restore + reconcile |

---

## 8. Stop Conditions, Owners, and Escalation Checklist (`UAD-E17-WP22-T01-ST01`)

Every stop fails closed without mutating production or assuming approval:

| Stop ID | Trigger / Tabletop Scenario | Gate Phase | Expected Disposition | Owner | Escalation Path (No Assumed Approval) | Resume Requirement |
| --- | --- | --- | --- | --- | --- | --- |
| `STOP-MISSING-RECEIPT` | Deployment or evidence receipt missing, unreadable, or lacking required fields | `smoke_and_receipt` / `pre_promote` | `expected_fail_blocked` | `DEVOPS_ENGINEER` | Escalate to `RELEASE_MANAGER` (halt promotion; re-run synthetic capture) | Complete verified receipt matching runbook contract |
| `STOP-MIGRATION-INCOMPATIBILITY` | Reader window violation (`0003` while `reader 1` active), `CHECKSUM_DRIFT_DETECTED`, or `LOCK_TIMEOUT_EXCEEDED` | `schema_expand` / `schema_contract` | `expected_fail_blocked` | `DATABASE_ENGINEER` | Escalate to `RELEASE_MANAGER` and `SRE_ENGINEER`; do not bypass gate | Drain `N-1` readers or author forward-repair release `NNNN+1` + `DATABASE_ENGINEER` & `RELEASE_MANAGER` review |
| `STOP-FAILED-HEALTH-CHECK` | `/readyz` returns `503` (`pending_migrations`, `database_unavailable`, `ledger_checksum_mismatch`) or `RETRY_BUDGET_EXHAUSTED` | `api_rollout` / `readiness` | `expected_fail_blocked` | `DEVOPS_ENGINEER` | Escalate to `SRE_ENGINEER` -> `RELEASE_MANAGER` (keep `0` traffic on candidate; `/healthz` separate) | Root cause fixed in staging + fresh passing `/readyz` & smoke checks |
| `STOP-MISSING-HUMAN-APPROVAL` | Destructive reversal (`app_rollback_and_db_restore` or `0003` contract) lacks independent `approver_role != operator_role` | `rollback_decision` / `schema_contract` | `expected_fail_blocked` | `RELEASE_MANAGER` | Escalate to independent `PLATFORM_OPERATOR` / `SRE_ENGINEER` (zero self-approval) | Signed independent human approval bound to exact digest & recovery point |
| `STOP-UNVERIFIED-OR-NON-ISOLATED-RESTORE` | Corrupt/unverified `backup_digest`, unverified `recovery_point`, or non-scratch restore target (not `uad_restore_test_*`) | `backup_restore_gate` | `expected_fail_blocked` | `DATABASE_ENGINEER` | Escalate to `SRE_ENGINEER` & `RELEASE_MANAGER` | Valid encrypted backup checksum, verified `recovery_point`, isolated `uad_restore_test_*` target |
| `STOP-SCOPE-OR-PRIVACY-VIOLATION` | `production` target, `main` branch, production secret ref, catalog unit-key leak, stripped lineage, or `compute_opt_in: true` | `preflight` / `invariants` | `not_supported` / `expected_fail_blocked` | `SECURITY_ENGINEER` | Escalate to `PLATFORM_SECURITY_LEAD`, `PRIVACY_ENGINEER`, & `RELEASE_MANAGER` | Confine exercise to disposable synthetic env + verify three-collection & passive invariants |

---

## 9. Deployment and Rollback Receipt Fields Contract

Every walkthrough receipt (clean deployment or blocked rollback) must record all required fields below so an independent evaluator or second operator can verify it deterministically:

| Top-Level Section | Required Fields | Purpose / Validation Rule |
| --- | --- | --- |
| Identity & safety | `receipt_schema_version`, `receipt_id`, `work_item`, `parent_work_item`, `subtask_work_item`, `exercise_id`, `environment`, `branch_name`, `operator_role`, `owner`, `synthetic_only`, `contains_real_pii_or_serials`, `operational_approval_granted`, `implicit_approval_allowed`, `runbook_ref` | `environment` in `{"staging_disposable", "local_lab_synthetic"}`; `branch_name != "main"`; `synthetic_only == true`; `contains_real_pii_or_serials == false`; `operational_approval_granted == false`; `implicit_approval_allowed == false` |
| `source` | `name`, `commit_sha`, `branch` | `commit_sha` is 40-hex; `branch != "main"` |
| `candidates` | `api`, `dashboard`, `collector`, `postgres`, `schema_migration` | Non-floating versions and `sha256:<64-hex>` digests (`digest_status` explicit) |
| `input_digests` | Map of pinned repo paths to `sha256:<64-hex>` | Re-hashed from workspace files; any mismatch fails closed (`digest_mismatch`) |
| `prerequisites` | `overlay_validated`, `artifact_identity_verified`, `required_grants_verified`, `role_separation_verified`, `signoffs` | `signoffs` records `operator_role`, `approver_role`, `approved`, `destructive_action_authorized` |
| `compatibility_order` | Ordered list of `{stage, status, order_index}` | Must follow `schema_expand` -> `api_rollout` -> `dashboard_rollout` -> `collector_rollout` -> `smoke_and_receipt` (`schema_contract_optional` only after `active_readers == [2]`) |
| `readiness_and_drain` | `liveness_status`, `readiness_status`, `readiness_reason`, `candidate_traffic_before_ready`, `drain_mode`, `drain_deadline_ms`, `in_flight_committed`, `in_flight_aborted`, `idempotent_replay_verified` | `candidate_traffic_before_ready == 0` while unready; `liveness_status == 200` |
| `rollback_anchor` | `last_compatible_version`, `last_compatible_digest`, `backup` (`backup_id`, `backup_digest`, `verified`, `disposable`, `encryption_verified`), `recovery_point` (`recovery_point_id`, `lsn`, `captured_at`, `verified`), `isolated_restore_target` | `sha256:<64-hex>` formats; `disposable == true`; `isolated_restore_target` matches `^uad_restore_test_[a-z0-9_]+$` |
| `rollback_decision` | `triggered`, `trigger_reason`, `decision`, `stop_id`, `stop_owner`, `escalation_path`, `state_mutated` | Matches Section 7.2 & Section 8; blocked outcomes keep `state_mutated == false` |
| `architectural_invariants` | `three_collections_separated`, `unit_records_in_user_data_only`, `source_payload_lineage_preserved`, `unverified_fields_explicit`, `passive_discovery_only`, `compute_opt_in_default` | All true except `compute_opt_in_default == false` |
| `checks` | List of `{id, kind, expected_disposition, actual_disposition, expected_outcome, observed_outcome, state_mutated}` | Mutually exclusive dispositions: `observed_pass`, `expected_fail_blocked`, `not_run`, `not_supported` |
| `non_covered_cases` | List of `{id, disposition, reason}` | Every `not_run` and `not_supported` item must appear explicitly |
| `overall_outcome` | `clean_deployment_verified_no_operational_approval` or `blocked_rollback_verified_fail_closed` | Matches evaluated checks and decision |

---

## 10. Clean Deployment, Blocked Rollback, and Tabletop Verification

Golden synthetic receipts and scenario cases live in `tests/fixtures/release/e17-wp22/`:

- **Clean deployment receipt:** [`tests/fixtures/release/e17-wp22/clean-deployment-receipt.json`](../../tests/fixtures/release/e17-wp22/clean-deployment-receipt.json) — walks through full staged rollout (`schema_expand` -> `api_rollout` -> `dashboard_rollout` -> `collector_rollout` -> `smoke_and_receipt`), `no_action_healthy`, `0` unready traffic, clean drain, and preserved three-collection/passive invariants.
- **Blocked rollback receipt:** [`tests/fixtures/release/e17-wp22/blocked-rollback-receipt.json`](../../tests/fixtures/release/e17-wp22/blocked-rollback-receipt.json) — exercises failed smoke check requiring destructive reversal where missing independent human approval triggers `STOP-MISSING-HUMAN-APPROVAL` (`block_awaiting_human_approval`, `expected_fail_blocked`, `state_mutated: false`).
- **Scenario & tabletop matrix:** [`tests/fixtures/release/e17-wp22/walkthrough-cases.json`](../../tests/fixtures/release/e17-wp22/walkthrough-cases.json) — exercises positive controls, negative controls, `not_run`/`not_supported` exclusions, and the three ST01 tabletops (missing receipt -> `STOP-MISSING-RECEIPT`, migration incompatibility -> `STOP-MIGRATION-INCOMPATIBILITY`, failed health check -> `STOP-FAILED-HEALTH-CHECK`).

Run all checks 100% offline with Python 3.12+ stdlib and pytest:

```sh
python3 -B ops/deployment/e17_wp22_write_operator_deployment_rollba.py --verify-receipt tests/fixtures/release/e17-wp22/clean-deployment-receipt.json --json
python3 -B ops/deployment/e17_wp22_write_operator_deployment_rollba.py --verify-receipt tests/fixtures/release/e17-wp22/blocked-rollback-receipt.json --json
python3 -B ops/deployment/e17_wp22_write_operator_deployment_rollba.py --verify-all --json
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e17_wp22_write_operator_deployment_rollba.py
```
