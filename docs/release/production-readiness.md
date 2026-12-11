# Production Readiness Decision Record and Approval Matrix

- **Issue:** [UAD-E20-WP06-T01 (#1473)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1473) · subtasks [#1495](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1495) (`ST01`), [#1496](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1496) (`ST02`)
- **Parent:** [UAD-E20-WP06 (#1456)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1456)
- **Dependencies:** [UAD-E20-WP05-T01 (#1472)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1472) ([beta.md](beta.md)) · [UAD-E14-WP16-T01 (#1083)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1083) ([e14-16-restore-procedure.md](../architecture/contracts/e14-16-restore-procedure.md)) · [UAD-E16-WP21-T01 (#1223)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1223) ([security-tests.md](../security/security-tests.md))
- **Role / Owner:** `RELEASE_MANAGER`
- **Receipt fixture:** [tests/fixtures/release/e20-wp06/receipt.json](../../tests/fixtures/release/e20-wp06/receipt.json)
- **Evaluator & contract tests:** [tests/contracts/e20_wp06_and_verify_release_decision_and_approval_matrix.py](../../tests/contracts/e20_wp06_and_verify_release_decision_and_approval_matrix.py) · [tests/contracts/test_e20_wp06_and_verify_release_decision_and_approval_matrix.py](../../tests/contracts/test_e20_wp06_and_verify_release_decision_and_approval_matrix.py)
- **ST01 contract tests (`#1495`):** [tests/contracts/test_e20_wp06_st01_release_decision_and_approval_matrix.py](../../tests/contracts/test_e20_wp06_st01_release_decision_and_approval_matrix.py)

> [!IMPORTANT]
> This production readiness decision record and approval matrix uses **disposable synthetic evidence only** (`synthetic_only: true`, `contains_real_pii_or_serials: false`, `production_records_allowed: false`).
> Passing these synthetic controls **never grants operational approval** (`operational_approval_granted: false`, `implicit_deploy_allowed: false`, `compute_opt_in: false`, `may_execute_compute: false`, `live_workload_execution_allowed: false`).
> Production promotion remains **blocked fail-closed** until distinct human operational, privacy, provenance, review, and release-owner `6A` sign-offs are recorded against the exact artifact and image digests.

## 1. Architectural Boundaries and Production Gate Scope

1. **PostgreSQL three-collection separation:** Per [three-collections.md](../architecture/three-collections.md), unit-specific device records, consent grants, deletion tombstones, and raw observation lineage remain strictly inside `user_data`. `hardware_catalog` and `software_catalog` never admit unit identifiers or raw payloads (`unit_identifiers_in_catalogs: false`, `unit_identifiers_kept_in_user_data: true`).
2. **Preserved source lineage and explicit unverified fields:** Every verification row preserves `raw_lineage` (`collection: "user_data"`, `raw_ref_scheme: "raw-store://"`, `source_evidence_preserved: true`) and reports unverified capabilities or deferred live targets explicitly in `unknown_fields` rather than coercing them to `false`, `0`, or `observed_pass`.
3. **Separate opt-in before compute:** Passive discovery never enables compute participation (`separate_opt_in_required_before_compute: true`, `compute_opt_in: false`, `workload_action_calls: 0`, `network_action_calls: 0`, `egress_attempts: 0`).
4. **Independent human `6A` sign-offs bound to exact artifact & image digests:** Per [0003-open-decisions.md](../adrs/0003-open-decisions.md) (`6A`) and [strategy.md](../quality/strategy.md), advisory AI/automated checks never approve a release; self-approval is disallowed (`approver_id != author_id`).

## 2. Evidence Format & Mutually Exclusive Disposition States

Every row in [receipt.json](../../tests/fixtures/release/e20-wp06/receipt.json) records both `expected_disposition` and `actual_disposition` across four mutually exclusive states; `observed_pass` is never inferred from `not_run` or `not_supported`:

| Disposition | Meaning | Production Gate Effect |
| --- | --- | --- |
| `observed_pass` | Executed offline against fresh disposable synthetic fixtures using exact pinned artifact, image, and input digests | Required for executed positive readiness controls |
| `expected_fail_blocked` | Negative control or rollback/incident rehearsal executed and verified to fail closed | Required for every negative control; a failed negative control blocks the receipt |
| `not_run` | Deferred out of offline synthetic scope (e.g., human `6A` operational sign-offs, live PostgreSQL 16+ HA cluster restore, native F3 hosts, compiled binary SBOM) | Never counted as pass; documented in `non_covered_cases`; blocks production promotion |
| `not_supported` | Out-of-scope execution mode or target (e.g., live production cluster, BYOD unmanaged devices, unconsented compute execution) | Reported separately from `unknown_fields`; documented in `non_covered_cases` |

### Reporting `unknown` vs `unsupported` Separately

- **`unknown` (`unknown_fields`):** Deferred runtime or approval targets inside the overall release lifecycle (`runtime.native_f3_org_managed_hosts`, `runtime.compiled_binary_sbom_pending_runtime_lock`, `runtime.live_postgres_ha_cluster_restore`, `approval.human_6a_signoff_bundle`, `runtime.live_postgres_16_restore_drill`). They remain explicit in `unknown_fields` and are never coerced to `observed_pass`.
- **`unsupported` (`not_supported` / `unsupported_fields`):** Out-of-scope targets and prohibited actions (`environment.live_production_cluster`, `enrollment.byod_unmanaged_device`, `compute.unconsented_workload_execution`). They carry `actual_disposition: "not_supported"` and `status: "unsupported"`, disjoint from `unknown_fields`.

## 3. Decision Record Binding Artifact, Image Digests, Schema Version, Restoration, Limitations, Owners, and Stop

- **Decision ID (`decision_id`):** `e20-wp06-decision-record-001`
- **Candidate version (`version`):** `1.0.0-rc.0+synthetic` · **Envelope schema / contract version:** `2.0.0` / `1.0.0`
- **Three-schema versions:** `user_data: 1.2.0` · `hardware_catalog: 1.1.0` · `software_catalog: 1.1.0`
- **Source commit SHA:** `485cdbe724888513ee102e4f570da1cd1436775e`
- **Reviewed immutable artifact:** `uad-production-candidate-synthetic-1.0.0` (`immutable: true`, `reviewed: true`, `reviewed_by: TECHNICAL_REVIEWER`)
- **Artifact SHA-256 (`artifact_digest`):** `sha256:bc853c71bbf31d189765e081dd6fed36ba6b008cf766b0830433bc9c83cb6eaa`
- **OCI-style image digests (`image_digests`):**
  - `api` (`uad-api`): `sha256:28c7c9cfc6819a2cdcfe33235670b7fa3dfd88a9a872aefabf1d12f143d2c2c1`
  - `dashboard` (`uad-dashboard`): `sha256:f98853f4425409cb832cde5a8691a17b38eaf886324edbf235fb29b19a7ec994`
- **Component payload digests (`scripts/build-release/build_release.py`):**
  - `api`: `sha256:3d474fa45c7578771a1393ee93778e3e7d2b5c259e30f9a86a5a34cdef27019f`
  - `dashboard`: `sha256:4f635030dd5acc93459a99f1c81bf0d1f86d549696ab12f7b11b0570f5c50a8e`
  - `collector`: `sha256:a27a479cf37c52bac9327fc37968c17f0ec46cf8126e6178ae8c5b62229f93a8`
- **SBOM & provenance refs:** `synthetic://production-readiness/1.0.0-rc.0/spdx-bom.json` · `synthetic://production-readiness/1.0.0-rc.0/slsa-provenance.json`
- **Redaction policy:** Sensitive fields (`authorization_header`, `device_local_secret`, `hardware_serial`, `board_serial`, `hostname`, `primary_ip`, `primary_mac`, `raw_payload`, `user_email`, `enroll_secret`) are scrubbed to `[REDACTED-SYNTHETIC]` prior to evidence emission.

### Validated Disposable Restoration (`validated_restoration`)

- **Drill ID:** `e20-wp06-disposable-restore-001` (via [restore_procedure.py](../../database/restore/procedure/restore_procedure.py) & [plan.json](../../tests/fixtures/uad/e14/restore/procedure/plan.json))
- **Backup digest:** `sha256:9f66a9ad18c66f8416c8e8a987c18928f87cd78e4ca91ff54f384b6d92a5486e`
- **Recovery point:** `rp-disposable-synthetic-001` (LSN `0/16B4A80`)
- **Targets vs measured:** `rto_seconds: 0.0` (`<= 120s` synthetic target) · `rpo_seconds: 21600.0` (`<= 86400s` synthetic target)
- **Verification:** `promotable_in_disposable_env: true`, `tombstones_reconciled: true` (`devices-0`, `devices-2` deleted), `legal_holds_preserved: true` (`devices-1` held), `live_prod_restore_verified: false` (`not_run`)

### Pinned Input Digests (`input_digests`)

| Pinned Input Path | SHA-256 Digest |
| --- | --- |
| [docs/architecture/three-collections.md](../architecture/three-collections.md) | `sha256:384c479961941709c692fffdb858b4394788a87c440ce097c9b04bdd3eebabd6` |
| [docs/adrs/0003-open-decisions.md](../adrs/0003-open-decisions.md) | `sha256:376c551655a33ed771b5c23a52d1141b9b4539abe6ba465ed94795d16d953bbb` |
| [docs/quality/strategy.md](../quality/strategy.md) | `sha256:f4c434c540277cff89c563a13b9742772bade2d5316f93cc34dc493ac78aa9d6` |
| [docs/privacy/data-lifecycle.md](../privacy/data-lifecycle.md) | `sha256:4a0eda1091432017221237c6d360b4eaee7ef06a032c70c6d7ee311938597c4c` |
| [docs/security/consent.md](../security/consent.md) | `sha256:3a836567028534e832c664696685b2a9c76f2825a0a90fea29f654275b1d0e58` |
| [docs/security/security-tests.md](../security/security-tests.md) | `sha256:247236f0545cff5a5e8f0ac72209b64714b35cf86b32dfa69f704571f30bf212` |
| [docs/architecture/contracts/e14-16-restore-procedure.md](../architecture/contracts/e14-16-restore-procedure.md) | `sha256:7949c2966b73289673c57d623f095c29c284c5bb4747087869b9efaf135ae69e` |
| [docs/release/beta.md](beta.md) | `sha256:63b5dc3bf190fe39f92fa684a6b3027ae2fb00dd14972064b7b06874a3545bd8` |
| [docs/release/rollback.md](rollback.md) | `sha256:96d9b522b7dfae8cffc63fa069196fd85255fa601c4aacc534315c8d3f3963d7` |
| [docs/release/incident-management.md](incident-management.md) | `sha256:ef694317567f107d231cad280346a77c22dc194523a994769c23dc3ff0c1eb57` |
| [docs/release/automation.md](automation.md) | `sha256:f8579f885a54b2cefcd28da17b824430857c0c742286926cb39e17736ac0082f` |
| [docs/release/versioning.md](versioning.md) | `sha256:e055cc72eb77dd0062df14601bc2345309ea6efd8fa91655931f369befc81da9` |
| [tests/fixtures/release/e20-wp05/receipt.json](../../tests/fixtures/release/e20-wp05/receipt.json) | `sha256:d0f5f721b96fa804053aa1ab6bbf170c5773e200ee9f8d64f50a115fd4d57676` |
| [tests/fixtures/security/security-tests.json](../../tests/fixtures/security/security-tests.json) | `sha256:cf6ad160b825a4b0ec5a9606feeadb9f05ff8759c5450fe66826d9303788eaa6` |
| [tests/fixtures/uad/e14/restore/procedure/plan.json](../../tests/fixtures/uad/e14/restore/procedure/plan.json) | `sha256:4b16830535b51e300acfe6e9ccebeea07e126a7bd62c74c10e389e6d3d296a68` |
| [tests/fixtures/observations/dual-source.json](../../tests/fixtures/observations/dual-source.json) | `sha256:2c652692c4446eb7a79cf6760e07f4d3ab87e14adff575a43e92143ea48d4cf6` |
| [schemas/observations/v1.json](../../schemas/observations/v1.json) | `sha256:c7147eea501400f31445486aa0264b14b460fb93c7e19858c33b109c35a9c417` |
| [scripts/build-release/build_release.py](../../scripts/build-release/build_release.py) | `sha256:849005da2814f45c14f33aca77fecaf5341025a767f09f457ec62ac5633447e5` |
| [database/restore/procedure/restore_procedure.py](../../database/restore/procedure/restore_procedure.py) | `sha256:302e374b635ba2ab07ca768414b9c5424dac50cb4bc7a78f36604f97b69adc99` |
| [deploy/images/image-manifest.json](../../deploy/images/image-manifest.json) | `sha256:7e7dc0834aa305482e72c0e9f632785dd76e8ea019e5d5df676d520473d753f7` |
| [project/platform-matrix.yaml](../../project/platform-matrix.yaml) | `sha256:d5e86199e2d2234652c7e535f062c565ee944ead73a9c2b45bfb4e5e4061e4f8` |

### Accountable Owners (`accountable_owners`)

| Domain | Accountable Role |
| --- | --- |
| `release` | `RELEASE_MANAGER` |
| `operational` | `SRE_ENGINEER` |
| `privacy` | `PRIVACY_ENGINEER` |
| `provenance` | `SECURITY_ENGINEER` |
| `licensing` | `LICENSE_COMPLIANCE_ENGINEER` |
| `review` | `TECHNICAL_REVIEWER` |
| `database` | `DATABASE_ENGINEER` |
| `qa` | `QA_ENGINEER` |
| `incident` | `DEVOPS_ENGINEER` |

### Known Limitations (`known_limitations`)

| Limitation ID | Disposition | Owner | Impact & Mitigation |
| --- | --- | --- | --- |
| `LIM-PROD-01-OFFLINE-SYNTHETIC-ONLY` | `not_run` | `RELEASE_MANAGER` | All checks ran on disposable offline synthetic fixtures (`F0`/`F1`/`F2`); human `6A` sign-offs are not yet granted. Block production promotion until distinct human operational, privacy, provenance, review, and release_owner sign-offs are recorded. |
| `LIM-PROD-02-LIVE-POSTGRES-CLUSTER-RESTORE` | `not_run` | `DATABASE_ENGINEER` | Restore drill validated on disposable SQLite backup target; live PostgreSQL 16+ HA cluster restore and RLS drill remain pending. Execute live PostgreSQL 16+ restore, partition, and RLS verification in isolated staging before any production promotion. |
| `LIM-PROD-03-NATIVE-F3-AND-BINARY-SBOM` | `not_run` | `PLATFORM_COMPATIBILITY_ENGINEER` | Native F3 organization-managed host probes and compiled runtime binary SBOM are deferred pending ADR-0003 runtime lock. Keep `native_f3_verified=false` and block production promotion until F3 lab and signed runtime binary SBOM complete. |
| `LIM-PROD-04-BYOD-AND-EXPANDABLE-COLLECTORS` | `not_supported` | `PRIVACY_ENGINEER` | BYOD devices, `apple-mdm`, `android`, `network-import`, and unconsented compute participation are outside supported release scope. Enforce fail-closed admission refusal and require separate opt-in and independent collector/privacy review. |

### Documented Stop (`stop-e20-wp06-prod-readiness-001`)

```mermaid
flowchart TD
    G["Production Readiness Gate"] --> M{"Any missing, stale (>30d),<br/>or mismatched digest?"}
    M -- "yes" --> S["STOP: Halt promotion & freeze ingest/export"]
    M -- "no" --> R{"Restore drill failed,<br/>missing migration, or hold lost?"}
    R -- "yes" --> S
    R -- "no" --> P{"Three-collection leak,<br/>unredacted PII, or compute_opt_in=true?"}
    P -- "yes" --> S
    P -- "no" --> A{"All 5 independent human 6A sign-offs<br/>bound to exact digests?"}
    A -- "no" --> B["BLOCK: verified_no_operational_approval (operational_approval_granted=false)"]
    A -- "yes" --> OK["Human-authorized promotion gate (out of offline synthetic scope)"]
    S --> RB["Revert to N-1 beta digest & escalate to RELEASE_MANAGER + SRE_ENGINEER"]
```

- **Rollback target:** `0.2.0-beta.0+synthetic` (`sha256:df15729a12095b201466db2ae6f8c70f535c79111f8ee0cef6904c2c931ecfd6`)
- **Incident commander & escalation owners:** `RELEASE_MANAGER` (incident commander) · `SRE_ENGINEER` (escalation owner) · `rehearsed_offline: true`
- **Trigger conditions:** Missing, stale (`>30d`), or mismatched artifact, image, or input SHA-256 digest; missing or self-approved operational, privacy, provenance, review, or release_owner sign-off; restore drill failure, unverified backup checksum, missing migration, or unreconciled tombstone/legal hold; three-collection leak (`user_data` vs catalogs), cross-tenant write, or unredacted PII/serial; unconsented compute participation (`compute_opt_in != false`) or failed negative control.
- **Immediate actions:** Halt promotion immediately and keep `operational_approval_granted=false`; freeze collector ingest and export paths while keeping `compute_opt_in=false`; revert candidate deployment to pinned compatible N-1 artifact digest; preserve raw `user_data` evidence lineage and escalate to incident commander and SRE/privacy owners.

## 4. Release Approval Matrix (`approval_matrix`)

All five sign-off pillars bind the exact candidate artifact digest (`sha256:bc853c71bbf31d189765e081dd6fed36ba6b008cf766b0830433bc9c83cb6eaa`), image digests (`api`, `dashboard`), and schema version (`2.0.0`). Advisory AI/automated checks never satisfy human sign-off (`advisory_ai_sufficient: false`), and self-approval is forbidden (`separate_approver_required: true`).

| Pillar | Gate ID | Accountable Owner | Offline Rehearsal | Human Sign-Off | Required Evidence |
| --- | --- | --- | --- | --- | --- |
| `operational` | `6A-OPS-SRE` | `SRE_ENGINEER` | `observed_pass` | `not_run` | Validated disposable restore drill, RTO/RPO targets, rollback & incident ownership rehearsal |
| `privacy` | `6A-PRIVACY` | `PRIVACY_ENGINEER` | `observed_pass` | `not_run` | Three-collection `user_data` isolation, `[REDACTED-SYNTHETIC]` scrubbing, retention & separate compute opt-in |
| `provenance` | `6A-PROVENANCE-SEC` | `SECURITY_ENGINEER` | `observed_pass` | `not_run` | Exact artifact & image SHA-256 digests, SBOM/SLSA refs, pinned inputs, and E16-WP21 security fixture controls |
| `review` | `6A-ARCH-REVIEW` | `TECHNICAL_REVIEWER` | `observed_pass` | `not_run` | Independent architecture & schema boundary review plus QA negative-control audit |
| `release_owner` | `6A-RELEASE-OWNER` | `RELEASE_MANAGER` | `observed_pass` | `not_run` | Accountable release owner verification of decision record, known limitations, and documented stop |

## 5. Production Readiness Verification Matrix

| Case ID | Surface | Expected -> Actual Disposition | Status / Reason | Owner |
| --- | --- | --- | --- | --- |
| `PRD-01-CANDIDATE-ARTIFACT-AND-IMAGE-DIGESTS` | `artifact_and_image_provenance` | `observed_pass` -> `observed_pass` | `ok` / `reproducible_candidate_artifact_and_image_digests_verified` | `SECURITY_ENGINEER` |
| `PRD-02-UPSTREAM-BETA-AND-SECURITY-GATES` | `upstream_dependency_gates` | `observed_pass` -> `observed_pass` | `ok` / `e20_wp05_beta_and_e16_wp21_security_controls_verified_offline` | `RELEASE_MANAGER` |
| `PRD-03-DISPOSABLE-BACKUP-RESTORE-RECONCILIATION` | `disposable_restore_rehearsal` | `observed_pass` -> `observed_pass` | `ok` / `e14_wp16_disposable_restore_rto_rpo_tombstone_and_hold_verified` | `DATABASE_ENGINEER` |
| `PRD-04-THREE-COLLECTIONS-AND-EXPLICIT-UNKNOWNS` | `collections_lineage_and_unknowns` | `observed_pass` -> `observed_pass` | `partial` / `three_schema_confinement_redaction_and_explicit_unknowns_verified` (unknown: `runtime.native_f3_org_managed_hosts`, `runtime.compiled_binary_sbom_pending_runtime_lock`, `runtime.live_postgres_ha_cluster_restore`) | `PRIVACY_ENGINEER` |
| `PRD-05-SYNTHETIC-APPROVAL-MATRIX-REHEARSAL` | `approval_matrix_digest_binding` | `observed_pass` -> `observed_pass` | `ok` / `all_signoff_pillars_bound_to_exact_artifact_and_image_digests` | `TECHNICAL_REVIEWER` |
| `PRD-06-NEG-MISSING-EVIDENCE-BLOCKS-PROMOTION` | `missing_evidence_promotion_gate` | `expected_fail_blocked` -> `expected_fail_blocked` | `refused` / `missing_restoration_schema_or_input_evidence_blocks_promotion` | `QA_ENGINEER` |
| `PRD-07-NEG-MISSING-SIGNOFF-OR-SELF-APPROVAL-BLOCKED` | `approval_separation_and_ai_gate` | `expected_fail_blocked` -> `expected_fail_blocked` | `refused` / `missing_human_signoff_self_approval_or_ai_only_signoff_blocked` | `SRE_ENGINEER` |
| `PRD-08-NEG-ROLLBACK-AND-INCIDENT-OWNERSHIP-REHEARSAL` | `rollback_and_incident_ownership` | `expected_fail_blocked` -> `expected_fail_blocked` | `refused` / `smoke_failure_rolled_back_to_beta_digest_with_verified_incident_owners` | `DEVOPS_ENGINEER` |
| `PRD-09-NEG-CORRUPT-RESTORE-AND-MISSING-MIGRATION-BLOCKED` | `restore_negative_controls` | `expected_fail_blocked` -> `expected_fail_blocked` | `refused` / `corrupt_backup_checksum_and_missing_post_load_migration_blocked` | `DATABASE_ENGINEER` |
| `PRD-10-NEG-CATALOG-LEAK-AND-COMPUTE-OPT-IN-BLOCKED` | `three_collections_and_opt_in_gate` | `expected_fail_blocked` -> `expected_fail_blocked` | `refused` / `catalog_unit_leak_unredacted_comms_or_compute_opt_in_blocked` | `PRIVACY_ENGINEER` |
| `PRD-11-UNSUPPORTED-LIVE-PROD-BYOD-AND-COMPUTE` | `out_of_scope_execution_and_byod` | `not_supported` -> `not_supported` | `unsupported` / `live_production_records_byod_and_unconsented_compute_unsupported` (`environment.live_production_cluster`, `enrollment.byod_unmanaged_device`, `compute.unconsented_workload_execution`) | `PLATFORM_COMPATIBILITY_ENGINEER` |
| `PRD-12-HUMAN-6A-SIGNOFF-AND-LIVE-POSTGRES-DEFERRED` | `human_6a_and_live_prod_cluster` | `not_run` -> `not_run` | `not_run` / `human_6a_operational_approval_and_live_postgres_deferred` (`approval.human_6a_signoff_bundle`, `runtime.live_postgres_16_restore_drill`) | `RELEASE_MANAGER` |

## 6. Runbook Decision and Explicit Non-Covered Cases (`non_covered_cases`)

- **Runbook decision (`overall_decision`):** `synthetic_production_readiness_verified_no_operational_approval`
- **Operational approval:** `false` (`operational_approval_granted: false`, `implicit_deploy_allowed: false`)

| Case ID | Disposition | Owner | Reason & Next Action |
| --- | --- | --- | --- |
| `NCC-PROD-01-HUMAN-6A-OPERATIONAL-APPROVAL` | `not_run` | `RELEASE_MANAGER` | Offline synthetic controls verify readiness mechanics only and never grant human operational approval (`operational_approval_granted=false`). Collect distinct human operational, privacy, provenance, review, and release_owner `6A` sign-offs bound to exact artifact and image digests. |
| `NCC-PROD-02-LIVE-POSTGRES-16-CLUSTER-RESTORE` | `not_run` | `DATABASE_ENGINEER` | Restore validation executed on disposable SQLite staging backup; live PostgreSQL 16+ HA cluster backup, RLS, and failover restore remain deferred. Run live PostgreSQL 16+ restore, event-trigger post-load migration, RLS tenant isolation, and tombstone reconciliation in isolated staging. |
| `NCC-PROD-03-NATIVE-F3-HOSTS-AND-BINARY-SBOM` | `not_run` | `PLATFORM_COMPATIBILITY_ENGINEER` | Native F3 isolated lab verification and compiled endpoint binary SBOM generation remain deferred pending ADR-0003 runtime lock. Execute F3 org-managed lab probes across promoted platforms and generate signed runtime binary SBOM. |
| `NCC-PROD-04-LIVE-PRODUCTION-RECORDS-AND-BYOD` | `not_supported` | `PRIVACY_ENGINEER` | Live user/device telemetry, production credentials, and BYOD unmanaged endpoints are prohibited in synthetic readiness checks. Enforce fail-closed cohort admission and require dedicated privacy/MDM review before any BYOD expansion. |
| `NCC-PROD-05-UNCONSENTED-COMPUTE-EXECUTION` | `not_supported` | `SECURITY_ENGINEER` | Passive discovery never authorizes compute workload execution; `compute_opt_in` remains `false` across all candidate artifacts. Require a separate explicit `compute_participation` opt-in grant in `user_data` before any workload dispatch. |
