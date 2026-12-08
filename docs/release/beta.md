# Beta Cohort Enrollment, Support Window, and Failure Exit Checklist

- **Issue:** [UAD-E20-WP05-T01 (#1472)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1472) · subtasks [#1493](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1493) (`ST01`), [#1494](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1494) (`ST02`)
- **Parent:** [UAD-E20-WP05 (#1455)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1455)
- **Dependencies:** [UAD-E20-WP04-T01 (#1471)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1471) ([alpha.md](alpha.md)) · [UAD-E20-WP03-T01 (#1470)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1470) ([phase-three.md](phase-three.md))
- **Role / Owner:** `RELEASE_MANAGER`
- **Receipt fixture:** [tests/fixtures/release/e20-wp05/receipt.json](../../tests/fixtures/release/e20-wp05/receipt.json)
- **Evaluator & contract tests:** [tests/contracts/e20_wp05_and_verify_beta_cohort_and_failure_exit_checklis.py](../../tests/contracts/e20_wp05_and_verify_beta_cohort_and_failure_exit_checklis.py) · [tests/contracts/test_e20_wp05_and_verify_beta_cohort_and_failure_exit_checklis.py](../../tests/contracts/test_e20_wp05_and_verify_beta_cohort_and_failure_exit_checklis.py)

> [!IMPORTANT]
> This restricted beta cohort and failure exit checklist uses **disposable synthetic evidence only** (`synthetic_only: true`, `contains_real_pii_or_serials: false`, `production_records_allowed: false`) for **opt-in, organization-managed test tenants only** (`opt_in_testers_only: true`, `organization_managed_only: true`, `byod_allowed: false` per [ADR-0003](../adrs/0003-open-decisions.md) `2A`).
> Passing these synthetic controls **never grants operational approval** (`operational_approval_granted: false`, `implicit_deploy_allowed: false`, `compute_opt_in: false`, `may_execute_compute: false`, `live_workload_execution_allowed: false`).

## 1. Scope, Cohort Boundaries, and Architectural Constraints

1. **Restricted beta cohort (`2A`) after unified acceptance (`M3`) and restricted alpha:** Cohort participation is restricted to opt-in, organization-managed synthetic fixture tenants (`tenant-beta-synthetic-01`, `tenant-beta-synthetic-02`). BYOD, unmanaged endpoints, live user/device telemetry, production credentials, and workload starts are prohibited (`workload_action_calls: 0`, `network_action_calls: 0`, `egress_attempts: 0`).
2. **PostgreSQL three-collection separation:** Per [three-collections.md](../architecture/three-collections.md), unit-specific device records, cohort enrollments, consent grants, deletion tombstones, and raw observation lineage remain strictly inside `user_data`. `hardware_catalog` and `software_catalog` never admit unit identifiers or raw payloads (`unit_identifiers_in_catalogs: false`, `unit_identifiers_kept_in_user_data: true`).
3. **Preserved source lineage and explicit unverified fields:** Every check preserves `raw_lineage` (`collection: "user_data"`, `raw_ref_scheme: "raw-store://"`, `source_evidence_preserved: true`) and reports unverified capabilities or restricted OS probes explicitly in `unknown_fields` rather than coercing them to `false`, `0`, or `observed_pass`.
4. **Separate opt-in before compute:** Passive discovery never enables compute participation (`separate_opt_in_required_before_compute: true`, `compute_opt_in: false` across all platforms, collectors, and cohort tenants).

## 2. Evidence Format & Mutually Exclusive Disposition States

Every row in [receipt.json](../../tests/fixtures/release/e20-wp05/receipt.json) records both `expected_disposition` and `actual_disposition` drawn from four mutually exclusive states; `observed_pass` is never inferred from `not_run` or `not_supported`:

| Disposition | Meaning | Restricted Beta Gate Effect |
| --- | --- | --- |
| `observed_pass` | Executed offline against fresh synthetic cohort fixtures using exact pinned artifact & input digests | Required for executed positive checklist rows |
| `expected_fail_blocked` | Negative control or failure exit simulation executed and verified to fail closed | Required for every negative control and exit gate; a failed negative control blocks the receipt |
| `not_run` | Deferred out of offline synthetic beta scope (e.g., native F3 org-managed hosts, live PostgreSQL RLS/restore, human `6A` approval) | Never counted as pass; documented in `non_covered_cases`; blocks operational approval |
| `not_supported` | Platform, expandable collector, BYOD mode, or live execution outside restricted beta scope | Reported separately from `unknown_fields`; documented in `non_covered_cases` |

### Reporting `unknown` vs `unsupported` Separately

- **`unknown` (`unknown_fields`):** In-scope platform probes deferred or restricted offline (`linux-x86_64.native_f3_hardware_attestation`, `macos-apple-silicon.tcc_full_disk_scope`, `windows-x86_64.wmi_restricted_namespace`), unverified client version tokens (`client_version.0.0.9-unsupported`), and deferred runtime targets (`runtime.native_f3_org_managed_hosts`, `runtime.live_postgres_partition_rls`). They stay explicit in `unknown_fields` and are never coerced to `observed_pass`.
- **`unsupported` (`not_supported` / `unsupported_fields`):** Expandable unpromoted collectors (`collector.apple-mdm`, `collector.android`), BYOD devices (`enrollment.byod_unmanaged_device`), and live compute (`compute.workload_execution`). They carry `actual_disposition: "not_supported"` and `status: "unsupported"`, disjoint from `unknown_fields`.

## 3. Version, Immutable Beta Artifact, Support Window, and Pinned Input Digests

- **Candidate version (`version`):** `0.2.0-beta.0+synthetic` · **Schema / Contract version:** `2.0.0` / `1.0.0`
- **Source commit SHA:** `7e0828a971b6b5a82651796fe16d9cf696277cb2`
- **Reviewed immutable artifact:** `uad-restricted-beta-synthetic-0.2.0` (`immutable: true`, `reviewed: true`, `reviewed_by: TECHNICAL_REVIEWER`, `size_bytes: 20480`)
- **Artifact SHA-256 (`artifact_digest`):** `sha256:df15729a12095b201466db2ae6f8c70f535c79111f8ee0cef6904c2c931ecfd6`
- **Component payload digests (`scripts/build-release/build_release.py`):**
  - `api`: `sha256:c941e8a94af176a7544e517458a81ce3d664bb936311bec48c85615eb4ee2267`
  - `dashboard`: `sha256:de4de2965d8717e2dbeb9e518907e9c1c82ba95b1e60f3ee7fde994840350f24`
  - `collector`: `sha256:39aadbbe57db3c115e04641afb5803ba7deaad28895b5e358df35fc93b2c3b07`
- **SBOM & provenance refs:** `synthetic://beta/0.2.0-beta.0/spdx-bom.json` · `synthetic://beta/0.2.0-beta.0/slsa-provenance.json`
- **Support window (`beta-cohort-window-001`):** Opened `2026-12-06T00:00:00Z`, 14-day review cadence (`review_cadence_days: 14`), `max_evidence_age_days: 30`, `max_collector_staleness_days: 14`, supported client versions `0.2.0-beta.0+synthetic` and `0.2.0-beta.1+synthetic`, sunset version `0.1.0-alpha.0+synthetic`, and `no_speculative_ga_dates: true`.
- **Redaction policy:** Sensitive fields (`authorization_header`, `device_local_secret`, `hardware_serial`, `board_serial`, `hostname`, `primary_ip`, `primary_mac`, `raw_payload`, `user_email`, `enroll_secret`) are scrubbed to `[REDACTED-SYNTHETIC]` before emitting evidence.

| Pinned Input Path | SHA-256 Digest |
| --- | --- |
| [docs/architecture/three-collections.md](../architecture/three-collections.md) | `sha256:384c479961941709c692fffdb858b4394788a87c440ce097c9b04bdd3eebabd6` |
| [docs/adrs/0003-open-decisions.md](../adrs/0003-open-decisions.md) | `sha256:376c551655a33ed771b5c23a52d1141b9b4539abe6ba465ed94795d16d953bbb` |
| [docs/quality/strategy.md](../quality/strategy.md) | `sha256:f4c434c540277cff89c563a13b9742772bade2d5316f93cc34dc493ac78aa9d6` |
| [docs/privacy/data-lifecycle.md](../privacy/data-lifecycle.md) | `sha256:4a0eda1091432017221237c6d360b4eaee7ef06a032c70c6d7ee311938597c4c` |
| [docs/security/consent.md](../security/consent.md) | `sha256:3a836567028534e832c664696685b2a9c76f2825a0a90fea29f654275b1d0e58` |
| [docs/release/alpha.md](alpha.md) | `sha256:d2dfa2f2321659d13eb82398e747ad1bf21b5828e73a9f54a8f03c29e6789668` |
| [docs/release/phase-three.md](phase-three.md) | `sha256:22e3b1a0c54fd495cdb970eb9e560aaf5ef33c2bde29fa02459c4102d3aa4ed3` |
| [docs/release/upgrade.md](upgrade.md) | `sha256:5158ab1801057936c79e855c8739ea40ecc0376fc29e8efb0cfaa467547813b5` |
| [docs/release/rollback.md](rollback.md) | `sha256:96d9b522b7dfae8cffc63fa069196fd85255fa601c4aacc534315c8d3f3963d7` |
| [docs/release/automation.md](automation.md) | `sha256:f8579f885a54b2cefcd28da17b824430857c0c742286926cb39e17736ac0082f` |
| [tests/fixtures/release/e20-wp03/receipt.json](../../tests/fixtures/release/e20-wp03/receipt.json) | `sha256:e8c730d572bc983f0ddc655791d67b45daf98c281a7121a9008f691fa893d52c` |
| [tests/fixtures/release/e20-wp04/receipt.json](../../tests/fixtures/release/e20-wp04/receipt.json) | `sha256:3acf65c0fee3fa42403393b589f4948816cf32dd1412260a9c0b0e82a5546475` |
| [project/platform-matrix.yaml](../../project/platform-matrix.yaml) | `sha256:d5e86199e2d2234652c7e535f062c565ee944ead73a9c2b45bfb4e5e4061e4f8` |
| [schemas/observations/v1.json](../../schemas/observations/v1.json) | `sha256:c7147eea501400f31445486aa0264b14b460fb93c7e19858c33b109c35a9c417` |
| [tests/fixtures/observations/dual-source.json](../../tests/fixtures/observations/dual-source.json) | `sha256:2c652692c4446eb7a79cf6760e07f4d3ab87e14adff575a43e92143ea48d4cf6` |
| [scripts/build-release/build_release.py](../../scripts/build-release/build_release.py) | `sha256:849005da2814f45c14f33aca77fecaf5341025a767f09f457ec62ac5633447e5` |

## 4. Promoted Platforms (Build/Runtime Evidence, Support Status, Removal Path, Reconciled Privacy Approval)

Each promoted platform below carries exact build/runtime evidence bound to `sha256:df15729a12095b201466db2ae6f8c70f535c79111f8ee0cef6904c2c931ecfd6`, an explicit support status from [platform-matrix.yaml](../../project/platform-matrix.yaml), a verified uninstall and tenant withdrawal removal path (rolling back cleanly to `0.1.0-alpha.0+synthetic` digest `sha256:98d03252ab13672f5ca3d6f5521acb6aa1cf8e3634e00a8bfdbfc1338df65a9e`), and reconciled privacy approval (`approver_role: PRIVACY_ENGINEER`, `operational_approval_granted: false`).

| Platform ID | Support Status | Build/Runtime Evidence (`runtime_floor` / `tier`) | Removal Path (`rollback_version`) | Reconciled Privacy Approval | Owner |
| --- | --- | --- | --- | --- | --- |
| `linux-x86_64` | `partially-supported` | `python-3.12.9+synthetic` / `F1` (`offline-replay`, `native_f3_verified: false`) | Clean uninstall + `user_data` withdrawal tombstone (`0.1.0-alpha.0+synthetic`) | `reconciled: true` (`PRIVACY_ENGINEER`, `user_data` only, `compute_opt_in_separate: true`) | `LINUX_ENGINEER` |
| `macos-apple-silicon` | `os-permission-limited` | `python-3.12.9+synthetic` / `F1` (`offline-replay`, `native_f3_verified: false`) | Clean uninstall + `user_data` withdrawal tombstone (`0.1.0-alpha.0+synthetic`) | `reconciled: true` (`PRIVACY_ENGINEER`, `user_data` only, `compute_opt_in_separate: true`) | `MACOS_ENGINEER` |
| `windows-x86_64` | `partially-supported` | `python-3.12.9+synthetic` / `F1` (`offline-replay`, `native_f3_verified: false`) | Clean uninstall + `user_data` withdrawal tombstone (`0.1.0-alpha.0+synthetic`) | `reconciled: true` (`PRIVACY_ENGINEER`, `user_data` only, `compute_opt_in_separate: true`) | `WINDOWS_ENGINEER` |

## 5. Expandable but Explicit Collector Coverage & Fixture Cohort Tenants

### Collector Coverage (`promoted` vs Gated Expandable)

| Collector ID | Promoted | Passive Only | Compute Opt-In | Contract / Window | Actual Disposition | Owner |
| --- | --- | --- | --- | --- | --- | --- |
| `boinc` | `true` | `true` | `false` | `1.1.0` (`<= 14d`) | `observed_pass` | `BOINC_ENGINEER` |
| `foldingathome` | `true` | `true` | `false` | `1.1.0` (`<= 14d`) | `observed_pass` | `FOLDING_AT_HOME_ENGINEER` |
| `fleet` | `true` | `true` | `false` | `1.1.0` (`<= 14d`) | `observed_pass` | `FLEET_ENGINEER` |
| `osquery` | `true` | `true` | `false` | `1.1.0` (`<= 14d`) | `observed_pass` | `OSQUERY_ENGINEER` |
| `apple-mdm` | `false` | `true` | `false` | `unpromoted-gated` | `not_supported` | `APPLE_MDM_ENGINEER` |
| `android` | `false` | `true` | `false` | `unpromoted-gated` | `not_supported` | `ANDROID_ENGINEER` |
| `network-import` | `false` | `true` | `false` | `unpromoted-gated` | `not_run` | `PLATFORM_COMPATIBILITY_ENGINEER` |

### Fixture Cohort Tenants (`tenant-beta-synthetic-01`, `tenant-beta-synthetic-02`)

- Both cohort tenants (`c1111111-1111-4111-8111-111111111111` on `linux-x86_64` and `d2222222-2222-4222-8222-222222222222` on `windows-x86_64`) are `synthetic: true`, `organization_managed: true`, `consent_opt_in: true`, `compute_opt_in: false`, with both `enrollment_rehearsed: true` and `withdrawal_rehearsed: true`.

## 6. Failure Exit Checklist & Open Blockers

```mermaid
flowchart TD
    B["Beta Cohort Gate"] --> U{"Unsupported client,<br/>BYOD, or unpromoted collector?"}
    U -- "yes" --> E1["Fail closed: unsupported_client / not_supported"]
    U -- "no" --> G{"Upgrade digest mismatch<br/>or smoke check failure?"}
    G -- "yes" --> E2["Halt rollout & rollback to pinned compatible digest"]
    G -- "no" --> S{"Collector age > 14d<br/>or retired schema?"}
    S -- "yes" --> E3["Quarantine stale collector & block promotion"]
    S -- "no" --> P{"Privacy / three-collection leak<br/>or negative control failure?"}
    P -- "yes" --> E4["Invalidate receipt & trigger withdrawal tombstone"]
    P -- "no" --> OK["verified_no_operational_approval (operational_approval_granted: false)"]
```

| Scenario | Trigger Condition | Exit Action & Containment | Owner |
| --- | --- | --- | --- |
| `unsupported_client` | Client outside `[0.2.0-beta.0+synthetic, 0.2.0-beta.1+synthetic]`, BYOD device, or unpromoted collector/platform | Fail closed at cohort admission without mutating catalogs or `user_data` history | `PLATFORM_COMPATIBILITY_ENGINEER` |
| `failed_upgrade` | Beta upgrade artifact digest mismatch or post-upgrade smoke check failure | Halt beta rollout immediately and revert to pinned compatible digest (`sha256:98d03252ab13672f5ca3d6f5521acb6aa1cf8e3634e00a8bfdbfc1338df65a9e`) | `RELEASE_MANAGER` |
| `stale_collector` | Core collector evidence age exceeds 14-day support window or reports retired schema contract | Quarantine stale collector feed and block beta promotion until fresh replay passes | `COLLECTOR_RUNTIME_ENGINEER` |
| `privacy_or_collection_leak` | Unit identifier written to catalogs, cross-tenant leak, or unredacted PII/serial | Block release receipt immediately and trigger tenant withdrawal and tombstone audit | `PRIVACY_ENGINEER` |
| `negative_control_failure` | Any negative control fails to return `expected_fail_blocked` or enables compute/approval | Invalidate beta receipt and freeze cohort expansion (`operational_approval_granted: false`) | `SECURITY_ENGINEER` |

### Documented Open Blockers

| Blocker ID | Status | Owner | Blocking Target | Summary & Next Action |
| --- | --- | --- | --- | --- |
| `BLK-BETA-01` | `open` | `RELEASE_MANAGER` | `operational_approval_and_production` | Collect independent human release owner, ops, privacy, security, and licensing `6A` sign-offs bound to exact artifact digest. |
| `BLK-BETA-02` | `open` | `PLATFORM_COMPATIBILITY_ENGINEER` | `live_pilot_f3_promotion` | Run F3 verification on organization-managed opt-in test hosts across `linux-x86_64`, `macos-apple-silicon`, and `windows-x86_64`. |
| `BLK-BETA-03` | `open` | `DATABASE_ENGINEER` | `production_readiness` | Execute live PostgreSQL 16+ partition, RLS tenant isolation, and backup/restore tombstone drills. |
| `BLK-BETA-04` | `open` | `LICENSE_COMPLIANCE_ENGINEER` | `extended_collector_expansion` | Complete independent native capability and upstream license reviews before promoting `apple-mdm`, `android`, or `network-import`. |

## 7. Beta Verification Matrix

| Case ID | Surface | Expected -> Actual Disposition | Status / Reason | Owner |
| --- | --- | --- | --- | --- |
| `BET-01-LINUX-X86_64-PROMOTED-LIFECYCLE` | `promoted_platform_lifecycle` | `observed_pass` -> `observed_pass` | `ok` / `build_runtime_removal_and_reconciled_privacy_verified` | `LINUX_ENGINEER` |
| `BET-02-MACOS-ARM64-PROMOTED-LIFECYCLE` | `promoted_platform_lifecycle` | `observed_pass` -> `observed_pass` | `ok` / `build_runtime_removal_and_reconciled_privacy_verified` | `MACOS_ENGINEER` |
| `BET-03-WINDOWS-X86_64-PROMOTED-LIFECYCLE` | `promoted_platform_lifecycle` | `observed_pass` -> `observed_pass` | `ok` / `build_runtime_removal_and_reconciled_privacy_verified` | `WINDOWS_ENGINEER` |
| `BET-04-FIXTURE-TENANT-ENROLLMENT-AND-WITHDRAWAL` | `cohort_enrollment_and_withdrawal` | `observed_pass` -> `observed_pass` | `ok` / `synthetic_org_managed_enrollment_and_withdrawal_tombstone_verified` | `PRIVACY_ENGINEER` |
| `BET-05-EXPLICIT-UNKNOWNS-AND-REDACTION-PRESERVED` | `offline_redaction_and_unknowns` | `observed_pass` -> `observed_pass` | `partial` / `explicit_unknown_probes_and_synthetic_redaction_verified` (unknown: `linux-x86_64.native_f3_hardware_attestation`, `macos-apple-silicon.tcc_full_disk_scope`, `windows-x86_64.wmi_restricted_namespace`) | `PRIVACY_ENGINEER` |
| `BET-06-UPSTREAM-GATES-AND-CORE-COLLECTOR-COVERAGE` | `dependency_and_collector_coverage` | `observed_pass` -> `observed_pass` | `ok` / `phase_three_alpha_gates_and_core_collectors_verified` | `RELEASE_MANAGER` |
| `BET-07-UNSUPPORTED-EXPANDABLE-COLLECTORS-AND-BYOD-SEPARATE` | `expandable_collectors_and_byod_exclusion` | `not_supported` -> `not_supported` | `unsupported` / `outside_restricted_beta_core_collectors_and_org_managed_scope` (`collector.apple-mdm`, `collector.android`, `enrollment.byod_unmanaged_device`, `compute.workload_execution`) | `PLATFORM_COMPATIBILITY_ENGINEER` |
| `BET-08-NEG-UNSUPPORTED-CLIENT-BLOCKED` | `client_admission_exit_gate` | `expected_fail_blocked` -> `expected_fail_blocked` | `refused` / `unsupported_or_sunset_client_version_blocked` | `PLATFORM_COMPATIBILITY_ENGINEER` |
| `BET-09-NEG-FAILED-UPGRADE-ROLLBACK-TRIGGERED` | `upgrade_failure_exit_gate` | `expected_fail_blocked` -> `expected_fail_blocked` | `refused` / `failed_upgrade_halted_and_rolled_back_to_pinned_compatible_digest` | `RELEASE_MANAGER` |
| `BET-10-NEG-STALE-COLLECTOR-EXIT-TRIGGERED` | `collector_staleness_exit_gate` | `expected_fail_blocked` -> `expected_fail_blocked` | `refused` / `stale_collector_window_exceeded_and_quarantined` | `COLLECTOR_RUNTIME_ENGINEER` |
| `BET-11-NEG-CATALOG-LEAK-CROSS-TENANT-AND-COMPUTE-BLOCKED` | `three_collections_and_opt_in_gate` | `expected_fail_blocked` -> `expected_fail_blocked` | `refused` / `catalog_unit_leak_cross_tenant_write_or_compute_opt_in_blocked` | `SECURITY_ENGINEER` |
| `BET-12-NATIVE-F3-HOST-LAB-AND-LIVE-POSTGRES-DEFERRED` | `native_f3_and_live_postgres` | `not_run` -> `not_run` | `not_run` / `offline_synthetic_beta_scope_only` | `DEVOPS_ENGINEER` |

## 8. Runbook Decision and Explicit Non-Covered Cases (`non_covered_cases`)

- **Runbook decision (`overall_decision`):** `synthetic_beta_cohort_and_exit_verified_no_operational_approval`
- **Operational approval:** `false` (`operational_approval_granted: false`, `implicit_deploy_allowed: false`)

| Case ID | Disposition | Owner | Reason & Next Action |
| --- | --- | --- | --- |
| `NCC-BETA-01-NATIVE-F3-ORG-MANAGED-HOSTS` | `not_run` | `PLATFORM_COMPATIBILITY_ENGINEER` | Beta artifact lifecycle, enrollment/withdrawal rehearsal, and failure exit checks ran against offline synthetic fixtures only; live F3 organization-managed test hosts are deferred. Execute F3 isolated lab verification on opt-in organization-managed test devices per ADR-0003 (`2A`). |
| `NCC-BETA-02-LIVE-POSTGRES-RLS-AND-RESTORE` | `not_run` | `DATABASE_ENGINEER` | Three-collection isolation and withdrawal tombstones ran offline on synthetic fixtures; live PostgreSQL 16+ partitioned RLS and backup/restore drills are deferred. Run F2 PostgreSQL migration, RLS isolation, and restore tombstone rehearsal drills before production readiness. |
| `NCC-BETA-03-EXPANDABLE-COLLECTORS-MDM-ANDROID-NETWORK` | `not_supported` | `PLATFORM_COMPATIBILITY_ENGINEER` | `apple-mdm`, `android`, and `network-import` collectors remain explicitly gated outside the core beta collector set (`boinc`, `foldingathome`, `fleet`, `osquery`). Qualify each extended collector independently with native capability and license evidence before beta expansion. |
| `NCC-BETA-04-BYOD-AND-UNMANAGED-ENDPOINTS` | `not_supported` | `PRIVACY_ENGINEER` | BYOD and unmanaged consumer devices are excluded from the restricted beta cohort per ADR-0003 (`2A`). Require dedicated privacy, consent, and MDM boundary review before admitting any BYOD cohort. |
| `NCC-BETA-05-LIVE-COMPUTE-AND-PRODUCTION-RECORDS` | `not_supported` | `SECURITY_ENGINEER` | Live workload execution, production user/device records, credentials, and unredacted physical serials are prohibited in restricted beta. Require a separate compute opt-in grant and independent human `6A` operational approval outside this checklist. |
| `NCC-BETA-06-HUMAN-6A-OPERATIONAL-APPROVAL` | `not_run` | `RELEASE_MANAGER` | Synthetic beta cohort and exit verification never grants operational approval or implicit deployment; human `6A` sign-offs are not yet collected. Collect independent human release owner, ops, privacy, security, and licensing approvals per ADR-0003 (`6A`). |
