# Restricted Alpha Release Checklist and Verification Evidence

- **Issue:** [UAD-E20-WP04-T01 (#1471)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1471) · subtasks [#1491](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1491) (`ST01`), [#1492](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1492) (`ST02`)
- **Parent:** [UAD-E20-WP04 (#1454)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1454)
- **Dependency:** [UAD-E20-WP03-T01 (#1470)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1470) ([phase-three.md](phase-three.md))
- **Role / Owner:** `RELEASE_MANAGER`
- **Receipt fixture:** [tests/fixtures/release/e20-wp04/receipt.json](../../tests/fixtures/release/e20-wp04/receipt.json)
- **Evaluator & contract tests:** [tests/contracts/e20_wp04_and_verify_restricted_alpha_release_checklist.py](../../tests/contracts/e20_wp04_and_verify_restricted_alpha_release_checklist.py) · [tests/contracts/test_e20_wp04_and_verify_restricted_alpha_release_checklist.py](../../tests/contracts/test_e20_wp04_and_verify_restricted_alpha_release_checklist.py)

> [!IMPORTANT]
> This restricted alpha checklist qualifies a **private synthetic-only alpha** (`1A` local lab environment) with **opt-in synthetic testers only** (`opt_in_testers_only: true`), **zero live workload execution** (`compute_opt_in: false`, `may_execute_compute: false`, `live_workload_execution_allowed: false`), **zero production records** (`production_records_allowed: false`, `synthetic_only: true`, `contains_real_pii_or_serials: false`), and **zero operational approval** (`operational_approval_granted: false`, `implicit_deploy_allowed: false`).

## 1. Scope, Private Alpha Boundaries, and Architectural Constraints

1. **Private synthetic-only alpha (`1A` / `2A`):** Per [0003-open-decisions.md](../adrs/0003-open-decisions.md), the restricted alpha executes strictly offline in disposable local-lab fixtures (`offline-synthetic-alpha (1A local lab, F0/F1)`) with synthetic opt-in testers (`tester-alpha-synthetic-01`, `tester-alpha-synthetic-02`). Live user/device telemetry, production credentials, non-opt-in endpoints, and workload starts are prohibited (`workload_action_calls: 0`, `network_action_calls: 0`, `egress_attempts: 0`).
2. **PostgreSQL three-collection separation:** Per [three-collections.md](../architecture/three-collections.md), unit-specific observations, tester consent, device UUIDs, and raw lineage remain strictly inside `user_data`. `hardware_catalog` and `software_catalog` never admit unit identifiers or raw payloads (`unit_identifiers_in_catalogs: false`, `unit_identifiers_kept_in_user_data: true`).
3. **Preserved source lineage and explicit unverified fields:** Every check preserves `raw_lineage` (`collection: "user_data"`, `raw_ref_scheme: "raw-store://"`, `source_evidence_preserved: true`) and reports unverified attributes explicitly in `unknown_fields` rather than coercing them to `false` or `observed_pass`.
4. **Separate opt-in before compute:** Passive discovery never enables compute participation (`separate_opt_in_required_before_compute: true`, `compute_opt_in: false` for all testers and artifacts).

## 2. Evidence Disposition States (`observed_pass` vs `not_run` vs `not_supported`)

Every row in [receipt.json](../../tests/fixtures/release/e20-wp04/receipt.json) records both `expected_disposition` and `actual_disposition` across four mutually exclusive states; `observed_pass` is never inferred from `not_run` or `not_supported`:

| Disposition | Meaning | Restricted Alpha Gate Effect |
| --- | --- | --- |
| `observed_pass` | Executed offline against fresh synthetic platform fixtures using the exact reviewed artifact digest with verified outputs | Required for executed positive checklist rows |
| `expected_fail_blocked` | Negative control executed and verified to fail closed (e.g., digest tamper, catalog/tenant leak, provisional capability promoted, compute opt-in) | Required for every negative control; a failed negative control blocks the receipt |
| `not_run` | Deferred out of offline alpha scope (e.g., native F3 lab hosts, live PostgreSQL RLS/restore, compiled binary SBOM, human `6A` approval) | Never counted as pass; documented in `non_covered_cases`; blocks operational approval |
| `not_supported` | Platform, capability, or action outside restricted alpha scope (e.g., Android/iOS/MDM, BSD, network/IoT, live compute execution, production records) | Reported separately from `unknown`; documented in `non_covered_cases` |

### Reporting `unknown` vs `unsupported` Separately

- **`unknown` (`unknown_fields`):** Restricted OS/privilege probes on in-scope platforms (`linux-x86_64.privileged_sensor_probe`, `macos-apple-silicon.tcc_full_disk_scope`, `windows-x86_64.wmi_restricted_namespace`) and deferred runtime targets (`runtime.native_f3_lab_hosts`, `runtime.live_postgres_partition_rls`). They stay explicit in `unknown_fields` and are never coerced to `false`, `0`, or `observed_pass`.
- **`unsupported` (`not_supported` / `unsupported_fields`):** Excluded platforms and prohibited execution (`platform.android_enterprise`, `platform.ios_mdm`, `compute.workload_execution`). They are recorded with `actual_disposition: "not_supported"` and `status: "unsupported"`, never conflated with `unknown_fields`.

## 3. Reviewed Immutable Artifact, Version, Pinned Input Digests, and Redaction

- **Candidate version (`version`):** `0.1.0-alpha.0+synthetic` · **Schema / Contract version:** `2.0.0` / `1.0.0`
- **Source commit SHA:** `b300bae7a99178afbd6f0695d65d73bd04e99077`
- **Reviewed immutable artifact:** `uad-restricted-alpha-synthetic-0.1.0` (`immutable: true`, `reviewed: true`, `reviewed_by: TECHNICAL_REVIEWER`, `size_bytes: 20480`)
- **Artifact SHA-256 (`artifact_digest`):** `sha256:98d03252ab13672f5ca3d6f5521acb6aa1cf8e3634e00a8bfdbfc1338df65a9e`
- **Component payload digests (`scripts/build-release/build_release.py`):**
  - `api`: `sha256:59e42dc477b0943cc18cdffad85d440a030f0db79b8642c73c63da892647871a`
  - `dashboard`: `sha256:f9e8148d30aaf15f8b29e94f41adf619d129a4875f2d06b5b1908800e73e31c2`
  - `collector`: `sha256:1ac8bafaae8546d7da52a9de542d09e5343c217a368a42112ab8feaf6b3d815b`
- **SBOM & provenance refs:** `synthetic://alpha/0.1.0-alpha.0/spdx-bom.json` · `synthetic://alpha/0.1.0-alpha.0/slsa-provenance.json`
- **Redaction policy:** Sensitive fields (`authorization_header`, `device_local_secret`, `hardware_serial`, `board_serial`, `hostname`, `primary_ip`, `primary_mac`, `raw_payload`, `user_email`, `enroll_secret`) are scrubbed to `[REDACTED-SYNTHETIC]` prior to emitting evidence.

| Pinned Input Path | SHA-256 Digest |
| --- | --- |
| [docs/architecture/three-collections.md](../architecture/three-collections.md) | `sha256:384c479961941709c692fffdb858b4394788a87c440ce097c9b04bdd3eebabd6` |
| [docs/adrs/0003-open-decisions.md](../adrs/0003-open-decisions.md) | `sha256:376c551655a33ed771b5c23a52d1141b9b4539abe6ba465ed94795d16d953bbb` |
| [docs/quality/strategy.md](../quality/strategy.md) | `sha256:f4c434c540277cff89c563a13b9742772bade2d5316f93cc34dc493ac78aa9d6` |
| [docs/release/phase-one.md](phase-one.md) | `sha256:5f7217ab99fcb1840f1acf422fffebed928d3f8bfe70a57538c5aa78aa53e479` |
| [docs/release/phase-two.md](phase-two.md) | `sha256:3db03f2b268245eafdd9eed3fcf974f545abfd8014c2a5806ee2d1cb92650a41` |
| [docs/release/phase-three.md](phase-three.md) | `sha256:fd89512352751a898907b135bc7ce28c217fae0e5a5ba686bbde07043c741cc0` |
| [docs/release/automation.md](automation.md) | `sha256:f8579f885a54b2cefcd28da17b824430857c0c742286926cb39e17736ac0082f` |
| [tests/fixtures/release/e20-wp03/receipt.json](../../tests/fixtures/release/e20-wp03/receipt.json) | `sha256:dc945d6240eb368dd973fede15e5fb57443d210d6a3d866656b6423a202e9950` |
| [project/platform-matrix.yaml](../../project/platform-matrix.yaml) | `sha256:d5e86199e2d2234652c7e535f062c565ee944ead73a9c2b45bfb4e5e4061e4f8` |
| [schemas/observations/v1.json](../../schemas/observations/v1.json) | `sha256:c7147eea501400f31445486aa0264b14b460fb93c7e19858c33b109c35a9c417` |
| [tests/fixtures/observations/dual-source.json](../../tests/fixtures/observations/dual-source.json) | `sha256:2c652692c4446eb7a79cf6760e07f4d3ab87e14adff575a43e92143ea48d4cf6` |
| [scripts/build-release/build_release.py](../../scripts/build-release/build_release.py) | `sha256:849005da2814f45c14f33aca77fecaf5341025a767f09f457ec62ac5633447e5` |

## 4. Explicit Supported-Platform List, Provisional Capabilities, and Open Blockers

Only the three synthetic offline platform fixtures below are claimed as `partially-supported` in restricted alpha (`verified_offline_synthetic: true`, `install_uninstall_verified: true`, `native_f3_verified: false`). All other platforms in [platform-matrix.yaml](../../project/platform-matrix.yaml) remain `not-yet-verified` or `not_supported`, and **no provisional capability is presented as verified**.

| Platform ID | Platform Name | Support Status | Offline Install/Uninstall | Native F3 Verified | Provisional Capabilities (`verified: false`) | Owner |
| --- | --- | --- | --- | --- | --- | --- |
| `linux-x86_64` | Linux x86-64 | `partially-supported` | `true` | `false` | `linux_systemd_live_service`, `native_boinc_fah_f3_host_probe` | `LINUX_ENGINEER` |
| `macos-apple-silicon` | macOS Apple Silicon | `partially-supported` | `true` | `false` | `macos_tcc_entitlement_probe`, `native_osquery_f3_host_probe` | `MACOS_ENGINEER` |
| `windows-x86_64` | Windows x86-64 | `partially-supported` | `true` | `false` | `windows_wmi_live_inventory`, `native_osquery_windows_f3_host_probe` | `WINDOWS_ENGINEER` |

### Provisional Capabilities (`verified: false`)

| Capability ID | Platform | Verified | Disposition | Owner | Blocker Ref |
| --- | --- | --- | --- | --- | --- |
| `linux_systemd_live_service` | `linux-x86_64` | `false` | `not_run` | `LINUX_ENGINEER` | `BLK-ALPHA-02` |
| `macos_tcc_entitlement_probe` | `macos-apple-silicon` | `false` | `not_run` | `MACOS_ENGINEER` | `BLK-ALPHA-02` |
| `windows_wmi_live_inventory` | `windows-x86_64` | `false` | `not_run` | `WINDOWS_ENGINEER` | `BLK-ALPHA-02` |
| `live_postgres_partition_rls` | `all-alpha-platforms` | `false` | `not_run` | `DATABASE_ENGINEER` | `BLK-ALPHA-03` |
| `compiled_runtime_binary_sbom` | `all-alpha-platforms` | `false` | `not_run` | `SYSTEM_ARCHITECT` | `BLK-ALPHA-04` |

### Documented Open Blockers

| Blocker ID | Status | Owner | Blocking Target | Summary & Next Action |
| --- | --- | --- | --- | --- |
| `BLK-ALPHA-01` | `open` | `RELEASE_MANAGER` | `operational_approval_and_beta` | ADR-0003 `1A-6A` maintainer sign-offs remain proposed; collect independent human operational, privacy, security, and licensing approvals. |
| `BLK-ALPHA-02` | `open` | `PLATFORM_COMPATIBILITY_ENGINEER` | `beta_and_f3_promotion` | Native F3 isolated lab verification deferred; run isolated F3 host verification for Linux x86-64, macOS Apple Silicon, and Windows x86-64. |
| `BLK-ALPHA-03` | `open` | `DATABASE_ENGINEER` | `beta_and_production` | Live PostgreSQL 16+ three-schema RLS and restore drill not executed; complete F2 migration, RLS isolation, and restore rehearsal. |
| `BLK-ALPHA-04` | `open` | `SYSTEM_ARCHITECT` | `production_binary_sbom` | M2+ endpoint collector runtime decision and compiled binary SBOM open; complete ADR-0003 runtime spike and emit signed binary SBOM. |
| `BLK-ALPHA-05` | `open` | `LICENSE_COMPLIANCE_ENGINEER` | `external_distribution` | Per-build upstream redistribution compliance review open for BOINC, Folding@home Bastet, CBang, Fleet, and osquery prior to external distribution. |

## 5. Restricted Alpha Verification Matrix

| Case ID | Surface | Expected -> Actual Disposition | Status / Reason | Owner |
| --- | --- | --- | --- | --- |
| `ALP-01-LINUX-X86_64-ARTIFACT-INSTALL-UNINSTALL` | `artifact_lifecycle` | `observed_pass` -> `observed_pass` | `ok` / `exact_artifact_installed_exercised_and_uninstalled_cleanly` | `LINUX_ENGINEER` |
| `ALP-02-MACOS-ARM64-ARTIFACT-INSTALL-UNINSTALL` | `artifact_lifecycle` | `observed_pass` -> `observed_pass` | `ok` / `exact_artifact_installed_exercised_and_uninstalled_cleanly` | `MACOS_ENGINEER` |
| `ALP-03-WINDOWS-X86_64-ARTIFACT-INSTALL-UNINSTALL` | `artifact_lifecycle` | `observed_pass` -> `observed_pass` | `ok` / `exact_artifact_installed_exercised_and_uninstalled_cleanly` | `WINDOWS_ENGINEER` |
| `ALP-04-OFFLINE-DENIED-PATHS-AND-REDACTION` | `offline_denied_and_redaction` | `observed_pass` -> `observed_pass` | `partial` / `offline_denied_data_paths_and_evidence_redaction_verified` (unknown: `linux-x86_64.privileged_sensor_probe`, `macos-apple-silicon.tcc_full_disk_scope`, `windows-x86_64.wmi_restricted_namespace`) | `PRIVACY_ENGINEER` |
| `ALP-05-PHASE-THREE-DEPENDENCY-AND-OPT-IN-TESTERS` | `dependency_and_opt_in_gate` | `observed_pass` -> `observed_pass` | `ok` / `phase_three_gate_and_synthetic_opt_in_testers_verified` | `RELEASE_MANAGER` |
| `ALP-06-UNSUPPORTED-MOBILE-AND-COMPUTE-SEPARATE` | `unsupported_platforms_and_compute` | `not_supported` -> `not_supported` | `unsupported` / `outside_restricted_alpha_platform_and_passive_scope` (`platform.android_enterprise`, `platform.ios_mdm`, `compute.workload_execution`) | `PLATFORM_COMPATIBILITY_ENGINEER` |
| `ALP-07-NEG-ARTIFACT-DIGEST-TAMPER-BLOCKED` | `artifact_integrity` | `expected_fail_blocked` -> `expected_fail_blocked` | `refused` / `artifact_or_input_digest_mismatch_blocked` | `SECURITY_ENGINEER` |
| `ALP-08-NEG-CATALOG-BOUNDARY-AND-TENANT-LEAK-BLOCKED` | `three_collections_and_tenant_isolation` | `expected_fail_blocked` -> `expected_fail_blocked` | `refused` / `catalog_unit_leak_or_cross_tenant_write_blocked` | `DATA_ARCHITECT` |
| `ALP-09-NEG-PROVISIONAL-VERIFIED-OR-COMPUTE-OPT-IN-BLOCKED` | `provisional_and_approval_gate` | `expected_fail_blocked` -> `expected_fail_blocked` | `refused` / `provisional_capability_promotion_or_compute_opt_in_blocked` | `RELEASE_MANAGER` |
| `ALP-10-NATIVE-F3-LAB-AND-LIVE-POSTGRES-DEFERRED` | `native_f3_and_live_postgres` | `not_run` -> `not_run` | `not_run` / `offline_synthetic_alpha_scope_only` | `DEVOPS_ENGINEER` |

## 6. Runbook Decision and Fail-Closed Checklist Gate

- **Runbook decision (`overall_decision`):** `synthetic_restricted_alpha_checklist_verified_no_operational_approval`
- **Operational approval:** `false` (`operational_approval_granted: false`, `implicit_deploy_allowed: false`)

The offline gate evaluator (`evaluate_alpha_receipt`) fails closed and blocks the receipt on any of:
- Failed or unblocked negative control (`negative_control_failed`)
- Unreviewed, mutable, placeholder, or mismatched artifact digest (`artifact_not_immutable`, `artifact_not_reviewed`, `artifact_digest_mismatch`)
- Missing or mismatched SHA-256 input digest (`missing_input_digest`, `digest_mismatch`)
- Any provisional capability presented as verified (`provisional_capability_presented_as_verified`, `provisional_marked_observed_pass`, `provisional_native_claimed_verified`)
- Missing open blocker or missing claimed platform coverage (`missing_open_blockers`, `missing_claimed_platform:*`, `platform_missing_positive_check:*`)
- Non-synthetic, unredacted, non-opt-in tester, or enabled execution control (`non_synthetic_fixture`, `redaction_missing`, `opt_in_testers_only_required`, `execution_control_violation:*`, `nonzero_control_counter:*`)
- Three-collection violation or missing raw lineage (`unit_identifiers_in_catalogs`, `invalid_raw_lineage:*`)
- `not_run` counted as `observed_pass`, `unknown_fields` conflated with `unsupported_fields`, or missing `non_covered_cases`

## 7. Explicit Non-Covered Cases (`non_covered_cases`)

Per [docs/quality/strategy.md](../quality/strategy.md), none of the following non-covered items are counted as passes:

| Case ID | Disposition | Owner | Reason & Next Action |
| --- | --- | --- | --- |
| `NCC-ALPHA-01-NATIVE-F3-HOST-LAB` | `not_run` | `PLATFORM_COMPATIBILITY_ENGINEER` | Alpha artifact install/uninstall and denied-path checks ran in fresh offline synthetic fixture roots only; execute F3 isolated lab verification against organization-managed opt-in test hosts per ADR-0003 (`2A`). |
| `NCC-ALPHA-02-LIVE-POSTGRES-RLS-AND-RESTORE` | `not_run` | `DATABASE_ENGINEER` | Three-collection isolation is verified offline on synthetic payloads; run F2 PostgreSQL migration, RLS isolation, and restore rehearsal drills before Beta/Production promotion. |
| `NCC-ALPHA-03-COMPILED-RUNTIME-BINARY-SBOM` | `not_run` | `SYSTEM_ARCHITECT` | Python 3.12+ synthetic packaging ran via `scripts/build-release/build_release.py`; complete the M2 endpoint collector runtime spike and produce signed compiled binary SBOMs. |
| `NCC-ALPHA-04-MOBILE-AND-NETWORK-PLATFORMS` | `not_supported` | `PLATFORM_COMPATIBILITY_ENGINEER` | Android, iPhone, iPad, BSD, ChromeOS, Fire OS, network devices, IoT, and embedded platforms are unsupported in the restricted alpha scope; qualify independently after M3 acceptance. |
| `NCC-ALPHA-05-LIVE-COMPUTE-AND-PRODUCTION-RECORDS` | `not_supported` | `SECURITY_ENGINEER` | Live workload execution, production user/device records, credentials, and unredacted physical serials are prohibited in restricted alpha; require separate compute opt-in and 6A approval outside alpha. |
| `NCC-ALPHA-06-HUMAN-6A-OPERATIONAL-APPROVAL` | `not_run` | `RELEASE_MANAGER` | Synthetic alpha verification never grants operational approval or implicit deployment; collect independent human release owner, ops, and privacy/security/licensing approvals per ADR-0003 (`6A`). |
