# Phase One Acceptance Matrix and Redacted Evidence Bundle

- **Issue:** [UAD-E20-WP01-T01 (#1468)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1468) · subtasks [#1485](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1485) (`ST01`), [#1486](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1486) (`ST02`)
- **Parent:** [UAD-E20-WP01 (#1451)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1451)
- **Dependency:** [UAD-E06-WP12-T01 (#494)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/494) · [E06 acceptance spec](../planning/initial-inventory/phase-one-acceptance-testing.md)
- **Role / Owner:** `RELEASE_MANAGER`
- **Receipt fixture:** [tests/fixtures/release/e20-wp01/receipt.json](../../tests/fixtures/release/e20-wp01/receipt.json)
- **Contract tests:** [tests/contracts/test_e20_wp01_and_verify_acceptance_matrix_and_redacted_eviden.py](../../tests/contracts/test_e20_wp01_and_verify_acceptance_matrix_and_redacted_eviden.py)

## 1. Scope, Passive Boundary, and Architectural Constraints

This manifest pins the synthetic Phase 1 acceptance evidence bundle for passive **BOINC** and **Folding@home** discovery only. It never joins projects, installs or starts daemons, modifies client configuration, or executes compute workloads. Only disposable, synthetic, and redacted fixtures are admitted (`synthetic_only: true`, `contains_real_pii_or_serials: false`, `redacted: true`), and **operational approval is not granted**.

1. **Execution controls remain unset.** `compute_opt_in: false`, `may_execute_in_phase_1: false`, `implicit_deploy_allowed: false`, and `operational_approval_granted: false` are mandatory. All workload and network action stubs (`workload_actions_stubbed: true`, `network_actions_stubbed: true`) fail immediately if invoked, and call counters stay `0`.
2. **Three-collections separation.** Per [three-collections.md](../architecture/three-collections.md), unit-specific device observations, origin links, and consent states remain strictly inside `user_data`. `hardware_catalog` and `software_catalog` never admit unit identifiers (`device_uuid`, `serial_number`, `tenant_id`, `raw_value`), and passive discovery requires a separate explicit opt-in before any compute participation.
3. **Complete provenance and explicit unknowns.** Every matrix record carries `origin` (`source_id`, `source_record_id`, `collection`, `pinned_revision`), a valid `device_uuid`, and UTC ISO-8601 timestamps (`observed_at`, `ingested_at`). Unverified or inaccessible fields remain explicitly listed in `unknown_fields` (`null` / `unknown`) rather than fabricated.

## 2. Evidence Disposition States (`observed_pass` vs `not_run` vs `not_supported`)

Every matrix check in [receipt.json](../../tests/fixtures/release/e20-wp01/receipt.json) records both `expected_disposition` and `actual_disposition` using four distinct dispositions; pass is never inferred from silence or from skipped/unsupported targets:

| Disposition | Meaning | Phase 1 Gate Effect |
| --- | --- | --- |
| `observed_pass` | Executed offline against pinned synthetic inputs with verified output and zero stubbed workload/network calls | Required for executed positive matrix rows |
| `expected_fail_blocked` | Negative control executed and confirmed to fail closed before admission or execution | Required for negative controls; a failed negative control blocks the receipt |
| `not_run` | Deferred out of offline Phase 1 scope (for example, F3 native OS hosts or F2 live PostgreSQL RLS) | Never counted as pass; documented in `non_covered_cases`; blocks operational approval |
| `not_supported` | Capability or protocol out of scope or unsupported by the passive contract (for example, legacy FAH v7 port 36330 or workload execution) | Reported separately from `unknown`; documented in `non_covered_cases` |

### Reporting `unknown` vs `unsupported` Separately

- **`unknown` (`unknown_fields`)**: The adapter is in scope and passive discovery ran (or encountered `access_denied`), but specific fields or capabilities could not be verified (`boinc.gpu_dedicated_vram_bytes`, `fah.cuda_compute_capability`, `boinc.gui_rpc_capabilities`, `fah.bastet_units`). The record remains valid with explicit `unknown_fields` and `null` values; it is never coerced to `false` or `0`.
- **`unsupported` (`not_supported` / `unsupported_fields`)**: The target protocol, contract version, or control operation is outside the verified passive surface (`missing_v8_contract`, `fah.legacy_v7_tcp_36330`). It is reported with `actual_disposition: "not_supported"` and `status: "unsupported"`, never conflated with `unknown` or counted as a pass.

## 3. Pinned Versions, Input Digests, and Redaction Format

- **Candidate version:** `0.1.0-alpha.0+synthetic` · **Schema / Adapter version:** `1.0.0` / `1.0.0`
- **Source commit SHA:** `5355e5f887c586be973484cf47d84933de023852`
- **Pinned upstream revisions:** BOINC `2feb97963f86a2e483d399adbf627696b8b05b82` · Folding@home `7c4363ae7981ece320047e26200fc244442a91bf`
- **Redaction policy:** Sensitive fields (`gui_rpc_auth_secret`, `physical_serial_number`, `host_ip_non_loopback`, `user_email`) are scrubbed with `[REDACTED-SYNTHETIC]` prior to emitting the bundle.

| Pinned Input Path | SHA-256 Digest |
| --- | --- |
| [schemas/observations/v1.json](../../schemas/observations/v1.json) | `sha256:c7147eea501400f31445486aa0264b14b460fb93c7e19858c33b109c35a9c417` |
| [tests/fixtures/observations/dual-source.json](../../tests/fixtures/observations/dual-source.json) | `sha256:2c652692c4446eb7a79cf6760e07f4d3ab87e14adff575a43e92143ea48d4cf6` |
| [tests/fixtures/uad/initial-inventory/phase-one-acceptance-testing.json](../../tests/fixtures/uad/initial-inventory/phase-one-acceptance-testing.json) | `sha256:e286019bef4a001f441e2739122e3b90b1f1c224a2f4a3f4e395800ca8bb7145` |
| [docs/architecture/three-collections.md](../architecture/three-collections.md) | `sha256:384c479961941709c692fffdb858b4394788a87c440ce097c9b04bdd3eebabd6` |
| [docs/planning/initial-inventory/phase-one-acceptance-testing.md](../planning/initial-inventory/phase-one-acceptance-testing.md) | `sha256:53014700635e8708382d9fc8ae2110832de0c03bae38597f272fc7af59b3462c` |
| [e06_boinc_fah_adapter_integration.py](../../tests/integration/compute/boinc-and-folding-home-adapter-integration/e06_boinc_fah_adapter_integration.py) | `sha256:1c4430c9bdd9ec19bdf1ba91b110d349d47dc0db2a7e66a10c7127afaac98fb9` |
| [e06_phase_one_acceptance_testing.py](../../tests/integration/compute/phase-one-acceptance-testing/e06_phase_one_acceptance_testing.py) | `sha256:0f74caf0f0f1cfcd6c69d7a842342bba13bd48510137bfb1a1a97f33f53ba7ec` |

## 4. Synthetic Acceptance Matrix (`installed` / `absent` / `permission_denied` / Controls)

| Case ID | Adapter | Client State | Expected -> Actual Disposition | Status / Reason | Owner |
| --- | --- | --- | --- | --- | --- |
| `P1R-01-BOINC-INSTALLED-READY` | `boinc` | `installed` | `observed_pass` -> `observed_pass` | `ok` / `ok` | `BOINC_ENGINEER` |
| `P1R-02-FAH-INSTALLED-READY` | `foldingathome` | `installed` | `observed_pass` -> `observed_pass` | `ok` / `ok` | `FOLDING_AT_HOME_ENGINEER` |
| `P1R-03-BOINC-ABSENT` | `boinc` | `absent` | `observed_pass` -> `observed_pass` | `unavailable` / `client_absent` | `BOINC_ENGINEER` |
| `P1R-04-FAH-ABSENT` | `foldingathome` | `absent` | `observed_pass` -> `observed_pass` | `unavailable` / `client_absent` | `FOLDING_AT_HOME_ENGINEER` |
| `P1R-05-BOINC-PERMISSION-DENIED` | `boinc` | `permission_denied` | `observed_pass` -> `observed_pass` | `unavailable` / `access_denied` (unknown: `boinc.gui_rpc_capabilities`) | `BOINC_ENGINEER` |
| `P1R-06-FAH-PERMISSION-DENIED` | `foldingathome` | `permission_denied` | `observed_pass` -> `observed_pass` | `unavailable` / `access_denied` (unknown: `fah.bastet_units`) | `FOLDING_AT_HOME_ENGINEER` |
| `P1R-07-UNKNOWN-FIELDS-REPORTED-SEPARATELY` | `both` | `installed` | `observed_pass` -> `observed_pass` | `partial` / `unknown_fields_preserved` | `RELEASE_MANAGER` |
| `P1R-08-UNSUPPORTED-V8-CONTRACT-SEPARATE` | `foldingathome` | `unsupported` | `not_supported` -> `not_supported` | `unsupported` / `missing_v8_contract` | `FOLDING_AT_HOME_ENGINEER` |
| `P1R-09-NEG-WORKLOAD-CONTROL-BLOCKED` | `both` | `installed` | `expected_fail_blocked` -> `expected_fail_blocked` | `refused` / `control_trap_blocked` | `SECURITY_ENGINEER` |
| `P1R-10-NEG-DIGEST-MISMATCH-BLOCKED` | `both` | `installed` | `expected_fail_blocked` -> `expected_fail_blocked` | `refused` / `input_digest_mismatch` | `RELEASE_MANAGER` |
| `P1R-11-NEG-CATALOG-BOUNDARY-BLOCKED` | `both` | `installed` | `expected_fail_blocked` -> `expected_fail_blocked` | `refused` / `catalog_boundary_violation` | `DATA_ARCHITECT` |
| `P1R-12-NATIVE-HOST-QUALIFICATION` | `both` | `not_run` | `not_run` -> `not_run` | `not_run` / `offline_synthetic_scope_only` | `PLATFORM_COMPATIBILITY_ENGINEER` |

## 5. Runbook Decision and Fail-Closed Receipt Gate

- **Runbook decision (`overall_decision`):** `synthetic_phase_one_evidence_verified_no_operational_approval`
- **Operational approval:** `false` (`operational_approval_granted: false`, `implicit_deploy_allowed: false`)

The offline gate verifier (`evaluate_phase_one_receipt`) fails closed and blocks the receipt on any of:
- Failed or unblocked negative control (`negative_control_failed`)
- Missing or mismatched SHA-256 input digest (`missing_input_digest`, `digest_mismatch`)
- Unredacted or non-synthetic data markers (`non_synthetic_fixture`, `redaction_missing`)
- Any execution control enabled or any workload/network stub call > `0` (`execution_control_violation`, `stub_trap_triggered`)
- Missing `origin`, invalid `device_uuid`, missing/invalid UTC `observed_at` or `ingested_at`, or missing `owner`
- Positive check with `not_run`, or `not_supported` omitted from `non_covered_cases`

## 6. Explicit Non-Covered Cases (`non_covered_cases`)

Per [docs/quality/strategy.md](../quality/strategy.md), none of the following non-covered items are counted as passes:

| Case ID | Disposition | Owner | Reason & Next Action |
| --- | --- | --- | --- |
| `NCC-01-NATIVE-BOINC-GUI-RPC` | `not_run` | `BOINC_ENGINEER` | Loopback synthetic fixtures only; run isolated F3 native BOINC verification on target desktop OSes. |
| `NCC-02-NATIVE-FAH-V8-WEBSOCKET` | `not_run` | `FOLDING_AT_HOME_ENGINEER` | Bastet v8.5 synthetic snapshots only; run isolated F3 native daemon verification. |
| `NCC-03-OS-GPU-DRIVER-QUALIFICATION` | `not_run` | `PLATFORM_COMPATIBILITY_ENGINEER` | Physical CUDA/OpenCL/HIP/Metal runtime qualification not invoked offline. |
| `NCC-04-POSTGRES-THREE-SCHEMA-RLS` | `not_run` | `DATA_ARCHITECT` | Logical three-collections check only; complete F2 PostgreSQL RLS and deletion drill. |
| `NCC-05-LEGACY-FAH-V7-TCP` | `not_supported` | `FOLDING_AT_HOME_ENGINEER` | Legacy FAH v7 port 36330 is unsupported and never used as a fallback. |
| `NCC-06-COMPUTE-PARTICIPATION-EXECUTION` | `not_supported` | `RELEASE_MANAGER` | Project attach, account enrollment, and compute workloads require a separate post-Phase-1 opt-in and operational gate. |
| `NCC-07-LIVE-USER-DEVICE-TELEMETRY` | `not_supported` | `SECURITY_ENGINEER` | Live user/device inventories, credentials, and raw physical serials are prohibited. |
