# UAD-E11-WP25-T01 — Deliver macOS Native Inventory

- **Work items:** [UAD-E11-WP25-T01 (#848)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/848) · parent [UAD-E11-WP25 (#828)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/828) · work package [`docs/work-packages/UAD-E11-WP25.md`](../work-packages/UAD-E11-WP25.md)
- **Adapter & Policy:** [`collectors/macos/native/e11_wp25_macos_adapter.py`](../../collectors/macos/native/e11_wp25_macos_adapter.py) · [`collectors/macos/native/e11_wp25_macos_policy.py`](../../collectors/macos/native/e11_wp25_macos_policy.py)
- **Synthetic Fixtures:** [`collectors/macos/native/e11_wp25_macos_fixtures.json`](../../collectors/macos/native/e11_wp25_macos_fixtures.json)
- **Contract Tests:** [`tests/contracts/test_e11_wp25_deliver_macos_native_inventory.py`](../../tests/contracts/test_e11_wp25_deliver_macos_native_inventory.py)

This document defines the offline contract for the **permission-aware macOS native inventory adapter** covering **macOS Apple Silicon** (`darwin/arm64`) and **macOS Intel** (`darwin/x86-64`) using approved read-only hardware, OS, signing/entitlement, Rosetta 2, and app/package sources while retaining every observed provider alongside explicit `denied` and `unavailable` provider states.

All execution in this contract is 100% offline with Python 3.12+ standard library only and synthetic fixtures only. Live Macs, production credentials, and real unit serial numbers or UDIDs are prohibited.

---

## 1. Pinned Upstream References

### 1.1 Repository Upstream Contracts

| Artifact Path | Purpose | SHA-256 Digest |
| --- | --- | --- |
| [`docs/architecture/three-collections.md`](../architecture/three-collections.md) | Independent `user_data`, `hardware_catalog`, and `software_catalog` schemas | `sha256:384c479961941709c692fffdb858b4394788a87c440ce097c9b04bdd3eebabd6` |
| [`docs/architecture/platform-support.md`](../architecture/platform-support.md) | Platform support vocabulary and non-parity rules | `sha256:7af3237b6866761b262e5b125421c34af01d3ddf58f9b868e967282a3660a5a6` |
| [`docs/platform-support/capabilities.md`](capabilities.md) | Platform discovery capability verification policy | `sha256:92f202d4f8667921b6f2be3d75a724292eca15f04fa30813e3c03042af4054a2` |
| [`docs/quality/strategy.md`](../quality/strategy.md) | Fixture tiers `F0`-`F3`, evidence grades, negative controls | `sha256:f4c434c540277cff89c563a13b9742772bade2d5316f93cc34dc493ac78aa9d6` |
| [`docs/adrs/0002-passive-source-contract.md`](../adrs/0002-passive-source-contract.md) | Passive discovery separation from compute participation | `sha256:4a761c043b7ae28189235445f1e8460b207437ac381b4aaf13c649677d24ea4c` |
| [`project/platform-matrix.yaml`](../../project/platform-matrix.yaml) | Authoritative `macOS Intel` and `macOS Apple Silicon` `not-yet-verified` baseline | `sha256:d5e86199e2d2234652c7e535f062c565ee944ead73a9c2b45bfb4e5e4061e4f8` |
| [`schemas/observations/v1.json`](../../schemas/observations/v1.json) | Canonical `user_data` observation envelope schema (`1.0.0`) | `sha256:c7147eea501400f31445486aa0264b14b460fb93c7e19858c33b109c35a9c417` |

### 1.2 Pinned Apple macOS Documentation (Checked 2026-12-07 UTC)

- `apple_sysctl_hw`: https://developer.apple.com/documentation/kernel/1387446-sysctlbyname
- `apple_rosetta_translation`: https://developer.apple.com/documentation/apple-silicon/about-the-rosetta-translation-environment
- `apple_app_sandbox`: https://developer.apple.com/documentation/security/app_sandbox
- `apple_code_signing`: https://developer.apple.com/documentation/security/code_signing_services
- `apple_notarization`: https://developer.apple.com/documentation/security/notarizing_macos_software_before_distribution
- `apple_hardened_runtime`: https://developer.apple.com/documentation/security/hardened_runtime
- `apple_entitlements`: https://developer.apple.com/documentation/bundleresources/entitlements
- `apple_iokit`: https://developer.apple.com/documentation/iokit
- `apple_tcc_privacy`: https://developer.apple.com/documentation/bundleresources/information_property_list/protected_resources
- `apple_devicemanagement`: https://developer.apple.com/documentation/devicemanagement

---

## 2. Independent Apple Silicon & Intel Profiles and Rosetta 2 Interpretation

`macOS Apple Silicon` and `macOS Intel` are tracked independently in `project/platform-matrix.yaml` (`status: "not-yet-verified"`, `evidence: null`). Neither architecture inherits verification or capability parity from the other.

Gate status: `F0` offline evidence is on file ("F0 verified" is defined in section 3 of the gate record). `F2`/`F3` verification is not done and stays open. The applicable release gate for a release that claims this platform is the `PLAT-MACOS` row of the gate matrix (`F3`). [gap] Owner decision: whether this work package may close on its acceptance criteria before the `PLAT-MACOS` gate is met. See the [gate record](../work-packages/UAD-E11-WP23-WP29-gate-record.md). This spec does not claim lab, emulator or native verification.

<!-- BEGIN ARCHITECTURE POLICY TABLE -->
| Profile ID | Matrix Platform | `os_arch` | Native ABIs | Translated ABIs | Rosetta 2 | Matrix Status |
| --- | --- | --- | --- | --- | --- | --- |
| `macos-apple-silicon` | `macOS Apple Silicon` | `darwin/arm64` | `arm64`, `arm64e` | `x86_64` | `supported` | `not-yet-verified` |
| `macos-intel` | `macOS Intel` | `darwin/x86-64` | `x86_64` | none | `unsupported` | `not-yet-verified` |
<!-- END ARCHITECTURE POLICY TABLE -->

### Rosetta 2 & Correlation Rules

1. **Distinct Execution Modes on Apple Silicon (`darwin/arm64`):**
   - `arm64` / `arm64e` Mach-O -> `execution_mode: "native_arm64"` / `"native_arm64e"`, `rosetta_status: "not_applicable"`.
   - `universal` (`["arm64", "x86_64"]`) with `translated_by_rosetta` `false` or absent -> `execution_mode: "native_universal_arm64_slice"`, `rosetta_status: "native_slice_selected"` / `"native_slice_default"`.
   - `universal` (`["arm64", "x86_64"]`) with `translated_by_rosetta: true` -> `execution_mode: "rosetta2_universal_x86_64_forced"`, `rosetta_status: "translated_universal_slice"`.
   - `x86_64`-only with `rosetta2_installed: true` -> `execution_mode: "rosetta2_translated_x86_64"`, `rosetta_status: "translated"`.
   - `x86_64`-only with `rosetta2_installed: false` -> `execution_mode: "unrunnable_rosetta2_absent"`, `rosetta_status: "rosetta2_not_installed"`.
2. **Intel (`darwin/x86-64`) Non-Translation & Conflict Detection:**
   - `x86_64` -> `native_x86_64`; `universal` -> `native_universal_x86_64_slice`; `arm64` -> `unsupported_for_host_arch`.
   - Any claim of `translated_by_rosetta: true` on `macos-intel` or on an `arm64`-only binary fails closed as `rosetta_architecture_conflict` (`status: "conflicting"`).
3. **Case, Unicode, and Scope Preservation:** Package correlation keys `(bundle_id_norm, scope, canonical_architecture, execution_mode, install_path_exact)` preserve exact install paths (including NFC/NFD Unicode form) and correlate across `app_bundle_plist`, `pkgutil_receipts`, `osquery_darwin`, `homebrew_cask`, and `codesign_inspect` without overwriting conflicting version or signing claims.

---

## 3. Code Signing, Entitlements, and Approved Providers

### 3.1 Collector Signing & Entitlements Gate

- **Approved Signing Posture:** `signed: true`, `signing_type` in `{"developer_id_application", "apple_development", "mac_app_store"}`, `hardened_runtime: true` for Developer ID Application, and entitlements strictly limited to `{"com.apple.security.app-sandbox", "com.apple.security.files.user-selected.read-only", "com.apple.security.files.downloads.read-only"}`.
- **Fail-Closed Refusals:** `unsigned` or `adhoc` collector signing rejects as `untrusted_signing_posture`; unsafe entitlements (`com.apple.security.cs.disable-library-validation`, `com.apple.security.cs.allow-unsigned-executable-memory`, `com.apple.security.get-task-allow`, `com.apple.private.tcc.manager`, `com.apple.developer.endpoint-security.client`) reject as `forbidden_entitlement`.

### 3.2 Approved Read-Only Providers

<!-- BEGIN PROVIDER POLICY TABLE -->
| Provider | Target | Category | Least Privilege | Standard User Expectation |
| --- | --- | --- | --- | --- |
| `sysctl_mib` | `hw_machdep` | `system_info` | `standard_user_sysctl_read` | `observed` |
| `sysctl_mib` | `kern_os` | `system_info` | `standard_user_sysctl_read` | `observed` |
| `iokit_registry` | `IOPlatformExpertDevice` | `system_info` | `standard_user_iokit_read` | `observed` |
| `iokit_registry` | `AppleSMC_PowerMetrics` | `system_info` | `privileged_entitlement_required` | `denied_or_entitlement_absent` |
| `system_profiler_readonly` | `SPHardwareDataType` | `system_info` | `standard_user_system_profiler_read` | `observed` |
| `rosetta_runtime` | `oahd_status` | `system_info` | `standard_user_rosetta_read` | `observed_on_apple_silicon_unsupported_on_intel` |
| `launchd_service_query` | `osqueryd` | `system_info` | `standard_user_launchd_read` | `unavailable_when_absent` |
| `tcc_entitlement_probe` | `FullDiskAccess` | `system_info` | `tcc_fda_consent_required` | `denied_when_tcc_absent` |
| `app_bundle_plist` | `/Applications` | `package` | `standard_user_applications_read` | `observed` |
| `app_bundle_plist` | `~/Applications` | `package` | `tcc_user_applications_read` | `denied_when_tcc_or_sandbox_absent` |
| `pkgutil_receipts` | `/var/db/receipts` | `package` | `standard_user_receipts_read` | `observed` |
| `osquery_darwin` | `apps` | `package` | `standard_user_osquery_apps_read` | `observed_or_denied` |
| `homebrew_cask` | `homebrew_local_cellar` | `package` | `standard_user_homebrew_read` | `observed_or_unavailable` |
| `codesign_inspect` | `static_code_signature` | `package` | `standard_user_codesign_read` | `observed_or_denied` |
<!-- END PROVIDER POLICY TABLE -->

### 3.3 Denied, Unavailable, and Unresolved Inputs

- **TCC Denied (`tcc_fda_not_granted`) & Entitlement Absent (`entitlement_absent`):** Retained explicitly in `provider_states` and `unresolved_inputs` with `elevated_attempted: false`, `prompt_attempted: false`, and `null` values never coerced to `false` or `0`.
- **Unavailable (`errno: 2` / absent daemon or tool):** Retained as `provider_status: "unavailable"`, `capability_state: "unknown"` without inferring uninstallation.
- **Unresolved Inputs Tracked Offline:**
  1. `iokit_registry:AppleSMC_PowerMetrics` denied (`entitlement_absent`) in sandboxed standard-user runs.
  2. `tcc_entitlement_probe:FullDiskAccess` and `app_bundle_plist:~/Applications` denied (`tcc_fda_not_granted`) without Full Disk Access.
  3. Optional `launchd_service_query:osqueryd` and `homebrew_cask:homebrew_local_cellar` absent on host (`unavailable`).
  4. Signed, notarized `F3-approved-native` macOS lab runner receipts for `macOS Apple Silicon` and `macOS Intel` (absent in offline CI; `project/platform-matrix.yaml` remains `not-yet-verified`).

---

## 4. Three-Collection Separation & Passive Discovery Boundary

- **`user_data`:** Emits observations conforming strictly to [`schemas/observations/v1.json`](../../schemas/observations/v1.json) (`schema_version: "1.0.0"`, `catalog_id: null`, `match_confidence: null`) preserving `raw_payload_sha256` and explicit `quality` (`state`, `reasons`). Unit identifiers (`IOPlatformSerialNumber`, `IOPlatformUUID`, `serial_number`, `provisioning_UDID`, `kern.hostname`) are suppressed into `raw_lineage.suppressed_fields` and withheld from `normalized_value` and catalog projections.
- **`hardware_catalog` & `software_catalog`:** Admit only unit-free, tenant-free product and app metadata. Conflicting, unsupported, or malformed runs mark `admissible: false`. Injecting unit keys (`device_id`, `tenant_id`, `serial_number`, `udid`, `install_path`) raises `MacosCatalogBoundaryError`.
- **Passive Discovery Only (`ADR 0002`):** `passive_only: true`, `compute_opt_in_granted: false`, `elevated_attempted: false`, `prompt_attempted: false`, `zero_device_control_commands: true`. Forbidden surfaces (`shell_exec`, `osascript_exec`, `sudo_exec`, `tcc_db_direct_write`, `wmi_cim`, `rpm_packages`) fail closed as `unsupported`; compute/write/prompt/escalation/secret keys fail closed as `rejected`.

---

## 5. Fixture Case Matrix

<!-- BEGIN CASE MATRIX TABLE -->
| Case ID | Host Profile | Expected Status | Quality State | Correlated Apps | Retained Denied/Unavailable |
| --- | --- | --- | --- | --- | --- |
| `mac-arm64-std-user-positive` | `macos-apple-silicon` | `partial` | `partial` | `5` | `iokit_registry:AppleSMC_PowerMetrics=denied`, `tcc_entitlement_probe:FullDiskAccess=denied`, `launchd_service_query:osqueryd=unavailable`, `app_bundle_plist:~/Applications=denied`, `homebrew_cask:homebrew_local_cellar=unavailable` |
| `mac-intel-std-user-positive` | `macos-intel` | `complete` | `observed` | `3` | none |
| `mac-arm64-rosetta-absent-x64-app` | `macos-apple-silicon` | `complete` | `observed` | `1` | none |
| `mac-intel-empty-apps-observed` | `macos-intel` | `complete` | `observed` | `0` | none |
| `mac-arm64-partial-missing-fields` | `macos-apple-silicon` | `partial` | `partial` | `0` | none |
| `mac-arm64-all-providers-denied-unavailable` | `macos-apple-silicon` | `unknown` | `unknown` | `0` | `iokit_registry:AppleSMC_PowerMetrics=denied`, `tcc_entitlement_probe:FullDiskAccess=denied`, `launchd_service_query:osqueryd=unavailable`, `app_bundle_plist:~/Applications=denied` |
| `mac-arm64-conflicting-arch` | `macos-apple-silicon` | `conflicting` | `conflicting` | `0` | none |
| `mac-intel-rosetta-conflict` | `macos-intel` | `conflicting` | `conflicting` | `1` | none |
| `mac-arm64-app-version-conflict` | `macos-apple-silicon` | `conflicting` | `conflicting` | `1` | none |
| `mac-rejected-forbidden-entitlement` | `macos-apple-silicon` | `rejected` | `rejected` | `0` | none |
| `mac-rejected-unsigned-collector` | `macos-apple-silicon` | `rejected` | `rejected` | `0` | none |
| `mac-arm64-malformed-provider-reply` | `macos-apple-silicon` | `malformed` | `unknown` | `0` | none |
| `mac-unsupported-non-darwin-os` | `macos-intel` | `unsupported` | `rejected` | `0` | none |
| `mac-unsupported-forbidden-provider` | `macos-apple-silicon` | `unsupported` | `unknown` | `0` | none |
| `mac-rejected-passive-violation` | `macos-apple-silicon` | `rejected` | `rejected` | `0` | none |
| `mac-rejected-secret-present` | `macos-apple-silicon` | `rejected` | `rejected` | `0` | none |
<!-- END CASE MATRIX TABLE -->

---

## 6. Offline Verification

```bash
cd <worktree>
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e11_wp25_deliver_macos_native_inventory.py
python3 -B scripts/validation/validate_artifacts.py
python3 -B /tmp/uad-preflight-audit.py <worktree> main
```
