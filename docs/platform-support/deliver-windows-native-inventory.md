# UAD-E11-WP23-T01 — Deliver Windows Native Inventory

- **Work items:** [UAD-E11-WP23-T01 (#846)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/846) · parent [UAD-E11-WP23 (#826)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/826) · work package [`docs/work-packages/UAD-E11-WP23.md`](../work-packages/UAD-E11-WP23.md)
- **Adapter & Policy:** [`collectors/windows/native/e11_wp23_windows_adapter.py`](../../collectors/windows/native/e11_wp23_windows_adapter.py) · [`collectors/windows/native/e11_wp23_windows_policy.py`](../../collectors/windows/native/e11_wp23_windows_policy.py)
- **Synthetic Fixtures:** [`collectors/windows/native/e11_wp23_windows_fixtures.json`](../../collectors/windows/native/e11_wp23_windows_fixtures.json)
- **Contract Tests:** [`tests/contracts/test_e11_wp23_deliver_windows_native_inventory.py`](../../tests/contracts/test_e11_wp23_deliver_windows_native_inventory.py)

This document defines the offline contract for the **permission-aware Windows native correlation adapter** covering **Windows x86-64** (`windows/x86-64`) and **Windows ARM64** (`windows/arm64`) using approved read-only system-information and package sources while retaining every observed provider alongside explicit `denied` and `unavailable` provider states.

All execution in this contract is 100% offline with Python 3.12+ standard library only and synthetic fixtures only. Live Windows devices, production credentials, and real unit serial numbers are prohibited.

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
| [`project/platform-matrix.yaml`](../../project/platform-matrix.yaml) | Authoritative `Windows x86-64` and `Windows ARM64` `not-yet-verified` baseline | `sha256:d5e86199e2d2234652c7e535f062c565ee944ead73a9c2b45bfb4e5e4061e4f8` |
| [`schemas/observations/v1.json`](../../schemas/observations/v1.json) | Canonical `user_data` observation envelope schema (`1.0.0`) | `sha256:c7147eea501400f31445486aa0264b14b460fb93c7e19858c33b109c35a9c417` |

### 1.2 Pinned Windows Platform Documentation (Checked 2026-12-07 UTC)

- `win32_operatingsystem`: https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-operatingsystem
- `win32_processor`: https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-processor
- `win32_computersystem`: https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-computersystem
- `win32_bios`: https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-bios
- `wmi_security`: https://learn.microsoft.com/en-us/windows/win32/wmisdk/securing-wmi-namespaces
- `registry_uninstall`: https://learn.microsoft.com/en-us/windows/win32/msi/uninstall-registry-key
- `iswow64process2`: https://learn.microsoft.com/en-us/windows/win32/api/wow64apiset/nf-wow64apiset-iswow64process2
- `winget_cli`: https://learn.microsoft.com/en-us/windows/package-manager/winget/
- `appx_packagemanager`: https://learn.microsoft.com/en-us/uwp/api/windows.management.deployment.packagemanager
- `scm_queryservicestatus`: https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-queryservicestatusex
- `windows_arm64_abi`: https://learn.microsoft.com/en-us/windows/arm/overview

---

## 2. Independent Windows x86-64 and ARM64 Architecture Profiles

`Windows x86-64` and `Windows ARM64` are tracked independently in `project/platform-matrix.yaml` (`status: "not-yet-verified"`, `evidence: null`). Neither architecture inherits verification or capability parity from the other.

Gate status: `F0` offline evidence is on file ("F0 verified" is defined in section 3 of the gate record). `F2`/`F3` verification is not done and stays open. The applicable release gate for a release that claims this platform is the `PLAT-WINDOWS` row of the gate matrix (`F3`). [gap] Owner decision: whether this work package may close on its acceptance criteria before the `PLAT-WINDOWS` gate is met. See the [gate record](../work-packages/UAD-E11-WP23-WP29-gate-record.md). This spec does not claim lab, emulator or native verification.

<!-- BEGIN ARCHITECTURE POLICY TABLE -->
| Profile ID | Matrix Platform | `os_arch` | Native ABIs | Emulated ABIs | Matrix Status |
| --- | --- | --- | --- | --- | --- |
| `windows-x86_64` | `Windows x86-64` | `windows/x86-64` | `x86_64` | `x86_32` | `not-yet-verified` |
| `windows-arm64` | `Windows ARM64` | `windows/arm64` | `arm64`, `arm64ec` | `x86_64`, `x86_32` | `not-yet-verified` |
<!-- END ARCHITECTURE POLICY TABLE -->

### Correlation & Non-Collapse Rules

1. **Native vs. Emulated ABI Separation:** On `Windows ARM64`, native `arm64` (`abi_mode: "native"`), `arm64ec` (`abi_mode: "arm64ec_abi"`), Prism-emulated `x86_64` (`abi_mode: "emulated_x64_prism"`), and WOW64 `x86_32` (`abi_mode: "emulated_wow64_x86"`) remain distinct package correlation keys.
2. **Case, Unicode, and Scope Preservation:** Package correlation keys preserve exact `install_path_exact` strings (including case and NFC/NFD Unicode form) and `scope` (`machine` vs `user`) without lossy folding.
3. **Cross-Provider Correlation & Conflict Detection:** Observations from `registry_uninstall` and `winget_packages` with matching `(package_id, scope, canonical_architecture, abi_mode, install_path_exact)` correlate into a single record retaining `observed_providers` and `provider_count`. Version mismatches across correlated providers mark `version_conflict: true` and `status: "conflicting"` without overwriting either provider's raw evidence.

---

## 3. Approved System-Information and Package Providers

<!-- BEGIN PROVIDER POLICY TABLE -->
| Provider | Target | Category | Least Privilege | Standard User Expectation |
| --- | --- | --- | --- | --- |
| `wmi_cim` | `Win32_OperatingSystem` | `system_info` | `standard_user_cimv2_read` | `observed` |
| `wmi_cim` | `Win32_Processor` | `system_info` | `standard_user_cimv2_read` | `observed` |
| `wmi_cim` | `Win32_ComputerSystem` | `system_info` | `standard_user_cimv2_read` | `observed` |
| `wmi_cim` | `Win32_BIOS` | `system_info` | `restricted_firmware_namespace` | `denied_or_observed` |
| `os_version_api` | `GetNativeSystemInfo` | `system_info` | `standard_user_win32_read` | `observed` |
| `scm_service_query` | `winmgmt` | `system_info` | `standard_user_scm_query` | `observed` |
| `scm_service_query` | `osqueryd` | `system_info` | `standard_user_scm_query` | `unavailable_when_absent` |
| `registry_uninstall` | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall` | `package` | `standard_user_hklm_read` | `observed` |
| `registry_uninstall` | `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall` | `package` | `standard_user_hklm_read` | `observed` |
| `registry_uninstall` | `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall` | `package` | `standard_user_hkcu_read` | `observed` |
| `winget_packages` | `winget-installed` | `package` | `standard_user_winget_read` | `observed_or_unavailable` |
| `appx_packages` | `FindPackagesForUser` | `package` | `standard_user_appx_user_read` | `observed` |
| `appx_packages` | `FindPackages` | `package` | `admin_appx_all_users_read` | `denied` |
<!-- END PROVIDER POLICY TABLE -->

### Denied, Unavailable, and Unresolved Inputs

- **Denied (`provider_status: "denied"`, `capability_state: "unknown"`):** `WinError 5` / `WBEM_E_ACCESS_DENIED (0x80041003)` (e.g. `wmi_cim:Win32_BIOS` or `appx_packages:FindPackages` under `standard_user`) is retained explicitly in `provider_states` and `unresolved_inputs` with `elevated_attempted: false` and `null` values never coerced to `false` or `0`.
- **Unavailable (`provider_status: "unavailable"`, `capability_state: "unknown"`):** `WinError 1060` (missing service such as `osqueryd`), `WinError 1722` (RPC server unavailable), or `WinError 126` (missing COM/DLL provider such as `winget`) is retained in `provider_states` and `unresolved_inputs` without inferring package removal.
- **Unresolved Inputs Tracked Offline:**
  1. Restricted WMI firmware namespaces (`Win32_BIOS`) under `standard_user`.
  2. All-users AppX enumeration (`PackageManager.FindPackages()`) under `standard_user`.
  3. Optional services absent from host (`osqueryd` `WinError 1060`).
  4. Native `F3-approved-native` host verification receipts for `Windows x86-64` and `Windows ARM64` (absent in offline CI; `project/platform-matrix.yaml` stays `not-yet-verified`).

---

## 4. Three-Collection Separation & Passive Discovery Boundary

- **`user_data`:** Emits observations conforming strictly to [`schemas/observations/v1.json`](../../schemas/observations/v1.json) (`schema_version: "1.0.0"`, `catalog_id: null`, `match_confidence: null`) preserving `raw_payload_sha256` and explicit `quality` (`state`, `reasons`). Unit identifiers (`SerialNumber`, `ProcessorId`, `UserSid`, `Name` hostname) are suppressed from `normalized_value` and catalog projections while their paths are recorded in `raw_lineage.suppressed_fields`.
- **`hardware_catalog` & `software_catalog`:** Admit only unit-free, tenant-free product and package metadata. Conflicting, unsupported, or malformed runs mark `admissible: false`. Injecting unit keys (`device_id`, `tenant_id`, `serial_number`, `user_sid`, `install_path`) raises `WindowsCatalogBoundaryError`.
- **Passive Discovery Only (`ADR 0002`):** `passive_only: true`, `compute_opt_in_granted: false`, `elevated_attempted: false`, `zero_device_control_commands: true`. Forbidden surfaces (`wmic_cli`, `powershell_exec`, `cmd_shell`, `remote_dcom_wmi`, `kernel_driver_probe`, `rpm_packages`, `deb_packages`) fail closed as `unsupported`; compute/write/escalation/secret keys fail closed as `rejected`.

---

## 5. Fixture Case Matrix

<!-- BEGIN CASE MATRIX TABLE -->
| Case ID | Host Profile | Expected Status | Quality State | Correlated Packages | Retained Denied/Unavailable |
| --- | --- | --- | --- | --- | --- |
| `win-x64-std-user-positive` | `windows-x86_64` | `partial` | `partial` | `5` | `wmi_cim:Win32_BIOS=denied`, `scm_service_query:osqueryd=unavailable`, `appx_packages:FindPackages=denied` |
| `win-arm64-std-user-positive` | `windows-arm64` | `complete` | `observed` | `5` | none |
| `win-x64-empty-packages-observed` | `windows-x86_64` | `complete` | `observed` | `0` | none |
| `win-x64-partial-missing-fields` | `windows-x86_64` | `partial` | `partial` | `0` | none |
| `win-x64-all-providers-denied-unavailable` | `windows-x86_64` | `unknown` | `unknown` | `0` | `wmi_cim:Win32_OperatingSystem=unavailable`, `wmi_cim:Win32_BIOS=denied`, `winget_packages:winget-installed=unavailable`, `appx_packages:FindPackages=denied` |
| `win-arm64-conflicting-arch` | `windows-arm64` | `conflicting` | `conflicting` | `0` | none |
| `win-x64-package-version-conflict` | `windows-x86_64` | `conflicting` | `conflicting` | `1` | none |
| `win-x64-malformed-provider-reply` | `windows-x86_64` | `malformed` | `unknown` | `0` | none |
| `win-unsupported-non-windows-os` | `windows-x86_64` | `unsupported` | `rejected` | `0` | none |
| `win-unsupported-forbidden-provider` | `windows-x86_64` | `unsupported` | `unknown` | `0` | none |
| `win-rejected-passive-violation` | `windows-x86_64` | `rejected` | `rejected` | `0` | none |
| `win-rejected-secret-present` | `windows-x86_64` | `rejected` | `rejected` | `0` | none |
<!-- END CASE MATRIX TABLE -->

---

## 6. Offline Verification

```bash
cd <worktree>
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e11_wp23_deliver_windows_native_inventory.py
python3 -B scripts/validation/validate_artifacts.py
python3 -B /tmp/uad-preflight-audit.py <worktree> main
```
