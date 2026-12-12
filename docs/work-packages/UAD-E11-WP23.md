# UAD-E11-WP23 — Windows Native Inventory Work Package

- **Work Package:** [UAD-E11-WP23 (#826)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/826)
- **Execution Task:** [UAD-E11-WP23-T01 (#846)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/846)
- **Parent Epic:** [UAD-E11 (#13)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/13)
- **Role Owner:** [`WINDOWS_ENGINEER`](../../prompts/roles/WINDOWS_ENGINEER.md)
- **Platform Support Spec:** [`docs/platform-support/deliver-windows-native-inventory.md`](../platform-support/deliver-windows-native-inventory.md)
- **Adapter & Policy:** [`collectors/windows/native/e11_wp23_windows_adapter.py`](../../collectors/windows/native/e11_wp23_windows_adapter.py) · [`collectors/windows/native/e11_wp23_windows_policy.py`](../../collectors/windows/native/e11_wp23_windows_policy.py)
- **Synthetic Fixtures:** [`collectors/windows/native/e11_wp23_windows_fixtures.json`](../../collectors/windows/native/e11_wp23_windows_fixtures.json)
- **Contract Tests:** [`tests/contracts/test_e11_wp23_deliver_windows_native_inventory.py`](../../tests/contracts/test_e11_wp23_deliver_windows_native_inventory.py)

## 1. Objective and Scope

Deliver a permission-aware Windows native correlation adapter for **Windows x86-64** (`windows/x86-64`) and **Windows ARM64** (`windows/arm64`) using approved read-only system-information (`wmi_cim`, `os_version_api`, `scm_service_query`) and package (`registry_uninstall`, `winget_packages`, `appx_packages`) sources while retaining every observed provider alongside explicit `denied` and `unavailable` provider states.

## 2. Positive Cases (Reproduced Offline)

### 2.1 Positive Case A — `Windows x86-64` Standard User (`win-x64-std-user-positive`)

- **Host Context:** `platform_system: "Windows"`, `platform_machine: "AMD64"`, `host_profile: "windows-x86_64"`, `privilege_mode: "standard_user"`, `elevated: false`.
- **Approved System-Info Providers:**
  - `wmi_cim:Win32_OperatingSystem` -> `observed` (`Windows 11 Pro`, `10.0.26100`, `64-bit`); `SerialNumber` suppressed into `raw_lineage.suppressed_fields`.
  - `wmi_cim:Win32_Processor` -> `observed` (`AuthenticAMD`, `Architecture: 9`, 8 cores / 16 logical); `ProcessorId` suppressed.
  - `wmi_cim:Win32_ComputerSystem` -> `observed`; host `Name` suppressed.
  - `os_version_api:GetNativeSystemInfo` -> `observed` (`24H2`, `CurrentBuild: "26100"`, `NativeMachine: "AMD64"`).
  - `scm_service_query:winmgmt` -> `observed` (`running`).
  - `wmi_cim:Win32_BIOS` -> `denied` (`WinError 5` / `0x80041003` `WBEM_E_ACCESS_DENIED`), retained in `provider_states` and `unresolved_inputs` with `elevated_attempted: false`.
  - `scm_service_query:osqueryd` -> `unavailable` (`WinError 1060` service absent), retained without inferring failure or removal.
- **Approved Package Providers:**
  - `registry_uninstall` (`HKLM\...\Uninstall`, `HKLM\...\WOW6432Node\...\Uninstall`, `HKCU\...\Uninstall`), `winget_packages:winget-installed`, and `appx_packages:FindPackagesForUser` correlate into **5 distinct installations** (`Example.Git` correlated across Registry + WinGet with `provider_count == 2`; 32-bit `WOW64` and per-user `HKCU` / `AppX` installations remain distinct).
  - `appx_packages:FindPackages` (all-users) -> `denied` (`WinError 5`), retained explicitly without escalation.
- **Expected Result:** `status: "partial"`, `counts_as_pass: true`, `observation.quality.state == "partial"`, `observation` conforms to `schemas/observations/v1.json` (`catalog_id: null`, `match_confidence: null`), `hardware_catalog.admissible: true`, `software_catalog.admissible: true`.

### 2.2 Positive Case B — `Windows ARM64` Standard User (`win-arm64-std-user-positive`)

- **Host Context:** `platform_system: "Windows"`, `platform_machine: "ARM64"`, `host_profile: "windows-arm64"`, `privilege_mode: "standard_user"`, `elevated: false`.
- **Architecture & ABI Distinction:**
  - `wmi_cim:Win32_Processor` (`Architecture: 12`) and `os_version_api:GetNativeSystemInfo` (`NativeMachine: "ARM64"`, `EmulationSupport: ["x86_64", "x86_32", "arm64ec"]`) resolve independently as `host_architecture: "arm64"` (`os_arch: "windows/arm64"`).
  - Native `arm64` (`abi_mode: "native"`), `arm64ec` (`abi_mode: "arm64ec_abi"`), Prism-emulated `x86_64` (`abi_mode: "emulated_x64_prism"`), WOW64 `x86_32` (`abi_mode: "emulated_wow64_x86"`), and `neutral`/`noarch` (`abi_mode: "architecture_neutral"`) package installations correlate cleanly into **5 distinct installations** without cross-architecture collapse.
- **Expected Result:** `status: "complete"`, `counts_as_pass: true`, `observation.quality.state == "observed"`.

## 3. Missing, Conflicting, and Unauthorized Input Cases

| Case ID | Condition | Observed Output |
| --- | --- | --- |
| `win-x64-empty-packages-observed` | Empty `HKCU` / `winget` package lists (`[]`) | `provider_status: "observed_empty"`, `status: "complete"`; never infers uninstallation |
| `win-x64-partial-missing-fields` | `BuildNumber: null`, `NumberOfCores: null` | `provider_status: "partial"`, explicit `missing_fields`, never coerced to `0` or `false` |
| `win-x64-all-providers-denied-unavailable` | All providers return `WinError 5` / `1722` / `126` | `status: "unknown"`, `counts_as_pass: false`, `elevated_attempted: false`, `hardware_catalog.admissible: false` |
| `win-arm64-conflicting-arch` | `windows-arm64` host receives `Architecture: 9` (AMD64) | `status: "conflicting"`, `quality.state: "conflicting"`, `hardware_catalog.admissible: false` |
| `win-x64-package-version-conflict` | Registry (`1.0.0`) vs WinGet (`2.0.0`) conflict | `status: "conflicting"`, `version_conflict: true`, conflicting entry excluded from `software_catalog` |
| `win-x64-malformed-provider-reply` | Non-list `packages` payload | `status: "malformed"`, `counts_as_pass: false` |
| `win-unsupported-non-windows-os` | `platform_system: "Linux"` | `status: "unsupported"`, `counts_as_pass: false` |
| `win-unsupported-forbidden-provider` | `powershell_exec` or `rpm_packages` requested | `status: "unsupported"`, `counts_as_pass: false` |
| `win-rejected-passive-violation` | Compute/write/escalation verb (`start_compute`) | `status: "rejected"`, `counts_as_pass: false`, fail closed |
| `win-rejected-secret-present` | Credential-bearing key (`api_key`) | `status: "rejected"`, secret never echoed |

## 4. Honesty Boundary and Unresolved Inputs

- Offline verification runs at tier `F0` (`evidence_grade: "offline-synthetic"`, `actual_environment: "offline"`).
- Gate status: `F0` offline evidence is on file ("F0 verified" is defined in section 3 of the gate record). `F2`/`F3` verification is not done and stays open. The applicable release gate for a release that claims this platform is the `PLAT-WINDOWS` row of the gate matrix (`F3`). [gap] Owner decision: whether this work package may close on its acceptance criteria before the `PLAT-WINDOWS` gate is met. See the [gate record](UAD-E11-WP23-WP29-gate-record.md).
- `project/platform-matrix.yaml` retains `status: "not-yet-verified"` and `evidence: null` for both `Windows x86-64` and `Windows ARM64` until separately approved isolated `F3` lab host receipts are collected.
- Cross-architecture parity promotion (`Windows x86-64` <-> `Windows ARM64`) fails closed (`cross_arch_parity_forbidden`).
