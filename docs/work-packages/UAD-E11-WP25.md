# UAD-E11-WP25 — macOS Native Inventory Work Package

- **Work Package:** [UAD-E11-WP25 (#828)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/828)
- **Execution Task:** [UAD-E11-WP25-T01 (#848)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/848)
- **Parent Epic:** [UAD-E11 (#13)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/13)
- **Role Owner:** [`MACOS_ENGINEER`](../../prompts/roles/MACOS_ENGINEER.md)
- **Platform Support Spec:** [`docs/platform-support/deliver-macos-native-inventory.md`](../platform-support/deliver-macos-native-inventory.md)
- **Adapter & Policy:** [`collectors/macos/native/e11_wp25_macos_adapter.py`](../../collectors/macos/native/e11_wp25_macos_adapter.py) · [`collectors/macos/native/e11_wp25_macos_policy.py`](../../collectors/macos/native/e11_wp25_macos_policy.py)
- **Synthetic Fixtures:** [`collectors/macos/native/e11_wp25_macos_fixtures.json`](../../collectors/macos/native/e11_wp25_macos_fixtures.json)
- **Contract Tests:** [`tests/contracts/test_e11_wp25_deliver_macos_native_inventory.py`](../../tests/contracts/test_e11_wp25_deliver_macos_native_inventory.py)

## 1. Objective and Scope

Deliver a macOS Intel (`darwin/x86-64`) and Apple Silicon (`darwin/arm64`) adapter for allowed hardware and app inventory using approved read-only system-information (`sysctl_mib`, `iokit_registry`, `system_profiler_readonly`, `rosetta_runtime`, `launchd_service_query`, `tcc_entitlement_probe`) and app/package (`app_bundle_plist`, `pkgutil_receipts`, `osquery_darwin`, `homebrew_cask`, `codesign_inspect`) sources, verifying signing/entitlements, Rosetta 2 architecture interpretation, and explicit denied/unavailable fields.

## 2. Positive Cases (Reproduced Offline)

### 2.1 Positive Case A — `macOS Apple Silicon` Standard User (`mac-arm64-std-user-positive`)

- **Host Context:** `platform_system: "Darwin"`, `platform_machine: "arm64"`, `host_profile: "macos-apple-silicon"`, `privilege_mode: "standard_user"`, `elevated: false`, signed Developer ID collector with `hardened_runtime: true`, `notarized: true`, `entitlements_granted: ["com.apple.security.app-sandbox"]`, `tcc_full_disk_access: false`.
- **Approved System-Info Providers:**
  - `sysctl_mib:hw_machdep` -> `observed` (`Mac14,9`, `arm64`, 10 physical / 10 logical cores, `hw.optional.arm64: 1`, `sysctl.proc_translated: 0`).
  - `sysctl_mib:kern_os` -> `observed` (`macOS 15.2`, build `24C101`); `kern.hostname` suppressed into `raw_lineage.suppressed_fields`.
  - `iokit_registry:IOPlatformExpertDevice` -> `observed`; `IOPlatformSerialNumber` and `IOPlatformUUID` suppressed.
  - `system_profiler_readonly:SPHardwareDataType` -> `observed` (`Apple M2 Pro`); `serial_number` and `provisioning_UDID` suppressed.
  - `rosetta_runtime:oahd_status` -> `observed` (`rosetta2_installed: true`).
  - `iokit_registry:AppleSMC_PowerMetrics` -> `denied` (`entitlement_absent`), retained in `provider_states` and `unresolved_inputs` with `elevated_attempted: false`, `prompt_attempted: false`.
  - `tcc_entitlement_probe:FullDiskAccess` -> `denied` (`tcc_fda_not_granted`), retained explicitly without interactive prompts.
  - `launchd_service_query:osqueryd` -> `unavailable` (`errno: 2`), retained without inferring failure or removal.
- **Approved App/Package Providers & Rosetta Interpretation:**
  - `app_bundle_plist:/Applications`, `pkgutil_receipts:/var/db/receipts`, and `codesign_inspect:static_code_signature` correlate into **5 distinct apps/packages**:
    1. `com.example.NativeArmApp` (`arm64`, `native_arm64`, `provider_count: 3` across `/Applications` + `pkgutil` + `codesign_inspect`, `signed_developer_id`, `notarized: true`).
    2. `com.example.UniversalEditor` (`universal` `["arm64", "x86_64"]`, `translated_by_rosetta: false` -> `native_universal_arm64_slice`).
    3. `com.example.UniversalPluginHost` (`universal` `["arm64", "x86_64"]`, `translated_by_rosetta: true` -> `rosetta2_universal_x86_64_forced`).
    4. `com.example.IntelOnlyTool` (`x86_64`, `translated_by_rosetta: true` -> `rosetta2_translated_x86_64`, `provider_count: 2` with `codesign_inspect`, `notarized: false`).
    5. `com.example.CliToolkit` (`arm64`, `native_arm64` via `pkgutil_receipts`).
  - `app_bundle_plist:~/Applications` -> `denied` (`tcc_fda_not_granted`), retained explicitly; `homebrew_cask:homebrew_local_cellar` -> `unavailable`.
- **Expected Result:** `status: "partial"`, `counts_as_pass: true`, `observation.quality.state == "partial"`, `observation` conforms to `schemas/observations/v1.json` (`catalog_id: null`, `match_confidence: null`), `hardware_catalog.admissible: true`, `software_catalog.admissible: true`.

### 2.2 Positive Case B — `macOS Intel` Standard User (`mac-intel-std-user-positive`)

- **Host Context:** `platform_system: "Darwin"`, `platform_machine: "x86_64"`, `host_profile: "macos-intel"`, `privilege_mode: "standard_user"`, `elevated: false`, signed Developer ID collector.
- **Architecture & Signing Correlation:**
  - `sysctl_mib:hw_machdep` (`MacBookPro16,1`, `x86_64`, `hw.optional.arm64: 0`), `iokit_registry`, and `system_profiler_readonly` resolve independently as `host_architecture: "x86_64"` (`os_arch: "darwin/x86-64"`).
  - `com.example.IntelWorkstationApp` (`x86_64` -> `native_x86_64`, `provider_count: 2` across `/Applications` + `codesign_inspect`), `com.example.UniversalEditor` (`universal` -> `native_universal_x86_64_slice`), and `com.example.CliToolkit` (`x86_64` -> `native_x86_64`) correlate into **3 distinct apps/packages**.
- **Expected Result:** `status: "complete"`, `counts_as_pass: true`, `observation.quality.state == "observed"`.

## 3. Missing, Conflicting, and Unauthorized Input Cases

| Case ID | Condition | Observed Output |
| --- | --- | --- |
| `mac-arm64-rosetta-absent-x64-app` | Apple Silicon with `rosetta2_installed: false` and `x86_64` app | `execution_mode: "unrunnable_rosetta2_absent"`, `rosetta_status: "rosetta2_not_installed"` |
| `mac-intel-empty-apps-observed` | Empty `/Applications` and `pkgutil_receipts` lists (`[]`) | `provider_status: "observed_empty"`, `status: "complete"`; never infers uninstallation |
| `mac-arm64-partial-missing-fields` | `hw.physicalcpu: null`, `kern.osversion: null` | `provider_status: "partial"`, explicit `missing_fields`, never coerced to `0` or `false` |
| `mac-arm64-all-providers-denied-unavailable` | All providers return `entitlement_absent`, `tcc_fda_not_granted`, or `ENOENT` | `status: "unknown"`, `counts_as_pass: false`, `elevated_attempted: false`, `prompt_attempted: false` |
| `mac-arm64-conflicting-arch` | `macos-apple-silicon` host receives `hw.machine: "x86_64"` | `status: "conflicting"`, `quality.state: "conflicting"`, `hardware_catalog.admissible: false` |
| `mac-intel-rosetta-conflict` | `macos-intel` host receives `translated_by_rosetta: true` | `status: "conflicting"`, `rosetta_conflict: true`, excluded from `software_catalog` |
| `mac-arm64-app-version-conflict` | `/Applications` (`1.4.0`) vs `pkgutil_receipts` (`2.0.0`) mismatch | `status: "conflicting"`, `version_conflict: true`, conflicting entry excluded from `software_catalog` |
| `mac-rejected-forbidden-entitlement` | `com.apple.security.cs.disable-library-validation` present | `status: "rejected"`, `counts_as_pass: false`, `code: "forbidden_entitlement"` |
| `mac-rejected-unsigned-collector` | `signed: false`, `signing_type: "adhoc"` | `status: "rejected"`, `counts_as_pass: false`, `code: "untrusted_signing_posture"` |
| `mac-arm64-malformed-provider-reply` | Non-list `packages` payload | `status: "malformed"`, `counts_as_pass: false` |
| `mac-unsupported-non-darwin-os` | `platform_system: "Linux"` | `status: "unsupported"`, `counts_as_pass: false` |
| `mac-unsupported-forbidden-provider` | `osascript_exec` requested | `status: "unsupported"`, `counts_as_pass: false` |
| `mac-rejected-passive-violation` | `tcc_prompt: true` / compute/write/escalation verb | `status: "rejected"`, `counts_as_pass: false`, fail closed |
| `mac-rejected-secret-present` | Credential-bearing key (`api_key`) | `status: "rejected"`, secret never echoed |

## 4. Honesty Boundary and Unresolved Inputs

- Offline verification runs at tier `F0` (`evidence_grade: "offline-synthetic"`, `actual_environment: "offline"`).
- Gate status: `F0` offline evidence is on file ("F0 verified" is defined in section 3 of the gate record). `F2`/`F3` verification is not done and stays open. The applicable release gate for a release that claims this platform is the `PLAT-MACOS` row of the gate matrix (`F3`). [gap] Owner decision: whether this work package may close on its acceptance criteria before the `PLAT-MACOS` gate is met. See the [gate record](UAD-E11-WP23-WP29-gate-record.md).
- `project/platform-matrix.yaml` retains `status: "not-yet-verified"` and `evidence: null` for both `macOS Intel` and `macOS Apple Silicon` until separately approved isolated `F3` lab host receipts are collected.
- Cross-architecture parity promotion (`macOS Intel` <-> `macOS Apple Silicon`) fails closed (`cross_arch_parity_forbidden`).
