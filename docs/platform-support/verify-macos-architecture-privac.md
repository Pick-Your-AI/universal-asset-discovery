# UAD-E18-WP14-T01 — Verify macOS Architecture and Privacy-Limited Visibility

- **Work items:** [UAD-E18-WP14-T01 (#1356)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1356) · parent [UAD-E18-WP14 (#1335)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1335) · subtask [UAD-E18-WP14-T01-ST01 (#1378)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1378)
- **Executable verifier & contract tests:** [`tests/contracts/e18_wp14_verify_macos_architecture_privac.py`](../../tests/contracts/e18_wp14_verify_macos_architecture_privac.py) · [`tests/contracts/test_e18_wp14_verify_macos_architecture_privac.py`](../../tests/contracts/test_e18_wp14_verify_macos_architecture_privac.py)
- **Synthetic fixture:** [`tests/fixtures/platform-support/e18-wp14-macos-inventory-surface.json`](../../tests/fixtures/platform-support/e18-wp14-macos-inventory-surface.json)

This specification defines the offline synthetic verification contract for macOS inventory fixture receivers covering **signed/sandboxed macOS inventory APIs**, **Apple Silicon vs. Intel architecture-specific views**, **privacy-denied / absent Full Disk Access & privileged authorization boundaries (`ST01`)**, and **separately approved `F3-approved-native` runner requirements**.

All execution in this contract is 100% offline with Python 3.12+ stdlib and synthetic fixtures only. Live devices, production credentials, and real unit serial numbers are prohibited.

---

## 1. Pinned Upstream Inputs

<!-- BEGIN pinned-inputs -->
| Artifact Path | Purpose | SHA-256 Digest |
| --- | --- | --- |
| [`docs/architecture/three-collections.md`](../architecture/three-collections.md) | Three PostgreSQL schemas (`user_data`, `hardware_catalog`, `software_catalog`) and canonical envelope | `sha256:384c479961941709c692fffdb858b4394788a87c440ce097c9b04bdd3eebabd6` |
| [`docs/architecture/platform-support.md`](../architecture/platform-support.md) | Platform support vocabulary and non-parity rules | `sha256:7af3237b6866761b262e5b125421c34af01d3ddf58f9b868e967282a3660a5a6` |
| [`docs/platform-support/capabilities.md`](capabilities.md) | Platform capability matrix verification rules | `sha256:92f202d4f8667921b6f2be3d75a724292eca15f04fa30813e3c03042af4054a2` |
| [`docs/quality/strategy.md`](../quality/strategy.md) | Fixture tiers `F0`-`F3`, evidence grades, negative controls, and `not_run` rules | `sha256:f4c434c540277cff89c563a13b9742772bade2d5316f93cc34dc493ac78aa9d6` |
| [`project/platform-matrix.yaml`](../../project/platform-matrix.yaml) | Authoritative `macOS Intel` & `macOS Apple Silicon` `not-yet-verified` baseline | `sha256:d5e86199e2d2234652c7e535f062c565ee944ead73a9c2b45bfb4e5e4061e4f8` |
| [`schemas/observations/v1.json`](../../schemas/observations/v1.json) | Observation envelope v1 schema held in `user_data` | `sha256:c7147eea501400f31445486aa0264b14b460fb93c7e19858c33b109c35a9c417` |
| [`collectors/apple/mdm/apple_mdm_policy.py`](../../collectors/apple/mdm/apple_mdm_policy.py) | Apple MDM read-only inventory allowlist and `user_data` admission rules | `sha256:9fb105a947d5333b20481d2675970e557bb4cc26d5af132f868876ed5b7a927c` |
| [`collectors/osquery/osquery-integration/osquery_policy.py`](../../collectors/osquery/osquery-integration/osquery_policy.py) | Pinned osquery `5.14.1` read-only table allowlist (`specs/darwin/apps.table`, etc.) | `sha256:8e4a798845e68c82d2f2e85a5dcc21a2512887ca75a93881579188cd52f47fc8` |
| [`packages/uad_platform/platform_abstraction.py`](../../packages/uad_platform/platform_abstraction.py) | Read-only `ServiceAdapter`, `PrivilegeGuard`, and escalation/shell refusal contract | `sha256:c9e31d55b7a359daf788082f5edd47e682919a7aaee387afeeb68f9d3169d448` |
<!-- END pinned-inputs -->

---

## 2. Architecture-Specific Views and Coverage Grade Retention

`project/platform-matrix.yaml` tracks `macOS Intel` (`darwin/x86-64`) and `macOS Apple Silicon` (`darwin/arm64`) independently with `status: "not-yet-verified"` and `evidence: null`. Neither architecture inherits verification or capability parity from the other.

<!-- BEGIN architecture-views -->
| Architecture Key | Platform Matrix Name | `os_arch` | `IsAppleSilicon` | `cpu_type` | Translation View | Local Synthetic Coverage Grade | Native Matrix Status |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `macos-apple-silicon` | `macOS Apple Silicon` | `darwin/arm64` | `true` | `arm64` | `arm64` native, `universal` (`arm64+x86_64`), or `rosetta2` (`x86_64` translated) explicitly tagged | `F0-synthetic-offline` / `F1-replay-golden` | `not-yet-verified` |
| `macos-intel` | `macOS Intel` | `darwin/x86-64` | `false` | `x86_64` | `x86_64` native only (`rosetta2` translation query is `unsupported_for_architecture`) | `F0-synthetic-offline` / `F1-replay-golden` | `not-yet-verified` |
<!-- END architecture-views -->

### Retention Invariants

1. **Standard, Empty, and Privacy-Denied Consistency:** Across `standard`, `empty`, and `privacy_denied` / `entitlement_absent` responses, every record preserves its exact `architecture` (`macos-apple-silicon` or `macos-intel`), `os_arch` (`darwin/arm64` or `darwin/x86-64`), and `coverage_grade` (`F0-synthetic-offline` or `F1-replay-golden`).
2. **No Cross-Architecture Collapse:** Apple Silicon inputs never degrade to `darwin/x86-64` and Intel inputs never promote to `darwin/arm64`; Rosetta 2 translated binaries on Apple Silicon keep `host_arch: "darwin/arm64"` alongside `binary_arch: "x86_64"` and `translated_by_rosetta: true`.
3. **No Empty-Inventory Uninstall Inference:** An empty `InstalledApplicationList: []` or empty `osquery` `apps` table response classifies as `empty` (`accepted_empty`), preserving `architecture` and `coverage_grade` without inferring uninstalls.

---

## 3. Privacy-Limited Visibility, Absent Entitlements (`ST01`), and Non-Escalation

Under **UAD-E18-WP14-T01-ST01 (#1378)**, full-disk access (`tcc_full_disk_scope`) and privileged authorizations (`privileged_authorization_present: false`, restricted app-sandbox entitlements) are explicitly absent in tests.

<!-- BEGIN privacy-entitlement-boundaries -->
| Receiver Surface | Response / Auth Condition | Outcome Classification | Missingness & Unknown Representation | Non-Escalation Guarantee |
| --- | --- | --- | --- | --- |
| `sandboxed_macos_api` | Full Disk Access / TCC denied (`tcc_fda_not_granted`) | `privacy_denied` (`os_permission_limited`) | `tcc_full_disk_scope` and user-protected path fields stay explicit `null` with `value_state: "unavailable"`, `permission_state: "denied"` | `prompt_attempted: false`, `privilege_modified: false`, `escalation_attempted: false` |
| `sandboxed_macos_api` | Signed sandboxed bundle without privileged helper entitlement (`entitlement_absent`) | `entitlement_absent` (`os_permission_limited`) | Privileged fields (`secure_token_users`, `system_audit_logs`, `privileged_ioreg_properties`) stay explicit `null` with `value_state: "unavailable"`, `permission_state: "restricted"` | Zero authorization dialogs (`NSAlert`/`AuthorizationExecuteWithPrivileges` absent), zero `PrivilegeSnapshot` mutation |
| `osquery_darwin` | Unprivileged `apps` / `system_info` with TCC FDA absent | `privacy_denied` (`os_permission_limited`) | `user_home_apps: null`, `tcc_full_disk_scope: null`; never coerced to `false` or `0` | Zero `sudo`, zero shell fallback, zero live `osqueryd` launch |
| `apple_mdm` | `Error` (`ErrorChain`), `NotNow`, `Idle`, or `byod_user_enrollment` | `denied` / `deferred` / `partial` | Hardware IDs withheld on BYOD (`hardware_identifiers_withheld`); `Error` parses zero payload fields | `zero_device_control_commands: true`; zero MDM push or privilege prompt |
| `osquery_darwin` / `apple_mdm` / `architecture_view` | `rpm_packages` / `deb_packages` on macOS, `EraseDevice`, `unknown` enrollment, or Rosetta on Intel | `unsupported` (`unsupported_for_os` / `device_control_or_unknown_command` / `unsupported_for_architecture`) | Explicitly recorded in `unsupported_reasons`; `counts_as_pass: false` | Fail closed pre-payload; zero fallback probes |
<!-- END privacy-entitlement-boundaries -->

---

## 4. Three-Collection Separation & Passive Discovery Boundary

- **`user_data`:** Owns tenant/user identities (`tenant_id`, `device_id`, `observation_id`), unit identifiers (`SerialNumber`, `UDID`, `WiFiMAC`, `BluetoothMAC`, `EthernetMAC`, `EnrollmentID`), raw payloads, redacted field lists (`PushToken`, FileVault recovery keys, bootstrap tokens), and explicit `quality` / `missing_fields` markers conforming to [`schemas/observations/v1.json`](../../schemas/observations/v1.json).
- **`hardware_catalog` & `software_catalog`:** Admit only tenant-free, unit-free product/release metadata (`ModelName`, `Model`, `ProductName`, `IsAppleSilicon`, app `Identifier`, `Name`, `Version`, `ShortVersion`, `Source`). Any unit identifier entering catalog projection is rejected fail-closed (`catalog_unit_leak`).
- **Passive Discovery Only:** `passive_discovery_only: true`, `compute_opt_in_granted: false`, `zero_device_control_commands: true`. BOINC/Folding@home workload starts, MDM device-control commands, and service start/stop/restart calls fail closed.

---

## 5. Signed Native Runner Requirements (`F3-approved-native`, Separate from Offline Synthetic)

Offline `F0`/`F1` synthetic runs **never** satisfy `F3-approved-native` host qualification (`operational_approval_granted: false`, `native_receipt_present: false`). Promoting either `macOS Apple Silicon` or `macOS Intel` out of `not-yet-verified` in `project/platform-matrix.yaml` requires a separately approved isolated `F3` native run satisfying every requirement below:

<!-- BEGIN signed-native-runner-requirements -->
| Requirement ID | Scope | Mandatory Constraint | Offline Synthetic Status |
| --- | --- | --- | --- |
| `F3-MAC-SIGN-01` | Code Signing & Notarization | Native collector binary/app bundle must be signed with an approved Apple Developer ID Application certificate and notarized (hardened runtime enabled, zero ad-hoc unsigned execution) | `not_run` offline (`F0`/`F1` fixture only) |
| `F3-MAC-ENT-02` | Sandboxed / Entitlement Boundary | Entitlements are restricted to explicit read-only inventory entitlements (`com.apple.security.app-sandbox` where applicable); zero `com.apple.security.cs.disable-library-validation` or root helper escalation | `not_run` offline; absent entitlements tested via `ST01` fixtures |
| `F3-MAC-TCC-03` | TCC / Full Disk Access Posture | Both FDA-absent (`os_permission_limited`) and approved-scope test profiles must be verified on an isolated lab Mac without triggering interactive user permission prompts or TCC database mutation | `not_run` offline; synthetic TCC denial verified |
| `F3-MAC-ARCH-04` | Independent Apple Silicon & Intel Hosts | Separate isolated lab hardware for `darwin/arm64` (native + Rosetta 2 translation observation) and `darwin/x86-64` (native Intel); zero cross-architecture parity assumption | `not_run` offline; independent synthetic views retained |
| `F3-MAC-MDM-05` | Enrolled Apple MDM Lab Scope | Separate supervised and BYOD User Enrollment macOS test hosts in an isolated MDM lab (zero production tenant enrollment, zero live APNs push outside isolated lab) | `not_run` offline; synthetic MDM replay verified |
| `F3-MAC-GATE-06` | Evidence Grade & Matrix Update | Only an independent human review of fresh (`<= 30` days) `approved-native-host` receipts may update `project/platform-matrix.yaml` from `not-yet-verified` | `missing` (`evidence: null`, `operational_approval_granted: false`) |
<!-- END signed-native-runner-requirements -->

---

## 6. Offline Verification

Run the contract suite, repository artifact validator, and pre-flight audit from `<worktree>`:

```bash
cd <worktree>
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e18_wp14_verify_macos_architecture_privac.py
python3 -B scripts/validation/validate_artifacts.py
python3 -B /tmp/uad-preflight-audit.py <worktree> main
```
