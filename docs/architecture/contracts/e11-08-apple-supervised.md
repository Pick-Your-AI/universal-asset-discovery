# E11-08 - Apple Supervised Enrollment Capability Qualification Contract

Status: Accepted initial contract for `UAD-E11-WP08-T01` ([#779](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/779))

Parent: `UAD-E11-WP08` ([#763](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/763)) - native children: fixtures #801, contract verification #802. Depends on `UAD-E11-WP07-T01` ([#778](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/778), [`e11-07-apple-mdm.md`](./e11-07-apple-mdm.md)).

## 1. Purpose and scope

This contract defines how `collectors/apple/supervised/` qualifies Apple MDM
inventory capabilities for an exact query (`DeviceInformation`,
`InstalledApplicationList`, `SecurityInfo`) and exact OS (`platform`,
`os_version`) against an authoritative `PermissionRecord`.

Core invariants:

1. **Authoritative permission selection**: Supervised-only fields are selected
   only when an active, non-revoked, non-expired `PermissionRecord` proves
   `enrollment_mode == "supervised"` with an approved supervision proof and
   consistent payload attestation (`IsSupervised: true`).
2. **Fail-closed unknown supervision**: Unknown, unverified, unmanaged,
   expired, or revoked supervision fails closed, selects zero supervised-only
   fields, and redacts any unexpected supervised fields by name only.
3. **Exact query and OS qualification**: Fields that belong to a different
   Apple OS (for example, `IsMultiUser` on iOS or `FDE_Enabled` on iPadOS) or
   require a newer OS version (for example, `IsMultiUser` on iPadOS 9.2 or
   `RemoteDesktopEnabled` on macOS 10.14.3) are classified in
   `unsupported_for_os_fields` and never retained.
4. **Zero device control**: Even under proven supervision, commands outside the
   passive read-only inventory allowlist (including `ActivationLockBypassCode`,
   `EnableLostMode`, `EraseDevice`, `DeviceLock`, and `InstallProfile`) are
   refused (`zero_device_control_commands: true`, ADR 0002).
5. **Three-collections boundary**: Unit identifiers, enrollment identifiers,
   permission records, and unit-scoped supervision/security states remain
   strictly inside `user_data`; `catalog_projection()` admits only
   `catalog_safe` product and software metadata.

Implementation:
`collectors/apple/supervised/e11_wp08_supervised_policy.py`,
`collectors/apple/supervised/e11_wp08_apple_supervised.py`.
Fixture: `collectors/apple/supervised/fixtures.json`.
Contract tests: `tests/contracts/test_e11_wp08_qualify_supervised_enrollment_ca.py`.

## 2. Pinned platform/API reference

Pinned upstream documentation, read **2026-12-06 UTC**:

- Apple Device Management: https://developer.apple.com/documentation/devicemanagement
- About Device Supervision: https://support.apple.com/guide/deployment/about-device-supervision-dep1d89f0bff/web
- User Enrollment and MDM: https://support.apple.com/guide/deployment/user-enrollment-and-device-management-dep23db2037d/web
- `DeviceInformation`: https://developer.apple.com/documentation/devicemanagement/deviceinformationcommand
- `InstalledApplicationList`: https://developer.apple.com/documentation/devicemanagement/installedapplicationlistcommand
- `SecurityInfo`: https://developer.apple.com/documentation/devicemanagement/securityinfocommand

`project/platform-matrix.yaml` marks `macOS Intel`, `macOS Apple Silicon`,
`iPhone`, and `iPad` all `not-yet-verified` with `evidence: null`. This
contract records offline capability qualification only and does not upgrade any
platform matrix entry.

Non-project Apple platforms (`tvOS`, `watchOS`, `visionOS`, `mac_catalyst`) fail
closed with `outside_project_platform_matrix`.

## 3. Authoritative permission record and fail-closed rules

`PermissionRecord` lives in `user_data` and binds `(tenant_id, device_id,
enrollment_id, platform, os_version)` to lifecycle and proof metadata:

- `enrollment_mode`: `supervised`, `device_enrolled_unsupervised`,
  `byod_user_enrollment`, `unmanaged`, or `unknown`.
- `permission_state`: `active`, `unverified`, `revoked`, `expired`, or `unknown`.
- `supervision_proven`: `true`, `false`, or `null`.
- `supervision_proof`: `ade_dep_profile`, `apple_configurator_supervision`,
  `mdm_device_information_attested`, `none`, `unverified`, `revoked`, or `unknown`.
- `issued_at`, `verified_at`, `expires_at`, `revoked_at`, `revocation_reason`.
- `passive_only: true` and `compute_opt_in_granted: false` (ADR 0002).

`revoke_permission(permission, revoked_at=..., reason=...)` transitions a
record terminally to `permission_state = "revoked"`, `supervision_proven = false`,
and `supervision_proof = "revoked"`.

<!-- BEGIN PERMISSION DISPOSITION TABLE -->
| enrollment_mode | permission_state & proof | supervised_only allowed | disposition | reason |
|---|---|---|---|---|
| `supervised` | `active` + proven (`ade_dep_profile` / `apple_configurator_supervision` / `mdm_device_information_attested`) | yes (exact OS-qualified) | `complete` (or `partial`) | `none` |
| `supervised` | `active` + `IsSupervised: false` contradiction | no (fail closed) | `denied` | `supervision_contradiction` |
| `device_enrolled_unsupervised` | `active` + `supervision_proven: false` | no (`supervised_only` excluded) | `complete` (non-supervised fields only) | `requires_supervision` |
| `byod_user_enrollment` | `active` + `ManagedAppsOnly=true` | no (`supervised_only` + hardware IDs withheld) | `partial` / `complete` | `byod_not_supervised` |
| `supervised` | `revoked` (or `revoked_at` set) | no (terminal fail closed) | `denied` | `enrollment_revoked` |
| `supervised` | `expired` (or `queried_at >= expires_at`) | no (fail closed) | `denied` | `permission_expired` |
| `supervised` / any | `unverified` (or `verified_at: null`) | no (fail closed) | `denied` | `unverified_enrollment` |
| `unmanaged` | any | no (fail closed) | `unsupported` | `unmanaged_device` |
| `unknown` / missing proof | `unknown` / `supervision_proven: null` | no (fail closed) | `unsupported` | `unknown_supervision_fail_closed` |
<!-- END PERMISSION DISPOSITION TABLE -->

Cross-tenant or cross-device mismatches (`permission_scope_mismatch`) and
platform/OS mismatches (`os_context_mismatch`) also fail closed as `denied`.
If an active supervised permission record receives a `DeviceInformation`
response with `IsSupervised: false` (or an unsupervised/BYOD permission record
receives `IsSupervised: true`), evaluation fails closed with `denied` and
`supervision_contradiction`.

## 4. Exact query and OS capability matrix

Base MDM inventory command minimums inside project scope:

| Command | iOS minimum | iPadOS minimum | macOS minimum |
|---|---|---|---|
| `DeviceInformation` | `4.0` | `4.0` | `10.7` |
| `InstalledApplicationList` | `5.0` | `5.0` | `10.7` |
| `SecurityInfo` | `4.0` | `4.0` | `10.7` |

Every retained response field is qualified by `(command, enrollment_tier,
platform, min_os_version, collection)`:

<!-- BEGIN CAPABILITY MATRIX TABLE -->
| command | field | enrollment tier | ios min | ipados min | macos min | collection |
|---|---|---|---|---|---|---|
| DeviceInformation | `IsActivationLockEnabled` | `supervised_only` | 7.0 | 7.0 | 10.15 | `user_data` |
| DeviceInformation | `IsActivationLockSupported` | `supervised_only` | 7.0 | 7.0 | 10.15 | `user_data` |
| DeviceInformation | `IsMultiUser` | `supervised_only` | unsupported | 9.3 | unsupported | `user_data` |
| DeviceInformation | `IsMDMLostModeEnabled` | `supervised_only` | 9.3 | 9.3 | unsupported | `user_data` |
| DeviceInformation | `IsDeviceLocatorServiceEnabled` | `supervised_only` | 7.0 | 7.0 | unsupported | `user_data` |
| DeviceInformation | `SerialNumber` | `device_enrolled` | 4.0 | 4.0 | 10.7 | `user_data` |
| DeviceInformation | `UDID` | `device_enrolled` | 4.0 | 4.0 | 10.7 | `user_data` |
| DeviceInformation | `IMEI` | `device_enrolled` | 4.0 | 4.0 | unsupported | `user_data` |
| DeviceInformation | `MEID` | `device_enrolled` | 4.0 | 4.0 | unsupported | `user_data` |
| DeviceInformation | `WiFiMAC` | `device_enrolled` | 4.0 | 4.0 | 10.7 | `user_data` |
| DeviceInformation | `BluetoothMAC` | `device_enrolled` | 4.0 | 4.0 | 10.7 | `user_data` |
| DeviceInformation | `EthernetMAC` | `device_enrolled` | unsupported | 14.0 | 10.7 | `user_data` |
| DeviceInformation | `IsSupervised` | `byod_permitted` | 6.0 | 6.0 | 10.15 | `user_data` |
| DeviceInformation | `DeviceName` | `byod_permitted` | 4.0 | 4.0 | 10.7 | `user_data` |
| DeviceInformation | `HostName` | `byod_permitted` | unsupported | unsupported | 10.7 | `user_data` |
| DeviceInformation | `LocalHostName` | `byod_permitted` | unsupported | unsupported | 10.7 | `user_data` |
| DeviceInformation | `ModelName` | `byod_permitted` | 4.0 | 4.0 | 10.7 | `catalog_safe` |
| DeviceInformation | `Model` | `byod_permitted` | 4.0 | 4.0 | 10.7 | `catalog_safe` |
| DeviceInformation | `ModelNumber` | `byod_permitted` | 4.0 | 4.0 | 10.7 | `catalog_safe` |
| DeviceInformation | `ProductName` | `byod_permitted` | 4.0 | 4.0 | 10.7 | `catalog_safe` |
| DeviceInformation | `OSVersion` | `byod_permitted` | 4.0 | 4.0 | 10.7 | `catalog_safe` |
| DeviceInformation | `BuildVersion` | `byod_permitted` | 4.0 | 4.0 | 10.7 | `catalog_safe` |
| DeviceInformation | `SupplementalBuildVersion` | `byod_permitted` | 16.0 | 16.0 | 13.0 | `catalog_safe` |
| DeviceInformation | `SupplementalOSVersionExtra` | `byod_permitted` | 16.0 | 16.0 | 13.0 | `catalog_safe` |
| DeviceInformation | `IsAppleSilicon` | `byod_permitted` | unsupported | unsupported | 11.0 | `catalog_safe` |
| DeviceInformation | `SystemIntegrityProtectionEnabled` | `byod_permitted` | unsupported | unsupported | 10.15 | `user_data` |
| DeviceInformation | `DeviceCapacity` | `byod_permitted` | 4.0 | 4.0 | 10.7 | `user_data` |
| DeviceInformation | `AvailableDeviceCapacity` | `byod_permitted` | 4.0 | 4.0 | 10.7 | `user_data` |
| DeviceInformation | `HasBattery` | `byod_permitted` | 14.0 | 14.0 | 11.0 | `user_data` |
| InstalledApplicationList | `Identifier` | `byod_permitted` | 5.0 | 5.0 | 10.7 | `catalog_safe` |
| InstalledApplicationList | `Name` | `byod_permitted` | 5.0 | 5.0 | 10.7 | `catalog_safe` |
| InstalledApplicationList | `Version` | `byod_permitted` | 5.0 | 5.0 | 10.7 | `catalog_safe` |
| InstalledApplicationList | `ShortVersion` | `byod_permitted` | 5.0 | 5.0 | 10.7 | `catalog_safe` |
| InstalledApplicationList | `BundleSize` | `byod_permitted` | 5.0 | 5.0 | 10.7 | `user_data` |
| InstalledApplicationList | `DynamicSize` | `byod_permitted` | 5.0 | 5.0 | 10.7 | `user_data` |
| InstalledApplicationList | `IsValidated` | `byod_permitted` | 5.0 | 5.0 | 10.7 | `user_data` |
| InstalledApplicationList | `IsAppClip` | `supervised_only` | 14.0 | 14.0 | unsupported | `user_data` |
| InstalledApplicationList | `Source` | `byod_permitted` | 16.0 | 16.0 | 13.0 | `catalog_safe` |
| SecurityInfo | `PasscodePresent` | `byod_permitted` | 4.0 | 4.0 | 10.7 | `user_data` |
| SecurityInfo | `PasscodeCompliant` | `byod_permitted` | 4.0 | 4.0 | 10.7 | `user_data` |
| SecurityInfo | `PasscodeCompliantWithProfiles` | `byod_permitted` | 4.0 | 4.0 | 10.7 | `user_data` |
| SecurityInfo | `HardwareEncryptionCaps` | `device_enrolled` | 4.0 | 4.0 | unsupported | `user_data` |
| SecurityInfo | `FDE_Enabled` | `device_enrolled` | unsupported | unsupported | 10.7 | `user_data` |
| SecurityInfo | `SystemIntegrityProtectionEnabled` | `device_enrolled` | unsupported | unsupported | 10.12 | `user_data` |
| SecurityInfo | `AuthenticatedRootVolumeEnabled` | `device_enrolled` | unsupported | unsupported | 11.0 | `user_data` |
| SecurityInfo | `RemoteDesktopEnabled` | `supervised_only` | unsupported | unsupported | 10.14.4 | `user_data` |
<!-- END CAPABILITY MATRIX TABLE -->

Any field present in a response that is not in `selected_fields` (such as
`PushToken`, `ActivationLockBypassCode`, `FDE_PersonalRecoveryKeyCMS`,
`BootstrapToken`, `Path`, or out-of-scope supervised/OS fields) is dropped by
value and recorded by key name only in `redacted_fields`.

## 5. Replay cases

<!-- BEGIN CASE TABLE -->
| case | command | platform | os_version | enrollment | state | supervised_allowed | status |
|---|---|---|---|---|---|---|---|
| `supervised-ios-device-information` | DeviceInformation | ios | 18.2 | supervised | active | true | complete |
| `supervised-ipados-shared-ipad-device-information` | DeviceInformation | ipados | 18.2 | supervised | active | true | complete |
| `supervised-macos-security-info` | SecurityInfo | macos | 15.1 | supervised | active | true | complete |
| `supervised-ios-installed-applications` | InstalledApplicationList | ios | 18.2 | supervised | active | true | complete |
| `device-unsupervised-ios-excludes-supervised-fields` | DeviceInformation | ios | 18.2 | device_enrolled_unsupervised | active | false | partial |
| `byod-ipados-withholds-supervised-and-hardware` | DeviceInformation | ipados | 18.2 | byod_user_enrollment | active | false | partial |
| `unmanaged-ios-fails-closed` | DeviceInformation | ios | 18.2 | unmanaged | active | false | unsupported |
| `unverified-supervised-ios-fails-closed` | DeviceInformation | ios | 18.2 | supervised | unverified | false | denied |
| `unknown-supervision-fails-closed` | DeviceInformation | ios | 18.2 | unknown | unknown | false | unsupported |
| `revoked-supervised-ios-fails-closed` | DeviceInformation | ios | 18.2 | supervised | revoked | false | denied |
| `expired-supervised-ios-fails-closed` | DeviceInformation | ios | 18.2 | supervised | active | false | denied |
| `contradiction-supervised-payload-false-fails-closed` | DeviceInformation | ios | 18.2 | supervised | active | false | denied |
| `os-boundary-ipados-pre-multiuser` | DeviceInformation | ipados | 9.2 | supervised | active | true | partial |
| `os-boundary-macos-pre-remote-desktop` | SecurityInfo | macos | 10.14.3 | supervised | active | true | partial |
| `unsupported-device-control-supervised-command` | ActivationLockBypassCode | ios | 18.2 | supervised | active | false | unsupported |
| `unsupported-non-project-os-tvos` | DeviceInformation | tvos | 18.2 | supervised | active | false | unsupported |
<!-- END CASE TABLE -->

## 6. Privacy and collection boundaries

- `PermissionRecord` (`permission_record_id`, `tenant_id`, `device_id`,
  `enrollment_id`), hardware serials, UDIDs, IMEIs, MEIDs, MAC addresses, and
  supervision/security state flags belong strictly to `user_data`.
- `catalog_projection(record)` emits only `catalog_safe` hardware product
  identity, OS build metadata, and software package identity, and raises
  `SupervisedContractError` if any `user_data_only` field would leak.
- No live MDM server, APNs push certificate, or real device record is used; all
  fixtures are labeled `"synthetic": true` with `EXAMPLE-*` placeholders.

## 7. Executable contract and tests

```text
PYTHONPATH=packages pytest -p no:cacheprovider -q tests/contracts/test_e11_wp08_qualify_supervised_enrollment_ca.py
```

The offline Python 3.12+ stdlib-only suite verifies:

- All synthetic supervised, device-unsupervised, BYOD, unmanaged, unverified,
  unknown, revoked, expired, contradiction, and OS-boundary replay cases.
- Dynamic revocation transition (`revoke_permission`) from active supervised
  to revoked, confirming supervised-only fields are immediately blocked and
  redacted.
- Exact query + OS boundary qualification (`ios`, `ipados`, `macos`, version
  thresholds, non-project platforms, and device-control command refusal).
- Three-collections isolation (`catalog_projection` excludes all `user_data`
  identifiers and supervised state fields).
- Fail-closed validation of malformed `PermissionRecord`, `QueryContext`,
  responses, and fixture documents, plus code-to-doc table synchronization.

## 8. Deferred and unexercised

- Live APNs / Apple MDM enrollment lab verification (`F3-approved-native` receipt).
- Native children #801 and #802 own `tests/fixtures/uad/e11/apple/supervised/`
  and `tests/contracts/uad/e11/apple/supervised/`.
