# E11-09 - Apple User Enrollment (BYOD) Privacy Boundary Contract

Status: Accepted initial contract for `UAD-E11-WP09-T01` ([#780](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/780))

Parent: `UAD-E11-WP09` ([#764](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/764)) — native children: fixtures #803 (`ST01`), contract verification #804 (`ST02`).
Upstream dependency: `UAD-E11-WP07-T01` ([#778](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/778)) · [`docs/architecture/contracts/e11-07-apple-mdm.md`](e11-07-apple-mdm.md).

## 1. Purpose and scope

This contract defines how `collectors/apple/byod/` enforces the Apple User
Enrollment (BYOD) privacy boundary **before** any inventory record enters
persistence:

1. **Management-scoped inventory only**: Only explicitly management-scoped
   inventory (`byod_user_enrollment`, verified User Enrollment proof,
   `ManagedAppsOnly=true` and `IsManaged=true` for applications) is persisted
   to `user_data`.
2. **Pre-persistence discard (never post-persistence masking)**: Personal
   application lists, personal/unmanaged app entries, personal Apple IDs, and
   device-level identifiers outside BYOD policy (`UDID`, `SerialNumber`, `IMEI`,
   `MEID`, `WiFiMAC`, `BluetoothMAC`, `EthernetMAC`, `ICCID`, `EID`,
   `HardwareUUID`, `PushToken`, `UserLongName`, recovery keys) are discarded
   **before** constructing the persisted `user_data` record (`storage_stage:
   "pre_persistence_filtered"`, `post_persistence_masking_used: false`).
3. **Fail-closed enrollment proof**: Absent, unverified, expired, revoked,
   mismatched, or removed User Enrollment proof denies ingestion with zero
   persisted records (`persistence_allowed: false`, `persisted_record: null`).
4. **Managed removal**: Removal of User Enrollment purges previously stored
   management-scoped inventory for that `(tenant_id, enrollment_id)` and rejects
   subsequent collection (`enrollment_removed`) without touching personal data.
   Managed app removal within an active enrollment updates the managed-app scope
   without inferring whole-device uninstallation.

Implementation: `collectors/apple/byod/e11_wp09_apple_byod_policy.py`,
`collectors/apple/byod/e11_wp09_apple_byod.py`.
Synthetic fixture: `collectors/apple/byod/e11_wp09_fixtures.json`.
Contract tests: `tests/contracts/test_e11_wp09_enforce_apple_user_enrollment_pr.py`.

## 2. Pinned upstream reference and platform matrix

Pinned Apple documentation, read **2026-12-06 UTC**:
- [Apple Device Management](https://developer.apple.com/documentation/devicemanagement)
- [User Enrollment and MDM](https://support.apple.com/guide/deployment/user-enrollment-and-device-management-dep23db2037d/web)
- [Apple Platform Deployment](https://support.apple.com/guide/deployment/intro-to-apple-device-management-depc0aadd3fe/web)

`project/platform-matrix.yaml` marks `macOS Intel`, `macOS Apple Silicon`,
`iPhone`, and `iPad` as `not-yet-verified` with `evidence: null`. This
contract and its offline synthetic suite enforce the privacy boundary without
upgrading `platform_matrix_status`.

## 3. Passive discovery and zero device control

Only the three read-only inventory commands (`DeviceInformation`,
`InstalledApplicationList`, `SecurityInfo`) are accepted. Any device-control
command (`EraseDevice`, `DeviceLock`, `InstallProfile`, `RemoveProfile`,
`RestartDevice`, `ClearPasscode`, `InstallApplication`, `RemoveApplication`) or
active compute command (`compute_start`, `project_attach`, `run_benchmarks`,
`fold`) fails closed as `unsupported` (`device_control_or_unknown_command`) with
`persistence_allowed: false` and `zero_device_control_commands: true`.

`ByodQueryScope.compute_opt_in_granted` is fixed to `False`; passive discovery
never starts volunteer compute workloads without a separate explicit opt-in
(ADR 0002).

## 4. Enrollment proof and enrollment-mode gate

Every BYOD boundary evaluation requires:

| Gate | Requirement | Failure disposition |
| --- | --- | --- |
| `scope.enrollment_mode` | Must equal `byod_user_enrollment` (`supervised` and `unknown` rejected) | `unsupported` (`supervised_mode_outside_byod_boundary` or `unsupported_enrollment_mode`) |
| `enrollment_proof` | Non-null `EnrollmentProof` with `enrollment_type == "user_enrollment"` | `denied` (`absent_enrollment_proof` or `invalid_enrollment_type_for_byod`) |
| `proof_status` | Must equal `verified` (`absent`, `unverified`, `expired`, `revoked`, `removed` rejected) | `denied` (`absent_enrollment_proof` / `unverified_enrollment_proof` / `enrollment_proof_expired` / `enrollment_revoked` / `enrollment_removed`) |
| `managed_apple_account_verified` & `apfs_volume_separation` | Both must be `true` | `denied` (`unverified_managed_apple_account` or `missing_apfs_volume_separation`) |
| Response `EnrollmentID` binding | Present and equal to `enrollment_proof.enrollment_id` | `denied` (`missing_response_enrollment_id` or `enrollment_proof_mismatch`) |

When any gate fails, `persistence_allowed` is `false`, `persisted_record` is
`null`, and zero payload fields are stored.

## 5. Pre-persistence field and application policy

Personal application lists and out-of-policy device identifiers are discarded
**before** persistence. The persisted record (`persisted_record`) contains:
- **Zero** personal application bundle IDs, names, versions, or masked stubs.
- **Zero** out-of-policy hardware/personal identifiers (`UDID`, `SerialNumber`,
  `IMEI`, `MEID`, `WiFiMAC`, `BluetoothMAC`, `EthernetMAC`, `ICCID`, `EID`,
  `HardwareUUID`, `PushToken`, `PersonalAppleID`, `UserLongName`).
- **Zero** post-persistence masking markers (`***`, `REDACTED`, `[REDACTED]`,
  `[MASKED]`, `MASKED`).
- Only schema-level `discarded_field_names` and aggregate counts
  (`discarded_personal_apps_count`, `discarded_device_identifiers_count`) are
  recorded alongside `raw_payload_sha256` and `persisted_payload_sha256`.

### InstalledApplicationList rules under BYOD

- `scope.managed_apps_only` MUST be `true`; `false` or `null` fails closed as
  `denied` (`managed_apps_only_required`).
- Top-level `PersonalApplicationList`, `PersonalApplications`,
  `UnmanagedApplicationList`, and `UnmanagedApplications` arrays are discarded
  pre-persistence (`personal_apps_discarded_pre_persistence`).
- Inside `InstalledApplicationList`, only items with explicit management scope
  (`IsManaged: true` / `Managed: true` / `ManagementScope: "managed"` and no
  personal/unmanaged markers) are retained. Items marked personal/unmanaged
  (`IsManaged: false`, `ManagementScope: "personal"`, `Ownership: "personal"`)
  or lacking management proof are discarded pre-persistence.
- `normalized_value` always records `personal_apps_visibility:
  "not_collected_out_of_policy"`, `whole_device_app_inventory_claimed: false`,
  and `uninstall_inferred: false`.

### Field policy table

<!-- BEGIN BYOD FIELD POLICY TABLE -->
| surface | retained fields | user_data-only fields | discarded pre-persistence (examples) |
|---|---|---|---|
| DeviceInformation | `AvailableDeviceCapacity`, `BuildVersion`, `DeviceCapacity`, `DeviceName`, `HasBattery`, `IsActivationLockEnabled`, `IsActivationLockSupported`, `IsAppleSilicon`, `IsMultiUser`, `IsSupervised`, `Model`, `ModelName`, `ModelNumber`, `OSVersion`, `ProductName`, `SupplementalBuildVersion`, `SupplementalOSVersionExtra`, `SystemIntegrityProtectionEnabled` | `AvailableDeviceCapacity`, `DeviceCapacity`, `DeviceName`, `HasBattery`, `IsActivationLockEnabled`, `IsActivationLockSupported`, `IsMultiUser`, `IsSupervised`, `SystemIntegrityProtectionEnabled` | `BluetoothMAC`, `EthernetMAC`, `IMEI`, `MEID`, `PushToken`, `SerialNumber`, `UDID`, `WiFiMAC` |
| InstalledApplicationList | `BundleSize`, `DynamicSize`, `Identifier`, `IsAppClip`, `IsManaged`, `IsValidated`, `Name`, `ShortVersion`, `Source`, `Version` | `BundleSize`, `DynamicSize`, `IsAppClip`, `IsManaged`, `IsValidated` | `Path`, `PersonalApplicationList`, `UnmanagedApplications` |
| SecurityInfo | `AuthenticatedRootVolumeEnabled`, `FDE_Enabled`, `HardwareEncryptionCaps`, `PasscodeCompliant`, `PasscodeCompliantWithProfiles`, `PasscodePresent`, `RemoteDesktopEnabled`, `SystemIntegrityProtectionEnabled` | `AuthenticatedRootVolumeEnabled`, `FDE_Enabled`, `HardwareEncryptionCaps`, `PasscodeCompliant`, `PasscodeCompliantWithProfiles`, `PasscodePresent`, `RemoteDesktopEnabled`, `SystemIntegrityProtectionEnabled` | `BootstrapToken`, `BootstrapTokenRequiredForSoftwareUpdate`, `FDE_PersonalRecoveryKeyCMS` |
| response envelope | `EnrollmentID`, `EnrollmentUserID` | `EnrollmentID`, `EnrollmentUserID` | `PersonalAppleID`, `UDID`, `UserID`, `UserLongName` |
<!-- END BYOD FIELD POLICY TABLE -->

## 6. Managed removal semantics

`ByodInventoryStore` models both removal boundaries:

1. **Enrollment removal / revocation (`apply_managed_removal`)**:
   When `user_enrollment_removed`, `management_profile_removed`, or
   `enrollment_revoked` is applied for `(tenant_id, enrollment_id)`:
   - All persisted `user_data` records for that `(tenant_id, enrollment_id)` are
     purged (`persisted_inventory_count_after == 0`).
   - `personal_data_touched` is `false` and `zero_device_control_commands` is
     `true`.
   - Any subsequent `ingest` attempt for that removed `(tenant_id,
     enrollment_id)` fails closed as `denied` (`enrollment_removed`).
2. **Managed app scope removal within active enrollment**:
   When a subsequent `InstalledApplicationList` (`managed_apps_only=true`)
   returns fewer managed apps (or `[]`), the active managed-app snapshot
   updates to reflect only currently installed managed apps while keeping
   `whole_device_uninstall_inferred: false` and `personal_apps_visibility:
   "not_collected_out_of_policy"`.

## 7. Three-collections, lineage, and unverified fields

- **`user_data`**: Receives all persisted BYOD records (`collection: "user_data"`,
  `tenant_id`, `device_id`, `EnrollmentID`, `EnrollmentUserID`, posture fields,
  app sizes, and `IsManaged`). Cross-tenant queries return empty results.
- **`hardware_catalog` & `software_catalog`**: `catalog_projection(decision)`
  emits only product identity (`ModelName`, `Model`, `ModelNumber`,
  `ProductName`, `IsAppleSilicon`), OS release (`OSVersion`, `BuildVersion`,
  supplemental fields), and management-scoped software identity (`Identifier`,
  `Name`, `Version`, `ShortVersion`, `Source`), with `catalog_id: null` and
  `match_confidence: null`. Rejected decisions emit empty catalog projections.
- **Lineage & unverified fields**: Every persisted record carries
  `source_record_id`, `raw_payload_sha256`, `persisted_payload_sha256`,
  `observed_at`, `ingested_at`, `collector_version`, `schema_version`, and
  explicit `unverified_fields` (`device_hardware_identifiers`,
  `personal_applications`, `whole_device_app_inventory`,
  `platform_matrix_verification`).

## 8. Replay cases

<!-- BEGIN BYOD CASE TABLE -->
| case | command | proof_status | status | persisted |
|---|---|---|---|---|
| `byod-device-info-valid-proof` | DeviceInformation | verified | partial | true |
| `byod-device-info-leaked-identifiers-discarded` | DeviceInformation | verified | partial | true |
| `byod-installed-apps-managed-only-clean` | InstalledApplicationList | verified | complete | true |
| `byod-installed-apps-extra-personal-apps-discarded` | InstalledApplicationList | verified | partial | true |
| `byod-installed-apps-only-personal-apps-discarded` | InstalledApplicationList | verified | partial | true |
| `byod-installed-apps-missing-managed-apps-only-denied` | InstalledApplicationList | verified | denied | false |
| `byod-absent-enrollment-proof` | DeviceInformation | absent | denied | false |
| `byod-unverified-enrollment-proof` | InstalledApplicationList | unverified | denied | false |
| `byod-mismatched-enrollment-proof` | DeviceInformation | mismatched | denied | false |
| `byod-removed-enrollment-proof` | InstalledApplicationList | removed | denied | false |
| `byod-security-info-redacts-recovery-key` | SecurityInfo | verified | complete | true |
| `byod-supervised-mode-rejected` | DeviceInformation | not_evaluated | unsupported | false |
| `byod-unknown-enrollment-mode-rejected` | DeviceInformation | not_evaluated | unsupported | false |
| `byod-device-control-command-refused` | EraseDevice | not_evaluated | unsupported | false |
| `byod-error-chain-denied` | DeviceInformation | verified | denied | false |
| `byod-deferred-not-now` | InstalledApplicationList | verified | deferred | false |
| `byod-malformed-supervised-contradiction` | DeviceInformation | verified | malformed | false |
<!-- END BYOD CASE TABLE -->

## 9. Verification and deferred scope

```text
PYTHONPATH=packages pytest -p no:cacheprovider -q tests/contracts/test_e11_wp09_enforce_apple_user_enrollment_pr.py
```

Deferred outside this offline synthetic contract:
- Live Apple Business Manager / Managed Apple Account / iOS & iPadOS physical
  device replay (platform matrix stays `not-yet-verified`).
- Native child deliverables `ST01` (#803, `tests/fixtures/uad/e11/apple/byod/`)
  and `ST02` (#804, `tests/contracts/uad/e11/apple/byod/`).
