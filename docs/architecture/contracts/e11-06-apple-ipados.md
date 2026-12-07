# E11-06 - Apple iPadOS Capability & Trait Mapping Contract

Status: Accepted initial contract for `UAD-E11-WP06-T01` ([#777](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/777))

Parent: `UAD-E11-WP06` ([#761](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/761)) - native children: fixtures #797, contract verification #798.

Upstream dependency: `UAD-E11-WP05-T01` ([#776](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/776)) and shared Apple MDM parser contract `docs/architecture/contracts/e11-07-apple-mdm.md`.

## 1. Purpose and scope

This contract defines how `collectors/apple/ipados/` maps permitted iPadOS
traits into the shared Apple envelope without equating iPad and iPhone
capabilities, without guessing hardware revisions, and without performing
desktop-style application enumeration.

The adapter is 100% offline: it consumes recorded synthetic payloads and never
contacts a live Apple device, MDM server, or external endpoint. It reuses
`collectors/apple/mdm/apple_mdm.py` and `collectors/apple/mdm/apple_mdm_policy.py`
for MDM inventory surfaces (`DeviceInformation`, `InstalledApplicationList`,
`SecurityInfo`) and defines `AppScopedDeviceTraits` for unmanaged app-scoped
reads.

Implementation:
- `collectors/apple/ipados/e11_wp06_ipados_policy.py`
- `collectors/apple/ipados/e11_wp06_ipados_adapter.py`
- Synthetic fixture bundle: `collectors/apple/ipados/e11_wp06_ipados_fixtures.json`
- Contract test suite: `tests/contracts/test_e11_wp06_map_permitted_ipados_traits_with.py`

## 2. Pinned platform documentation

Pinned official Apple documentation, read **2026-12-06 UTC**:
- Apple Device Management: https://developer.apple.com/documentation/devicemanagement
- `DeviceInformation`: https://developer.apple.com/documentation/devicemanagement/deviceinformationcommand
- `InstalledApplicationList`: https://developer.apple.com/documentation/devicemanagement/installedapplicationlistcommand
- `SecurityInfo`: https://developer.apple.com/documentation/devicemanagement/securityinfocommand
- Shared iPad overview: https://support.apple.com/guide/deployment/shared-ipad-overview-dep9a34c2ba2/web
- User Enrollment: https://support.apple.com/guide/deployment/user-enrollment-and-device-management-dep23db2037d/web
- `UIDevice` API: https://developer.apple.com/documentation/uikit/uidevice

`project/platform-matrix.yaml` marks `iPad` and `iPhone` as `not-yet-verified`
with `evidence: null`. This contract and its offline synthetic suite do not
upgrade `project/platform-matrix.yaml`.

## 3. Why iPadOS is never equated with iOS or macOS

<!-- BEGIN PLATFORM COMPARISON TABLE -->
| trait | iPadOS (`ipados` / `iPad`) | iOS (`ios` / `iPhone`) | rule |
|---|---|---|---|
| os_family | `ipados` (retained in shared envelope) | `ios` (rejected by iPadOS collector) | Never collapse iPadOS and iOS into one family |
| device_class | `iPad` | `iPhone` | ModelName/ProductName prefix must match iPad |
| shared_ipad_multi_user | `IsMultiUser` supported under supervised MDM | unsupported on iPhone | Reject or flag if equated across iPad and iPhone or claimed in BYOD |
| cellular_imei_meid | Optional (Wi-Fi-only iPads have no IMEI/MEID; Cellular only under supervised) | Cellular modem standard on iPhone (supervised only) | Absent IMEI on Wi-Fi iPad is normal, never inferred |
| apple_silicon_and_stage_manager | Observed `IsAppleSilicon` / documented Stage Manager on supported M-series iPads | unsupported (no Stage Manager / external display desktop mode) | Never extrapolate M-series or macOS capabilities without profile/observation |
| apple_pencil_surface | Model-documented iPadOS accessory support | unsupported on iPhone | Only reported from pinned model entry when fresh |
| desktop_app_enumeration | unsupported (no `/Applications` scan, `osquery`, `pkgutil`, or cross-app inspection) | unsupported | MDM `InstalledApplicationList` only (BYOD enforces `ManagedAppsOnly=true`) |
| hardware_revision | `unknown` unless primary-evidenced; guessing forbidden | `unknown` unless primary-evidenced; guessing forbidden | Never infer board or silicon revision from `ModelName` or `SerialNumber` |
<!-- END PLATFORM COMPARISON TABLE -->

Cross-platform mismatch rules:
- Submitting `os_family: "ios"` (or `"macos"`, `"tvos"`, `"watchos"`,
  `"visionos"`) to `collect_ipados_record` fails closed as `unsupported`
  (`unsupported_os_family_ios` / `unsupported_os_family_non_ipados`).
- Submitting an iPhone payload (`ModelName` / `Model` / `ProductName` starting
  with `iPhone`, `systemName: "iOS"`, or `userInterfaceIdiom: "phone"`) under
  `os_family: "ipados"` fails closed as `malformed` with
  `platform_family_mismatch_ios_in_ipados` and retains zero payload traits.

## 4. Shared Apple envelope and enrollment scope

Every output record from `collect_ipados_record(payload, scope)` retains:
- `source`: `"apple_ipados"`
- `source_record_id`: `"apple-ipados:<surface>:<sha256_prefix>"`
- `schema_version`: `"1.0.0"`
- `collector_version`: `"1.0.0"`
- `collection`: `"user_data"`
- `os_family`: `"ipados"`
- `device_class`: `"iPad"`
- `enrollment_scope`: `{tenant_id, device_id, os_family, device_class, enrollment_mode, surface, queried_at, evaluated_at, managed_apps_only, pagination}`
- `capability_profile`: pinned profile evaluation metadata and verification state
- `permitted_traits`: explicit non-equated iPadOS capability traits
- `hardware_revision`: `"unknown"` (`hardware_revision_guessed: false`)
- `desktop_app_enumeration_supported`: `false`
- `app_enumeration_scope`: `"mdm_supervised_full" | "mdm_byod_managed_only" | "app_scoped_self_only" | "none"`
- `raw_payload_sha256`: deterministic SHA-256 digest of the raw input payload
- `passive_discovery_only`: `true`, `zero_device_control_commands`: `true`, `compute_opt_in_granted`: `false`

Enrollment modes:
1. `supervised`: MDM `DeviceInformation` (including `IsMultiUser` for Shared iPad), `InstalledApplicationList`, and `SecurityInfo`.
2. `byod_user_enrollment`: Apple withholds hardware unit IDs (`SerialNumber`, `UDID`, `IMEI`, `MEID`, `WiFiMAC`, `BluetoothMAC`, `EthernetMAC`); any leaked values are stripped and flagged (`unexpected_hardware_identifiers`). `InstalledApplicationList` requires `managed_apps_only=true`. `IsMultiUser` is rejected (`shared_ipad_requires_supervised`).
3. `unmanaged_app_scoped`: Only `AppScopedDeviceTraits` (`UIDevice`/self-app context) is permitted. Requesting `InstalledApplicationList` or other MDM surfaces fails closed as `unsupported` (`mdm_enrollment_required_for_app_list` / `mdm_enrollment_required_for_surface`).
4. `unknown`: Fails closed as `unsupported` (`unsupported_enrollment_mode`).

## 5. Capability profile freshness, unknown model, and zero guessing

`evaluate_capability_profile(model_name, os_version, evaluated_at)` checks
`PINNED_CAPABILITY_PROFILE` (`apple-ipados-capability-profile-2026-12`, pinned
`2026-12-06T00:00:00Z`, `max_age_days: 30`, `pinned_os_ceiling: [26, 2]`):
- **Fresh & matched**: `status: "fresh"`, `traits_verified: true`. Documented
  model traits are populated while `hardware_revision` remains `"unknown"`.
- **Stale profile**: Triggered when `evaluated_at` is more than `max_age_days`
  after `pinned_at` (or before `pinned_at`), `os_version` exceeds
  `pinned_os_ceiling`, or `stale_override` is true. Status becomes `"stale"`,
  `traits_verified: false`, `traits: {}`, and `partial_reasons` records
  `stale_capability_profile`.
- **Unknown model**: Triggered when `ModelName`/`modelIdentifier` is missing
  or absent from the pinned table. Status becomes `"unknown_model"`,
  `traits_verified: false`, `traits: {}`, `partial_reasons` records
  `unknown_ipados_model`, and `catalog_projection` emits `catalog_id: null`,
  `match_confidence: null`, and `hardware_revision: "unknown"`.
- **Both stale and unknown**: Status becomes `"stale_and_unknown_model"` and
  both `stale_capability_profile` and `unknown_ipados_model` are recorded.
- **No guessed hardware revision**: Setting `allow_guessed_revision=True` on
  `IpadosScope` raises `IpadosContractError("guessed_hardware_revision_forbidden")`.
  Any `HardwareRevision` field in input payloads is dropped by name into
  `redacted_fields`.

## 6. No desktop-style app enumeration and zero device control

Desktop-style enumeration surfaces (`osquery`, `fleet_daemon`, `boinc`,
`foldingathome`, `applications_dir_scan`, `process_enumeration`,
`cross_app_container_scan`, `pkgutil`, `homebrew`, `launchd`) are refused
immediately with `status: "unsupported"` and reason
`desktop_app_enumeration_unsupported`.

Any command outside the permitted passive surfaces (including `EraseDevice`,
`DeviceLock`, `InstallProfile`, `RemoveProfile`, `RestartDevice`,
`compute_start`, `run_benchmarks`) is refused before reading payloads with
`status: "unsupported"`, `partial_reasons: ["device_control_or_unknown_command"]`,
and `zero_device_control_commands: true` (ADR 0002).

## 7. Retained field policy and three-collections boundary

<!-- BEGIN FIELD POLICY TABLE -->
| surface | retained fields | user_data-only fields |
|---|---|---|
| AppScopedDeviceTraits | `appBundleIdentifier`, `appVersion`, `localizedModel`, `model`, `modelIdentifier`, `systemName`, `systemVersion`, `userInterfaceIdiom`, `vendorIdentifier` | `vendorIdentifier` |
| Shared Apple envelope | `EnrollmentID`, `EnrollmentUserID`, `UDID`, `device_class`, `device_id`, `enrollment_mode`, `os_family`, `tenant_id` | `EnrollmentID`, `EnrollmentUserID`, `UDID`, `device_id`, `tenant_id` |
<!-- END FIELD POLICY TABLE -->

MDM surface retention (`DeviceInformation`, `InstalledApplicationList`,
`SecurityInfo`) inherits `docs/architecture/contracts/e11-07-apple-mdm.md`.
`catalog_projection(record)` emits only catalog-safe product identity into
`hardware_catalog` and `software_catalog` (with `catalog_id: null`,
`match_confidence: null`, `hardware_revision: "unknown"`) and raises
`IpadosContractError` if any `user_data`-only identifier would leak.

## 8. Replay cases

<!-- BEGIN CASE TABLE -->
| case | surface | enrollment | profile | status |
|---|---|---|---|---|
| `ipados-supervised-device-wifi-only` | DeviceInformation | supervised | fresh | complete |
| `ipados-supervised-device-cellular` | DeviceInformation | supervised | fresh | complete |
| `ipados-supervised-installed-applications-paginated` | InstalledApplicationList | supervised | not_applicable | complete |
| `ipados-supervised-security-info-redacted` | SecurityInfo | supervised | not_applicable | complete |
| `ipados-byod-device-information-withheld` | DeviceInformation | byod_user_enrollment | fresh | partial |
| `ipados-byod-installed-apps-managed-only` | InstalledApplicationList | byod_user_enrollment | not_applicable | complete |
| `ipados-byod-installed-apps-denied-unscoped` | InstalledApplicationList | byod_user_enrollment | not_applicable | denied |
| `ipados-unmanaged-app-scoped-traits` | AppScopedDeviceTraits | unmanaged_app_scoped | fresh | complete |
| `ipados-unmanaged-app-list-refused` | InstalledApplicationList | unmanaged_app_scoped | not_applicable | unsupported |
| `ios-scope-rejected-no-equating` | DeviceInformation | supervised | not_applicable | unsupported |
| `ios-iphone-payload-in-ipados-scope-rejected` | DeviceInformation | supervised | not_applicable | malformed |
| `ios-uidevice-in-ipados-app-scoped-rejected` | AppScopedDeviceTraits | unmanaged_app_scoped | not_applicable | malformed |
| `stale-capability-profile-age-exceeded` | DeviceInformation | supervised | stale | partial |
| `stale-capability-profile-os-ceiling` | DeviceInformation | supervised | stale | partial |
| `unknown-ipados-model-no-guessed-revision` | DeviceInformation | supervised | unknown_model | partial |
| `stale-and-unknown-ipados-model` | DeviceInformation | supervised | stale_and_unknown_model | partial |
| `unsupported-desktop-app-enumeration-osquery` | osquery | supervised | not_applicable | unsupported |
| `unsupported-device-control-erase` | EraseDevice | supervised | not_applicable | unsupported |
| `denied-mdm-error-chain` | DeviceInformation | supervised | not_applicable | denied |
| `malformed-unknown-enrollment` | DeviceInformation | unknown | not_applicable | unsupported |
<!-- END CASE TABLE -->

## 9. Verification and deferred scope

```text
PYTHONPATH=packages pytest -p no:cacheprovider -q tests/contracts/test_e11_wp06_map_permitted_ipados_traits_with.py
```

Deferred / unexercised:
- No live iPadOS device or live MDM server was contacted.
- `project/platform-matrix.yaml` remains `not-yet-verified` pending approved replay evidence.
- Native children #797 and #798 own `tests/fixtures/uad/e11/apple/ipados/` and `tests/contracts/uad/e11/apple/ipados/`.
