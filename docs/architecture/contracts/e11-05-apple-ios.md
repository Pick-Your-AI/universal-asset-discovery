# E11-05: Apple iOS Capability Adapter for Permitted Device Signals

Contract for `UAD-E11-WP05-T01` ([#776](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/776)).

Parent: `UAD-E11-WP05` ([#760](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/760)) · native children: [#795](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/795) (`ST01` fixtures), [#796](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/796) (`ST02` verification).

## 1. Purpose and scope

This contract documents and implements the offline iOS / iPadOS capability policy and signal adapter under `collectors/apple/ios/`:

- Policy: `collectors/apple/ios/e11_wp05_ios_capability_policy.py`
- Adapter: `collectors/apple/ios/e11_wp05_ios_capability_adapter.py`
- Synthetic fixtures: `collectors/apple/ios/e11_wp05_ios_fixtures.json`
- Contract tests: `tests/contracts/test_e11_wp05_document_implement_ios_capabilit.py`

The adapter returns documented OS and device descriptors from permitted iOS surfaces, explicitly marks device-wide installed software **unavailable** to ordinary sandboxed apps (`app_sandbox_isolation`), enforces restricted-field boundaries across unmanaged, BYOD User Enrollment, and supervised MDM contexts, and **never infers presence outside the permitted scope**.

## 2. Pinned platform & API references

Checked **2026-12-06 UTC** against **iOS 18.0 / iPadOS 18.0** as the reference platform:

| Topic | Pinned official reference (checked 2026-12-06 UTC) |
| --- | --- |
| `UIDevice` descriptors & `identifierForVendor` | https://developer.apple.com/documentation/uikit/uidevice |
| `UIDevice.name` entitlement (iOS 16+) | https://developer.apple.com/documentation/uikit/uidevice/1620015-name |
| `ProcessInfo` (`NSProcessInfo`) descriptors | https://developer.apple.com/documentation/foundation/nsprocessinfo |
| `Bundle` (`NSBundle`) self-app metadata | https://developer.apple.com/documentation/foundation/nsbundle |
| `UIApplication.canOpenURL(_:)` (`LSApplicationQueriesSchemes`) | https://developer.apple.com/documentation/uikit/uiapplication/1622952-canopenurl |
| Apple Device Management (MDM) | https://developer.apple.com/documentation/devicemanagement |
| BYOD User Enrollment | https://support.apple.com/guide/deployment/user-enrollment-and-device-management-dep23db2037d/web |
| DeviceCheck / App Attest | https://developer.apple.com/documentation/devicecheck |

`project/platform-matrix.yaml` marks `iPhone` and `iPad` as `not-yet-verified` with `evidence: null`. This contract records documented API capability and offline synthetic verification only and does not upgrade the live hardware matrix status.

## 3. Disposition model (`inferred: false`)

`resolve_capability(capability_id, *, os_version="18.0", enrollment_mode="unmanaged", channel="ordinary_app", entitlements=())` returns:

```json
{
  "capability_id": "string",
  "status": "available | restricted | unavailable | unsupported",
  "inferred": false,
  "evidence": {
    "reason_code": "string",
    "os_version": "18.0",
    "detail": "string",
    "references": ["urls"]
  }
}
```

- **`available`** — documented permitted signal readable in this context.
- **`restricted`** — gated by an entitlement (`com.apple.developer.device-information.user-assigned-device-name` on iOS 16+ for `UIDevice.name`) or by BYOD User Enrollment policy (`hardware_identifiers_withheld`, `byod_managed_apps_only`). Value is omitted when denied; nothing is ever fabricated.
- **`unavailable`** — explicitly unavailable to ordinary sandboxed iOS apps (`app_sandbox_isolation`), including `device_wide_software_inventory` and raw hardware identifiers (`serial_number`, `udid`, `imei`, `meid`, `wifi_mac`, `bluetooth_mac`, `ethernet_mac`).
- **`unsupported`** — unknown capability (`unknown_capability`), OS version below introduction (`os_version_not_available`), unknown enrollment mode (`unsupported_enrollment_mode`), or passive Phase 1 control/workload violation (`passive_phase1_violation`).
- `inferred` is always `false`: absent or unpermitted data is never extrapolated into presence or uninstallation claims.

## 4. Capability disposition matrix (iOS 18.0 reference)

<!-- BEGIN CAPABILITY POLICY TABLE -->
| capability | ordinary_app (unmanaged) | authorized_mdm (byod) | authorized_mdm (supervised) | collection |
|---|---|---|---|---|
| `os_name` | available | available | available | `catalog_safe` |
| `os_version` | available | available | available | `catalog_safe` |
| `os_version_string` | available | available | available | `catalog_safe` |
| `device_model` | available | available | available | `catalog_safe` |
| `localized_model` | available | available | available | `catalog_safe` |
| `user_interface_idiom` | available | available | available | `catalog_safe` |
| `hardware_machine_identifier` | available | available | available | `catalog_safe` |
| `processor_count` | available | available | available | `catalog_safe` |
| `active_processor_count` | available | available | available | `user_data_only` |
| `physical_memory_bytes` | available | available | available | `catalog_safe` |
| `isiOSAppOnMac` | available | available | available | `user_data_only` |
| `low_power_mode` | available | available | available | `user_data_only` |
| `thermal_state` | available | available | available | `user_data_only` |
| `battery_state` | available | available | available | `user_data_only` |
| `battery_level` | available | available | available | `user_data_only` |
| `self_app_bundle` | available | available | available | `catalog_safe` |
| `url_scheme_probe` | available | available | available | `user_data_only` |
| `identifier_for_vendor` | available | available | available | `user_data_only` |
| `enrollment_uuid` | available | available | available | `user_data_only` |
| `user_assigned_device_name` | restricted | restricted | restricted | `user_data_only` |
| `device_wide_software_inventory` | unavailable | restricted | available | `catalog_safe` |
| `serial_number` | unavailable | restricted | available | `user_data_only` |
| `udid` | unavailable | restricted | available | `user_data_only` |
| `imei` | unavailable | restricted | available | `user_data_only` |
| `meid` | unavailable | restricted | available | `user_data_only` |
| `wifi_mac` | unavailable | restricted | available | `user_data_only` |
| `bluetooth_mac` | unavailable | restricted | available | `user_data_only` |
| `ethernet_mac` | unavailable | restricted | available | `user_data_only` |
| `enrollment_id` | unavailable | available | available | `user_data_only` |
| `device_check_attestation` | available | available | available | `user_data_only` |
<!-- END CAPABILITY POLICY TABLE -->

Note: `user_assigned_device_name` represents `UIKit` `UIDevice.current.name` (entitlement-gated on iOS 16+); under supervised `authorized_mdm`, MDM `DeviceInformation` returns `DeviceName` within `user_data`.

## 5. Device-wide software boundary and ordinary app isolation

1. **Ordinary app channel (`ordinary_app`, regardless of device supervision):**
   - `device_wide_software.device_wide_software_available` is always `false`, `status` is `unavailable` (`reason_code: "app_sandbox_isolation"`), and `installed_applications` is `null`.
   - Only `self_app_bundle` (`Bundle.main` metadata for the collector itself) is readable (`installed_applications_scope: "self_app_only"`).
   - `UIApplication.canOpenURL(_:)` (`LSApplicationQueriesSchemes`) is bounded to at most 50 declared URL schemes (`MAX_URL_QUERY_SCHEMES = 50`) and carries `not_device_wide_inventory: true`. It never enumerates installed apps or infers uninstalls.
   - `DeviceCheck` / `AppAttest` signals are integrity attestations, never software or hardware inventory (`attestation_is_not_inventory`).
2. **BYOD User Enrollment (`authorized_mdm` + `byod_user_enrollment`):**
   - `InstalledApplicationList` requires `managed_apps_only=true`; otherwise the adapter fails closed (`denied`, `managed_apps_only_required`).
   - Even with `managed_apps_only=true`, personal apps are withheld by Apple (`device_wide_software_available: false`, `installed_applications_scope: "managed_apps_only"`, `reason_code: "byod_managed_apps_only"`).
   - Hardware unit identifiers (`SerialNumber`, `UDID`, `IMEI`, `MEID`, `WiFiMAC`, `BluetoothMAC`, `EthernetMAC`) are withheld; if wrongly included in a response, they are stripped into `redacted_fields` and flagged `unexpected_hardware_identifiers`.
3. **Supervised MDM (`authorized_mdm` + `supervised`):**
   - Requires `management_route_authorized=true` and `consent_granted=true`; otherwise fails closed (`unavailable` / `denied`) without reading payloads.
   - `IsSupervised=false` in `QueryResponses` contradicts the scope and fails closed as `malformed` (`enrollment_mode_mismatch`).
   - Returns documented `DeviceInformation` and `InstalledApplicationList` while keeping unit identifiers strictly in `user_data`.

## 6. Three-collection separation & observation lineage

`user_data`, `hardware_catalog`, and `software_catalog` remain logically independent:

- `adapt_ios_device_signals(payload, scope)` emits a `user_data` record with a `schemas/observations/v1.json`-compatible `observation_envelope` (`source_id`, `source_record_id`, `device_id`, `observation_id`, `observed_at <= ingested_at`, `collector_version`, `schema_version: "1.0.0"`, redacted `raw_value`, `normalized_value`, `catalog_id: null`, `match_confidence: null`, `quality`).
- `catalog_projection(report)` emits only product-level fields (`device_model`, `localized_model`, `user_interface_idiom`, `hardware_machine_identifier`, `processor_count`, `physical_memory_bytes`, `os_name`, `os_version`, `build_version`, `ModelName`, `Model`, `ModelNumber`, `ProductName`, self/MDM app `Identifier`/`Name`/`Version`/`ShortVersion`/`Source`).
- `catalog_admission(field_path)` defaults fail-closed to `user_data_only`; `catalog_projection` raises `IosContractError` if any unit identifier (`serial_number`, `udid`, `imei`, `meid`, MACs, `identifier_for_vendor`, `enrollment_uuid`, `EnrollmentID`, `device_id`, `tenant_id`, `user_assigned_device_name`) would enter a shared catalog.

<!-- BEGIN FIELD POLICY TABLE -->
| surface | retained fields | user_data-only fields |
|---|---|---|
| ordinary_app descriptors | `active_processor_count`, `battery_level`, `battery_state`, `build_version`, `device_model`, `enrollment_uuid`, `hardware_machine_identifier`, `identifier_for_vendor`, `isiOSAppOnMac`, `localized_model`, `low_power_mode`, `os_name`, `os_version`, `os_version_string`, `physical_memory_bytes`, `processor_count`, `thermal_state`, `user_assigned_device_name`, `user_interface_idiom` | `active_processor_count`, `battery_level`, `battery_state`, `enrollment_uuid`, `identifier_for_vendor`, `isiOSAppOnMac`, `low_power_mode`, `thermal_state`, `user_assigned_device_name` |
| ordinary_app self_app_bundle | `app_name`, `app_version`, `bundle_identifier`, `short_version` | none |
| authorized_mdm DeviceInformation | `AvailableDeviceCapacity`, `BluetoothMAC`, `BuildVersion`, `DeviceCapacity`, `DeviceName`, `EthernetMAC`, `HasBattery`, `IMEI`, `IsActivationLockEnabled`, `IsActivationLockSupported`, `IsMultiUser`, `IsSupervised`, `MEID`, `Model`, `ModelName`, `ModelNumber`, `OSVersion`, `ProductName`, `SerialNumber`, `SupplementalBuildVersion`, `SupplementalOSVersionExtra`, `UDID`, `WiFiMAC` | `AvailableDeviceCapacity`, `BluetoothMAC`, `DeviceCapacity`, `DeviceName`, `EthernetMAC`, `HasBattery`, `IMEI`, `IsActivationLockEnabled`, `IsActivationLockSupported`, `IsMultiUser`, `IsSupervised`, `MEID`, `SerialNumber`, `UDID`, `WiFiMAC` |
| authorized_mdm InstalledApplicationList | `BundleSize`, `DynamicSize`, `Identifier`, `IsAppClip`, `IsValidated`, `Name`, `ShortVersion`, `Source`, `Version` | `BundleSize`, `DynamicSize`, `IsAppClip`, `IsValidated` |
| authorized_mdm envelope | `EnrollmentID`, `EnrollmentUserID`, `UDID` | `EnrollmentID`, `EnrollmentUserID`, `UDID` |
<!-- END FIELD POLICY TABLE -->

## 7. Passive discovery & compute opt-in boundary

- Phase 1 is strictly passive (`passive_discovery_only: true`, `zero_device_control_commands: true`, `compute_opt_in_granted: false`).
- Any device-control, profile-install, app-install, config-write, or workload-start action (`EraseDevice`, `DeviceLock`, `InstallProfile`, `workload_start`, `compute_start`, etc.) is refused (`unsupported`, `passive_phase1_violation`).
- Attempting to pass `compute_opt_in_granted=true` into passive discovery is rejected fail-closed (`denied`, `compute_opt_in_disallowed_for_passive_discovery`).
- Missing consent (`consent_granted=false`) fails closed (`denied`, `consent_missing`) without reading the payload.

## 8. Synthetic replay cases

<!-- BEGIN CASE TABLE -->
| case | channel | enrollment | platform | status | device_wide_sw |
|---|---|---|---|---|---|
| `unmanaged-iphone-ordinary-app` | ordinary_app | unmanaged | ios | partial | false |
| `unmanaged-ipad-ordinary-app` | ordinary_app | unmanaged | ipados | partial | false |
| `unmanaged-iphone-entitled-device-name` | ordinary_app | unmanaged | ios | partial | false |
| `unmanaged-iphone-denied-device-name-and-smuggled-ids` | ordinary_app | unmanaged | ios | partial | false |
| `unmanaged-iphone-url-scheme-bounded` | ordinary_app | unmanaged | ios | partial | false |
| `managed-byod-device-and-managed-apps` | authorized_mdm | byod_user_enrollment | ios | partial | false |
| `managed-byod-unexpected-hardware-identifiers` | authorized_mdm | byod_user_enrollment | ios | partial | false |
| `managed-byod-unscoped-apps-denied` | authorized_mdm | byod_user_enrollment | ios | denied | false |
| `managed-supervised-mdm-complete` | authorized_mdm | supervised | ios | complete | true |
| `managed-supervised-ordinary-app-still-sandboxed` | ordinary_app | supervised | ios | partial | false |
| `managed-supervised-route-disabled` | authorized_mdm | supervised | ios | unavailable | false |
| `negative-unknown-enrollment-unsupported` | ordinary_app | unknown | ios | unsupported | false |
| `negative-passive-control-refused` | ordinary_app | unmanaged | ios | unsupported | false |
| `negative-compute-opt-in-rejected` | ordinary_app | unmanaged | ios | denied | false |
| `negative-consent-missing-denied` | ordinary_app | unmanaged | ios | denied | false |
| `malformed-supervised-mismatch` | authorized_mdm | supervised | ios | malformed | false |
| `malformed-missing-descriptors` | ordinary_app | unmanaged | ios | malformed | false |
<!-- END CASE TABLE -->

## 9. Deferred and unexercised scope

- No live iPhone, iPad, Apple Configurator, or live MDM service was contacted; all fixtures are synthetic.
- Live hardware qualification for `iPhone` and `iPad` in `project/platform-matrix.yaml` remains `not-yet-verified`.
- Native child issues `#795` (`ST01`) and `#796` (`ST02`) own the planned `tests/fixtures/uad/e11/apple/ios/` and `tests/contracts/uad/e11/apple/ios/` verification paths.

## 10. Verification

```sh
PYTHONPATH=packages pytest -p no:cacheprovider -q tests/contracts/test_e11_wp05_document_implement_ios_capabilit.py
```
