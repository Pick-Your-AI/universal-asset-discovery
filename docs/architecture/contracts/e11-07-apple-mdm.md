# E11-07 - Apple MDM Inventory Parser Contract

Status: Accepted initial contract for `UAD-E11-WP07-T01` ([#778](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/778))

Parent: `UAD-E11-WP07` ([#762](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/762)) - native children: fixtures #799, contract verification #800.

## 1. Purpose and scope

This contract defines how `collectors/apple/mdm/` parses approved Apple MDM
inventory responses (`DeviceInformation`, `InstalledApplicationList`,
`SecurityInfo`) into source-scoped records that retain the query scope, the
device/user enrollment mode, the query time, pagination and a partial-status
reason. It permits zero device-control commands and keeps unit serials, UDIDs,
IMEIs, MAC addresses and enrollment identifiers inside `user_data`.

The parser is offline: it consumes recorded synthetic JSON responses and never
opens an MDM connection, sends a command or performs I/O.

Implementation: `collectors/apple/mdm/apple_mdm_policy.py`,
`collectors/apple/mdm/apple_mdm.py`. Fixture: `collectors/apple/mdm/fixtures.json`.
Tests: `collectors/apple/mdm/test_apple_mdm.py`.

## 2. Pinned platform/API reference

Pinned upstream documentation, read **2026-12-06 UTC**:
[Apple Device Management](https://developer.apple.com/documentation/devicemanagement),
[Apple Platform Deployment](https://support.apple.com/guide/deployment/intro-to-apple-device-management-depc0aadd3fe/web),
[User Enrollment](https://support.apple.com/guide/deployment/user-enrollment-and-device-management-dep23db2037d/web).

Documented command availability at the pin:

| Command | macOS | iOS | iPadOS | Other platforms |
| --- | --- | --- | --- | --- |
| `DeviceInformation` | 10.7+ | 4.0+ | 4.0+ | Mac Catalyst 4.0+, tvOS 9.0+, visionOS 1.1+, watchOS 10.0+ |
| `InstalledApplicationList` | 10.7+ | 5.0+ | 5.0+ | Mac Catalyst 5.0+, tvOS 10.2+, visionOS 1.1+, watchOS 10.0+ |
| `SecurityInfo` | 10.7+ | 4.0+ | 4.0+ | Mac Catalyst 4.0+, tvOS 9.0+, visionOS 1.1+, watchOS 10.0+ |

`project/platform-matrix.yaml` marks macOS Intel, macOS Apple Silicon, iPhone
and iPad all `not-yet-verified` with `evidence: null`. This contract records
upstream capability only and does not upgrade them; a replay against an
approved device is required.

## 3. Approved commands and zero device control

Only the three inventory commands are accepted. The parser classifies any
other MDM command as `refused` and returns `unsupported` with reason
`device_control_or_unknown_command` before reading a payload. Because the rule
is an allowlist, it does not depend on knowing every control command: erase,
lock, wipe, profile install/remove, app install/remove, restart and the rest are
all outside the list. No command is ever sent - the parser only reads recorded
responses - and every output record carries
`zero_device_control_commands: true`.

## 4. Enrollment modes

| Mode | DeviceInformation | InstalledApplicationList | Handling |
| --- | --- | --- | --- |
| `supervised` | Full approved fields; `IsSupervised` must not contradict the scope | Full list | Complete unless a payload field is missing |
| `byod_user_enrollment` | Hardware identifiers are withheld by Apple; `EnrollmentID` is required | `ManagedAppsOnly=true` is always enforced | Partial for DeviceInformation; denied if ManagedAppsOnly is not true |
| `unknown` | Not queried | Not queried | Fails closed as `unsupported` |

BYOD hardware identifiers (`SerialNumber`, `UDID`, `IMEI`, `MEID`, `WiFiMAC`,
`BluetoothMAC`, `EthernetMAC`) are never retained, even if a response wrongly
contains them: they are dropped and flagged
`unexpected_hardware_identifiers`. Missing values are never inferred.

## 5. Retained field policy

Only the fields below leave the device. Every other payload key is recorded by
**name** in `redacted_fields`; its value is discarded. FileVault recovery keys,
bootstrap tokens and firmware-password material are therefore never retained.

<!-- BEGIN FIELD POLICY TABLE -->
| surface | retained fields | user_data-only fields |
|---|---|---|
| DeviceInformation | `AvailableDeviceCapacity`, `BluetoothMAC`, `BuildVersion`, `DeviceCapacity`, `DeviceName`, `EthernetMAC`, `HasBattery`, `HostName`, `IMEI`, `IsActivationLockEnabled`, `IsActivationLockSupported`, `IsAppleSilicon`, `IsMultiUser`, `IsSupervised`, `LocalHostName`, `MEID`, `Model`, `ModelName`, `ModelNumber`, `OSVersion`, `ProductName`, `SerialNumber`, `SupplementalBuildVersion`, `SupplementalOSVersionExtra`, `SystemIntegrityProtectionEnabled`, `UDID`, `WiFiMAC` | `BluetoothMAC`, `EthernetMAC`, `IMEI`, `MEID`, `SerialNumber`, `UDID`, `WiFiMAC` |
| InstalledApplicationList | `BundleSize`, `DynamicSize`, `Identifier`, `IsAppClip`, `IsValidated`, `Name`, `ShortVersion`, `Source`, `Version` | none |
| SecurityInfo | `AuthenticatedRootVolumeEnabled`, `FDE_Enabled`, `HardwareEncryptionCaps`, `PasscodeCompliant`, `PasscodeCompliantWithProfiles`, `PasscodePresent`, `RemoteDesktopEnabled`, `SystemIntegrityProtectionEnabled` | none |
| response envelope | `EnrollmentID`, `EnrollmentUserID`, `UDID` | `EnrollmentID`, `EnrollmentUserID`, `UDID` |
<!-- END FIELD POLICY TABLE -->

## 6. Query scope and input contract

`QueryScope` is retained on every record:

| Field | Rule |
| --- | --- |
| `tenant_id` | lowercase UUID; `user_data` only |
| `device_id` | platform-generated lowercase UUID; `user_data` only |
| `enrollment_mode` | `supervised`, `byod_user_enrollment` or `unknown` |
| `command` | `DeviceInformation`, `InstalledApplicationList` or `SecurityInfo` |
| `queried_at` | ISO-8601 UTC timestamp ending in `Z` |
| `managed_apps_only` | null or boolean; must be true for BYOD app lists |
| `pagination` | null or `{page_index, page_size, total, next_token}` |

The MDM response envelope is retained for `UDID`, `EnrollmentID` and
`EnrollmentUserID` (all `user_data`); protocol fields such as `Status`,
`CommandUUID` and `NotOnConsole` are consumed but not stored, and user names
are not retained. `ErrorChain` items are reduced to `error_code`,
`error_domain` and a bounded safe description.

Pagination: at the pin the three inventory responses define no device-side
paging keys. Pagination is the MDM service's opaque page descriptor, retained
verbatim in the query scope so a record is reproducible: `page_index`,
`page_size`, `total` and `next_token` (`null` on the last page).

## 7. Output record

`parse_inventory_response(response, scope)` returns a `ParsedInventory`:

```json
{
  "source": "apple_mdm",
  "source_record_id": "apple-mdm:DeviceInformation:<digest>",
  "collection": "user_data",
  "query_scope": {"tenant_id": "<uuid>", "device_id": "<uuid>", "enrollment_mode": "supervised", "command": "DeviceInformation", "queried_at": "2026-12-06T00:00:00Z", "managed_apps_only": null, "pagination": null},
  "status": "complete",
  "partial_reasons": [],
  "device_information": {},
  "installed_applications": [],
  "security_info": {},
  "enrollment_identifiers": {"UDID": "EXAMPLE-UDID-0001"},
  "errors": [],
  "user_data_fields": ["enrollment_identifiers.UDID", "query_scope.device_id", "query_scope.tenant_id"],
  "redacted_fields": ["PushToken"],
  "zero_device_control_commands": true
}
```

Status values: `complete`, `partial`, `denied`, `deferred`, `unsupported`,
`malformed`.

Stable partial reasons: `hardware_identifiers_withheld`,
`unexpected_hardware_identifiers`, `missing_enrollment_id`, `missing_udid`,
`application_limit`, `idle_status`, `not_now`, `error_chain`, `error_status`,
`managed_apps_only_required`, `enrollment_mode_mismatch`,
`missing_query_responses`, `missing_installed_application_list`,
`missing_security_info`, `command_format_error`, `response_not_an_object`,
`unknown_response_status`, `unsupported_enrollment_mode`,
`device_control_or_unknown_command`, `application_item_not_an_object[n]`.

`user_data_fields` lists every retained scalar leaf that is not explicitly
catalog-safe. `catalog_projection(record)` emits only product identity
(`ModelName`, `Model`, `ModelNumber`, `ProductName`, `IsAppleSilicon`,
`OSVersion`, `BuildVersion`, app `Identifier`/`Name`/`Version`/`ShortVersion`/
`Source`) and raises if a unit identifier would enter a shared catalog.

## 8. Denied, unsupported and malformed cases

| Recorded `Status` | Disposition | Reason |
| --- | --- | --- |
| `Acknowledged` | parse the command payload | complete or partial |
| `Error` | `denied` | `error_chain` (code/domain/description preserved) or `error_status` |
| `NotNow` | `deferred` | `not_now` |
| `Idle` | `partial` | `idle_status` |
| `CommandFormatError` | `malformed` | `command_format_error` |
| missing/unknown | `malformed` | `unknown_response_status` |

A denied or unsupported response parses no payload. An empty application list is
valid data and never an uninstall inference. A missing `QueryResponses`,
`InstalledApplicationList` or `SecurityInfo` on an `Acknowledged` response is
`malformed`, not empty.

## 9. Replay cases

<!-- BEGIN CASE TABLE -->
| case | command | enrollment | status | page |
|---|---|---|---|---|
| `supervised-device-information` | DeviceInformation | supervised | complete |  |
| `supervised-installed-applications` | InstalledApplicationList | supervised | complete |  |
| `supervised-security-info` | SecurityInfo | supervised | complete |  |
| `byod-device-information-limited` | DeviceInformation | byod_user_enrollment | partial |  |
| `byod-unexpected-hardware-identifiers` | DeviceInformation | byod_user_enrollment | partial |  |
| `byod-installed-applications-managed-only` | InstalledApplicationList | byod_user_enrollment | complete |  |
| `byod-installed-applications-not-managed-only` | InstalledApplicationList | byod_user_enrollment | denied |  |
| `pagination-next-page` | InstalledApplicationList | supervised | complete | 2 |
| `pagination-last-page` | InstalledApplicationList | supervised | complete | 3 |
| `denied-error-chain` | DeviceInformation | supervised | denied |  |
| `unsupported-device-control-command` | EraseDevice | supervised | unsupported |  |
| `unsupported-unknown-enrollment` | DeviceInformation | unknown | unsupported |  |
| `deferred-not-now` | DeviceInformation | supervised | deferred |  |
| `partial-idle-status` | DeviceInformation | supervised | partial |  |
| `malformed-missing-query-responses` | DeviceInformation | supervised | malformed |  |
| `malformed-command-format-error` | DeviceInformation | supervised | malformed |  |
| `malformed-application-item` | InstalledApplicationList | supervised | malformed |  |
| `malformed-enrollment-mismatch` | DeviceInformation | supervised | malformed |  |
| `partial-supervised-missing-udid` | DeviceInformation | supervised | partial |  |
<!-- END CASE TABLE -->

## 10. Privacy and collection boundaries

- Serials, UDIDs, IMEIs, MAC addresses, enrollment IDs, tenant IDs and device
  IDs are `user_data` only (`docs/architecture/three-collections.md`,
  `docs/architecture/security.md`). Shared `hardware_catalog` and
  `software_catalog` admission receives only the product projection.
- No device-control command, workload start, configuration write, app install
  or profile install exists in this adapter (ADR 0002).
- No real device, user or tenant record is published: the fixture is labeled
  synthetic and uses `EXAMPLE-*` placeholders.

## 11. Executable contract and tests

```text
PYTHONPATH=packages pytest -p no:cacheprovider -q collectors/apple/mdm/
```

The suite covers command refusal, all documented replay cases, scope and
pagination retention, enrollment-mode limits, redaction of recovery keys and
BYOD hardware identifiers, catalog-projection exclusion, malformed responses,
scope validation and fixture validation. Python 3.12 is the code target; the
document's field policy and case tables are regenerated from the code and
fixture and compared by the tests.

## 12. Deferred and unexercised

- No live MDM service, enrolled device or Apple push certificate was used.
- Platform-matrix replay for macOS, iPhone and iPad.
- Declarative Device Management status items (separate integration).
- Other Apple platforms (tvOS, watchOS, visionOS) are outside the project matrix.
- Native children #799/#800 own the planned `tests/fixtures/uad/e11/...` and
  `tests/contracts/uad/e11/...` artifact paths.

## 13. References

- Apple Device Management: https://developer.apple.com/documentation/devicemanagement
- DeviceInformation: https://developer.apple.com/documentation/devicemanagement/deviceinformationcommand
- InstalledApplicationList: https://developer.apple.com/documentation/devicemanagement/installedapplicationlistcommand
- SecurityInfo: https://developer.apple.com/documentation/devicemanagement/securityinfocommand
- Apple Platform Deployment: https://support.apple.com/guide/deployment/intro-to-apple-device-management-depc0aadd3fe/web
- User Enrollment: https://support.apple.com/guide/deployment/user-enrollment-and-device-management-dep23db2037d/web
- Repository: `docs/architecture/three-collections.md`, `docs/architecture/security.md`,
  `docs/adrs/0002-passive-source-contract.md`, `schemas/observations/v1.json`.
