# E11-10 - ChromeOS Managed Chrome Management Reports Contract

Status: Accepted initial contract for `UAD-E11-WP10-T01` ([#781](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/781))

Parent: `UAD-E11-WP10` ([#765](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/765)) - native children: fixtures #805, contract verification #806.

## 1. Purpose and scope

This contract defines how `collectors/chromeos/managed/` consumes approved
read-only Google Chrome Management API reports into source-scoped records. It
models **device**, **app**, and **managed browser** records separately, reports
unmanaged ChromeOS and missing OAuth scopes as `unknown` without fabrication,
refuses unsupported reports and device-control/write operations as
`unsupported`, and isolates unit-specific or sensitive identifiers inside
`user_data` while excluding them from `hardware_catalog` and
`software_catalog`.

The consumer is 100% offline: it parses recorded synthetic administrator export
pages and never opens network connections, exchanges OAuth tokens, or sends
commands.

Implementation:
- `collectors/chromeos/managed/e11_wp10_chrome_management_policy.py`
- `collectors/chromeos/managed/e11_wp10_chrome_management_reports.py`

Fixture:
- `collectors/chromeos/managed/fixtures.json`

Contract test suite:
- `tests/contracts/test_e11_wp10_consume_approved_read_only_chrom.py`

## 2. Pinned platform/API reference

Pinned upstream documentation, read **2026-12-07 UTC**:

| Item | Pinned value |
| --- | --- |
| Primary reference | https://developers.google.com/chrome/management |
| Reports REST reference | https://developers.google.com/chrome/management/reference/rest/v1/customers.reports |
| API service | `chromemanagement.googleapis.com` |
| API version | `v1` |
| Required read-only OAuth scope | `https://www.googleapis.com/auth/chrome.management.reports.readonly` |
| Project platform matrix status | `ChromeOS` = `not-yet-verified` (`evidence: null`) |

`project/platform-matrix.yaml` marks `ChromeOS` as `not-yet-verified` with
`evidence: null`. This contract pins upstream API v1 semantics only and does
not upgrade platform verification status until replay against an approved
isolated Chrome Enterprise lab environment.

## 3. Approved read-only reports and separate record models

Only the eight allowlisted read-only `customers.reports` `GET` methods below are
accepted. Every parsed response emits three strictly separate typed collections:
`device_records`, `app_records`, and `managed_browser_records`.

| Report method (`v1/customers/{customer}/reports:*`) | HTTP | Record kind(s) populated | Paginated |
| --- | --- | --- | --- |
| `countChromeHardwareFleetDevices` | `GET` | `device` (`model`, `cpu`, `storage`, `memory`) | No |
| `countChromeDevicesThatNeedAttention` | `GET` | `device` | No |
| `countChromeDevicesReachingAutoExpirationDate` | `GET` | `device` | No |
| `countInstalledApps` | `GET` | `app` | Yes |
| `findInstalledAppDevices` | `GET` | `device`, `app`, `managed_browser` | Yes |
| `countChromeVersions` | `GET` | `managed_browser` (`profile_scoped=false`) | Yes |
| `countChromeProfileVersions` | `GET` | `managed_browser` (`profile_scoped=true`) | Yes |
| `countChromeBrowsersNeedingAttention` | `GET` | `managed_browser` | No |

When `findInstalledAppDevices` returns matching managed devices, the consumer
decomposes each entry into a `DeviceRecord` (device identity and ChromeOS
version), a `ManagedBrowserRecord` (managed Chrome browser version), and an
`AppRecord` (app installation link) rather than conflating device, app, and
browser attributes into one record.

## 4. Unsupported reports and zero device control

- Any report name outside the `APPROVED_REPORTS` allowlist (such as
  `findSaasUsage`, `enumeratePrintJobs`, `countPrintJobsByPrinter`,
  `telemetryDevices`, or unknown/empty report types) fails closed as
  `status="unsupported"` with `partial_reasons=["unsupported_report"]`.
- Any device-control, policy-write, or workload-execution action (`issueCommand`,
  `remoteCommand`, `wipe`, `wipeDevice`, `reboot`, `lockDevice`,
  `deprovisionDevice`, `setPolicy`, `updatePolicy`, `enrollDevice`,
  `installApp`, `startWorkload`, `changeResourceCeiling`) fails closed as
  `status="unsupported"` with
  `partial_reasons=["device_control_or_write_disallowed"]`.
- Every output record carries `zero_device_control_commands: true` and
  `passive_only: true` (ADR 0002).

## 5. Unmanaged ChromeOS and missing OAuth scopes

| Condition | Output `status` | `management_state` | Reason(s) | Payload parsed |
| --- | --- | --- | --- | --- |
| `enrollment_state == "unmanaged"` | `unknown` | `unmanaged` | `unmanaged_chromeos` | None (empty tuples) |
| `enrollment_state == "unknown"` | `unknown` | `unknown` | `unknown_enrollment_state` | None (empty tuples) |
| Missing `chrome.management.reports.readonly` in `granted_scopes` | `unknown` | `unknown` | `missing_required_scope` | None (empty tuples) |
| API error `403` / `PERMISSION_DENIED` / `insufficientPermissions` | `unknown` | `unknown` | `missing_required_scope`, `api_permission_denied` | None (empty tuples) |

Unmanaged ChromeOS devices and requests lacking the required read-only OAuth
scope never emit inferred or fabricated inventory.

## 6. Retained field policy, redaction, and catalog boundaries

Only the fields listed below are retained per surface. Any key in
`ALWAYS_REDACTED_FIELDS` (`serialNumber`, `macAddress`, `ethernetMacAddress`,
`wifiMacAddress`, `meid`, `imei`, `annotatedAssetId`, `annotatedLocation`,
`annotatedUser`, `userEmail`, `userId`, `profileId`, `directoryApiId`,
`enrollmentToken`, `telemetryDeviceId`, `access_token`, `refresh_token`,
`authorization`, `api_key`, `client_secret`, `service_account_key`,
`private_key`, `bearer_token`, `password`, `cookie`, `oauth_token`) or any
unknown field outside the explicit allowlist is dropped by value and recorded by
**key name only** in `redacted_fields`.

<!-- BEGIN FIELD POLICY TABLE -->
| surface | retained fields | user_data-only fields |
|---|---|---|
| device_fleet_item | `count`, `report` | none |
| device_attention | `noRecentPolicySyncCount`, `noRecentUserActivityCount`, `osVersionNotCompliantCount`, `pendingUpdate`, `unsupportedPolicyCount` | `noRecentPolicySyncCount`, `noRecentUserActivityCount`, `osVersionNotCompliantCount`, `pendingUpdate`, `unsupportedPolicyCount` |
| device_aue_item | `aueMonth`, `aueYear`, `count`, `model` | none |
| app_item | `appId`, `appInstallType`, `appName`, `appType`, `browserDeviceCount`, `disabled`, `osUserCount`, `permissionsCount`, `profileCount`, `riskScore` | none |
| app_device_item | `browserVersion`, `deviceId`, `lastActiveDate`, `machine`, `orgUnitId`, `osVersion` | `deviceId`, `lastActiveDate`, `machine`, `orgUnitId` |
| browser_version_item | `channel`, `count`, `system`, `version` | none |
| browser_attention | `noRecentActivityCount`, `pendingBrowserUpdateCount`, `recentlyEnrolledCount` | `noRecentActivityCount`, `pendingBrowserUpdateCount`, `recentlyEnrolledCount` |
| scope_envelope | `customer_id`, `device_id`, `org_unit_id`, `tenant_id` | `customer_id`, `device_id`, `org_unit_id`, `tenant_id` |
<!-- END FIELD POLICY TABLE -->

- `user_data_fields` lists every retained leaf restricted to `user_data`
  (`tenant_id`, `customer_id`, `org_unit_id`, `device_id`, `deviceId`,
  `machine`, `orgUnitId`, `lastActiveDate`, `installed_on_device_id`).
- `catalog_projection(parsed)` emits only product-level `hardware_catalog`
  (`hardwareCategory`, `report`, `model`, `aueMonth`, `aueYear`, `count`) and
  `software_catalog` (`osVersion`, `appId`, `appName`, `appType`,
  `appInstallType`, `disabled`, `permissionsCount`, `riskScore`, `version`,
  `browserVersion`, `channel`, `system`, `profile_scoped`,
  `browserDeviceCount`, `osUserCount`, `profileCount`), plus
  `redacted_from_catalog`. It raises `ChromeManagementContractError` if any
  `user_data_only` field would enter a shared catalog.
- `to_observation_envelope(parsed, source_id=..., ingested_at=...)` produces a
  `schemas/observations/v1.json`-compatible `user_data` observation envelope
  with `catalog_id: null` and `match_confidence: null`.

## 7. Pagination and administrator export pages

Paginated reports (`countInstalledApps`, `findInstalledAppDevices`,
`countChromeVersions`, `countChromeProfileVersions`) preserve `page_size`
(1..1000), `page_token`, `next_page_token`, and `total_size` verbatim.

- `consume_report_pages(pages)` validates token continuity across sequential
  administrator export pages (`page[i].page_token == page[i-1].next_page_token`).
- Repeated/cyclic `nextPageToken` values fail closed as `malformed` with
  `pagination_cycle_detected`.
- Mismatched continuation tokens fail closed as `malformed` with
  `pagination_token_mismatch`.
- A multi-page export whose final page still carries a non-null
  `nextPageToken` resolves to `status="partial"` with
  `partial_reasons=["truncated_pagination_pages"]`.
- An empty list (`[]`) on an approved terminal page is valid data and returns
  `status="complete"` with empty record tuples.

## 8. Replay cases

<!-- BEGIN CASE TABLE -->
| case | report_type | enrollment | status | page_token |
|---|---|---|---|---|
| `managed-device-hardware-fleet` | countChromeHardwareFleetDevices | managed | complete |  |
| `managed-device-attention` | countChromeDevicesThatNeedAttention | managed | complete |  |
| `managed-device-aue` | countChromeDevicesReachingAutoExpirationDate | managed | complete |  |
| `managed-app-counts` | countInstalledApps | managed | complete |  |
| `managed-app-devices-separated` | findInstalledAppDevices | managed | complete |  |
| `managed-browser-versions` | countChromeVersions | managed | complete |  |
| `managed-browser-profile-versions` | countChromeProfileVersions | managed | complete |  |
| `managed-browser-attention` | countChromeBrowsersNeedingAttention | managed | complete |  |
| `pagination-admin-export-page-0` | countInstalledApps | managed | complete | page-0 |
| `pagination-admin-export-page-1` | countInstalledApps | managed | complete | EXAMPLE-PAGE-TOKEN-1 |
| `pagination-admin-export-empty-page` | countChromeVersions | managed | complete | EXAMPLE-PAGE-TOKEN-FINAL |
| `unmanaged-chromeos-unknown` | countChromeHardwareFleetDevices | unmanaged | unknown |  |
| `unknown-enrollment-state` | countChromeVersions | unknown | unknown |  |
| `missing-readonly-scope-unknown` | countInstalledApps | managed | unknown |  |
| `api-permission-denied-unknown` | countChromeDevicesThatNeedAttention | managed | unknown |  |
| `unsupported-report-saas-usage` | findSaasUsage | managed | unsupported |  |
| `unsupported-device-control-wipe` | wipeDevice | managed | unsupported |  |
| `redacted-identifiers-and-credentials` | findInstalledAppDevices | managed | complete |  |
| `malformed-missing-payload-bucket` | countChromeVersions | managed | malformed |  |
| `denied-api-error-400` | countChromeHardwareFleetDevices | managed | denied |  |
<!-- END CASE TABLE -->

## 9. Executable contract and tests

```text
PYTHONPATH=packages pytest -p no:cacheprovider -q tests/contracts/test_e11_wp10_consume_approved_read_only_chrom.py
```

The offline test suite verifies:
- pinned Chrome Management API v1 references, required scope, and
  `not-yet-verified` platform matrix status;
- separate modeling of `device_records`, `app_records`, and
  `managed_browser_records`;
- `unknown` disposition with zero fabricated inventory for unmanaged ChromeOS,
  unknown enrollment, missing OAuth scopes, and API 403 `PERMISSION_DENIED`;
- `unsupported` disposition for unsupported reports and device-control/write
  actions;
- multi-page fake administrator export pagination, terminal empty pages,
  truncated pagination (`partial`), cyclic `nextPageToken`, and mismatched
  continuation tokens;
- redaction of unit serials, MAC addresses, user emails, annotated fields, and
  credential keys without storing values;
- strict `user_data` vs `hardware_catalog` / `software_catalog` isolation;
- `schemas/observations/v1.json` envelope alignment and zero network module
  imports.

## 10. Deferred and unexercised

- No live Google Workspace / Chrome Enterprise Core tenant or enrolled
  ChromeOS hardware device was contacted.
- Platform-matrix replay for `ChromeOS` remains `not-yet-verified` until
  approved isolated lab enrollment evidence is recorded.
- Native children #805 and #806 own the planned
  `tests/fixtures/uad/e11/chromeos/managed/` and
  `tests/contracts/uad/e11/chromeos/managed/` verification artifacts.

## 11. References

- Chrome Management API overview: https://developers.google.com/chrome/management
- Chrome Management API v1 `customers.reports`: https://developers.google.com/chrome/management/reference/rest/v1/customers.reports
- Repository: `docs/architecture/three-collections.md`,
  `docs/adrs/0002-passive-source-contract.md`, `schemas/observations/v1.json`,
  `project/platform-matrix.yaml`.
