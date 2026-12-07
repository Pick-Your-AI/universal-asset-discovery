# E11-03 - Android Enterprise Read-Only Enrollment Import Contract

Status: Accepted initial contract for `UAD-E11-WP03-T01` ([#774](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/774))

Parent: `UAD-E11-WP03` ([#758](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/758)) - native children: fixtures #791, contract verification #792.

## 1. Purpose and scope

This contract defines how `collectors/android/enterprise/` imports approved
Android Enterprise enrollment records in read-only mode
(`enterprises.devices.list`, `enterprises.devices.get`,
`enterprises.policies.get`) into source-scoped `user_data` records. It maps
managed device references and policy capabilities without importing personal
applications, fails closed on unavailable or write-capable admin scopes,
preserves source payload lineage and explicit `unverified_fields`, and handles
redacted pagination and retired enrollments.

The importer is 100% offline: it consumes recorded synthetic JSON payloads and
never opens a network connection, modifies enterprise policies, creates
enrollment tokens, or issues device-control commands.

Implementation: `collectors/android/enterprise/e11_wp03_android_enterprise_policy.py`,
`collectors/android/enterprise/e11_wp03_android_enterprise.py`.
Fixture: `collectors/android/enterprise/fixtures.json`.
Tests: `tests/contracts/test_e11_wp03_import_approved_android_enterpri.py`.

## 2. Pinned platform and upstream reference

Checked **2026-12-06 UTC** against **Android 15 (API level 35)** as the
reference platform:

| Topic | Pinned official reference (checked 2026-12-06 UTC) |
| --- | --- |
| Android Enterprise / Work | https://developer.android.com/work |
| Android Management API | https://developers.google.com/android/management |
| Managed profiles / BYOD | https://developer.android.com/work/managed-profiles |
| DevicePolicyManager | https://developer.android.com/reference/android/app/admin/DevicePolicyManager |

`project/platform-matrix.yaml` marks Android `not-yet-verified` with
`evidence: null`. This contract records capability and import boundaries only
and does not upgrade the platform-matrix status.

## 3. Approved read-only operations, admin scopes, and zero device control

Only three read-only inventory operations are accepted:

- `enterprises.devices.list` (requires `androidmanagement.readonly` or `androidmanagement.devices.readonly`)
- `enterprises.devices.get` (requires `androidmanagement.readonly` or `androidmanagement.devices.readonly`)
- `enterprises.policies.get` (requires `androidmanagement.readonly` or `androidmanagement.policies.readonly`)

Every other operation (`enterprises.devices.patch`, `enterprises.devices.delete`,
`enterprises.devices.issueCommand`, `enterprises.policies.patch`,
`enterprises.enrollmentTokens.create`, `wipe`, `lock`, `reboot`,
`start_workload`) is classified `refused` and returns `status: "unsupported"`
with `partial_reasons: ["write_or_device_control_refused"]` before reading any
payload. Every output record carries `zero_device_control_commands: true` and
`passive_compute_opt_in_required: true` (ADR 0002).

Admin scope evaluation is fail-closed:

- Empty or missing `granted_scopes`, or scopes lacking the required read-only
  scope for the requested operation, return `status: "denied"` with
  `partial_reasons: ["insufficient_admin_scope"]` and parse zero payload data.
- Write-capable OAuth scopes (`androidmanagement`,
  `https://www.googleapis.com/auth/androidmanagement`, `androidmanagement.write`)
  are rejected in read-only mode (`status: "denied"`,
  `partial_reasons: ["write_scope_not_allowed_in_readonly_mode"]`).
- API error responses with HTTP `401`/`403` or `PERMISSION_DENIED` /
  `INSUFFICIENT_SCOPE` / `UNAUTHENTICATED` fail closed as `status: "denied"`
  with `partial_reasons: ["insufficient_admin_scope"]`.

## 4. Enrollment modes and personal-app exclusion

| Enrollment mode | Management / ownership | Hardware identifiers | Personal apps |
| --- | --- | --- | --- |
| `fully_managed` | `DEVICE_OWNER` / `COMPANY_OWNED` | Retained in `user_data` only | Never imported |
| `work_profile_byod` | `PROFILE_OWNER` / `PERSONALLY_OWNED` | Withheld (`hardware_identifiers_withheld`); unexpected IDs redacted | Strictly excluded; zero personal metadata retained |
| `cope` | `PROFILE_OWNER` / `COMPANY_OWNED` | Corporate/ESID retained in `user_data` only | Strictly excluded; zero personal metadata retained |
| `dedicated_device` | `DEVICE_OWNER` / `COMPANY_OWNED` | Retained in `user_data` only | Never imported |
| `retired` | `DELETED` / `DISABLED` / `RETIRED` / `DEPROVISIONED` | Tombstone lineage only | Active apps cleared; no capabilities fabricated |
| `unknown` | Unverified | Not queried | Fails closed as `unsupported` |

Personal-app exclusion is strict:

- `applicationReports` entries are classified by `classify_application_entry`.
- Only entries with a verified managed source (`WORK_PROFILE`, `FULLY_MANAGED`,
  `DEDICATED_DEVICE`, `MANAGED_PLAY`, `ENTERPRISE_MANAGED`) and without
  personal-profile markers are admitted to `managed_applications`.
- Entries marked `PERSONAL`, `PERSONAL_PROFILE`, `UNMANAGED`,
  `BYOD_PERSONAL`, `isPersonalProfile: true`, `isWorkProfile: false`, or
  `managed: false` increment `excluded_personal_apps_count` and trigger
  `personal_applications_excluded`. Personal package names, display names, and
  versions are **never** stored anywhere in the output record, `redacted_fields`,
  or `catalog_projection`.
- Entries lacking a verified managed source increment
  `excluded_unverified_apps_count` and are recorded in `unverified_fields`
  without guessing.

## 5. Retained field policy

Only explicitly allowlisted keys leave the payload; dropped keys (such as
`pushNotificationToken`, `authToken`, `customWebhookSecret`, `signingKeyCert`,
and unexpected BYOD hardware IDs) are recorded by **name** in `redacted_fields`
and their values are discarded.

<!-- BEGIN FIELD POLICY TABLE -->
| surface | retained fields | user_data-only fields |
|---|---|---|
| device ref | `apiLevel`, `appliedPolicyName`, `appliedPolicyVersion`, `appliedState`, `enrollmentTime`, `lastPolicySyncTime`, `lastStatusReportTime`, `managementMode`, `name`, `ownership`, `policyCompliant`, `policyName`, `retiredAt`, `retirementReason`, `state`, `userName` | `name`, `userName` |
| hardwareInfo | `bluetoothMacAddress`, `brand`, `enterpriseSpecificId`, `hardware`, `imei`, `manufacturer`, `meid`, `model`, `serialNumber`, `wifiMacAddress` | `bluetoothMacAddress`, `enterpriseSpecificId`, `imei`, `meid`, `serialNumber`, `wifiMacAddress` |
| softwareInfo | `androidBuildNumber`, `androidBuildTime`, `androidVersion`, `bootloaderVersion`, `deviceKernelVersion`, `primaryLanguageCode`, `securityPatchLevel` | none |
| managed applicationReports | `applicationSource`, `displayName`, `packageName`, `state`, `versionCode`, `versionName` | none |
| policy capabilities | `bluetoothDisabled`, `cameraDisabled`, `crossProfilePolicies`, `encryptionPolicy`, `keyguardDisabledFeatures`, `minimumPasswordQuality`, `mountPhysicalMediaDisabled`, `name`, `personalUsagePolicies`, `playStoreMode`, `screenCaptureDisabled`, `statusReportingSettings`, `usbFileTransferDisabled`, `version` | `name` |
| response envelope | `enrollmentState`, `enterpriseId`, `name` | `enrollmentState`, `enterpriseId`, `name` |
<!-- END FIELD POLICY TABLE -->

## 6. Query scope, redacted pagination, and lineage

`EnterpriseQueryScope` retains `tenant_id` (lowercase UUID), `enterprise_id`,
`device_id` (platform-generated lowercase UUID), `enrollment_mode`,
`operation`, `granted_scopes`, `queried_at` (ISO-8601 UTC ending in `Z`),
`redact_page_tokens`, and optional `pagination`.

For `enterprises.devices.list`:

- When `redact_page_tokens` is `true` (default), non-placeholder raw
  `nextPageToken` values are replaced by deterministic digests
  (`REDACTED:<sha256_12>`) in `response_pagination.next_token` with
  `token_redacted: true`, `"nextPageToken"` added to `redacted_fields`, and
  `"page_token_redacted"` added to `partial_reasons`.
- Terminal pages emit `next_token: null`; an empty `devices: []` page is
  valid and never triggers an uninstall inference.
- Every record preserves `source_record_id`, `source_payload_sha256`,
  `schema_version: "1.0.0"`, `collector_version`, `inferred: false`, and explicit
  `unverified_fields` for any missing or unverified attributes.

## 7. Output record and collection boundaries

Status values: `complete`, `partial`, `retired`, `denied`, `unsupported`,
`malformed`.

`catalog_projection(record)` emits only catalog-safe `hardware_catalog` product
attributes (`brand`, `manufacturer`, `model`, `hardware`) and `software_catalog`
OS/managed-app metadata (`androidVersion`, `androidBuildNumber`,
`securityPatchLevel`, `apiLevel`, `packageName`, `displayName`, `versionName`,
`versionCode`, `applicationSource`, `state`). For `retired`, `denied`,
`unsupported`, and `malformed` statuses, `catalog_projection` emits empty lists.
Any attempt to include a `user_data_only` field raises
`EnterpriseContractError`.

## 8. Replay cases

<!-- BEGIN CASE TABLE -->
| case | operation | enrollment | status | page |
|---|---|---|---|---|
| `fully-managed-device-get` | enterprises.devices.get | fully_managed | complete |  |
| `work-profile-byod-personal-apps-excluded` | enterprises.devices.get | work_profile_byod | partial |  |
| `work-profile-byod-unexpected-hardware-identifiers` | enterprises.devices.get | work_profile_byod | partial |  |
| `cope-work-and-personal-isolation` | enterprises.devices.get | cope | partial |  |
| `dedicated-device-policy-get` | enterprises.policies.get | dedicated_device | complete |  |
| `redacted-pagination-page-0` | enterprises.devices.list | fully_managed | partial | 0 |
| `redacted-pagination-page-1` | enterprises.devices.list | fully_managed | partial | 1 |
| `redacted-pagination-last-page` | enterprises.devices.list | fully_managed | complete | 2 |
| `retired-enrollment-deleted` | enterprises.devices.get | retired | retired |  |
| `retired-enrollment-disabled-list` | enterprises.devices.list | fully_managed | retired |  |
| `insufficient-scope-missing-readonly` | enterprises.devices.list | fully_managed | denied |  |
| `insufficient-scope-empty` | enterprises.devices.get | fully_managed | denied |  |
| `insufficient-scope-policy-read` | enterprises.policies.get | fully_managed | denied |  |
| `insufficient-scope-api-403` | enterprises.devices.list | fully_managed | denied |  |
| `refused-write-scope-only` | enterprises.devices.get | fully_managed | denied |  |
| `unsupported-device-control-command` | enterprises.devices.issueCommand | fully_managed | unsupported |  |
| `unsupported-unknown-enrollment` | enterprises.devices.get | unknown | unsupported |  |
| `malformed-missing-devices` | enterprises.devices.list | fully_managed | malformed |  |
| `malformed-enrollment-mismatch` | enterprises.devices.get | work_profile_byod | malformed |  |
| `unverified-fields-explicit` | enterprises.devices.get | fully_managed | complete |  |
<!-- END CASE TABLE -->

## 9. Enforcement and deferred scope

```text
PYTHONPATH=packages pytest -p no:cacheprovider -q tests/contracts/test_e11_wp03_import_approved_android_enterpri.py
```

- Deferred: live Android Management API OAuth token exchange and physical
  Android Enterprise enrollment verification on approved test accounts; native
  children #791/#792 own the `tests/fixtures/uad/e11/android/enterprise/` and
  `tests/contracts/uad/e11/android/enterprise/` verification artifacts.
- Repository references: `docs/architecture/three-collections.md`,
  `docs/architecture/security.md`, `docs/adrs/0002-passive-source-contract.md`,
  `docs/architecture/contracts/e11-02-android-platform.md`,
  `schemas/observations/v1.json`.
