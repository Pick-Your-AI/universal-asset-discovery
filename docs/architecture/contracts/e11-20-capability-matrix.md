# E11-20: Versioned Platform-by-Permission Capability Matrix Contract

Status: Checked contract for `UAD-E11-WP20-T01` ([#843](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/843)).

Parent: `UAD-E11-WP20` ([#823](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/823)) · Subtasks: `UAD-E11-WP20-T01-ST01` ([#865](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/865)), `UAD-E11-WP20-T01-ST02` ([#866](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/866)).

## 1. Purpose and Scope

This contract publishes and enforces the versioned platform-by-permission capability matrix across mobile and managed platforms (**Android**, **iPhone**, **iPad**, **ChromeOS**, **Amazon Fire OS**):

- Policy module: `collectors/capability/matrix/e11_wp20_capability_matrix_policy.py` (Python 3.12+ stdlib only, 100% offline)
- Matrix validator & renderer: `collectors/capability/matrix/e11_wp20_capability_matrix.py`
- Synthetic fixtures & negative controls: `tests/fixtures/uad/e11/capability/matrix/e11_wp20_capability_matrix_cases.json`
- Contract verification suite: `tests/contracts/test_e11_wp20_publish_versioned_platform_by_pe.py`

Core acceptance and testing invariants:

1. **Distinguish `unmanaged`, `managed`, and `uncertain` coverage for `hardware` and `software`:** Every covered platform publishes explicit capability cells across all three management tiers (`unmanaged`, `managed`, `uncertain`) and both asset scopes (`hardware`, `software`), recording OS version, architecture, enrollment mode, and required permissions.
2. **Every `supported` cell cites a source and fixture:** Any cell claiming `disposition: "supported"` must cite an approved `source` in `APPROVED_SOURCES` and an existing repository `fixture` path in `APPROVED_FIXTURE_PATHS` with a synthetic evidence grade (`F0-synthetic-offline`, `F1-replay-golden`, or `F2-emulator-sandbox`). Missing, unapproved, or non-existent source/fixture claims fail closed.
3. **Render `unknown` instead of `false`:** Uncertain, unverified, permission-denied, or visibility-filtered states (such as API 30+ undeclared Android packages, cross-profile work-profile visibility, unmanaged ChromeOS, deferred `NotNow`/`Idle` Apple MDM, unverified hardware revisions, or unqualified Fire OS models) carry `disposition: "unknown"` and MUST render as `"unknown"` — never `false`, `False`, or `0`.
4. **Reject unsupported claims fail-closed:** Boolean dispositions, unmanaged iOS/iPadOS device-wide software scans, BYOD hardware unit identifiers, unmanaged ChromeOS admin reports, Fire OS Google Mobile Services (GMS), passive Phase 1 device-control/compute actions, cross-platform iOS/iPadOS equivalency, and unverified native hardware promotions (`F3-approved-native`) are rejected fail-closed.

## 2. Pinned Upstream Sources and Platform Matrix Honesty Boundary

`project/platform-matrix.yaml` marks `Android`, `iPhone`, `iPad`, `ChromeOS`, and `Amazon Fire OS` as `not-yet-verified` with `evidence: null`. This contract publishes versioned offline synthetic capability evidence (`matrix_version: 2026.12.07-e11-wp20.1`, `schema_version: 1.0.0`) and never upgrades live-hardware verification status without isolated F3 hardware proof.

<!-- BEGIN PINNED SOURCES TABLE -->
| source_id | contract | implementation | pinned_reference |
|---|---|---|---|
| `android_enterprise` | `docs/architecture/contracts/e11-03-android-enterprise.md` | `collectors/android/enterprise/e11_wp03_android_enterprise.py` | https://developers.google.com/android/management |
| `android_native` | `docs/architecture/contracts/e11-01-android-collector.md` | `collectors/android/collector/e11_wp01_android_collector.py` | https://developer.android.com/training/package-visibility |
| `android_platform_registry` | `docs/architecture/contracts/e11-02-android-platform.md` | `collectors/android/platform/capability_registry.py` | https://developer.android.com/reference/android/permission/QUERY_ALL_PACKAGES |
| `android_work_profile` | `docs/architecture/contracts/e11-04-android-work-profile.md` | `collectors/android/work-profile/e11_wp04_work_profile.py` | https://developer.android.com/work/managed-profiles |
| `apple_byod` | `docs/architecture/contracts/e11-09-apple-byod.md` | `collectors/apple/byod/e11_wp09_apple_byod.py` | https://support.apple.com/guide/deployment/user-enrollment-and-device-management-dep23db2037d/web |
| `apple_ios` | `docs/architecture/contracts/e11-05-apple-ios.md` | `collectors/apple/ios/e11_wp05_ios_capability_adapter.py` | https://developer.apple.com/documentation/uikit/uidevice |
| `apple_ipados` | `docs/architecture/contracts/e11-06-apple-ipados.md` | `collectors/apple/ipados/e11_wp06_ipados_adapter.py` | https://support.apple.com/guide/deployment/shared-ipad-overview-dep9a34c2ba2/web |
| `apple_mdm` | `docs/architecture/contracts/e11-07-apple-mdm.md` | `collectors/apple/mdm/apple_mdm.py` | https://developer.apple.com/documentation/devicemanagement |
| `apple_supervised` | `docs/architecture/contracts/e11-08-apple-supervised.md` | `collectors/apple/supervised/e11_wp08_apple_supervised.py` | https://support.apple.com/guide/deployment/about-device-supervision-dep1d89f0bff/web |
| `chromeos_managed` | `docs/architecture/contracts/e11-10-chromeos-managed.md` | `collectors/chromeos/managed/e11_wp10_chrome_management_reports.py` | https://developers.google.com/chrome/management/reference/rest/v1/customers.reports |
| `fireos_collector` | `docs/architecture/contracts/e11-11-fireos-collector.md` | `collectors/fireos/collector/e11_wp11_fireos_collector.py` | https://developer.amazon.com/docs/fire-tablets/fire-os-overview.html |
<!-- END PINNED SOURCES TABLE -->

## 3. Versioned Platform-by-Permission Capability Matrix

<!-- BEGIN VERSIONED MATRIX TABLE -->
| cell_id | platform | os_version | arch | tier | enrollment | scope | capability | permissions | disposition | rendered | source | fixture |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `CAP-AND-UNMANAGED-HW-BUILD` | Android | Android 15 (API 35) | `arm64-v8a` | `unmanaged` | `unmanaged` | `hardware` | `android_build_public_fields` | none | `supported` | `supported` | `android_native` | `collectors/android/collector/e11_wp01_synthetic_fixtures.json` |
| `CAP-AND-UNMANAGED-HW-SERIAL` | Android | Android 15 (API 35, targetSdk>=26) | `arm64-v8a` | `unmanaged` | `unmanaged` | `hardware` | `android_build_serial_imei` | READ_PRIVILEGED_PHONE_STATE | `restricted` | `restricted` | `android_platform_registry` | `tests/fixtures/uad/e11/android/platform/cases.json` |
| `CAP-AND-UNMANAGED-SW-QUERIES` | Android | Android 15 (API 35) | `arm64-v8a` | `unmanaged` | `unmanaged` | `software` | `android_package_visibility_queries` | manifest:<queries> | `supported` | `supported` | `android_native` | `collectors/android/collector/e11_wp01_synthetic_fixtures.json` |
| `CAP-AND-MANAGED-HW-DO-PO` | Android | Android 15 (API 35) | `arm64-v8a` | `managed` | `device_owner / profile_owner` | `hardware` | `android_enterprise_device_inventory` | androidmanagement.readonly, device_owner_or_profile_owner | `supported` | `supported` | `android_enterprise` | `collectors/android/enterprise/fixtures.json` |
| `CAP-AND-MANAGED-SW-QUERY-ALL` | Android | Android 15 (API 35) | `arm64-v8a` | `managed` | `device_owner / profile_owner / work_profile` | `software` | `android_query_all_packages_current_profile` | QUERY_ALL_PACKAGES, device_owner_or_profile_owner | `supported` | `supported` | `android_work_profile` | `collectors/android/work-profile/e11_wp04_fixtures.json` |
| `CAP-AND-UNCERTAIN-HW-UNKNOWN` | Android | Android (unverified enrollment or denied API) | `arm64-v8a` | `uncertain` | `unknown` | `hardware` | `android_unverified_hardware_identifiers` | unknown | `unknown` | `unknown` | `android_platform_registry` | `tests/fixtures/uad/e11/android/platform/cases.json` |
| `CAP-AND-UNCERTAIN-SW-CROSS-PROFILE` | Android | Android 15 (API 35) | `arm64-v8a` | `uncertain` | `work_profile / unknown` | `software` | `android_undeclared_or_cross_profile_packages` | cross_profile_unavailable | `unknown` | `unknown` | `android_work_profile` | `collectors/android/work-profile/e11_wp04_fixtures.json` |
| `CAP-IOS-UNMANAGED-HW-UIDEVICE` | iPhone | iOS 18.0 | `arm64` | `unmanaged` | `unmanaged` | `hardware` | `ios_uidevice_processinfo_descriptors` | ordinary_app_sandbox | `supported` | `supported` | `apple_ios` | `collectors/apple/ios/e11_wp05_ios_fixtures.json` |
| `CAP-IOS-UNMANAGED-SW-SELF-BUNDLE` | iPhone | iOS 18.0 | `arm64` | `unmanaged` | `unmanaged` | `software` | `ios_self_app_bundle` | ordinary_app_sandbox | `supported` | `supported` | `apple_ios` | `collectors/apple/ios/e11_wp05_ios_fixtures.json` |
| `CAP-IOS-UNMANAGED-SW-DEVICE-WIDE-UNSUP` | iPhone | iOS 18.0 | `arm64` | `unmanaged` | `unmanaged` | `software` | `ios_unmanaged_device_wide_software_inventory` | none_possible_app_sandbox | `unsupported` | `unsupported` | `apple_ios` | `collectors/apple/ios/e11_wp05_ios_fixtures.json` |
| `CAP-IOS-MANAGED-HW-SUPERVISED-MDM` | iPhone | iOS 18.0 | `arm64` | `managed` | `supervised` | `hardware` | `ios_mdm_supervised_device_information` | authorized_mdm_supervised, consent_granted | `supported` | `supported` | `apple_supervised` | `collectors/apple/supervised/fixtures.json` |
| `CAP-IOS-MANAGED-SW-BYOD-MANAGED-ONLY` | iPhone | iOS 18.0 | `arm64` | `managed` | `byod_user_enrollment` | `software` | `ios_byod_managed_apps_only` | authorized_mdm_byod_user_enrollment, ManagedAppsOnly=true | `supported` | `supported` | `apple_byod` | `collectors/apple/byod/e11_wp09_fixtures.json` |
| `CAP-IOS-UNCERTAIN-HW-UNKNOWN` | iPhone | iOS 18.0 | `arm64` | `uncertain` | `unknown / NotNow` | `hardware` | `ios_uncertain_enrollment_or_entitlement` | unverified_enrollment_or_entitlement | `unknown` | `unknown` | `apple_mdm` | `collectors/apple/mdm/fixtures.json` |
| `CAP-IOS-UNCERTAIN-SW-UNKNOWN` | iPhone | iOS 18.0 | `arm64` | `uncertain` | `unknown / byod_personal_apps` | `software` | `ios_personal_or_unverified_app_scope` | personal_apps_out_of_policy | `unknown` | `unknown` | `apple_byod` | `collectors/apple/byod/e11_wp09_fixtures.json` |
| `CAP-IPAD-UNMANAGED-HW-TRAITS` | iPad | iPadOS 18.0 | `arm64` | `unmanaged` | `unmanaged` | `hardware` | `ipados_app_scoped_device_traits` | ordinary_app_sandbox | `supported` | `supported` | `apple_ipados` | `collectors/apple/ipados/e11_wp06_ipados_fixtures.json` |
| `CAP-IPAD-UNMANAGED-SW-SELF-BUNDLE` | iPad | iPadOS 18.0 | `arm64` | `unmanaged` | `unmanaged` | `software` | `ipados_self_app_bundle` | ordinary_app_sandbox | `supported` | `supported` | `apple_ipados` | `collectors/apple/ipados/e11_wp06_ipados_fixtures.json` |
| `CAP-IPAD-MANAGED-HW-SUPERVISED` | iPad | iPadOS 18.0 | `arm64` | `managed` | `supervised (Shared iPad IsMultiUser)` | `hardware` | `ipados_mdm_supervised_traits` | authorized_mdm_supervised, consent_granted | `supported` | `supported` | `apple_ipados` | `collectors/apple/ipados/e11_wp06_ipados_fixtures.json` |
| `CAP-IPAD-MANAGED-SW-MDM-APPS` | iPad | iPadOS 18.0 | `arm64` | `managed` | `supervised / byod_user_enrollment` | `software` | `ipados_mdm_installed_application_list` | authorized_mdm_read_only | `supported` | `supported` | `apple_mdm` | `collectors/apple/mdm/fixtures.json` |
| `CAP-IPAD-UNCERTAIN-HW-REVISION` | iPad | iPadOS 18.0 | `arm64` | `uncertain` | `unknown / unverified_revision` | `hardware` | `ipados_unverified_hardware_revision` | primary_evidence_missing | `unknown` | `unknown` | `apple_ipados` | `collectors/apple/ipados/e11_wp06_ipados_fixtures.json` |
| `CAP-IPAD-UNCERTAIN-SW-UNKNOWN` | iPad | iPadOS 18.0 | `arm64` | `uncertain` | `unknown` | `software` | `ipados_unverified_software_scope` | unknown_enrollment_or_deferred | `unknown` | `unknown` | `apple_supervised` | `collectors/apple/supervised/fixtures.json` |
| `CAP-CHROMEOS-UNMANAGED-HW-UNKNOWN` | ChromeOS | ChromeOS (unmanaged) | `x86-64 / arm64` | `unmanaged` | `unmanaged` | `hardware` | `chromeos_unmanaged_hardware_inventory` | chrome_enterprise_enrollment_absent | `unknown` | `unknown` | `chromeos_managed` | `collectors/chromeos/managed/fixtures.json` |
| `CAP-CHROMEOS-UNMANAGED-SW-UNKNOWN` | ChromeOS | ChromeOS (unmanaged) | `x86-64 / arm64` | `unmanaged` | `unmanaged` | `software` | `chromeos_unmanaged_software_inventory` | chrome_enterprise_enrollment_absent | `unknown` | `unknown` | `chromeos_managed` | `collectors/chromeos/managed/fixtures.json` |
| `CAP-CHROMEOS-MANAGED-HW-REPORTS` | ChromeOS | ChromeOS (Chrome Management API v1) | `x86-64 / arm64` | `managed` | `chrome_enterprise_managed` | `hardware` | `chromeos_hardware_fleet_and_aue_reports` | https://www.googleapis.com/auth/chrome.management.reports.readonly | `supported` | `supported` | `chromeos_managed` | `collectors/chromeos/managed/fixtures.json` |
| `CAP-CHROMEOS-MANAGED-SW-APPS-BROWSERS` | ChromeOS | ChromeOS (Chrome Management API v1) | `x86-64 / arm64` | `managed` | `chrome_enterprise_managed` | `software` | `chromeos_installed_apps_and_browser_reports` | https://www.googleapis.com/auth/chrome.management.reports.readonly | `supported` | `supported` | `chromeos_managed` | `collectors/chromeos/managed/fixtures.json` |
| `CAP-CHROMEOS-UNCERTAIN-HW-SCOPE` | ChromeOS | ChromeOS (missing readonly OAuth scope) | `x86-64 / arm64` | `uncertain` | `unknown` | `hardware` | `chromeos_missing_scope_or_unknown_enrollment` | chrome.management.reports.readonly | `unknown` | `unknown` | `chromeos_managed` | `collectors/chromeos/managed/fixtures.json` |
| `CAP-CHROMEOS-UNCERTAIN-SW-SCOPE` | ChromeOS | ChromeOS (missing readonly OAuth scope) | `x86-64 / arm64` | `uncertain` | `unknown` | `software` | `chromeos_missing_scope_software` | chrome.management.reports.readonly | `unknown` | `unknown` | `chromeos_managed` | `collectors/chromeos/managed/fixtures.json` |
| `CAP-FIREOS-UNMANAGED-HW-AOSP` | Amazon Fire OS | Fire OS 7 (API 28) / Fire OS 8 (API 30) | `arm64-v8a / armeabi-v7a` | `unmanaged` | `unmanaged` | `hardware` | `fireos_aosp_build_qualified_model` | qualified_synthetic_fire_model | `supported` | `supported` | `fireos_collector` | `tests/fixtures/uad/e11/fireos/collector/cases.json` |
| `CAP-FIREOS-UNMANAGED-SW-AOSP` | Amazon Fire OS | Fire OS 7 (API 28) / Fire OS 8 (API 30) | `arm64-v8a / armeabi-v7a` | `unmanaged` | `unmanaged` | `software` | `fireos_aosp_package_visibility_no_gms` | manifest:<queries> (API 30+) | `supported` | `supported` | `fireos_collector` | `tests/fixtures/uad/e11/fireos/collector/cases.json` |
| `CAP-FIREOS-MANAGED-HW-DO-PO` | Amazon Fire OS | Fire OS 8 (API 30) | `arm64-v8a` | `managed` | `device_owner / profile_owner` | `hardware` | `fireos_managed_device_owner_hardware` | device_owner_or_profile_owner | `supported` | `supported` | `fireos_collector` | `tests/fixtures/uad/e11/fireos/collector/cases.json` |
| `CAP-FIREOS-MANAGED-SW-QUERY-ALL` | Amazon Fire OS | Fire OS 8 (API 30) | `arm64-v8a` | `managed` | `device_owner / profile_owner` | `software` | `fireos_managed_query_all_packages` | QUERY_ALL_PACKAGES, device_owner_or_profile_owner | `supported` | `supported` | `fireos_collector` | `tests/fixtures/uad/e11/fireos/collector/cases.json` |
| `CAP-FIREOS-UNCERTAIN-HW-UNSUPPORTED-MODEL` | Amazon Fire OS | Fire OS (unqualified model or version mismatch) | `arm64-v8a / unknown` | `uncertain` | `unknown` | `hardware` | `fireos_unqualified_model_hardware` | qualified_fire_model_missing | `unknown` | `unknown` | `fireos_collector` | `tests/fixtures/uad/e11/fireos/collector/cases.json` |
| `CAP-FIREOS-UNCERTAIN-SW-UNDECLARED` | Amazon Fire OS | Fire OS 8 (API 30) | `arm64-v8a` | `uncertain` | `unknown` | `software` | `fireos_undeclared_or_unqualified_software` | unknown | `unknown` | `unknown` | `fireos_collector` | `tests/fixtures/uad/e11/fireos/collector/cases.json` |
<!-- END VERSIONED MATRIX TABLE -->

## 4. Architectural Constraints & Passive Discovery Boundary

1. **PostgreSQL Three-Collection Separation (`user_data`, `hardware_catalog`, `software_catalog`):**
   - Unit-specific identifiers (`device_id`, `tenant_id`, `user_id`, `enrollment_id`, `enrollment_uuid`, `SerialNumber`, `UDID`, `IMEI`, `MEID`, `WiFiMAC`, `BluetoothMAC`, `EthernetMAC`, `build_serial`, `android_id`) remain strictly confined to `user_data`.
   - `catalog_projection(matrix)` admits only unit-free `CATALOG_SAFE_FIELDS` into `hardware_catalog` and `software_catalog` and fails closed (`catalog_boundary_leak`) if any `user_data_only` key appears.
2. **Source Payload Lineage & Explicit Unverified Fields:**
   - `to_observation_envelope(...)` produces `schemas/observations/v1.json`-compatible `user_data` records retaining `source_id`, `source_record_id`, `device_id`, `observation_id`, `observed_at <= ingested_at`, `collector_version`, `schema_version`, `raw_value` (`[REDACTED-SYNTHETIC]` unit serials), `normalized_value.lineage.raw_sha256`, `catalog_id: null`, `match_confidence: null`, and explicit `unverified_fields` (`["live_hardware_qualification", "catalog_match"]`).
3. **Passive Discovery & Separate Compute Opt-In (ADR 0002):**
   - `passive_discovery_only` is always `true`, `compute_opt_in_granted` is always `false`, and `zero_device_control_commands` is always `true`. Any compute start, benchmark, device lock/wipe, or `compute_opt_in_granted: true` claim fails closed (`passive_phase1_violation`).

## 5. Synthetic Replay & Negative Controls

<!-- BEGIN CASE TABLE -->
| case_id | kind | platform | tier | scope | expected_status | expected_rendered |
|---|---|---|---|---|---|---|
| `pos-android-unmanaged-hardware-build-supported` | `positive` | Android | `unmanaged` | `hardware` | `accepted` | `supported` |
| `pos-iphone-managed-byod-apps-supported` | `positive` | iPhone | `managed` | `software` | `accepted` | `supported` |
| `pos-ipad-managed-supervised-hardware-supported` | `positive` | iPad | `managed` | `hardware` | `accepted` | `supported` |
| `pos-chromeos-managed-software-supported` | `positive` | ChromeOS | `managed` | `software` | `accepted` | `supported` |
| `pos-fireos-unmanaged-hardware-no-gms-supported` | `positive` | Amazon Fire OS | `unmanaged` | `hardware` | `accepted` | `supported` |
| `unc-android-cross-profile-renders-unknown` | `uncertain_unknown` | Android | `uncertain` | `software` | `unknown` | `unknown` |
| `unc-chromeos-unmanaged-renders-unknown` | `uncertain_unknown` | ChromeOS | `unmanaged` | `hardware` | `unknown` | `unknown` |
| `unc-ipad-unverified-revision-renders-unknown` | `uncertain_unknown` | iPad | `uncertain` | `hardware` | `unknown` | `unknown` |
| `unc-unmapped-capability-renders-unknown` | `uncertain_unknown` | Android | `unmanaged` | `software` | `unknown` | `unknown` |
| `neg-supported-claim-missing-source-rejected` | `negative_control` | Android | `unmanaged` | `hardware` | `rejected` | `unsupported` |
| `neg-supported-claim-missing-fixture-rejected` | `negative_control` | iPhone | `managed` | `software` | `rejected` | `unsupported` |
| `neg-boolean-false-disposition-rejected` | `negative_control` | ChromeOS | `uncertain` | `software` | `rejected` | `unknown` |
| `neg-ios-unmanaged-device-wide-software-rejected` | `negative_control` | iPhone | `unmanaged` | `software` | `rejected` | `unsupported` |
| `neg-ios-byod-hardware-ids-rejected` | `negative_control` | iPhone | `managed` | `hardware` | `rejected` | `unsupported` |
| `neg-chromeos-unmanaged-admin-reports-rejected` | `negative_control` | ChromeOS | `unmanaged` | `hardware` | `rejected` | `unsupported` |
| `neg-fireos-gms-claim-rejected` | `negative_control` | Amazon Fire OS | `unmanaged` | `software` | `rejected` | `unsupported` |
| `neg-uncertain-tier-claimed-supported-rejected` | `negative_control` | iPad | `uncertain` | `software` | `rejected` | `unsupported` |
| `neg-passive-phase1-control-or-compute-rejected` | `negative_control` | Android | `managed` | `software` | `rejected` | `unsupported` |
| `neg-unknown-platform-rejected` | `negative_control` | FictionalMobileOS | `managed` | `hardware` | `rejected` | `unsupported` |
<!-- END CASE TABLE -->

## 6. Offline Verification

```sh
PYTHONPATH=packages pytest -p no:cacheprovider -q tests/contracts/test_e11_wp20_publish_versioned_platform_by_pe.py
```
