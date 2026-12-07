# E11-22: Offline Platform Contract Test Harness with Per-Target Skips and Receipts

Contract for `UAD-E11-WP22-T01` ([#845](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/845)).
Parent: `UAD-E11-WP22` ([#825](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/825)) · subtasks `UAD-E11-WP22-T01-ST01` ([#869](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/869)), `UAD-E11-WP22-T01-ST02` ([#870](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/870)).

## 1. Purpose and scope

Defines and implements the 100% offline platform contract test harness under `collectors/testing/platform/` (Python 3.12+ standard library only):

- Policy and expected matrix: `collectors/testing/platform/e11_wp22_platform_contract_policy.py`
- Harness, receipt verification, and JUnit XML renderer: `collectors/testing/platform/e11_wp22_platform_contract_harness.py`
- Synthetic fixture matrix and negative controls: `collectors/testing/platform/e11_wp22_platform_fixtures.json`
- Contract test suite: `tests/contracts/test_e11_wp22_build_offline_platform_contract.py`

The harness validates synthetic device/API fixtures across **managed** and **unmanaged** enrollment modes, verifies explicit **unknown/restricted/unavailable coverage** without fabrication, records **honest per-target native runtime skips**, and emits **tamper-evident SHA-256 receipts** and JUnit XML reports.

## 2. Honesty boundary and pinned references

| Topic | Pinned reference (checked 2026-12-07 UTC) |
| --- | --- |
| Three independent collections | `docs/architecture/three-collections.md` |
| Platform support policy | `docs/architecture/platform-support.md` |
| Project platform matrix | `project/platform-matrix.yaml` |
| Canonical observation envelope v1 | `schemas/observations/v1.json` |
| Android package visibility | https://developer.android.com/training/package-visibility |
| Apple Device Management | https://developer.apple.com/documentation/devicemanagement |
| Chrome Management Reports API | https://developers.google.com/chrome/management/reference/rest/v1/customers.reports |
| Raspberry Pi revision codes | https://www.raspberrypi.com/documentation/computers/raspberry-pi.html#raspberry-pi-revision-codes |
| SNMPv2/v3 MIB-II (`RFC 3418`) | https://www.rfc-editor.org/rfc/rfc3418 |

**Core non-inference rule:** `project/platform-matrix.yaml` marks every platform as `not-yet-verified` with `evidence: null`. Device/API fixtures cover managed and unmanaged behavior, and **device-runtime proof is never inferred from mock or synthetic results**. Offline harness runs never promote `project/platform-matrix.yaml` statuses and always emit `device_runtime_proven: false` and `platform_matrix_promotion_allowed: false`.

## 3. Expected fixture matrix (CI-enforced)

Every full offline harness run checks all 20 registered platform targets across managed and unmanaged behaviors, expected unknown coverage, and native skip reasons:

<!-- BEGIN EXPECTED FIXTURE MATRIX -->
| target_id | platform | architecture | management_category | enrollment_mode | native_skip_reason | expected_unknown_fields |
|---|---|---|---|---|---|---|
| `android-unmanaged-api35` | `Android` | `arm64-v8a` | `unmanaged` | `none` | `offline_harness_no_device_runtime` | `cross_profile_packages`, `build_serial`, `imei` |
| `android-managed-device-owner-api35` | `Android` | `arm64-v8a` | `managed` | `device_owner` | `requires_enterprise_enrollment_lab` | `personal_profile_apps`, `mac_address` |
| `iphone-unmanaged-ios18` | `iPhone` | `arm64` | `unmanaged` | `none` | `offline_harness_no_device_runtime` | `device_wide_software_inventory`, `serial_number`, `udid` |
| `iphone-managed-supervised-ios18` | `iPhone` | `arm64` | `managed` | `supervised_mdm` | `requires_authorized_mdm_lab` | `unpermitted_user_assigned_device_name` |
| `ipad-unmanaged-ipados18` | `iPad` | `arm64` | `unmanaged` | `none` | `offline_harness_no_device_runtime` | `device_wide_software_inventory`, `serial_number`, `udid` |
| `ipad-managed-byod-ipados18` | `iPad` | `arm64` | `managed` | `byod_user_enrollment` | `requires_authorized_mdm_lab` | `personal_applications`, `serial_number`, `udid` |
| `chromeos-unmanaged` | `ChromeOS` | `x86_64` | `unmanaged` | `none` | `offline_harness_no_device_runtime` | `managed_browser_inventory`, `device_fleet_telemetry` |
| `chromeos-managed-enterprise` | `ChromeOS` | `x86_64` | `managed` | `chrome_enterprise` | `requires_enterprise_enrollment_lab` | `personal_consumer_extensions` |
| `fireos-unmanaged-passive` | `Amazon Fire OS` | `arm64-v8a` | `unmanaged` | `none` | `requires_isolated_hardware_lab` | `fire_launcher_private_packages`, `build_serial` |
| `rpi-unmanaged-bookworm` | `Raspberry Pi` | `aarch64/armhf` | `unmanaged` | `none` | `requires_isolated_hardware_lab` | `unlisted_board_revision_details`, `device_tree_missing_fields` |
| `windows-x86_64-managed` | `Windows x86-64` | `x86_64` | `managed` | `mdm_enrolled` | `host_platform_mismatch` | `bitlocker_recovery_key` |
| `windows-x86_64-unmanaged` | `Windows x86-64` | `x86_64` | `unmanaged` | `none` | `host_platform_mismatch` | `admin_registry_hives`, `restricted_wmi_serial` |
| `windows-arm64-unmanaged` | `Windows ARM64` | `arm64` | `unmanaged` | `none` | `host_platform_mismatch` | `emulated_x64_driver_signatures`, `restricted_wmi_serial` |
| `linux-x86_64-unmanaged` | `Linux x86-64` | `x86_64` | `unmanaged` | `none` | `os_permission_unavailable_offline` | `dmi_product_serial`, `root_only_nvme_smart` |
| `linux-x86_64-managed` | `Linux x86-64` | `x86_64` | `managed` | `fleet_osquery` | `missing_native_tooling` | `container_host_kernel_secrets` |
| `linux-arm64-unmanaged` | `Linux ARM64` | `arm64` | `unmanaged` | `none` | `host_platform_mismatch` | `dmi_product_serial` |
| `macos-apple-silicon-managed` | `macOS Apple Silicon` | `arm64` | `managed` | `mdm_enrolled` | `requires_authorized_mdm_lab` | `filevault_personal_recovery_key` |
| `macos-apple-silicon-unmanaged` | `macOS Apple Silicon` | `arm64` | `unmanaged` | `none` | `os_permission_unavailable_offline` | `mdm_restricted_profiles`, `hardware_serial_number` |
| `macos-intel-unmanaged` | `macOS Intel` | `x86_64` | `unmanaged` | `none` | `host_platform_mismatch` | `mdm_restricted_profiles`, `hardware_serial_number` |
| `network-devices-snmpv3-export` | `Network devices` | `vendor_appliance` | `managed` | `owner_authorized_export` | `offline_harness_no_device_runtime` | `non_allowlisted_vendor_oids` |
<!-- END EXPECTED FIXTURE MATRIX -->

## 4. Per-target native skips and CI receipts

1. **Honest skipped native checks:** Every target in an offline run records `native_check_outcome: "skipped_native"` with a canonical `native_skip_reason` from `NATIVE_SKIP_REASONS`:
   - `offline_harness_no_device_runtime`
   - `requires_isolated_hardware_lab`
   - `requires_authorized_mdm_lab`
   - `requires_enterprise_enrollment_lab`
   - `host_platform_mismatch`
   - `missing_native_tooling`
   - `os_permission_unavailable_offline`
2. **Never fold skips into passes:** `summary.native_passed_count` and `summary.device_runtime_proven_count` are strictly `0` in offline runs; `summary.native_skipped_count` equals the number of evaluated targets.
3. **Tamper-evident receipts:** Each target receipt and the top-level harness receipt carry a deterministic `receipt_sha256` computed over canonical JSON. `verify_receipt(receipt)` fails closed on any SHA-256 mismatch, count mismatch, or attempt to claim `device_runtime_proven: true`.
4. **JUnit XML output:** `render_junit_xml(receipt)` emits three test cases per target (`offline_fixture_contract`, `unknown_coverage`, and `native_device_runtime`), where `native_device_runtime` always contains `<skipped type="skipped_native" message="...">`.

## 5. Unknown coverage and fail-closed negative controls

- Every target explicitly declares `unknown_fields` with status in `{unknown, restricted, unavailable}`, `inferred: false`, `value: null`, and a non-empty `reason_code`.
- Attempting to set `inferred: true` or populate a fabricated value fails closed (`fabricated_unknown_field`).
- Claiming `device_runtime_proven: true` from a synthetic/mock fixture fails closed (`mock_cannot_prove_device_runtime`).
- Claiming `native_check.status == "passed"` offline fails closed (`unverified_native_pass_claimed`).
- Attempting to promote `platform_matrix_status` from `not-yet-verified` fails closed (`cannot_promote_matrix_from_synthetic`).
- Non-synthetic fixtures fail closed (`non_synthetic_fixture_rejected`).

## 6. Three-collection separation, lineage, and passive discovery

- **`user_data`:** Holds the `schemas/observations/v1.json`-compatible `observation_envelope` (`source_id`, `source_record_id`, `device_id`, `observation_id`, `observed_at <= ingested_at`, `collector_version`, `schema_version: "1.0.0"`, sanitized `raw_value` preserving `raw_payload_sha256` and `suppressed_unit_fields`, `normalized_value`, `catalog_id: null`, `match_confidence: null`, and `quality`) plus unit-specific identifiers (`serial_number`, `udid`, `imei`, `mac_address`, `android_id`, `enrollment_uuid`, `hostname`, etc.).
- **`hardware_catalog` and `software_catalog`:** Receive only unit-free product/OS metadata via `catalog_admission(field_path)` (which defaults fail-closed to `user_data_only`). Any unit identifier in catalog claims raises `catalog_boundary_violation`.
- **Passive Phase 1 & secret hygiene:** `passive_only: true` and `compute_opt_in_granted: false` are enforced on every bundle and target. Compute/control keys (`compute_opt_in`, `start_compute`, `wipe`, `active_scan`, etc.) fail closed (`passive_discovery_violation`), and credential-bearing keys fail closed (`secret_present`) without echoing secret values.

## 7. Enforcement

```sh
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e11_wp22_build_offline_platform_contract.py
```
