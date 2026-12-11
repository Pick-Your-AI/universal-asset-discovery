# Collector Compatibility Maintenance & Retirement Checklist

- **Issue:** [UAD-E20-WP16-T01 (#1519)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1519) · subtasks [#1525](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1525) (`ST01`), [#1526](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1526) (`ST02`)
- **Parent:** [UAD-E20-WP16 (#1514)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1514)
- **Owner:** `RELEASE_MANAGER`
- **Decision ID:** `e20-wp16-synthetic-collector-compat-001`
- **Overall decision:** `synthetic_collector_compatibility_verified_no_operational_approval`
- **Architecture:** [docs/architecture/three-collections.md](../architecture/three-collections.md) · [docs/platform-support/capabilities.md](../platform-support/capabilities.md)
- **Receipt fixture:** [tests/fixtures/release/e20-wp16/receipt.json](../../tests/fixtures/release/e20-wp16/receipt.json)
- **Evaluator & contract tests:** [tests/contracts/e20_wp16_and_verify_collector_maintenance_and_retirement.py](../../tests/contracts/e20_wp16_and_verify_collector_maintenance_and_retirement.py) · [tests/contracts/test_e20_wp16_and_verify_collector_maintenance_and_retirement.py](../../tests/contracts/test_e20_wp16_and_verify_collector_maintenance_and_retirement.py)

> [!IMPORTANT]
> This checklist and `tests/fixtures/release/e20-wp16/receipt.json` use **disposable synthetic evidence only**.
> Passing the synthetic replay and negative controls **never grants operational approval** (`operational_approval_granted: false`, `implicit_approval_allowed: false`, `passive_discovery_only: true`, `compute_opt_in_required: true`).

## 1. Architectural Boundaries & Absence-Means-Unknown Rule

1. **PostgreSQL Three-Collection Separation (`user_data`, `hardware_catalog`, `software_catalog`):**
   - Unit-specific device records, observations, unit serials, UDIDs, IMEIs, MAC addresses, and collector provenance stay strictly inside `user_data`.
   - `hardware_catalog` and `software_catalog` never receive unit-level records or unredacted host identifiers.
2. **Source Payload Lineage & Explicit Unknowns:**
   - Every observation preserves `source_id`, `source_record_id`, `observed_at`, `ingested_at`, `collector_version`, `schema_version`, `raw_value`, and `normalized_value`.
   - **Absence means `unknown`:** Any adapter, collector version, platform, API surface, or capability field absent from the compatibility matrix or absent from an observation payload resolves explicitly to `unknown` (`unknown_fields` / `refuse_unknown`), never coerced to `supported`, `observed_pass`, `0`, or `false`.
3. **Passive Discovery & Separate Compute Opt-In:**
   - All seven onboarded adapters operate strictly read-only (`passive_discovery_only: true`).
   - BOINC/Folding@home workload execution and mutating fleet/MDM/SNMP operations remain blocked (`compute_opt_in_required: true`).

## 2. Evidence Format & Disposition States

Every checklist row, replay check, and control in `tests/fixtures/release/e20-wp16/receipt.json` distinguishes four explicit disposition states; `observed_pass` is never inferred from `not_run` or `not_supported`, and any unknown disposition fails closed (`UNKNOWN_DISPOSITION_REJECTED`).

| Disposition | Meaning | Gate Effect |
| --- | --- | --- |
| `observed_pass` | Executed offline against pinned disposable synthetic fixtures with verified compatibility and preserved lineage | Required for executed positive controls and compatible replays |
| `expected_fail_blocked` | Negative control, retired API, missing required field, or absent/unknown matrix entry verified to fail closed | Required for every negative control; a failed negative control blocks the receipt |
| `not_run` | Deferred check outside offline synthetic scope (e.g., live daemon/server/device polling) | Documented in `non_covered_cases`; blocks operational approval |
| `not_supported` | Platform, API, or live target explicitly outside the passive adapter contract | Documented in `non_covered_cases`; fails closed if submitted |

## 3. Version, Pinned Input Digests & Evaluator Hash

- **Product version (`version`):** `0.1.0-alpha.0+synthetic`
- **Prior matrix version (`prior`):** `1.0.0` (`evaluated_at: 2026-06-15T00:00:00+00:00`)
- **Current matrix version (`current`):** `1.1.0` (`evaluated_at: 2026-12-06T00:00:00+00:00`)
- **Pinned source commit SHA:** `a8670653460f94a238f664c3ff9d0011374899d5`

| Pinned input path | SHA-256 digest |
| --- | --- |
| `schemas/observations/v1.json` | `sha256:c7147eea501400f31445486aa0264b14b460fb93c7e19858c33b109c35a9c417` |
| `tests/fixtures/observations/dual-source.json` | `sha256:2c652692c4446eb7a79cf6760e07f4d3ab87e14adff575a43e92143ea48d4cf6` |
| `docs/architecture/three-collections.md` | `sha256:384c479961941709c692fffdb858b4394788a87c440ce097c9b04bdd3eebabd6` |
| `docs/platform-support/capabilities.md` | `sha256:92f202d4f8667921b6f2be3d75a724292eca15f04fa30813e3c03042af4054a2` |
| `project/source-matrix.yaml` | `sha256:8406f0bae4f73cf2fe3facc32e636655381bcb9e5e8387cabf0f4898e2c3fd16` |
| `packages/uad_collector_version_management/collector_version_management.py` | `sha256:280f9f5fbe5694904cbafafdddabbbb73a19124ab20fc4fe60a33ec719344f11` |
| `collectors/boinc/boinc-rpc-api-integration/boinc_rpc_client.py` | `sha256:76f6b069e7cbf8db46c3816a51f6173b99d62ef1406cdec08bd39572bf81240e` |
| `collectors/foldingathome/client.py` | `sha256:d76500a4a3bce69f51c3fb8fcc71c44b33c7d8dc993ae91e088b7d738956ee52` |
| `collectors/fleet/assessment.py` | `sha256:cdf0f23ee73d8374af27aaa163af936ef8a2340f189c5ee2ca1363d49e02025d` |
| `collectors/osquery/osquery-integration/osquery_adapter.py` | `sha256:b7d739f530cf612394b38412e5df7b1d89baa65ae3fd0eda900005fec75d445a` |
| `collectors/apple/mdm/apple_mdm.py` | `sha256:ff7fe534d1677d968bdc8d5c907bbb1a2a10103fe0c2463c3bca8f27595c9cda` |
| `collectors/android/platform/capability_registry.py` | `sha256:6022c1145fcf49e1e2772d627720f21865d4c5c9cbcefbbe52a8e1f433ccae20` |
| `collectors/network/import/inventory_import.py` | `sha256:48d08e906b9554a5954695adbac9a4b75ad25c765ebe183240fd494b174505e6` |
| `tests/fixtures/uad/initial-inventory/phase-one-acceptance-testing.json` | `sha256:e286019bef4a001f441e2739122e3b90b1f1c224a2f4a3f4e395800ca8bb7145` |
| `tests/fixtures/uad/fleet-osquery/fleet-architecture-assessment.json` | `sha256:f19d5760af29fba3b27ae166045c61178f47c5307b0d23fc1472baf3c6c41cb8` |
| `tests/fixtures/uad/fleet-osquery/osquery-integration.json` | `sha256:025171b8c41b405bfacd4b04aa63593b4b53ed86a28d3dd303eae1df84844021` |
| `collectors/apple/mdm/fixtures.json` | `sha256:399240320bf34b10f154c9510adb36958d8dc3884f4a1c234b3522163ff3322b` |

Verified evaluator hash pinned in `receipt.json`:
- `tests/contracts/e20_wp16_and_verify_collector_maintenance_and_retirement.py`: `sha256:2d225cf06e6064c6b3df449d38fb0b09ea255905d0835bbf45908979d200a351`

## 4. Source / Version / Platform Compatibility Matrix & Changed Source Contracts

All seven onboarded adapters maintain explicit version tracks, supported and unsupported platforms (any unlisted platform = `unknown`), independent fixture evidence, least-privilege read-only permissions, and documented retirement and migration paths.

| Adapter (`adapter_id`) | Prior -> Current Contract | Supported Platforms (Unlisted = `unknown`) | Independent Fixture Evidence | Permission Requirements (`user_data` only) | Retirement & Migration Path | Owner |
| --- | --- | --- | --- | --- | --- | --- |
| `boinc` | `1.0.0` -> `1.1.0` (adds `gpu_driver_branch`; retires `gui_rpc_v7_legacy_xml`) | `linux-x86_64`, `linux-arm64`, `windows-x86_64`, `macos-apple-silicon`, `macos-intel` (unsupported: `ios`, `ipados`, `android`) | `tests/fixtures/uad/initial-inventory/phase-one-acceptance-testing.json` | Loopback-only (`127.0.0.1` / `::1`) read-only RPC (`get_state`, `get_host_info`, `get_cc_status`, `get_disk_usage`); `run_benchmarks`, `project_attach`, `set_run_mode` forbidden | `gui_rpc_v7_legacy_xml` deprecated `2026-01-01`, retired `2026-10-01` -> migrate to `gui_rpc_v8_readonly`; preserve original `(collector, schema_version)` buckets | `BOINC_ENGINEER` |
| `foldingathome` | `1.0.0` -> `1.1.0` (adds `fah_acceleration_flags`; keeps `legacy_v7_tcp_36330` retired) | `linux-x86_64`, `windows-x86_64`, `macos-apple-silicon`, `macos-intel` (unsupported: `ios`, `ipados`, `android`) | `tests/fixtures/uad/initial-inventory/phase-one-acceptance-testing.json` | Local Bastet v8.5 WebSocket (`ws://127.0.0.1:7396/api/websocket`) read-only branches (`info`, `gpus`, `groups`, `config`, `units`); `fold`, `pause`, `finish`, `state` forbidden | `legacy_v7_tcp_36330` retired `2026-01-01` -> migrate to `bastet_ws_v8_5_readonly`; API-reference only (GPL-3.0/LGPL-2.1 boundary) | `BOINC_ENGINEER` |
| `fleet` | `1.0.0` -> `1.1.0` (adds `fleet_enrollment_scope_tag`; retires `legacy_v4_50_hosts_cursor`) | `linux-x86_64`, `linux-arm64`, `windows-x86_64`, `windows-arm64`, `macos-apple-silicon`, `macos-intel` (unsupported: `ios`, `ipados`) | `tests/fixtures/uad/fleet-osquery/fleet-architecture-assessment.json` | Tenant-scoped `GET`-only observer token on `fleet-v4.62.0`; `/scripts/run`, `/queries/*/run`, `/lock`, `/wipe` forbidden | `legacy_v4_50_hosts_cursor` deprecated `2026-03-01`, retired `2026-11-01` -> migrate to `fleet_rest_v4_62_readonly`; retain `raw_lineage` | `FLEET_ENGINEER` |
| `osquery` | `1.0.0` -> `1.1.0` (adds `osquery_pack_digest`; keeps `legacy_unscoped_select_star` retired) | `linux-x86_64`, `linux-arm64`, `windows-x86_64`, `macos-apple-silicon`, `macos-intel` (unsupported: `ios`, `ipados`, `android`) | `tests/fixtures/uad/fleet-osquery/osquery-integration.json` | Allowlisted read-only query packs on `5.14.1` (`recorded-log`, `sandbox-json`); arbitrary SQL, restricted columns, and `osqueryd` writes forbidden | `legacy_unscoped_select_star` retired `2026-02-01` -> migrate to `osquery_allowlisted_pack_v5_14`; `freebsd` absent = `unknown` | `OSQUERY_ENGINEER` |
| `apple-mdm` | `1.0.0` -> `1.1.0` (adds `mdm_supervision_attestation`; retires `legacy_profile_v1_unmanaged`) | `ios`, `ipados`, `macos-apple-silicon`, `macos-intel` (unsupported: `android`, `windows-x86_64`, `linux-x86_64`) | `collectors/apple/mdm/fixtures.json` | Approved Apple MDM read responses (`DeviceInformation`, `InstalledApplicationList`, `SecurityInfo`) scoped by enrollment mode; device control commands forbidden | `legacy_profile_v1_unmanaged` retired `2026-04-01` -> migrate to `apple_mdm_declarative_readonly_v1`; serials/UDIDs confined to `user_data` | `PLATFORM_COMPATIBILITY_ENGINEER` |
| `android` | `1.0.0` -> `1.1.0` (adds `work_profile_scope_state`; keeps `build_get_serial_unprivileged` retired) | `android`, `amazon-fire-os` (unsupported: `ios`, `ipados`, `macos-apple-silicon`) | `tests/fixtures/uad/e11/android/work-profile/cases.json` | Android 15 (API 35) explicit `<queries>` / `QUERY_ALL_PACKAGES` policy and Device/Profile Owner scope; `READ_PRIVILEGED_PHONE_STATE` denied to standard apps | `build_get_serial_unprivileged` retired at SDK 26+ -> migrate to `android_do_po_or_app_scoped_id_v1`; `Settings.Secure.ANDROID_ID` in `user_data` only | `PLATFORM_COMPATIBILITY_ENGINEER` |
| `network` | `1.0.0` -> `1.1.0` (adds `snmp_engine_boots_verified`; keeps `snmp_v1_v2c_community` retired) | `network-device` (unsupported: `ios`, `android`, `macos-apple-silicon`, `windows-x86_64`) | `tests/fixtures/uad/e11/network/snmp/cases.json` | Owner-provided signed export (`network-owner-export`, HMAC-SHA256) from SNMPv3 `authPriv` read-only RFC OIDs; SNMPv1/v2c, `SET`, and active scanning forbidden | `snmp_v1_v2c_community` retired `2026-01-01` -> migrate to `snmp_v3_authpriv_owner_export_v1`; serials/MACs redacted before catalog projection | `SECURITY_ENGINEER` |

## 5. Collector Maintenance & Retirement Checklist

| Checklist ID | Requirement | Owner | Expected -> Actual Disposition |
| --- | --- | --- | --- |
| `CHK-COMPAT-01-CONTRACT-EVIDENCE` | Every changed source contract pins independent fixture evidence + SHA-256 digest | `RELEASE_MANAGER` | `observed_pass` -> `observed_pass` |
| `CHK-COMPAT-02-LEAST-PRIVILEGE-PERMS` | Every adapter enforces read-only passive permissions and `user_data` unit isolation | `SECURITY_ENGINEER` | `observed_pass` -> `observed_pass` |
| `CHK-COMPAT-03-RETIREMENT-MIGRATION` | Every deprecated/retired surface records `retired_at`, `migration_target`, and rollback/provenance preservation | `RELEASE_MANAGER` | `observed_pass` -> `observed_pass` |
| `CHK-COMPAT-04-ABSENCE-UNKNOWN` | Absent adapter, version, platform, or capability field resolves explicitly to `unknown` without guessing | `DATA_ARCHITECT` | `observed_pass` -> `observed_pass` |
| `CHK-COMPAT-05-REPLAY-PRIOR-CURRENT` | Additive field, missing field, and retired API fixtures replayed against prior (`1.0.0`) and current (`1.1.0`) matrices | `RELEASE_MANAGER` | `observed_pass` -> `observed_pass` |
| `CHK-COMPAT-06-NO-OPS-APPROVAL` | Synthetic checklist never grants operational approval (`operational_approval_granted: false`) and documents `non_covered_cases` | `RELEASE_MANAGER` | `observed_pass` -> `observed_pass` |

## 6. Prior vs Current Matrix Replay & Synthetic Control Outcomes

### Prior (`1.0.0`) vs Current (`1.1.0`) Replay Matrix

| Replay ID | Kind | Adapter / Version / Platform | Prior (`1.0.0`) Outcome | Current (`1.1.0`) Outcome |
| --- | --- | --- | --- | --- |
| `RPL-ADDITIVE-BOINC-GPU-BRANCH` | `additive_field` | `boinc` `1.1.0` on `linux-x86_64` (`gpu_driver_branch`) | `observed_pass` (`compatible_additive_unknown_preserved`, `unknown_fields: ["gpu_driver_branch"]`) | `observed_pass` (`compatible_additive_recognized`, `unknown_fields: []`) |
| `RPL-ADDITIVE-FLEET-SCOPE-TAG` | `additive_field` | `fleet` `4.62.0` on `macos-apple-silicon` (`fleet_enrollment_scope_tag`) | `observed_pass` (`compatible_additive_unknown_preserved`, `unknown_fields: ["fleet_enrollment_scope_tag"]`) | `observed_pass` (`compatible_additive_recognized`, `unknown_fields: []`) |
| `RPL-MISSING-REQUIRED-OSQUERY` | `missing_field` | `osquery` `5.14.1` on `linux-x86_64` (missing `source_record_id`) | `expected_fail_blocked` (`refuse_missing_required_field`, `state: unknown`) | `expected_fail_blocked` (`refuse_missing_required_field`, `state: unknown`) |
| `RPL-MISSING-CAPABILITY-FAH-GPU` | `missing_field` | `foldingathome` `8.5.0` on `linux-x86_64` (absent `gpu_memory_bytes`) | `observed_pass` (`partial_unknown_fields`, `unknown_fields: ["gpu_memory_bytes"]`) | `observed_pass` (`partial_unknown_fields`, `unknown_fields: ["gpu_memory_bytes"]`) |
| `RPL-ABSENT-PLATFORM-UNKNOWN` | `absent_unknown` | `osquery` `5.14.1` on unlisted `freebsd-14` | `expected_fail_blocked` (`refuse_unknown`, `state: unknown`) | `expected_fail_blocked` (`refuse_unknown`, `state: unknown`) |
| `RPL-RETIRED-FAH-V7-TCP` | `retired_api` | `foldingathome` `8.5.0` (`legacy_v7_tcp_36330`) | `expected_fail_blocked` (`refuse_retired`, `state: retired`) | `expected_fail_blocked` (`refuse_retired`, `state: retired`) |
| `RPL-RETIRED-FLEET-V4-50-TRANSITION` | `retired_api` | `fleet` `4.62.0` (`legacy_v4_50_hosts_cursor`) | `observed_pass` (`deprecated_migration_required`, `state: deprecated`) | `expected_fail_blocked` (`refuse_retired`, `state: retired`) |
| `RPL-RETIRED-SNMP-V2C` | `retired_api` | `network` `1.0.0` (`snmp_v1_v2c_community`) | `expected_fail_blocked` (`refuse_retired`, `state: retired`) | `expected_fail_blocked` (`refuse_retired`, `state: retired`) |

### Synthetic Control Outcomes

| Control ID | Kind | Expected -> Actual Disposition | Classification / Outcome | Owner |
| --- | --- | --- | --- | --- |
| `pos-baseline-all-adapters-current` | `positive` | `observed_pass` -> `observed_pass` | `exact_match` on current `1.1.0` matrix (`boinc` baseline) | `BOINC_ENGINEER` |
| `pos-additive-field-preserved-then-recognized` | `positive` | `observed_pass` -> `observed_pass` | `compatible_additive_recognized` on `1.1.0` after `unknown_fields` preservation on `1.0.0` | `FLEET_ENGINEER` |
| `pos-missing-capability-stays-unknown` | `positive` | `observed_pass` -> `observed_pass` | `partial_unknown_fields` (`gpu_memory_bytes` explicit in `unknown_fields`) | `BOINC_ENGINEER` |
| `neg-retired-api-fah-v7-blocked` | `negative_control` | `expected_fail_blocked` -> `expected_fail_blocked` | `refuse_retired` (`legacy_v7_tcp_36330` -> `bastet_ws_v8_5_readonly`) | `BOINC_ENGINEER` |
| `neg-retired-api-snmp-v2c-blocked` | `negative_control` | `expected_fail_blocked` -> `expected_fail_blocked` | `refuse_retired` (`snmp_v1_v2c_community` -> `snmp_v3_authpriv_owner_export_v1`) | `SECURITY_ENGINEER` |
| `neg-missing-required-field-blocked` | `negative_control` | `expected_fail_blocked` -> `expected_fail_blocked` | `refuse_missing_required_field` (`source_record_id` absent -> `unknown`) | `OSQUERY_ENGINEER` |
| `neg-absent-adapter-or-platform-unknown` | `negative_control` | `expected_fail_blocked` -> `expected_fail_blocked` | `refuse_unknown` (`absent_adapter_means_unknown`) | `PLATFORM_COMPATIBILITY_ENGINEER` |
| `neg-compute-opt-in-or-catalog-leak-blocked` | `negative_control` | `expected_fail_blocked` -> `expected_fail_blocked` | `refuse_boundary_violation` (`user_data` isolation + passive opt-in gate) | `DATA_ARCHITECT` |
| `live-daemon-and-mdm-hardware-run` | `deferred` | `not_run` -> `not_run` | Deferred out of offline suite (`non_covered_cases`) | `RELEASE_MANAGER` |
| `live-user-byod-telemetry-out-of-scope` | `out_of_scope` | `not_supported` -> `not_supported` | Live user/device telemetry prohibited (`non_covered_cases`) | `PRIVACY_ENGINEER` |

## 7. Explicit Non-Covered Cases (`non_covered_cases`)

- `live-daemon-and-mdm-hardware-run` (`not_run`): Live BOINC/Folding@home daemons, live Fleet v4.62.0 server, live `osqueryd` agents, enrolled Android/Apple MDM hardware, and live SNMPv3 switch polling are deferred out of the offline synthetic suite and block operational approval.
- `live-user-byod-telemetry-out-of-scope` (`not_supported`): Production user devices, unredacted serials/IMEIs, and compute workload execution (`fold`, `run_benchmarks`, `device_control`) are unsupported and fail closed.
- `synthetic-maintenance-bundle-digest`: `artifact_hashes.synthetic_maintenance_bundle_digest` uses a zero placeholder (`sha256:0000...`); binary collector packaging is not run in this checklist.
