# E11-01: Android Current-Profile Collector Contract (`PackageManager` & `Build`)

Status: Accepted initial contract for `UAD-E11-WP01-T01` ([#734](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/734))

Parent: `UAD-E11-WP01` ([#713](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/713)) — native children: fixtures [#755](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/755), contract verification [#756](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/756).

## 1. Purpose and scope

This contract defines the permission-aware Android current-profile collector adapter in `collectors/android/collector/e11_wp01_android_collector.py` (Python 3.12+ standard library only, 100% offline). It consumes a synthetic local `PackageManager` and `Build` / `Build.VERSION` snapshot for a single current profile (`personal` or `work`), evaluates permissions and API-level capabilities against `collectors/android/platform/capability_registry.py` (`e11-02-android-platform.md`), and emits:

1. A canonical `schemas/observations/v1.json` envelope containing source payload lineage (`provenance`), per-surface and per-capability status (`capability_status`), and explicit `quality` metadata.
2. Separate `user_data`, `hardware_catalog_projection`, and `software_catalog_projection` views enforcing PostgreSQL three-collection isolation.

Implementation: `collectors/android/collector/e11_wp01_android_collector.py`
Synthetic fixtures: `collectors/android/collector/e11_wp01_synthetic_fixtures.json`
Contract test suite: `tests/contracts/test_e11_wp01_collect_current_profile_observat.py`

## 2. Pinned platform reference

Aligned with `docs/architecture/contracts/e11-02-android-platform.md`, the reference platform is **Android 15 (API level 35)** (`PINNED_PLATFORM = {"platform_version": "Android 15", "api_level": 35}`):

| Topic | Pinned reference |
| --- | --- |
| Package visibility (API 30+) | https://developer.android.com/training/package-visibility |
| `<queries>` manifest element | https://developer.android.com/guide/topics/manifest/queries-element |
| `QUERY_ALL_PACKAGES` | https://developer.android.com/reference/android/permission/QUERY_ALL_PACKAGES |
| Managed profiles / DPC | https://developer.android.com/work/managed-profiles |
| `android.os.Build` / `Settings.Secure` | https://developer.android.com/reference/android/provider/Settings.Secure |

## 3. Current-profile & package visibility rules

- **Strict current-profile boundary:** Every collection call targets exactly one `profile_id` (`>= 0`) and `profile_kind` (`personal` or `work`). Packages installed in any other profile are excluded before `raw_value` construction and are never surfaced in `visible_packages`, `explicit_query_results`, or `software_catalog_projection`.
- **Cross-profile isolation:** Cross-profile visibility is always `"unknown"`. Even under `device_owner` or `profile_owner` with `QUERY_ALL_PACKAGES`, querying a package that exists only in another profile returns `visible: false`, `outcome: "unknown"`, `cross_profile_visibility: "unknown"`, and `inferred_uninstalled: false` — never disclosing other-profile inventory.
- **API 30+ visibility filtering (`PackageManager`):**
  - `api_level < 30`: `legacy-full` within the current profile (`visibility_limited: false`).
  - `api_level >= 30` with `QUERY_ALL_PACKAGES` granted AND `enrollment` in `{"device_owner", "profile_owner"}`: `enterprise-full` within the current profile (`visibility_limited: false`).
  - `api_level >= 30` otherwise (including unmanaged `"none"` or `"work_profile"` without Profile/Device Owner): `visibility-limited` (`visibility_limited: true`); only packages matching declared `<queries>` packages/intents or `visibility_exempt` are visible.
- **Invisible apps remain `unknown` and never imply uninstall:**
  - `visibility.invisible_apps_state` is always `"unknown"`.
  - `visibility.absent_package_implies_uninstall` is always `false`.
  - `visibility.all_app_enumeration_assumed` is always `false`.
  - An empty visible package list (`visible_packages: []`) is valid partial observation data (`quality.state: "partial"`), never an uninstall signal.
- **Version representation:** Integer `version_code` (`longVersionCode` >= 1) and nullable string `version_name` (`version_name_state`: `"observed"` or `"unknown"`) are kept strictly distinct without coercion.

## 4. `Build` surface & restricted identifiers

- Public `Build` / `Build.VERSION` fields (`build.MODEL`, `build.MANUFACTURER`, `build.HARDWARE`, `build.DEVICE`, `build.PRODUCT`, `build.BRAND`, `build.BOARD`, `build.BOOTLOADER`, `build.FINGERPRINT`, `build.VERSION.RELEASE`, `build.VERSION.SDK_INT`, `build.VERSION.INCREMENTAL`, `build.TIME`, `build.SUPPORTED_ABIS`) are resolved via `capability_registry.resolve_all(...)`.
- Fields not yet introduced at `context.api_level` (such as `build.SUPPORTED_ABIS` below API 21) resolve `unsupported` (`api_not_available`), are omitted from `build`, and are recorded in `unavailable_build_fields` and `redacted_fields`.
- Restricted hardware identifiers (`build_serial`, `imei`, `mac_address`) when `restricted` by `capability_registry` are never retained in `raw_value`, `normalized_value`, or catalogs; only their field names are recorded in `omitted_restricted_fields` and `redacted_fields`.
- Even when `build_serial` or `android_id` is available, `user_data_identifiers` (alongside app-scoped `enrollment_uuid`) stay strictly in `user_data` and are rejected by `catalog_projection_leaks(...)` if they ever touch `hardware_catalog_projection` or `software_catalog_projection`.

## 5. Surface failure, denied query, API unavailable, and consent states

| Condition | `surfaces.package_manager` / `surfaces.build` | `envelope.quality.state` | Behavior |
| --- | --- | --- | --- |
| `consent_status != "allowed"` | `restricted` (`consent_<status>`) | `unknown` | Fail-closed: `collection_performed: false`, zero packages and zero build fields collected |
| `package_manager_state == "denied"` | `restricted` (`permission_denied` / `play_policy_requires_management`) | `partial` (or `unknown` if `Build` also blocked) | Zero visible packages, `absent_package_implies_uninstall: false`, `Build` preserved if available |
| `package_manager_state == "api_unavailable"` | `unsupported` (`api_not_available`) | `partial` (or `unknown` if `Build` also unavailable) | Zero visible packages, zero fabricated fields, `explicit_query_results` `outcome: "unavailable"` |
| `build_state == "api_unavailable"` | `unsupported` (`api_not_available`) | `partial` (or `unknown` if `PackageManager` also unavailable) | `build: {}`, all `BUILD_FIELDS` recorded under `unavailable_build_fields`, zero fabricated values |
| Both APIs unavailable | both `unsupported` (`api_not_available`) | `unknown` | Valid `v1.json` envelope with provenance and explicit `unavailable` surface status |

## 6. Envelope, provenance, and three-collection separation

Every collection emits a `schemas/observations/v1.json`-compliant `envelope`:

- Required v1 fields: `source_id`, `source_record_id`, `device_id`, `observation_id`, `observed_at`, `ingested_at`, `schema_version` (`"1.0.0"`), `collector_version` (`"android-collector-1.0.0"`), `raw_value`, `normalized_value`, `catalog_id` (`null`), `match_confidence` (`null`), and `quality` (`state`, `reasons`).
- `normalized_value.provenance` (also returned as top-level `provenance`) carries:
  - `raw_sha256`: `sha256:<hex>` of canonical `raw_value`
  - `normalized_sha256`: `sha256:<hex>` of canonical normalized core
  - `lineage`: `[raw_sha256, normalized_sha256]`
  - `origin`: `{"kind": "device_local", "tenant_id": ..., "device_id": ..., "collector": "android_collector", "locator": "android/profile-<id>/package-manager-build"}`
- `normalized_value.capability_status` records `pinned_platform`, `registry_version`, `surfaces` (`package_manager`, `build`), and per-capability resolutions (`status`, `inferred: false`, `reason_code`, `api_level`).
- **Passive-only enforcement (ADR 0002):** `compute_opt_in_granted: true` or any control/compute/uninstall action in `requested_actions` raises `PassiveOnlyViolationError` (`passive_phase1_violation`).

## 7. Required fixture scenarios & verification

`collectors/android/collector/e11_wp01_synthetic_fixtures.json` defines synthetic-only fixtures covering:

- Positive baselines: API 35 `<queries>` visibility filtering, Device Owner `enterprise-full`, and API 29 `legacy-full`
- `empty_visible_list`: zero installed packages and all-filtered current-profile packages
- `denied_query`: denied `PackageManager` query, denied explicit visibility query, and revoked consent
- `same_package_other_profile`: personal-to-work and work-to-personal cross-profile isolation
- `api_unavailable`: unavailable `PackageManager`, unavailable both surfaces, and pre-API-21 `build.SUPPORTED_ABIS`
- Negative controls: passive-only violations, invalid API level, non-UTC timestamp, timestamp skew, unsupported enrollment, and invalid `version_code`/`version_name` types

Run the offline contract suite:

```sh
PYTHONPATH=packages pytest -p no:cacheprovider -q tests/contracts/test_e11_wp01_collect_current_profile_observat.py
```
