# E11-11: Fire OS Collector & Android-Compatible Passive API Qualification

Contract for `UAD-E11-WP11-T01` ([#782](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/782)).
Parent: `UAD-E11-WP11` ([#766](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/766)) · Dependency: `UAD-E11-WP02-T01` ([#773](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/773)) · Planned subtasks: `UAD-E11-WP11-T01-ST01` ([#807](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/807)), `UAD-E11-WP11-T01-ST02` ([#808](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/808)).

Implementation: `collectors/fireos/collector/e11_wp11_fireos_collector.py` (Python 3.12+ standard library only, 100% offline).
Synthetic fixtures: `tests/fixtures/uad/e11/fireos/collector/cases.json`.
Contract test suite: `tests/contracts/test_e11_wp11_qualify_android_compatible_passi.py`.

---

## 1. Pinned Platform Reference & Matrix Status

`project/platform-matrix.yaml` lists `Amazon Fire OS` with status **`not-yet-verified`** (`evidence: null`), and `docs/quality/platform-matrix.md` records `RTE-FIREOS-ARM64-NOTRUN` as `not_run` pending isolated physical Fire OS hardware. This contract defines the offline capability qualification rules and synthetic collector behavior; it **never** promotes `Amazon Fire OS` to verified native hardware support.

| Topic | Pinned Official Reference (checked 2026-12-06 UTC) |
| --- | --- |
| Fire OS Overview | https://developer.amazon.com/docs/fire-tablets/fire-os-overview.html |
| Unsupported Android APIs on Fire OS | https://developer.amazon.com/docs/fire-tablets/unsupported-android-apis.html |
| Fire TV Device Specifications | https://developer.amazon.com/docs/fire-tv/device-specifications.html |
| Android Package Visibility | https://developer.android.com/training/package-visibility |
| Android `<queries>` Manifest Element | https://developer.android.com/guide/topics/manifest/queries-element |
| Android `QUERY_ALL_PACKAGES` | https://developer.android.com/reference/android/permission/QUERY_ALL_PACKAGES |
| Android Identifier Changes | https://android-developers.googleblog.com/2017/04/changes-to-device-identifiers-in.html |
| Android `Settings.Secure` | https://developer.android.com/reference/android/provider/Settings.Secure |

---

## 2. Fire OS Version & API-Level Qualification Matrix

Each Fire OS major release maps to a documented AOSP Android base API level. Claims that fall outside the mapped Fire OS versions or whose `api_level` contradicts the Fire OS version remain explicitly `unknown`.

| Fire OS Major | Name | Underlying Android Base | Android API Level | Support State |
| --- | --- | --- | --- | --- |
| `5` | `Fire OS 5` | `Android 5.1` | `22` | `qualified_baseline` |
| `6` | `Fire OS 6` | `Android 7.1.2` | `25` | `qualified_baseline` |
| `7` | `Fire OS 7` | `Android 9` | `28` | `qualified_baseline` |
| `8` | `Fire OS 8` | `Android 11` | `30` | `qualified_baseline` |

### Bounded Qualified Synthetic Fire Models

Only models in `QUALIFIED_FIRE_MODELS` matching their expected Fire OS major version and API level receive `model_qualification_status: "qualified_offline_synthetic"`:

- `AFTT-SYNTH` (`Fire TV Stick (synthetic-fos5-api22)`, Fire OS 5, API 22)
- `KFFOWI-SYNTH` (`Fire Tablet (synthetic-fos6-api25)`, Fire OS 6, API 25)
- `KFONWI-SYNTH` (`Fire HD 8 (synthetic-gen10)`, Fire OS 7, API 28)
- `KFTRWI-SYNTH` (`Fire HD 10 (synthetic-gen11)`, Fire OS 7, API 28)
- `KFRAWI-SYNTH` (`Fire HD 8 (synthetic-gen12)`, Fire OS 8, API 30)
- `KFSNWI-SYNTH` (`Fire Max 11 (synthetic-gen13)`, Fire OS 8, API 30)

**Unsupported Fire models:** Any model outside `QUALIFIED_FIRE_MODELS`, any unrecognized Fire OS version, or any model/API-level mismatch fails to qualify and retains:

- `model_qualification_status: "unknown"`
- `hardware_profile_status: "unknown"`
- `package_visibility.status: "unknown"` (`visibility_limited: true`, `undeclared_packages_visibility: "unknown"`)
- `catalog_id: null`, `match_confidence: null`, `inferred: false`

Android parity is **never** inferred for an unsupported Fire model.

---

## 3. Graceful Degradation Without Google Services (GMS)

Amazon Fire OS devices omit Google Mobile Services (`com.google.android.gms`, `com.android.vending`, `com.google.android.gsf`).

- GMS-dependent capabilities (`google_play_services`, `play_integrity_attestation`, `play_install_referrer`, `fcm_messaging`, `gms_advertising_id`, `play_managed_configurations`) degrade cleanly to:
  - `status: "unsupported"`
  - `degraded: true`
  - `inferred: false`
  - `evidence.reason_code: "google_services_unavailable"` (or `"fireos_gms_not_supported"` if an unverified GMS claim is present on Fire OS).
- The collector records `collection_status: "degraded"` and `google_services_status: "unavailable"`, never throws, and continues collecting AOSP-compatible passive `Build.*` fields, app-scoped `enrollment_uuid` / `android_id`, and scoped package visibility according to the Fire OS API level.
- Absent GMS never blocks AOSP discovery and never causes synthetic/default GMS values to be fabricated.

---

## 4. Package Visibility by Fire OS API Level

Building on `collectors/android/platform/capability_registry.py` (`UAD-E11-WP02-T01`):

| Fire OS / API Context | `package_visibility_queries` | `package_visibility_query_all` | `package_visibility.status` & Unknown Invariant |
| --- | --- | --- | --- |
| Qualified model, API `< 30` (e.g. Fire OS 6 API 25, Fire OS 7 API 28) | `available` (`legacy_full_visibility`) | `unsupported` (`api_not_available`) | `available_legacy`; `visibility_limited: true`; `cross_profile_visibility: "unknown"`; `undeclared_packages_visibility: "unknown"` |
| Qualified model, API `>= 30` (Fire OS 8 API 30), unmanaged or without `QUERY_ALL_PACKAGES` | `available` (`queries_declaration`) | `restricted` (`permission_denied` or `enterprise_management_required`) | `unknown`; `visibility_limited: true`; undeclared packages remain `"unknown"` (never `"uninstalled_inferred"`) |
| Qualified model, API `>= 30` (Fire OS 8 API 30), `QUERY_ALL_PACKAGES` granted + `device_owner` / `profile_owner` | `available` (`queries_declaration`) | `available` (`enterprise_exception`) | `available_enterprise_all`; `cross_profile_visibility: "unknown"` |
| Unsupported Fire model or unverified Fire OS version (any API level) | `unknown` (`unsupported_fire_model_visibility_unknown`) | `unknown` (`unsupported_fire_model_visibility_unknown`) | `unknown`; `visibility_limited: true`; `undeclared_packages_visibility: "unknown"` |

Note: Because Google Play Store is absent on Fire OS, unmanaged `QUERY_ALL_PACKAGES` at API `>= 30` resolves `restricted` with reason `enterprise_management_required` rather than a Google Play policy surface.

---

## 5. Restricted Identifiers, Passive Phase 1, and Three-Collection Isolation

1. **Restricted identifiers vs app-scoped identities:**
   - `build_serial`, `imei`, and `mac_address` remain `user_data_only`; when unprivileged (`target_sdk >= 26` without `READ_PRIVILEGED_PHONE_STATE` or `device_owner`/`profile_owner` at API 29+), they resolve `restricted` (`os_permission_limited`), are omitted from `user_data_record.identifiers`, and are redacted as `[REDACTED-SYNTHETIC]` in `observation_envelope.raw_value` lineage.
   - `enrollment_uuid` (collector-generated) and `android_id` (`Settings.Secure.ANDROID_ID`, API 3+) are `user_data_only` app-scoped identities.
2. **Passive Phase 1 only (ADR 0002):**
   - `device_control`, `workload_start`, `config_write`, `app_install`, `cert_install`, `adb_shell`, `boinc_start`, `fah_fold`, `workload_execute`, and `compute_execute` always resolve `unsupported` (`passive_phase1_violation`).
   - `passive_discovery_only: true` and `compute_opt_in_granted: false` on every result.
   - Revoked or inactive consent (`consent_active: false`) fails closed with `collection_status: "denied"`, `reason_code: "consent_revoked"`, and zero emitted observations.
3. **PostgreSQL three-collection separation:**
   - Unit-specific fields (`tenant_id`, `device_id`, `enrollment_uuid`, `android_id`, `build_serial`, `imei`, `mac_address`, `source_id`, `observation_id`, `unit_serial`) stay exclusively inside `user_data`.
   - `catalog_projection(collected)` emits only `catalog_safe` product metadata into `hardware_catalog` (with `model: "unknown"` for unsupported Fire models) and `software_catalog` (preserving integer `version_code` and string `version_name` without coercion), and `validate_catalog_candidate` raises `FireOSCatalogBoundaryError` on any `user_data_only` field.
   - `observation_envelope` conforms to `schemas/observations/v1.json` with `catalog_id: null`, `match_confidence: null`, `observed_at <= ingested_at`, and explicit `quality` state/reasons.

---

## 6. Offline Verification

```text
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e11_wp11_qualify_android_compatible_passi.py
python3 -B /tmp/uad-preflight-audit.py <worktree> <base_sha>
```
