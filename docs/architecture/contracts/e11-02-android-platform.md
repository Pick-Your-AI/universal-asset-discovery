# E11-02: Android API-Level Capability Registry (Package Visibility, Build Fields, Restricted Identifiers)

Contract for `UAD-E11-WP02-T01` ([#773](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/773)). Defines the API-level capability registry for the Android collector: which fields are available, restricted or unsupported at each API level, with evidence; how package visibility works under API 30+; and how restricted hardware identifiers are replaced by app-scoped identities while unit serials stay out of the shared catalogs. Implementation: `collectors/android/platform/capability_registry.py` (Python 3.12+ standard library only). Unit suite: `tests/unit/test_android_capability_registry.py`.

## 1. Pinned platform reference

The registry is implemented and checked against **Android 15 (API level 35)** as the reference platform. Older levels are resolved from the recorded introduction/deprecation thresholds below.

| Topic | Pinned official reference (checked 2026-12-06 UTC) |
| --- | --- |
| Package visibility | https://developer.android.com/training/package-visibility |
| `<queries>` manifest element | https://developer.android.com/guide/topics/manifest/queries-element |
| `QUERY_ALL_PACKAGES` (restricted) | https://developer.android.com/reference/android/permission/QUERY_ALL_PACKAGES |
| Play policy for QUERY_ALL_PACKAGES | https://support.google.com/googleplay/android-developer/answer/10158779 |
| Managed profiles / DPC | https://developer.android.com/work/managed-profiles · https://developer.android.com/reference/android/app/admin/DevicePolicyManager |
| Identifier changes / ANDROID_ID | https://android-developers.googleblog.com/2017/04/changes-to-device-identifiers-in.html · https://developer.android.com/reference/android/provider/Settings.Secure |

## 2. Disposition model

`resolve_capability(capability_id, *, api_level, target_sdk, permissions=(), enrollment="none")` returns:

```json
{
  "capability_id": "string",
  "status": "available | restricted | unsupported",
  "inferred": false,
  "evidence": {"reason_code": "string", "api_level": 35, "detail": "string", "references": ["urls"]}
}
```

- **`available`** — the field can be read in this context; evidence names the API-level basis.
- **`restricted`** — readable only with a permission/enrollment this context does not hold (`os_permission_limited`, `permission_denied`, `play_policy_requires_management`). The value is omitted when denied; **nothing is ever fabricated**.
- **`unsupported`** — the capability does not exist at this API level (`api_not_available`), is out of scope (`unknown_capability`), or is a Phase 1 control action (`passive_phase1_violation`).
- `inferred` is always `false`: the registry never guesses a value from unrelated evidence.

`resolve_all(**context)` returns the same shape for every registered capability id.

## 3. Package visibility (API 30+)

- **`package_visibility_queries`**: below API 30 legacy full visibility applies (`legacy_full_visibility`); from API 30 the default filtered view applies and the collector declares the packages it needs via `<queries>` (`<package>`, `<intent>`, `<provider>`) — no runtime permission (`queries_declaration`). Status: **available** at every API level.
- **`package_visibility_query_all`** (`QUERY_ALL_PACKAGES`):
  - API < 30 → **unsupported** (`api_not_available`).
  - API ≥ 30 without the granted permission → **restricted** (`permission_denied`).
  - API ≥ 30 granted but outside approved Device/Profile Owner enrollment → **restricted** (`play_policy_requires_management`).
  - API ≥ 30 granted under `device_owner` / `profile_owner` → **available** (`enterprise_exception`).
- **Invisible packages are recorded `unknown`, never `uninstalled_inferred`.** Cross-profile enumeration (personal profile cannot see the work profile) is recorded with `cross_profile_visibility: "unknown"`.

## 4. Build fields

`Build` / `Build.VERSION` fields (`build.MODEL`, `build.MANUFACTURER`, `build.HARDWARE`, `build.DEVICE`, `build.PRODUCT`, `build.BRAND`, `build.BOARD`, `build.BOOTLOADER`, `build.FINGERPRINT`, `build.VERSION.RELEASE`, `build.VERSION.SDK_INT`, `build.VERSION.INCREMENTAL`, `build.TIME`, `build.SUPPORTED_ABIS`) are **available** without any permission from their recorded introduction API (`build.SUPPORTED_ABIS` from API 21, the rest from API 1). Below the introduction API the field is **unsupported** (`api_not_available`).

## 5. Restricted identifiers vs app-scoped identities

| Capability | Disposition | Rule |
| --- | --- | --- |
| `build_serial` (`Build.getSerial()`) | available / restricted | `targetSdk < 26` → available (`pre_deprecation`). Otherwise requires `READ_PRIVILEGED_PHONE_STATE` (`privileged_permission`), or Device/Profile Owner from API 29 (`device_owner_profile_owner_exception`). Denied → **restricted** (`os_permission_limited`); omitted, never fabricated. |
| `imei` | available / restricted | Requires `READ_PRIVILEGED_PHONE_STATE`; otherwise **restricted** (`os_permission_limited`). |
| `mac_address` | restricted | Real device MAC requires privileged access; the app-scoped randomized MAC is not a unit identifier. |
| `android_id` (`Settings.Secure.ANDROID_ID`) | available | App-scoped (signing key + user); API 3+. |
| `enrollment_uuid` | available | Collector-generated app-scoped enrollment UUID. **This is the identity the collector uses for unit records — never serial/IMEI.** |

## 6. Passive-only rules

Phase 1 is passive. `device_control`, `workload_start`, `config_write`, `app_install` and `cert_install` are always **unsupported** (`passive_phase1_violation`); the registry never exercises device-control or workload actions.

## 7. Catalog boundary

`catalog_admission(capability_id)`:

- `user_data_only` for `build_serial`, `imei`, `mac_address`, `android_id`, `enrollment_uuid` — unit serials, MACs and app-scoped identities are `user_data` fields. `hardware_catalog` / `software_catalog` admission rejects them outright (zero leakage into shared catalogs, logs or telemetry).
- `catalog_safe` for build fields and package-visibility capabilities — these describe product classes and installed software, not individual physical units.
- `unsupported` for anything unregistered.

## 8. Enforcement

- Implementation: `collectors/android/platform/capability_registry.py`.
- Unit suite: `tests/unit/test_android_capability_registry.py` — matrix tests over target SDK changes, denied permissions and platform exceptions, plus a full-registry sweep asserting every resolution stays in `{available, restricted, unsupported}` with `inferred: false`.

```sh
PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q tests/unit/test_android_capability_registry.py
```
