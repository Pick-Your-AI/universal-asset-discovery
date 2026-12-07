# E11-04: Android Work/Profile-Scoped Inventory and Revocation Contract

Contract for `UAD-E11-WP04-T01` ([#775](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/775)), parent `UAD-E11-WP04` ([#759](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/759)). Defines how Android passive inventory separates personal and managed work-profile observations in `user_data`, ensures identical package names in both profiles produce distinct observations, and invalidates **only** the work scope when a managed profile is removed.

- Policy module: `collectors/android/work-profile/e11_wp04_work_profile_policy.py`
- Collector & revocation engine: `collectors/android/work-profile/e11_wp04_work_profile.py`
- Synthetic fixture bundle: `collectors/android/work-profile/e11_wp04_fixtures.json`
- Contract test suite: `tests/contracts/test_e11_wp04_separate_work_profile_scoped_inv.py`

## 1. Pinned platform reference

Checked **2026-12-06 UTC** against reference platform **Android 15 (API level 35)**:

| Topic | Pinned official reference |
| --- | --- |
| Managed profiles / Work profile | https://developer.android.com/work/managed-profiles |
| `DevicePolicyManager` | https://developer.android.com/reference/android/app/admin/DevicePolicyManager |
| `UserManager` | https://developer.android.com/reference/android/os/UserManager |
| `UserHandle` | https://developer.android.com/reference/android/os/UserHandle |
| `CrossProfileApps` | https://developer.android.com/reference/android/content/pm/CrossProfileApps |
| `ACTION_MANAGED_PROFILE_REMOVED` | https://developer.android.com/reference/android/content/Intent#ACTION_MANAGED_PROFILE_REMOVED |
| `ACTION_PROFILE_REMOVED` | https://developer.android.com/reference/android/content/Intent#ACTION_PROFILE_REMOVED |
| Package visibility (API 30+) | https://developer.android.com/training/package-visibility |

`project/platform-matrix.yaml` marks `Android` as `not-yet-verified` (`evidence: null`). This contract covers offline synthetic verification only and does not upgrade live-hardware matrix status.

## 2. Profile scope binding and distinct observations

Every observation is bound to a profile scope context (`ProfileScopeContext`) and a canonical scope key:

```text
scope_key = "{tenant_id}:{device_id}:{profile_scope}:{profile_id}:{package_name}"
```

<!-- BEGIN SCOPE POLICY TABLE -->
| profile_scope | profile_id rule | allowed enrollments | revocation & visibility boundary |
| --- | --- | --- | --- |
| `personal` | `profile_id == 0` | `none, work_profile, profile_owner, device_owner` | Unaffected by work-profile removal; cross_profile_visibility=unknown |
| `work` | `profile_id >= 1` | `work_profile, profile_owner` | Invalidated exclusively by work-profile removal; cross_profile_visibility=unknown |
<!-- END SCOPE POLICY TABLE -->

Key rules:

1. **Distinct observations for identical package names:** Installing the same `package_name` (even with identical `version_code`, `version_name`, and `app_label`) under `personal` (`profile_id=0`) and `work` (`profile_id>=1`) produces **two distinct `user_data` observations**, with distinct `observation_id` (deterministic UUIDv5 seeded by tenant, device, profile scope, profile ID, enrollment UUID, package name, and raw digest), distinct `source_record_id`, and distinct `scope_key`.
2. **Display-name (`app_label`) collisions do not merge:** Multiple distinct packages sharing a human-readable `app_label` remain distinct observations keyed by `package_name` within their profile scope.
3. **Same-profile duplicate rejection:** Two entries with the same `package_name` inside the **same** `profile_id` fail closed with `duplicate_package_in_same_profile` rather than silently overwriting raw evidence.
4. **Cross-profile isolation:** Collecting in `personal` excludes `work` packages (and vice versa), recording `cross_profile_visibility: "unknown"` and `cross_profile_excluded_count`. Absent packages are never inferred uninstalled.
5. **API 30+ visibility:** Package visibility follows `collectors/android/platform/capability_registry.py`: `<queries>` declarations under `visibility-limited` mode vs `QUERY_ALL_PACKAGES` under approved `profile_owner` / `device_owner` enrollment.

## 3. Work-profile removal and scope-bounded revocation

When a managed work profile is removed (`ACTION_MANAGED_PROFILE_REMOVED`, `ACTION_PROFILE_REMOVED`, `enterprise_unenrolled`, or `work_consent_revoked`):

- **Work scope only:** `revoke_work_profile(...)` transitions **only** observations matching `(tenant_id, device_id, profile_id)` where `profile_scope == "work"` to:
  - `scope_status = "invalidated"`
  - `revoked = true`
  - `valid_to = revoked_at`
  - `revoked_at`, `revocation_reason`, `revocation_signal` recorded
- **Historical lineage preserved:** Invalidated work observations remain retained in the historical store (`include_invalidated=True`) with their `raw_sha256` and envelope intact; default active queries (`include_invalidated=False`) exclude them.
- **Personal scope preserved:** All `personal` (`profile_id=0`) observations on the same device—including the personal instance of any package name also present in the removed work profile—remain `scope_status = "active"`, `revoked = false`, `valid_to = null`, and subsequent `personal` collections continue normally.
- **Fail-closed post-removal collection:** Any collection attempt targeting the removed work `profile_id` or its revoked `enrollment_uuid` at `observed_at >= revoked_at` (including the exact boundary `observed_at == revoked_at`) returns `status: "revoked"`, `reason: "work_profile_removed"`, `collection_performed: false`, `packages_collected_count: 0`, and emits zero observations.
- **Personal guard:** Attempting `revoke_work_profile` on `profile_id=0` or a `personal` profile fails closed with `personal_profile_not_revocable_by_work_removal`.

## 4. Three-collection separation, lineage, and unverified fields

- **`user_data`:** Retains `tenant_id`, `device_id`, `enrollment_uuid`, `profile_scope`, `profile_id`, `observation_id`, `source_record_id`, `scope_key`, `revoked_at`, `revocation_reason`, and omitted restricted hardware field names (`build_serial`, `imei`, `mac_address`).
- **`hardware_catalog` & `software_catalog`:** Receive only catalog-safe device-class and software-release attributes via `catalog_projection()`. Any presence of a `user_data`-only key raises `WorkProfileBoundaryError("catalog_boundary_leak")`.
- **Canonical envelope & lineage:** Each observation carries a `schemas/observations/v1.json`-compatible `envelope` (`source_id`, `source_record_id`, `device_id`, `observation_id`, `observed_at <= ingested_at`, `collector_version`, `schema_version`, `raw_value`, `normalized_value`, `catalog_id: null`, `match_confidence: null`, `quality`) plus `raw_sha256`.
- **Explicit unverified fields:** `unverified_fields` explicitly lists `catalog_match`, `cross_profile_visibility`, plus `version_name` (with `version_name_state: "unknown"`) and `installer_package` whenever null. Unverified values are never fabricated.

## 5. Passive-only rules (ADR 0002)

Phase 1 collection is strictly passive: `passive_discovery_only: true`, `compute_opt_in_granted: false`, `zero_device_control_commands: true`. Observing a profile-removal broadcast/event updates collector inventory validity; the collector never issues profile wipes, removals, app installs, or workload/compute starts. Passing `compute_opt_in_granted=True` or any forbidden action (`wipe_managed_profile`, `remove_user`, `workload_start`, `device_control`, `config_write`, `app_install`, `cert_install`) fails closed with `passive_phase1_violation`.

## 6. Synthetic replay cases

<!-- BEGIN CASE TABLE -->
| case | kind | tags | summary |
| --- | --- | --- | --- |
| `dual-profile-same-package-distinct-observations` | `positive` | `dual-profile, duplicate-package-name, duplicate-display-name, three-collections` | Same package_name under personal (0) and work (10) produces distinct user_data observations |
| `work-profile-removal-invalidates-only-work-scope` | `positive` | `revocation, profile-removal, personal-preserved` | ACTION_MANAGED_PROFILE_REMOVED invalidates only work observations while personal stays active |
| `duplicate-package-same-profile-rejected` | `negative` | `duplicate-package-name, fail-closed` | Duplicate package_name inside the same profile_id fails closed |
| `post-removal-work-collection-blocked` | `negative` | `revocation, fail-closed, boundary` | Collection attempt targeting removed work profile at or after revoked_at fails closed |
| `personal-profile-cannot-be-revoked-as-work` | `negative` | `revocation, fail-closed` | Work-profile removal refuses profile_id=0 personal scope |
| `work-scope-unmanaged-enrollment-rejected` | `negative` | `scope-validation, fail-closed` | Work profile scope requires work_profile or profile_owner enrollment |
| `passive-phase1-control-or-compute-rejected` | `negative` | `passive-only, fail-closed` | Device control, profile wipe, or compute opt-in fails closed |
| `cross-tenant-and-other-device-isolation` | `negative` | `tenant-isolation, multi-device` | Foreign tenant queries return zero records; removing work on device A leaves device B work active |
<!-- END CASE TABLE -->

## 7. Verification

```sh
PYTHONPATH=packages pytest -p no:cacheprovider -q tests/contracts/test_e11_wp04_separate_work_profile_scoped_inv.py
```
