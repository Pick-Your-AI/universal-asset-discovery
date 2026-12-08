# E11-21: Minimum Allowed Mobile Payload Before Upload

Contract for `UAD-E11-WP21-T01` ([#844](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/844)), parent `UAD-E11-WP21` ([#824](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/824)). Defines the minimum allowed mobile payload before upload across Android and Apple mobile surfaces, ensuring restricted identifiers, personal apps, and out-of-scope profiles are dropped pre-upload, and making consent scope, cached-upload revocation, and erase handoff explicit.

- Policy module: `collectors/privacy/mobile/e11_wp21_mobile_privacy_policy.py`
- Pre-upload minimization & cached-upload gate: `collectors/privacy/mobile/e11_wp21_mobile_privacy.py`
- Synthetic fixture bundle: `collectors/privacy/mobile/e11_wp21_fixtures.json`
- Contract test suite: `tests/contracts/test_e11_wp21_define_minimum_allowed_mobile_pa.py`

## 1. Pinned platform & API references

Checked **2026-12-07 UTC** against pinned reference platforms:

- **Android:** **Android 15 (API level 35)** (package-visibility filtering introduced at **API level 30**).
- **Apple Mobile:** **iOS 18.0** and **iPadOS 18.0**.

| Topic | Pinned official reference |
| --- | --- |
| Android Package Visibility (starting primary reference, API 30+) | https://developer.android.com/training/package-visibility |
| Android `<queries>` manifest element | https://developer.android.com/guide/topics/manifest/queries-element |
| Android `QUERY_ALL_PACKAGES` | https://developer.android.com/reference/android/permission/QUERY_ALL_PACKAGES |
| Android Managed Profiles / Work Profile | https://developer.android.com/work/managed-profiles |
| Android `Settings.Secure.ANDROID_ID` | https://developer.android.com/reference/android/provider/Settings.Secure |
| Android Identifier Changes | https://android-developers.googleblog.com/2017/04/changes-to-device-identifiers-in.html |
| Apple Device Management (MDM) | https://developer.apple.com/documentation/devicemanagement |
| Apple User Enrollment (BYOD) | https://support.apple.com/guide/deployment/user-enrollment-and-device-management-dep23db2037d/web |

`project/platform-matrix.yaml` marks `Android`, `iPhone`, and `iPad` as `not-yet-verified` (`evidence: null`). This contract covers offline synthetic verification only and does not upgrade live-hardware platform matrix status.

## 2. Pre-upload field policy (drop before upload, never post-upload masking)

Every mobile snapshot passes through `minimize_mobile_payload(...)` **before** staging into the local upload cache or crossing the upload boundary (`storage_stage: "pre_upload_minimized"`, `post_upload_masking_used: false`). Post-upload masking placeholders (`***`, `REDACTED`, `[REDACTED]`, `[MASKED]`, `MASKED`, `[REDACTED-SYNTHETIC]`) are strictly forbidden and fail closed as `masking_placeholder_in_upload_payload`.

<!-- BEGIN FIELD POLICY TABLE -->
| surface | allowed in minimum payload | destination | dropped or boundary rule |
| --- | --- | --- | --- |
| `unit_identity` | device_id, enrollment_uuid, profile_scope, profile_id, consent_id | `user_data` | App-scoped pseudonymous identity only; never leaked to shared catalogs |
| `restricted_identifiers` | none (all dropped pre-upload) | `dropped_pre_upload` | build_serial, serial_number, imei, meid, imsi, iccid, eid, mac_address, wifi_mac, bluetooth_mac, phone_number, advertising_id, udid, android_id, identifier_for_vendor, personal_apple_id, user_long_name, user_email, precise_location, contacts, recovery_key |
| `personal_apps` | none (all dropped pre-upload) | `dropped_pre_upload` | personal_apps, PersonalApplicationList, UnmanagedApplications, ownership=personal, is_personal=true, is_managed=false |
| `out_of_scope_profiles` | none (all dropped pre-upload) | `dropped_pre_upload` | personal profile (profile_id=0), foreign work profile_id, unmanaged/guest profiles; cross_profile_visibility=unknown |
| `model_metadata` | manufacturer, model, model_name, hardware, product, brand, board, supported_abis, is_apple_silicon, os_release, os_build | `hardware_catalog` | Product-class traits only; hardware_revision stays unknown unless evidenced |
| `in_scope_packages` | package_name, version_code, version_name, version_name_state, app_label | `software_catalog` | Android API 30+ <queries>/enterprise-full visible work apps, Apple BYOD managed apps, or self_app_only |
<!-- END FIELD POLICY TABLE -->

### Key minimization and package-visibility rules

1. **Restricted identifiers dropped pre-upload:** Hardware serials (`build_serial`, `serial_number`), cellular/SIM IDs (`imei`, `meid`, `imsi`, `iccid`, `eid`), MAC addresses (`mac_address`, `wifi_mac`, `bluetooth_mac`, `ethernet_mac`), advertising/vendor IDs (`advertising_id`, `gaid`, `idfa`, `android_id`, `identifier_for_vendor`, `udid`, `hardware_uuid`), and personal account/PII fields (`personal_apple_id`, `user_long_name`, `user_email`, `phone_number`, `precise_location`, `contacts`, `recovery_key`) are dropped before upload. Only schema-level key names and aggregate counts (`dropped_restricted_identifiers_count`) are audited.
2. **Personal apps dropped pre-upload:** Top-level personal/unmanaged app collections (`personal_apps`, `PersonalApplicationList`, `UnmanagedApplicationList`, `UnmanagedApplications`) and any package entry marked `is_personal: true`, `ownership: "personal"`, `management_scope: "personal" | "unmanaged"`, `profile_scope: "personal"`, or `is_managed: false` under managed/BYOD scopes are dropped pre-upload (`personal_apps_visibility: "not_collected_out_of_policy"`). Setting `allow_personal_apps=True` on context or consent fails closed with `personal_apps_upload_forbidden`.
3. **Out-of-scope profiles dropped pre-upload:** Target upload scopes are restricted to `work` (`profile_id >= 1`), `managed_byod` (`profile_id == "managed"`), `supervised_managed` (`profile_id == "managed"`), and `self_app_only` (`profile_id == "self"`). Any entry from `personal` (`profile_id == 0`), another `profile_id`, or `other_profiles` is dropped pre-upload (`cross_profile_visibility: "unknown"`). Targeting an out-of-scope profile fails closed with `out_of_scope_profile_rejected`.
4. **Android API 30+ package visibility (`capability_registry.py`):** Under Android 15 (API 35) without `QUERY_ALL_PACKAGES` + `device_owner`/`profile_owner` enterprise exception, visibility is `visibility-limited` via `<queries>` declarations (`package_visibility_queries`); undeclared apps remain `invisible_apps_state: "unknown"` with `absent_package_implies_uninstall: false` and `all_app_enumeration_assumed: false`.
5. **Hard upload boundary gate:** `validate_upload_payload_boundary(payload)` runs before any payload enters or leaves the upload cache and rejects any synthetic forbidden field (`forbidden_field_in_upload_payload`), personal app (`personal_app_in_upload_payload`), out-of-scope profile (`out_of_scope_profile_in_upload_payload`), or masking placeholder (`masking_placeholder_in_upload_payload`).

## 3. Consent scope, cached-upload revocation, and explicit erase handoff

Every upload pass binds to an explicit `ConsentScope`:

- `purpose` must equal `"passive_mobile_discovery"`.
- `allowed_scopes` must be a non-empty subset of `{"device_posture", "managed_app_inventory", "self_app_metadata"}`.
- `allowed_profile_scopes` and `allowed_profile_ids` explicitly constrain which mobile profiles may be collected and uploaded.
- `compute_opt_in_granted` is fixed to `False`; passive discovery requires a separate explicit opt-in before compute participation (ADR 0002).

<!-- BEGIN CONSENT ERASE TABLE -->
| state_or_event | condition | upload_and_cache_effect | erase_handoff_and_audit |
| --- | --- | --- | --- |
| `consent_granted_in_scope` | granted & active | stage + upload allowed | Minimized payload staged in local cache and uploaded after boundary check |
| `consent_revoked_ahead_of_upload` | revoked or upload_at >= revoked_at | upload blocked (0 uploaded) + cache purged | Emits EraseHandoffReceipt (pending_backend_ack -> acknowledged) and payload-free tombstone |
| `consent_expired_ahead_of_upload` | expired or upload_at >= expires_at | upload blocked (0 uploaded) + cache purged | Emits EraseHandoffReceipt with trigger cached_upload_blocked_on_expiry |
| `consent_purpose_or_scope_mismatch` | purpose != passive_mobile_discovery or scope missing or compute_opt_in_granted=true | fail closed (0 cached, 0 uploaded) | Passive discovery requires separate opt-in before compute participation |
| `explicit_erase_handoff` | user_erasure_request or enrollment_removed | local cache purged + remote user_data delete targets emitted | Requires acknowledge_erase_handoff before state transitions to acknowledged |
<!-- END CONSENT ERASE TABLE -->

### Explicit erase handoff lifecycle

1. When consent is revoked (`revoke_consent`), expires ahead of cached upload (`flush_cached_uploads`), or an explicit erasure request arrives (`request_erase_handoff`), all matching local cached upload entries are purged (`local_cache_purged: true`) and an `EraseHandoffReceipt` is emitted in state `pending_backend_ack`.
2. The receipt names `handoff_id`, `tenant_id`, `device_id`, `enrollment_uuid`, `consent_id`, `trigger`, `purged_cached_record_ids`, `remote_delete_targets` (`collection: "user_data"`, `observation_ids`, `source_record_ids`), `shared_catalog_impact: "none_personal_data_excluded"`, and a payload-free `audit_tombstone` (`contains_payload_values: false`).
3. `acknowledge_erase_handoff(tenant_id=..., handoff_id=..., acknowledged_at=...)` deletes matching `user_data` records and transitions `handoff_state` to `"acknowledged"`. Cross-tenant acknowledgments fail closed (`erase_handoff_not_found`).

## 4. Three-collection separation, lineage, and unverified fields

- **`user_data`:** Stores unit-scoped `device_id`, `enrollment_uuid`, `consent_id`, `consent_scope`, `profile_scope`, `profile_id`, and `schemas/observations/v1.json`-compatible `envelope` (`observed_at <= ingested_at`, `catalog_id: null`, `match_confidence: null`, `quality: {state, reasons}`).
- **Source payload lineage without leaking raw forbidden fields:** `envelope.raw_value` contains only the pre-upload minimized payload (`minimized_pre_upload: true`), while `envelope.normalized_value.provenance` preserves `raw_source_sha256` (hash of the pre-minimization capture), `minimized_payload_sha256`, `lineage: [raw_source_sha256, minimized_payload_sha256]`, and `device_local` origin metadata.
- **`hardware_catalog` & `software_catalog`:** `catalog_projection(minimized_payload)` emits only catalog-safe product and software release metadata (`catalog_id: null`, `match_confidence: null`, `hardware_revision: "unknown"`, `hardware_revision_guessed: false`). `catalog_projection_leaks(...)` rejects any `user_data_only` or restricted-identifier leaf (`catalog_boundary_leak`).
- **Explicit unverified fields:** `unverified_fields` explicitly lists `catalog_match`, `cross_profile_visibility`, `hardware_revision`, `personal_apps_inventory`, `restricted_hardware_identifiers`, plus `package_version_name` / `os_build` when absent.
- **Passive-only enforcement (ADR 0002):** `passive_discovery_only: true`, `compute_opt_in_granted: false`, `zero_device_control_commands: true`. Any control or compute action fails closed with `passive_phase1_violation`.

## 5. Synthetic replay cases

<!-- BEGIN CASE TABLE -->
| case | kind | tags | summary |
| --- | --- | --- | --- |
| `android-work-profile-visibility-limited-minimized` | `positive` | `android, package-visibility, minimization, pre-upload` | Android 15 API 35 work profile drops restricted identifiers, personal apps, and out-of-scope profiles pre-upload |
| `android-device-owner-enterprise-full-minimized` | `positive` | `android, device-owner, query-all-packages` | Android 15 Device Owner with QUERY_ALL_PACKAGES retains work-profile apps while dropping restricted identifiers |
| `apple-byod-managed-apps-minimized` | `positive` | `apple, ios, byod, minimization` | iOS 18.0 BYOD User Enrollment drops UDID, SerialNumber, PersonalAppleID, and personal apps pre-upload |
| `apple-ipados-self-app-only-minimized` | `positive` | `apple, ipados, self-app-only` | Unmanaged iPadOS 18.0 self_app_only drops third-party apps and IDFV pre-upload |
| `synthetic-forbidden-fields-rejected-at-upload-gate` | `negative` | `forbidden-fields, upload-gate, fail-closed` | Upload gate fails closed when any synthetic restricted identifier or unallowlisted field is present |
| `personal-apps-and-out-of-scope-profile-rejected` | `negative` | `personal-apps, out-of-scope-profile, fail-closed` | Personal profile targeting, allow_personal_apps=true, or personal apps at upload gate fail closed |
| `consent-revoked-ahead-of-cached-upload` | `negative` | `consent-revoked, cached-upload, erase-handoff, boundary` | Consent revoked ahead of cached upload blocks upload, purges cache, and emits explicit erase handoff |
| `consent-expired-and-scope-mismatch-ahead-of-upload` | `negative` | `consent-expired, consent-scope, fail-closed, boundary` | Expired consent at flush boundary and missing consent scope/purpose fail closed with zero uploads |
| `masking-placeholder-rejected-pre-upload` | `negative` | `pre-upload-drop, no-post-masking, fail-closed` | Post-upload masking placeholders like [REDACTED] or *** fail closed instead of masking |
| `passive-phase1-control-and-compute-rejected` | `negative` | `passive-only, adr-0002, fail-closed` | Compute opt-in on passive discovery or device-control actions fail closed |
| `cross-tenant-and-cross-device-isolation` | `negative` | `tenant-isolation, multi-device, erase-handoff` | Revoking or erasing device A leaves device B and foreign tenants intact; cross-tenant erase ack is refused |
<!-- END CASE TABLE -->

## 6. Verification

```sh
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e11_wp21_define_minimum_allowed_mobile_pa.py
```
