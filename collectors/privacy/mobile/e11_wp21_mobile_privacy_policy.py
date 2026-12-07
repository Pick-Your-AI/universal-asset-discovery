"""Mobile pre-upload privacy minimization policy (Python 3.12+ stdlib only).

Contract policy for UAD-E11-WP21-T01 (#844): define the minimum allowed
mobile payload before upload across Android and Apple mobile surfaces.

Pinned primary reference:
- Android Package Visibility (API 30+):
  https://developer.android.com/training/package-visibility
  checked 2026-12-07 UTC against reference platform Android 15 (API level 35).
- Apple mobile boundaries aligned with iOS 18.0 / iPadOS 18.0 (checked 2026-12-07 UTC).

Core invariants:
- Pre-upload minimization drops restricted hardware/personal identifiers,
  personal apps, out-of-scope profiles, and unallowlisted fields BEFORE any
  payload is cached for upload or leaves the device (never post-upload masking).
- Consent scope (`purpose`, `allowed_scopes`, `allowed_profile_scopes`,
  `allowed_profile_ids`, `compute_opt_in_granted=False`) and erase handoff
  (`pending_backend_ack` -> `acknowledged`) are explicit.
- Consent revoked or expired ahead of a cached upload blocks transmission
  (zero uploaded records), purges the local cache, and emits an explicit
  erase handoff receipt.
- Unit-specific identities stay strictly inside ``user_data``; shared
  ``hardware_catalog`` and ``software_catalog`` accept only catalog-safe
  product and release attributes.
"""
from __future__ import annotations

from typing import Final

SCHEMA_VERSION: Final[str] = "1.0.0"
COLLECTOR_VERSION: Final[str] = "mobile-privacy-gate/1.0.0"
SOURCE_NAME: Final[str] = "mobile_privacy_gate"
DOCUMENTATION_READ_AT: Final[str] = "2026-12-07"
PLATFORM_MATRIX_STATUS: Final[str] = "not-yet-verified"

PINNED_PLATFORMS: Final[dict[str, dict[str, object]]] = {
    "android": {
        "platform_version": "Android 15",
        "api_level": 35,
        "visibility_filter_api": 30,
    },
    "ios": {
        "platform_version": "iOS 18.0",
        "os_family": "ios",
    },
    "ipados": {
        "platform_version": "iPadOS 18.0",
        "os_family": "ipados",
    },
}

REFERENCE_URLS: Final[dict[str, str]] = {
    "package_visibility": "https://developer.android.com/training/package-visibility",
    "queries_element": "https://developer.android.com/guide/topics/manifest/queries-element",
    "query_all_packages": "https://developer.android.com/reference/android/permission/QUERY_ALL_PACKAGES",
    "managed_profiles": "https://developer.android.com/work/managed-profiles",
    "android_id": "https://developer.android.com/reference/android/provider/Settings.Secure",
    "identifier_changes": "https://android-developers.googleblog.com/2017/04/changes-to-device-identifiers-in.html",
    "apple_device_management": "https://developer.apple.com/documentation/devicemanagement",
    "apple_user_enrollment": "https://support.apple.com/guide/deployment/user-enrollment-and-device-management-dep23db2037d/web",
}

SUPPORTED_PLATFORMS: Final[frozenset[str]] = frozenset({"android", "ios", "ipados"})

PROFILE_WORK: Final[str] = "work"
PROFILE_MANAGED_BYOD: Final[str] = "managed_byod"
PROFILE_SUPERVISED_MANAGED: Final[str] = "supervised_managed"
PROFILE_SELF_APP_ONLY: Final[str] = "self_app_only"
PROFILE_PERSONAL: Final[str] = "personal"

ALLOWED_TARGET_PROFILE_SCOPES: Final[frozenset[str]] = frozenset(
    {
        PROFILE_WORK,
        PROFILE_MANAGED_BYOD,
        PROFILE_SUPERVISED_MANAGED,
        PROFILE_SELF_APP_ONLY,
    }
)

OUT_OF_SCOPE_PROFILE_SCOPES: Final[frozenset[str]] = frozenset(
    {
        PROFILE_PERSONAL,
        "unmanaged",
        "secondary_personal",
        "guest",
        "cross_profile",
        "unknown",
    }
)

ALLOWED_ENROLLMENT_MODES_BY_PLATFORM: Final[dict[str, dict[str, frozenset[str]]]] = {
    "android": {
        PROFILE_WORK: frozenset({"work_profile", "profile_owner", "device_owner"}),
        PROFILE_SELF_APP_ONLY: frozenset({"none", "unmanaged_app_scoped"}),
    },
    "ios": {
        PROFILE_MANAGED_BYOD: frozenset({"byod_user_enrollment"}),
        PROFILE_SUPERVISED_MANAGED: frozenset({"supervised"}),
        PROFILE_SELF_APP_ONLY: frozenset({"none", "unmanaged_app_scoped"}),
    },
    "ipados": {
        PROFILE_MANAGED_BYOD: frozenset({"byod_user_enrollment"}),
        PROFILE_SUPERVISED_MANAGED: frozenset({"supervised"}),
        PROFILE_SELF_APP_ONLY: frozenset({"none", "unmanaged_app_scoped"}),
    },
}

# Restricted device, carrier, advertising, and personal account identifiers.
# Normalized via lowercasing + stripping underscores/hyphens when checking raw keys.
RESTRICTED_IDENTIFIERS_CANONICAL: Final[frozenset[str]] = frozenset(
    {
        "build_serial",
        "serial_number",
        "serialnumber",
        "imei",
        "meid",
        "imsi",
        "iccid",
        "eid",
        "mac_address",
        "wifi_mac",
        "wifimac",
        "bluetooth_mac",
        "bluetoothmac",
        "ethernet_mac",
        "ethernetmac",
        "phone_number",
        "phonenumber",
        "sim_serial",
        "advertising_id",
        "gaid",
        "idfa",
        "udid",
        "hardware_uuid",
        "hardwareuuid",
        "device_guid",
        "deviceguid",
        "android_id",
        "identifier_for_vendor",
        "idfv",
        "push_token",
        "pushtoken",
        "personal_apple_id",
        "personalappleid",
        "apple_id",
        "appleid",
        "user_long_name",
        "userlongname",
        "user_short_name",
        "usershortname",
        "full_name",
        "fullname",
        "user_email",
        "user_id",
        "userid",
        "work_account_id",
        "precise_location",
        "gps_coordinates",
        "contacts",
        "sms_messages",
        "call_logs",
        "bootstrap_token",
        "bootstraptoken",
        "recovery_key",
        "fde_personal_recovery_key_cms",
    }
)

# Canonical snake_case / documented names used in policy tables and assertions.
RESTRICTED_IDENTIFIER_NAMES: Final[tuple[str, ...]] = (
    "build_serial",
    "serial_number",
    "imei",
    "meid",
    "imsi",
    "iccid",
    "eid",
    "mac_address",
    "wifi_mac",
    "bluetooth_mac",
    "ethernet_mac",
    "phone_number",
    "sim_serial",
    "advertising_id",
    "gaid",
    "idfa",
    "udid",
    "hardware_uuid",
    "android_id",
    "identifier_for_vendor",
    "push_token",
    "personal_apple_id",
    "user_long_name",
    "user_email",
    "precise_location",
    "contacts",
    "recovery_key",
)

PERSONAL_APP_COLLECTION_KEYS: Final[frozenset[str]] = frozenset(
    {
        "personal_apps",
        "personal_packages",
        "personalapplicationlist",
        "personalapplications",
        "unmanagedapplicationlist",
        "unmanagedapplications",
    }
)

OUT_OF_SCOPE_PROFILE_COLLECTION_KEYS: Final[frozenset[str]] = frozenset(
    {
        "personal_profile",
        "personal_profile_packages",
        "other_profiles",
        "out_of_scope_profiles",
    }
)

ALLOWED_TOP_LEVEL_UPLOAD_FIELDS: Final[frozenset[str]] = frozenset(
    {
        "schema_version",
        "collector_version",
        "platform",
        "os_version",
        "api_level",
        "enrollment_mode",
        "tenant_id",
        "device_id",
        "enrollment_uuid",
        "source_id",
        "consent_id",
        "consent_scope",
        "profile_scope",
        "profile_id",
        "observed_at",
        "ingested_at",
        "model_metadata",
        "visibility_summary",
        "packages",
        "unverified_fields",
        "raw_source_sha256",
        "minimized_payload_sha256",
    }
)

ALLOWED_MODEL_METADATA_FIELDS: Final[frozenset[str]] = frozenset(
    {
        "manufacturer",
        "model",
        "model_name",
        "hardware",
        "product",
        "brand",
        "board",
        "supported_abis",
        "is_apple_silicon",
        "os_release",
        "os_build",
    }
)

ALLOWED_PACKAGE_FIELDS: Final[frozenset[str]] = frozenset(
    {
        "package_name",
        "version_code",
        "version_name",
        "version_name_state",
        "app_label",
        "profile_scope",
        "profile_id",
        "is_managed",
        "visibility_basis",
    }
)

ALLOWED_VISIBILITY_SUMMARY_FIELDS: Final[frozenset[str]] = frozenset(
    {
        "visibility_mode",
        "visibility_limited",
        "cross_profile_visibility",
        "invisible_apps_state",
        "absent_package_implies_uninstall",
        "all_app_enumeration_assumed",
        "personal_apps_visibility",
        "dropped_restricted_identifiers_count",
        "dropped_personal_apps_count",
        "dropped_out_of_scope_profiles_count",
        "dropped_unknown_fields_count",
        "visibility_filtered_count",
    }
)

MASKING_PLACEHOLDERS: Final[frozenset[str]] = frozenset(
    {
        "***",
        "REDACTED",
        "[REDACTED]",
        "[MASKED]",
        "MASKED",
        "[REDACTED-SYNTHETIC]",
    }
)

CONSENT_PURPOSE_PASSIVE: Final[str] = "passive_mobile_discovery"
ALLOWED_CONSENT_PURPOSES: Final[frozenset[str]] = frozenset({CONSENT_PURPOSE_PASSIVE})

ALLOWED_CONSENT_SCOPES: Final[frozenset[str]] = frozenset(
    {
        "device_posture",
        "managed_app_inventory",
        "self_app_metadata",
    }
)

CONSENT_STATUS_GRANTED: Final[str] = "granted"
CONSENT_STATUS_REVOKED: Final[str] = "revoked"
CONSENT_STATUS_EXPIRED: Final[str] = "expired"
CONSENT_STATUS_WITHDRAWN: Final[str] = "withdrawn"
CONSENT_STATUSES: Final[frozenset[str]] = frozenset(
    {
        CONSENT_STATUS_GRANTED,
        CONSENT_STATUS_REVOKED,
        CONSENT_STATUS_EXPIRED,
        CONSENT_STATUS_WITHDRAWN,
    }
)

ERASE_HANDOFF_TRIGGERS: Final[frozenset[str]] = frozenset(
    {
        "consent_revoked",
        "cached_upload_blocked_on_revocation",
        "cached_upload_blocked_on_expiry",
        "enrollment_removed",
        "user_erasure_request",
    }
)

ERASE_STATE_PENDING_ACK: Final[str] = "pending_backend_ack"
ERASE_STATE_ACKNOWLEDGED: Final[str] = "acknowledged"
ERASE_HANDOFF_STATES: Final[frozenset[str]] = frozenset(
    {
        ERASE_STATE_PENDING_ACK,
        ERASE_STATE_ACKNOWLEDGED,
    }
)

FORBIDDEN_CONTROL_ACTIONS: Final[frozenset[str]] = frozenset(
    {
        "device_control",
        "wipe_device",
        "wipe_managed_profile",
        "remove_user",
        "app_install",
        "cert_install",
        "config_write",
        "workload_start",
        "compute_execute",
        "boinc_start",
        "fah_fold",
        "cross_profile_app_launch",
    }
)

# Three-collection boundary classification.
USER_DATA_ONLY_LEAVES: Final[frozenset[str]] = frozenset(
    {
        "tenant_id",
        "device_id",
        "enrollment_uuid",
        "enrollment_id",
        "consent_id",
        "consent_scope",
        "profile_id",
        "profile_scope",
        "observation_id",
        "source_record_id",
        "source_id",
        "handoff_id",
        "tombstone_id",
        "raw_source_sha256",
        "minimized_payload_sha256",
        "is_managed",
    }
    | RESTRICTED_IDENTIFIERS_CANONICAL
)

HARDWARE_CATALOG_SAFE_LEAVES: Final[frozenset[str]] = frozenset(
    {
        "platform",
        "os_version",
        "api_level",
        "manufacturer",
        "model",
        "model_name",
        "hardware",
        "product",
        "brand",
        "board",
        "supported_abis",
        "is_apple_silicon",
        "os_release",
        "os_build",
    }
)

SOFTWARE_CATALOG_SAFE_LEAVES: Final[frozenset[str]] = frozenset(
    {
        "ecosystem",
        "package_name",
        "version_code",
        "version_name",
        "version_name_state",
        "app_label",
    }
)

FIELD_POLICY_ROWS: Final[tuple[tuple[str, str, str, str], ...]] = (
    (
        "unit_identity",
        "device_id, enrollment_uuid, profile_scope, profile_id, consent_id",
        "user_data",
        "App-scoped pseudonymous identity only; never leaked to shared catalogs",
    ),
    (
        "restricted_identifiers",
        "none (all dropped pre-upload)",
        "dropped_pre_upload",
        "build_serial, serial_number, imei, meid, imsi, iccid, eid, mac_address, wifi_mac, bluetooth_mac, phone_number, advertising_id, udid, android_id, identifier_for_vendor, personal_apple_id, user_long_name, user_email, precise_location, contacts, recovery_key",
    ),
    (
        "personal_apps",
        "none (all dropped pre-upload)",
        "dropped_pre_upload",
        "personal_apps, PersonalApplicationList, UnmanagedApplications, ownership=personal, is_personal=true, is_managed=false",
    ),
    (
        "out_of_scope_profiles",
        "none (all dropped pre-upload)",
        "dropped_pre_upload",
        "personal profile (profile_id=0), foreign work profile_id, unmanaged/guest profiles; cross_profile_visibility=unknown",
    ),
    (
        "model_metadata",
        "manufacturer, model, model_name, hardware, product, brand, board, supported_abis, is_apple_silicon, os_release, os_build",
        "hardware_catalog",
        "Product-class traits only; hardware_revision stays unknown unless evidenced",
    ),
    (
        "in_scope_packages",
        "package_name, version_code, version_name, version_name_state, app_label",
        "software_catalog",
        "Android API 30+ <queries>/enterprise-full visible work apps, Apple BYOD managed apps, or self_app_only",
    ),
)

CONSENT_ERASE_ROWS: Final[tuple[tuple[str, str, str, str], ...]] = (
    (
        "consent_granted_in_scope",
        "granted & active",
        "stage + upload allowed",
        "Minimized payload staged in local cache and uploaded after boundary check",
    ),
    (
        "consent_revoked_ahead_of_upload",
        "revoked or upload_at >= revoked_at",
        "upload blocked (0 uploaded) + cache purged",
        "Emits EraseHandoffReceipt (pending_backend_ack -> acknowledged) and payload-free tombstone",
    ),
    (
        "consent_expired_ahead_of_upload",
        "expired or upload_at >= expires_at",
        "upload blocked (0 uploaded) + cache purged",
        "Emits EraseHandoffReceipt with trigger cached_upload_blocked_on_expiry",
    ),
    (
        "consent_purpose_or_scope_mismatch",
        "purpose != passive_mobile_discovery or scope missing or compute_opt_in_granted=true",
        "fail closed (0 cached, 0 uploaded)",
        "Passive discovery requires separate opt-in before compute participation",
    ),
    (
        "explicit_erase_handoff",
        "user_erasure_request or enrollment_removed",
        "local cache purged + remote user_data delete targets emitted",
        "Requires acknowledge_erase_handoff before state transitions to acknowledged",
    ),
)


def normalize_identifier_key(key: str) -> str:
    """Normalize a field key for case/separator-insensitive restricted-ID checks."""
    return key.strip().lower().replace("-", "_").replace(".", "_")


def is_restricted_identifier_key(key: str) -> bool:
    """Return True if key matches a restricted hardware, carrier, or PII identifier."""
    norm = normalize_identifier_key(key)
    compact = norm.replace("_", "")
    return norm in RESTRICTED_IDENTIFIERS_CANONICAL or compact in RESTRICTED_IDENTIFIERS_CANONICAL


def catalog_admission(field_path: str) -> str:
    """Classify a field path as ``catalog_safe`` or ``user_data_only``.

    Defaults to ``user_data_only`` for any unrecognized field so private unit
    identifiers or unreviewed fields can never enter shared catalogs.
    """
    if not isinstance(field_path, str) or not field_path.strip():
        raise ValueError("field_path must be a non-empty string")
    leaf = field_path.rsplit(".", 1)[-1]
    if is_restricted_identifier_key(leaf) or leaf in USER_DATA_ONLY_LEAVES:
        return "user_data_only"
    if leaf in HARDWARE_CATALOG_SAFE_LEAVES or leaf in SOFTWARE_CATALOG_SAFE_LEAVES:
        return "catalog_safe"
    return "user_data_only"


def render_field_policy_table() -> str:
    """Render the pre-upload mobile field policy table as Markdown."""
    lines = [
        "| surface | allowed in minimum payload | destination | dropped or boundary rule |",
        "| --- | --- | --- | --- |",
    ]
    for surface, allowed, dest, rule in FIELD_POLICY_ROWS:
        lines.append(f"| `{surface}` | {allowed} | `{dest}` | {rule} |")
    return "\n".join(lines)


def render_consent_erase_table() -> str:
    """Render the consent scope & erase handoff transition table as Markdown."""
    lines = [
        "| state_or_event | condition | upload_and_cache_effect | erase_handoff_and_audit |",
        "| --- | --- | --- | --- |",
    ]
    for event, condition, effect, handoff in CONSENT_ERASE_ROWS:
        lines.append(f"| `{event}` | {condition} | {effect} | {handoff} |")
    return "\n".join(lines)
