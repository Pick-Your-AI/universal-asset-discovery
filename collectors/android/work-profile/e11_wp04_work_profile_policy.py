"""Android work-profile inventory and revocation policy (Python 3.12+ stdlib only).

Contract policy for UAD-E11-WP04-T01 (#775): separate personal and managed
work-profile inventory observations and scope profile-removal invalidation
strictly to the removed work profile.

Pinned upstream reference: Android Managed Profiles & UserHandle documentation,
checked 2026-12-06 UTC against reference platform Android 15 (API level 35).

Rules:
- Observations are scoped to ``(tenant_id, device_id, profile_scope,
  profile_id, package_name)`` so identical package names in personal and work
  contexts remain distinct ``user_data`` observations.
- Profile removal signals (``ACTION_MANAGED_PROFILE_REMOVED`` /
  ``ACTION_PROFILE_REMOVED``) invalidate only the matching ``work`` scope while
  preserving raw history and leaving ``personal`` scope untouched.
- Passive Phase 1: zero device-control, wipe, app-install, or compute actions.
- Unit/profile identifiers stay strictly inside ``user_data`` and are never
  admitted into ``hardware_catalog`` or ``software_catalog``.
"""
from __future__ import annotations

PINNED_PLATFORM = {"platform_version": "Android 15", "api_level": 35}
DOCUMENTATION_READ_AT = "2026-12-06"
SCHEMA_VERSION = "1.0.0"
COLLECTOR_VERSION = "android-work-profile/1.0.0"
SOURCE_NAME = "android_work_profile"

REFERENCE_URLS = {
    "managed_profiles": "https://developer.android.com/work/managed-profiles",
    "device_policy_manager": "https://developer.android.com/reference/android/app/admin/DevicePolicyManager",
    "user_manager": "https://developer.android.com/reference/android/os/UserManager",
    "user_handle": "https://developer.android.com/reference/android/os/UserHandle",
    "cross_profile_apps": "https://developer.android.com/reference/android/content/pm/CrossProfileApps",
    "action_managed_profile_removed": "https://developer.android.com/reference/android/content/Intent#ACTION_MANAGED_PROFILE_REMOVED",
    "action_profile_removed": "https://developer.android.com/reference/android/content/Intent#ACTION_PROFILE_REMOVED",
    "package_visibility": "https://developer.android.com/training/package-visibility",
}

PROFILE_PERSONAL = "personal"
PROFILE_WORK = "work"
PROFILE_SCOPES = (PROFILE_PERSONAL, PROFILE_WORK)

PROFILE_STATE_ACTIVE = "active"
PROFILE_STATE_PAUSED = "paused"
PROFILE_STATE_REMOVED = "removed"
PROFILE_STATES = frozenset({PROFILE_STATE_ACTIVE, PROFILE_STATE_PAUSED, PROFILE_STATE_REMOVED})

OBSERVATION_STATUS_ACTIVE = "active"
OBSERVATION_STATUS_INVALIDATED = "invalidated"

PRIMARY_PERSONAL_PROFILE_ID = 0

ENROLLMENT_MODES_BY_SCOPE: dict[str, frozenset[str]] = {
    PROFILE_PERSONAL: frozenset({"none", "work_profile", "profile_owner", "device_owner"}),
    PROFILE_WORK: frozenset({"work_profile", "profile_owner"}),
}

ALLOWED_REVOCATION_SIGNALS = frozenset(
    {
        "ACTION_MANAGED_PROFILE_REMOVED",
        "ACTION_PROFILE_REMOVED",
        "enterprise_unenrolled",
        "work_consent_revoked",
    }
)

FORBIDDEN_CONTROL_ACTIONS = frozenset(
    {
        "device_control",
        "workload_start",
        "config_write",
        "app_install",
        "cert_install",
        "wipe_data",
        "wipe_managed_profile",
        "remove_user",
        "compute_execute",
        "cross_profile_app_launch",
    }
)

RESTRICTED_HARDWARE_IDENTIFIERS = frozenset({"build_serial", "imei", "mac_address"})

USER_DATA_ONLY_LEAVES = frozenset(
    {
        "tenant_id",
        "device_id",
        "enrollment_uuid",
        "profile_id",
        "profile_scope",
        "user_handle_serial",
        "build_serial",
        "imei",
        "mac_address",
        "android_id",
        "work_account_id",
        "observation_id",
        "source_record_id",
        "source_id",
        "revoked_at",
        "revocation_reason",
        "revocation_signal",
        "valid_from",
        "valid_to",
        "scope_key",
    }
)

HARDWARE_CATALOG_SAFE_LEAVES = frozenset(
    {
        "platform",
        "api_level",
        "build.MODEL",
        "build.MANUFACTURER",
        "build.HARDWARE",
        "build.DEVICE",
        "build.PRODUCT",
        "build.BRAND",
        "build.BOARD",
        "build.BOOTLOADER",
        "build.SUPPORTED_ABIS",
        "build.VERSION.RELEASE",
        "build.VERSION.SDK_INT",
    }
)

SOFTWARE_CATALOG_SAFE_LEAVES = frozenset(
    {
        "ecosystem",
        "package_name",
        "version_code",
        "version_name",
        "version_name_state",
        "app_label",
        "target_sdk",
        "raw_sha256",
    }
)

SCOPE_POLICY_ROWS = (
    (
        PROFILE_PERSONAL,
        "profile_id == 0",
        "none, work_profile, profile_owner, device_owner",
        "Unaffected by work-profile removal; cross_profile_visibility=unknown",
    ),
    (
        PROFILE_WORK,
        "profile_id >= 1",
        "work_profile, profile_owner",
        "Invalidated exclusively by work-profile removal; cross_profile_visibility=unknown",
    ),
)


def validate_profile_scope_binding(profile_scope: str, profile_id: int, enrollment: str) -> str | None:
    """Return an error code if profile_scope, profile_id, and enrollment conflict."""
    if profile_scope not in PROFILE_SCOPES:
        return "unsupported_profile_scope"
    if isinstance(profile_id, bool) or not isinstance(profile_id, int) or profile_id < 0:
        return "invalid_profile_id"
    if profile_scope == PROFILE_PERSONAL and profile_id != PRIMARY_PERSONAL_PROFILE_ID:
        return "invalid_personal_profile_id"
    if profile_scope == PROFILE_WORK and profile_id == PRIMARY_PERSONAL_PROFILE_ID:
        return "invalid_work_profile_id"
    if enrollment not in ENROLLMENT_MODES_BY_SCOPE[profile_scope]:
        return (
            "unsupported_enrollment_for_work_profile"
            if profile_scope == PROFILE_WORK
            else "unsupported_enrollment"
        )
    return None


def catalog_admission(field_path: str) -> str:
    """Classify a field path as ``catalog_safe`` or ``user_data_only``.

    Defaults to ``user_data_only`` for any unrecognized field so private
    device, tenant, or profile identifiers can never leak into shared catalogs.
    """
    if not isinstance(field_path, str) or not field_path.strip():
        raise ValueError("field_path must be a non-empty string")
    if field_path in HARDWARE_CATALOG_SAFE_LEAVES or field_path in SOFTWARE_CATALOG_SAFE_LEAVES:
        return "catalog_safe"
    leaf = field_path.rsplit(".", 1)[-1]
    if leaf in USER_DATA_ONLY_LEAVES:
        return "user_data_only"
    if leaf in HARDWARE_CATALOG_SAFE_LEAVES or leaf in SOFTWARE_CATALOG_SAFE_LEAVES:
        return "catalog_safe"
    return "user_data_only"


def render_scope_policy_table() -> str:
    """Render the profile scope policy matrix as Markdown."""
    lines = [
        "| profile_scope | profile_id rule | allowed enrollments | revocation & visibility boundary |",
        "| --- | --- | --- | --- |",
    ]
    for scope, id_rule, enrollments, boundary in SCOPE_POLICY_ROWS:
        lines.append(f"| `{scope}` | `{id_rule}` | `{enrollments}` | {boundary} |")
    return "\n".join(lines)
