"""Android Enterprise read-only inventory policy: scopes, fields, and boundaries.

Pinned upstream: Android Enterprise / Android Management API documentation
(https://developer.android.com/work), checked 2026-12-06 UTC against Android 15
(API level 35) as the reference platform. Project matrix status for Android
remains ``not-yet-verified``; this policy does not upgrade it.

Rules:
- Only read-only inventory operations are accepted; every write, patch, delete,
  enrollment-token creation, or device-control command is refused.
- Only read-only admin scopes are accepted; missing, empty, insufficient, or
  write-capable admin scopes fail closed.
- Personal apps and personal-profile inventory are never imported.
- Unit identifiers (serials, IMEIs, MEIDs, MACs, enterprise resource names,
  tenant/device/user IDs) stay inside ``user_data`` and are rejected from
  shared hardware/software catalogs.
- Unknown enrollment modes fail closed; retired enrollments preserve lineage
  without importing active apps or fabricating active capabilities.
"""

from __future__ import annotations

ANDROID_ENTERPRISE_DOCUMENTATION_ROOT = "https://developer.android.com/work"
ANDROID_MANAGEMENT_API_DOCS = "https://developers.google.com/android/management"
MANAGED_PROFILES_GUIDE = "https://developer.android.com/work/managed-profiles"
DEVICE_POLICY_MANAGER_DOCS = (
    "https://developer.android.com/reference/android/app/admin/DevicePolicyManager"
)
DOCUMENTATION_READ_AT = "2026-12-06"

PINNED_PLATFORM = {"platform_version": "Android 15", "api_level": 35}
PROJECT_PLATFORM = "android"
PLATFORM_MATRIX_STATUS = "not-yet-verified"

READONLY_SCOPE_SHORT = "androidmanagement.readonly"
READONLY_SCOPE_URL = "https://www.googleapis.com/auth/androidmanagement.readonly"
DEVICES_READONLY_SCOPE = "androidmanagement.devices.readonly"
POLICIES_READONLY_SCOPE = "androidmanagement.policies.readonly"

WRITE_SCOPES = frozenset(
    {
        "androidmanagement",
        "https://www.googleapis.com/auth/androidmanagement",
        "androidmanagement.write",
        "androidmanagement.devices.write",
        "androidmanagement.policies.write",
    }
)

ALLOWED_OPERATIONS = (
    "enterprises.devices.list",
    "enterprises.devices.get",
    "enterprises.policies.get",
)

OPERATION_REQUIRED_SCOPES = {
    "enterprises.devices.list": frozenset({READONLY_SCOPE_SHORT, DEVICES_READONLY_SCOPE}),
    "enterprises.devices.get": frozenset({READONLY_SCOPE_SHORT, DEVICES_READONLY_SCOPE}),
    "enterprises.policies.get": frozenset({READONLY_SCOPE_SHORT, POLICIES_READONLY_SCOPE}),
}

OPERATION_REFERENCES = {
    "enterprises.devices.list": f"{ANDROID_MANAGEMENT_API_DOCS}/reference/rest/v1/enterprises.devices/list",
    "enterprises.devices.get": f"{ANDROID_MANAGEMENT_API_DOCS}/reference/rest/v1/enterprises.devices/get",
    "enterprises.policies.get": f"{ANDROID_MANAGEMENT_API_DOCS}/reference/rest/v1/enterprises.policies/get",
}

FULLY_MANAGED = "fully_managed"
WORK_PROFILE_BYOD = "work_profile_byod"
COPE = "cope"
DEDICATED_DEVICE = "dedicated_device"
RETIRED_ENROLLMENT = "retired"
UNKNOWN_ENROLLMENT = "unknown"

ACTIVE_ENROLLMENT_MODES = (
    FULLY_MANAGED,
    WORK_PROFILE_BYOD,
    COPE,
    DEDICATED_DEVICE,
)
ENROLLMENT_MODES = (*ACTIVE_ENROLLMENT_MODES, RETIRED_ENROLLMENT)

BYOD_ENROLLMENT_MODES = frozenset({WORK_PROFILE_BYOD})
CORPORATE_ENROLLMENT_MODES = frozenset({FULLY_MANAGED, COPE, DEDICATED_DEVICE})

RETIRED_DEVICE_STATES = frozenset({"DELETED", "DISABLED", "RETIRED", "DEPROVISIONED"})
ACTIVE_DEVICE_STATES = frozenset({"ACTIVE", "PROVISIONING"})

MANAGED_APP_SOURCES = frozenset(
    {
        "WORK_PROFILE",
        "FULLY_MANAGED",
        "DEDICATED_DEVICE",
        "MANAGED_PLAY",
        "ENTERPRISE_MANAGED",
    }
)
PERSONAL_APP_SOURCES = frozenset(
    {
        "PERSONAL",
        "PERSONAL_PROFILE",
        "UNMANAGED",
        "BYOD_PERSONAL",
        "SYSTEM_PERSONAL",
    }
)
PERSONAL_PROFILE_MARKERS = frozenset({"personal", "personal_profile", "unmanaged"})

DEVICE_REF_RETAINED = frozenset(
    {
        "name",
        "userName",
        "state",
        "appliedState",
        "managementMode",
        "ownership",
        "policyName",
        "appliedPolicyName",
        "appliedPolicyVersion",
        "apiLevel",
        "enrollmentTime",
        "lastStatusReportTime",
        "lastPolicySyncTime",
        "policyCompliant",
        "retiredAt",
        "retirementReason",
    }
)
DEVICE_REF_USER_DATA = frozenset({"name", "userName"})

HARDWARE_INFO_RETAINED = frozenset(
    {
        "brand",
        "manufacturer",
        "model",
        "hardware",
        "serialNumber",
        "imei",
        "meid",
        "wifiMacAddress",
        "bluetoothMacAddress",
        "enterpriseSpecificId",
    }
)
HARDWARE_INFO_USER_DATA = frozenset(
    {
        "serialNumber",
        "imei",
        "meid",
        "wifiMacAddress",
        "bluetoothMacAddress",
        "enterpriseSpecificId",
    }
)

SOFTWARE_INFO_RETAINED = frozenset(
    {
        "androidVersion",
        "androidBuildNumber",
        "androidBuildTime",
        "securityPatchLevel",
        "bootloaderVersion",
        "deviceKernelVersion",
        "primaryLanguageCode",
    }
)

MANAGED_APP_RETAINED = frozenset(
    {
        "packageName",
        "displayName",
        "versionName",
        "versionCode",
        "applicationSource",
        "state",
    }
)

POLICY_CAPABILITY_RETAINED = frozenset(
    {
        "name",
        "version",
        "cameraDisabled",
        "screenCaptureDisabled",
        "bluetoothDisabled",
        "usbFileTransferDisabled",
        "mountPhysicalMediaDisabled",
        "encryptionPolicy",
        "keyguardDisabledFeatures",
        "minimumPasswordQuality",
        "playStoreMode",
        "personalUsagePolicies",
        "statusReportingSettings",
        "crossProfilePolicies",
    }
)
POLICY_CAPABILITY_USER_DATA = frozenset({"name"})

ENVELOPE_RETAINED = frozenset({"enterpriseId", "enrollmentState", "name"})

RETENTION_POLICY = (
    ("device ref", DEVICE_REF_RETAINED, DEVICE_REF_USER_DATA),
    ("hardwareInfo", HARDWARE_INFO_RETAINED, HARDWARE_INFO_USER_DATA),
    ("softwareInfo", SOFTWARE_INFO_RETAINED, frozenset()),
    ("managed applicationReports", MANAGED_APP_RETAINED, frozenset()),
    ("policy capabilities", POLICY_CAPABILITY_RETAINED, POLICY_CAPABILITY_USER_DATA),
    ("response envelope", ENVELOPE_RETAINED, ENVELOPE_RETAINED),
)

USER_DATA_ONLY_LEAVES = frozenset(
    set(DEVICE_REF_USER_DATA)
    | set(HARDWARE_INFO_USER_DATA)
    | set(POLICY_CAPABILITY_USER_DATA)
    | set(ENVELOPE_RETAINED)
    | {"tenant_id", "enterprise_id", "device_id", "enterprise_device_name", "policy_name"}
)

CATALOG_SAFE_LEAVES = frozenset(
    {
        "brand",
        "manufacturer",
        "model",
        "hardware",
        "androidVersion",
        "androidBuildNumber",
        "androidBuildTime",
        "securityPatchLevel",
        "bootloaderVersion",
        "deviceKernelVersion",
        "apiLevel",
        "packageName",
        "displayName",
        "versionName",
        "versionCode",
        "applicationSource",
        "state",
        "managementMode",
        "ownership",
        "cameraDisabled",
        "screenCaptureDisabled",
        "bluetoothDisabled",
        "usbFileTransferDisabled",
        "mountPhysicalMediaDisabled",
        "encryptionPolicy",
        "keyguardDisabledFeatures",
        "minimumPasswordQuality",
        "playStoreMode",
        "work_profile_isolated",
        "personal_apps_blocked",
        "passive_compute_opt_in_required",
    }
)

MAX_DEVICES_PER_PAGE = 500
MAX_APPLICATIONS_PER_DEVICE = 5000
MAX_ERROR_DESCRIPTION = 300


def normalize_scope(scope: str) -> str:
    """Normalize a full Google OAuth URL or short scope identifier."""
    if not isinstance(scope, str):
        return ""
    cleaned = scope.strip()
    if cleaned == READONLY_SCOPE_URL:
        return READONLY_SCOPE_SHORT
    return cleaned


def evaluate_admin_scopes(operation: str, granted_scopes: tuple[str, ...] | list[str]) -> str:
    """Return ``allowed``, ``write_scope_disallowed``, or ``insufficient_scope``."""
    normalized = {normalize_scope(item) for item in granted_scopes if isinstance(item, str) and item.strip()}
    if not normalized:
        return "insufficient_scope"
    if normalized & WRITE_SCOPES:
        return "write_scope_disallowed"
    required = OPERATION_REQUIRED_SCOPES.get(operation)
    if not required:
        return "insufficient_scope"
    if normalized & required:
        return "allowed"
    return "insufficient_scope"


def classify_operation(operation: object) -> str:
    """Return ``readonly`` only for approved read-only operations."""
    if isinstance(operation, str) and operation in ALLOWED_OPERATIONS:
        return "readonly"
    return "refused"


def classify_application_entry(entry: object) -> str:
    """Classify an application report entry as ``managed``, ``personal``, or ``unverified``."""
    if not isinstance(entry, dict):
        return "unverified"
    profile_scope = str(entry.get("profileScope", "") or "").strip().lower()
    if profile_scope in PERSONAL_PROFILE_MARKERS:
        return "personal"
    if entry.get("isPersonalProfile") is True or entry.get("isWorkProfile") is False:
        return "personal"
    if entry.get("managed") is False:
        return "personal"
    source = str(entry.get("applicationSource", "") or "").strip().upper()
    if source in PERSONAL_APP_SOURCES:
        return "personal"
    if source in MANAGED_APP_SOURCES:
        if profile_scope and profile_scope not in {"work", "work_profile", "managed", "dedicated"}:
            return "unverified"
        return "managed"
    return "unverified"


def catalog_admission(field_path: str) -> str:
    """Classify a field path as ``catalog_safe`` or ``user_data_only``."""
    if not isinstance(field_path, str) or not field_path:
        raise ValueError("field_path must be a non-empty string")
    leaf = field_path.rsplit(".", 1)[-1]
    if leaf in USER_DATA_ONLY_LEAVES:
        return "user_data_only"
    if leaf in CATALOG_SAFE_LEAVES:
        return "catalog_safe"
    return "user_data_only"


def render_field_policy_table() -> str:
    """Render the retained-field policy as Markdown."""
    lines = [
        "| surface | retained fields | user_data-only fields |",
        "|---|---|---|",
    ]
    for surface, retained, user_data in RETENTION_POLICY:
        retained_text = ", ".join(f"`{name}`" for name in sorted(retained)) or "none"
        user_data_text = ", ".join(f"`{name}`" for name in sorted(user_data)) or "none"
        lines.append(f"| {surface} | {retained_text} | {user_data_text} |")
    return "\n".join(lines)
