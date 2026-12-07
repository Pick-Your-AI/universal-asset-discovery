"""Apple iPadOS capability & trait policy (UAD-E11-WP06-T01, #777).

Stdlib only (Python 3.12+). Defines permitted iPadOS discovery traits,
explicit iPadOS vs iOS (iPad vs iPhone) platform distinctions, pinned capability
profile metadata, field-retention policy, and catalog admission boundaries.

Pinned upstream documentation, read 2026-12-06 UTC:
- Apple Device Management: https://developer.apple.com/documentation/devicemanagement
- DeviceInformation: https://developer.apple.com/documentation/devicemanagement/deviceinformationcommand
- InstalledApplicationList: https://developer.apple.com/documentation/devicemanagement/installedapplicationlistcommand
- SecurityInfo: https://developer.apple.com/documentation/devicemanagement/securityinfocommand
- Shared iPad overview: https://support.apple.com/guide/deployment/shared-ipad-overview-dep9a34c2ba2/web
- User Enrollment: https://support.apple.com/guide/deployment/user-enrollment-and-device-management-dep23db2037d/web
- UIDevice API: https://developer.apple.com/documentation/uikit/uidevice

Rules:
- Never equate iPadOS (iPad) and iOS (iPhone) capabilities or hardware traits.
- Never guess hardware revisions or perform desktop-style app enumeration.
- Keep unit identifiers (SerialNumber, UDID, IMEI, MEID, MACs, EnrollmentID,
  EnrollmentUserID, vendorIdentifier, tenant_id, device_id) inside user_data.
- Passive discovery only: zero device-control commands, zero compute actions.
"""

from __future__ import annotations

from typing import Any

DOCUMENTATION_READ_AT = "2026-12-06"
PINNED_REFERENCES = {
    "device_management": "https://developer.apple.com/documentation/devicemanagement",
    "device_information": "https://developer.apple.com/documentation/devicemanagement/deviceinformationcommand",
    "installed_application_list": "https://developer.apple.com/documentation/devicemanagement/installedapplicationlistcommand",
    "security_info": "https://developer.apple.com/documentation/devicemanagement/securityinfocommand",
    "shared_ipad": "https://support.apple.com/guide/deployment/shared-ipad-overview-dep9a34c2ba2/web",
    "user_enrollment": "https://support.apple.com/guide/deployment/user-enrollment-and-device-management-dep23db2037d/web",
    "uidevice": "https://developer.apple.com/documentation/uikit/uidevice",
}

OS_FAMILY_IPADOS = "ipados"
OS_FAMILY_IOS = "ios"
SUPPORTED_OS_FAMILIES = frozenset({OS_FAMILY_IPADOS})
REJECTED_OS_FAMILIES = frozenset({OS_FAMILY_IOS, "macos", "tvos", "watchos", "visionos"})

DEVICE_CLASS_IPAD = "iPad"
DEVICE_CLASS_IPHONE = "iPhone"

PLATFORM_MATRIX_STATUS = "not-yet-verified"

SUPERVISED = "supervised"
BYOD_USER_ENROLLMENT = "byod_user_enrollment"
UNMANAGED_APP_SCOPED = "unmanaged_app_scoped"
UNKNOWN_ENROLLMENT = "unknown"
ENROLLMENT_MODES = (SUPERVISED, BYOD_USER_ENROLLMENT, UNMANAGED_APP_SCOPED)

MDM_SURFACES = frozenset({"DeviceInformation", "InstalledApplicationList", "SecurityInfo"})
APP_SCOPED_SURFACE = "AppScopedDeviceTraits"
PERMITTED_SURFACES = frozenset({*MDM_SURFACES, APP_SCOPED_SURFACE})

DESKTOP_APP_ENUMERATION_SURFACES = frozenset(
    {
        "osquery",
        "fleet_daemon",
        "boinc",
        "foldingathome",
        "applications_dir_scan",
        "process_enumeration",
        "cross_app_container_scan",
        "pkgutil",
        "homebrew",
        "launchd",
    }
)

APP_SCOPED_TRAITS_RETAINED = frozenset(
    {
        "systemName",
        "systemVersion",
        "model",
        "localizedModel",
        "userInterfaceIdiom",
        "modelIdentifier",
        "appBundleIdentifier",
        "appVersion",
        "vendorIdentifier",
    }
)
APP_SCOPED_TRAITS_USER_DATA = frozenset({"vendorIdentifier"})

MDM_DEVICE_INFO_USER_DATA = frozenset(
    {"SerialNumber", "UDID", "IMEI", "MEID", "WiFiMAC", "BluetoothMAC", "EthernetMAC"}
)
ENVELOPE_USER_DATA = frozenset(
    {"UDID", "EnrollmentID", "EnrollmentUserID", "vendorIdentifier"}
)

USER_DATA_ONLY_LEAVES = frozenset(
    set(MDM_DEVICE_INFO_USER_DATA)
    | set(ENVELOPE_USER_DATA)
    | {"tenant_id", "device_id", "vendorIdentifier"}
)

CATALOG_SAFE_LEAVES = frozenset(
    {
        "os_family",
        "device_class",
        "manufacturer",
        "ModelName",
        "Model",
        "ModelNumber",
        "ProductName",
        "IsAppleSilicon",
        "OSVersion",
        "BuildVersion",
        "systemName",
        "systemVersion",
        "model",
        "localizedModel",
        "userInterfaceIdiom",
        "modelIdentifier",
        "Identifier",
        "Name",
        "Version",
        "ShortVersion",
        "Source",
        "hardware_revision",
    }
)

# Pinned capability matrix distinguishing iPadOS (iPad) from iOS (iPhone).
PLATFORM_TRAIT_COMPARISON: tuple[dict[str, str], ...] = (
    {
        "trait": "os_family",
        "ipados": "`ipados` (retained in shared envelope)",
        "ios": "`ios` (rejected by iPadOS collector)",
        "rule": "Never collapse iPadOS and iOS into one family",
    },
    {
        "trait": "device_class",
        "ipados": "`iPad`",
        "ios": "`iPhone`",
        "rule": "ModelName/ProductName prefix must match iPad",
    },
    {
        "trait": "shared_ipad_multi_user",
        "ipados": "`IsMultiUser` supported under supervised MDM",
        "ios": "unsupported on iPhone",
        "rule": "Reject or flag if equated across iPad and iPhone or claimed in BYOD",
    },
    {
        "trait": "cellular_imei_meid",
        "ipados": "Optional (Wi-Fi-only iPads have no IMEI/MEID; Cellular only under supervised)",
        "ios": "Cellular modem standard on iPhone (supervised only)",
        "rule": "Absent IMEI on Wi-Fi iPad is normal, never inferred",
    },
    {
        "trait": "apple_silicon_and_stage_manager",
        "ipados": "Observed `IsAppleSilicon` / documented Stage Manager on supported M-series iPads",
        "ios": "unsupported (no Stage Manager / external display desktop mode)",
        "rule": "Never extrapolate M-series or macOS capabilities without profile/observation",
    },
    {
        "trait": "apple_pencil_surface",
        "ipados": "Model-documented iPadOS accessory support",
        "ios": "unsupported on iPhone",
        "rule": "Only reported from pinned model entry when fresh",
    },
    {
        "trait": "desktop_app_enumeration",
        "ipados": "unsupported (no `/Applications` scan, `osquery`, `pkgutil`, or cross-app inspection)",
        "ios": "unsupported",
        "rule": "MDM `InstalledApplicationList` only (BYOD enforces `ManagedAppsOnly=true`)",
    },
    {
        "trait": "hardware_revision",
        "ipados": "`unknown` unless primary-evidenced; guessing forbidden",
        "ios": "`unknown` unless primary-evidenced; guessing forbidden",
        "rule": "Never infer board or silicon revision from `ModelName` or `SerialNumber`",
    },
)

PINNED_CAPABILITY_PROFILE: dict[str, Any] = {
    "profile_id": "apple-ipados-capability-profile-2026-12",
    "profile_version": "1.0.0",
    "pinned_at": "2026-12-06T00:00:00Z",
    "max_age_days": 30,
    "pinned_os_ceiling": [26, 2],
    "models": {
        "iPad13,4": {
            "marketing_name": "iPad Pro 11-inch (3rd generation) Wi-Fi",
            "soc_family": "Apple M1",
            "is_apple_silicon": True,
            "cellular_capable": False,
            "supports_shared_ipad_supervised": True,
            "supports_stage_manager": True,
            "supports_apple_pencil": True,
            "hardware_revision": "unknown",
        },
        "iPad13,5": {
            "marketing_name": "iPad Pro 11-inch (3rd generation) Wi-Fi + Cellular",
            "soc_family": "Apple M1",
            "is_apple_silicon": True,
            "cellular_capable": True,
            "supports_shared_ipad_supervised": True,
            "supports_stage_manager": True,
            "supports_apple_pencil": True,
            "hardware_revision": "unknown",
        },
        "iPad13,18": {
            "marketing_name": "iPad (10th generation) Wi-Fi",
            "soc_family": "Apple A14 Bionic",
            "is_apple_silicon": False,
            "cellular_capable": False,
            "supports_shared_ipad_supervised": True,
            "supports_stage_manager": False,
            "supports_apple_pencil": True,
            "hardware_revision": "unknown",
        },
        "iPad14,1": {
            "marketing_name": "iPad mini (6th generation) Wi-Fi",
            "soc_family": "Apple A15 Bionic",
            "is_apple_silicon": False,
            "cellular_capable": False,
            "supports_shared_ipad_supervised": True,
            "supports_stage_manager": False,
            "supports_apple_pencil": True,
            "hardware_revision": "unknown",
        },
        "iPad14,3": {
            "marketing_name": "iPad Pro 11-inch (4th generation) Wi-Fi",
            "soc_family": "Apple M2",
            "is_apple_silicon": True,
            "cellular_capable": False,
            "supports_shared_ipad_supervised": True,
            "supports_stage_manager": True,
            "supports_apple_pencil": True,
            "hardware_revision": "unknown",
        },
        "iPad14,5": {
            "marketing_name": "iPad Pro 12.9-inch (6th generation) Wi-Fi",
            "soc_family": "Apple M2",
            "is_apple_silicon": True,
            "cellular_capable": False,
            "supports_shared_ipad_supervised": True,
            "supports_stage_manager": True,
            "supports_apple_pencil": True,
            "hardware_revision": "unknown",
        },
        "iPad16,3": {
            "marketing_name": "iPad Pro 11-inch (M4) Wi-Fi",
            "soc_family": "Apple M4",
            "is_apple_silicon": True,
            "cellular_capable": False,
            "supports_shared_ipad_supervised": True,
            "supports_stage_manager": True,
            "supports_apple_pencil": True,
            "hardware_revision": "unknown",
        },
    },
}

FIELD_RETENTION_POLICY: tuple[tuple[str, frozenset[str], frozenset[str]], ...] = (
    (
        "AppScopedDeviceTraits",
        APP_SCOPED_TRAITS_RETAINED,
        APP_SCOPED_TRAITS_USER_DATA,
    ),
    (
        "Shared Apple envelope",
        frozenset(
            {
                "os_family",
                "device_class",
                "enrollment_mode",
                "tenant_id",
                "device_id",
                "UDID",
                "EnrollmentID",
                "EnrollmentUserID",
            }
        ),
        frozenset({"tenant_id", "device_id", "UDID", "EnrollmentID", "EnrollmentUserID"}),
    ),
)


def classify_surface(surface: object) -> str:
    """Classify a requested collection surface as ``permitted``, ``desktop_enum``, or ``refused``."""
    if not isinstance(surface, str) or not surface:
        return "refused"
    if surface in DESKTOP_APP_ENUMERATION_SURFACES:
        return "desktop_enum"
    if surface in PERMITTED_SURFACES:
        return "permitted"
    return "refused"


def catalog_admission(field_path: str) -> str:
    """Classify a leaf path as ``catalog_safe`` or ``user_data_only``."""
    if not isinstance(field_path, str) or not field_path:
        raise ValueError("field_path must be a non-empty string")
    leaf = field_path.rsplit(".", 1)[-1]
    if leaf in USER_DATA_ONLY_LEAVES:
        return "user_data_only"
    if leaf in CATALOG_SAFE_LEAVES:
        return "catalog_safe"
    return "user_data_only"


def render_platform_comparison_table() -> str:
    """Render the iPadOS vs iOS capability comparison table as Markdown."""
    lines = [
        "| trait | iPadOS (`ipados` / `iPad`) | iOS (`ios` / `iPhone`) | rule |",
        "|---|---|---|---|",
    ]
    for row in PLATFORM_TRAIT_COMPARISON:
        lines.append(
            f"| {row['trait']} | {row['ipados']} | {row['ios']} | {row['rule']} |"
        )
    return "\n".join(lines)


def render_field_policy_table() -> str:
    """Render the iPadOS-specific field retention policy as Markdown."""
    lines = [
        "| surface | retained fields | user_data-only fields |",
        "|---|---|---|",
    ]
    for surface, retained, user_data in FIELD_RETENTION_POLICY:
        retained_text = ", ".join(f"`{name}`" for name in sorted(retained)) or "none"
        user_data_text = ", ".join(f"`{name}`" for name in sorted(user_data)) or "none"
        lines.append(f"| {surface} | {retained_text} | {user_data_text} |")
    return "\n".join(lines)
