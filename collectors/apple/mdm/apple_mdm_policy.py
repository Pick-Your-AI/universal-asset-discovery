"""Apple MDM inventory policy: approved commands, retained fields and boundaries.

Pinned upstream: Apple Device Management documentation
(https://developer.apple.com/documentation/devicemanagement), read
2026-12-06 UTC. At the pin the three inventory commands are documented for:

- ``DeviceInformation``: iOS 4.0+, iPadOS 4.0+, Mac Catalyst 4.0+, macOS 10.7+,
  tvOS 9.0+, visionOS 1.1+, watchOS 10.0+
- ``InstalledApplicationList``: iOS 5.0+, iPadOS 5.0+, Mac Catalyst 5.0+,
  macOS 10.7+, tvOS 10.2+, visionOS 1.1+, watchOS 10.0+
- ``SecurityInfo``: iOS 4.0+, iPadOS 4.0+, Mac Catalyst 4.0+, macOS 10.7+,
  tvOS 9.0+, visionOS 1.1+, watchOS 10.0+

The project platform matrix covers macOS, iPhone and iPad and marks all of
them ``not-yet-verified``; this policy does not upgrade them.

Rules:
- only the three inventory commands are accepted; every other MDM command is
  refused, so the adapter can never exercise device control;
- only explicitly retained response keys leave the device; dropped keys are
  recorded by name, never by value;
- unit serials, UDIDs, IMEIs, MAC addresses and enrollment IDs are
  ``user_data`` only and are never admitted to a shared catalog;
- unknown enrollment mode fails closed.

No upstream source is copied. osquery is not involved here; Apple's
documentation is reference material only.
"""

from __future__ import annotations

APPLE_MDM_DOCUMENTATION_ROOT = (
    "https://developer.apple.com/documentation/devicemanagement"
)
APPLE_DEPLOYMENT_GUIDE = "https://support.apple.com/guide/deployment/intro-to-apple-device-management-depc0aadd3fe/web"
USER_ENROLLMENT_GUIDE = "https://support.apple.com/guide/deployment/user-enrollment-and-device-management-dep23db2037d/web"
DOCUMENTATION_READ_AT = "2026-12-06"

INVENTORY_COMMANDS = ("DeviceInformation", "InstalledApplicationList", "SecurityInfo")

COMMAND_REFERENCES = {
    "DeviceInformation": (f"{APPLE_MDM_DOCUMENTATION_ROOT}/deviceinformationcommand"),
    "InstalledApplicationList": (
        f"{APPLE_MDM_DOCUMENTATION_ROOT}/installedapplicationlistcommand"
    ),
    "SecurityInfo": f"{APPLE_MDM_DOCUMENTATION_ROOT}/securityinfocommand",
}

COMMAND_PLATFORMS = {
    "DeviceInformation": (
        ("iOS", "4.0"),
        ("iPadOS", "4.0"),
        ("Mac Catalyst", "4.0"),
        ("macOS", "10.7"),
        ("tvOS", "9.0"),
        ("visionOS", "1.1"),
        ("watchOS", "10.0"),
    ),
    "InstalledApplicationList": (
        ("iOS", "5.0"),
        ("iPadOS", "5.0"),
        ("Mac Catalyst", "5.0"),
        ("macOS", "10.7"),
        ("tvOS", "10.2"),
        ("visionOS", "1.1"),
        ("watchOS", "10.0"),
    ),
    "SecurityInfo": (
        ("iOS", "4.0"),
        ("iPadOS", "4.0"),
        ("Mac Catalyst", "4.0"),
        ("macOS", "10.7"),
        ("tvOS", "9.0"),
        ("visionOS", "1.1"),
        ("watchOS", "10.0"),
    ),
}

PROJECT_PLATFORMS = frozenset({"macos", "ios", "ipados"})
PLATFORM_MATRIX_STATUS = "not-yet-verified"

SUPERVISED = "supervised"
BYOD_USER_ENROLLMENT = "byod_user_enrollment"
UNKNOWN_ENROLLMENT = "unknown"
ENROLLMENT_MODES = (SUPERVISED, BYOD_USER_ENROLLMENT)

RESPONSE_STATUSES = frozenset(
    {"Acknowledged", "Error", "CommandFormatError", "Idle", "NotNow"}
)

DEVICE_INFORMATION_RETAINED = frozenset(
    {
        "DeviceName",
        "HostName",
        "LocalHostName",
        "ModelName",
        "Model",
        "ModelNumber",
        "ProductName",
        "OSVersion",
        "BuildVersion",
        "SupplementalBuildVersion",
        "SupplementalOSVersionExtra",
        "IsAppleSilicon",
        "DeviceCapacity",
        "AvailableDeviceCapacity",
        "IsSupervised",
        "IsMultiUser",
        "IsActivationLockEnabled",
        "IsActivationLockSupported",
        "SystemIntegrityProtectionEnabled",
        "HasBattery",
        "SerialNumber",
        "UDID",
        "IMEI",
        "MEID",
        "WiFiMAC",
        "BluetoothMAC",
        "EthernetMAC",
    }
)
DEVICE_INFORMATION_USER_DATA = frozenset(
    {"SerialNumber", "UDID", "IMEI", "MEID", "WiFiMAC", "BluetoothMAC", "EthernetMAC"}
)

INSTALLED_APPLICATION_RETAINED = frozenset(
    {
        "Identifier",
        "Name",
        "Version",
        "ShortVersion",
        "BundleSize",
        "DynamicSize",
        "IsValidated",
        "IsAppClip",
        "Source",
    }
)

SECURITY_INFO_RETAINED = frozenset(
    {
        "PasscodePresent",
        "PasscodeCompliant",
        "PasscodeCompliantWithProfiles",
        "FDE_Enabled",
        "HardwareEncryptionCaps",
        "SystemIntegrityProtectionEnabled",
        "AuthenticatedRootVolumeEnabled",
        "RemoteDesktopEnabled",
    }
)

ENVELOPE_RETAINED = frozenset({"UDID", "EnrollmentID", "EnrollmentUserID"})

RETENTION_POLICY = (
    ("DeviceInformation", DEVICE_INFORMATION_RETAINED, DEVICE_INFORMATION_USER_DATA),
    ("InstalledApplicationList", INSTALLED_APPLICATION_RETAINED, frozenset()),
    ("SecurityInfo", SECURITY_INFO_RETAINED, frozenset()),
    ("response envelope", ENVELOPE_RETAINED, ENVELOPE_RETAINED),
)

USER_DATA_ONLY_LEAVES = frozenset(
    set(DEVICE_INFORMATION_USER_DATA)
    | set(ENVELOPE_RETAINED)
    | {"tenant_id", "device_id"}
)
CATALOG_SAFE_LEAVES = frozenset(
    {
        "ModelName",
        "Model",
        "ModelNumber",
        "ProductName",
        "IsAppleSilicon",
        "OSVersion",
        "BuildVersion",
        "Identifier",
        "Name",
        "Version",
        "ShortVersion",
        "Source",
    }
)

MANAGED_APPS_ONLY_REQUIRED = {BYOD_USER_ENROLLMENT: True}

MAX_APPLICATIONS = 5000
MAX_ERROR_DESCRIPTION = 300


def classify_command(command: object) -> str:
    """Return ``inventory`` only for the three approved read-only commands."""
    if isinstance(command, str) and command in INVENTORY_COMMANDS:
        return "inventory"
    return "refused"


def catalog_admission(field_path: str) -> str:
    """Classify a field path as ``catalog_safe`` or ``user_data_only``.

    Only explicitly listed product-identity leaves are catalog-safe; every
    other field defaults to the private user/device collection.
    """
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
