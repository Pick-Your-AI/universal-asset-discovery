"""Apple User Enrollment (BYOD) privacy boundary policy (UAD-E11-WP09-T01, #780).

Pinned upstream: Apple Device Management & User Enrollment documentation
(https://developer.apple.com/documentation/devicemanagement and
https://support.apple.com/guide/deployment/user-enrollment-and-device-management-dep23db2037d/web),
read 2026-12-06 UTC.

Project platform matrix covers ``macos``, ``ios`` and ``ipados`` and marks all
of them ``not-yet-verified``; this policy never upgrades that status.

Privacy boundary invariants:
- Only passive read-only inventory commands (``DeviceInformation``,
  ``InstalledApplicationList``, ``SecurityInfo``) are accepted; all device-
  control and compute commands fail closed with ``zero_device_control_commands``.
- Active, verified User Enrollment proof (``user_enrollment`` + Managed Apple
  Account boundary + APFS volume separation) is mandatory before any BYOD
  inventory can be persisted.
- Under BYOD User Enrollment, ``ManagedAppsOnly=true`` is mandatory for
  ``InstalledApplicationList``, and individual app entries lacking explicit
  management scope (or marked personal/unmanaged) are discarded **before**
  persistence rather than masked after persistence.
- Device-level hardware and personal identity fields outside BYOD policy
  (``UDID``, ``SerialNumber``, ``IMEI``, ``MEID``, MAC addresses, ``ICCID``,
  ``EID``, ``PersonalAppleID``, ``UserLongName``, recovery keys, push tokens)
  are discarded **before** persistence rather than masked after persistence.
- Unit-scoped records stay strictly inside ``user_data``; shared catalogs
  receive only unlinked product-identity projections (``catalog_id: null``).
"""

from __future__ import annotations

APPLE_MDM_DOCUMENTATION_ROOT = (
    "https://developer.apple.com/documentation/devicemanagement"
)
USER_ENROLLMENT_GUIDE = (
    "https://support.apple.com/guide/deployment/"
    "user-enrollment-and-device-management-dep23db2037d/web"
)
APPLE_DEPLOYMENT_GUIDE = (
    "https://support.apple.com/guide/deployment/"
    "intro-to-apple-device-management-depc0aadd3fe/web"
)
DOCUMENTATION_READ_AT = "2026-12-06"

INVENTORY_COMMANDS = ("DeviceInformation", "InstalledApplicationList", "SecurityInfo")
ACTIVE_COMPUTE_OR_CONTROL_COMMANDS = frozenset(
    {
        "EraseDevice",
        "DeviceLock",
        "InstallProfile",
        "RemoveProfile",
        "RestartDevice",
        "ShutDownDevice",
        "ClearPasscode",
        "InstallApplication",
        "RemoveApplication",
        "DeviceConfigured",
        "compute_start",
        "project_attach",
        "run_benchmarks",
        "fold",
        "pause",
    }
)

PROJECT_PLATFORMS = frozenset({"macos", "ios", "ipados"})
PLATFORM_MATRIX_STATUS = "not-yet-verified"

BYOD_USER_ENROLLMENT = "byod_user_enrollment"
SUPERVISED = "supervised"
UNKNOWN_ENROLLMENT = "unknown"
ALLOWED_ENROLLMENT_MODES = frozenset({BYOD_USER_ENROLLMENT, SUPERVISED, UNKNOWN_ENROLLMENT})

VALID_PROOF_STATUSES = frozenset(
    {"verified", "absent", "unverified", "expired", "revoked", "removed"}
)
VALID_ENROLLMENT_TYPES = frozenset(
    {"user_enrollment", "device_enrollment", "supervised", "unmanaged", "none", "unknown"}
)
RESPONSE_STATUSES = frozenset(
    {"Acknowledged", "Error", "CommandFormatError", "Idle", "NotNow"}
)

# DeviceInformation fields permitted under BYOD User Enrollment (posture + product only).
BYOD_DEVICE_INFORMATION_ALLOWED = frozenset(
    {
        "DeviceName",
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
    }
)

# Unit/device/personal identifiers strictly outside BYOD policy -> discard before persistence.
BYOD_DISALLOWED_DEVICE_IDENTIFIERS = frozenset(
    {
        "SerialNumber",
        "UDID",
        "IMEI",
        "MEID",
        "WiFiMAC",
        "BluetoothMAC",
        "EthernetMAC",
        "ICCID",
        "EID",
        "HardwareUUID",
        "ModemFirmwareVersion",
        "SubscriberMCC",
        "SubscriberMNC",
        "SIMCarrierNetwork",
        "PhoneNumber",
        "DeviceGUID",
        "UserID",
        "UserLongName",
        "UserShortName",
        "FullName",
        "AppleID",
        "PersonalAppleID",
    }
)

# Response envelope identifiers permitted in BYOD user_data (never UDID).
BYOD_ENVELOPE_ALLOWED = frozenset({"EnrollmentID", "EnrollmentUserID"})

# InstalledApplicationList item fields permitted for management-scoped apps only.
BYOD_INSTALLED_APP_ALLOWED = frozenset(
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
        "IsManaged",
    }
)

# Top-level payload keys carrying personal/unmanaged app lists -> discard before persistence.
BYOD_PERSONAL_APP_KEYS = frozenset(
    {
        "PersonalApplicationList",
        "PersonalApplications",
        "UnmanagedApplicationList",
        "UnmanagedApplications",
    }
)

# SecurityInfo posture fields permitted under BYOD; recovery keys & bootstrap tokens are discarded.
BYOD_SECURITY_INFO_ALLOWED = frozenset(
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

BYOD_SENSITIVE_SECRETS = frozenset(
    {
        "FDE_PersonalRecoveryKeyCMS",
        "FDE_PersonalRecoveryKeyEncryptCertDigest",
        "BootstrapToken",
        "BootstrapTokenRequiredForSoftwareUpdate",
        "RecoveryLockPassword",
        "PushToken",
        "UnlockToken",
    }
)

# Three-collections classification.
USER_DATA_ONLY_LEAVES = frozenset(
    BYOD_ENVELOPE_ALLOWED
    | {
        "tenant_id",
        "device_id",
        "DeviceName",
        "DeviceCapacity",
        "AvailableDeviceCapacity",
        "IsSupervised",
        "IsMultiUser",
        "IsActivationLockEnabled",
        "IsActivationLockSupported",
        "HasBattery",
        "BundleSize",
        "DynamicSize",
        "IsValidated",
        "IsAppClip",
        "IsManaged",
    }
    | BYOD_SECURITY_INFO_ALLOWED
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
        "SupplementalBuildVersion",
        "SupplementalOSVersionExtra",
        "Identifier",
        "Name",
        "Version",
        "ShortVersion",
        "Source",
    }
)

BYOD_POLICY_SURFACES = (
    (
        "DeviceInformation",
        BYOD_DEVICE_INFORMATION_ALLOWED,
        frozenset(
            {
                "AvailableDeviceCapacity",
                "DeviceCapacity",
                "DeviceName",
                "HasBattery",
                "IsActivationLockEnabled",
                "IsActivationLockSupported",
                "IsMultiUser",
                "IsSupervised",
                "SystemIntegrityProtectionEnabled",
            }
        ),
        frozenset({"IMEI", "MEID", "SerialNumber", "UDID", "WiFiMAC", "BluetoothMAC", "EthernetMAC", "PushToken"}),
    ),
    (
        "InstalledApplicationList",
        BYOD_INSTALLED_APP_ALLOWED,
        frozenset({"BundleSize", "DynamicSize", "IsAppClip", "IsManaged", "IsValidated"}),
        frozenset({"PersonalApplicationList", "UnmanagedApplications", "Path"}),
    ),
    (
        "SecurityInfo",
        BYOD_SECURITY_INFO_ALLOWED,
        BYOD_SECURITY_INFO_ALLOWED,
        frozenset({"FDE_PersonalRecoveryKeyCMS", "BootstrapToken", "BootstrapTokenRequiredForSoftwareUpdate"}),
    ),
    (
        "response envelope",
        BYOD_ENVELOPE_ALLOWED,
        BYOD_ENVELOPE_ALLOWED,
        frozenset({"UDID", "UserID", "UserLongName", "PersonalAppleID"}),
    ),
)

MAX_APPLICATIONS = 5000
MAX_ERROR_DESCRIPTION = 300


def classify_command(command: object) -> str:
    """Return ``inventory`` only for the three approved passive read-only commands."""
    if isinstance(command, str) and command in INVENTORY_COMMANDS:
        return "inventory"
    return "refused"


def catalog_admission(field_path: str) -> str:
    """Classify a field path as ``discard_before_persistence``, ``catalog_safe``, or ``user_data_only``."""
    if not isinstance(field_path, str) or not field_path:
        raise ValueError("field_path must be a non-empty string")
    leaf = field_path.rsplit(".", 1)[-1]
    if (
        leaf in BYOD_DISALLOWED_DEVICE_IDENTIFIERS
        or leaf in BYOD_PERSONAL_APP_KEYS
        or leaf in BYOD_SENSITIVE_SECRETS
    ):
        return "discard_before_persistence"
    if leaf in USER_DATA_ONLY_LEAVES:
        return "user_data_only"
    if leaf in CATALOG_SAFE_LEAVES:
        return "catalog_safe"
    return "user_data_only"


def render_byod_field_policy_table() -> str:
    """Render the BYOD User Enrollment field policy as Markdown."""
    lines = [
        "| surface | retained fields | user_data-only fields | discarded pre-persistence (examples) |",
        "|---|---|---|---|",
    ]
    for surface, retained, user_data, discarded in BYOD_POLICY_SURFACES:
        retained_text = ", ".join(f"`{n}`" for n in sorted(retained)) or "none"
        user_data_text = ", ".join(f"`{n}`" for n in sorted(user_data)) or "none"
        discarded_text = ", ".join(f"`{n}`" for n in sorted(discarded)) or "none"
        lines.append(
            f"| {surface} | {retained_text} | {user_data_text} | {discarded_text} |"
        )
    return "\n".join(lines)
