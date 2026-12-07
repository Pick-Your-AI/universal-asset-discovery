"""Apple supervised enrollment capability policy for exact query and OS.

Pinned upstream: Apple Device Management & Apple Platform Deployment
documentation, read 2026-12-06 UTC. This policy qualifies which Apple MDM
inventory capabilities and fields are permitted for an exact ``(command,
platform, os_version)`` under an authoritative ``PermissionRecord``.

Rules:
- Only the three passive read-only inventory commands (``DeviceInformation``,
  ``InstalledApplicationList``, ``SecurityInfo``) are ever accepted. All
  device-control, bypass-code, lock, wipe, profile, or app-install commands
  are refused (``zero_device_control_commands = True``).
- Supervised-only capabilities and fields are selected ONLY when an active,
  non-revoked, non-expired authoritative permission record proves
  ``enrollment_mode == "supervised"`` with verified supervision proof and
  no ``IsSupervised: false`` contradiction.
- Unknown, unverified, unmanaged, expired, or revoked supervision fails closed.
- Unit-specific identifiers and unit-scoped supervision/security states stay
  strictly in ``user_data`` and never enter ``hardware_catalog`` or
  ``software_catalog``.
- ``project/platform-matrix.yaml`` marks macOS Intel, macOS Apple Silicon,
  iPhone, and iPad ``not-yet-verified``; this policy does not upgrade them.
"""

from __future__ import annotations

from dataclasses import dataclass

APPLE_MDM_DOCUMENTATION_ROOT = (
    "https://developer.apple.com/documentation/devicemanagement"
)
SUPERVISION_DEPLOYMENT_GUIDE = (
    "https://support.apple.com/guide/deployment/"
    "about-device-supervision-dep1d89f0bff/web"
)
USER_ENROLLMENT_GUIDE = (
    "https://support.apple.com/guide/deployment/"
    "user-enrollment-and-device-management-dep23db2037d/web"
)
DOCUMENTATION_READ_AT = "2026-12-06"

COMMAND_REFERENCES = {
    "DeviceInformation": f"{APPLE_MDM_DOCUMENTATION_ROOT}/deviceinformationcommand",
    "InstalledApplicationList": (
        f"{APPLE_MDM_DOCUMENTATION_ROOT}/installedapplicationlistcommand"
    ),
    "SecurityInfo": f"{APPLE_MDM_DOCUMENTATION_ROOT}/securityinfocommand",
}

INVENTORY_COMMANDS = ("DeviceInformation", "InstalledApplicationList", "SecurityInfo")

PROJECT_PLATFORMS = frozenset({"ios", "ipados", "macos"})
NON_PROJECT_APPLE_PLATFORMS = frozenset({"tvos", "watchos", "visionos", "mac_catalyst"})
PLATFORM_MATRIX_STATUS = "not-yet-verified"

# Base command minimum OS versions inside project scope: (major, minor, patch).
COMMAND_MIN_OS: dict[str, dict[str, tuple[int, int, int]]] = {
    "DeviceInformation": {
        "ios": (4, 0, 0),
        "ipados": (4, 0, 0),
        "macos": (10, 7, 0),
    },
    "InstalledApplicationList": {
        "ios": (5, 0, 0),
        "ipados": (5, 0, 0),
        "macos": (10, 7, 0),
    },
    "SecurityInfo": {
        "ios": (4, 0, 0),
        "ipados": (4, 0, 0),
        "macos": (10, 7, 0),
    },
}

# Authoritative enrollment modes and permission lifecycle states.
ENROLLMENT_SUPERVISED = "supervised"
ENROLLMENT_DEVICE_UNSUPERVISED = "device_enrolled_unsupervised"
ENROLLMENT_BYOD = "byod_user_enrollment"
ENROLLMENT_UNMANAGED = "unmanaged"
ENROLLMENT_UNKNOWN = "unknown"
ENROLLMENT_MODES = frozenset(
    {
        ENROLLMENT_SUPERVISED,
        ENROLLMENT_DEVICE_UNSUPERVISED,
        ENROLLMENT_BYOD,
        ENROLLMENT_UNMANAGED,
        ENROLLMENT_UNKNOWN,
    }
)

PERMISSION_ACTIVE = "active"
PERMISSION_UNVERIFIED = "unverified"
PERMISSION_REVOKED = "revoked"
PERMISSION_EXPIRED = "expired"
PERMISSION_UNKNOWN = "unknown"
PERMISSION_STATES = frozenset(
    {
        PERMISSION_ACTIVE,
        PERMISSION_UNVERIFIED,
        PERMISSION_REVOKED,
        PERMISSION_EXPIRED,
        PERMISSION_UNKNOWN,
    }
)

SUPERVISION_PROVEN_PROOFS = frozenset(
    {
        "ade_dep_profile",
        "apple_configurator_supervision",
        "mdm_device_information_attested",
    }
)
SUPERVISION_ALL_PROOFS = SUPERVISION_PROVEN_PROOFS | frozenset(
    {"none", "unverified", "revoked", "unknown"}
)

RESPONSE_STATUSES = frozenset(
    {"Acknowledged", "Error", "CommandFormatError", "Idle", "NotNow"}
)

# Enrollment tiers for field selection:
# - supervised_only: selected ONLY when enrollment proves supervision
# - device_enrolled: selected for supervised OR device_enrolled_unsupervised
# - byod_permitted: selected for supervised, device_enrolled_unsupervised, OR byod_user_enrollment
TIER_SUPERVISED_ONLY = "supervised_only"
TIER_DEVICE_ENROLLED = "device_enrolled"
TIER_BYOD_PERMITTED = "byod_permitted"
ENROLLMENT_TIERS = frozenset(
    {TIER_SUPERVISED_ONLY, TIER_DEVICE_ENROLLED, TIER_BYOD_PERMITTED}
)


@dataclass(frozen=True)
class FieldCapability:
    """Qualification rule for one MDM response field under exact query and OS."""

    command: str
    field_name: str
    enrollment_tier: str
    min_os_versions: dict[str, tuple[int, int, int]]
    user_data_only: bool
    description: str


def _fc(
    command: str,
    field_name: str,
    enrollment_tier: str,
    min_os_versions: dict[str, tuple[int, int, int]],
    *,
    user_data_only: bool,
    description: str,
) -> FieldCapability:
    return FieldCapability(
        command=command,
        field_name=field_name,
        enrollment_tier=enrollment_tier,
        min_os_versions=min_os_versions,
        user_data_only=user_data_only,
        description=description,
    )


_ALL_4_10_7 = {"ios": (4, 0, 0), "ipados": (4, 0, 0), "macos": (10, 7, 0)}
_ALL_5_10_7 = {"ios": (5, 0, 0), "ipados": (5, 0, 0), "macos": (10, 7, 0)}
_SUP_7_10_15 = {"ios": (7, 0, 0), "ipados": (7, 0, 0), "macos": (10, 15, 0)}
_IOS_IPADOS_4 = {"ios": (4, 0, 0), "ipados": (4, 0, 0)}
_IOS_IPADOS_7 = {"ios": (7, 0, 0), "ipados": (7, 0, 0)}
_IOS_IPADOS_9_3 = {"ios": (9, 3, 0), "ipados": (9, 3, 0)}
_IOS_IPADOS_14 = {"ios": (14, 0, 0), "ipados": (14, 0, 0)}

FIELD_CAPABILITIES: tuple[FieldCapability, ...] = (
    # --- DeviceInformation: supervised-only fields ---
    _fc(
        "DeviceInformation",
        "IsActivationLockEnabled",
        TIER_SUPERVISED_ONLY,
        _SUP_7_10_15,
        user_data_only=True,
        description="Activation Lock state (requires supervision)",
    ),
    _fc(
        "DeviceInformation",
        "IsActivationLockSupported",
        TIER_SUPERVISED_ONLY,
        _SUP_7_10_15,
        user_data_only=True,
        description="Activation Lock capability (requires supervision)",
    ),
    _fc(
        "DeviceInformation",
        "IsMultiUser",
        TIER_SUPERVISED_ONLY,
        {"ipados": (9, 3, 0)},
        user_data_only=True,
        description="Shared iPad multi-user mode (supervised iPadOS 9.3+ only)",
    ),
    _fc(
        "DeviceInformation",
        "IsMDMLostModeEnabled",
        TIER_SUPERVISED_ONLY,
        _IOS_IPADOS_9_3,
        user_data_only=True,
        description="Managed Lost Mode state (supervised iOS/iPadOS 9.3+)",
    ),
    _fc(
        "DeviceInformation",
        "IsDeviceLocatorServiceEnabled",
        TIER_SUPERVISED_ONLY,
        _IOS_IPADOS_7,
        user_data_only=True,
        description="Find My / device locator state (supervised iOS/iPadOS 7.0+)",
    ),
    # --- DeviceInformation: device-enrolled unit identifiers (withheld in BYOD) ---
    _fc(
        "DeviceInformation",
        "SerialNumber",
        TIER_DEVICE_ENROLLED,
        _ALL_4_10_7,
        user_data_only=True,
        description="Unit hardware serial number (user_data only; withheld in BYOD)",
    ),
    _fc(
        "DeviceInformation",
        "UDID",
        TIER_DEVICE_ENROLLED,
        _ALL_4_10_7,
        user_data_only=True,
        description="Unit UDID (user_data only; withheld in BYOD)",
    ),
    _fc(
        "DeviceInformation",
        "IMEI",
        TIER_DEVICE_ENROLLED,
        _IOS_IPADOS_4,
        user_data_only=True,
        description="Cellular IMEI (iOS/iPadOS device enrollment; not applicable on macOS)",
    ),
    _fc(
        "DeviceInformation",
        "MEID",
        TIER_DEVICE_ENROLLED,
        _IOS_IPADOS_4,
        user_data_only=True,
        description="Cellular MEID (iOS/iPadOS device enrollment; not applicable on macOS)",
    ),
    _fc(
        "DeviceInformation",
        "WiFiMAC",
        TIER_DEVICE_ENROLLED,
        _ALL_4_10_7,
        user_data_only=True,
        description="Wi-Fi MAC address (user_data only; withheld in BYOD)",
    ),
    _fc(
        "DeviceInformation",
        "BluetoothMAC",
        TIER_DEVICE_ENROLLED,
        _ALL_4_10_7,
        user_data_only=True,
        description="Bluetooth MAC address (user_data only; withheld in BYOD)",
    ),
    _fc(
        "DeviceInformation",
        "EthernetMAC",
        TIER_DEVICE_ENROLLED,
        {"ipados": (14, 0, 0), "macos": (10, 7, 0)},
        user_data_only=True,
        description="Ethernet MAC address (macOS 10.7+ and iPadOS 14.0+)",
    ),
    # --- DeviceInformation: BYOD-permitted / general device & product fields ---
    _fc(
        "DeviceInformation",
        "IsSupervised",
        TIER_BYOD_PERMITTED,
        {"ios": (6, 0, 0), "ipados": (6, 0, 0), "macos": (10, 15, 0)},
        user_data_only=True,
        description="Supervision attestation boolean (iOS/iPadOS 6.0+, macOS 10.15+)",
    ),
    _fc(
        "DeviceInformation",
        "DeviceName",
        TIER_BYOD_PERMITTED,
        _ALL_4_10_7,
        user_data_only=True,
        description="Device display name (user_data only)",
    ),
    _fc(
        "DeviceInformation",
        "HostName",
        TIER_BYOD_PERMITTED,
        {"macos": (10, 7, 0)},
        user_data_only=True,
        description="macOS host name (user_data only)",
    ),
    _fc(
        "DeviceInformation",
        "LocalHostName",
        TIER_BYOD_PERMITTED,
        {"macos": (10, 7, 0)},
        user_data_only=True,
        description="macOS Bonjour local host name (user_data only)",
    ),
    _fc(
        "DeviceInformation",
        "ModelName",
        TIER_BYOD_PERMITTED,
        _ALL_4_10_7,
        user_data_only=False,
        description="Product model identifier (catalog_safe)",
    ),
    _fc(
        "DeviceInformation",
        "Model",
        TIER_BYOD_PERMITTED,
        _ALL_4_10_7,
        user_data_only=False,
        description="Marketing model name (catalog_safe)",
    ),
    _fc(
        "DeviceInformation",
        "ModelNumber",
        TIER_BYOD_PERMITTED,
        _ALL_4_10_7,
        user_data_only=False,
        description="Hardware model/part number (catalog_safe)",
    ),
    _fc(
        "DeviceInformation",
        "ProductName",
        TIER_BYOD_PERMITTED,
        _ALL_4_10_7,
        user_data_only=False,
        description="Apple product code (catalog_safe)",
    ),
    _fc(
        "DeviceInformation",
        "OSVersion",
        TIER_BYOD_PERMITTED,
        _ALL_4_10_7,
        user_data_only=False,
        description="Operating system version string (catalog_safe)",
    ),
    _fc(
        "DeviceInformation",
        "BuildVersion",
        TIER_BYOD_PERMITTED,
        _ALL_4_10_7,
        user_data_only=False,
        description="Operating system build identifier (catalog_safe)",
    ),
    _fc(
        "DeviceInformation",
        "SupplementalBuildVersion",
        TIER_BYOD_PERMITTED,
        {"ios": (16, 0, 0), "ipados": (16, 0, 0), "macos": (13, 0, 0)},
        user_data_only=False,
        description="Rapid Security Response supplemental build (iOS/iPadOS 16+, macOS 13+)",
    ),
    _fc(
        "DeviceInformation",
        "SupplementalOSVersionExtra",
        TIER_BYOD_PERMITTED,
        {"ios": (16, 0, 0), "ipados": (16, 0, 0), "macos": (13, 0, 0)},
        user_data_only=False,
        description="Rapid Security Response version suffix (iOS/iPadOS 16+, macOS 13+)",
    ),
    _fc(
        "DeviceInformation",
        "IsAppleSilicon",
        TIER_BYOD_PERMITTED,
        {"macos": (11, 0, 0)},
        user_data_only=False,
        description="Apple Silicon CPU architecture indicator (macOS 11.0+ only)",
    ),
    _fc(
        "DeviceInformation",
        "SystemIntegrityProtectionEnabled",
        TIER_BYOD_PERMITTED,
        {"macos": (10, 15, 0)},
        user_data_only=True,
        description="macOS SIP state in DeviceInformation (macOS 10.15+ only)",
    ),
    _fc(
        "DeviceInformation",
        "DeviceCapacity",
        TIER_BYOD_PERMITTED,
        _ALL_4_10_7,
        user_data_only=True,
        description="Total storage capacity in GB (unit observation, user_data only)",
    ),
    _fc(
        "DeviceInformation",
        "AvailableDeviceCapacity",
        TIER_BYOD_PERMITTED,
        _ALL_4_10_7,
        user_data_only=True,
        description="Available storage capacity in GB (unit observation, user_data only)",
    ),
    _fc(
        "DeviceInformation",
        "HasBattery",
        TIER_BYOD_PERMITTED,
        {"ios": (14, 0, 0), "ipados": (14, 0, 0), "macos": (11, 0, 0)},
        user_data_only=True,
        description="Battery presence flag (iOS/iPadOS 14+, macOS 11+)",
    ),
    # --- InstalledApplicationList fields ---
    _fc(
        "InstalledApplicationList",
        "Identifier",
        TIER_BYOD_PERMITTED,
        _ALL_5_10_7,
        user_data_only=False,
        description="Bundle identifier (catalog_safe)",
    ),
    _fc(
        "InstalledApplicationList",
        "Name",
        TIER_BYOD_PERMITTED,
        _ALL_5_10_7,
        user_data_only=False,
        description="Application display name (catalog_safe)",
    ),
    _fc(
        "InstalledApplicationList",
        "Version",
        TIER_BYOD_PERMITTED,
        _ALL_5_10_7,
        user_data_only=False,
        description="Application bundle version (catalog_safe)",
    ),
    _fc(
        "InstalledApplicationList",
        "ShortVersion",
        TIER_BYOD_PERMITTED,
        _ALL_5_10_7,
        user_data_only=False,
        description="Application marketing short version (catalog_safe)",
    ),
    _fc(
        "InstalledApplicationList",
        "BundleSize",
        TIER_BYOD_PERMITTED,
        _ALL_5_10_7,
        user_data_only=True,
        description="Application bundle size bytes (user_data only)",
    ),
    _fc(
        "InstalledApplicationList",
        "DynamicSize",
        TIER_BYOD_PERMITTED,
        _ALL_5_10_7,
        user_data_only=True,
        description="Application container data size bytes (user_data only)",
    ),
    _fc(
        "InstalledApplicationList",
        "IsValidated",
        TIER_BYOD_PERMITTED,
        _ALL_5_10_7,
        user_data_only=True,
        description="Code signature validation status (user_data only)",
    ),
    _fc(
        "InstalledApplicationList",
        "IsAppClip",
        TIER_SUPERVISED_ONLY,
        _IOS_IPADOS_14,
        user_data_only=True,
        description="App Clip indicator (supervised/managed iOS/iPadOS 14.0+)",
    ),
    _fc(
        "InstalledApplicationList",
        "Source",
        TIER_BYOD_PERMITTED,
        {"ios": (16, 0, 0), "ipados": (16, 0, 0), "macos": (13, 0, 0)},
        user_data_only=False,
        description="Installation source classification (iOS/iPadOS 16+, macOS 13+)",
    ),
    # --- SecurityInfo fields ---
    _fc(
        "SecurityInfo",
        "PasscodePresent",
        TIER_BYOD_PERMITTED,
        _ALL_4_10_7,
        user_data_only=True,
        description="Device passcode presence (user_data only)",
    ),
    _fc(
        "SecurityInfo",
        "PasscodeCompliant",
        TIER_BYOD_PERMITTED,
        _ALL_4_10_7,
        user_data_only=True,
        description="Passcode compliance with all profiles (user_data only)",
    ),
    _fc(
        "SecurityInfo",
        "PasscodeCompliantWithProfiles",
        TIER_BYOD_PERMITTED,
        _ALL_4_10_7,
        user_data_only=True,
        description="Passcode compliance with MDM profiles (user_data only)",
    ),
    _fc(
        "SecurityInfo",
        "HardwareEncryptionCaps",
        TIER_DEVICE_ENROLLED,
        _IOS_IPADOS_4,
        user_data_only=True,
        description="iOS/iPadOS Data Protection hardware encryption flags (not macOS)",
    ),
    _fc(
        "SecurityInfo",
        "FDE_Enabled",
        TIER_DEVICE_ENROLLED,
        {"macos": (10, 7, 0)},
        user_data_only=True,
        description="macOS FileVault full-disk encryption status (macOS 10.7+ only)",
    ),
    _fc(
        "SecurityInfo",
        "SystemIntegrityProtectionEnabled",
        TIER_DEVICE_ENROLLED,
        {"macos": (10, 12, 0)},
        user_data_only=True,
        description="macOS System Integrity Protection status (macOS 10.12+ only)",
    ),
    _fc(
        "SecurityInfo",
        "AuthenticatedRootVolumeEnabled",
        TIER_DEVICE_ENROLLED,
        {"macos": (11, 0, 0)},
        user_data_only=True,
        description="macOS Signed System Volume status (macOS 11.0+ only)",
    ),
    _fc(
        "SecurityInfo",
        "RemoteDesktopEnabled",
        TIER_SUPERVISED_ONLY,
        {"macos": (10, 14, 4)},
        user_data_only=True,
        description="macOS Remote Desktop state (supervised macOS 10.14.4+ only)",
    ),
)

CAPABILITY_BY_COMMAND_AND_FIELD: dict[tuple[str, str], FieldCapability] = {
    (cap.command, cap.field_name): cap for cap in FIELD_CAPABILITIES
}

SUPERVISED_ONLY_FIELDS_BY_COMMAND: dict[str, frozenset[str]] = {
    cmd: frozenset(
        cap.field_name
        for cap in FIELD_CAPABILITIES
        if cap.command == cmd and cap.enrollment_tier == TIER_SUPERVISED_ONLY
    )
    for cmd in INVENTORY_COMMANDS
}

ENVELOPE_USER_DATA_FIELDS = frozenset({"UDID", "EnrollmentID", "EnrollmentUserID"})
CATALOG_SAFE_LEAVES = frozenset(
    cap.field_name for cap in FIELD_CAPABILITIES if not cap.user_data_only
)
USER_DATA_ONLY_LEAVES = (
    frozenset(cap.field_name for cap in FIELD_CAPABILITIES if cap.user_data_only)
    | ENVELOPE_USER_DATA_FIELDS
    | {"tenant_id", "device_id", "permission_record_id", "enrollment_id"}
)

MAX_APPLICATIONS = 5000
MAX_ERROR_DESCRIPTION = 300


def classify_command(command: object) -> str:
    """Return ``inventory`` only for the three approved read-only commands."""
    if isinstance(command, str) and command in INVENTORY_COMMANDS:
        return "inventory"
    return "refused"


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


def format_version(ver: tuple[int, int, int]) -> str:
    """Render a (major, minor, patch) version tuple without trailing .0 patch."""
    major, minor, patch = ver
    if patch == 0:
        return f"{major}.{minor}"
    return f"{major}.{minor}.{patch}"


def render_capability_matrix_table() -> str:
    """Render the exact query + OS supervised capability matrix as Markdown."""
    lines = [
        "| command | field | enrollment tier | ios min | ipados min | macos min | collection |",
        "|---|---|---|---|---|---|---|",
    ]
    for cap in FIELD_CAPABILITIES:
        ios_min = (
            format_version(cap.min_os_versions["ios"])
            if "ios" in cap.min_os_versions
            else "unsupported"
        )
        ipados_min = (
            format_version(cap.min_os_versions["ipados"])
            if "ipados" in cap.min_os_versions
            else "unsupported"
        )
        macos_min = (
            format_version(cap.min_os_versions["macos"])
            if "macos" in cap.min_os_versions
            else "unsupported"
        )
        collection = "user_data" if cap.user_data_only else "catalog_safe"
        lines.append(
            f"| {cap.command} | `{cap.field_name}` | `{cap.enrollment_tier}` | "
            f"{ios_min} | {ipados_min} | {macos_min} | `{collection}` |"
        )
    return "\n".join(lines)


def render_permission_disposition_table() -> str:
    """Render the authoritative permission-record fail-closed decision table."""
    rows = [
        ("`supervised`", "`active` + proven (`ade_dep_profile` / `apple_configurator_supervision` / `mdm_device_information_attested`)", "yes (exact OS-qualified)", "`complete` (or `partial`)", "`none`"),
        ("`supervised`", "`active` + `IsSupervised: false` contradiction", "no (fail closed)", "`denied`", "`supervision_contradiction`"),
        ("`device_enrolled_unsupervised`", "`active` + `supervision_proven: false`", "no (`supervised_only` excluded)", "`complete` (non-supervised fields only)", "`requires_supervision`"),
        ("`byod_user_enrollment`", "`active` + `ManagedAppsOnly=true`", "no (`supervised_only` + hardware IDs withheld)", "`partial` / `complete`", "`byod_not_supervised`"),
        ("`supervised`", "`revoked` (or `revoked_at` set)", "no (terminal fail closed)", "`denied`", "`enrollment_revoked`"),
        ("`supervised`", "`expired` (or `queried_at >= expires_at`)", "no (fail closed)", "`denied`", "`permission_expired`"),
        ("`supervised` / any", "`unverified` (or `verified_at: null`)", "no (fail closed)", "`denied`", "`unverified_enrollment`"),
        ("`unmanaged`", "any", "no (fail closed)", "`unsupported`", "`unmanaged_device`"),
        ("`unknown` / missing proof", "`unknown` / `supervision_proven: null`", "no (fail closed)", "`unsupported`", "`unknown_supervision_fail_closed`"),
    ]
    lines = [
        "| enrollment_mode | permission_state & proof | supervised_only allowed | disposition | reason |",
        "|---|---|---|---|---|",
    ]
    for mode, state, allowed, disp, reason in rows:
        lines.append(f"| {mode} | {state} | {allowed} | {disp} | {reason} |")
    return "\n".join(lines)
