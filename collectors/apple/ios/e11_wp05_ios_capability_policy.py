"""Apple iOS capability policy: permitted signals, boundaries, and collection split.

Pinned upstream: Apple Developer Documentation (UIKit UIDevice, Foundation
ProcessInfo / Bundle, UIApplication.canOpenURL, Device Management, DeviceCheck),
checked 2026-12-06 UTC against iOS 18.0 / iPadOS 18.0.

Key invariants:
- Ordinary sandboxed iOS apps can observe documented OS/device descriptors
  (``UIDevice``, ``ProcessInfo``, ``Bundle.main``, ``uname().machine``) and
  their own app bundle metadata, plus app/vendor-scoped identifiers.
- Device-wide installed software inventory is explicitly ``unavailable`` to
  ordinary iOS apps (``app_sandbox_isolation``); ``LSApplicationQueriesSchemes``
  (capped at 50 schemes on iOS 9.0+) is never a device-wide software inventory.
- Restricted identifiers (``SerialNumber``, ``UDID``, ``IMEI``, ``MEID``,
  ``WiFiMAC``, ``BluetoothMAC``, ``EthernetMAC``) are ``unavailable`` to
  ordinary apps, ``restricted`` under BYOD User Enrollment, and only retained in
  ``user_data`` under authorized supervised MDM.
- ``UIDevice.current.name`` (``user_assigned_device_name``) on iOS 16.0+
  requires ``com.apple.developer.device-information.user-assigned-device-name``;
  without it, the capability is ``restricted`` and never fabricated.
- Passive Phase 1 only: device-control, configuration-write, and workload
  actions are always ``unsupported``.
- ``project/platform-matrix.yaml`` marks iPhone and iPad ``not-yet-verified``;
  this policy never upgrades that status.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

DOCUMENTATION_READ_AT = "2026-12-06"
PINNED_PLATFORM = {"ios": "18.0", "ipados": "18.0"}
PROJECT_PLATFORMS = frozenset({"ios", "ipados"})
PROJECT_MATRIX_DEVICES = ("iPhone", "iPad")
PLATFORM_MATRIX_STATUS = "not-yet-verified"

REFERENCE_URLS = {
    "uidevice": "https://developer.apple.com/documentation/uikit/uidevice",
    "uidevice_name": "https://developer.apple.com/documentation/uikit/uidevice/1620015-name",
    "process_info": "https://developer.apple.com/documentation/foundation/nsprocessinfo",
    "bundle": "https://developer.apple.com/documentation/foundation/nsbundle",
    "can_open_url": "https://developer.apple.com/documentation/uikit/uiapplication/1622952-canopenurl",
    "device_management": "https://developer.apple.com/documentation/devicemanagement",
    "user_enrollment": "https://support.apple.com/guide/deployment/user-enrollment-and-device-management-dep23db2037d/web",
    "device_check": "https://developer.apple.com/documentation/devicecheck",
}

UNMANAGED = "unmanaged"
BYOD_USER_ENROLLMENT = "byod_user_enrollment"
SUPERVISED = "supervised"
UNKNOWN_ENROLLMENT = "unknown"
SUPPORTED_ENROLLMENT_MODES = (UNMANAGED, BYOD_USER_ENROLLMENT, SUPERVISED)
ALL_ENROLLMENT_MODES = (*SUPPORTED_ENROLLMENT_MODES, UNKNOWN_ENROLLMENT)

CHANNEL_ORDINARY_APP = "ordinary_app"
CHANNEL_AUTHORIZED_MDM = "authorized_mdm"
CHANNELS = (CHANNEL_ORDINARY_APP, CHANNEL_AUTHORIZED_MDM)

USER_ASSIGNED_DEVICE_NAME_ENTITLEMENT = (
    "com.apple.developer.device-information.user-assigned-device-name"
)

MAX_URL_QUERY_SCHEMES = 50
MAX_APPLICATIONS = 5000
MAX_ERROR_DESCRIPTION = 300

STATUS_AVAILABLE = "available"
STATUS_RESTRICTED = "restricted"
STATUS_UNAVAILABLE = "unavailable"
STATUS_UNSUPPORTED = "unsupported"
CAPABILITY_DISPOSITIONS = (
    STATUS_AVAILABLE,
    STATUS_RESTRICTED,
    STATUS_UNAVAILABLE,
    STATUS_UNSUPPORTED,
)

CONTROL_OR_WORKLOAD_ACTIONS = frozenset(
    {
        "device_control",
        "workload_start",
        "config_write",
        "app_install",
        "profile_install",
        "profile_remove",
        "cert_install",
        "erase_device",
        "EraseDevice",
        "lock_device",
        "DeviceLock",
        "restart_device",
        "RestartDevice",
        "clear_passcode",
        "ClearPasscode",
        "InstallProfile",
        "RemoveProfile",
        "InstallApplication",
        "RemoveApplication",
        "compute_start",
        "project_attach",
        "run_benchmarks",
        "fold",
    }
)


@dataclass(frozen=True)
class CapabilitySpec:
    """Declarative specification for one iOS capability surface."""

    capability_id: str
    category: str
    min_os: tuple[int, int]
    reference_key: str
    collection_scope: str
    summary: str


CAPABILITY_SPECS: tuple[CapabilitySpec, ...] = (
    CapabilitySpec("os_name", "os_descriptor", (2, 0), "uidevice", "catalog_safe", "UIDevice.systemName"),
    CapabilitySpec("os_version", "os_descriptor", (2, 0), "uidevice", "catalog_safe", "UIDevice.systemVersion"),
    CapabilitySpec("os_version_string", "os_descriptor", (2, 0), "process_info", "catalog_safe", "ProcessInfo.operatingSystemVersionString"),
    CapabilitySpec("device_model", "device_descriptor", (2, 0), "uidevice", "catalog_safe", "UIDevice.model (product family)"),
    CapabilitySpec("localized_model", "device_descriptor", (2, 0), "uidevice", "catalog_safe", "UIDevice.localizedModel"),
    CapabilitySpec("user_interface_idiom", "device_descriptor", (3, 2), "uidevice", "catalog_safe", "UIDevice.userInterfaceIdiom"),
    CapabilitySpec("hardware_machine_identifier", "device_descriptor", (2, 0), "process_info", "catalog_safe", "utsname.machine product identifier"),
    CapabilitySpec("processor_count", "device_descriptor", (2, 0), "process_info", "catalog_safe", "ProcessInfo.processorCount"),
    CapabilitySpec("active_processor_count", "device_descriptor", (2, 0), "process_info", "user_data_only", "ProcessInfo.activeProcessorCount"),
    CapabilitySpec("physical_memory_bytes", "device_descriptor", (2, 0), "process_info", "catalog_safe", "ProcessInfo.physicalMemory"),
    CapabilitySpec("isiOSAppOnMac", "runtime_descriptor", (14, 0), "process_info", "user_data_only", "ProcessInfo.isiOSAppOnMac"),
    CapabilitySpec("low_power_mode", "runtime_descriptor", (9, 0), "process_info", "user_data_only", "ProcessInfo.isLowPowerModeEnabled"),
    CapabilitySpec("thermal_state", "runtime_descriptor", (11, 0), "process_info", "user_data_only", "ProcessInfo.thermalState"),
    CapabilitySpec("battery_state", "runtime_descriptor", (3, 0), "uidevice", "user_data_only", "UIDevice.batteryState"),
    CapabilitySpec("battery_level", "runtime_descriptor", (3, 0), "uidevice", "user_data_only", "UIDevice.batteryLevel"),
    CapabilitySpec("self_app_bundle", "software_self", (2, 0), "bundle", "catalog_safe", "Bundle.main self-app metadata only"),
    CapabilitySpec("url_scheme_probe", "software_probe", (9, 0), "can_open_url", "user_data_only", "UIApplication.canOpenURL (max 50 declared schemes; never device-wide inventory)"),
    CapabilitySpec("identifier_for_vendor", "app_scoped_id", (6, 0), "uidevice", "user_data_only", "UIDevice.identifierForVendor (vendor/app-scoped UUID)"),
    CapabilitySpec("enrollment_uuid", "app_scoped_id", (2, 0), "uidevice", "user_data_only", "Collector-generated enrollment UUID"),
    CapabilitySpec("user_assigned_device_name", "entitlement_gated", (2, 0), "uidevice_name", "user_data_only", "UIDevice.name (entitlement required on iOS 16+)"),
    CapabilitySpec("device_wide_software_inventory", "software_device_wide", (5, 0), "device_management", "catalog_safe", "Unavailable to ordinary apps; MDM InstalledApplicationList only"),
    CapabilitySpec("serial_number", "restricted_hardware_id", (4, 0), "device_management", "user_data_only", "Unit SerialNumber (supervised MDM only)"),
    CapabilitySpec("udid", "restricted_hardware_id", (4, 0), "device_management", "user_data_only", "Unit UDID (supervised MDM only)"),
    CapabilitySpec("imei", "restricted_hardware_id", (4, 0), "device_management", "user_data_only", "Unit IMEI (supervised MDM only)"),
    CapabilitySpec("meid", "restricted_hardware_id", (4, 0), "device_management", "user_data_only", "Unit MEID (supervised MDM only)"),
    CapabilitySpec("wifi_mac", "restricted_hardware_id", (4, 0), "device_management", "user_data_only", "Unit WiFiMAC (supervised MDM only)"),
    CapabilitySpec("bluetooth_mac", "restricted_hardware_id", (4, 0), "device_management", "user_data_only", "Unit BluetoothMAC (supervised MDM only)"),
    CapabilitySpec("ethernet_mac", "restricted_hardware_id", (4, 0), "device_management", "user_data_only", "Unit EthernetMAC (supervised MDM only)"),
    CapabilitySpec("enrollment_id", "mdm_enrollment_id", (13, 0), "user_enrollment", "user_data_only", "MDM EnrollmentID / EnrollmentUserID"),
    CapabilitySpec("device_check_attestation", "attestation", (11, 0), "device_check", "user_data_only", "DeviceCheck / AppAttest integrity signal (not inventory)"),
)

CAPABILITY_SPEC_MAP: dict[str, CapabilitySpec] = {
    spec.capability_id: spec for spec in CAPABILITY_SPECS
}
CAPABILITY_IDS = frozenset(CAPABILITY_SPEC_MAP)
RESTRICTED_HARDWARE_IDS = frozenset(
    spec.capability_id
    for spec in CAPABILITY_SPECS
    if spec.category == "restricted_hardware_id"
)

ORDINARY_APP_DESCRIPTORS = frozenset(
    {
        "os_name",
        "os_version",
        "os_version_string",
        "build_version",
        "device_model",
        "localized_model",
        "user_interface_idiom",
        "hardware_machine_identifier",
        "processor_count",
        "active_processor_count",
        "physical_memory_bytes",
        "isiOSAppOnMac",
        "low_power_mode",
        "thermal_state",
        "battery_state",
        "battery_level",
        "identifier_for_vendor",
        "enrollment_uuid",
        "user_assigned_device_name",
    }
)
SELF_APP_RETAINED = frozenset(
    {"bundle_identifier", "app_name", "app_version", "short_version"}
)
MDM_DEVICE_INFO_RETAINED = frozenset(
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
        "DeviceCapacity",
        "AvailableDeviceCapacity",
        "IsSupervised",
        "IsMultiUser",
        "IsActivationLockEnabled",
        "IsActivationLockSupported",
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
MDM_HARDWARE_USER_DATA = frozenset(
    {"SerialNumber", "UDID", "IMEI", "MEID", "WiFiMAC", "BluetoothMAC", "EthernetMAC"}
)
MDM_INSTALLED_APP_RETAINED = frozenset(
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
MDM_ENVELOPE_RETAINED = frozenset({"UDID", "EnrollmentID", "EnrollmentUserID"})

USER_DATA_ONLY_LEAVES = frozenset(
    set(RESTRICTED_HARDWARE_IDS)
    | set(MDM_HARDWARE_USER_DATA)
    | set(MDM_ENVELOPE_RETAINED)
    | {
        "tenant_id",
        "device_id",
        "source_id",
        "identifier_for_vendor",
        "enrollment_uuid",
        "enrollment_id",
        "user_assigned_device_name",
        "DeviceName",
        "active_processor_count",
        "isiOSAppOnMac",
        "low_power_mode",
        "thermal_state",
        "battery_state",
        "battery_level",
        "AvailableDeviceCapacity",
        "DeviceCapacity",
        "IsSupervised",
        "IsMultiUser",
        "IsActivationLockEnabled",
        "IsActivationLockSupported",
        "HasBattery",
        "BundleSize",
        "DynamicSize",
        "IsValidated",
        "IsAppClip",
        "device_check_token_present",
        "app_attest_present",
        "declared_url_schemes",
    }
)

CATALOG_SAFE_LEAVES = frozenset(
    {
        "os_name",
        "os_version",
        "os_version_string",
        "build_version",
        "device_model",
        "localized_model",
        "user_interface_idiom",
        "hardware_machine_identifier",
        "processor_count",
        "physical_memory_bytes",
        "bundle_identifier",
        "app_name",
        "app_version",
        "short_version",
        "ModelName",
        "Model",
        "ModelNumber",
        "ProductName",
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

RETENTION_POLICY = (
    ("ordinary_app descriptors", ORDINARY_APP_DESCRIPTORS, ORDINARY_APP_DESCRIPTORS & USER_DATA_ONLY_LEAVES),
    ("ordinary_app self_app_bundle", SELF_APP_RETAINED, frozenset()),
    ("authorized_mdm DeviceInformation", MDM_DEVICE_INFO_RETAINED, MDM_HARDWARE_USER_DATA | {"DeviceName", "AvailableDeviceCapacity", "DeviceCapacity", "IsSupervised", "IsMultiUser", "IsActivationLockEnabled", "IsActivationLockSupported", "HasBattery"}),
    ("authorized_mdm InstalledApplicationList", MDM_INSTALLED_APP_RETAINED, {"BundleSize", "DynamicSize", "IsValidated", "IsAppClip"}),
    ("authorized_mdm envelope", MDM_ENVELOPE_RETAINED, MDM_ENVELOPE_RETAINED),
)


def parse_os_version(os_version: str) -> tuple[int, int]:
    """Parse an iOS/iPadOS version string like ``18.1`` or ``18.1.2`` into ``(major, minor)``."""
    if not isinstance(os_version, str) or not os_version.strip():
        raise ValueError(f"invalid os_version: {os_version!r}")
    parts = os_version.strip().split(".")
    if len(parts) > 3 or not all(part.isdigit() for part in parts):
        raise ValueError(f"invalid os_version: {os_version!r}")
    major = int(parts[0])
    minor = int(parts[1]) if len(parts) > 1 else 0
    if major < 1:
        raise ValueError(f"invalid os_version: {os_version!r}")
    return major, minor


def classify_action(action: object) -> str:
    """Return ``passive_read`` for permitted passive reads, ``refused`` otherwise."""
    if action in (None, "passive_read", "DeviceInformation", "InstalledApplicationList"):
        return "passive_read"
    return "refused"


def catalog_admission(field_path: str) -> str:
    """Classify a field path as ``catalog_safe`` or ``user_data_only``.

    Defaults fail-closed to ``user_data_only`` for any unlisted field.
    """
    if not isinstance(field_path, str) or not field_path:
        raise ValueError("field_path must be a non-empty string")
    leaf = field_path.rsplit(".", 1)[-1]
    if leaf in USER_DATA_ONLY_LEAVES:
        return "user_data_only"
    if leaf in CATALOG_SAFE_LEAVES:
        return "catalog_safe"
    return "user_data_only"


def _evidence(
    reason_code: str,
    os_version: str,
    detail: str,
    references: tuple[str, ...] = (),
) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "reason_code": reason_code,
        "os_version": os_version,
        "detail": detail,
    }
    if references:
        entry["references"] = list(references)
    return entry


def _result(
    capability_id: str,
    status: str,
    reason_code: str,
    os_version: str,
    detail: str,
    references: tuple[str, ...] = (),
) -> dict[str, Any]:
    return {
        "capability_id": capability_id,
        "status": status,
        "inferred": False,
        "evidence": _evidence(reason_code, os_version, detail, references),
    }


def resolve_capability(
    capability_id: str,
    *,
    os_version: str = "18.0",
    enrollment_mode: str = UNMANAGED,
    channel: str = CHANNEL_ORDINARY_APP,
    entitlements: set[str] | tuple[str, ...] | list[str] = (),
) -> dict[str, Any]:
    """Resolve one iOS capability to available / restricted / unavailable / unsupported."""
    parsed_ver = parse_os_version(os_version)
    if enrollment_mode not in ALL_ENROLLMENT_MODES:
        raise ValueError(f"invalid enrollment_mode: {enrollment_mode!r}")
    if channel not in CHANNELS:
        raise ValueError(f"invalid channel: {channel!r}")
    held_entitlements = set(entitlements)

    if capability_id in CONTROL_OR_WORKLOAD_ACTIONS:
        return _result(
            capability_id,
            STATUS_UNSUPPORTED,
            "passive_phase1_violation",
            os_version,
            "device-control, config-write, and workload capabilities are refused in passive Phase 1",
        )

    spec = CAPABILITY_SPEC_MAP.get(capability_id)
    if spec is None:
        return _result(
            capability_id,
            STATUS_UNSUPPORTED,
            "unknown_capability",
            os_version,
            "out-of-scope capability; presence is never inferred",
        )

    if enrollment_mode == UNKNOWN_ENROLLMENT:
        return _result(
            capability_id,
            STATUS_UNSUPPORTED,
            "unsupported_enrollment_mode",
            os_version,
            "unknown enrollment mode fails closed without inference",
        )

    ref = (REFERENCE_URLS[spec.reference_key],)
    if parsed_ver < spec.min_os:
        min_text = f"{spec.min_os[0]}.{spec.min_os[1]}"
        return _result(
            capability_id,
            STATUS_UNSUPPORTED,
            "os_version_not_available",
            os_version,
            f"{capability_id} requires iOS/iPadOS {min_text}+",
            ref,
        )

    if capability_id == "device_wide_software_inventory":
        if channel == CHANNEL_ORDINARY_APP or enrollment_mode == UNMANAGED:
            return _result(
                capability_id,
                STATUS_UNAVAILABLE,
                "app_sandbox_isolation",
                os_version,
                "device-wide installed software is unavailable to ordinary sandboxed iOS apps",
                ref,
            )
        if enrollment_mode == BYOD_USER_ENROLLMENT:
            return _result(
                capability_id,
                STATUS_RESTRICTED,
                "byod_managed_apps_only",
                os_version,
                "BYOD User Enrollment restricts InstalledApplicationList to ManagedAppsOnly=true; personal apps are withheld",
                (REFERENCE_URLS["device_management"], REFERENCE_URLS["user_enrollment"]),
            )
        return _result(
            capability_id,
            STATUS_AVAILABLE,
            "authorized_mdm_supervised",
            os_version,
            "available only through authorized supervised MDM InstalledApplicationList",
            ref,
        )

    if capability_id in RESTRICTED_HARDWARE_IDS:
        if channel == CHANNEL_ORDINARY_APP or enrollment_mode == UNMANAGED:
            return _result(
                capability_id,
                STATUS_UNAVAILABLE,
                "app_sandbox_isolation",
                os_version,
                "raw hardware unit identifiers are unavailable to ordinary iOS apps",
                ref,
            )
        if enrollment_mode == BYOD_USER_ENROLLMENT:
            return _result(
                capability_id,
                STATUS_RESTRICTED,
                "hardware_identifiers_withheld",
                os_version,
                "Apple withholds unit hardware identifiers under BYOD User Enrollment",
                (REFERENCE_URLS["device_management"], REFERENCE_URLS["user_enrollment"]),
            )
        return _result(
            capability_id,
            STATUS_AVAILABLE,
            "authorized_mdm_supervised",
            os_version,
            "available under authorized supervised MDM DeviceInformation (user_data only)",
            ref,
        )

    if capability_id == "enrollment_id":
        if channel == CHANNEL_ORDINARY_APP or enrollment_mode == UNMANAGED:
            return _result(
                capability_id,
                STATUS_UNAVAILABLE,
                "requires_mdm_channel",
                os_version,
                "EnrollmentID is only emitted on authorized MDM management channels",
                ref,
            )
        return _result(
            capability_id,
            STATUS_AVAILABLE,
            "authorized_mdm_enrollment",
            os_version,
            "MDM EnrollmentID retained in user_data only",
            ref,
        )

    if capability_id == "user_assigned_device_name":
        if parsed_ver < (16, 0):
            return _result(
                capability_id,
                STATUS_AVAILABLE,
                "pre_ios16_device_name",
                os_version,
                "UIDevice.name returned user-assigned device name prior to iOS 16.0",
                ref,
            )
        if USER_ASSIGNED_DEVICE_NAME_ENTITLEMENT in held_entitlements:
            return _result(
                capability_id,
                STATUS_AVAILABLE,
                "entitlement_granted",
                os_version,
                "user-assigned device name entitlement granted (user_data only)",
                ref,
            )
        return _result(
            capability_id,
            STATUS_RESTRICTED,
            "entitlement_required",
            os_version,
            "iOS 16+ UIDevice.name returns generic model without user-assigned-device-name entitlement",
            ref,
        )

    if capability_id == "url_scheme_probe":
        return _result(
            capability_id,
            STATUS_AVAILABLE,
            "declared_queries_schemes_only",
            os_version,
            f"canOpenURL is limited to <= {MAX_URL_QUERY_SCHEMES} Info.plist schemes; never device-wide inventory",
            ref,
        )

    if capability_id == "device_check_attestation":
        return _result(
            capability_id,
            STATUS_AVAILABLE,
            "attestation_is_not_inventory",
            os_version,
            "DeviceCheck / AppAttest indicates integrity signal only, never hardware or software inventory",
            ref,
        )

    if capability_id in {"identifier_for_vendor", "enrollment_uuid"}:
        return _result(
            capability_id,
            STATUS_AVAILABLE,
            "app_scoped_identity",
            os_version,
            f"{spec.summary}; confined to user_data",
            ref,
        )

    return _result(
        capability_id,
        STATUS_AVAILABLE,
        "public_ios_descriptor",
        os_version,
        spec.summary,
        ref,
    )


def resolve_all(
    *,
    os_version: str = "18.0",
    enrollment_mode: str = UNMANAGED,
    channel: str = CHANNEL_ORDINARY_APP,
    entitlements: set[str] | tuple[str, ...] | list[str] = (),
) -> dict[str, dict[str, Any]]:
    """Resolve every registered iOS capability for the given context."""
    return {
        spec.capability_id: resolve_capability(
            spec.capability_id,
            os_version=os_version,
            enrollment_mode=enrollment_mode,
            channel=channel,
            entitlements=entitlements,
        )
        for spec in CAPABILITY_SPECS
    }


def render_capability_table() -> str:
    """Render the iOS capability disposition matrix as Markdown."""
    lines = [
        "| capability | ordinary_app (unmanaged) | authorized_mdm (byod) | authorized_mdm (supervised) | collection |",
        "|---|---|---|---|---|",
    ]
    for spec in CAPABILITY_SPECS:
        cid = spec.capability_id
        ord_res = resolve_capability(cid, os_version="18.0", enrollment_mode=UNMANAGED, channel=CHANNEL_ORDINARY_APP)["status"]
        byod_res = resolve_capability(cid, os_version="18.0", enrollment_mode=BYOD_USER_ENROLLMENT, channel=CHANNEL_AUTHORIZED_MDM)["status"]
        sup_res = resolve_capability(cid, os_version="18.0", enrollment_mode=SUPERVISED, channel=CHANNEL_AUTHORIZED_MDM)["status"]
        lines.append(f"| `{cid}` | {ord_res} | {byod_res} | {sup_res} | `{spec.collection_scope}` |")
    return "\n".join(lines)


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
