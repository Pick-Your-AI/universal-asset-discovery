"""Policy and expected matrix definitions for the offline platform contract test harness.

Implements UAD-E11-WP22-T01 (#845):
- Defines the expected platform fixture matrix across managed and unmanaged
  enrollment modes, architectures, and OS baselines.
- Enforces honest per-target native check skips with explicit reason codes.
- Prohibits inferring device-runtime proof or promoting
  ``project/platform-matrix.yaml`` statuses from synthetic/mock results.
- Enforces PostgreSQL three-collection isolation (``user_data``,
  ``hardware_catalog``, ``software_catalog``), passive Phase 1 discovery,
  synthetic-only fixtures, and zero secret retention.

Python 3.12+ standard library only; 100% offline.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import re
from typing import Any

CONTRACT_ID = "uad.e11.testing.platform"
CONTRACT_VERSION = "1.0.0"
HARNESS_VERSION = "platform-contract-harness-1.0.0"
SCHEMA_VERSION = "1.0.0"
DEFAULT_SOURCE_ID = "e1122000-0000-4000-8000-000000000022"

UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
UTC_TIMESTAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")

#: Pinned primary architecture & platform documentation references (checked 2026-12-07 UTC).
PINNED_REFERENCES: dict[str, str] = {
    "three_collections": "docs/architecture/three-collections.md",
    "platform_support_policy": "docs/architecture/platform-support.md",
    "platform_matrix": "project/platform-matrix.yaml",
    "observation_schema_v1": "schemas/observations/v1.json",
    "android_package_visibility": "https://developer.android.com/training/package-visibility",
    "apple_device_management": "https://developer.apple.com/documentation/devicemanagement",
    "chrome_management_reports": "https://developers.google.com/chrome/management/reference/rest/v1/customers.reports",
    "rpi_revision_codes": "https://www.raspberrypi.com/documentation/computers/raspberry-pi.html#raspberry-pi-revision-codes",
    "rfc3418_snmp_mib": "https://www.rfc-editor.org/rfc/rfc3418",
}

DISPOSITION_STATUSES: tuple[str, ...] = (
    "available",
    "restricted",
    "unavailable",
    "unknown",
    "unsupported",
)

MANAGEMENT_CATEGORIES: tuple[str, ...] = ("managed", "unmanaged")

COLLECTIONS: tuple[str, ...] = (
    "user_data",
    "hardware_catalog",
    "software_catalog",
)

UNVERIFIED_MATRIX_STATUS = "not-yet-verified"
DISALLOWED_SYNTHETIC_MATRIX_STATUSES: tuple[str, ...] = (
    "fully-supported",
    "partially-supported",
    "os-permission-limited",
    "requires-mdm",
    "requires-enterprise-enrollment",
    "requires-additional-collector",
    "verified",
)

NATIVE_SKIP_REASONS: dict[str, str] = {
    "offline_harness_no_device_runtime": (
        "Offline CI harness executes synthetic fixtures only; live device runtime is unavailable."
    ),
    "requires_isolated_hardware_lab": (
        "Native hardware check requires an approved isolated physical device lab."
    ),
    "requires_authorized_mdm_lab": (
        "Native MDM enrollment replay requires an isolated owner-authorized MDM lab tenant."
    ),
    "requires_enterprise_enrollment_lab": (
        "Enterprise policy/report verification requires an isolated managed enterprise test domain."
    ),
    "host_platform_mismatch": (
        "Target OS/architecture does not match the offline CI host environment."
    ),
    "missing_native_tooling": (
        "Required native platform inspection tooling is unavailable in the offline CI sandbox."
    ),
    "os_permission_unavailable_offline": (
        "OS-level privileged permission/entitlement check cannot be exercised offline."
    ),
}

TARGET_OUTCOME_STATUSES: tuple[str, ...] = (
    "passed",
    "failed",
    "skipped_native",
    "unknown_only",
)

PASSIVE_VIOLATION_KEYS: frozenset[str] = frozenset({
    "compute_opt_in",
    "start_compute",
    "attach_project",
    "workload",
    "workload_start",
    "benchmark",
    "device_control",
    "wipe",
    "wipe_device",
    "reboot",
    "lock_device",
    "set_policy",
    "update_policy",
    "install_app",
    "cert_install",
    "config_write",
    "active_scan",
    "network_probe",
    "scan_ranges",
    "live_device_probe",
})

SECRET_KEYS: frozenset[str] = frozenset({
    "password",
    "passwd",
    "pwd",
    "secret",
    "client_secret",
    "api_key",
    "apikey",
    "access_token",
    "auth_token",
    "refresh_token",
    "bearer_token",
    "private_key",
    "credentials",
    "passphrase",
    "community_string",
})

SECRET_VALUE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)

UNIT_ONLY_FIELDS: frozenset[str] = frozenset({
    "device_id",
    "tenant_id",
    "user_id",
    "observation_id",
    "enrollment_uuid",
    "enrollment_id",
    "android_id",
    "identifier_for_vendor",
    "serial",
    "serial_number",
    "board_serial",
    "cpu_serial",
    "udid",
    "imei",
    "meid",
    "mac",
    "mac_address",
    "wifi_mac",
    "bluetooth_mac",
    "ethernet_mac",
    "if_phys_address",
    "machine_id",
    "hostname",
    "host_name",
    "sys_name",
    "user_assigned_device_name",
    "device_name",
    "raw_value",
    "raw_payload",
    "receipt_id",
})

CATALOG_SAFE_SHARED_FIELDS: frozenset[str] = frozenset({
    "platform",
    "architecture",
    "management_category",
})

CATALOG_SAFE_HARDWARE_FIELDS: frozenset[str] = frozenset({
    "device_model",
    "model",
    "manufacturer",
    "soc",
    "pcb_revision",
    "cpu_family",
    "memory_mb",
    "hardware_machine_identifier",
})

CATALOG_SAFE_SOFTWARE_FIELDS: frozenset[str] = frozenset({
    "os_name",
    "os_version",
    "userspace_architecture",
    "enrollment_mode",
    "package_manager",
    "collector_surface",
    "api_level",
})


class PlatformContractError(ValueError):
    """Fail-closed contract violation for the offline platform test harness."""

    def __init__(
        self,
        code: str,
        message: str,
        details: Mapping[str, Any] | None = None,
    ) -> None:
        self.code = code
        self.message = message
        self.details = dict(details or {})
        super().__init__(f"[{code}] {message}")


@dataclass(frozen=True)
class PlatformMatrixSpec:
    """Expected fixture matrix specification for a single platform target."""

    target_id: str
    platform: str
    architecture: str
    os_version: str
    management_category: str
    enrollment_mode: str
    native_skip_reason: str
    expected_unknown_fields: tuple[str, ...]
    dual_mode_required: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_id": self.target_id,
            "platform": self.platform,
            "architecture": self.architecture,
            "os_version": self.os_version,
            "management_category": self.management_category,
            "enrollment_mode": self.enrollment_mode,
            "native_skip_reason": self.native_skip_reason,
            "expected_unknown_fields": list(self.expected_unknown_fields),
            "dual_mode_required": self.dual_mode_required,
        }


EXPECTED_FIXTURE_MATRIX: tuple[PlatformMatrixSpec, ...] = (
    PlatformMatrixSpec(
        target_id="android-unmanaged-api35",
        platform="Android",
        architecture="arm64-v8a",
        os_version="Android 15 (API 35)",
        management_category="unmanaged",
        enrollment_mode="none",
        native_skip_reason="offline_harness_no_device_runtime",
        expected_unknown_fields=(
            "cross_profile_packages",
            "build_serial",
            "imei",
        ),
        dual_mode_required=True,
    ),
    PlatformMatrixSpec(
        target_id="android-managed-device-owner-api35",
        platform="Android",
        architecture="arm64-v8a",
        os_version="Android 15 (API 35)",
        management_category="managed",
        enrollment_mode="device_owner",
        native_skip_reason="requires_enterprise_enrollment_lab",
        expected_unknown_fields=(
            "personal_profile_apps",
            "mac_address",
        ),
        dual_mode_required=True,
    ),
    PlatformMatrixSpec(
        target_id="iphone-unmanaged-ios18",
        platform="iPhone",
        architecture="arm64",
        os_version="iOS 18.0",
        management_category="unmanaged",
        enrollment_mode="none",
        native_skip_reason="offline_harness_no_device_runtime",
        expected_unknown_fields=(
            "device_wide_software_inventory",
            "serial_number",
            "udid",
        ),
        dual_mode_required=True,
    ),
    PlatformMatrixSpec(
        target_id="iphone-managed-supervised-ios18",
        platform="iPhone",
        architecture="arm64",
        os_version="iOS 18.0",
        management_category="managed",
        enrollment_mode="supervised_mdm",
        native_skip_reason="requires_authorized_mdm_lab",
        expected_unknown_fields=(
            "unpermitted_user_assigned_device_name",
        ),
        dual_mode_required=True,
    ),
    PlatformMatrixSpec(
        target_id="ipad-unmanaged-ipados18",
        platform="iPad",
        architecture="arm64",
        os_version="iPadOS 18.0",
        management_category="unmanaged",
        enrollment_mode="none",
        native_skip_reason="offline_harness_no_device_runtime",
        expected_unknown_fields=(
            "device_wide_software_inventory",
            "serial_number",
            "udid",
        ),
        dual_mode_required=True,
    ),
    PlatformMatrixSpec(
        target_id="ipad-managed-byod-ipados18",
        platform="iPad",
        architecture="arm64",
        os_version="iPadOS 18.0",
        management_category="managed",
        enrollment_mode="byod_user_enrollment",
        native_skip_reason="requires_authorized_mdm_lab",
        expected_unknown_fields=(
            "personal_applications",
            "serial_number",
            "udid",
        ),
        dual_mode_required=True,
    ),
    PlatformMatrixSpec(
        target_id="chromeos-unmanaged",
        platform="ChromeOS",
        architecture="x86_64",
        os_version="ChromeOS 130",
        management_category="unmanaged",
        enrollment_mode="none",
        native_skip_reason="offline_harness_no_device_runtime",
        expected_unknown_fields=(
            "managed_browser_inventory",
            "device_fleet_telemetry",
        ),
        dual_mode_required=True,
    ),
    PlatformMatrixSpec(
        target_id="chromeos-managed-enterprise",
        platform="ChromeOS",
        architecture="x86_64",
        os_version="ChromeOS 130",
        management_category="managed",
        enrollment_mode="chrome_enterprise",
        native_skip_reason="requires_enterprise_enrollment_lab",
        expected_unknown_fields=(
            "personal_consumer_extensions",
        ),
        dual_mode_required=True,
    ),
    PlatformMatrixSpec(
        target_id="fireos-unmanaged-passive",
        platform="Amazon Fire OS",
        architecture="arm64-v8a",
        os_version="Fire OS 8",
        management_category="unmanaged",
        enrollment_mode="none",
        native_skip_reason="requires_isolated_hardware_lab",
        expected_unknown_fields=(
            "fire_launcher_private_packages",
            "build_serial",
        ),
        dual_mode_required=False,
    ),
    PlatformMatrixSpec(
        target_id="rpi-unmanaged-bookworm",
        platform="Raspberry Pi",
        architecture="aarch64/armhf",
        os_version="Debian 12 (bookworm)",
        management_category="unmanaged",
        enrollment_mode="none",
        native_skip_reason="requires_isolated_hardware_lab",
        expected_unknown_fields=(
            "unlisted_board_revision_details",
            "device_tree_missing_fields",
        ),
        dual_mode_required=False,
    ),
    PlatformMatrixSpec(
        target_id="windows-x86_64-managed",
        platform="Windows x86-64",
        architecture="x86_64",
        os_version="Windows 11 24H2",
        management_category="managed",
        enrollment_mode="mdm_enrolled",
        native_skip_reason="host_platform_mismatch",
        expected_unknown_fields=(
            "bitlocker_recovery_key",
        ),
        dual_mode_required=True,
    ),
    PlatformMatrixSpec(
        target_id="windows-x86_64-unmanaged",
        platform="Windows x86-64",
        architecture="x86_64",
        os_version="Windows 11 24H2",
        management_category="unmanaged",
        enrollment_mode="none",
        native_skip_reason="host_platform_mismatch",
        expected_unknown_fields=(
            "admin_registry_hives",
            "restricted_wmi_serial",
        ),
        dual_mode_required=True,
    ),
    PlatformMatrixSpec(
        target_id="windows-arm64-unmanaged",
        platform="Windows ARM64",
        architecture="arm64",
        os_version="Windows 11 24H2 ARM64",
        management_category="unmanaged",
        enrollment_mode="none",
        native_skip_reason="host_platform_mismatch",
        expected_unknown_fields=(
            "emulated_x64_driver_signatures",
            "restricted_wmi_serial",
        ),
        dual_mode_required=False,
    ),
    PlatformMatrixSpec(
        target_id="linux-x86_64-unmanaged",
        platform="Linux x86-64",
        architecture="x86_64",
        os_version="Ubuntu 24.04",
        management_category="unmanaged",
        enrollment_mode="none",
        native_skip_reason="os_permission_unavailable_offline",
        expected_unknown_fields=(
            "dmi_product_serial",
            "root_only_nvme_smart",
        ),
        dual_mode_required=True,
    ),
    PlatformMatrixSpec(
        target_id="linux-x86_64-managed",
        platform="Linux x86-64",
        architecture="x86_64",
        os_version="Ubuntu 24.04",
        management_category="managed",
        enrollment_mode="fleet_osquery",
        native_skip_reason="missing_native_tooling",
        expected_unknown_fields=(
            "container_host_kernel_secrets",
        ),
        dual_mode_required=True,
    ),
    PlatformMatrixSpec(
        target_id="linux-arm64-unmanaged",
        platform="Linux ARM64",
        architecture="arm64",
        os_version="Debian 12",
        management_category="unmanaged",
        enrollment_mode="none",
        native_skip_reason="host_platform_mismatch",
        expected_unknown_fields=(
            "dmi_product_serial",
        ),
        dual_mode_required=False,
    ),
    PlatformMatrixSpec(
        target_id="macos-apple-silicon-managed",
        platform="macOS Apple Silicon",
        architecture="arm64",
        os_version="macOS 15",
        management_category="managed",
        enrollment_mode="mdm_enrolled",
        native_skip_reason="requires_authorized_mdm_lab",
        expected_unknown_fields=(
            "filevault_personal_recovery_key",
        ),
        dual_mode_required=True,
    ),
    PlatformMatrixSpec(
        target_id="macos-apple-silicon-unmanaged",
        platform="macOS Apple Silicon",
        architecture="arm64",
        os_version="macOS 15",
        management_category="unmanaged",
        enrollment_mode="none",
        native_skip_reason="os_permission_unavailable_offline",
        expected_unknown_fields=(
            "mdm_restricted_profiles",
            "hardware_serial_number",
        ),
        dual_mode_required=True,
    ),
    PlatformMatrixSpec(
        target_id="macos-intel-unmanaged",
        platform="macOS Intel",
        architecture="x86_64",
        os_version="macOS 15",
        management_category="unmanaged",
        enrollment_mode="none",
        native_skip_reason="host_platform_mismatch",
        expected_unknown_fields=(
            "mdm_restricted_profiles",
            "hardware_serial_number",
        ),
        dual_mode_required=False,
    ),
    PlatformMatrixSpec(
        target_id="network-devices-snmpv3-export",
        platform="Network devices",
        architecture="vendor_appliance",
        os_version="SNMPv3 authPriv Export",
        management_category="managed",
        enrollment_mode="owner_authorized_export",
        native_skip_reason="offline_harness_no_device_runtime",
        expected_unknown_fields=(
            "non_allowlisted_vendor_oids",
        ),
        dual_mode_required=False,
    ),
)

EXPECTED_MATRIX_BY_ID: dict[str, PlatformMatrixSpec] = {
    spec.target_id: spec for spec in EXPECTED_FIXTURE_MATRIX
}


def catalog_admission(field_path: str, *, collection: str | None = None) -> str:
    """Return catalog admission classification for a field path (fail closed)."""
    leaf = field_path.rsplit(".", 1)[-1].strip().lower()
    if leaf in UNIT_ONLY_FIELDS:
        return "user_data_only"
    if leaf in CATALOG_SAFE_SHARED_FIELDS:
        if collection in ("hardware_catalog", "software_catalog"):
            return collection
        return "catalog_safe"
    if leaf in CATALOG_SAFE_HARDWARE_FIELDS:
        return "hardware_catalog"
    if leaf in CATALOG_SAFE_SOFTWARE_FIELDS:
        return "software_catalog"
    return "user_data_only"


def assert_passive_and_secret_free(value: Any, *, path: str = "root") -> None:
    """Recursively reject passive discovery violations and secret-bearing fields.

    Never echoes secret values in exception messages or details.
    """
    if isinstance(value, Mapping):
        for raw_key, child in value.items():
            key = str(raw_key)
            key_lower = key.strip().lower()
            child_path = f"{path}.{key}"
            if key_lower in PASSIVE_VIOLATION_KEYS:
                if child not in (None, False, 0, "", (), []):
                    raise PlatformContractError(
                        "passive_discovery_violation",
                        f"Passive Phase 1 violation at {child_path}: control/compute key is disallowed",
                        {"path": child_path, "key": key_lower},
                    )
            if key_lower in SECRET_KEYS:
                if child not in (None, "", (), []):
                    raise PlatformContractError(
                        "secret_present",
                        f"Secret/credential-bearing field rejected at {child_path}; value omitted",
                        {"path": child_path, "key": key_lower},
                    )
            assert_passive_and_secret_free(child, path=child_path)
    elif isinstance(value, (list, tuple)):
        for idx, item in enumerate(value):
            assert_passive_and_secret_free(item, path=f"{path}[{idx}]")
    elif isinstance(value, str):
        for pattern in SECRET_VALUE_PATTERNS:
            if pattern.search(value):
                raise PlatformContractError(
                    "secret_present",
                    f"Credential-like material detected at {path}; value omitted",
                    {"path": path},
                )


def assert_no_device_runtime_inference(target_case: Mapping[str, Any]) -> None:
    """Fail closed if a synthetic/mock fixture attempts to claim device-runtime proof."""
    source_kind = str(target_case.get("source_kind", "synthetic_fixture")).strip().lower()
    native_check = target_case.get("native_check")
    if not isinstance(native_check, Mapping):
        raise PlatformContractError(
            "missing_native_skip_record",
            f"Target '{target_case.get('target_id', '<unknown>')}' must define a native_check block",
            {"target_id": target_case.get("target_id")},
        )

    device_runtime_proven = native_check.get("device_runtime_proven")
    if device_runtime_proven is True:
        raise PlatformContractError(
            "mock_cannot_prove_device_runtime",
            "Device-runtime proof can never be inferred from mock or synthetic fixture results",
            {"target_id": target_case.get("target_id"), "source_kind": source_kind},
        )
    if device_runtime_proven is not False:
        raise PlatformContractError(
            "invalid_native_check_field",
            "native_check.device_runtime_proven must explicitly be boolean false",
            {"target_id": target_case.get("target_id")},
        )

    native_status = native_check.get("status")
    if native_status == "passed" and source_kind in ("synthetic_fixture", "mock", "offline"):
        raise PlatformContractError(
            "unverified_native_pass_claimed",
            "Offline/synthetic fixtures cannot mark native_check.status as 'passed'",
            {"target_id": target_case.get("target_id"), "source_kind": source_kind},
        )
    if native_status != "skipped_native":
        raise PlatformContractError(
            "invalid_native_skip_status",
            f"Offline native_check.status must be 'skipped_native', got {native_status!r}",
            {"target_id": target_case.get("target_id"), "status": native_status},
        )

    skip_reason = native_check.get("skip_reason")
    if not isinstance(skip_reason, str) or skip_reason not in NATIVE_SKIP_REASONS:
        raise PlatformContractError(
            "invalid_native_skip_reason",
            f"Unknown or missing native skip_reason {skip_reason!r}",
            {"target_id": target_case.get("target_id"), "skip_reason": skip_reason},
        )

    matrix_status = target_case.get("platform_matrix_status", UNVERIFIED_MATRIX_STATUS)
    if matrix_status != UNVERIFIED_MATRIX_STATUS:
        raise PlatformContractError(
            "cannot_promote_matrix_from_synthetic",
            f"Synthetic harness cannot promote platform_matrix_status to {matrix_status!r}",
            {
                "target_id": target_case.get("target_id"),
                "platform_matrix_status": matrix_status,
            },
        )


def validate_matrix_coverage(targets: list[Mapping[str, Any]]) -> dict[str, Any]:
    """Verify that fixture targets satisfy EXPECTED_FIXTURE_MATRIX and dual-mode rules."""
    seen_ids: list[str] = []
    by_id: dict[str, Mapping[str, Any]] = {}
    for target in targets:
        tid = target.get("target_id")
        if not isinstance(tid, str) or not tid.strip():
            raise PlatformContractError("invalid_target_id", "target_id must be a non-empty string")
        if tid in by_id:
            raise PlatformContractError(
                "duplicate_target_id",
                f"Duplicate target_id {tid!r} in fixture matrix",
                {"target_id": tid},
            )
        seen_ids.append(tid)
        by_id[tid] = target

    missing_targets = [spec.target_id for spec in EXPECTED_FIXTURE_MATRIX if spec.target_id not in by_id]
    if missing_targets:
        raise PlatformContractError(
            "missing_matrix_target",
            f"Expected fixture matrix target(s) missing: {', '.join(missing_targets)}",
            {"missing_targets": missing_targets},
        )

    unexpected_targets = [tid for tid in seen_ids if tid not in EXPECTED_MATRIX_BY_ID]
    if unexpected_targets:
        raise PlatformContractError(
            "unexpected_matrix_target",
            f"Unregistered platform target(s) present: {', '.join(unexpected_targets)}",
            {"unexpected_targets": unexpected_targets},
        )

    # Verify dual-mode platforms cover both managed and unmanaged behavior.
    modes_by_platform: dict[str, set[str]] = {}
    for spec in EXPECTED_FIXTURE_MATRIX:
        target = by_id[spec.target_id]
        if target.get("platform") != spec.platform:
            raise PlatformContractError(
                "matrix_platform_mismatch",
                f"Target {spec.target_id!r} platform mismatch: expected {spec.platform!r}",
                {"target_id": spec.target_id, "platform": target.get("platform")},
            )
        mgmt = target.get("management_category")
        if mgmt != spec.management_category:
            raise PlatformContractError(
                "matrix_management_mismatch",
                f"Target {spec.target_id!r} management_category mismatch: expected {spec.management_category!r}",
                {"target_id": spec.target_id, "management_category": mgmt},
            )
        modes_by_platform.setdefault(spec.platform, set()).add(str(mgmt))

    for spec in EXPECTED_FIXTURE_MATRIX:
        if spec.dual_mode_required:
            seen_modes = modes_by_platform.get(spec.platform, set())
            if "managed" not in seen_modes:
                raise PlatformContractError(
                    "missing_managed_coverage",
                    f"Dual-mode platform {spec.platform!r} is missing managed behavior coverage",
                    {"platform": spec.platform},
                )
            if "unmanaged" not in seen_modes:
                raise PlatformContractError(
                    "missing_unmanaged_coverage",
                    f"Dual-mode platform {spec.platform!r} is missing unmanaged behavior coverage",
                    {"platform": spec.platform},
                )

    return {
        "expected_target_count": len(EXPECTED_FIXTURE_MATRIX),
        "verified_target_count": len(by_id),
        "dual_mode_platforms": sorted(
            p for p, modes in modes_by_platform.items() if modes == {"managed", "unmanaged"}
        ),
    }
