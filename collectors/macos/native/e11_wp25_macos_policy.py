"""Policy and allowlist definitions for macOS native inventory (Python 3.12+ stdlib only).

Implements the policy surface for ``UAD-E11-WP25-T01`` (#848, parent ``UAD-E11-WP25`` #828):
- Approved read-only macOS system-information providers (``sysctl_mib``,
  ``iokit_registry``, ``system_profiler_readonly``, ``rosetta_runtime``,
  ``launchd_service_query``, ``tcc_entitlement_probe``) and app/package
  providers (``app_bundle_plist``, ``pkgutil_receipts``, ``osquery_darwin``,
  ``homebrew_cask``, ``codesign_inspect``).
- Independent profiles for ``macOS Apple Silicon`` (``darwin/arm64``) and
  ``macOS Intel`` (``darwin/x86-64``) without cross-architecture parity.
- Deterministic Rosetta 2 architecture interpretation (``native_arm64``,
  ``native_universal_arm64_slice``, ``rosetta2_universal_x86_64_forced``,
  ``rosetta2_translated_x86_64``, ``unrunnable_rosetta2_absent``,
  ``native_x86_64``, ``native_universal_x86_64_slice``, and conflict states).
- Code signing & entitlement posture validation (approved read-only sandboxed
  entitlements, forbidden unsafe entitlements, ad-hoc/unsigned refusal, and
  explicit retention of denied/entitlement-absent fields as ``null`` without
  interactive prompts or privilege escalation).
- Passive-only discovery boundary (ADR 0002), unit-identifier suppression, and
  PostgreSQL three-collection isolation.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

CONTRACT_ID = "UAD-E11-WP25-T01"
PARENT_WORK_ITEM = "UAD-E11-WP25"
ISSUE_NUMBER = 848
PARENT_ISSUE_NUMBER = 828
COLLECTOR_VERSION = "macos-native-collector-1.0.0"
SCHEMA_VERSION = "1.0.0"
DEFAULT_SOURCE_ID = "e1125000-0000-4000-8000-000000000848"
DOCUMENTATION_READ_AT = "2026-12-07T00:00:00Z"

#: Pinned Apple macOS platform reference documentation (checked 2026-12-07 UTC).
PINNED_REFERENCES: dict[str, str] = {
    "apple_sysctl_hw": "https://developer.apple.com/documentation/kernel/1387446-sysctlbyname",
    "apple_rosetta_translation": "https://developer.apple.com/documentation/apple-silicon/about-the-rosetta-translation-environment",
    "apple_app_sandbox": "https://developer.apple.com/documentation/security/app_sandbox",
    "apple_code_signing": "https://developer.apple.com/documentation/security/code_signing_services",
    "apple_notarization": "https://developer.apple.com/documentation/security/notarizing_macos_software_before_distribution",
    "apple_hardened_runtime": "https://developer.apple.com/documentation/security/hardened_runtime",
    "apple_entitlements": "https://developer.apple.com/documentation/bundleresources/entitlements",
    "apple_iokit": "https://developer.apple.com/documentation/iokit",
    "apple_tcc_privacy": "https://developer.apple.com/documentation/bundleresources/information_property_list/protected_resources",
    "apple_devicemanagement": "https://developer.apple.com/documentation/devicemanagement",
}

#: Project platform matrix baseline (remains not-yet-verified offline).
PROJECT_PLATFORM_ROWS: dict[str, dict[str, Any]] = {
    "macos-apple-silicon": {
        "platform_matrix_name": "macOS Apple Silicon",
        "os_arch": "darwin/arm64",
        "matrix_status": "not-yet-verified",
        "evidence": None,
    },
    "macos-intel": {
        "platform_matrix_name": "macOS Intel",
        "os_arch": "darwin/x86-64",
        "matrix_status": "not-yet-verified",
        "evidence": None,
    },
}

#: Distinct macOS host architecture profiles; never inherit parity across profiles.
HOST_ARCHITECTURE_PROFILES: dict[str, dict[str, Any]] = {
    "macos-apple-silicon": {
        "platform_matrix_name": "macOS Apple Silicon",
        "os_arch": "darwin/arm64",
        "host_arch": "arm64",
        "is_apple_silicon": True,
        "bits": 64,
        "native_architectures": ("arm64", "arm64e"),
        "translated_architectures": ("x86_64",),
        "accepted_machine_labels": ("arm64", "aarch64"),
        "supports_rosetta2": True,
    },
    "macos-intel": {
        "platform_matrix_name": "macOS Intel",
        "os_arch": "darwin/x86-64",
        "host_arch": "x86_64",
        "is_apple_silicon": False,
        "bits": 64,
        "native_architectures": ("x86_64",),
        "translated_architectures": (),
        "accepted_machine_labels": ("x86_64", "x86-64", "amd64"),
        "supports_rosetta2": False,
    },
}

#: Approved collector signing types for F3 / signed offline posture checks.
APPROVED_SIGNING_TYPES: frozenset[str] = frozenset(
    {"developer_id_application", "apple_development", "mac_app_store"}
)

#: Untrusted/unsupported signing postures refused fail-closed.
REJECTED_SIGNING_TYPES: frozenset[str] = frozenset({"unsigned", "adhoc", "invalid"})

#: Minimal read-only entitlements permitted for the macOS native collector.
ALLOWED_COLLECTOR_ENTITLEMENTS: frozenset[str] = frozenset(
    {
        "com.apple.security.app-sandbox",
        "com.apple.security.files.user-selected.read-only",
        "com.apple.security.files.downloads.read-only",
    }
)

#: Dangerous or privilege-escalation entitlements forbidden fail-closed.
FORBIDDEN_COLLECTOR_ENTITLEMENTS: frozenset[str] = frozenset(
    {
        "com.apple.security.cs.disable-library-validation",
        "com.apple.security.cs.allow-unsigned-executable-memory",
        "com.apple.security.cs.allow-dyld-environment-variables",
        "com.apple.security.cs.debugger",
        "com.apple.security.get-task-allow",
        "com.apple.security.temporary-exception.files.absolute-path.read-write",
        "com.apple.developer.endpoint-security.client",
        "com.apple.private.tcc.manager",
        "com.apple.private.security.storage.AppDataContainers",
    }
)


@dataclass(frozen=True)
class ProviderTargetSpec:
    """Allowlisted read-only macOS inventory provider and target scope."""

    provider: str
    target: str
    category: str  # "system_info" | "package"
    least_privilege: str
    allowed_fields: frozenset[str]
    suppressed_fields: frozenset[str]
    standard_user_expectation: str
    notes: str


APPROVED_PROVIDER_TARGETS: tuple[ProviderTargetSpec, ...] = (
    ProviderTargetSpec(
        provider="sysctl_mib",
        target="hw_machdep",
        category="system_info",
        least_privilege="standard_user_sysctl_read",
        allowed_fields=frozenset(
            {
                "hw.model",
                "hw.machine",
                "hw.ncpu",
                "hw.physicalcpu",
                "hw.logicalcpu",
                "hw.memsize",
                "machdep.cpu.brand_string",
                "hw.optional.arm64",
                "sysctl.proc_translated",
            }
        ),
        suppressed_fields=frozenset(),
        standard_user_expectation="observed",
        notes="Unprivileged read-only sysctl hardware/CPU/Rosetta translation MIBs.",
    ),
    ProviderTargetSpec(
        provider="sysctl_mib",
        target="kern_os",
        category="system_info",
        least_privilege="standard_user_sysctl_read",
        allowed_fields=frozenset(
            {"kern.ostype", "kern.osrelease", "kern.osversion", "kern.osproductversion"}
        ),
        suppressed_fields=frozenset({"kern.hostname"}),
        standard_user_expectation="observed",
        notes="Unprivileged kernel/macOS product & build version; kern.hostname suppressed.",
    ),
    ProviderTargetSpec(
        provider="iokit_registry",
        target="IOPlatformExpertDevice",
        category="system_info",
        least_privilege="standard_user_iokit_read",
        allowed_fields=frozenset(
            {"model", "product-name", "manufacturer", "board-id", "platform-feature"}
        ),
        suppressed_fields=frozenset({"IOPlatformSerialNumber", "IOPlatformUUID"}),
        standard_user_expectation="observed",
        notes="Public IORegistry model/board metadata; serial and platform UUID suppressed.",
    ),
    ProviderTargetSpec(
        provider="iokit_registry",
        target="AppleSMC_PowerMetrics",
        category="system_info",
        least_privilege="privileged_entitlement_required",
        allowed_fields=frozenset({"smc_keys_readable", "thermal_pressure"}),
        suppressed_fields=frozenset(),
        standard_user_expectation="denied_or_entitlement_absent",
        notes="Privileged IOKit/SMC power telemetry denied without special entitlement; never escalates.",
    ),
    ProviderTargetSpec(
        provider="system_profiler_readonly",
        target="SPHardwareDataType",
        category="system_info",
        least_privilege="standard_user_system_profiler_read",
        allowed_fields=frozenset(
            {
                "machine_name",
                "machine_model",
                "chip_type",
                "cpu_type",
                "number_processors",
                "physical_memory",
                "boot_rom_version",
            }
        ),
        suppressed_fields=frozenset({"serial_number", "provisioning_UDID", "hardware_uuid"}),
        standard_user_expectation="observed",
        notes="Public hardware model and chip metadata; unit serials/UDIDs suppressed.",
    ),
    ProviderTargetSpec(
        provider="rosetta_runtime",
        target="oahd_status",
        category="system_info",
        least_privilege="standard_user_rosetta_read",
        allowed_fields=frozenset(
            {"rosetta2_installed", "rosetta2_version", "host_supports_rosetta2"}
        ),
        suppressed_fields=frozenset(),
        standard_user_expectation="observed_on_apple_silicon_unsupported_on_intel",
        notes="Rosetta 2 availability probe on Apple Silicon; unsupported on Intel macOS.",
    ),
    ProviderTargetSpec(
        provider="launchd_service_query",
        target="osqueryd",
        category="system_info",
        least_privilege="standard_user_launchd_read",
        allowed_fields=frozenset({"service_label", "exists", "running", "domain"}),
        suppressed_fields=frozenset(),
        standard_user_expectation="unavailable_when_absent",
        notes="Read-only launchd job status check; absent optional daemon stays unavailable.",
    ),
    ProviderTargetSpec(
        provider="tcc_entitlement_probe",
        target="FullDiskAccess",
        category="system_info",
        least_privilege="tcc_fda_consent_required",
        allowed_fields=frozenset({"tcc_full_disk_scope", "user_home_apps_readable"}),
        suppressed_fields=frozenset(),
        standard_user_expectation="denied_when_tcc_absent",
        notes="Read-only TCC FDA status check; denied without FDA and never prompts user.",
    ),
    ProviderTargetSpec(
        provider="app_bundle_plist",
        target="/Applications",
        category="package",
        least_privilege="standard_user_applications_read",
        allowed_fields=frozenset(
            {
                "bundle_id",
                "display_name",
                "publisher",
                "version",
                "short_version",
                "architecture",
                "architectures",
                "translated_by_rosetta",
                "install_path",
                "scope",
                "minimum_system_version",
                "signing_status",
                "team_id",
                "hardened_runtime",
                "notarized",
                "entitlements_summary",
            }
        ),
        suppressed_fields=frozenset({"user_home_path"}),
        standard_user_expectation="observed",
        notes="System /Applications Info.plist and bundle architecture inspection.",
    ),
    ProviderTargetSpec(
        provider="app_bundle_plist",
        target="~/Applications",
        category="package",
        least_privilege="tcc_user_applications_read",
        allowed_fields=frozenset(
            {
                "bundle_id",
                "display_name",
                "publisher",
                "version",
                "short_version",
                "architecture",
                "architectures",
                "translated_by_rosetta",
                "install_path",
                "scope",
                "signing_status",
                "team_id",
                "hardened_runtime",
                "notarized",
                "entitlements_summary",
            }
        ),
        suppressed_fields=frozenset({"user_home_path", "username"}),
        standard_user_expectation="denied_when_tcc_or_sandbox_absent",
        notes="Per-user ~/Applications scope requires user consent/FDA in sandboxed runs.",
    ),
    ProviderTargetSpec(
        provider="pkgutil_receipts",
        target="/var/db/receipts",
        category="package",
        least_privilege="standard_user_receipts_read",
        allowed_fields=frozenset(
            {
                "bundle_id",
                "display_name",
                "publisher",
                "version",
                "architecture",
                "architectures",
                "translated_by_rosetta",
                "install_path",
                "scope",
                "receipt_volume",
            }
        ),
        suppressed_fields=frozenset(),
        standard_user_expectation="observed",
        notes="Read-only macOS installer package receipts in /var/db/receipts.",
    ),
    ProviderTargetSpec(
        provider="osquery_darwin",
        target="apps",
        category="package",
        least_privilege="standard_user_osquery_apps_read",
        allowed_fields=frozenset(
            {
                "bundle_id",
                "display_name",
                "publisher",
                "version",
                "short_version",
                "architecture",
                "architectures",
                "translated_by_rosetta",
                "install_path",
                "scope",
            }
        ),
        suppressed_fields=frozenset({"environment"}),
        standard_user_expectation="observed_or_denied",
        notes="Pinned osquery specs/darwin/apps.table read-only snapshot.",
    ),
    ProviderTargetSpec(
        provider="homebrew_cask",
        target="homebrew_local_cellar",
        category="package",
        least_privilege="standard_user_homebrew_read",
        allowed_fields=frozenset(
            {
                "bundle_id",
                "display_name",
                "publisher",
                "version",
                "architecture",
                "architectures",
                "translated_by_rosetta",
                "install_path",
                "scope",
            }
        ),
        suppressed_fields=frozenset(),
        standard_user_expectation="observed_or_unavailable",
        notes="Read-only local Homebrew Cask/Cellar metadata; unavailable when absent.",
    ),
    ProviderTargetSpec(
        provider="codesign_inspect",
        target="static_code_signature",
        category="package",
        least_privilege="standard_user_codesign_read",
        allowed_fields=frozenset(
            {
                "bundle_id",
                "display_name",
                "publisher",
                "version",
                "architecture",
                "architectures",
                "translated_by_rosetta",
                "install_path",
                "scope",
                "signing_status",
                "team_id",
                "hardened_runtime",
                "notarized",
                "entitlements_summary",
            }
        ),
        suppressed_fields=frozenset({"cdhash_private_cert_chain"}),
        standard_user_expectation="observed_or_denied",
        notes="Read-only static code-signing & entitlements metadata per app bundle.",
    ),
)

APPROVED_PROVIDER_INDEX: dict[tuple[str, str], ProviderTargetSpec] = {
    (spec.provider, spec.target): spec for spec in APPROVED_PROVIDER_TARGETS
}

APPROVED_PROVIDERS: frozenset[str] = frozenset(spec.provider for spec in APPROVED_PROVIDER_TARGETS)

#: Providers explicitly forbidden under macOS passive read-only policy.
FORBIDDEN_PROVIDERS: frozenset[str] = frozenset(
    {
        "shell_exec",
        "osascript_exec",
        "sudo_exec",
        "authorization_execute_with_privileges",
        "tcc_db_direct_write",
        "kernel_kext_probe",
        "nvram_write",
        "mdm_device_control",
        "wmi_cim",
        "registry_uninstall",
        "rpm_packages",
        "deb_packages",
        "dpkg_status",
    }
)

#: Passive Phase 1 violations: compute, control, mutation, or prompt requests fail closed.
PASSIVE_VIOLATION_KEYS: frozenset[str] = frozenset(
    {
        "compute_opt_in",
        "start_compute",
        "attach_project",
        "workload",
        "benchmark",
        "start_service",
        "stop_service",
        "restart_service",
        "launchctl_bootstrap",
        "launchctl_bootout",
        "request_elevation",
        "sudo",
        "authorization_prompt",
        "tcc_prompt",
        "execute_shell",
        "erase_device",
        "device_lock",
        "reboot",
    }
)

#: Unit-specific identifiers suppressed from normalized values and shared catalogs.
SUPPRESSED_UNIT_KEYS: frozenset[str] = frozenset(
    {
        "serial_number",
        "serialnumber",
        "ioplatformserialnumber",
        "ioplatformuuid",
        "hardware_uuid",
        "provisioning_udid",
        "udid",
        "mac_address",
        "mac_addresses",
        "wifi_mac",
        "ethernet_mac",
        "bluetooth_mac",
        "hostname",
        "kern.hostname",
        "kern_hostname",
        "computer_name",
        "local_hostname",
        "user_name",
        "username",
        "user_uid",
        "home_directory",
        "user_home_path",
        "apple_id",
        "icloud_account",
        "enrollment_id",
        "push_token",
    }
)

#: Credential/secret keys refused fail-closed and never echoed or persisted.
SECRET_KEYS: frozenset[str] = frozenset(
    {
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
        "private_key",
        "signing_private_key",
        "keychain_password",
        "filevault_recovery_key",
        "bootstrap_token",
        "push_magic",
        "bearer_token",
        "credentials",
    }
)

#: Unit/user keys forbidden from entering hardware_catalog or software_catalog.
FORBIDDEN_CATALOG_UNIT_KEYS: frozenset[str] = frozenset(
    {
        "device_id",
        "device_uuid",
        "tenant_id",
        "user_id",
        "user_uid",
        "username",
        "serial_number",
        "ioplatformserialnumber",
        "ioplatformuuid",
        "hardware_uuid",
        "provisioning_udid",
        "udid",
        "install_path",
        "install_path_exact",
        "raw_value",
        "raw_payload",
        "mac_address",
        "hostname",
        "computer_name",
        "local_hostname",
        "enrollment_id",
        "push_token",
    }
)

#: Conservative macOS binary/CPU architecture alias map.
MACOS_ARCH_ALIASES: dict[str, tuple[str, tuple[str, ...], int | None]] = {
    "arm64": ("arm64", ("arm64",), 64),
    "aarch64": ("arm64", ("arm64",), 64),
    "arm64e": ("arm64e", ("arm64e",), 64),
    "x86_64": ("x86_64", ("x86_64",), 64),
    "x86-64": ("x86_64", ("x86_64",), 64),
    "amd64": ("x86_64", ("x86_64",), 64),
    "x64": ("x86_64", ("x86_64",), 64),
    "universal": ("universal", ("arm64", "x86_64"), 64),
    "universal2": ("universal", ("arm64", "x86_64"), 64),
    "fat": ("universal", ("arm64", "x86_64"), 64),
}

UNSUPPORTED_ARCH_LABELS: frozenset[str] = frozenset(
    {"i386", "x86", "x86_32", "ppc", "ppc64", "ppc64le", "riscv64", "s390x", "sparc64"}
)

VALID_PROVIDER_STATUSES: frozenset[str] = frozenset(
    {
        "observed",
        "observed_empty",
        "partial",
        "denied",
        "unavailable",
        "conflicting",
        "unsupported",
        "malformed",
    }
)


def _normalize_single_arch_token(token: str) -> str:
    key = token.strip().lower()
    if key in ("arm64", "aarch64"):
        return "arm64"
    if key == "arm64e":
        return "arm64e"
    if key in ("x86_64", "x86-64", "amd64", "x64"):
        return "x86_64"
    if key in UNSUPPORTED_ARCH_LABELS:
        return "unsupported"
    return "opaque"


def normalize_macos_arch(
    raw_arch: Any,
    *,
    raw_slices: Any = None,
) -> dict[str, Any]:
    """Normalize macOS architecture labels conservatively without inference.

    Preserves ``arm64``, ``arm64e``, ``x86_64``, ``universal`` (fat Mach-O
    containing ``arm64`` and ``x86_64``), ``unsupported`` (e.g. ``i386``/``ppc``),
    ``unknown``, and ``opaque`` cleanly.
    """
    if isinstance(raw_slices, (list, tuple)) and len(raw_slices) > 0:
        normalized_slices = [_normalize_single_arch_token(str(s)) for s in raw_slices]
        if any(s == "unsupported" for s in normalized_slices):
            return {
                "raw": list(raw_slices),
                "canonical_id": "unsupported",
                "slices": tuple(normalized_slices),
                "bits": None,
                "resolution": "unsupported",
                "inferred": False,
            }
        if any(s == "opaque" for s in normalized_slices):
            return {
                "raw": list(raw_slices),
                "canonical_id": "opaque",
                "slices": tuple(normalized_slices),
                "bits": None,
                "resolution": "opaque",
                "inferred": False,
            }
        unique_slices = tuple(dict.fromkeys(normalized_slices))
        has_arm = any(s in ("arm64", "arm64e") for s in unique_slices)
        has_x64 = "x86_64" in unique_slices
        if has_arm and has_x64:
            return {
                "raw": raw_arch if raw_arch is not None else list(raw_slices),
                "canonical_id": "universal",
                "slices": unique_slices,
                "bits": 64,
                "resolution": "fat_slices",
                "inferred": False,
            }
        if len(unique_slices) == 1:
            only = unique_slices[0]
            return {
                "raw": raw_arch if raw_arch is not None else list(raw_slices),
                "canonical_id": only,
                "slices": unique_slices,
                "bits": 64,
                "resolution": "slice_list",
                "inferred": False,
            }

    if raw_arch is None:
        return {
            "raw": None,
            "canonical_id": "unknown",
            "slices": (),
            "bits": None,
            "resolution": "unknown",
            "inferred": False,
        }
    if not isinstance(raw_arch, str):
        return {
            "raw": None,
            "canonical_id": "unknown",
            "slices": (),
            "bits": None,
            "resolution": "unknown",
            "inferred": False,
        }
    key = raw_arch.strip().lower()
    if not key:
        return {
            "raw": raw_arch,
            "canonical_id": "unknown",
            "slices": (),
            "bits": None,
            "resolution": "unknown",
            "inferred": False,
        }
    if key in UNSUPPORTED_ARCH_LABELS:
        return {
            "raw": raw_arch,
            "canonical_id": "unsupported",
            "slices": (),
            "bits": None,
            "resolution": "unsupported",
            "inferred": False,
        }
    if key in MACOS_ARCH_ALIASES:
        canonical_id, slices, bits = MACOS_ARCH_ALIASES[key]
        return {
            "raw": raw_arch,
            "canonical_id": canonical_id,
            "slices": slices,
            "bits": bits,
            "resolution": "exact" if key == canonical_id else "alias",
            "inferred": False,
        }
    return {
        "raw": raw_arch,
        "canonical_id": "opaque",
        "slices": (),
        "bits": None,
        "resolution": "opaque",
        "inferred": False,
    }


def interpret_rosetta_architecture(
    raw_arch: Any,
    *,
    raw_slices: Any = None,
    host_profile_id: str | None = None,
    rosetta2_installed: bool | None = None,
    translated_by_rosetta: bool | None = None,
) -> dict[str, Any]:
    """Interpret a macOS app's Mach-O architecture and Rosetta 2 execution mode.

    Never collapses ``arm64``, ``universal``, and ``x86_64`` under Rosetta 2,
    and flags impossible combinations (e.g. ``translated_by_rosetta=True`` on
    Intel or on an ``arm64``-only binary) as explicit conflicts.
    """
    norm = normalize_macos_arch(raw_arch, raw_slices=raw_slices)
    canonical = norm["canonical_id"]
    conflict_reason: str | None = None

    if canonical in ("unknown", "opaque", "unsupported"):
        return {
            **norm,
            "execution_mode": canonical,
            "rosetta_status": "not_applicable" if canonical != "unsupported" else "unsupported",
            "rosetta_conflict": False,
            "conflict_reason": None,
        }

    if host_profile_id == "macos-apple-silicon":
        if canonical in ("arm64", "arm64e"):
            if translated_by_rosetta is True:
                conflict_reason = "arm64_binary_cannot_run_under_rosetta"
                execution_mode = "conflicting_rosetta_claim"
                rosetta_status = "conflict"
            else:
                execution_mode = f"native_{canonical}"
                rosetta_status = "not_applicable"
        elif canonical == "universal":
            if translated_by_rosetta is True:
                if rosetta2_installed is False:
                    conflict_reason = "rosetta_absent_translation_conflict"
                    execution_mode = "conflicting_rosetta_claim"
                    rosetta_status = "conflict"
                else:
                    execution_mode = "rosetta2_universal_x86_64_forced"
                    rosetta_status = "translated_universal_slice"
            elif translated_by_rosetta is False:
                execution_mode = "native_universal_arm64_slice"
                rosetta_status = "native_slice_selected"
            else:
                execution_mode = "native_universal_arm64_slice"
                rosetta_status = "native_slice_default"
        elif canonical == "x86_64":
            if rosetta2_installed is False and translated_by_rosetta is True:
                conflict_reason = "rosetta_absent_translation_conflict"
                execution_mode = "conflicting_rosetta_claim"
                rosetta_status = "conflict"
            elif rosetta2_installed is False:
                execution_mode = "unrunnable_rosetta2_absent"
                rosetta_status = "rosetta2_not_installed"
            elif translated_by_rosetta is True or rosetta2_installed is True:
                execution_mode = "rosetta2_translated_x86_64"
                rosetta_status = "translated"
            else:
                execution_mode = "rosetta2_translation_required"
                rosetta_status = "rosetta2_status_unknown"
        else:
            execution_mode = "unknown"
            rosetta_status = "unknown"
    elif host_profile_id == "macos-intel":
        if translated_by_rosetta is True:
            conflict_reason = "rosetta_not_applicable_on_intel"
            execution_mode = "conflicting_rosetta_claim"
            rosetta_status = "conflict"
        elif canonical == "x86_64":
            execution_mode = "native_x86_64"
            rosetta_status = "not_applicable"
        elif canonical == "universal":
            execution_mode = "native_universal_x86_64_slice"
            rosetta_status = "not_applicable"
        elif canonical in ("arm64", "arm64e"):
            execution_mode = "unsupported_for_host_arch"
            rosetta_status = "unsupported_arm64_on_intel"
        else:
            execution_mode = "unknown"
            rosetta_status = "unknown"
    else:
        execution_mode = "unknown"
        rosetta_status = "unknown"

    return {
        **norm,
        "execution_mode": execution_mode,
        "rosetta_status": rosetta_status,
        "rosetta_conflict": conflict_reason is not None,
        "conflict_reason": conflict_reason,
    }


def classify_provider_target(provider: str, target: str) -> tuple[str, ProviderTargetSpec | None]:
    """Classify a (provider, target) pair as ``approved``, ``forbidden``, or ``unlisted``."""
    if provider in FORBIDDEN_PROVIDERS:
        return "forbidden", None
    spec = APPROVED_PROVIDER_INDEX.get((provider, target))
    if spec is not None:
        return "approved", spec
    if provider in APPROVED_PROVIDERS:
        return "unlisted_target", None
    return "unlisted_provider", None


def render_provider_policy_table() -> str:
    """Render the deterministic Markdown table of approved macOS providers."""
    lines = [
        "| Provider | Target | Category | Least Privilege | Standard User Expectation |",
        "| --- | --- | --- | --- | --- |",
    ]
    for spec in APPROVED_PROVIDER_TARGETS:
        lines.append(
            f"| `{spec.provider}` | `{spec.target}` | `{spec.category}` "
            f"| `{spec.least_privilege}` | `{spec.standard_user_expectation}` |"
        )
    return "\n".join(lines)


def render_architecture_policy_table() -> str:
    """Render the deterministic Markdown table of macOS Apple Silicon vs Intel profiles."""
    lines = [
        "| Profile ID | Matrix Platform | `os_arch` | Native ABIs | Translated ABIs | Rosetta 2 | Matrix Status |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for profile_id, info in HOST_ARCHITECTURE_PROFILES.items():
        native = ", ".join(f"`{a}`" for a in info["native_architectures"])
        translated = (
            ", ".join(f"`{a}`" for a in info["translated_architectures"])
            if info["translated_architectures"]
            else "none"
        )
        rosetta_flag = "`supported`" if info["supports_rosetta2"] else "`unsupported`"
        matrix_status = PROJECT_PLATFORM_ROWS[profile_id]["matrix_status"]
        lines.append(
            f"| `{profile_id}` | `{info['platform_matrix_name']}` | `{info['os_arch']}` "
            f"| {native} | {translated} | {rosetta_flag} | `{matrix_status}` |"
        )
    return "\n".join(lines)
