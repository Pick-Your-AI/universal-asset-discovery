"""Policy and allowlist definitions for Windows native inventory (Python 3.12+ stdlib only).

Implements the policy surface for ``UAD-E11-WP23-T01`` (#846, parent ``UAD-E11-WP23`` #826):
- Approved read-only Windows system-information providers (``wmi_cim``,
  ``os_version_api``, ``scm_service_query``) and package providers
  (``registry_uninstall``, ``winget_packages``, ``appx_packages``).
- Strict architecture separation between ``Windows x86-64`` (``windows/x86-64``)
  and ``Windows ARM64`` (``windows/arm64``), preserving native vs emulated ABI
  distinctions (``arm64``, ``arm64ec``, ``x86_64`` Prism, ``x86_32`` WOW64)
  without cross-architecture parity inference.
- Explicit provider state retention (``observed``, ``observed_empty``,
  ``partial``, ``denied``, ``unavailable``, ``conflicting``, ``unsupported``,
  ``malformed``) without coercing denied/unavailable fields to ``false`` or ``0``.
- Passive-only discovery boundary (ADR 0002), zero privilege escalation, zero
  shell fallback, unit-identifier suppression, and three-collection isolation.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

CONTRACT_ID = "UAD-E11-WP23-T01"
PARENT_WORK_ITEM = "UAD-E11-WP23"
ISSUE_NUMBER = 846
PARENT_ISSUE_NUMBER = 826
COLLECTOR_VERSION = "windows-native-collector-1.0.0"
SCHEMA_VERSION = "1.0.0"
DEFAULT_SOURCE_ID = "e1123000-0000-4000-8000-000000000846"
DOCUMENTATION_READ_AT = "2026-12-07T00:00:00Z"

#: Pinned Microsoft Windows reference documentation (checked 2026-12-07 UTC).
PINNED_REFERENCES: dict[str, str] = {
    "win32_operatingsystem": "https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-operatingsystem",
    "win32_processor": "https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-processor",
    "win32_computersystem": "https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-computersystem",
    "win32_bios": "https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-bios",
    "wmi_security": "https://learn.microsoft.com/en-us/windows/win32/wmisdk/securing-wmi-namespaces",
    "registry_uninstall": "https://learn.microsoft.com/en-us/windows/win32/msi/uninstall-registry-key",
    "iswow64process2": "https://learn.microsoft.com/en-us/windows/win32/api/wow64apiset/nf-wow64apiset-iswow64process2",
    "winget_cli": "https://learn.microsoft.com/en-us/windows/package-manager/winget/",
    "appx_packagemanager": "https://learn.microsoft.com/en-us/uwp/api/windows.management.deployment.packagemanager",
    "scm_queryservicestatus": "https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-queryservicestatusex",
    "windows_arm64_abi": "https://learn.microsoft.com/en-us/windows/arm/overview",
}

#: Project platform matrix baseline (remains not-yet-verified offline).
PROJECT_PLATFORM_ROWS: dict[str, dict[str, Any]] = {
    "windows-x86_64": {
        "platform_matrix_name": "Windows x86-64",
        "os_arch": "windows/x86-64",
        "matrix_status": "not-yet-verified",
        "evidence": None,
    },
    "windows-arm64": {
        "platform_matrix_name": "Windows ARM64",
        "os_arch": "windows/arm64",
        "matrix_status": "not-yet-verified",
        "evidence": None,
    },
}

#: Distinct Windows host architecture profiles; never inherit parity across profiles.
HOST_ARCHITECTURE_PROFILES: dict[str, dict[str, Any]] = {
    "windows-x86_64": {
        "platform_matrix_name": "Windows x86-64",
        "os_arch": "windows/x86-64",
        "host_arch": "x86_64",
        "bits": 64,
        "native_architectures": ("x86_64",),
        "emulated_architectures": ("x86_32",),
        "accepted_machine_labels": ("amd64", "x86_64", "x64", "x86-64"),
        "wmi_processor_architecture": 9,
        "native_machine_code": 34404,  # IMAGE_FILE_MACHINE_AMD64 (0x8664)
    },
    "windows-arm64": {
        "platform_matrix_name": "Windows ARM64",
        "os_arch": "windows/arm64",
        "host_arch": "arm64",
        "bits": 64,
        "native_architectures": ("arm64", "arm64ec"),
        "emulated_architectures": ("x86_64", "x86_32"),
        "accepted_machine_labels": ("arm64", "aarch64"),
        "wmi_processor_architecture": 12,
        "native_machine_code": 43620,  # IMAGE_FILE_MACHINE_ARM64 (0xAA64)
    },
}


@dataclass(frozen=True)
class ProviderTargetSpec:
    """Allowlisted read-only Windows inventory provider and target scope."""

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
        provider="wmi_cim",
        target="Win32_OperatingSystem",
        category="system_info",
        least_privilege="standard_user_cimv2_read",
        allowed_fields=frozenset(
            {"Caption", "Version", "BuildNumber", "OSArchitecture", "MUILanguages", "SystemDirectory"}
        ),
        suppressed_fields=frozenset({"SerialNumber", "RegisteredUser"}),
        standard_user_expectation="observed",
        notes="Read-only OS caption, version, build, and OS bitness/architecture label.",
    ),
    ProviderTargetSpec(
        provider="wmi_cim",
        target="Win32_Processor",
        category="system_info",
        least_privilege="standard_user_cimv2_read",
        allowed_fields=frozenset(
            {"Manufacturer", "Name", "Architecture", "AddressWidth", "NumberOfCores", "NumberOfLogicalProcessors"}
        ),
        suppressed_fields=frozenset({"ProcessorId"}),
        standard_user_expectation="observed",
        notes="CPU vendor, product name, WMI Architecture enum (9=x64, 12=ARM64), and core counts.",
    ),
    ProviderTargetSpec(
        provider="wmi_cim",
        target="Win32_ComputerSystem",
        category="system_info",
        least_privilege="standard_user_cimv2_read",
        allowed_fields=frozenset({"Manufacturer", "Model", "SystemType", "TotalPhysicalMemory"}),
        suppressed_fields=frozenset({"Name", "UserName", "DNSHostName"}),
        standard_user_expectation="observed",
        notes="Product manufacturer/model and physical memory; host and user names suppressed.",
    ),
    ProviderTargetSpec(
        provider="wmi_cim",
        target="Win32_BIOS",
        category="system_info",
        least_privilege="restricted_firmware_namespace",
        allowed_fields=frozenset({"Manufacturer", "SMBIOSBIOSVersion", "ReleaseDate"}),
        suppressed_fields=frozenset({"SerialNumber", "IdentifyingNumber"}),
        standard_user_expectation="denied_or_observed",
        notes="Standard user often receives WBEM_E_ACCESS_DENIED (0x80041003); never escalates.",
    ),
    ProviderTargetSpec(
        provider="os_version_api",
        target="GetNativeSystemInfo",
        category="system_info",
        least_privilege="standard_user_win32_read",
        allowed_fields=frozenset(
            {
                "ProductName",
                "DisplayVersion",
                "CurrentBuild",
                "UBR",
                "ProcessorArchitecture",
                "NativeMachine",
                "EmulationSupport",
            }
        ),
        suppressed_fields=frozenset({"RegisteredOwner", "RegisteredOrganization", "ProductId", "MachineGuid"}),
        standard_user_expectation="observed",
        notes="Read-only IsWow64Process2/GetNativeSystemInfo and CurrentVersion registry view.",
    ),
    ProviderTargetSpec(
        provider="scm_service_query",
        target="winmgmt",
        category="system_info",
        least_privilege="standard_user_scm_query",
        allowed_fields=frozenset({"service_name", "exists", "state", "start_type"}),
        suppressed_fields=frozenset(),
        standard_user_expectation="observed",
        notes="Read-only QueryServiceStatusEx on WMI service; never starts or restarts.",
    ),
    ProviderTargetSpec(
        provider="scm_service_query",
        target="osqueryd",
        category="system_info",
        least_privilege="standard_user_scm_query",
        allowed_fields=frozenset({"service_name", "exists", "state", "start_type"}),
        suppressed_fields=frozenset(),
        standard_user_expectation="unavailable_when_absent",
        notes="Absent optional service reports WinError 1060 unavailable without failure.",
    ),
    ProviderTargetSpec(
        provider="registry_uninstall",
        target=r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        category="package",
        least_privilege="standard_user_hklm_read",
        allowed_fields=frozenset(
            {"package_id", "display_name", "publisher", "version", "architecture", "install_path", "scope"}
        ),
        suppressed_fields=frozenset({"ProductID", "RegOwner"}),
        standard_user_expectation="observed",
        notes="Native 64-bit machine-wide Windows Installer / MSI / EXE uninstall entries.",
    ),
    ProviderTargetSpec(
        provider="registry_uninstall",
        target=r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        category="package",
        least_privilege="standard_user_hklm_read",
        allowed_fields=frozenset(
            {"package_id", "display_name", "publisher", "version", "architecture", "install_path", "scope"}
        ),
        suppressed_fields=frozenset({"ProductID", "RegOwner"}),
        standard_user_expectation="observed",
        notes="32-bit WOW64 machine-wide uninstall entries kept distinct from native 64-bit view.",
    ),
    ProviderTargetSpec(
        provider="registry_uninstall",
        target=r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        category="package",
        least_privilege="standard_user_hkcu_read",
        allowed_fields=frozenset(
            {"package_id", "display_name", "publisher", "version", "architecture", "install_path", "scope"}
        ),
        suppressed_fields=frozenset({"ProductID", "RegOwner"}),
        standard_user_expectation="observed",
        notes="Per-user uninstall entries; empty key stays observed_empty without uninstall inference.",
    ),
    ProviderTargetSpec(
        provider="winget_packages",
        target="winget-installed",
        category="package",
        least_privilege="standard_user_winget_read",
        allowed_fields=frozenset(
            {"package_id", "display_name", "publisher", "version", "architecture", "install_path", "scope", "source_channel"}
        ),
        suppressed_fields=frozenset(),
        standard_user_expectation="observed_or_unavailable",
        notes="Read-only WinGet installed package snapshot; absent WinGet reports unavailable.",
    ),
    ProviderTargetSpec(
        provider="appx_packages",
        target="FindPackagesForUser",
        category="package",
        least_privilege="standard_user_appx_user_read",
        allowed_fields=frozenset(
            {"package_id", "display_name", "publisher", "version", "architecture", "install_path", "scope", "package_family_name"}
        ),
        suppressed_fields=frozenset({"UserSid"}),
        standard_user_expectation="observed",
        notes="Current-user MSIX/AppX packages readable without elevation.",
    ),
    ProviderTargetSpec(
        provider="appx_packages",
        target="FindPackages",
        category="package",
        least_privilege="admin_appx_all_users_read",
        allowed_fields=frozenset(
            {"package_id", "display_name", "publisher", "version", "architecture", "install_path", "scope", "package_family_name"}
        ),
        suppressed_fields=frozenset({"UserSid"}),
        standard_user_expectation="denied",
        notes="All-users PackageManager.FindPackages() requires admin; denied for standard user.",
    ),
)

APPROVED_PROVIDER_INDEX: dict[tuple[str, str], ProviderTargetSpec] = {
    (spec.provider, spec.target): spec for spec in APPROVED_PROVIDER_TARGETS
}

APPROVED_PROVIDERS: frozenset[str] = frozenset(spec.provider for spec in APPROVED_PROVIDER_TARGETS)

#: Providers and tables explicitly forbidden under Windows passive read-only policy.
FORBIDDEN_PROVIDERS: frozenset[str] = frozenset(
    {
        "wmic_cli",
        "powershell_exec",
        "cmd_shell",
        "remote_dcom_wmi",
        "kernel_driver_probe",
        "registry_write",
        "raw_smbios_dump",
        "rpm_packages",
        "deb_packages",
        "dpkg_status",
        "apk_db",
    }
)

#: Passive Phase 1 violations: compute, control, mutation, or elevation requests fail closed.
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
        "request_elevation",
        "runas",
        "uac_prompt",
        "execute_shell",
        "registry_write",
        "wmi_method_exec",
        "winget_install",
        "winget_upgrade",
        "appx_install",
        "device_control",
        "reboot",
    }
)

#: Unit-specific identifiers suppressed from normalized values and shared catalogs.
SUPPRESSED_UNIT_KEYS: frozenset[str] = frozenset(
    {
        "serial_number",
        "serialnumber",
        "bios_serial",
        "identifying_number",
        "processor_id",
        "processorid",
        "product_id",
        "productid",
        "machine_guid",
        "machineguid",
        "user_sid",
        "usersid",
        "sid",
        "hostname",
        "host_name",
        "computer_name",
        "dns_hostname",
        "registered_owner",
        "registered_user",
        "registered_organization",
        "mac_address",
        "mac_addresses",
        "ethernet_mac",
        "wifi_mac",
        "user_profile_path",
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
        "sas_token",
        "private_key",
        "passkey",
        "passphrase",
        "ntlm_hash",
        "kerberos_tgt",
        "credentials",
        "bearer_token",
    }
)

#: Unit/user keys forbidden from entering hardware_catalog or software_catalog.
FORBIDDEN_CATALOG_UNIT_KEYS: frozenset[str] = frozenset(
    {
        "device_id",
        "device_uuid",
        "tenant_id",
        "user_id",
        "user_sid",
        "account_label",
        "serial_number",
        "bios_serial",
        "identifying_number",
        "install_path",
        "install_path_exact",
        "raw_value",
        "raw_payload",
        "mac_address",
        "hostname",
        "computer_name",
        "machine_guid",
        "registered_owner",
        "scope_account",
    }
)

#: Conservative Windows CPU/package architecture normalization map.
WINDOWS_ARCH_ALIASES: dict[str, tuple[str, int | None]] = {
    "x86_64": ("x86_64", 64),
    "x86-64": ("x86_64", 64),
    "amd64": ("x86_64", 64),
    "x64": ("x86_64", 64),
    "64-bit": ("x86_64", 64),
    "x86_32": ("x86_32", 32),
    "x86-32": ("x86_32", 32),
    "x86": ("x86_32", 32),
    "win32": ("x86_32", 32),
    "i386": ("x86_32", 32),
    "i686": ("x86_32", 32),
    "32-bit": ("x86_32", 32),
    "arm64": ("arm64", 64),
    "aarch64": ("arm64", 64),
    "arm64ec": ("arm64ec", 64),
    "neutral": ("noarch", None),
    "noarch": ("noarch", None),
    "any": ("noarch", None),
}

UNSUPPORTED_ARCH_LABELS: frozenset[str] = frozenset(
    {"riscv64", "ppc64le", "s390x", "sparc64", "mips64"}
)

WMI_PROCESSOR_ARCH_MAP: dict[int, str] = {
    0: "x86_32",
    9: "x86_64",
    12: "arm64",
}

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


def normalize_windows_arch(
    raw_arch: Any,
    *,
    host_profile_id: str | None = None,
) -> dict[str, Any]:
    """Normalize a Windows architecture label conservatively without inference.

    Keeps ``x86_64``, ``x86_32``, ``arm64``, ``arm64ec``, ``noarch``,
    ``unsupported``, ``unknown``, and ``opaque`` distinct, and records whether
    the binary runs natively or under emulation on the declared host profile.
    """
    if raw_arch is None:
        return {
            "raw": None,
            "canonical_id": "unknown",
            "bits": None,
            "resolution": "unknown",
            "abi_mode": "unknown",
            "inferred": False,
        }
    if isinstance(raw_arch, int) and not isinstance(raw_arch, bool):
        mapped = WMI_PROCESSOR_ARCH_MAP.get(raw_arch)
        if mapped is None:
            return {
                "raw": raw_arch,
                "canonical_id": "opaque",
                "bits": None,
                "resolution": "opaque",
                "abi_mode": "unknown",
                "inferred": False,
            }
        canonical_id = mapped
        bits: int | None = 64 if canonical_id in ("x86_64", "arm64") else 32
        resolution = "wmi_enum"
    elif isinstance(raw_arch, str):
        key = raw_arch.strip().lower()
        if not key:
            return {
                "raw": raw_arch,
                "canonical_id": "unknown",
                "bits": None,
                "resolution": "unknown",
                "abi_mode": "unknown",
                "inferred": False,
            }
        if key in UNSUPPORTED_ARCH_LABELS:
            return {
                "raw": raw_arch,
                "canonical_id": "unsupported",
                "bits": None,
                "resolution": "unsupported",
                "abi_mode": "unsupported",
                "inferred": False,
            }
        if key in WINDOWS_ARCH_ALIASES:
            canonical_id, bits = WINDOWS_ARCH_ALIASES[key]
            resolution = "exact" if key == canonical_id else "alias"
        else:
            return {
                "raw": raw_arch,
                "canonical_id": "opaque",
                "bits": None,
                "resolution": "opaque",
                "abi_mode": "unknown",
                "inferred": False,
            }
    else:
        return {
            "raw": None,
            "canonical_id": "unknown",
            "bits": None,
            "resolution": "unknown",
            "abi_mode": "unknown",
            "inferred": False,
        }

    abi_mode = "unknown"
    if host_profile_id == "windows-x86_64":
        if canonical_id == "x86_64":
            abi_mode = "native"
        elif canonical_id == "x86_32":
            abi_mode = "emulated_wow64_x86"
        elif canonical_id in ("arm64", "arm64ec"):
            abi_mode = "unsupported_for_host_arch"
        elif canonical_id == "noarch":
            abi_mode = "architecture_neutral"
    elif host_profile_id == "windows-arm64":
        if canonical_id == "arm64":
            abi_mode = "native"
        elif canonical_id == "arm64ec":
            abi_mode = "arm64ec_abi"
        elif canonical_id == "x86_64":
            abi_mode = "emulated_x64_prism"
        elif canonical_id == "x86_32":
            abi_mode = "emulated_wow64_x86"
        elif canonical_id == "noarch":
            abi_mode = "architecture_neutral"
    elif canonical_id == "noarch":
        abi_mode = "architecture_neutral"

    return {
        "raw": raw_arch,
        "canonical_id": canonical_id,
        "bits": bits,
        "resolution": resolution,
        "abi_mode": abi_mode,
        "inferred": False,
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
    """Render the deterministic Markdown table of approved Windows providers."""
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
    """Render the deterministic Markdown table of Windows x86-64 vs ARM64 profiles."""
    lines = [
        "| Profile ID | Matrix Platform | `os_arch` | Native ABIs | Emulated ABIs | Matrix Status |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for profile_id, info in HOST_ARCHITECTURE_PROFILES.items():
        native = ", ".join(f"`{a}`" for a in info["native_architectures"])
        emulated = ", ".join(f"`{a}`" for a in info["emulated_architectures"])
        matrix_status = PROJECT_PLATFORM_ROWS[profile_id]["matrix_status"]
        lines.append(
            f"| `{profile_id}` | `{info['platform_matrix_name']}` | `{info['os_arch']}` "
            f"| {native} | {emulated} | `{matrix_status}` |"
        )
    return "\n".join(lines)
