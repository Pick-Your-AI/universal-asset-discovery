"""Policy and allowlist definitions for Linux native inventory (Python 3.12+ stdlib only).

Implements the policy surface for ``UAD-E11-WP24-T01`` (#847, parent ``UAD-E11-WP24`` #827):
- Approved read-only Linux cpuinfo/sysfs/os-release/uname/cgroup system-info
  providers (``proc_cpuinfo``, ``sysfs_dmi``, ``sysfs_device_tree``,
  ``sysfs_cpu_topology``, ``os_release``, ``uname_kernel``, ``proc_cgroup``)
  and package providers (``dpkg_status``, ``rpm_sqlite``, ``apk_installed``,
  ``user_local_packages``).
- Independent architecture tracking for ``Linux x86-64`` (``linux/x86-64``) and
  ``Linux ARM64`` (``linux/arm64``), preserving native, compatibility, and
  emulated ABIs without cross-architecture parity inference.
- Rootless host and container namespace scope enforcement (``namespace_scoped``
  never claims ``host_wide`` coverage).
- Explicit retention of ``observed``, ``observed_empty``, ``partial``, ``denied``,
  ``unavailable``, ``conflicting``, ``unsupported``, and ``malformed`` states
  without coercing missing/denied fields to ``false`` or ``0``.
- Passive-only discovery boundary (ADR 0002), zero privilege escalation, zero
  subprocess execution, unit-identifier suppression, and three-collection isolation.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

CONTRACT_ID = "UAD-E11-WP24-T01"
PARENT_WORK_ITEM = "UAD-E11-WP24"
ISSUE_NUMBER = 847
PARENT_ISSUE_NUMBER = 827
COLLECTOR_VERSION = "linux-native-collector-1.0.0"
SCHEMA_VERSION = "1.0.0"
DEFAULT_SOURCE_ID = "e1124000-0000-4000-8000-000000000847"
DOCUMENTATION_READ_AT = "2026-12-07T00:00:00Z"

#: Pinned Linux platform reference documentation (checked 2026-12-07 UTC).
PINNED_REFERENCES: dict[str, str] = {
    "proc_cpuinfo": "https://docs.kernel.org/filesystems/proc.html",
    "sysfs_dmi": "https://docs.kernel.org/ABI/testing/sysfs-class-dmi",
    "sysfs_cpu_topology": "https://docs.kernel.org/admin-guide/cputopology.html",
    "devicetree_bindings": "https://docs.kernel.org/devicetree/usage-model.html",
    "os_release_spec": "https://www.freedesktop.org/software/systemd/man/latest/os-release.html",
    "cgroups_v2": "https://docs.kernel.org/admin-guide/cgroup-v2.html",
    "user_namespaces": "https://man7.org/linux/man-pages/man7/user_namespaces.7.html",
    "dpkg_status": "https://man7.org/linux/man-pages/man5/deb.5.html",
    "debian_multiarch": "https://wiki.debian.org/Multiarch/HOWTO",
    "rpm_packaging": "https://rpm-software-management.github.io/rpm/manual/",
    "apk_database": "https://wiki.alpinelinux.org/wiki/Apk_spec",
    "linux_arm64_abi": "https://docs.kernel.org/arch/arm64/elf_hwcaps.html",
}

#: Project platform matrix baseline (remains not-yet-verified offline).
PROJECT_PLATFORM_ROWS: dict[str, dict[str, Any]] = {
    "linux-x86_64": {
        "platform_matrix_name": "Linux x86-64",
        "os_arch": "linux/x86-64",
        "matrix_status": "not-yet-verified",
        "evidence": None,
    },
    "linux-arm64": {
        "platform_matrix_name": "Linux ARM64",
        "os_arch": "linux/arm64",
        "matrix_status": "not-yet-verified",
        "evidence": None,
    },
}

#: Distinct Linux host architecture profiles; never inherit parity across profiles.
HOST_ARCHITECTURE_PROFILES: dict[str, dict[str, Any]] = {
    "linux-x86_64": {
        "platform_matrix_name": "Linux x86-64",
        "os_arch": "linux/x86-64",
        "host_arch": "x86_64",
        "bits": 64,
        "native_architectures": ("x86_64",),
        "compat_or_emulated_architectures": ("x86_32",),
        "accepted_machine_labels": ("x86_64", "amd64", "x64", "x86-64"),
    },
    "linux-arm64": {
        "platform_matrix_name": "Linux ARM64",
        "os_arch": "linux/arm64",
        "host_arch": "arm64",
        "bits": 64,
        "native_architectures": ("arm64",),
        "compat_or_emulated_architectures": ("armhf", "armel", "x86_64", "x86_32"),
        "accepted_machine_labels": ("aarch64", "arm64"),
    },
}

UNPRIVILEGED_PRIVILEGE_MODES: frozenset[str] = frozenset({"rootless", "standard_user"})
ALLOWED_RUNTIME_ENVIRONMENTS: frozenset[str] = frozenset({"native_host", "container"})


@dataclass(frozen=True)
class ProviderTargetSpec:
    """Allowlisted read-only Linux inventory provider and target scope."""

    provider: str
    target: str
    category: str  # "system_info" | "package"
    least_privilege: str
    allowed_fields: frozenset[str]
    suppressed_fields: frozenset[str]
    rootless_expectation: str
    notes: str


APPROVED_PROVIDER_TARGETS: tuple[ProviderTargetSpec, ...] = (
    ProviderTargetSpec(
        provider="proc_cpuinfo",
        target="/proc/cpuinfo",
        category="system_info",
        least_privilege="rootless_procfs_read",
        allowed_fields=frozenset(
            {
                "architecture",
                "vendor_id",
                "model_name",
                "cpu_implementer",
                "cpu_part",
                "cpu_architecture",
                "cpu_variant",
                "cpu_revision",
                "cpu_cores",
                "logical_processors",
                "flags",
                "features",
                "bogo_mips",
            }
        ),
        suppressed_fields=frozenset({"serial", "hardware_serial"}),
        rootless_expectation="observed_or_partial",
        notes="Read-only /proc/cpuinfo; ARM64 often omits vendor_id/model_name and keeps serial suppressed.",
    ),
    ProviderTargetSpec(
        provider="sysfs_dmi",
        target="/sys/class/dmi/id",
        category="system_info",
        least_privilege="restricted_dmi_sysfs_read",
        allowed_fields=frozenset(
            {
                "sys_vendor",
                "product_name",
                "product_family",
                "product_version",
                "board_vendor",
                "board_name",
                "bios_vendor",
                "bios_version",
                "bios_date",
            }
        ),
        suppressed_fields=frozenset(
            {"product_serial", "board_serial", "chassis_serial", "product_uuid"}
        ),
        rootless_expectation="denied_or_observed_or_unavailable",
        notes="SMBIOS/DMI sysfs attributes; serial/UUID are root-only (EACCES) and absent in containers or DT ARM64.",
    ),
    ProviderTargetSpec(
        provider="sysfs_device_tree",
        target="/sys/firmware/devicetree/base",
        category="system_info",
        least_privilege="rootless_sysfs_read",
        allowed_fields=frozenset({"compatible", "model", "architecture"}),
        suppressed_fields=frozenset({"serial_number", "serial-number"}),
        rootless_expectation="observed_on_arm64_dt_or_unavailable",
        notes="Read-only ARM64 Device Tree compatible/model strings; unavailable (ENOENT) on ACPI x86-64/containers.",
    ),
    ProviderTargetSpec(
        provider="sysfs_cpu_topology",
        target="/sys/devices/system/cpu",
        category="system_info",
        least_privilege="rootless_sysfs_read",
        allowed_fields=frozenset(
            {
                "online_cpus",
                "present_cpus",
                "possible_cpus",
                "physical_package_count",
                "core_siblings_count",
                "smt_active",
            }
        ),
        suppressed_fields=frozenset(),
        rootless_expectation="observed_or_partial",
        notes="Read-only CPU topology counters under /sys/devices/system/cpu.",
    ),
    ProviderTargetSpec(
        provider="os_release",
        target="/etc/os-release",
        category="system_info",
        least_privilege="rootless_etc_read",
        allowed_fields=frozenset(
            {"id", "name", "version_id", "version_codename", "pretty_name", "variant_id", "home_url"}
        ),
        suppressed_fields=frozenset(),
        rootless_expectation="observed",
        notes="Standard freedesktop.org /etc/os-release distribution metadata.",
    ),
    ProviderTargetSpec(
        provider="uname_kernel",
        target="uname",
        category="system_info",
        least_privilege="rootless_uname_syscall",
        allowed_fields=frozenset({"sysname", "release", "version", "machine"}),
        suppressed_fields=frozenset({"nodename"}),
        rootless_expectation="observed",
        notes="Read-only uname(2) kernel release and machine; nodename suppressed as unit identifier.",
    ),
    ProviderTargetSpec(
        provider="proc_cgroup",
        target="/proc/self/cgroup",
        category="system_info",
        least_privilege="rootless_procfs_read",
        allowed_fields=frozenset(
            {"in_container", "container_runtime", "cgroup_version", "cgroup_path_redacted"}
        ),
        suppressed_fields=frozenset({"container_id", "host_hostname"}),
        rootless_expectation="observed",
        notes="Read-only cgroup namespace indicator; container_id is suppressed from shared catalogs.",
    ),
    ProviderTargetSpec(
        provider="dpkg_status",
        target="/var/lib/dpkg/status",
        category="package",
        least_privilege="rootless_dpkg_status_read",
        allowed_fields=frozenset(
            {"package_id", "display_name", "maintainer", "version", "architecture", "install_path", "scope", "status"}
        ),
        suppressed_fields=frozenset(),
        rootless_expectation="observed_or_unavailable",
        notes="Read-only Debian/Ubuntu dpkg status database; multiarch packages stay distinct.",
    ),
    ProviderTargetSpec(
        provider="rpm_sqlite",
        target="/var/lib/rpm/rpmdb.sqlite",
        category="package",
        least_privilege="rootless_rpm_sqlite_read",
        allowed_fields=frozenset(
            {"package_id", "display_name", "vendor", "version", "architecture", "install_path", "scope"}
        ),
        suppressed_fields=frozenset(),
        rootless_expectation="observed_or_unavailable",
        notes="Read-only RPM SQLite package store; legacy binary BDB rpmdb is refused as unsupported.",
    ),
    ProviderTargetSpec(
        provider="apk_installed",
        target="/lib/apk/db/installed",
        category="package",
        least_privilege="rootless_apk_db_read",
        allowed_fields=frozenset(
            {"package_id", "display_name", "maintainer", "version", "architecture", "install_path", "scope"}
        ),
        suppressed_fields=frozenset(),
        rootless_expectation="observed_or_unavailable",
        notes="Read-only Alpine Linux apk installed text database for container rootfs inspection.",
    ),
    ProviderTargetSpec(
        provider="user_local_packages",
        target="user-local-packages",
        category="package",
        least_privilege="rootless_user_pkg_read",
        allowed_fields=frozenset(
            {
                "package_id",
                "display_name",
                "publisher",
                "version",
                "architecture",
                "install_path",
                "scope",
                "source_channel",
            }
        ),
        suppressed_fields=frozenset({"user_home", "username", "uid"}),
        rootless_expectation="observed_or_empty",
        notes="Rootless per-user package installations kept distinct from system-wide stores.",
    ),
)

APPROVED_PROVIDER_INDEX: dict[tuple[str, str], ProviderTargetSpec] = {
    (spec.provider, spec.target): spec for spec in APPROVED_PROVIDER_TARGETS
}

APPROVED_PROVIDERS: frozenset[str] = frozenset(spec.provider for spec in APPROVED_PROVIDER_TARGETS)

#: Providers explicitly forbidden under Linux passive read-only rootless policy.
FORBIDDEN_PROVIDERS: frozenset[str] = frozenset(
    {
        "sudo_exec",
        "su_exec",
        "pkexec",
        "doas",
        "nsenter",
        "unshare",
        "chroot",
        "shell_exec",
        "bash_shell",
        "dmidecode_raw_mem",
        "dev_mem_probe",
        "kernel_module_load",
        "ptrace_probe",
        "proc_pid_mem",
        "proc_pid_environ",
        "proc_pid_cmdline",
        "bdb_rpmdb_unsafe",
        "wmi_cim",
        "registry_uninstall",
        "powershell_exec",
    }
)

#: Passive Phase 1 violations: compute, control, mutation, or escalation requests fail closed.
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
        "sudo_exec",
        "setuid",
        "execute_shell",
        "package_install",
        "package_upgrade",
        "device_control",
        "reboot",
    }
)

#: Unit-specific identifiers suppressed from normalized values and shared catalogs.
SUPPRESSED_UNIT_KEYS: frozenset[str] = frozenset(
    {
        "serial",
        "hardware_serial",
        "serial_number",
        "serial-number",
        "product_serial",
        "board_serial",
        "chassis_serial",
        "product_uuid",
        "machine_id",
        "boot_id",
        "nodename",
        "hostname",
        "host_name",
        "host_hostname",
        "dns_hostname",
        "container_id",
        "mac_address",
        "mac_addresses",
        "ethernet_mac",
        "wifi_mac",
        "user_home",
        "username",
        "uid",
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
        "passkey",
        "passphrase",
        "ssh_private_key",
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
        "uid",
        "username",
        "user_home",
        "account_label",
        "serial_number",
        "product_serial",
        "board_serial",
        "chassis_serial",
        "product_uuid",
        "machine_id",
        "container_id",
        "install_path",
        "install_path_exact",
        "raw_value",
        "raw_payload",
        "mac_address",
        "hostname",
        "nodename",
    }
)

#: Conservative Linux CPU/package architecture normalization map.
LINUX_ARCH_ALIASES: dict[str, tuple[str, int | None]] = {
    "x86_64": ("x86_64", 64),
    "x86-64": ("x86_64", 64),
    "amd64": ("x86_64", 64),
    "x64": ("x86_64", 64),
    "i386": ("x86_32", 32),
    "i486": ("x86_32", 32),
    "i586": ("x86_32", 32),
    "i686": ("x86_32", 32),
    "x86": ("x86_32", 32),
    "x86_32": ("x86_32", 32),
    "x86-32": ("x86_32", 32),
    "aarch64": ("arm64", 64),
    "arm64": ("arm64", 64),
    "armhf": ("armhf", 32),
    "armv7l": ("armhf", 32),
    "armel": ("armel", 32),
    "armv6l": ("armel", 32),
    "all": ("noarch", None),
    "noarch": ("noarch", None),
    "any": ("noarch", None),
}

UNSUPPORTED_ARCH_LABELS: frozenset[str] = frozenset(
    {"riscv64", "ppc64le", "s390x", "sparc64", "mips64", "loongarch64"}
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


def normalize_linux_arch(
    raw_arch: Any,
    *,
    host_profile_id: str | None = None,
) -> dict[str, Any]:
    """Normalize a Linux architecture label conservatively without inference.

    Keeps ``x86_64``, ``x86_32``, ``arm64``, ``armhf``, ``armel``, ``noarch``,
    ``unsupported``, ``unknown``, and ``opaque`` distinct, and records whether
    the binary runs natively, in compatibility mode, or under emulation on the
    declared host profile.
    """
    if not isinstance(raw_arch, str):
        return {
            "raw": None if raw_arch is None else str(raw_arch),
            "canonical_id": "unknown",
            "bits": None,
            "resolution": "unknown",
            "abi_mode": "unknown",
            "inferred": False,
        }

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
    if key not in LINUX_ARCH_ALIASES:
        return {
            "raw": raw_arch,
            "canonical_id": "opaque",
            "bits": None,
            "resolution": "opaque",
            "abi_mode": "unknown",
            "inferred": False,
        }

    canonical_id, bits = LINUX_ARCH_ALIASES[key]
    resolution = "exact" if key == canonical_id else "alias"

    abi_mode = "unknown"
    if host_profile_id == "linux-x86_64":
        if canonical_id == "x86_64":
            abi_mode = "native"
        elif canonical_id == "x86_32":
            abi_mode = "compat_ia32_x86"
        elif canonical_id in ("arm64", "armhf", "armel"):
            abi_mode = "unsupported_for_host_arch"
        elif canonical_id == "noarch":
            abi_mode = "architecture_neutral"
    elif host_profile_id == "linux-arm64":
        if canonical_id == "arm64":
            abi_mode = "native"
        elif canonical_id in ("armhf", "armel"):
            abi_mode = "compat_aarch32_arm"
        elif canonical_id == "x86_64":
            abi_mode = "emulated_qemu_x86_64"
        elif canonical_id == "x86_32":
            abi_mode = "emulated_qemu_x86_32"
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
    """Render the deterministic Markdown table of approved Linux providers."""
    lines = [
        "| Provider | Target | Category | Least Privilege | Rootless Expectation |",
        "| --- | --- | --- | --- | --- |",
    ]
    for spec in APPROVED_PROVIDER_TARGETS:
        lines.append(
            f"| `{spec.provider}` | `{spec.target}` | `{spec.category}` "
            f"| `{spec.least_privilege}` | `{spec.rootless_expectation}` |"
        )
    return "\n".join(lines)


def render_architecture_policy_table() -> str:
    """Render the deterministic Markdown table of Linux x86-64 vs ARM64 profiles."""
    lines = [
        "| Profile ID | Matrix Platform | `os_arch` | Native ABIs | Compat / Emulated ABIs | Matrix Status |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for profile_id, info in HOST_ARCHITECTURE_PROFILES.items():
        native = ", ".join(f"`{a}`" for a in info["native_architectures"])
        compat = ", ".join(f"`{a}`" for a in info["compat_or_emulated_architectures"])
        matrix_status = PROJECT_PLATFORM_ROWS[profile_id]["matrix_status"]
        lines.append(
            f"| `{profile_id}` | `{info['platform_matrix_name']}` | `{info['os_arch']}` "
            f"| {native} | {compat} | `{matrix_status}` |"
        )
    return "\n".join(lines)
