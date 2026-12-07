"""Policy and allowlist definitions for Virtual Machine inventory (Python 3.12+ stdlib only).

Implements the policy surface for ``UAD-E11-WP26-T01`` (#849, parent ``UAD-E11-WP26`` #829):
- Platform device UUID separation: canonical ``device_id`` is server-issued,
  tenant-scoped, and never derived from guest SMBIOS/DMI ``product_uuid``,
  ``/etc/machine-id``, or Windows ``MachineGuid``.
- Guest hypervisor hints: read-only guest-visible signals (CPUID hypervisor leaf,
  DMI/SMBIOS product/vendor strings, paravirtual driver hints, guest tools
  channel) are retained with explicit ``guest_unverified_hint`` trust and never
  treated as authoritative hypervisor-host inventory.
- Cloned guest identity detection: shared guest local identifiers
  (``smbios_uuid``, ``machine_id``) across distinct enrollments trigger
  non-merging ``cloned_local_identifier_collision`` conflict tracking, while
  duplicate collector credentials across distinct guest instances trigger
  fail-closed ``cloned_collector_credential`` fencing. Non-unique template/zero
  UUIDs are never bound as unique correlation tokens.
- Strict guest-to-host boundary: guest observations NEVER implicitly create,
  promote, or overwrite host physical inventory (``Hypervisors`` / bare metal).
- Passive-only discovery (ADR 0002), zero privilege escalation, unit-identifier
  suppression, and PostgreSQL three-collection isolation.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

CONTRACT_ID = "UAD-E11-WP26-T01"
PARENT_WORK_ITEM = "UAD-E11-WP26"
ISSUE_NUMBER = 849
PARENT_ISSUE_NUMBER = 829
COLLECTOR_VERSION = "vm-guest-collector-1.0.0"
SCHEMA_VERSION = "1.0.0"
DEFAULT_SOURCE_ID = "e1126000-0000-4000-8000-000000000849"
DOCUMENTATION_READ_AT = "2026-12-07T00:00:00Z"

#: Pinned primary references for SMBIOS, CPUID virtualization leaves, and guest machine IDs.
PINNED_REFERENCES: dict[str, str] = {
    "dmtf_smbios_spec": "https://www.dmtf.org/standards/smbios",
    "linux_dmi_sysfs": "https://docs.kernel.org/admin-guide/abi-stable.html",
    "linux_kvm_cpuid": "https://docs.kernel.org/virt/kvm/x86/cpuid.html",
    "systemd_detect_virt": "https://www.freedesktop.org/software/systemd/man/latest/systemd-detect-virt.html",
    "linux_machine_id": "https://www.freedesktop.org/software/systemd/man/latest/machine-id.html",
    "microsoft_hyperv_tlfs": "https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/tlfs/tlfs",
    "windows_wmi_computersystem": "https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-computersystem",
    "qemu_smbios": "https://www.qemu.org/docs/master/system/invocation.html",
}

#: Project platform matrix baseline (remains not-yet-verified offline).
PROJECT_PLATFORM_ROWS: dict[str, dict[str, Any]] = {
    "virtual-machines": {
        "platform_matrix_name": "Virtual machines",
        "os_arch": "vm/guest",
        "matrix_status": "not-yet-verified",
        "evidence": None,
    },
}

#: Supported guest OS/architecture profiles tracked independently inside Virtual machines.
GUEST_PROFILES: dict[str, dict[str, Any]] = {
    "vm-guest-linux-x86_64": {
        "platform_matrix_name": "Virtual machines",
        "guest_os": "linux",
        "guest_arch": "x86_64",
        "os_arch": "linux/x86-64",
        "asset_role": "virtual_machine_guest",
    },
    "vm-guest-linux-arm64": {
        "platform_matrix_name": "Virtual machines",
        "guest_os": "linux",
        "guest_arch": "arm64",
        "os_arch": "linux/arm64",
        "asset_role": "virtual_machine_guest",
    },
    "vm-guest-windows-x86_64": {
        "platform_matrix_name": "Virtual machines",
        "guest_os": "windows",
        "guest_arch": "x86_64",
        "os_arch": "windows/x86-64",
        "asset_role": "virtual_machine_guest",
    },
    "vm-guest-windows-arm64": {
        "platform_matrix_name": "Virtual machines",
        "guest_os": "windows",
        "guest_arch": "arm64",
        "os_arch": "windows/arm64",
        "asset_role": "virtual_machine_guest",
    },
}

#: Known hypervisor CPUID leaf 0x40000000 vendor signatures -> canonical family.
CPUID_VENDOR_SIGNATURES: dict[str, tuple[str, str]] = {
    "KVMKVMKVM": ("kvm", "QEMU/KVM"),
    "Microsoft Hv": ("hyperv", "Microsoft Hyper-V"),
    "VMwareVMware": ("vmware", "VMware Hypervisor"),
    "XenVMMXenVMM": ("xen", "Xen Hypervisor"),
    "VBoxVBoxVBox": ("virtualbox", "Oracle VirtualBox"),
    "AppleHV": ("apple_hv", "Apple Virtualization"),
    "bhyve bhyve": ("bhyve", "FreeBSD bhyve"),
    "TCGTCGTCGTCG": ("qemu_tcg", "QEMU TCG"),
}

#: Known DMI/SMBIOS vendor or product substrings -> canonical hypervisor family hint.
DMI_VENDOR_HINTS: dict[str, str] = {
    "qemu": "kvm",
    "bochs": "kvm",
    "kvm": "kvm",
    "microsoft corporation": "hyperv",
    "virtual machine": "hyperv",
    "vmware": "vmware",
    "innotek": "virtualbox",
    "virtualbox": "virtualbox",
    "xen": "xen",
    "amazon ec2": "kvm",
    "google compute engine": "kvm",
    "apple virtualization": "apple_hv",
    "bhyve": "bhyve",
}

#: Known non-unique or uninitialized template SMBIOS/DMI UUIDs that must never identify a unit.
NON_UNIQUE_TEMPLATE_UUIDS: frozenset[str] = frozenset(
    {
        "00000000-0000-0000-0000-000000000000",
        "ffffffff-ffff-ffff-ffff-ffffffffffff",
        "03000200-0400-0500-0006-000700080009",
    }
)


@dataclass(frozen=True)
class ProviderTargetSpec:
    """Allowlisted read-only VM guest inventory provider and target scope."""

    provider: str
    target: str
    category: str  # "identity" | "hypervisor_hint"
    least_privilege: str
    allowed_fields: frozenset[str]
    suppressed_fields: frozenset[str]
    standard_user_expectation: str
    notes: str


APPROVED_PROVIDER_TARGETS: tuple[ProviderTargetSpec, ...] = (
    ProviderTargetSpec(
        provider="platform_identity",
        target="uad_device_uuid_state",
        category="identity",
        least_privilege="server_issued_enrollment_state",
        allowed_fields=frozenset(
            {
                "platform_device_uuid",
                "credential_generation",
                "enrollment_mode",
                "asset_role",
            }
        ),
        suppressed_fields=frozenset({"enrollment_id"}),
        standard_user_expectation="observed",
        notes="Authoritative server-issued device_id & enrollment generation; never derived from guest BIOS UUID.",
    ),
    ProviderTargetSpec(
        provider="cpuid_leaf",
        target="hypervisor_leaf",
        category="hypervisor_hint",
        least_privilege="unprivileged_cpuid_read",
        allowed_fields=frozenset(
            {
                "hypervisor_present",
                "vendor_signature",
                "max_leaf",
                "paravirt_features",
            }
        ),
        suppressed_fields=frozenset(),
        standard_user_expectation="observed",
        notes="Unprivileged CPUID hypervisor present bit & leaf signature; guest_unverified_hint only.",
    ),
    ProviderTargetSpec(
        provider="dmi_smbios",
        target="system_product",
        category="hypervisor_hint",
        least_privilege="unprivileged_sysfs_or_cim_read",
        allowed_fields=frozenset(
            {
                "sys_vendor",
                "product_name",
                "product_version",
                "bios_vendor",
                "chassis_type",
                "is_template_snapshot",
            }
        ),
        suppressed_fields=frozenset(
            {
                "product_uuid",
                "smbios_uuid",
                "product_serial",
                "board_serial",
                "chassis_serial",
                "asset_tag",
            }
        ),
        standard_user_expectation="denied_or_observed",
        notes="Product/vendor strings preserved; product_uuid & serials suppressed from catalog and tokenized tenant-locally.",
    ),
    ProviderTargetSpec(
        provider="virt_detector",
        target="guest_virt_hints",
        category="hypervisor_hint",
        least_privilege="unprivileged_guest_virt_read",
        allowed_fields=frozenset(
            {
                "virt_type",
                "virt_role",
                "paravirt_drivers",
                "nested_virtualization_hint",
            }
        ),
        suppressed_fields=frozenset(),
        standard_user_expectation="observed",
        notes="Guest-side virtualization classification; claiming virt_role=host fails closed.",
    ),
    ProviderTargetSpec(
        provider="guest_os_id",
        target="machine_identity_state",
        category="identity",
        least_privilege="unprivileged_os_id_read",
        allowed_fields=frozenset(
            {
                "os_family",
                "os_name",
                "os_version",
                "os_arch",
                "machine_id_present",
                "boot_id_present",
            }
        ),
        suppressed_fields=frozenset({"machine_id", "machine_guid", "boot_id", "vm_boot_id"}),
        standard_user_expectation="observed",
        notes="Guest OS metadata; raw machine_id/machine_guid/boot_id suppressed from catalog and tokenized for clone checks.",
    ),
    ProviderTargetSpec(
        provider="hypervisor_hint_channel",
        target="guest_tools_metadata",
        category="hypervisor_hint",
        least_privilege="unprivileged_guest_channel_read",
        allowed_fields=frozenset(
            {
                "channel_type",
                "guest_tools_version",
                "reported_hypervisor_family",
                "cloud_vendor_hint",
                "host_association_claimed",
            }
        ),
        suppressed_fields=frozenset({"vm_instance_uuid", "host_name", "hostname"}),
        standard_user_expectation="unavailable_when_absent",
        notes="Optional unprivileged guest-tools hints; absence is unavailable without error and never authoritative host truth.",
    ),
)

APPROVED_PROVIDER_INDEX: dict[tuple[str, str], ProviderTargetSpec] = {
    (spec.provider, spec.target): spec for spec in APPROVED_PROVIDER_TARGETS
}

APPROVED_PROVIDERS: frozenset[str] = frozenset(spec.provider for spec in APPROVED_PROVIDER_TARGETS)

#: Providers explicitly forbidden for a VM guest collector (host escapes / active hypervisor probes).
FORBIDDEN_PROVIDERS: frozenset[str] = frozenset(
    {
        "hypervisor_host_probe",
        "baremetal_ipmi_probe",
        "host_sysfs_escape",
        "vmx_host_config_read",
        "libvirt_host_socket",
        "esxi_host_ssh",
        "proxmox_host_shell",
        "raw_hypercall_write",
        "qemu_monitor_cmd",
        "privileged_dmi_raw_mem",
        "guest_host_bridge_write",
    }
)

#: Keys that attempt to promote or convert a guest claim into host inventory fail closed.
HOST_PROMOTION_CLAIM_KEYS: frozenset[str] = frozenset(
    {
        "claim_host_inventory",
        "promote_to_host",
        "implicitly_create_host",
        "create_host_asset",
        "overwrite_host_record",
        "assert_host_serial",
        "host_device_id_claim",
    }
)

#: Passive Phase 1 violations: compute, VM control, mutation, or elevation requests fail closed.
PASSIVE_VIOLATION_KEYS: frozenset[str] = frozenset(
    {
        "compute_opt_in",
        "start_compute",
        "attach_project",
        "workload",
        "benchmark",
        "start_vm",
        "stop_vm",
        "reboot_vm",
        "migrate_vm",
        "clone_vm",
        "vm_snapshot_create",
        "request_elevation",
        "sudo_fallback",
        "execute_shell",
        "modify_guest_uuid",
        "rewrite_machine_id",
        "device_control",
    }
)

#: Unit-specific identifiers suppressed from normalized catalog projections.
SUPPRESSED_UNIT_KEYS: frozenset[str] = frozenset(
    {
        "product_uuid",
        "smbios_uuid",
        "machine_id",
        "machine_guid",
        "boot_id",
        "vm_boot_id",
        "serial_number",
        "product_serial",
        "board_serial",
        "chassis_serial",
        "asset_tag",
        "hostname",
        "host_name",
        "mac_address",
        "mac_addresses",
        "vm_instance_uuid",
        "enrollment_id",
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
        "bearer_token",
        "credentials",
        "hmac_secret",
    }
)

#: Unit/user/host keys forbidden from entering hardware_catalog or software_catalog.
FORBIDDEN_CATALOG_UNIT_KEYS: frozenset[str] = frozenset(
    {
        "device_id",
        "device_uuid",
        "platform_device_uuid",
        "tenant_id",
        "user_id",
        "enrollment_id",
        "product_uuid",
        "smbios_uuid",
        "machine_id",
        "machine_guid",
        "boot_id",
        "vm_boot_id",
        "serial_number",
        "product_serial",
        "board_serial",
        "chassis_serial",
        "asset_tag",
        "hostname",
        "host_name",
        "mac_address",
        "vm_instance_uuid",
        "raw_value",
        "raw_payload",
        "host_device_id",
        "host_serial",
    }
)

#: Cloned guest identity policy classification rules.
CLONE_POLICY_RULES: tuple[dict[str, str], ...] = (
    {
        "classification": "unique_observed",
        "trigger": "Platform device UUID and guest local tokens have no conflicting tenant sibling",
        "handling": "Bind tenant-scoped local tokens to device_id in user_data; keep hardware_catalog unit-free",
        "auto_merge": "false",
        "catalog_admissible": "true",
    },
    {
        "classification": "non_unique_template_or_zero",
        "trigger": "Guest SMBIOS/DMI UUID is all-zero, all-F, well-known placeholder, or template snapshot",
        "handling": "Do NOT bind non-unique UUID as correlation token; record in unresolved_inputs",
        "auto_merge": "false",
        "catalog_admissible": "true_with_partial_quality",
    },
    {
        "classification": "cloned_local_identifier_collision",
        "trigger": "Distinct device_id/boot_id in same tenant presents an already-bound smbios_uuid or machine_id",
        "handling": "Keep both device_id records distinct; emit merge_candidate without auto-merge; block catalog",
        "auto_merge": "false",
        "catalog_admissible": "false",
    },
    {
        "classification": "cloned_collector_credential",
        "trigger": "Distinct guest boot/instance presents the same platform device_id or enrollment_id",
        "handling": "Fail closed (rejected); require credential revocation and fresh enrollment",
        "auto_merge": "false",
        "catalog_admissible": "false",
    },
)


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


def classify_cpuid_vendor(signature: Any) -> dict[str, Any]:
    """Classify a CPUID hypervisor leaf vendor signature conservatively."""
    if signature is None or (isinstance(signature, str) and not signature.strip()):
        return {
            "raw_signature": None,
            "hypervisor_family": "unknown",
            "display_name": None,
            "known": False,
        }
    raw = str(signature).strip("\x00")
    if raw in CPUID_VENDOR_SIGNATURES:
        family, display = CPUID_VENDOR_SIGNATURES[raw]
        return {
            "raw_signature": raw,
            "hypervisor_family": family,
            "display_name": display,
            "known": True,
        }
    stripped = raw.strip()
    if stripped in CPUID_VENDOR_SIGNATURES:
        family, display = CPUID_VENDOR_SIGNATURES[stripped]
        return {
            "raw_signature": stripped,
            "hypervisor_family": family,
            "display_name": display,
            "known": True,
        }
    return {
        "raw_signature": stripped,
        "hypervisor_family": "opaque",
        "display_name": None,
        "known": False,
    }


def classify_dmi_hypervisor_hint(sys_vendor: Any, product_name: Any, bios_vendor: Any) -> str:
    """Derive a conservative guest-only hypervisor family hint from DMI strings."""
    combined = " ".join(
        str(v).strip().lower() for v in (sys_vendor, product_name, bios_vendor) if v is not None
    )
    if not combined:
        return "unknown"
    for needle, family in DMI_VENDOR_HINTS.items():
        if needle in combined:
            return family
    return "unknown"


def is_non_unique_guest_uuid(raw_uuid: Any) -> bool:
    """Return True when a guest SMBIOS/DMI UUID is known non-unique or template-default."""
    if not isinstance(raw_uuid, str) or not raw_uuid.strip():
        return False
    return raw_uuid.strip().lower() in NON_UNIQUE_TEMPLATE_UUIDS


def render_guest_profile_table() -> str:
    """Render the deterministic Markdown table of supported VM guest profiles."""
    lines = [
        "| Profile ID | Matrix Platform | Guest OS | Guest Arch | `os_arch` | Matrix Status |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    matrix_status = PROJECT_PLATFORM_ROWS["virtual-machines"]["matrix_status"]
    for profile_id, info in GUEST_PROFILES.items():
        lines.append(
            f"| `{profile_id}` | `{info['platform_matrix_name']}` | `{info['guest_os']}` "
            f"| `{info['guest_arch']}` | `{info['os_arch']}` | `{matrix_status}` |"
        )
    return "\n".join(lines)


def render_provider_policy_table() -> str:
    """Render the deterministic Markdown table of approved VM guest providers."""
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


def render_clone_policy_table() -> str:
    """Render the deterministic Markdown table of cloned guest identity rules."""
    lines = [
        "| Classification | Trigger | Handling | Auto-Merge | Catalog Admissible |",
        "| --- | --- | --- | --- | --- |",
    ]
    for row in CLONE_POLICY_RULES:
        lines.append(
            f"| `{row['classification']}` | {row['trigger']} | {row['handling']} "
            f"| `{row['auto_merge']}` | `{row['catalog_admissible']}` |"
        )
    return "\n".join(lines)
