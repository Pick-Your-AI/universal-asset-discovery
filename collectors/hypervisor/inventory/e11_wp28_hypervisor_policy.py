"""Policy and allowlist definitions for hypervisor inventory (Python 3.12+ stdlib only).

Implements the policy surface for ``UAD-E11-WP28-T01`` (#851, parent ``UAD-E11-WP28`` #831):
- Approved read-only hypervisor metadata APIs (``libvirt_ro``, ``proxmox_api_ro``,
  ``vsphere_rest_ro``, ``hyperv_wmi_ro``) scoped by tenant and least privilege.
- Explicit separation between hypervisor host inventory (``hypervisor_host``)
  and hosted guest VM relationships (``virtual_machine_guest`` / ``hosted_on``),
  preventing implicit host-guest collapse and cloned-UUID inflation.
- Explicit provider state retention (``observed``, ``observed_empty``,
  ``partial``, ``denied``, ``unavailable``, ``conflicting``, ``unsupported``,
  ``malformed``) without coercing denied/unavailable fields to ``false`` or ``0``.
- Passive-only discovery boundary (ADR 0002), zero VM lifecycle control, zero
  privilege escalation, unit-identifier suppression, and three-collection isolation.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

CONTRACT_ID = "UAD-E11-WP28-T01"
PARENT_WORK_ITEM = "UAD-E11-WP28"
ISSUE_NUMBER = 851
PARENT_ISSUE_NUMBER = 831
COLLECTOR_VERSION = "hypervisor-inventory-adapter-1.0.0"
SCHEMA_VERSION = "1.0.0"
DEFAULT_SOURCE_ID = "e1128000-0000-4000-8000-000000000851"
DOCUMENTATION_READ_AT = "2026-12-07T00:00:00Z"

#: Pinned upstream hypervisor metadata API documentation (checked 2026-12-07 UTC).
PINNED_REFERENCES: dict[str, str] = {
    "libvirt_domain_api": "https://libvirt.org/html/libvirt-libvirt-domain.html",
    "libvirt_host_api": "https://libvirt.org/html/libvirt-libvirt-host.html",
    "libvirt_access_acl": "https://libvirt.org/aclpolkit.html",
    "proxmox_api_viewer": "https://pve.proxmox.com/pve-docs/api-viewer/index.html",
    "proxmox_pveauditor": "https://pve.proxmox.com/pve-docs/pve-admin-guide.html#pveum_roles",
    "vsphere_rest_vm": "https://developer.broadcom.com/xapis/vsphere-automation-api/latest/vcenter/api/vcenter/vm/get/",
    "vsphere_rest_host": "https://developer.broadcom.com/xapis/vsphere-automation-api/latest/vcenter/api/vcenter/host/get/",
    "hyperv_wmi_v2": "https://learn.microsoft.com/en-us/windows/win32/hyperv_v2/windows-virtualization-portal",
}

#: Project platform matrix baseline (remains not-yet-verified offline).
PROJECT_PLATFORM_ROWS: dict[str, dict[str, Any]] = {
    "Hypervisors": {
        "platform_matrix_name": "Hypervisors",
        "evaluation": "Tenant-scoped management API, guest association",
        "matrix_status": "not-yet-verified",
        "evidence": None,
    },
}

#: Independent hypervisor family profiles; none inherits verification from another.
HYPERVISOR_PROFILES: dict[str, dict[str, Any]] = {
    "kvm-libvirt": {
        "platform_matrix_name": "Hypervisors",
        "hypervisor_family": "kvm",
        "management_api": "libvirt_ro",
        "least_privilege_scope": "libvirt_ro_socket_or_tls_readonly",
        "supported_os_arches": ("linux/x86-64", "linux/arm64"),
        "supported_guest_types": ("hvm", "kvm"),
    },
    "proxmox-ve": {
        "platform_matrix_name": "Hypervisors",
        "hypervisor_family": "proxmox_ve",
        "management_api": "proxmox_api_ro",
        "least_privilege_scope": "PVEAuditor_readonly_token",
        "supported_os_arches": ("linux/x86-64",),
        "supported_guest_types": ("qemu", "lxc"),
    },
    "vmware-esxi": {
        "platform_matrix_name": "Hypervisors",
        "hypervisor_family": "vmware_esxi",
        "management_api": "vsphere_rest_ro",
        "least_privilege_scope": "ReadOnly_vCenter_or_ESXi_role",
        "supported_os_arches": ("esxi/x86-64", "esxi/arm64"),
        "supported_guest_types": ("vmware_vm",),
    },
    "hyperv-v2": {
        "platform_matrix_name": "Hypervisors",
        "hypervisor_family": "microsoft_hyperv",
        "management_api": "hyperv_wmi_ro",
        "least_privilege_scope": "Hyper-V_ReadOnly_WMI_v2",
        "supported_os_arches": ("windows/x86-64", "windows/arm64"),
        "supported_guest_types": ("hyperv_gen1", "hyperv_gen2"),
    },
}


@dataclass(frozen=True)
class ApiEndpointSpec:
    """Allowlisted read-only hypervisor metadata API source and endpoint."""

    api_source: str
    endpoint: str
    category: str  # "host_metadata" | "guest_inventory" | "cluster_metadata"
    least_privilege: str
    allowed_fields: frozenset[str]
    suppressed_fields: frozenset[str]
    readonly_expectation: str
    notes: str


_HOST_ALLOWED = frozenset(
    {
        "hypervisor_id",
        "hypervisor_product",
        "hypervisor_version",
        "architecture",
        "os_arch",
        "cpu_vendor",
        "cpu_model",
        "cpus",
        "sockets",
        "cores_per_socket",
        "threads_per_core",
        "memory_mb",
        "iommu_enabled",
        "kernel_version",
        "bios_vendor",
        "bios_version",
        "system_manufacturer",
        "system_product",
        "tpm_present",
        "tpm_version",
    }
)

_HOST_SUPPRESSED = frozenset(
    {
        "host_uuid",
        "system_uuid",
        "serial_number",
        "system_serial",
        "bios_serial",
        "baseboard_serial",
        "management_ip",
        "node_ip",
        "hostname",
        "fqdn",
        "mac_address",
        "endorsement_key_hash",
    }
)

_GUEST_ALLOWED = frozenset(
    {
        "guest_id",
        "guest_uuid",
        "guest_name",
        "guest_type",
        "power_state",
        "vcpus",
        "memory_mb",
        "guest_os",
        "guest_arch",
        "parent_hypervisor_id",
        "relationship_type",
        "role",
        "claims_host_inventory",
        "guest_tenant_id",
    }
)

_GUEST_SUPPRESSED = frozenset(
    {
        "vnc_password",
        "spice_password",
        "guest_ip",
        "mac_address",
        "guest_serial",
    }
)

APPROVED_API_TARGETS: tuple[ApiEndpointSpec, ...] = (
    ApiEndpointSpec(
        api_source="libvirt_ro",
        endpoint="getCapabilities",
        category="host_metadata",
        least_privilege="libvirt_ro_socket_or_tls_readonly",
        allowed_fields=_HOST_ALLOWED,
        suppressed_fields=_HOST_SUPPRESSED,
        readonly_expectation="observed",
        notes="Read-only libvirt host virtualization capabilities and CPU/IOMMU metadata.",
    ),
    ApiEndpointSpec(
        api_source="libvirt_ro",
        endpoint="getNodeInfo",
        category="host_metadata",
        least_privilege="libvirt_ro_socket_or_tls_readonly",
        allowed_fields=_HOST_ALLOWED,
        suppressed_fields=_HOST_SUPPRESSED,
        readonly_expectation="observed",
        notes="Read-only libvirt node CPU topology, architecture, and physical memory size.",
    ),
    ApiEndpointSpec(
        api_source="libvirt_ro",
        endpoint="getSysinfo",
        category="host_metadata",
        least_privilege="libvirt_ro_privileged_smbios",
        allowed_fields=_HOST_ALLOWED,
        suppressed_fields=_HOST_SUPPRESSED,
        readonly_expectation="denied_or_observed",
        notes="SMBIOS/sysinfo often denied to unprivileged readonly clients; retained without escalation.",
    ),
    ApiEndpointSpec(
        api_source="libvirt_ro",
        endpoint="listAllDomains",
        category="guest_inventory",
        least_privilege="libvirt_ro_socket_or_tls_readonly",
        allowed_fields=_GUEST_ALLOWED,
        suppressed_fields=_GUEST_SUPPRESSED,
        readonly_expectation="observed",
        notes="Read-only guest VM domain metadata linked explicitly via parent_hypervisor_id.",
    ),
    ApiEndpointSpec(
        api_source="proxmox_api_ro",
        endpoint="GET /api2/json/nodes/{node}/status",
        category="host_metadata",
        least_privilege="PVEAuditor_readonly_token",
        allowed_fields=_HOST_ALLOWED,
        suppressed_fields=_HOST_SUPPRESSED,
        readonly_expectation="observed",
        notes="Read-only PVE node hardware/kernel/PVE version metadata.",
    ),
    ApiEndpointSpec(
        api_source="proxmox_api_ro",
        endpoint="GET /api2/json/cluster/resources",
        category="cluster_metadata",
        least_privilege="PVEAuditor_readonly_token",
        allowed_fields=frozenset({"cluster_name", "pool_name", "quorum_state", "node_count"}),
        suppressed_fields=_HOST_SUPPRESSED,
        readonly_expectation="observed_or_denied",
        notes="Read-only cluster membership metadata scoped to authorized tenant.",
    ),
    ApiEndpointSpec(
        api_source="proxmox_api_ro",
        endpoint="GET /api2/json/nodes/{node}/qemu",
        category="guest_inventory",
        least_privilege="PVEAuditor_readonly_token",
        allowed_fields=_GUEST_ALLOWED,
        suppressed_fields=_GUEST_SUPPRESSED,
        readonly_expectation="observed",
        notes="Read-only QEMU/KVM guest VM inventory explicitly hosted on node.",
    ),
    ApiEndpointSpec(
        api_source="proxmox_api_ro",
        endpoint="GET /api2/json/nodes/{node}/lxc",
        category="guest_inventory",
        least_privilege="PVEAuditor_readonly_token",
        allowed_fields=_GUEST_ALLOWED,
        suppressed_fields=_GUEST_SUPPRESSED,
        readonly_expectation="observed",
        notes="Read-only LXC guest container inventory scoped under PVE host.",
    ),
    ApiEndpointSpec(
        api_source="vsphere_rest_ro",
        endpoint="GET /api/vcenter/host",
        category="host_metadata",
        least_privilege="ReadOnly_vCenter_or_ESXi_role",
        allowed_fields=_HOST_ALLOWED,
        suppressed_fields=_HOST_SUPPRESSED,
        readonly_expectation="observed",
        notes="Read-only ESXi host inventory metadata via vSphere Automation API.",
    ),
    ApiEndpointSpec(
        api_source="vsphere_rest_ro",
        endpoint="GET /api/vcenter/host/hardware/tpm",
        category="host_metadata",
        least_privilege="vcenter_hardware_attestation_ro",
        allowed_fields=_HOST_ALLOWED,
        suppressed_fields=_HOST_SUPPRESSED,
        readonly_expectation="denied_or_unavailable",
        notes="Optional TPM attestation endpoint; denied or unavailable stays explicit.",
    ),
    ApiEndpointSpec(
        api_source="vsphere_rest_ro",
        endpoint="GET /api/vcenter/vm",
        category="guest_inventory",
        least_privilege="ReadOnly_vCenter_or_ESXi_role",
        allowed_fields=_GUEST_ALLOWED,
        suppressed_fields=_GUEST_SUPPRESSED,
        readonly_expectation="observed",
        notes="Read-only vCenter/ESXi guest VM inventory with explicit host relationship.",
    ),
    ApiEndpointSpec(
        api_source="hyperv_wmi_ro",
        endpoint=r"root\virtualization\v2:Msvm_ComputerSystem",
        category="host_metadata",
        least_privilege="Hyper-V_ReadOnly_WMI_v2",
        allowed_fields=_HOST_ALLOWED,
        suppressed_fields=_HOST_SUPPRESSED,
        readonly_expectation="observed",
        notes="Read-only Hyper-V host virtualization metadata.",
    ),
    ApiEndpointSpec(
        api_source="hyperv_wmi_ro",
        endpoint=r"root\virtualization\v2:Msvm_VirtualSystemSettingData",
        category="guest_inventory",
        least_privilege="Hyper-V_ReadOnly_WMI_v2",
        allowed_fields=_GUEST_ALLOWED,
        suppressed_fields=_GUEST_SUPPRESSED,
        readonly_expectation="observed",
        notes="Read-only Hyper-V guest VM settings linked to host.",
    ),
)

APPROVED_API_INDEX: dict[tuple[str, str], ApiEndpointSpec] = {
    (spec.api_source, spec.endpoint): spec for spec in APPROVED_API_TARGETS
}

APPROVED_API_SOURCES: frozenset[str] = frozenset(spec.api_source for spec in APPROVED_API_TARGETS)

#: Surfaces explicitly forbidden under passive read-only hypervisor metadata policy.
FORBIDDEN_SURFACES: frozenset[str] = frozenset(
    {
        "virsh_shell",
        "esxi_ssh",
        "proxmox_pvesh_exec",
        "vm_console_exec",
        "guest_agent_exec",
        "qemu_guest_agent_shell",
        "hypervisor_write_api",
        "libvirt_rw_socket",
        "unauthenticated_metadata_dump",
        "hypervisor_memory_peek",
        "raw_smbios_dump",
        "ssh_host_probe",
    }
)

#: Passive Phase 1 violations: VM lifecycle control, compute, or escalation requests fail closed.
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
        "pause_vm",
        "migrate_vm",
        "snapshot_vm",
        "clone_vm",
        "delete_vm",
        "create_vm",
        "modify_vm",
        "guest_exec",
        "execute_shell",
        "request_elevation",
        "hypervisor_config_write",
        "set_resource_ceiling",
    }
)

#: Allowed read-only privilege roles. Write/admin roles fail closed.
ALLOWED_PRIVILEGE_ROLES: frozenset[str] = frozenset(
    {
        "readonly_auditor",
        "readonly_observer",
        "tenant_scoped_ro",
    }
)

#: Unit-specific identifiers suppressed from normalized catalog projections.
SUPPRESSED_UNIT_KEYS: frozenset[str] = frozenset(
    {
        "host_uuid",
        "system_uuid",
        "serial_number",
        "system_serial",
        "bios_serial",
        "baseboard_serial",
        "management_ip",
        "node_ip",
        "hostname",
        "fqdn",
        "mac_address",
        "endorsement_key_hash",
        "guest_ip",
        "guest_serial",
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
        "api_token",
        "access_token",
        "auth_token",
        "refresh_token",
        "bearer_token",
        "private_key",
        "tls_private_key",
        "ssh_private_key",
        "passphrase",
        "credentials",
        "vnc_password",
        "spice_password",
    }
)

#: Unit, tenant, or guest-instance keys forbidden from entering shared catalogs.
FORBIDDEN_CATALOG_UNIT_KEYS: frozenset[str] = frozenset(
    {
        "device_id",
        "device_uuid",
        "tenant_id",
        "guest_tenant_id",
        "hypervisor_id",
        "parent_hypervisor_id",
        "host_uuid",
        "system_uuid",
        "guest_id",
        "guest_uuid",
        "guest_name",
        "serial_number",
        "bios_serial",
        "management_ip",
        "node_ip",
        "hostname",
        "fqdn",
        "mac_address",
        "raw_value",
        "raw_payload",
    }
)

#: Conservative architecture normalization table for hypervisor hosts and guests.
HYPERVISOR_ARCH_ALIASES: dict[str, tuple[str, int | None]] = {
    "x86_64": ("x86_64", 64),
    "x86-64": ("x86_64", 64),
    "amd64": ("x86_64", 64),
    "x64": ("x86_64", 64),
    "arm64": ("arm64", 64),
    "aarch64": ("arm64", 64),
    "x86_32": ("x86_32", 32),
    "i686": ("x86_32", 32),
    "i386": ("x86_32", 32),
}

UNSUPPORTED_ARCH_LABELS: frozenset[str] = frozenset(
    {"riscv64", "ppc64le", "s390x", "sparc64", "mips64"}
)

GUEST_POWER_STATES: frozenset[str] = frozenset(
    {"running", "paused", "shutoff", "stopped", "suspended", "unknown"}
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

#: Platform matrix entries that must remain strictly distinct (never inherit parity).
DISTINCT_PLATFORM_SCOPES: frozenset[str] = frozenset(
    {"Hypervisors", "Virtual machines", "Containers", "Cloud-hosted infrastructure"}
)


def normalize_hypervisor_arch(raw_arch: Any) -> dict[str, Any]:
    """Normalize a hypervisor host or guest architecture label conservatively."""
    if raw_arch is None:
        return {
            "raw": None,
            "canonical_id": "unknown",
            "bits": None,
            "resolution": "unknown",
            "inferred": False,
        }
    if not isinstance(raw_arch, str):
        return {
            "raw": raw_arch,
            "canonical_id": "opaque",
            "bits": None,
            "resolution": "opaque",
            "inferred": False,
        }
    key = raw_arch.strip().lower()
    if not key:
        return {
            "raw": raw_arch,
            "canonical_id": "unknown",
            "bits": None,
            "resolution": "unknown",
            "inferred": False,
        }
    if key in UNSUPPORTED_ARCH_LABELS:
        return {
            "raw": raw_arch,
            "canonical_id": "unsupported",
            "bits": None,
            "resolution": "unsupported",
            "inferred": False,
        }
    if key in HYPERVISOR_ARCH_ALIASES:
        canonical_id, bits = HYPERVISOR_ARCH_ALIASES[key]
        resolution = "exact" if key == canonical_id else "alias"
        return {
            "raw": raw_arch,
            "canonical_id": canonical_id,
            "bits": bits,
            "resolution": resolution,
            "inferred": False,
        }
    return {
        "raw": raw_arch,
        "canonical_id": "opaque",
        "bits": None,
        "resolution": "opaque",
        "inferred": False,
    }


def classify_api_target(api_source: str, endpoint: str) -> tuple[str, ApiEndpointSpec | None]:
    """Classify an ``(api_source, endpoint)`` pair as approved, forbidden, or unlisted."""
    if api_source in FORBIDDEN_SURFACES:
        return "forbidden", None
    spec = APPROVED_API_INDEX.get((api_source, endpoint))
    if spec is not None:
        return "approved", spec
    if api_source in APPROVED_API_SOURCES:
        return "unlisted_endpoint", None
    return "unlisted_api_source", None


def render_profile_policy_table() -> str:
    """Render deterministic Markdown table of hypervisor profiles."""
    lines = [
        "| Profile ID | Hypervisor Family | Management API | Least-Privilege Scope | Supported OS Arches | Matrix Status |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    matrix_status = PROJECT_PLATFORM_ROWS["Hypervisors"]["matrix_status"]
    for profile_id, info in HYPERVISOR_PROFILES.items():
        arches = ", ".join(f"`{a}`" for a in info["supported_os_arches"])
        lines.append(
            f"| `{profile_id}` | `{info['hypervisor_family']}` | `{info['management_api']}` "
            f"| `{info['least_privilege_scope']}` | {arches} | `{matrix_status}` |"
        )
    return "\n".join(lines)


def render_api_policy_table() -> str:
    """Render deterministic Markdown table of approved read-only hypervisor API targets."""
    lines = [
        "| API Source | Endpoint | Category | Least Privilege | Read-Only Expectation |",
        "| --- | --- | --- | --- | --- |",
    ]
    for spec in APPROVED_API_TARGETS:
        lines.append(
            f"| `{spec.api_source}` | `{spec.endpoint}` | `{spec.category}` "
            f"| `{spec.least_privilege}` | `{spec.readonly_expectation}` |"
        )
    return "\n".join(lines)
