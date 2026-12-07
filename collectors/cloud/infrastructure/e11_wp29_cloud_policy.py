"""Policy and allowlist definitions for Cloud infrastructure inventory (Python 3.12+ stdlib only).

Implements the policy surface for ``UAD-E11-WP29-T01`` (#852, parent ``UAD-E11-WP29`` #832):
- Approved read-only cloud provider metadata services (``aws_imds:imds_v2``,
  ``azure_imds:instance_metadata_v2021``, ``gcp_metadata:metadata_v1``) and
  least-privilege read APIs (``aws_sts``, ``aws_ec2``, ``aws_iam``,
  ``azure_arm_compute``, ``azure_arm_auth``, ``gcp_compute``, ``gcp_iam``).
- Explicit validation of account scope, region/zone scope, assumed roles /
  least-privilege identities, and denied or unavailable capabilities without
  escalation or cross-provider parity inference.
- Passive-only discovery boundary (ADR 0002), zero compute/provisioning
  mutations, unit/account/IP suppression from shared catalogs, and secret
  hygiene.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import re
from typing import Any

CONTRACT_ID = "UAD-E11-WP29-T01"
PARENT_WORK_ITEM = "UAD-E11-WP29"
ISSUE_NUMBER = 852
PARENT_ISSUE_NUMBER = 832
COLLECTOR_VERSION = "cloud-infrastructure-collector-1.0.0"
SCHEMA_VERSION = "1.0.0"
DEFAULT_SOURCE_ID = "e1129000-0000-4000-8000-000000000852"
DOCUMENTATION_READ_AT = "2026-12-07T00:00:00Z"
MAX_STS_SESSION_DURATION_SECONDS = 3600

#: Pinned official cloud provider metadata and read-only API references (checked 2026-12-07 UTC).
PINNED_REFERENCES: dict[str, str] = {
    "aws_imds_v2": "https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html",
    "aws_sts_get_caller_identity": "https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html",
    "aws_ec2_describe_instances": "https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeInstances.html",
    "aws_ec2_describe_regions": "https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeRegions.html",
    "aws_iam_least_privilege": "https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html#grant-least-privilege",
    "azure_imds": "https://learn.microsoft.com/en-us/azure/virtual-machines/instance-metadata-service",
    "azure_arm_vm_list": "https://learn.microsoft.com/en-us/rest/api/compute/virtual-machines/list-all",
    "gcp_metadata_server": "https://cloud.google.com/compute/docs/metadata/overview",
    "gcp_compute_instances_list": "https://cloud.google.com/compute/docs/reference/rest/v1/instances/aggregatedList",
}

#: Project platform matrix baseline (remains not-yet-verified offline).
PROJECT_PLATFORM_ROW: dict[str, Any] = {
    "platform_matrix_name": "Cloud-hosted infrastructure",
    "os_arch": "cloud/provider-api",
    "matrix_status": "not-yet-verified",
    "evidence": None,
}

#: Independent per-provider cloud profiles; never inherit verification parity across providers.
CLOUD_PROVIDER_PROFILES: dict[str, dict[str, Any]] = {
    "aws": {
        "display_name": "AWS",
        "matrix_platform": "Cloud-hosted infrastructure",
        "os_arch": "cloud/aws-api",
        "metadata_provider": "aws_imds:imds_v2",
        "required_metadata_mode": "imds_v2_session_token",
        "account_id_label": "account_id",
        "account_id_regex": r"^\d{12}$",
        "region_regex": r"^[a-z]{2}(?:-gov)?-[a-z]+-\d+$",
        "matrix_status": "not-yet-verified",
    },
    "azure": {
        "display_name": "Azure",
        "matrix_platform": "Cloud-hosted infrastructure",
        "os_arch": "cloud/azure-api",
        "metadata_provider": "azure_imds:instance_metadata_v2021",
        "required_metadata_mode": "imds_metadata_true_header",
        "account_id_label": "subscription_id",
        "account_id_regex": r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$",
        "region_regex": r"^[a-z][a-z0-9]{2,30}$",
        "matrix_status": "not-yet-verified",
    },
    "gcp": {
        "display_name": "GCP",
        "matrix_platform": "Cloud-hosted infrastructure",
        "os_arch": "cloud/gcp-api",
        "metadata_provider": "gcp_metadata:metadata_v1",
        "required_metadata_mode": "metadata_flavor_google_header",
        "account_id_label": "project_id",
        "account_id_regex": r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$",
        "region_regex": r"^[a-z]+-[a-z]+\d+$",
        "matrix_status": "not-yet-verified",
    },
}


@dataclass(frozen=True)
class ProviderTargetSpec:
    """Allowlisted read-only cloud metadata or least-privilege API target."""

    provider_profile: str
    provider: str
    target: str
    category: str  # "metadata" | "identity" | "scope" | "compute" | "capability_probe"
    least_privilege: str
    allowed_fields: frozenset[str]
    suppressed_fields: frozenset[str]
    standard_expectation: str
    notes: str


APPROVED_PROVIDER_TARGETS: tuple[ProviderTargetSpec, ...] = (
    ProviderTargetSpec(
        provider_profile="aws",
        provider="aws_imds",
        target="imds_v2",
        category="metadata",
        least_privilege="imds_v2_session_token_readonly",
        allowed_fields=frozenset(
            {
                "instance_id",
                "instance_type",
                "architecture",
                "region",
                "availability_zone",
                "account_id",
                "image_id",
                "os_family",
                "os_name",
                "os_version",
                "virtualization_type",
                "hypervisor",
                "metadata_version",
            }
        ),
        suppressed_fields=frozenset(
            {"private_ip", "public_ip", "mac_address", "hostname", "iam_role_credentials"}
        ),
        standard_expectation="observed_or_unavailable",
        notes="Session-token-backed IMDSv2 read-only instance identity and placement; IMDSv1 rejected.",
    ),
    ProviderTargetSpec(
        provider_profile="aws",
        provider="aws_sts",
        target="GetCallerIdentity",
        category="identity",
        least_privilege="sts:GetCallerIdentity",
        allowed_fields=frozenset(
            {"account_id", "arn", "principal_type", "assumed_role_name", "role_session_name", "user_id"}
        ),
        suppressed_fields=frozenset({"access_key_id", "session_token"}),
        standard_expectation="observed",
        notes="Validates active account_id and assumed-role ARN without privilege elevation.",
    ),
    ProviderTargetSpec(
        provider_profile="aws",
        provider="aws_ec2",
        target="DescribeRegions",
        category="scope",
        least_privilege="ec2:DescribeRegions",
        allowed_fields=frozenset({"regions"}),
        suppressed_fields=frozenset(),
        standard_expectation="observed",
        notes="Enumerates region opt-in status to distinguish opted-in vs disabled regions.",
    ),
    ProviderTargetSpec(
        provider_profile="aws",
        provider="aws_ec2",
        target="DescribeInstances",
        category="compute",
        least_privilege="ec2:DescribeInstances",
        allowed_fields=frozenset({"instances"}),
        suppressed_fields=frozenset(),
        standard_expectation="observed",
        notes="Read-only compute instance inventory scoped to authorized account and region(s).",
    ),
    ProviderTargetSpec(
        provider_profile="aws",
        provider="aws_iam",
        target="GetAccountSummary",
        category="capability_probe",
        least_privilege="iam:GetAccountSummary",
        allowed_fields=frozenset({"account_mfa_enabled", "roles_count", "policies_count"}),
        suppressed_fields=frozenset(),
        standard_expectation="denied_or_observed",
        notes="Often denied under least-privilege inventory role; retained explicitly as denied.",
    ),
    ProviderTargetSpec(
        provider_profile="azure",
        provider="azure_imds",
        target="instance_metadata_v2021",
        category="metadata",
        least_privilege="imds_metadata_true_header",
        allowed_fields=frozenset(
            {
                "vm_id",
                "vm_size",
                "architecture",
                "location",
                "zone",
                "subscription_id",
                "resource_group",
                "image_id",
                "os_family",
                "os_name",
                "os_version",
                "metadata_version",
            }
        ),
        suppressed_fields=frozenset({"private_ip", "public_ip", "mac_address", "hostname"}),
        standard_expectation="observed_or_unavailable",
        notes="Azure IMDS read-only compute metadata requiring Metadata:true; absent outside VM.",
    ),
    ProviderTargetSpec(
        provider_profile="azure",
        provider="azure_arm_compute",
        target="VirtualMachines_List",
        category="compute",
        least_privilege="Microsoft.Compute/virtualMachines/read",
        allowed_fields=frozenset({"instances"}),
        suppressed_fields=frozenset(),
        standard_expectation="observed",
        notes="Read-only Azure Reader-scoped VM inventory within declared subscription and region(s).",
    ),
    ProviderTargetSpec(
        provider_profile="azure",
        provider="azure_arm_auth",
        target="RoleAssignments_List",
        category="capability_probe",
        least_privilege="Microsoft.Authorization/roleAssignments/read",
        allowed_fields=frozenset({"role_assignments_count", "scoped_reader_verified"}),
        suppressed_fields=frozenset(),
        standard_expectation="denied_or_observed",
        notes="Authorization enumeration often denied to scoped Reader; retained as denied.",
    ),
    ProviderTargetSpec(
        provider_profile="gcp",
        provider="gcp_metadata",
        target="metadata_v1",
        category="metadata",
        least_privilege="metadata_flavor_google_header",
        allowed_fields=frozenset(
            {
                "instance_id",
                "machine_type",
                "architecture",
                "region",
                "zone",
                "project_id",
                "image_id",
                "os_family",
                "os_name",
                "os_version",
                "metadata_version",
            }
        ),
        suppressed_fields=frozenset(
            {"private_ip", "public_ip", "mac_address", "hostname", "service_account_token"}
        ),
        standard_expectation="observed_or_unavailable",
        notes="GCP metadata read requiring Metadata-Flavor:Google; token endpoints excluded.",
    ),
    ProviderTargetSpec(
        provider_profile="gcp",
        provider="gcp_compute",
        target="Instances_AggregatedList",
        category="compute",
        least_privilege="compute.instances.list",
        allowed_fields=frozenset({"instances"}),
        suppressed_fields=frozenset(),
        standard_expectation="observed",
        notes="Read-only Compute Viewer inventory scoped to authorized GCP project and region(s).",
    ),
    ProviderTargetSpec(
        provider_profile="gcp",
        provider="gcp_iam",
        target="ServiceAccounts_List",
        category="capability_probe",
        least_privilege="iam.serviceAccounts.list",
        allowed_fields=frozenset({"service_accounts_count", "read_only_scoped"}),
        suppressed_fields=frozenset(),
        standard_expectation="denied_or_observed",
        notes="Optional IAM read probe; denied when viewer lacks iam.serviceAccounts.list.",
    ),
)

APPROVED_PROVIDER_INDEX: dict[tuple[str, str], ProviderTargetSpec] = {
    (spec.provider, spec.target): spec for spec in APPROVED_PROVIDER_TARGETS
}

APPROVED_PROVIDERS: frozenset[str] = frozenset(spec.provider for spec in APPROVED_PROVIDER_TARGETS)

#: Allowed fields on each normalized cloud instance item inside compute API lists.
ALLOWED_INSTANCE_FIELDS: frozenset[str] = frozenset(
    {
        "instance_id",
        "vm_id",
        "account_id",
        "subscription_id",
        "project_id",
        "region",
        "location",
        "availability_zone",
        "zone",
        "instance_type",
        "vm_size",
        "machine_type",
        "architecture",
        "hypervisor",
        "virtualization_type",
        "image_id",
        "os_family",
        "os_name",
        "os_version",
        "state",
    }
)

SUPPRESSED_INSTANCE_FIELDS: frozenset[str] = frozenset(
    {
        "private_ip",
        "public_ip",
        "mac_address",
        "hostname",
        "dns_name",
        "vpc_id",
        "subnet_id",
        "iam_instance_profile_credentials",
    }
)

#: Providers and endpoints explicitly forbidden under passive least-privilege cloud policy.
FORBIDDEN_PROVIDERS: frozenset[str] = frozenset(
    {
        "aws_imds_v1",
        "imds_v1",
        "imds_credential_extract",
        "aws_ec2_run_instances",
        "aws_ec2_terminate",
        "aws_ssm_send_command",
        "azure_vm_start",
        "azure_vm_delete",
        "gcp_compute_insert",
        "gcp_compute_delete",
        "terraform_apply",
        "cloud_shell_exec",
        "ssh_probe",
        "powershell_exec",
    }
)

#: Passive Phase 1 violations: compute execution, resource mutation, or escalation verbs fail closed.
PASSIVE_VIOLATION_KEYS: frozenset[str] = frozenset(
    {
        "compute_opt_in",
        "start_compute",
        "attach_project",
        "workload",
        "benchmark",
        "run_instances",
        "terminate_instance",
        "stop_instance",
        "start_instance",
        "reboot_instance",
        "create_role",
        "attach_policy",
        "escalate_role",
        "assume_admin_role",
        "ssm_send_command",
        "cloud_shell_exec",
        "terraform_apply",
        "request_elevation",
        "execute_shell",
        "device_control",
    }
)

#: Role/policy strings that violate least-privilege read-only assumptions.
OVERPRIVILEGED_ROLE_MARKERS: tuple[str, ...] = (
    "administratoraccess",
    "poweruseraccess",
    "iamfullaccess",
    "user access administrator",
    "roles/owner",
    "roles/editor",
    "roles/iam.securityadmin",
    "*:*",
)

#: Unit/account/network identifiers suppressed from shared hardware_catalog and software_catalog.
SUPPRESSED_UNIT_KEYS: frozenset[str] = frozenset(
    {
        "private_ip",
        "public_ip",
        "mac_address",
        "mac_addresses",
        "hostname",
        "host_name",
        "dns_name",
        "dns_hostname",
        "vpc_id",
        "subnet_id",
        "iam_role_credentials",
        "iam_instance_profile_credentials",
        "access_key_id",
        "service_account_token",
        "serial_number",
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
        "session_token",
        "aws_secret_access_key",
        "aws_session_token",
        "private_key",
        "service_account_key",
        "bearer_token",
        "imds_token",
        "credentials",
    }
)

#: Unit, tenant, account, and network keys forbidden from entering shared catalogs.
FORBIDDEN_CATALOG_UNIT_KEYS: frozenset[str] = frozenset(
    {
        "device_id",
        "device_uuid",
        "tenant_id",
        "user_id",
        "account_id",
        "subscription_id",
        "project_id",
        "instance_id",
        "vm_id",
        "arn",
        "role_arn",
        "private_ip",
        "public_ip",
        "vpc_id",
        "subnet_id",
        "mac_address",
        "hostname",
        "computer_name",
        "serial_number",
        "raw_value",
        "raw_payload",
        "resource_group",
        "scope_account",
    }
)

CLOUD_ARCH_ALIASES: dict[str, tuple[str, int | None]] = {
    "x86_64": ("x86_64", 64),
    "x86-64": ("x86_64", 64),
    "amd64": ("x86_64", 64),
    "x64": ("x86_64", 64),
    "arm64": ("arm64", 64),
    "aarch64": ("arm64", 64),
    "arm64_mac": ("arm64", 64),
    "i386": ("x86_32", 32),
    "x86_32": ("x86_32", 32),
    "noarch": ("noarch", None),
}

UNSUPPORTED_ARCH_LABELS: frozenset[str] = frozenset(
    {"riscv64", "ppc64le", "s390x", "sparc64", "mips64"}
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


def normalize_cloud_arch(raw_arch: Any) -> dict[str, Any]:
    """Normalize a cloud instance architecture label conservatively without inference."""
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
            "raw": None,
            "canonical_id": "unknown",
            "bits": None,
            "resolution": "unknown",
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
    if key in CLOUD_ARCH_ALIASES:
        canonical_id, bits = CLOUD_ARCH_ALIASES[key]
        return {
            "raw": raw_arch,
            "canonical_id": canonical_id,
            "bits": bits,
            "resolution": "exact" if key == canonical_id else "alias",
            "inferred": False,
        }
    return {
        "raw": raw_arch,
        "canonical_id": "opaque",
        "bits": None,
        "resolution": "opaque",
        "inferred": False,
    }


def validate_account_id_for_provider(provider_profile: str, account_id: Any) -> bool:
    """Return True if account/subscription/project ID matches the provider's format."""
    profile = CLOUD_PROVIDER_PROFILES.get(provider_profile)
    if profile is None or not isinstance(account_id, str):
        return False
    return re.fullmatch(profile["account_id_regex"], account_id.strip()) is not None


def validate_region_for_provider(provider_profile: str, region: Any) -> bool:
    """Return True if region matches the declared cloud provider's naming syntax."""
    profile = CLOUD_PROVIDER_PROFILES.get(provider_profile)
    if profile is None or not isinstance(region, str):
        return False
    return re.fullmatch(profile["region_regex"], region.strip()) is not None


def derive_region_from_zone(provider_profile: str, zone: Any) -> str | None:
    """Conservatively derive parent region from an availability zone when unambiguous."""
    if not isinstance(zone, str) or not zone.strip():
        return None
    cleaned = zone.strip()
    if provider_profile == "aws":
        m = re.fullmatch(r"([a-z]{2}(?:-gov)?-[a-z]+-\d+)[a-z]", cleaned)
        return m.group(1) if m else None
    if provider_profile == "gcp":
        m = re.fullmatch(r"([a-z]+-[a-z]+\d+)-[a-z]", cleaned)
        return m.group(1) if m else None
    return None


def validate_assumed_role(
    assumed_role: Any,
    *,
    provider_profile: str,
    declared_account_id: str,
) -> tuple[str, dict[str, Any] | None]:
    """Validate an assumed role / least-privilege identity specification.

    Returns ``(status_code, error_dict_or_none)`` where ``status_code`` is one of
    ``"validated"``, ``"denied"``, ``"expired"``, ``"overprivileged_rejected"``,
    ``"account_mismatch"``, ``"malformed"``, or ``"unknown"``.
    """
    if not isinstance(assumed_role, Mapping):
        return "malformed", {
            "code": "malformed_assumed_role",
            "path": "assumed_role",
            "detail": "assumed_role must be a mapping",
        }

    role_status = str(assumed_role.get("status", "active")).strip().lower()
    if role_status in ("denied", "access_denied"):
        return "denied", None
    if role_status in ("expired", "expired_token"):
        return "expired", None
    if role_status == "unknown":
        return "unknown", None
    if role_status != "active":
        return "malformed", {
            "code": "invalid_assumed_role_status",
            "path": "assumed_role.status",
            "detail": f"Unsupported assumed_role status {role_status!r}",
        }

    principal = str(assumed_role.get("principal_arn_or_id", "")).strip()
    role_name = str(assumed_role.get("role_name", "")).strip()
    policy_names = assumed_role.get("attached_policies", [])
    if not isinstance(policy_names, list):
        return "malformed", {
            "code": "malformed_assumed_role_policies",
            "path": "assumed_role.attached_policies",
            "detail": "attached_policies must be a list",
        }

    if assumed_role.get("elevation_requested") is True:
        return "overprivileged_rejected", {
            "code": "escalation_forbidden",
            "path": "assumed_role.elevation_requested",
            "detail": "Role assumption must not request privilege elevation",
        }

    if assumed_role.get("read_only_scoped") is not True:
        return "overprivileged_rejected", {
            "code": "overprivileged_role_rejected",
            "path": "assumed_role.read_only_scoped",
            "detail": "Assumed role must declare read_only_scoped=true",
        }

    principal_lower = principal.lower()
    role_lower = role_name.lower()
    if principal_lower.endswith(":root") or role_lower == "root":
        return "overprivileged_rejected", {
            "code": "root_principal_forbidden",
            "path": "assumed_role.principal_arn_or_id",
            "detail": "Root account principal is forbidden for cloud inventory",
        }

    for marker in OVERPRIVILEGED_ROLE_MARKERS:
        if marker in principal_lower or marker in role_lower:
            return "overprivileged_rejected", {
                "code": "overprivileged_role_rejected",
                "path": "assumed_role.role_name",
                "detail": f"Over-privileged role marker {marker!r} is forbidden",
            }
    for pol in policy_names:
        pol_lower = str(pol).strip().lower()
        if any(m in pol_lower for m in OVERPRIVILEGED_ROLE_MARKERS) or pol_lower in (
            "owner",
            "contributor",
            "admin",
        ):
            return "overprivileged_rejected", {
                "code": "overprivileged_role_rejected",
                "path": "assumed_role.attached_policies",
                "detail": f"Over-privileged policy {pol!r} is forbidden",
            }

    duration = assumed_role.get("session_duration_seconds")
    if duration is not None:
        if (
            isinstance(duration, bool)
            or not isinstance(duration, int)
            or duration <= 0
            or duration > MAX_STS_SESSION_DURATION_SECONDS
        ):
            return "overprivileged_rejected", {
                "code": "session_duration_exceeds_bound",
                "path": "assumed_role.session_duration_seconds",
                "detail": (
                    f"Assumed-role session duration must be 1..{MAX_STS_SESSION_DURATION_SECONDS}s"
                ),
            }

    role_account = str(assumed_role.get("account_id", "")).strip()
    if role_account and role_account != declared_account_id:
        return "account_mismatch", {
            "code": "assumed_role_account_mismatch",
            "path": "assumed_role.account_id",
            "detail": (
                f"Assumed role account {role_account!r} does not match declared scope "
                f"{declared_account_id!r}"
            ),
        }

    if provider_profile == "aws" and principal:
        aws_arn_match = re.match(r"^arn:aws(?:-us-gov|-cn)?:(?:sts|iam)::(\d{12}):", principal)
        if aws_arn_match and aws_arn_match.group(1) != declared_account_id:
            return "account_mismatch", {
                "code": "assumed_role_account_mismatch",
                "path": "assumed_role.principal_arn_or_id",
                "detail": "AWS role ARN account segment mismatches declared account_scope",
            }

    return "validated", None


def classify_provider_target(
    provider: str,
    target: str,
    *,
    provider_profile: str | None = None,
) -> tuple[str, ProviderTargetSpec | None]:
    """Classify a ``(provider, target)`` pair as ``approved``, ``forbidden``, or ``unlisted``."""
    if provider in FORBIDDEN_PROVIDERS or target in FORBIDDEN_PROVIDERS:
        return "forbidden", None
    spec = APPROVED_PROVIDER_INDEX.get((provider, target))
    if spec is not None:
        if provider_profile is not None and spec.provider_profile != provider_profile:
            return "cross_provider_mismatch", None
        return "approved", spec
    if provider in APPROVED_PROVIDERS:
        return "unlisted_target", None
    return "unlisted_provider", None


def render_provider_policy_table() -> str:
    """Render the deterministic Markdown table of approved cloud providers."""
    lines = [
        "| Cloud | Provider | Target | Category | Least Privilege | Standard Expectation |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for spec in APPROVED_PROVIDER_TARGETS:
        lines.append(
            f"| `{spec.provider_profile}` | `{spec.provider}` | `{spec.target}` | `{spec.category}` "
            f"| `{spec.least_privilege}` | `{spec.standard_expectation}` |"
        )
    return "\n".join(lines)


def render_cloud_profile_table() -> str:
    """Render the deterministic Markdown table of independent cloud provider profiles."""
    lines = [
        "| Profile | Display Name | `os_arch` | Metadata Surface | Account ID Label | Matrix Status |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for profile_id, info in CLOUD_PROVIDER_PROFILES.items():
        lines.append(
            f"| `{profile_id}` | `{info['display_name']}` | `{info['os_arch']}` "
            f"| `{info['metadata_provider']}` | `{info['account_id_label']}` | `{info['matrix_status']}` |"
        )
    return "\n".join(lines)
