"""Policy and allowlist definitions for container inventory (Python 3.12+ stdlib only).

Implements the policy surface for ``UAD-E11-WP27-T01`` (#850, parent ``UAD-E11-WP27`` #830):
- Approved read-only container inventory providers across ``containerd_cri_ro``,
  ``podman_rootless_ro``, ``docker_rootless_ro``, ``oci_runtime_bundle_ro``,
  ``container_proc_cgroup_ro``, and restricted ``docker_socket_privileged``.
- Strict structural separation across three distinct domains:
  1. Container namespace context (runtime/k8s namespace, Linux namespace isolation,
     cgroup scope, rootless flag, minimized container/sandbox refs).
  2. OCI image metadata (immutable ``sha256:`` digest, image ref, media type,
     image OS/architecture/ABI mode, unit-free OCI annotations).
  3. Bounded host context (observation vantage, ``opaque_isolated`` vs
     ``runtime_reported_partial`` host visibility, zero host hardware inference).
- Minimized identifiers, unit/host identifier suppression, explicit provider state
  retention (``observed``, ``observed_empty``, ``partial``, ``denied``, ``unavailable``,
  ``conflicting``, ``unsupported``, ``malformed``), passive Phase 1 fail-closed
  boundaries (ADR 0002), and three-collection isolation.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from typing import Any

CONTRACT_ID = "UAD-E11-WP27-T01"
PARENT_WORK_ITEM = "UAD-E11-WP27"
ISSUE_NUMBER = 850
PARENT_ISSUE_NUMBER = 830
COLLECTOR_VERSION = "container-inventory-collector-1.0.0"
SCHEMA_VERSION = "1.0.0"
DEFAULT_SOURCE_ID = "e1127000-0000-4000-8000-000000000850"
DOCUMENTATION_READ_AT = "2026-12-07T00:00:00Z"

#: Pinned OCI / runtime / Kubernetes read-only reference documentation (checked 2026-12-07 UTC).
PINNED_REFERENCES: dict[str, str] = {
    "oci_image_spec": "https://github.com/opencontainers/image-spec/blob/main/spec.md",
    "oci_image_annotations": "https://github.com/opencontainers/image-spec/blob/main/annotations.md",
    "oci_runtime_spec": "https://github.com/opencontainers/runtime-spec/blob/main/config.md",
    "oci_linux_namespaces": "https://github.com/opencontainers/runtime-spec/blob/main/config-linux.md",
    "containerd_cri_api": "https://github.com/containerd/containerd/blob/main/docs/cri/architecture.md",
    "podman_rootless": "https://docs.podman.io/en/latest/markdown/podman-system-info.1.html",
    "linux_namespaces_man": "https://man7.org/linux/man-pages/man7/namespaces.7.html",
    "linux_cgroups_man": "https://man7.org/linux/man-pages/man7/cgroups.7.html",
}

#: Project platform matrix baseline (remains not-yet-verified offline).
PROJECT_PLATFORM_ROW: dict[str, Any] = {
    "platform_matrix_name": "Containers",
    "evaluation": "Namespace and image, independently from host scope",
    "matrix_status": "not-yet-verified",
    "evidence": None,
}

#: Independent container observation scope profiles; never claim host-wide parity.
CONTAINER_SCOPE_PROFILES: dict[str, dict[str, Any]] = {
    "containerd-cri-namespace": {
        "profile_id": "containerd-cri-namespace",
        "platform_matrix_name": "Containers",
        "observation_vantage": "unprivileged_runtime_socket_ro",
        "coverage_scope": "runtime_namespace_scoped",
        "host_visibility_default": "runtime_reported_partial",
        "rootless_required": False,
        "host_wide_coverage_claimed": False,
        "matrix_status": "not-yet-verified",
    },
    "podman-rootless-namespace": {
        "profile_id": "podman-rootless-namespace",
        "platform_matrix_name": "Containers",
        "observation_vantage": "rootless_user_socket_ro",
        "coverage_scope": "container_namespace_scoped",
        "host_visibility_default": "runtime_reported_partial",
        "rootless_required": True,
        "host_wide_coverage_claimed": False,
        "matrix_status": "not-yet-verified",
    },
    "docker-rootless-namespace": {
        "profile_id": "docker-rootless-namespace",
        "platform_matrix_name": "Containers",
        "observation_vantage": "rootless_user_socket_ro",
        "coverage_scope": "container_namespace_scoped",
        "host_visibility_default": "runtime_reported_partial",
        "rootless_required": True,
        "host_wide_coverage_claimed": False,
        "matrix_status": "not-yet-verified",
    },
    "inside-container-opaque-host": {
        "profile_id": "inside-container-opaque-host",
        "platform_matrix_name": "Containers",
        "observation_vantage": "inside_container",
        "coverage_scope": "container_namespace_scoped",
        "host_visibility_default": "opaque_isolated",
        "rootless_required": False,
        "host_wide_coverage_claimed": False,
        "matrix_status": "not-yet-verified",
    },
}


@dataclass(frozen=True)
class ContainerProviderSpec:
    """Allowlisted read-only container inventory provider and target scope."""

    provider: str
    target: str
    category: str  # "namespace" | "image" | "host_context"
    least_privilege: str
    allowed_fields: frozenset[str]
    suppressed_fields: frozenset[str]
    unprivileged_expectation: str
    notes: str


APPROVED_PROVIDER_TARGETS: tuple[ContainerProviderSpec, ...] = (
    ContainerProviderSpec(
        provider="containerd_cri_ro",
        target="containers_list_ro",
        category="namespace",
        least_privilege="read_only_cri_status_scope",
        allowed_fields=frozenset(
            {
                "container_id",
                "sandbox_id",
                "runtime_namespace",
                "k8s_namespace",
                "state",
                "image_ref",
                "image_digest",
                "namespace_isolation",
                "cgroup_scope",
                "rootless",
            }
        ),
        suppressed_fields=frozenset(
            {
                "container_id",
                "sandbox_id",
                "pod_name",
                "container_name",
                "mount_source_host_path",
                "container_ip",
                "process_environ",
            }
        ),
        unprivileged_expectation="observed",
        notes="Read-only CRI container list retaining namespace scope while minimizing IDs.",
    ),
    ContainerProviderSpec(
        provider="containerd_cri_ro",
        target="images_list_ro",
        category="image",
        least_privilege="read_only_cri_image_scope",
        allowed_fields=frozenset(
            {
                "image_digest",
                "image_ref",
                "oci_media_type",
                "image_os",
                "image_arch",
                "image_variant",
                "layer_count",
                "oci_labels",
            }
        ),
        suppressed_fields=frozenset({"pull_secret_ref", "registry_credentials"}),
        unprivileged_expectation="observed",
        notes="Read-only CRI image list; immutable digest and OCI platform metadata only.",
    ),
    ContainerProviderSpec(
        provider="containerd_cri_ro",
        target="runtime_version_ro",
        category="host_context",
        least_privilege="read_only_cri_version_scope",
        allowed_fields=frozenset(
            {
                "runtime_name",
                "runtime_version",
                "runtime_api_version",
                "host_os",
                "host_arch",
                "kernel_release",
                "cgroup_driver",
            }
        ),
        suppressed_fields=frozenset({"node_name", "hostname", "machine_id", "host_ip"}),
        unprivileged_expectation="observed",
        notes="Read-only runtime version/host OS-arch summary; host unit IDs suppressed.",
    ),
    ContainerProviderSpec(
        provider="podman_rootless_ro",
        target="containers_ps_ro",
        category="namespace",
        least_privilege="rootless_user_socket_read_only",
        allowed_fields=frozenset(
            {
                "container_id",
                "runtime_namespace",
                "k8s_namespace",
                "state",
                "image_ref",
                "image_digest",
                "namespace_isolation",
                "cgroup_scope",
                "rootless",
            }
        ),
        suppressed_fields=frozenset(
            {"container_id", "container_name", "mount_source_host_path", "container_ip"}
        ),
        unprivileged_expectation="observed",
        notes="Rootless Podman read-only container list scoped to current user namespace.",
    ),
    ContainerProviderSpec(
        provider="podman_rootless_ro",
        target="images_inspect_ro",
        category="image",
        least_privilege="rootless_user_socket_read_only",
        allowed_fields=frozenset(
            {
                "image_digest",
                "image_ref",
                "oci_media_type",
                "image_os",
                "image_arch",
                "image_variant",
                "layer_count",
                "oci_labels",
            }
        ),
        suppressed_fields=frozenset({"registry_auth_file"}),
        unprivileged_expectation="observed",
        notes="Rootless Podman read-only image inspect metadata.",
    ),
    ContainerProviderSpec(
        provider="podman_rootless_ro",
        target="system_info_ro",
        category="host_context",
        least_privilege="rootless_user_socket_read_only",
        allowed_fields=frozenset(
            {
                "runtime_name",
                "runtime_version",
                "host_os",
                "host_arch",
                "kernel_release",
                "cgroup_driver",
                "rootless",
            }
        ),
        suppressed_fields=frozenset({"hostname", "host_ip", "machine_id", "user_home_path"}),
        unprivileged_expectation="observed",
        notes="Rootless Podman read-only system info without host serial or hostname.",
    ),
    ContainerProviderSpec(
        provider="docker_rootless_ro",
        target="containers_json_ro",
        category="namespace",
        least_privilege="rootless_user_socket_read_only",
        allowed_fields=frozenset(
            {
                "container_id",
                "runtime_namespace",
                "state",
                "image_ref",
                "image_digest",
                "namespace_isolation",
                "cgroup_scope",
                "rootless",
            }
        ),
        suppressed_fields=frozenset(
            {"container_id", "container_name", "mount_source_host_path", "container_ip"}
        ),
        unprivileged_expectation="observed_or_unavailable",
        notes="Rootless Docker Engine read-only GET /containers/json.",
    ),
    ContainerProviderSpec(
        provider="docker_rootless_ro",
        target="images_json_ro",
        category="image",
        least_privilege="rootless_user_socket_read_only",
        allowed_fields=frozenset(
            {
                "image_digest",
                "image_ref",
                "oci_media_type",
                "image_os",
                "image_arch",
                "image_variant",
                "layer_count",
                "oci_labels",
            }
        ),
        suppressed_fields=frozenset(),
        unprivileged_expectation="observed_or_unavailable",
        notes="Rootless Docker Engine read-only GET /images/json.",
    ),
    ContainerProviderSpec(
        provider="docker_rootless_ro",
        target="info_ro",
        category="host_context",
        least_privilege="rootless_user_socket_read_only",
        allowed_fields=frozenset(
            {
                "runtime_name",
                "runtime_version",
                "host_os",
                "host_arch",
                "kernel_release",
                "cgroup_driver",
                "rootless",
            }
        ),
        suppressed_fields=frozenset({"hostname", "host_ip", "machine_id", "daemon_node_id"}),
        unprivileged_expectation="observed_or_unavailable",
        notes="Rootless Docker Engine read-only GET /info.",
    ),
    ContainerProviderSpec(
        provider="oci_runtime_bundle_ro",
        target="config_json_ro",
        category="namespace",
        least_privilege="unprivileged_bundle_read_only",
        allowed_fields=frozenset(
            {
                "container_id",
                "runtime_namespace",
                "state",
                "image_ref",
                "image_digest",
                "namespace_isolation",
                "cgroup_scope",
                "rootless",
            }
        ),
        suppressed_fields=frozenset(
            {"container_id", "mount_source_host_path", "process_environ", "process_cmdline"}
        ),
        unprivileged_expectation="observed",
        notes="Read-only OCI runtime bundle config.json namespace/cgroup boundary.",
    ),
    ContainerProviderSpec(
        provider="oci_runtime_bundle_ro",
        target="image_manifest_ro",
        category="image",
        least_privilege="unprivileged_bundle_read_only",
        allowed_fields=frozenset(
            {
                "image_digest",
                "image_ref",
                "oci_media_type",
                "image_os",
                "image_arch",
                "image_variant",
                "layer_count",
                "oci_labels",
            }
        ),
        suppressed_fields=frozenset(),
        unprivileged_expectation="observed",
        notes="Read-only OCI image manifest/index metadata.",
    ),
    ContainerProviderSpec(
        provider="container_proc_cgroup_ro",
        target="self_cgroup_ns_ro",
        category="host_context",
        least_privilege="inside_container_self_proc_read",
        allowed_fields=frozenset(
            {
                "observation_vantage",
                "host_visibility",
                "cgroup_scope",
                "namespace_isolation",
                "host_os",
                "host_arch",
                "kernel_release",
                "runtime_name",
                "runtime_version",
            }
        ),
        suppressed_fields=frozenset({"hostname", "machine_id", "host_ip", "process_environ"}),
        unprivileged_expectation="observed",
        notes="Inside-container /proc/self/cgroup & ns read; host hardware remains opaque.",
    ),
    ContainerProviderSpec(
        provider="docker_socket_privileged",
        target="daemon_host_root_sock",
        category="host_context",
        least_privilege="root_equivalent_daemon_socket",
        allowed_fields=frozenset({"runtime_name", "runtime_version", "host_os", "host_arch"}),
        suppressed_fields=frozenset({"hostname", "host_ip", "machine_id", "daemon_node_id"}),
        unprivileged_expectation="denied",
        notes="Root-equivalent host daemon socket; denied without privilege escalation.",
    ),
)

APPROVED_PROVIDER_INDEX: dict[tuple[str, str], ContainerProviderSpec] = {
    (spec.provider, spec.target): spec for spec in APPROVED_PROVIDER_TARGETS
}

APPROVED_PROVIDERS: frozenset[str] = frozenset(spec.provider for spec in APPROVED_PROVIDER_TARGETS)

#: Providers and probes explicitly forbidden under passive container discovery.
FORBIDDEN_PROVIDERS: frozenset[str] = frozenset(
    {
        "docker_exec",
        "crictl_exec",
        "kubectl_exec",
        "nsenter_host",
        "chroot_host_fs",
        "docker_cp_write",
        "container_attach_tty",
        "host_proc_environ_dump",
        "privileged_daemon_socket_rw",
        "registry_push",
        "k8s_secret_dump",
        "raw_overlayfs_host_scrape",
    }
)

#: Passive Phase 1 violations: compute, lifecycle mutation, exec, or escalation fail closed.
PASSIVE_VIOLATION_KEYS: frozenset[str] = frozenset(
    {
        "compute_opt_in",
        "start_compute",
        "attach_project",
        "workload",
        "benchmark",
        "start_container",
        "stop_container",
        "restart_container",
        "kill_container",
        "remove_container",
        "pause_container",
        "exec_command",
        "pull_image",
        "push_image",
        "mutate_namespace",
        "request_elevation",
        "privileged_mode",
        "host_pid_escape",
        "device_control",
    }
)

#: Unit, host, and runtime identifiers suppressed from normalized values and shared catalogs.
SUPPRESSED_UNIT_KEYS: frozenset[str] = frozenset(
    {
        "container_id",
        "raw_container_id",
        "sandbox_id",
        "pod_uid",
        "pod_name",
        "container_name",
        "hostname",
        "host_name",
        "node_name",
        "machine_id",
        "daemon_node_id",
        "serial_number",
        "host_ip",
        "container_ip",
        "mac_address",
        "mount_source_host_path",
        "user_home_path",
        "process_environ",
        "process_cmdline",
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
        "registry_token",
        "pull_secret",
        "docker_auth_config",
        "private_key",
        "passphrase",
        "bearer_token",
        "credentials",
    }
)

#: Unit/host keys forbidden from entering software_catalog or hardware_catalog.
FORBIDDEN_CATALOG_UNIT_KEYS: frozenset[str] = frozenset(
    {
        "device_id",
        "device_uuid",
        "tenant_id",
        "user_id",
        "container_id",
        "minimized_container_ref",
        "sandbox_id",
        "minimized_sandbox_ref",
        "pod_uid",
        "pod_name",
        "container_name",
        "runtime_namespace",
        "k8s_namespace",
        "hostname",
        "node_name",
        "machine_id",
        "serial_number",
        "host_ip",
        "container_ip",
        "mac_address",
        "mount_source_host_path",
        "raw_value",
        "raw_payload",
    }
)

#: Allowlisted unit-free OCI image annotation/label keys safe for catalog projection.
ALLOWED_OCI_LABEL_KEYS: frozenset[str] = frozenset(
    {
        "org.opencontainers.image.title",
        "org.opencontainers.image.version",
        "org.opencontainers.image.vendor",
        "org.opencontainers.image.licenses",
        "org.opencontainers.image.source",
    }
)

#: OCI / Docker architecture normalization map.
CONTAINER_ARCH_ALIASES: dict[str, tuple[str, int | None]] = {
    "amd64": ("x86_64", 64),
    "x86_64": ("x86_64", 64),
    "x86-64": ("x86_64", 64),
    "x64": ("x86_64", 64),
    "arm64": ("arm64", 64),
    "aarch64": ("arm64", 64),
    "arm": ("arm32", 32),
    "armhf": ("arm32", 32),
    "armv7l": ("arm32", 32),
    "386": ("x86_32", 32),
    "i386": ("x86_32", 32),
    "x86_32": ("x86_32", 32),
    "noarch": ("noarch", None),
    "all": ("noarch", None),
    "any": ("noarch", None),
}

UNSUPPORTED_CONTAINER_ARCHES: frozenset[str] = frozenset(
    {"s390x", "ppc64le", "riscv64", "mips64le", "loong64"}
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

VALID_HOST_VISIBILITIES: frozenset[str] = frozenset(
    {"opaque_isolated", "runtime_reported_partial", "unknown"}
)


def minimize_identifier(raw_value: str | None, *, prefix: str = "cid") -> str | None:
    """Return a deterministic, non-reversible minimized identifier reference.

    Raw container/sandbox IDs are never propagated into ``normalized_value`` or
    catalogs; instead a 12-hex SHA-256 domain-tagged digest prefix is emitted.
    """
    if raw_value is None or not isinstance(raw_value, str) or not raw_value.strip():
        return None
    digest = hashlib.sha256(f"uad-container-min:{prefix}:{raw_value.strip()}".encode("utf-8")).hexdigest()
    return f"{prefix}-sha256:{digest[:12]}"


def normalize_container_arch(
    raw_arch: Any,
    *,
    host_arch: str | None = None,
) -> dict[str, Any]:
    """Normalize an OCI image or runtime architecture conservatively without inference."""
    if raw_arch is None:
        return {
            "raw": None,
            "canonical_id": "unknown",
            "bits": None,
            "resolution": "unknown",
            "abi_mode": "unknown",
            "inferred": False,
        }
    if not isinstance(raw_arch, str) or not raw_arch.strip():
        return {
            "raw": raw_arch if isinstance(raw_arch, str) else None,
            "canonical_id": "unknown",
            "bits": None,
            "resolution": "unknown",
            "abi_mode": "unknown",
            "inferred": False,
        }

    key = raw_arch.strip().lower()
    if key in UNSUPPORTED_CONTAINER_ARCHES:
        return {
            "raw": raw_arch,
            "canonical_id": "unsupported",
            "bits": None,
            "resolution": "unsupported",
            "abi_mode": "unsupported",
            "inferred": False,
        }
    if key not in CONTAINER_ARCH_ALIASES:
        return {
            "raw": raw_arch,
            "canonical_id": "opaque",
            "bits": None,
            "resolution": "opaque",
            "abi_mode": "unknown",
            "inferred": False,
        }

    canonical_id, bits = CONTAINER_ARCH_ALIASES[key]
    resolution = "exact" if key == canonical_id else "alias"

    abi_mode = "unknown"
    if canonical_id == "noarch":
        abi_mode = "architecture_neutral"
    elif host_arch in ("x86_64", "arm64"):
        if canonical_id == host_arch:
            abi_mode = "native"
        elif host_arch == "x86_64" and canonical_id == "x86_32":
            abi_mode = "compat_32bit"
        elif host_arch == "arm64" and canonical_id in ("x86_64", "arm32"):
            abi_mode = "emulated_binfmt"
        elif host_arch == "x86_64" and canonical_id in ("arm64", "arm32"):
            abi_mode = "emulated_binfmt"

    return {
        "raw": raw_arch,
        "canonical_id": canonical_id,
        "bits": bits,
        "resolution": resolution,
        "abi_mode": abi_mode,
        "inferred": False,
    }


def classify_provider_target(provider: str, target: str) -> tuple[str, ContainerProviderSpec | None]:
    """Classify a (provider, target) pair as ``approved``, ``forbidden``, or unlisted."""
    if provider in FORBIDDEN_PROVIDERS:
        return "forbidden", None
    spec = APPROVED_PROVIDER_INDEX.get((provider, target))
    if spec is not None:
        return "approved", spec
    if provider in APPROVED_PROVIDERS:
        return "unlisted_target", None
    return "unlisted_provider", None


def render_scope_policy_table() -> str:
    """Render the deterministic Markdown table of container scope profiles."""
    lines = [
        "| Profile ID | Observation Vantage | Coverage Scope | Default Host Visibility | Host-Wide Claimed | Matrix Status |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for profile_id, info in CONTAINER_SCOPE_PROFILES.items():
        lines.append(
            f"| `{profile_id}` | `{info['observation_vantage']}` | `{info['coverage_scope']}` "
            f"| `{info['host_visibility_default']}` | `{str(info['host_wide_coverage_claimed']).lower()}` "
            f"| `{info['matrix_status']}` |"
        )
    return "\n".join(lines)


def render_provider_policy_table() -> str:
    """Render the deterministic Markdown table of approved container providers."""
    lines = [
        "| Provider | Target | Category | Least Privilege | Unprivileged Expectation |",
        "| --- | --- | --- | --- | --- |",
    ]
    for spec in APPROVED_PROVIDER_TARGETS:
        lines.append(
            f"| `{spec.provider}` | `{spec.target}` | `{spec.category}` "
            f"| `{spec.least_privilege}` | `{spec.unprivileged_expectation}` |"
        )
    return "\n".join(lines)
