"""Passive-only permission guard enforcing ADR 0002 capability boundaries."""

from __future__ import annotations

from .errors import PermissionViolationError
from .manifest import PluginManifest

ALLOWED_PASSIVE_PERMISSIONS = frozenset(
    {
        "local_rpc_read",
        "local_websocket_read",
        "local_file_read",
        "os_inventory_read",
        "network_api_read",
        "telemetry_buffer_write",
    }
)

FORBIDDEN_PERMISSIONS: dict[str, tuple[str, str]] = {
    "implicit_enrollment": (
        "IMPLICIT_ENROLLMENT_FORBIDDEN",
        "Passive collectors cannot perform implicit project or tenant enrollment",
    ),
    "auto_enroll": (
        "IMPLICIT_ENROLLMENT_FORBIDDEN",
        "Passive collectors cannot perform automatic workload enrollment",
    ),
    "project_attach": (
        "IMPLICIT_ENROLLMENT_FORBIDDEN",
        "Attaching to a compute project requires a separate opt-in workflow outside passive discovery",
    ),
    "generic_remote_execution": (
        "REMOTE_EXECUTION_FORBIDDEN",
        "Generic remote execution is prohibited in passive collector plugins",
    ),
    "remote_exec": (
        "REMOTE_EXECUTION_FORBIDDEN",
        "Generic remote execution is prohibited in passive collector plugins",
    ),
    "shell_exec": (
        "REMOTE_EXECUTION_FORBIDDEN",
        "Arbitrary shell execution is prohibited in passive collector plugins",
    ),
    "workload_start": (
        "WORKLOAD_START_FORBIDDEN",
        "Starting compute workloads is prohibited in passive collector plugins",
    ),
    "compute_start": (
        "WORKLOAD_START_FORBIDDEN",
        "Starting compute workloads is prohibited in passive collector plugins",
    ),
    "run_benchmarks": (
        "WORKLOAD_START_FORBIDDEN",
        "Triggering new benchmarks is a policy-controlled write action, not passive discovery",
    ),
    "task_schedule": (
        "WORKLOAD_START_FORBIDDEN",
        "Scheduling compute tasks is prohibited in passive collector plugins",
    ),
    "config_write": (
        "CONFIG_MUTATION_FORBIDDEN",
        "Mutating local compute daemon configuration is prohibited in passive discovery",
    ),
    "resource_ceiling_write": (
        "CONFIG_MUTATION_FORBIDDEN",
        "Changing compute resource ceilings is prohibited in passive discovery",
    ),
    "daemon_control": (
        "DAEMON_CONTROL_FORBIDDEN",
        "Controlling daemon lifecycle (pause/fold/finish/quit) is prohibited in passive discovery",
    ),
    "catalog_direct_write": (
        "COLLECTION_ISOLATION_FORBIDDEN",
        "Collectors cannot write directly to universal hardware_catalog or software_catalog schemas",
    ),
}

# Action -> required passive permission mapping for runtime call guarding.
PASSIVE_ACTION_PERMISSIONS: dict[str, str] = {
    "boinc.get_host_info": "local_rpc_read",
    "boinc.get_cc_status": "local_rpc_read",
    "boinc.get_state": "local_rpc_read",
    "boinc.get_simple_gui_info": "local_rpc_read",
    "boinc.get_project_status": "local_rpc_read",
    "boinc.get_disk_usage": "local_rpc_read",
    "fah.read_websocket_state": "local_websocket_read",
    "osquery.run_allowlisted_query": "os_inventory_read",
    "fleet.read_enrolled_host": "network_api_read",
    "local.read_config_readonly": "local_file_read",
    "runtime.buffer_observation": "telemetry_buffer_write",
}

FORBIDDEN_RUNTIME_ACTIONS = frozenset(
    {
        "boinc.project_attach",
        "boinc.run_benchmarks",
        "boinc.set_run_mode",
        "boinc.set_gpu_mode",
        "boinc.quit",
        "fah.cmd_state",
        "fah.cmd_config",
        "fah.cmd_link",
        "fah.cmd_reset",
        "fah.cmd_dump",
        "runtime.exec_shell",
        "runtime.implicit_enroll",
    }
)


def guard_manifest_permissions(manifest: PluginManifest) -> None:
    """Reject implicit enrollment, generic remote execution, workload starts, and undeclared permissions."""
    if manifest.implicit_enrollment:
        raise PermissionViolationError(
            "IMPLICIT_ENROLLMENT_FORBIDDEN",
            "permissions.implicit_enrollment must be false for passive adapters",
            field="permissions.implicit_enrollment",
        )
    if manifest.remote_execution:
        raise PermissionViolationError(
            "REMOTE_EXECUTION_FORBIDDEN",
            "permissions.remote_execution must be false for passive adapters",
            field="permissions.remote_execution",
        )
    if manifest.workload_start:
        raise PermissionViolationError(
            "WORKLOAD_START_FORBIDDEN",
            "permissions.workload_start must be false for passive adapters",
            field="permissions.workload_start",
        )

    for perm in manifest.permissions:
        if perm in FORBIDDEN_PERMISSIONS:
            code, reason = FORBIDDEN_PERMISSIONS[perm]
            raise PermissionViolationError(code, f"{reason} (requested: {perm!r})", field="permissions.allowed")
        if perm not in ALLOWED_PASSIVE_PERMISSIONS:
            raise PermissionViolationError(
                "UNDECLARED_OR_UNKNOWN_PERMISSION",
                f"Permission {perm!r} is not in the passive runtime allowlist",
                field="permissions.allowed",
            )


def guard_runtime_action(manifest: PluginManifest, action: str) -> None:
    """Deny-by-default runtime guard for individual plugin operations."""
    if action in FORBIDDEN_RUNTIME_ACTIONS:
        raise PermissionViolationError(
            "FORBIDDEN_RUNTIME_ACTION",
            f"Action {action!r} is permanently blocked by the passive-only contract (ADR 0002)",
            field="action",
        )
    required_perm = PASSIVE_ACTION_PERMISSIONS.get(action)
    if required_perm is None:
        raise PermissionViolationError(
            "UNLISTED_RUNTIME_ACTION",
            f"Action {action!r} is not in the allowlisted passive action table (deny-by-default)",
            field="action",
        )
    if required_perm not in manifest.permissions:
        raise PermissionViolationError(
            "MISSING_DECLARED_PERMISSION",
            f"Plugin {manifest.plugin_id!r} attempted {action!r} without declaring {required_perm!r}",
            field="permissions.allowed",
        )
