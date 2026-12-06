"""Versioned passive collector plugin manifest schema and structural validator."""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any

from .errors import IsolationViolationError, ManifestSchemaError, VersionMismatchError

RUNTIME_VERSION = (1, 0, 0)
RUNTIME_VERSION_STR = "1.0.0"
SUPPORTED_CONTRACT_VERSIONS = frozenset({"1.0.0"})

PLUGIN_ID_RE = re.compile(r"^[a-z][a-z0-9-]{2,63}$")
SEMVER_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
ENTRYPOINT_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_.]*:[a-zA-Z_][a-zA-Z0-9_]*$")

ALLOWED_ADAPTER_KINDS = frozenset({"passive_discovery"})
ALLOWED_SOURCE_FAMILIES = frozenset(
    {"boinc", "foldingathome", "fleet", "osquery", "android", "apple_mdm", "snmp", "synthetic"}
)
ALLOWED_READ_DOMAINS = frozenset(
    {
        "host",
        "cpu",
        "gpu",
        "memory",
        "storage",
        "network",
        "os",
        "software",
        "capability",
        "benchmark_existing",
        "resource_metadata",
    }
)
ALLOWED_TARGET_COLLECTIONS = frozenset({"user_data"})
ALLOWED_PROCESS_ISOLATIONS = frozenset({"subprocess_sandbox", "container_sandbox", "os_sandbox"})
ALLOWED_NETWORK_EGRESS = frozenset({"local_loopback_only", "deny_except_control_plane"})
ALLOWED_FS_ACCESS = frozenset({"read_only_allowlist", "none"})

MAX_CPU_PERCENT = 25
MAX_MEMORY_MB = 512
MAX_EXECUTION_SECONDS = 120
MIN_PAYLOAD_BYTES = 1024
MAX_PAYLOAD_BYTES = 10 * 1024 * 1024

REQUIRED_TOP_LEVEL_KEYS = frozenset(
    {
        "plugin_id",
        "name",
        "version",
        "contract_version",
        "min_runtime_version",
        "adapter_kind",
        "source_family",
        "entrypoint",
        "capabilities",
        "permissions",
        "isolation",
    }
)
OPTIONAL_TOP_LEVEL_KEYS = frozenset({"max_runtime_version", "description", "signature", "upstream_pin"})
ALL_TOP_LEVEL_KEYS = REQUIRED_TOP_LEVEL_KEYS | OPTIONAL_TOP_LEVEL_KEYS


def parse_semver(value: Any, field: str) -> tuple[int, int, int]:
    """Parse a strict MAJOR.MINOR.PATCH semantic version string."""
    if not isinstance(value, str) or not SEMVER_RE.fullmatch(value):
        raise ManifestSchemaError(
            "INVALID_SEMVER",
            f"Expected strict MAJOR.MINOR.PATCH version string, got {value!r}",
            field=field,
        )
    major, minor, patch = value.split(".")
    return int(major), int(minor), int(patch)


def _require_non_empty_str(mapping: dict[str, Any], key: str, prefix: str = "") -> str:
    field = f"{prefix}{key}"
    value = mapping.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ManifestSchemaError("MISSING_OR_INVALID_STRING", f"{field} must be a non-empty string", field=field)
    return value


def _require_dict(mapping: dict[str, Any], key: str, prefix: str = "") -> dict[str, Any]:
    field = f"{prefix}{key}"
    value = mapping.get(key)
    if not isinstance(value, dict):
        raise ManifestSchemaError("MISSING_OR_INVALID_OBJECT", f"{field} must be a JSON object", field=field)
    return value


def _require_str_list(
    mapping: dict[str, Any],
    key: str,
    *,
    prefix: str = "",
    allow_empty: bool = False,
) -> tuple[str, ...]:
    field = f"{prefix}{key}"
    value = mapping.get(key)
    if not isinstance(value, list) or not all(isinstance(item, str) and item.strip() for item in value):
        raise ManifestSchemaError(
            "INVALID_STRING_LIST",
            f"{field} must be a list of non-empty strings",
            field=field,
        )
    if not allow_empty and not value:
        raise ManifestSchemaError("EMPTY_STRING_LIST", f"{field} must not be empty", field=field)
    if len(set(value)) != len(value):
        raise ManifestSchemaError("DUPLICATE_LIST_ITEMS", f"{field} must not contain duplicates", field=field)
    return tuple(value)


def _require_bounded_int(
    mapping: dict[str, Any],
    key: str,
    *,
    minimum: int,
    maximum: int,
    prefix: str,
) -> int:
    field = f"{prefix}{key}"
    value = mapping.get(key)
    if isinstance(value, bool) or not isinstance(value, int):
        raise IsolationViolationError("INVALID_BUDGET_TYPE", f"{field} must be an integer", field=field)
    if value < minimum or value > maximum:
        raise IsolationViolationError(
            "BUDGET_OUT_OF_BOUNDS",
            f"{field}={value} is outside allowed passive bounds [{minimum}, {maximum}]",
            field=field,
        )
    return value


@dataclass(frozen=True)
class ResourceBudget:
    """Bounded execution limits for a passive collector plugin."""

    max_cpu_percent: int
    max_memory_mb: int
    max_execution_seconds: int
    max_payload_bytes: int


@dataclass(frozen=True)
class IsolationPolicy:
    """Sandboxing and egress restrictions for a passive collector plugin."""

    process_isolation: str
    network_egress: str
    filesystem_access: str
    allowed_read_paths: tuple[str, ...]
    resource_budget: ResourceBudget


@dataclass(frozen=True)
class PluginManifest:
    """Validated immutable descriptor for a passive collector plugin."""

    plugin_id: str
    name: str
    version: str
    contract_version: str
    min_runtime_version: str
    max_runtime_version: str | None
    adapter_kind: str
    source_family: str
    entrypoint: str
    read_domains: tuple[str, ...]
    target_collections: tuple[str, ...]
    declared_unknowns: bool
    permissions: tuple[str, ...]
    implicit_enrollment: bool
    remote_execution: bool
    workload_start: bool
    isolation: IsolationPolicy
    signature: dict[str, str] | None = None
    upstream_pin: str | None = None


def validate_manifest(raw: Any, *, runtime_version: tuple[int, int, int] = RUNTIME_VERSION) -> PluginManifest:
    """Validate structural schema, version compatibility, and isolation constraints."""
    if not isinstance(raw, dict):
        raise ManifestSchemaError("INVALID_MANIFEST_ROOT", "Manifest must be a JSON object")

    unknown_keys = sorted(set(raw.keys()) - ALL_TOP_LEVEL_KEYS)
    if unknown_keys:
        raise ManifestSchemaError(
            "UNKNOWN_MANIFEST_FIELDS",
            f"Unsupported top-level fields: {', '.join(unknown_keys)}",
            field=unknown_keys[0],
        )

    missing_keys = sorted(REQUIRED_TOP_LEVEL_KEYS - set(raw.keys()))
    if missing_keys:
        raise ManifestSchemaError(
            "MISSING_REQUIRED_FIELDS",
            f"Missing required manifest fields: {', '.join(missing_keys)}",
            field=missing_keys[0],
        )

    plugin_id = _require_non_empty_str(raw, "plugin_id")
    if not PLUGIN_ID_RE.fullmatch(plugin_id):
        raise ManifestSchemaError(
            "INVALID_PLUGIN_ID",
            "plugin_id must be 3-64 chars of lowercase letters, digits, and hyphens starting with a letter",
            field="plugin_id",
        )

    name = _require_non_empty_str(raw, "name")
    version = _require_non_empty_str(raw, "version")
    parse_semver(version, "version")

    contract_version = _require_non_empty_str(raw, "contract_version")
    parse_semver(contract_version, "contract_version")
    if contract_version not in SUPPORTED_CONTRACT_VERSIONS:
        raise VersionMismatchError(
            "UNSUPPORTED_CONTRACT_VERSION",
            f"contract_version {contract_version!r} is not supported; expected one of {sorted(SUPPORTED_CONTRACT_VERSIONS)}",
            field="contract_version",
        )

    min_runtime_str = _require_non_empty_str(raw, "min_runtime_version")
    min_runtime = parse_semver(min_runtime_str, "min_runtime_version")
    if min_runtime[0] != runtime_version[0] or min_runtime > runtime_version:
        raise VersionMismatchError(
            "MIN_RUNTIME_VERSION_MISMATCH",
            f"min_runtime_version {min_runtime_str} is incompatible with runtime {'.'.join(map(str, runtime_version))}",
            field="min_runtime_version",
        )

    max_runtime_str: str | None = None
    if "max_runtime_version" in raw and raw["max_runtime_version"] is not None:
        max_runtime_str = _require_non_empty_str(raw, "max_runtime_version")
        max_runtime = parse_semver(max_runtime_str, "max_runtime_version")
        if max_runtime < min_runtime:
            raise VersionMismatchError(
                "INVALID_VERSION_RANGE",
                "max_runtime_version cannot be lower than min_runtime_version",
                field="max_runtime_version",
            )
        if runtime_version > max_runtime:
            raise VersionMismatchError(
                "MAX_RUNTIME_VERSION_MISMATCH",
                f"runtime {'.'.join(map(str, runtime_version))} exceeds max_runtime_version {max_runtime_str}",
                field="max_runtime_version",
            )

    adapter_kind = _require_non_empty_str(raw, "adapter_kind")
    if adapter_kind not in ALLOWED_ADAPTER_KINDS:
        raise ManifestSchemaError(
            "UNSUPPORTED_ADAPTER_KIND",
            f"adapter_kind {adapter_kind!r} is not passive_discovery",
            field="adapter_kind",
        )

    source_family = _require_non_empty_str(raw, "source_family")
    if source_family not in ALLOWED_SOURCE_FAMILIES:
        raise ManifestSchemaError(
            "UNSUPPORTED_SOURCE_FAMILY",
            f"source_family {source_family!r} is not in {sorted(ALLOWED_SOURCE_FAMILIES)}",
            field="source_family",
        )

    entrypoint = _require_non_empty_str(raw, "entrypoint")
    if not ENTRYPOINT_RE.fullmatch(entrypoint):
        raise ManifestSchemaError(
            "INVALID_ENTRYPOINT",
            "entrypoint must use 'package.module:Symbol' syntax without shell or URL characters",
            field="entrypoint",
        )

    capabilities = _require_dict(raw, "capabilities")
    read_domains = _require_str_list(capabilities, "read_domains", prefix="capabilities.")
    invalid_domains = sorted(set(read_domains) - ALLOWED_READ_DOMAINS)
    if invalid_domains:
        raise ManifestSchemaError(
            "UNSUPPORTED_READ_DOMAIN",
            f"Unsupported read domains: {', '.join(invalid_domains)}",
            field="capabilities.read_domains",
        )

    target_collections = _require_str_list(capabilities, "target_collections", prefix="capabilities.")
    invalid_collections = sorted(set(target_collections) - ALLOWED_TARGET_COLLECTIONS)
    if invalid_collections:
        raise ManifestSchemaError(
            "FORBIDDEN_TARGET_COLLECTION",
            f"Passive collectors may only target user_data, got: {', '.join(invalid_collections)}",
            field="capabilities.target_collections",
        )

    declared_unknowns = capabilities.get("declared_unknowns")
    if declared_unknowns is not True:
        raise ManifestSchemaError(
            "DECLARED_UNKNOWNS_REQUIRED",
            "capabilities.declared_unknowns must be true so unavailable fields remain unknown",
            field="capabilities.declared_unknowns",
        )

    permissions_obj = _require_dict(raw, "permissions")
    allowed_permissions = _require_str_list(
        permissions_obj, "allowed", prefix="permissions.", allow_empty=False
    )

    for bool_flag in ("implicit_enrollment", "remote_execution", "workload_start"):
        if bool_flag in permissions_obj and not isinstance(permissions_obj[bool_flag], bool):
            raise ManifestSchemaError(
                "INVALID_PERMISSION_FLAG",
                f"permissions.{bool_flag} must be a boolean",
                field=f"permissions.{bool_flag}",
            )

    isolation_obj = _require_dict(raw, "isolation")
    process_isolation = _require_non_empty_str(isolation_obj, "process_isolation", prefix="isolation.")
    if process_isolation not in ALLOWED_PROCESS_ISOLATIONS:
        raise IsolationViolationError(
            "UNSAFE_PROCESS_ISOLATION",
            f"isolation.process_isolation must be one of {sorted(ALLOWED_PROCESS_ISOLATIONS)}",
            field="isolation.process_isolation",
        )

    network_egress = _require_non_empty_str(isolation_obj, "network_egress", prefix="isolation.")
    if network_egress not in ALLOWED_NETWORK_EGRESS:
        raise IsolationViolationError(
            "UNSAFE_NETWORK_EGRESS",
            f"isolation.network_egress must be one of {sorted(ALLOWED_NETWORK_EGRESS)}",
            field="isolation.network_egress",
        )

    filesystem_access = _require_non_empty_str(isolation_obj, "filesystem_access", prefix="isolation.")
    if filesystem_access not in ALLOWED_FS_ACCESS:
        raise IsolationViolationError(
            "UNSAFE_FILESYSTEM_ACCESS",
            f"isolation.filesystem_access must be one of {sorted(ALLOWED_FS_ACCESS)}",
            field="isolation.filesystem_access",
        )

    allowed_read_paths: tuple[str, ...] = ()
    if "allowed_read_paths" in isolation_obj:
        allowed_read_paths = _require_str_list(
            isolation_obj, "allowed_read_paths", prefix="isolation.", allow_empty=True
        )
        for path in allowed_read_paths:
            if ".." in path.split("/"):
                raise IsolationViolationError(
                    "PATH_TRAVERSAL_DISALLOWED",
                    f"allowed_read_paths entry {path!r} must not contain '..'",
                    field="isolation.allowed_read_paths",
                )

    budget_obj = _require_dict(isolation_obj, "resource_budget", prefix="isolation.")
    budget = ResourceBudget(
        max_cpu_percent=_require_bounded_int(
            budget_obj, "max_cpu_percent", minimum=1, maximum=MAX_CPU_PERCENT, prefix="isolation.resource_budget."
        ),
        max_memory_mb=_require_bounded_int(
            budget_obj, "max_memory_mb", minimum=16, maximum=MAX_MEMORY_MB, prefix="isolation.resource_budget."
        ),
        max_execution_seconds=_require_bounded_int(
            budget_obj,
            "max_execution_seconds",
            minimum=1,
            maximum=MAX_EXECUTION_SECONDS,
            prefix="isolation.resource_budget.",
        ),
        max_payload_bytes=_require_bounded_int(
            budget_obj,
            "max_payload_bytes",
            minimum=MIN_PAYLOAD_BYTES,
            maximum=MAX_PAYLOAD_BYTES,
            prefix="isolation.resource_budget.",
        ),
    )

    signature: dict[str, str] | None = None
    if "signature" in raw and raw["signature"] is not None:
        sig_obj = _require_dict(raw, "signature")
        algorithm = _require_non_empty_str(sig_obj, "algorithm", prefix="signature.")
        key_id = _require_non_empty_str(sig_obj, "key_id", prefix="signature.")
        digest = _require_non_empty_str(sig_obj, "digest_sha256", prefix="signature.")
        if algorithm not in {"ed25519", "ecdsa-p256"}:
            raise ManifestSchemaError(
                "UNSUPPORTED_SIGNATURE_ALGORITHM",
                f"signature.algorithm {algorithm!r} is unsupported",
                field="signature.algorithm",
            )
        if not SHA256_RE.fullmatch(digest):
            raise ManifestSchemaError(
                "INVALID_SIGNATURE_DIGEST",
                "signature.digest_sha256 must be 64 lowercase hex characters",
                field="signature.digest_sha256",
            )
        signature = {"algorithm": algorithm, "key_id": key_id, "digest_sha256": digest}

    upstream_pin: str | None = None
    if "upstream_pin" in raw and raw["upstream_pin"] is not None:
        upstream_pin = _require_non_empty_str(raw, "upstream_pin")

    return PluginManifest(
        plugin_id=plugin_id,
        name=name,
        version=version,
        contract_version=contract_version,
        min_runtime_version=min_runtime_str,
        max_runtime_version=max_runtime_str,
        adapter_kind=adapter_kind,
        source_family=source_family,
        entrypoint=entrypoint,
        read_domains=read_domains,
        target_collections=target_collections,
        declared_unknowns=declared_unknowns,
        permissions=allowed_permissions,
        implicit_enrollment=bool(permissions_obj.get("implicit_enrollment", False)),
        remote_execution=bool(permissions_obj.get("remote_execution", False)),
        workload_start=bool(permissions_obj.get("workload_start", False)),
        isolation=IsolationPolicy(
            process_isolation=process_isolation,
            network_egress=network_egress,
            filesystem_access=filesystem_access,
            allowed_read_paths=allowed_read_paths,
            resource_budget=budget,
        ),
        signature=signature,
        upstream_pin=upstream_pin,
    )
