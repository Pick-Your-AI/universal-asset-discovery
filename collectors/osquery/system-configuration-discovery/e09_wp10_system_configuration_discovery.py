"""System configuration discovery contract & offline replay adapter (UAD-E09-WP10-T01).

Stdlib only (Python 3.12+). Phase 2 passive posture collector that operates
strictly after the Phase 1 passive inventory gate. It replays synthetic mock
Fleet REST responses (``fleet-v4.62.0``) and recorded osquery evidence
(``5.14.1``) over a bounded set of documented safe posture fields with declared
acquisition permissions.

Safety and privacy invariants:
- Never executes osquery, never opens sockets, never runs shell commands, and
  never accesses production endpoints or host filesystems.
- Fails closed on Phase 1 gate failure, disallowed SQL shapes, prohibited REST
  writes, forbidden raw configuration blobs (config files, registry dumps,
  plist dumps, secret strings), and restricted identifiers (serials).
- Explicitly distinguishes ``null`` and ``denied`` from ``disabled``, and
  version-gates approved posture fields whose availability is unknown or
  unverified at the pinned or host-reported version.
- Emits unit-specific posture observations wrapped in ``schemas/observations/v1.json``
  targeting PostgreSQL ``user_data`` only.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
from typing import Any

SCHEMA_VERSION = "1.0.0"
FLEET_PIN = "fleet-v4.62.0"
OSQUERY_PIN = "5.14.1"
OSQUERY_SCHEMA_URL = "https://osquery.io/schema/"
FLEET_API_DOC_URL = "https://fleetdm.com/docs/api/rest-api"
OSQUERY_LICENSE_EXPRESSION = "Apache-2.0 OR GPL-2.0-only"
FLEET_LICENSE_EXPRESSION = "MIT AND CC-BY-SA-4.0 (docs) AND Fleet-EE"

KNOWN_OSES = frozenset({"linux", "macos", "windows"})
ALL_OSES_OR_UNVERIFIED = KNOWN_OSES | frozenset({"freebsd"})
ALLOWED_PERMISSIONS = frozenset({"unprivileged", "observer", "root", "system", "mdm"})
ALLOWED_EDITIONS = frozenset({"free", "premium", "n/a"})
CASE_KINDS = frozenset({"osquery-recorded", "fleet-mock-rest"})

# Field-level states: explicitly separates null and denied from disabled.
FIELD_OBSERVED = "observed"
FIELD_ENABLED = "enabled"
FIELD_DISABLED = "disabled"
FIELD_NULL = "null"
FIELD_DENIED = "denied"
FIELD_VERSION_GATED = "version_gated"
FIELD_UNSUPPORTED_FOR_OS = "unsupported_for_os"
FIELD_NOT_YET_VERIFIED = "not_yet_verified"
FIELD_EDITION_GATED = "edition_gated"

FIELD_STATES = frozenset(
    {
        FIELD_OBSERVED,
        FIELD_ENABLED,
        FIELD_DISABLED,
        FIELD_NULL,
        FIELD_DENIED,
        FIELD_VERSION_GATED,
        FIELD_UNSUPPORTED_FOR_OS,
        FIELD_NOT_YET_VERIFIED,
        FIELD_EDITION_GATED,
    }
)

# Case-level dispositions.
ACCEPTED = "accepted"
ACCEPTED_EMPTY = "accepted_empty"
ACCEPTED_PARTIAL = "accepted_partial"
NOT_COLLECTED = "not_collected"
VERSION_GATED = "version_gated"
UNSUPPORTED_FOR_OS = "unsupported_for_os"
NOT_YET_VERIFIED = "not_yet_verified"
OS_PERMISSION_LIMITED = "os_permission_limited"
REJECTED_PERMISSION = "rejected_permission"
REJECTED_AUTH = "rejected_auth"
REJECTED_EDITION_GATED = "rejected_edition_gated"
REJECTED_PHASE1_GATE = "rejected_phase1_gate"
REJECTED_FORBIDDEN_BLOB = "rejected_forbidden_blob"
REJECTED_RESTRICTED_FIELD = "rejected_restricted_field"
REJECTED_QUERY_SHAPE = "rejected_query_shape"
REJECTED_ENDPOINT = "rejected_endpoint"
PROHIBITED_WRITE = "prohibited_write"
REJECTED_UNEXPECTED_RESULT = "rejected_unexpected_result"
RETRYABLE_RATE_LIMITED = "retryable_rate_limited"
RETRYABLE_UPSTREAM_ERROR = "retryable_upstream_error"
RETRYABLE_RUNTIME_ERROR = "retryable_runtime_error"

DISPOSITIONS = frozenset(
    {
        ACCEPTED,
        ACCEPTED_EMPTY,
        ACCEPTED_PARTIAL,
        NOT_COLLECTED,
        VERSION_GATED,
        UNSUPPORTED_FOR_OS,
        NOT_YET_VERIFIED,
        OS_PERMISSION_LIMITED,
        REJECTED_PERMISSION,
        REJECTED_AUTH,
        REJECTED_EDITION_GATED,
        REJECTED_PHASE1_GATE,
        REJECTED_FORBIDDEN_BLOB,
        REJECTED_RESTRICTED_FIELD,
        REJECTED_QUERY_SHAPE,
        REJECTED_ENDPOINT,
        PROHIBITED_WRITE,
        REJECTED_UNEXPECTED_RESULT,
        RETRYABLE_RATE_LIMITED,
        RETRYABLE_UPSTREAM_ERROR,
        RETRYABLE_RUNTIME_ERROR,
    }
)

TAGS = frozenset(
    {
        "os-release",
        "reboot-needed",
        "null-vs-disabled",
        "permission-denied",
        "version-gated",
        "forbidden-blob",
        "phase1-gate",
        "edition-gated",
        "os-gate",
        "disallowed-shape",
        "restricted-field",
        "empty",
        "malformed",
        "retryable",
        "allowed",
    }
)
REQUIRED_TAGS = frozenset(
    {
        "os-release",
        "reboot-needed",
        "null-vs-disabled",
        "permission-denied",
        "version-gated",
        "forbidden-blob",
        "phase1-gate",
        "edition-gated",
        "os-gate",
        "disallowed-shape",
    }
)

MAX_ROWS = 100
MAX_LIMIT = 100

_CASE_ID_RE = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$")
_UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
_SEMVER_RE = re.compile(r"^(?:fleet-v)?(?P<maj>\d+)\.(?P<min>\d+)\.(?P<pat>\d+)$")
_SELECT_RE = re.compile(
    r"^SELECT\s+(?P<columns>.+?)\s+FROM\s+(?P<table>[a-z_][a-z0-9_]*)"
    r"(?:\s+LIMIT\s+(?P<limit>[0-9]+))?$",
    re.IGNORECASE | re.DOTALL,
)
_COLUMN_RE = re.compile(
    r"^(?:[a-z_][a-z0-9_]*\.)?(?P<column>[a-z_][a-z0-9_]*)$", re.IGNORECASE
)
_FORBIDDEN_SQL_KEYWORDS = (
    "UNION",
    "INTERSECT",
    "EXCEPT",
    "JOIN",
    "PRAGMA",
    "ATTACH",
    "DETACH",
    "INSERT",
    "UPDATE",
    "DELETE",
    "DROP",
    "ALTER",
    "CREATE",
    "REPLACE",
    "VACUUM",
    "LOAD_EXTENSION",
    "INTO",
    "OUTFILE",
    "WITH",
)

# Tables that expose raw config files, registry dumps, env vars, or secrets.
FORBIDDEN_BLOB_TABLES = frozenset(
    {
        "file",
        "registry",
        "plist",
        "etc_hosts",
        "etc_services",
        "etc_protocols",
        "process_envs",
        "ssh_configs",
        "authorized_keys",
        "shadow",
        "certificates",
        "curlrc",
        "system_controls",
    }
)

# Privileged non-posture tables deferred outside configuration discovery.
DEFERRED_TABLES = {
    "alf": "privileged macOS firewall state, outside system-config scope",
    "listening_ports": "process attribution requires elevated privilege",
    "processes": "process inventory owned by separate discovery deliverable",
    "suid_bin": "privileged filesystem scan, outside passive config scope",
}

RESTRICTED_COLUMNS = frozenset(
    {
        "hardware_serial",
        "board_serial",
        "identifying_number",
        "uninstall_string",
        "arguments",
    }
)

FORBIDDEN_BLOB_KEYS = frozenset(
    {
        "config_file",
        "config_blob",
        "configuration_blob",
        "raw_config",
        "raw_configuration",
        "registry_dump",
        "registry_hive",
        "plist_dump",
        "sysctl_dump",
        "file_content",
        "file_contents",
        "env_dump",
        "environment",
        "enroll_secret",
        "private_key",
        "password",
        "secret",
        "secret_string",
        "api_key",
        "access_token",
        "auth_token",
        "hardware_serial",
        "board_serial",
    }
)

_FORBIDDEN_BLOB_VALUE_PATTERNS = (
    re.compile(r"HKEY_(?:LOCAL_MACHINE|CURRENT_USER|CLASSES_ROOT|USERS)\\", re.IGNORECASE),
    re.compile(r"Windows Registry Editor Version", re.IGNORECASE),
    re.compile(r"<!DOCTYPE\s+plist|<plist\s+version=", re.IGNORECASE),
    re.compile(r"-----BEGIN\s+[A-Z0-9 ]+-----"),
    re.compile(r"(?m)(?:^\[[A-Za-z0-9_.-]+\]\s*\n(?:[A-Za-z0-9_.-]+\s*=\s*[^\n]+\n?){2,})"),
)

FLEET_FORBIDDEN_BLOB_PATHS = frozenset(
    {
        "/api/v1/fleet/spec/enroll_secret",
        "/api/v1/fleet/configuration_profiles",
        "/api/v1/fleet/mdm/apple/profiles",
        "/api/v1/fleet/mdm/windows/profiles",
    }
)

_FLEET_ALLOWED_PATH_PATTERNS = (
    re.compile(r"^/api/v1/fleet/hosts/[a-zA-Z0-9_-]+$"),
    re.compile(r"^/api/v1/fleet/hosts/[a-zA-Z0-9_-]+/mdm$"),
    re.compile(r"^/api/v1/fleet/hosts$"),
    re.compile(r"^/api/v1/fleet/teams$"),
)

TOP_LEVEL_FIELDS = frozenset(
    {"schema_version", "synthetic", "pins", "licenses", "capabilities", "cases"}
)
CASE_REQUIRED_FIELDS = frozenset(
    {
        "id",
        "kind",
        "phase1_gate",
        "os",
        "edition",
        "runtime_versions",
        "declared_permission",
        "requested_fields",
        "request",
        "recorded",
        "expected",
        "tags",
    }
)
CASE_OPTIONAL_FIELDS = frozenset({"notes"})
EXPECTED_FIELDS = frozenset({"disposition", "field_states", "dropped_fields"})


class DiscoveryContractError(ValueError):
    """Raised when the fixture, request, or observation envelope violates the contract."""


@dataclass(frozen=True)
class OsqueryTableSpec:
    table: str
    spec_path: str
    platforms: frozenset[str]
    permission: str
    columns: frozenset[str]
    restricted: frozenset[str]
    min_version: str = OSQUERY_PIN


@dataclass(frozen=True)
class PostureFieldSpec:
    field_id: str
    value_type: str
    surfaces: frozenset[str]
    platforms: frozenset[str]
    editions: frozenset[str]
    required_permission: str
    min_osquery_version: str | None
    min_fleet_version: str | None
    verified_at_pin: bool
    catalog_target: str | None
    description: str


OSQUERY_CONFIG_TABLES: dict[str, OsqueryTableSpec] = {
    "os_version": OsqueryTableSpec(
        table="os_version",
        spec_path="specs/os_version.table",
        platforms=frozenset({"linux", "macos", "windows"}),
        permission="unprivileged",
        columns=frozenset(
            {
                "name",
                "version",
                "major",
                "minor",
                "patch",
                "build",
                "platform",
                "platform_like",
                "codename",
            }
        ),
        restricted=frozenset(),
        min_version="5.14.1",
    ),
    "uptime": OsqueryTableSpec(
        table="uptime",
        spec_path="specs/uptime.table",
        platforms=frozenset({"linux", "macos", "windows"}),
        permission="unprivileged",
        columns=frozenset({"days", "hours", "minutes", "seconds", "total_seconds"}),
        restricted=frozenset(),
        min_version="5.14.1",
    ),
    "kernel_info": OsqueryTableSpec(
        table="kernel_info",
        spec_path="specs/kernel_info.table",
        platforms=frozenset({"linux"}),
        permission="unprivileged",
        columns=frozenset({"version", "path", "device"}),
        restricted=frozenset({"arguments"}),
        min_version="5.14.1",
    ),
    "system_info": OsqueryTableSpec(
        table="system_info",
        spec_path="specs/system_info.table",
        platforms=frozenset({"linux", "macos", "windows"}),
        permission="unprivileged",
        columns=frozenset(
            {"hostname", "computer_name", "local_hostname", "uuid", "cpu_type"}
        ),
        restricted=frozenset({"hardware_serial", "board_serial"}),
        min_version="5.14.1",
    ),
    "pending_reboot_posture": OsqueryTableSpec(
        table="pending_reboot_posture",
        spec_path="uad-pack:pending-reboot-posture",
        platforms=frozenset({"linux", "macos", "windows"}),
        permission="unprivileged",
        columns=frozenset({"reboot_needed"}),
        restricted=frozenset(),
        min_version="5.14.1",
    ),
}

POSTURE_FIELDS: dict[str, PostureFieldSpec] = {
    "os_release": PostureFieldSpec(
        field_id="os_release",
        value_type="object",
        surfaces=frozenset({"osquery", "fleet"}),
        platforms=KNOWN_OSES,
        editions=frozenset({"free", "premium", "n/a"}),
        required_permission="unprivileged",
        min_osquery_version="5.14.1",
        min_fleet_version="4.62.0",
        verified_at_pin=True,
        catalog_target="software_catalog",
        description="Normalized OS release name, version, build, platform, and codename.",
    ),
    "uptime_seconds": PostureFieldSpec(
        field_id="uptime_seconds",
        value_type="integer",
        surfaces=frozenset({"osquery", "fleet"}),
        platforms=KNOWN_OSES,
        editions=frozenset({"free", "premium", "n/a"}),
        required_permission="unprivileged",
        min_osquery_version="5.14.1",
        min_fleet_version="4.62.0",
        verified_at_pin=True,
        catalog_target=None,
        description="Total host uptime in seconds from osquery uptime or Fleet host uptime.",
    ),
    "kernel_version": PostureFieldSpec(
        field_id="kernel_version",
        value_type="string",
        surfaces=frozenset({"osquery"}),
        platforms=frozenset({"linux"}),
        editions=frozenset({"n/a"}),
        required_permission="unprivileged",
        min_osquery_version="5.14.1",
        min_fleet_version=None,
        verified_at_pin=True,
        catalog_target=None,
        description="Running kernel version string without boot arguments.",
    ),
    "osquery_agent_version": PostureFieldSpec(
        field_id="osquery_agent_version",
        value_type="string",
        surfaces=frozenset({"fleet"}),
        platforms=KNOWN_OSES,
        editions=frozenset({"free", "premium"}),
        required_permission="observer",
        min_osquery_version=None,
        min_fleet_version="4.62.0",
        verified_at_pin=True,
        catalog_target=None,
        description="Reported osquery daemon version from Fleet host record.",
    ),
    "reboot_needed": PostureFieldSpec(
        field_id="reboot_needed",
        value_type="boolean",
        surfaces=frozenset({"osquery", "fleet"}),
        platforms=KNOWN_OSES,
        editions=frozenset({"free", "premium", "n/a"}),
        required_permission="unprivileged",
        min_osquery_version="5.14.1",
        min_fleet_version="4.62.0",
        verified_at_pin=True,
        catalog_target=None,
        description="Safe boolean reboot-required posture status (Fleet pending-reboot policy or bounded posture check).",
    ),
    "disk_encryption_enabled": PostureFieldSpec(
        field_id="disk_encryption_enabled",
        value_type="boolean",
        surfaces=frozenset({"fleet"}),
        platforms=KNOWN_OSES,
        editions=frozenset({"free", "premium"}),
        required_permission="observer",
        min_osquery_version=None,
        min_fleet_version="4.62.0",
        verified_at_pin=True,
        catalog_target=None,
        description="Boolean disk encryption status; null when unreported, never coerced to disabled.",
    ),
    "mdm_enrollment_status": PostureFieldSpec(
        field_id="mdm_enrollment_status",
        value_type="string",
        surfaces=frozenset({"fleet"}),
        platforms=frozenset({"macos", "windows"}),
        editions=frozenset({"free", "premium"}),
        required_permission="observer",
        min_osquery_version=None,
        min_fleet_version="4.62.0",
        verified_at_pin=True,
        catalog_target=None,
        description="Fleet MDM enrollment status string (macOS/Windows); null if unenrolled.",
    ),
    "team_posture_scope": PostureFieldSpec(
        field_id="team_posture_scope",
        value_type="string",
        surfaces=frozenset({"fleet"}),
        platforms=KNOWN_OSES,
        editions=frozenset({"premium"}),
        required_permission="observer",
        min_osquery_version=None,
        min_fleet_version="4.62.0",
        verified_at_pin=True,
        catalog_target=None,
        description="Fleet team posture scope (Fleet Premium only; 402 edition-gated on Free).",
    ),
    "os_eol_status": PostureFieldSpec(
        field_id="os_eol_status",
        value_type="string",
        surfaces=frozenset({"fleet"}),
        platforms=KNOWN_OSES,
        editions=frozenset({"free", "premium"}),
        required_permission="observer",
        min_osquery_version=None,
        min_fleet_version="4.65.0",
        verified_at_pin=False,
        catalog_target=None,
        description="Approved OS lifecycle posture field gated above pinned Fleet 4.62.0.",
    ),
    "kernel_lockdown_mode": PostureFieldSpec(
        field_id="kernel_lockdown_mode",
        value_type="string",
        surfaces=frozenset({"osquery"}),
        platforms=frozenset({"linux"}),
        editions=frozenset({"n/a"}),
        required_permission="unprivileged",
        min_osquery_version="5.16.0",
        min_fleet_version=None,
        verified_at_pin=False,
        catalog_target=None,
        description="Approved Linux kernel lockdown posture field gated above pinned osquery 5.14.1.",
    ),
}


@dataclass(frozen=True)
class FieldPostureClaim:
    field: str
    state: str
    value: Any
    permission_declared: str
    permission_granted: bool
    source: str
    source_version: str | None
    reason: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "field": self.field,
            "state": self.state,
            "value": self.value,
            "permission_declared": self.permission_declared,
            "permission_granted": self.permission_granted,
            "source": self.source,
            "source_version": self.source_version,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class SystemConfigCollectionResult:
    case_id: str
    source: str
    disposition: str
    field_states: dict[str, dict[str, Any]]
    dropped_fields: tuple[str, ...]
    raw_projected: dict[str, Any]
    detail: str | None


def _parse_semver(version: str | None) -> tuple[int, int, int] | None:
    if not isinstance(version, str):
        return None
    m = _SEMVER_RE.fullmatch(version.strip())
    if m is None:
        return None
    return int(m.group("maj")), int(m.group("min")), int(m.group("pat"))


def _version_at_least(actual: str | None, minimum: str | None) -> bool:
    if minimum is None:
        return True
    parsed_actual = _parse_semver(actual)
    parsed_min = _parse_semver(minimum)
    if parsed_actual is None or parsed_min is None:
        return False
    return parsed_actual >= parsed_min


def _sanitize_detail(message: str) -> str:
    return " ".join(str(message).split())[:300]


def _detect_forbidden_blob(payload: Any, path: str = "$") -> str | None:
    """Recursively inspect a payload for forbidden raw config dumps, registry dumps, or secrets."""
    if isinstance(payload, dict):
        for key, value in payload.items():
            key_str = str(key).lower()
            if key_str in FORBIDDEN_BLOB_KEYS:
                return f"forbidden configuration/secret key {key!r} at {path}"
            found = _detect_forbidden_blob(value, f"{path}.{key}")
            if found is not None:
                return found
    elif isinstance(payload, list):
        for idx, item in enumerate(payload):
            found = _detect_forbidden_blob(item, f"{path}[{idx}]")
            if found is not None:
                return found
    elif isinstance(payload, str):
        for pattern in _FORBIDDEN_BLOB_VALUE_PATTERNS:
            if pattern.search(payload):
                return f"forbidden raw configuration/secret blob content at {path}"
    return None


def capabilities() -> dict[str, Any]:
    """Return the JSON-serializable capability contract for system configuration discovery."""
    return {
        "schema_version": SCHEMA_VERSION,
        "phase": 2,
        "requires_phase1_gate": True,
        "read_only": True,
        "max_rows": MAX_ROWS,
        "max_limit": MAX_LIMIT,
        "pins": {"fleet": FLEET_PIN, "osquery": OSQUERY_PIN},
        "osquery_tables": [
            {
                "table": spec.table,
                "spec_path": spec.spec_path,
                "platforms": sorted(spec.platforms),
                "permission": spec.permission,
                "columns": sorted(spec.columns),
                "restricted": sorted(spec.restricted),
                "min_version": spec.min_version,
            }
            for spec in OSQUERY_CONFIG_TABLES.values()
        ],
        "posture_fields": [
            {
                "field_id": spec.field_id,
                "value_type": spec.value_type,
                "surfaces": sorted(spec.surfaces),
                "platforms": sorted(spec.platforms),
                "editions": sorted(spec.editions),
                "required_permission": spec.required_permission,
                "min_osquery_version": spec.min_osquery_version,
                "min_fleet_version": spec.min_fleet_version,
                "verified_at_pin": spec.verified_at_pin,
                "catalog_target": spec.catalog_target,
            }
            for spec in POSTURE_FIELDS.values()
        ],
        "forbidden_blob_tables": sorted(FORBIDDEN_BLOB_TABLES),
        "deferred_tables": [
            {"table": k, "reason": v} for k, v in sorted(DEFERRED_TABLES.items())
        ],
    }


def _evaluate_osquery_sql(sql: Any, os_name: str | None) -> tuple[str, str | None, tuple[str, ...], str]:
    """Conservative lexical gate for recorded osquery configuration statements."""
    if not isinstance(sql, str) or not sql.strip():
        return REJECTED_QUERY_SHAPE, None, (), "query must be a non-empty string"
    if "\x00" in sql:
        return REJECTED_QUERY_SHAPE, None, (), "query contains NUL byte"
    if "--" in sql or "/*" in sql or "*/" in sql:
        return REJECTED_QUERY_SHAPE, None, (), "SQL comments are not allowed"
    statement = sql.strip()
    if statement.endswith(";"):
        statement = statement[:-1].rstrip()
    if ";" in statement:
        return REJECTED_QUERY_SHAPE, None, (), "exactly one statement is allowed"
    for kw in _FORBIDDEN_SQL_KEYWORDS:
        if re.search(rf"\b{kw}\b", statement, re.IGNORECASE):
            return REJECTED_QUERY_SHAPE, None, (), f"keyword {kw} is not allowed"
    if len(re.findall(r"\bSELECT\b", statement, re.IGNORECASE)) != 1:
        return REJECTED_QUERY_SHAPE, None, (), "exactly one SELECT statement is allowed"
    match = _SELECT_RE.fullmatch(statement)
    if match is None:
        return REJECTED_QUERY_SHAPE, None, (), "expected SELECT <columns> FROM <table> [LIMIT n]"
    table = match.group("table").lower()
    if table in FORBIDDEN_BLOB_TABLES:
        return (
            REJECTED_FORBIDDEN_BLOB,
            table,
            (),
            f"table {table!r} exposes raw config files, registry dumps, or secrets",
        )
    if table in DEFERRED_TABLES:
        return NOT_COLLECTED, table, (), f"table {table!r} is deferred: {DEFERRED_TABLES[table]}"
    spec = OSQUERY_CONFIG_TABLES.get(table)
    if spec is None:
        return REJECTED_QUERY_SHAPE, table, (), f"table {table!r} is not in the allowlist"
    if os_name is not None:
        if os_name not in KNOWN_OSES:
            return (
                NOT_YET_VERIFIED,
                table,
                (),
                f"operating system {os_name!r} is not verified for osquery {OSQUERY_PIN}",
            )
        if os_name not in spec.platforms:
            return (
                UNSUPPORTED_FOR_OS,
                table,
                (),
                f"table {table!r} is unsupported for operating system {os_name!r}",
            )
    limit = match.group("limit")
    if limit is not None and (int(limit) < 1 or int(limit) > MAX_LIMIT):
        return REJECTED_QUERY_SHAPE, table, (), f"LIMIT {limit} out of 1..{MAX_LIMIT} bounds"

    cols: list[str] = []
    seen: set[str] = set()
    for part in match.group("columns").split(","):
        cm = _COLUMN_RE.fullmatch(part.strip())
        if cm is None:
            return REJECTED_QUERY_SHAPE, table, (), "only bare allowlisted column names allowed"
        col = cm.group("column").lower()
        if col in seen:
            return REJECTED_QUERY_SHAPE, table, (), f"duplicate column {col!r}"
        seen.add(col)
        if col in spec.restricted or col in RESTRICTED_COLUMNS:
            return REJECTED_RESTRICTED_FIELD, table, (), f"column {col!r} is restricted"
        if col in FORBIDDEN_BLOB_KEYS:
            return REJECTED_FORBIDDEN_BLOB, table, (), f"column {col!r} is a forbidden blob/secret field"
        if col not in spec.columns:
            return REJECTED_QUERY_SHAPE, table, (), f"column {col!r} is not allowlisted for {table!r}"
        cols.append(col)
    if not cols:
        return REJECTED_QUERY_SHAPE, table, (), "at least one column required"
    return ACCEPTED, table, tuple(cols), "approved read-only configuration query"


def _evaluate_fleet_request(
    method: Any, path: Any, os_name: str | None, edition: str
) -> tuple[str, str | None]:
    """Fail-closed observer REST gate for mock Fleet requests."""
    if not isinstance(method, str) or not isinstance(path, str):
        return REJECTED_ENDPOINT, "Fleet request requires method and path strings"
    upper = method.upper()
    if upper in {"POST", "PUT", "PATCH", "DELETE"}:
        return PROHIBITED_WRITE, f"write method {upper} is prohibited under passive Observer boundary"
    if upper != "GET":
        return REJECTED_ENDPOINT, f"unsupported HTTP method {upper!r}"
    if path in FLEET_FORBIDDEN_BLOB_PATHS or any(
        path.startswith(prefix + "/") for prefix in FLEET_FORBIDDEN_BLOB_PATHS
    ):
        return REJECTED_FORBIDDEN_BLOB, f"endpoint {path!r} exposes secrets or raw configuration profiles"
    if not any(pat.fullmatch(path) for pat in _FLEET_ALLOWED_PATH_PATTERNS):
        return REJECTED_ENDPOINT, f"endpoint {path!r} is not in the approved Observer allowlist"
    if path.endswith("/mdm") and os_name is not None:
        if os_name not in KNOWN_OSES:
            return NOT_YET_VERIFIED, f"OS {os_name!r} is not verified for Fleet MDM"
        if os_name not in {"macos", "windows"}:
            return UNSUPPORTED_FOR_OS, f"Fleet MDM endpoint is unsupported on {os_name!r}"
    if path == "/api/v1/fleet/teams" and edition == "free":
        return REJECTED_EDITION_GATED, "Fleet /teams requires Fleet Premium edition"
    return ACCEPTED, None


def _classify_osquery_error(message: str) -> str:
    text = message.lower()
    if "no such table" in text:
        return UNSUPPORTED_FOR_OS
    if any(
        marker in text
        for marker in (
            "permission denied",
            "operation not permitted",
            "not authorized",
            "full disk access",
            "tcc",
        )
    ):
        return OS_PERMISSION_LIMITED
    if any(marker in text for marker in ("timeout", "timed out", "deadline exceeded")):
        return RETRYABLE_RUNTIME_ERROR
    return REJECTED_UNEXPECTED_RESULT


def _classify_http_status(status: int) -> str:
    if status == 401:
        return REJECTED_AUTH
    if status == 402:
        return REJECTED_EDITION_GATED
    if status == 403:
        return REJECTED_PERMISSION
    if status == 429:
        return RETRYABLE_RATE_LIMITED
    if 500 <= status <= 599:
        return RETRYABLE_UPSTREAM_ERROR
    if status == 200:
        return ACCEPTED
    return REJECTED_UNEXPECTED_RESULT


def _normalize_osquery_payload(payload: Any) -> tuple[list[dict[str, Any]] | None, str | None]:
    if isinstance(payload, list) and all(isinstance(r, dict) for r in payload):
        return payload, None
    if isinstance(payload, dict):
        if isinstance(payload.get("rows"), list) and all(
            isinstance(r, dict) for r in payload["rows"]
        ):
            return payload["rows"], None
        if isinstance(payload.get("columns"), dict):
            return [payload["columns"]], None
        if isinstance(payload.get("snapshot"), list) and all(
            isinstance(r, dict) for r in payload["snapshot"]
        ):
            return payload["snapshot"], None
    return None, "recorded osquery payload is not a recognized result shape"


def _permission_sufficient(declared: str, required: str, *, source: str) -> bool:
    if declared == required:
        return True
    if source == "fleet" and declared == "observer" and required == "unprivileged":
        return True
    if source == "osquery" and declared in {"root", "system"} and required == "unprivileged":
        return True
    return False


def _gate_field(
    spec: PostureFieldSpec,
    *,
    source: str,
    os_name: str | None,
    edition: str,
    declared_permission: str,
    runtime_versions: Mapping[str, Any],
) -> FieldPostureClaim | None:
    """Apply OS, edition, permission, and version gates before reading a field's value."""
    src_ver = runtime_versions.get(source)
    if source not in spec.surfaces:
        return FieldPostureClaim(
            spec.field_id,
            FIELD_UNSUPPORTED_FOR_OS,
            None,
            spec.required_permission,
            False,
            source,
            src_ver,
            f"field {spec.field_id!r} is not provided by surface {source!r}",
        )
    if os_name is not None:
        if os_name not in KNOWN_OSES:
            return FieldPostureClaim(
                spec.field_id,
                FIELD_NOT_YET_VERIFIED,
                None,
                spec.required_permission,
                False,
                source,
                src_ver,
                f"OS {os_name!r} is not yet verified at current pins",
            )
        if os_name not in spec.platforms:
            return FieldPostureClaim(
                spec.field_id,
                FIELD_UNSUPPORTED_FOR_OS,
                None,
                spec.required_permission,
                False,
                source,
                src_ver,
                f"field {spec.field_id!r} unsupported on OS {os_name!r}",
            )
    if source == "fleet" and edition not in spec.editions:
        return FieldPostureClaim(
            spec.field_id,
            FIELD_EDITION_GATED,
            None,
            spec.required_permission,
            False,
            source,
            src_ver,
            f"field {spec.field_id!r} requires edition {sorted(spec.editions)}, got {edition!r}",
        )
    if not spec.verified_at_pin:
        req_ver = spec.min_fleet_version if source == "fleet" else spec.min_osquery_version
        pin_ver = FLEET_PIN if source == "fleet" else OSQUERY_PIN
        return FieldPostureClaim(
            spec.field_id,
            FIELD_VERSION_GATED,
            None,
            spec.required_permission,
            False,
            source,
            src_ver,
            f"version_gated: requires {source}>={req_ver}, pinned={pin_ver}",
        )
    min_req = spec.min_fleet_version if source == "fleet" else spec.min_osquery_version
    if min_req is not None and not _version_at_least(src_ver, min_req):
        return FieldPostureClaim(
            spec.field_id,
            FIELD_VERSION_GATED,
            None,
            spec.required_permission,
            False,
            source,
            src_ver,
            f"version_gated: host {source} version {src_ver!r} < minimum {min_req!r}",
        )
    if not _permission_sufficient(declared_permission, spec.required_permission, source=source):
        return FieldPostureClaim(
            spec.field_id,
            FIELD_DENIED,
            None,
            spec.required_permission,
            False,
            source,
            src_ver,
            f"declared permission {declared_permission!r} lacks {spec.required_permission!r}",
        )
    return None


def _boolean_claim(
    spec: PostureFieldSpec,
    raw_val: Any,
    *,
    source: str,
    src_ver: str | None,
    absent_reason: str = "field_value_null",
) -> FieldPostureClaim:
    """Strictly separate True (enabled), False (disabled), and None (null)."""
    if raw_val is True:
        return FieldPostureClaim(
            spec.field_id, FIELD_ENABLED, True, spec.required_permission, True, source, src_ver, None
        )
    if raw_val is False:
        return FieldPostureClaim(
            spec.field_id, FIELD_DISABLED, False, spec.required_permission, True, source, src_ver, None
        )
    return FieldPostureClaim(
        spec.field_id, FIELD_NULL, None, spec.required_permission, True, source, src_ver, absent_reason
    )


def _extract_fleet_field(
    spec: PostureFieldSpec,
    body: Mapping[str, Any],
    *,
    src_ver: str | None,
) -> FieldPostureClaim:
    """Extract and normalize one approved posture field from a mock Fleet REST body."""
    fid = spec.field_id
    if fid == "os_release":
        os_ver = body.get("os_version")
        platform = body.get("platform")
        if os_ver is None and platform is None:
            return FieldPostureClaim(
                fid, FIELD_NULL, None, spec.required_permission, True, "fleet", src_ver, "field_value_null"
            )
        rel = {
            "os_version": os_ver,
            "platform": platform,
            "platform_like": body.get("platform_like"),
            "build": body.get("build"),
            "code_name": body.get("code_name"),
        }
        return FieldPostureClaim(
            fid, FIELD_OBSERVED, rel, spec.required_permission, True, "fleet", src_ver, None
        )
    if fid == "uptime_seconds":
        uptime_ns = body.get("uptime")
        if isinstance(uptime_ns, int) and not isinstance(uptime_ns, bool) and uptime_ns >= 0:
            return FieldPostureClaim(
                fid,
                FIELD_OBSERVED,
                uptime_ns // 1_000_000_000,
                spec.required_permission,
                True,
                "fleet",
                src_ver,
                None,
            )
        return FieldPostureClaim(
            fid, FIELD_NULL, None, spec.required_permission, True, "fleet", src_ver, "field_value_null"
        )
    if fid == "osquery_agent_version":
        val = body.get("osquery_version")
        if isinstance(val, str) and val:
            return FieldPostureClaim(
                fid, FIELD_OBSERVED, val, spec.required_permission, True, "fleet", src_ver, None
            )
        return FieldPostureClaim(
            fid, FIELD_NULL, None, spec.required_permission, True, "fleet", src_ver, "field_value_null"
        )
    if fid == "disk_encryption_enabled":
        return _boolean_claim(spec, body.get("disk_encryption_enabled"), source="fleet", src_ver=src_ver)
    if fid == "reboot_needed":
        policies = body.get("policies")
        if isinstance(policies, list):
            for pol in policies:
                if isinstance(pol, dict) and pol.get("name") == "pending-reboot":
                    resp = pol.get("response")
                    if resp == "fail":
                        return _boolean_claim(spec, True, source="fleet", src_ver=src_ver)
                    if resp == "pass":
                        return _boolean_claim(spec, False, source="fleet", src_ver=src_ver)
                    return _boolean_claim(
                        spec, None, source="fleet", src_ver=src_ver, absent_reason="policy_response_empty_or_null"
                    )
        return _boolean_claim(
            spec, None, source="fleet", src_ver=src_ver, absent_reason="pending_reboot_policy_absent"
        )
    if fid == "mdm_enrollment_status":
        mdm_obj = body.get("mdm")
        if isinstance(mdm_obj, dict) and mdm_obj.get("status") == 403:
            return FieldPostureClaim(
                fid,
                FIELD_DENIED,
                None,
                spec.required_permission,
                False,
                "fleet",
                src_ver,
                _sanitize_detail(str(mdm_obj.get("error", "http_403_forbidden"))),
            )
        if isinstance(mdm_obj, dict):
            status_val = mdm_obj.get("enrollment_status")
            if isinstance(status_val, str) and status_val:
                return FieldPostureClaim(
                    fid, FIELD_OBSERVED, status_val, spec.required_permission, True, "fleet", src_ver, None
                )
        direct_status = body.get("enrollment_status")
        if isinstance(direct_status, str) and direct_status:
            return FieldPostureClaim(
                fid, FIELD_OBSERVED, direct_status, spec.required_permission, True, "fleet", src_ver, None
            )
        return FieldPostureClaim(
            fid, FIELD_NULL, None, spec.required_permission, True, "fleet", src_ver, "mdm_not_enrolled_or_null"
        )
    if fid == "team_posture_scope":
        teams = body.get("teams")
        if isinstance(teams, list) and teams:
            names = [t.get("name") for t in teams if isinstance(t, dict) and isinstance(t.get("name"), str)]
            if names:
                return FieldPostureClaim(
                    fid, FIELD_OBSERVED, ", ".join(names), spec.required_permission, True, "fleet", src_ver, None
                )
        team_name = body.get("team_name")
        if isinstance(team_name, str) and team_name:
            return FieldPostureClaim(
                fid, FIELD_OBSERVED, team_name, spec.required_permission, True, "fleet", src_ver, None
            )
        return FieldPostureClaim(
            fid, FIELD_NULL, None, spec.required_permission, True, "fleet", src_ver, "field_value_null"
        )
    return FieldPostureClaim(
        fid, FIELD_NULL, None, spec.required_permission, True, "fleet", src_ver, "field_value_null"
    )


def _extract_osquery_field(
    spec: PostureFieldSpec,
    table: str,
    projected_row: Mapping[str, Any],
    *,
    src_ver: str | None,
) -> FieldPostureClaim:
    """Extract and normalize one approved posture field from a projected osquery row."""
    fid = spec.field_id
    if fid == "os_release" and table == "os_version":
        non_null = {k: v for k, v in projected_row.items() if v is not None and v != ""}
        if not non_null:
            return FieldPostureClaim(
                fid, FIELD_NULL, None, spec.required_permission, True, "osquery", src_ver, "field_value_null"
            )
        return FieldPostureClaim(
            fid, FIELD_OBSERVED, dict(projected_row), spec.required_permission, True, "osquery", src_ver, None
        )
    if fid == "uptime_seconds" and table == "uptime":
        raw_secs = projected_row.get("total_seconds")
        if isinstance(raw_secs, str) and raw_secs.isdigit():
            raw_secs = int(raw_secs)
        if isinstance(raw_secs, int) and not isinstance(raw_secs, bool) and raw_secs >= 0:
            return FieldPostureClaim(
                fid, FIELD_OBSERVED, raw_secs, spec.required_permission, True, "osquery", src_ver, None
            )
        return FieldPostureClaim(
            fid, FIELD_NULL, None, spec.required_permission, True, "osquery", src_ver, "field_value_null"
        )
    if fid == "kernel_version" and table == "kernel_info":
        ver = projected_row.get("version")
        if isinstance(ver, str) and ver:
            return FieldPostureClaim(
                fid, FIELD_OBSERVED, ver, spec.required_permission, True, "osquery", src_ver, None
            )
        return FieldPostureClaim(
            fid, FIELD_NULL, None, spec.required_permission, True, "osquery", src_ver, "field_value_null"
        )
    if fid == "reboot_needed" and table == "pending_reboot_posture":
        return _boolean_claim(spec, projected_row.get("reboot_needed"), source="osquery", src_ver=src_ver)
    return FieldPostureClaim(
        fid, FIELD_NULL, None, spec.required_permission, True, "osquery", src_ver, "field_value_null"
    )


def _summarize_disposition(claims: dict[str, FieldPostureClaim], dropped: list[str]) -> str:
    if not claims:
        return ACCEPTED_EMPTY
    states = {c.state for c in claims.values()}
    good_states = {FIELD_OBSERVED, FIELD_ENABLED, FIELD_DISABLED}
    if states <= good_states and not dropped:
        return ACCEPTED
    if states & good_states:
        return ACCEPTED_PARTIAL
    if states == {FIELD_VERSION_GATED}:
        return VERSION_GATED
    if states == {FIELD_DENIED}:
        return OS_PERMISSION_LIMITED
    if states == {FIELD_EDITION_GATED}:
        return REJECTED_EDITION_GATED
    if states == {FIELD_UNSUPPORTED_FOR_OS}:
        return UNSUPPORTED_FOR_OS
    if states == {FIELD_NOT_YET_VERIFIED}:
        return NOT_YET_VERIFIED
    return ACCEPTED_PARTIAL


def collect(case: Mapping[str, Any]) -> SystemConfigCollectionResult:
    """Replay one synthetic system-configuration-discovery case through all gates."""
    case_id = str(case.get("id", ""))
    kind = str(case.get("kind", ""))
    source = "osquery" if kind == "osquery-recorded" else "fleet"
    os_name = case.get("os")
    edition = str(case.get("edition", "n/a"))
    declared_perm = str(case.get("declared_permission", ""))
    runtime_versions = case.get("runtime_versions") or {}
    requested_fields = list(case.get("requested_fields") or [])
    request = case.get("request") or {}
    recorded = case.get("recorded")

    # 1. Phase 1 passive inventory gate + explicit opt-in check.
    gate = case.get("phase1_gate")
    if not isinstance(gate, dict) or gate.get("passed") is not True or gate.get("opt_in_posture_discovery") is not True:
        return SystemConfigCollectionResult(
            case_id,
            source,
            REJECTED_PHASE1_GATE,
            {},
            (),
            {},
            "Phase 1 passive inventory gate and posture opt-in must pass before Phase 2 discovery",
        )

    # 2. Pre-replay query / endpoint gate.
    if kind == "osquery-recorded":
        disp, table, cols, detail = _evaluate_osquery_sql(request.get("query"), os_name)
        if disp != ACCEPTED:
            return SystemConfigCollectionResult(case_id, source, disp, {}, (), {}, detail)
    elif kind == "fleet-mock-rest":
        disp, detail = _evaluate_fleet_request(
            request.get("method"), request.get("path"), os_name, edition
        )
        if disp != ACCEPTED:
            field_states: dict[str, dict[str, Any]] = {}
            if disp in {REJECTED_EDITION_GATED, UNSUPPORTED_FOR_OS, NOT_YET_VERIFIED}:
                target_state = (
                    FIELD_EDITION_GATED
                    if disp == REJECTED_EDITION_GATED
                    else FIELD_UNSUPPORTED_FOR_OS
                    if disp == UNSUPPORTED_FOR_OS
                    else FIELD_NOT_YET_VERIFIED
                )
                for fid in requested_fields:
                    spec = POSTURE_FIELDS.get(fid)
                    if spec is not None:
                        field_states[fid] = FieldPostureClaim(
                            fid,
                            target_state,
                            None,
                            spec.required_permission,
                            False,
                            "fleet",
                            runtime_versions.get("fleet"),
                            detail,
                        ).to_dict()
            return SystemConfigCollectionResult(case_id, source, disp, field_states, (), {}, detail)
        table = None
        cols = ()
    else:
        return SystemConfigCollectionResult(
            case_id, source, REJECTED_UNEXPECTED_RESULT, {}, (), {}, f"unsupported case kind {kind!r}"
        )

    # 3. Recorded payload inspection for forbidden raw configuration blobs / secrets.
    blob_err = _detect_forbidden_blob(recorded)
    if blob_err is not None:
        return SystemConfigCollectionResult(
            case_id, source, REJECTED_FORBIDDEN_BLOB, {}, (), {}, blob_err
        )

    # 4. Separate unapproved fields from approved fields.
    dropped_fields: list[str] = []
    approved_specs: list[PostureFieldSpec] = []
    for fid in requested_fields:
        spec = POSTURE_FIELDS.get(fid)
        if spec is None:
            dropped_fields.append(fid)
        else:
            approved_specs.append(spec)

    # 5. Replay recorded response.
    if kind == "fleet-mock-rest":
        if not isinstance(recorded, dict) or not isinstance(recorded.get("http_status"), int) or isinstance(recorded.get("http_status"), bool):
            return SystemConfigCollectionResult(
                case_id, source, REJECTED_UNEXPECTED_RESULT, {}, tuple(sorted(dropped_fields)), {}, "mock REST payload requires integer http_status"
            )
        http_status = recorded["http_status"]
        http_disp = _classify_http_status(http_status)
        if http_disp != ACCEPTED:
            field_states = {}
            if http_disp in {REJECTED_PERMISSION, REJECTED_EDITION_GATED}:
                target_state = FIELD_DENIED if http_disp == REJECTED_PERMISSION else FIELD_EDITION_GATED
                reason = f"http_{http_status}_{http_disp}"
                for spec in approved_specs:
                    field_states[spec.field_id] = FieldPostureClaim(
                        spec.field_id,
                        target_state,
                        None,
                        spec.required_permission,
                        False,
                        "fleet",
                        runtime_versions.get("fleet"),
                        reason,
                    ).to_dict()
            return SystemConfigCollectionResult(
                case_id,
                source,
                http_disp,
                field_states,
                tuple(sorted(dropped_fields)),
                {},
                f"mock Fleet REST status {http_status}",
            )
        body = recorded.get("body")
        if not isinstance(body, dict):
            return SystemConfigCollectionResult(
                case_id, source, REJECTED_UNEXPECTED_RESULT, {}, tuple(sorted(dropped_fields)), {}, "mock Fleet REST body must be an object"
            )
        claims: dict[str, FieldPostureClaim] = {}
        for spec in approved_specs:
            gated = _gate_field(
                spec,
                source="fleet",
                os_name=os_name,
                edition=edition,
                declared_permission=declared_perm,
                runtime_versions=runtime_versions,
            )
            if gated is not None:
                claims[spec.field_id] = gated
            else:
                claims[spec.field_id] = _extract_fleet_field(
                    spec, body, src_ver=runtime_versions.get("fleet")
                )
        raw_projected = {
            k: claims[k].value
            for k in sorted(claims)
            if claims[k].state in {FIELD_OBSERVED, FIELD_ENABLED, FIELD_DISABLED}
        }
        final_disp = _summarize_disposition(claims, dropped_fields)
        return SystemConfigCollectionResult(
            case_id,
            source,
            final_disp,
            {k: claims[k].to_dict() for k in claims},
            tuple(sorted(dropped_fields)),
            raw_projected,
            None,
        )

    # kind == "osquery-recorded"
    if isinstance(recorded, dict):
        status = recorded.get("status")
        if isinstance(status, int) and not isinstance(status, bool) and status != 0:
            msg = str(recorded.get("message") or recorded.get("error") or f"osquery status {status}")
            err_disp = _classify_osquery_error(msg)
            field_states = {}
            if err_disp == OS_PERMISSION_LIMITED:
                for spec in approved_specs:
                    field_states[spec.field_id] = FieldPostureClaim(
                        spec.field_id,
                        FIELD_DENIED,
                        None,
                        spec.required_permission,
                        False,
                        "osquery",
                        runtime_versions.get("osquery"),
                        _sanitize_detail(msg),
                    ).to_dict()
            return SystemConfigCollectionResult(
                case_id,
                source,
                err_disp,
                field_states,
                tuple(sorted(dropped_fields)),
                {},
                _sanitize_detail(msg),
            )
        if "error" in recorded and "rows" not in recorded and "columns" not in recorded:
            msg = str(recorded["error"])
            return SystemConfigCollectionResult(
                case_id,
                source,
                _classify_osquery_error(msg),
                {},
                tuple(sorted(dropped_fields)),
                {},
                _sanitize_detail(msg),
            )

    rows, malformed = _normalize_osquery_payload(recorded)
    if rows is None:
        return SystemConfigCollectionResult(
            case_id, source, REJECTED_UNEXPECTED_RESULT, {}, tuple(sorted(dropped_fields)), {}, malformed
        )
    if not rows:
        return SystemConfigCollectionResult(
            case_id, source, ACCEPTED_EMPTY, {}, tuple(sorted(dropped_fields)), {}, "empty result set"
        )

    assert table is not None
    table_spec = OSQUERY_CONFIG_TABLES[table]
    first_row = rows[0]
    projected_row: dict[str, Any] = {}
    for col in cols:
        projected_row[col] = first_row.get(col)
    for extra_col in set(first_row) - set(cols):
        if extra_col not in table_spec.columns:
            dropped_fields.append(f"{table}.{extra_col}")

    claims = {}
    for spec in approved_specs:
        gated = _gate_field(
            spec,
            source="osquery",
            os_name=os_name,
            edition=edition,
            declared_permission=declared_perm,
            runtime_versions=runtime_versions,
        )
        if gated is not None:
            claims[spec.field_id] = gated
        else:
            claims[spec.field_id] = _extract_osquery_field(
                spec, table, projected_row, src_ver=runtime_versions.get("osquery")
            )

    final_disp = _summarize_disposition(claims, dropped_fields)
    return SystemConfigCollectionResult(
        case_id,
        source,
        final_disp,
        {k: claims[k].to_dict() for k in claims},
        tuple(sorted(set(dropped_fields))),
        projected_row,
        None,
    )


def _fail(where: str, msg: str) -> None:
    raise DiscoveryContractError(f"{where}: {msg}")


def _mapping(val: Any, where: str) -> Mapping[str, Any]:
    if not isinstance(val, dict):
        _fail(where, "expected an object")
    return val


def _string_list(val: Any, where: str, *, allow_empty: bool = True) -> tuple[str, ...]:
    if not isinstance(val, list):
        _fail(where, "expected a list")
    if not allow_empty and not val:
        _fail(where, "expected a non-empty list")
    out: list[str] = []
    for item in val:
        if not isinstance(item, str) or not item:
            _fail(where, "expected non-empty strings")
        out.append(item)
    if len(set(out)) != len(out):
        _fail(where, "duplicate values")
    return tuple(out)


def validate_fixture(document: Any) -> dict[str, Any]:
    """Validate the system-configuration-discovery fixture fail-closed."""
    doc = _mapping(document, "fixture")
    keys = set(doc)
    if keys != TOP_LEVEL_FIELDS:
        _fail("fixture", f"expected exactly {sorted(TOP_LEVEL_FIELDS)}, got {sorted(keys)}")
    if doc["schema_version"] != SCHEMA_VERSION:
        _fail("schema_version", f"expected {SCHEMA_VERSION!r}")
    if doc["synthetic"] is not True:
        _fail("synthetic", "expected true: fixtures must be synthetic")

    pins = _mapping(doc["pins"], "pins")
    if pins != {"fleet": FLEET_PIN, "osquery": OSQUERY_PIN}:
        _fail("pins", f"expected fleet={FLEET_PIN!r} and osquery={OSQUERY_PIN!r}")

    licenses = _mapping(doc["licenses"], "licenses")
    if set(licenses) != {"osquery", "fleet"}:
        _fail("licenses", "expected exactly osquery and fleet entries")
    for src_key, expected_expr in (
        ("osquery", OSQUERY_LICENSE_EXPRESSION),
        ("fleet", FLEET_LICENSE_EXPRESSION),
    ):
        entry = _mapping(licenses[src_key], f"licenses.{src_key}")
        if set(entry) != {"expression", "selected_route", "vendored_upstream_source"}:
            _fail(f"licenses.{src_key}", "unexpected license fields")
        if entry["expression"] != expected_expr:
            _fail(f"licenses.{src_key}.expression", f"expected {expected_expr!r}")
        if entry["selected_route"] is not None:
            _fail(f"licenses.{src_key}.selected_route", "must be null when nothing is vendored")
        if entry["vendored_upstream_source"] is not False:
            _fail(f"licenses.{src_key}.vendored_upstream_source", "must be false")

    if doc["capabilities"] != capabilities():
        _fail("capabilities", "fixture capabilities must match module capabilities() verbatim")

    cases = doc["cases"]
    if not isinstance(cases, list) or not cases:
        _fail("cases", "expected a non-empty list")

    seen_ids: set[str] = set()
    seen_tags: set[str] = set()
    for idx, raw in enumerate(cases):
        where = f"cases[{idx}]"
        case = _mapping(raw, where)
        ckeys = set(case)
        missing = CASE_REQUIRED_FIELDS - ckeys
        if missing:
            _fail(where, f"missing required fields: {sorted(missing)}")
        extra = ckeys - CASE_REQUIRED_FIELDS - CASE_OPTIONAL_FIELDS
        if extra:
            _fail(where, f"unknown fields: {sorted(extra)}")
        cid = case["id"]
        if not isinstance(cid, str) or not _CASE_ID_RE.fullmatch(cid):
            _fail(f"{where}.id", "expected kebab-case identifier")
        if cid in seen_ids:
            _fail(where, f"duplicate case id {cid!r}")
        seen_ids.add(cid)

        if case["kind"] not in CASE_KINDS:
            _fail(f"{where}.kind", f"expected one of {sorted(CASE_KINDS)}")

        gate = _mapping(case["phase1_gate"], f"{where}.phase1_gate")
        if set(gate) != {"passed", "opt_in_posture_discovery"} or not all(
            isinstance(gate[k], bool) for k in gate
        ):
            _fail(f"{where}.phase1_gate", "expected boolean passed and opt_in_posture_discovery")

        os_val = case["os"]
        if os_val is not None and (not isinstance(os_val, str) or os_val not in ALL_OSES_OR_UNVERIFIED):
            _fail(f"{where}.os", f"unsupported OS {os_val!r}")
        if case["edition"] not in ALLOWED_EDITIONS:
            _fail(f"{where}.edition", f"expected one of {sorted(ALLOWED_EDITIONS)}")
        if case["declared_permission"] not in ALLOWED_PERMISSIONS:
            _fail(f"{where}.declared_permission", f"expected one of {sorted(ALLOWED_PERMISSIONS)}")

        rver = _mapping(case["runtime_versions"], f"{where}.runtime_versions")
        if set(rver) != {"osquery", "fleet"}:
            _fail(f"{where}.runtime_versions", "expected exactly osquery and fleet keys")

        _string_list(case["requested_fields"], f"{where}.requested_fields", allow_empty=False)
        _mapping(case["request"], f"{where}.request")

        case_tags = _string_list(case["tags"], f"{where}.tags", allow_empty=False)
        for tag in case_tags:
            if tag not in TAGS:
                _fail(f"{where}.tags", f"unsupported tag {tag!r}")
        seen_tags.update(case_tags)

        exp = _mapping(case["expected"], f"{where}.expected")
        if set(exp) != EXPECTED_FIELDS:
            _fail(f"{where}.expected", f"expected exactly {sorted(EXPECTED_FIELDS)}")
        if exp["disposition"] not in DISPOSITIONS:
            _fail(f"{where}.expected.disposition", f"unsupported disposition {exp['disposition']!r}")
        fstates = _mapping(exp["field_states"], f"{where}.expected.field_states")
        for fid, fobj in fstates.items():
            fmap = _mapping(fobj, f"{where}.expected.field_states[{fid}]")
            if fmap.get("state") not in FIELD_STATES:
                _fail(f"{where}.expected.field_states[{fid}].state", "unsupported field state")
            if "value" not in fmap:
                _fail(f"{where}.expected.field_states[{fid}]", "missing value key")
        _string_list(exp["dropped_fields"], f"{where}.expected.dropped_fields", allow_empty=True)

    missing_tags = REQUIRED_TAGS - seen_tags
    if missing_tags:
        _fail("cases", f"missing required replay categories: {sorted(missing_tags)}")
    return dict(doc)


def load_fixture(path: str | Path) -> dict[str, Any]:
    """Read and validate the system configuration discovery fixture."""
    p = Path(path)
    try:
        raw = p.read_text(encoding="utf-8")
    except OSError as exc:
        raise DiscoveryContractError(f"{p}: cannot read fixture: {exc}") from exc
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise DiscoveryContractError(f"{p}: invalid JSON: {exc}") from exc
    return validate_fixture(parsed)


def fixture_digest(path: str | Path) -> str:
    """Return the SHA-256 hex digest of the fixture file bytes."""
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def replay(fixture: Mapping[str, Any]) -> tuple[SystemConfigCollectionResult, ...]:
    """Replay all cases in a validated fixture."""
    return tuple(collect(case) for case in fixture["cases"])


def build_observation(
    result: SystemConfigCollectionResult,
    *,
    source_id: str,
    device_id: str,
    observation_id: str,
    observed_at: str,
    ingested_at: str,
    collector_version: str,
) -> dict[str, Any]:
    """Wrap a collected posture result in the UAD observation v1 envelope for user_data."""
    observable = {
        ACCEPTED,
        ACCEPTED_PARTIAL,
        ACCEPTED_EMPTY,
        VERSION_GATED,
        OS_PERMISSION_LIMITED,
    }
    if result.disposition not in observable:
        raise DiscoveryContractError(
            f"case {result.case_id}: disposition {result.disposition!r} cannot be admitted to user_data"
        )
    for name, value in (
        ("source_id", source_id),
        ("device_id", device_id),
        ("observation_id", observation_id),
    ):
        if not isinstance(value, str) or not _UUID_RE.fullmatch(value):
            raise DiscoveryContractError(f"{name} must be a lowercase UUID")
    for name, value in (
        ("observed_at", observed_at),
        ("ingested_at", ingested_at),
        ("collector_version", collector_version),
    ):
        if not isinstance(value, str) or not value:
            raise DiscoveryContractError(f"{name} must be a non-empty string")

    payload_for_digest = {
        "source": result.source,
        "disposition": result.disposition,
        "field_states": result.field_states,
        "raw_projected": result.raw_projected,
    }
    digest = hashlib.sha256(
        json.dumps(payload_for_digest, sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()[:16]

    if result.disposition == ACCEPTED:
        q_state = "observed"
        q_reasons: list[str] = []
    elif result.disposition == ACCEPTED_PARTIAL:
        q_state = "partial"
        q_reasons = sorted(
            f"{info['state']}:{fid}"
            for fid, info in result.field_states.items()
            if info["state"] not in {FIELD_OBSERVED, FIELD_ENABLED, FIELD_DISABLED}
        )
        if result.dropped_fields:
            q_reasons.extend(f"dropped:{f}" for f in result.dropped_fields)
    else:
        q_state = "unknown"
        q_reasons = [f"disposition:{result.disposition}"]

    return {
        "source_id": source_id,
        "source_record_id": f"{result.source}:sysconfig:{result.case_id}:{digest}",
        "device_id": device_id,
        "observation_id": observation_id,
        "observed_at": observed_at,
        "ingested_at": ingested_at,
        "schema_version": SCHEMA_VERSION,
        "collector_version": collector_version,
        "raw_value": {
            "source": result.source,
            "projected": dict(result.raw_projected),
        },
        "normalized_value": {
            "disposition": result.disposition,
            "posture_fields": dict(result.field_states),
        },
        "catalog_id": None,
        "match_confidence": None,
        "quality": {
            "state": q_state,
            "reasons": q_reasons,
        },
    }


def render_capability_table() -> str:
    """Render the bounded posture fields table as Markdown."""
    lines = [
        "| field | type | surfaces | OSes | editions | permission | min version | verified at pin | catalog target |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for spec in POSTURE_FIELDS.values():
        min_parts = []
        if spec.min_osquery_version:
            min_parts.append(f"osquery>={spec.min_osquery_version}")
        if spec.min_fleet_version:
            min_parts.append(f"fleet>={spec.min_fleet_version}")
        lines.append(
            "| `{fid}` | {vtype} | {surfaces} | {oses} | {editions} | {perm} | {min_ver} | {ver} | {cat} |".format(
                fid=spec.field_id,
                vtype=spec.value_type,
                surfaces=", ".join(sorted(spec.surfaces)),
                oses=", ".join(sorted(spec.platforms)),
                editions=", ".join(sorted(spec.editions)),
                perm=spec.required_permission,
                min_ver="; ".join(min_parts) or "n/a",
                ver="yes" if spec.verified_at_pin else "no (version-gated)",
                cat=spec.catalog_target or "none (user_data)",
            )
        )
    return "\n".join(lines)


def render_case_table(fixture: Mapping[str, Any]) -> str:
    """Render the fixture replay cases as Markdown."""
    lines = [
        "| case | kind | OS | edition | permission | expected disposition | field states |",
        "|---|---|---|---|---|---|---|",
    ]
    for case in fixture["cases"]:
        fstates = ", ".join(
            f"`{k}`={v['state']}"
            for k, v in sorted(case["expected"]["field_states"].items())
        ) or "none"
        lines.append(
            "| `{cid}` | {kind} | {os_name} | {edition} | {perm} | `{disp}` | {fstates} |".format(
                cid=case["id"],
                kind=case["kind"],
                os_name=case["os"] or "any",
                edition=case["edition"],
                perm=case["declared_permission"],
                disp=case["expected"]["disposition"],
                fstates=fstates,
            )
        )
    return "\n".join(lines)
