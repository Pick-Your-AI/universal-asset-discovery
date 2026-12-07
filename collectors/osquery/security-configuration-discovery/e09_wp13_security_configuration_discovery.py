"""Security configuration discovery contract & offline replay adapter (UAD-E09-WP13-T01).

Stdlib only (Python 3.12+). Phase 2 passive defensive-posture collector that
operates strictly after the Phase 1 passive inventory gate. It replays synthetic
mock Fleet REST responses (``fleet-v4.62.0``) and recorded osquery evidence
(``5.14.1``) over a bounded set of explicitly approved defensive posture signals
(firewall, disk encryption, Gatekeeper, SIP, antivirus posture) with declared
acquisition permissions and observation timestamps.

Safety, privacy, and scope invariants:
- Never executes osquery, never opens sockets, never runs shell commands, and
  never accesses production endpoints, host filesystems, or registries.
- Reads defensive posture signals only: credentials, secrets, recovery keys,
  exploit checks, and vulnerability verification are rejected fail-closed.
- Every signal claim uses the three-state contract (``supported``, ``unknown``,
  ``denied``) with an explicit timezone-aware ``observed_at`` timestamp.
- Output is strictly ``signal_only`` (``compliance_verdict = None``): one signal
  is never equated to overall device compliance.
- Emits unit-specific posture observations wrapped in ``schemas/observations/v1.json``
  targeting PostgreSQL ``user_data`` only.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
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

# Mandatory three-state vocabulary for every evaluated signal claim.
SIGNAL_SUPPORTED = "supported"
SIGNAL_UNKNOWN = "unknown"
SIGNAL_DENIED = "denied"
SIGNAL_STATES = frozenset({SIGNAL_SUPPORTED, SIGNAL_UNKNOWN, SIGNAL_DENIED})

# Case-level dispositions.
ACCEPTED = "accepted"
ACCEPTED_EMPTY = "accepted_empty"
ACCEPTED_PARTIAL = "accepted_partial"
NOT_COLLECTED = "not_collected"
UNAVAILABLE = "unavailable"
MISSING_TABLE = "missing_table"
VERSION_GATED = "version_gated"
UNSUPPORTED_FOR_OS = "unsupported_for_os"
NOT_YET_VERIFIED = "not_yet_verified"
OS_PERMISSION_LIMITED = "os_permission_limited"
REJECTED_PERMISSION = "rejected_permission"
REJECTED_AUTH = "rejected_auth"
REJECTED_EDITION_GATED = "rejected_edition_gated"
REJECTED_PHASE1_GATE = "rejected_phase1_gate"
REJECTED_FORBIDDEN_BLOB = "rejected_forbidden_blob"
REJECTED_FORBIDDEN_SCOPE = "rejected_forbidden_scope"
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
        UNAVAILABLE,
        MISSING_TABLE,
        VERSION_GATED,
        UNSUPPORTED_FOR_OS,
        NOT_YET_VERIFIED,
        OS_PERMISSION_LIMITED,
        REJECTED_PERMISSION,
        REJECTED_AUTH,
        REJECTED_EDITION_GATED,
        REJECTED_PHASE1_GATE,
        REJECTED_FORBIDDEN_BLOB,
        REJECTED_FORBIDDEN_SCOPE,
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
        "linux-positive",
        "macos-positive",
        "windows-positive",
        "missing-table",
        "signal-false",
        "unavailable",
        "permission-denied",
        "phase1-gate",
        "forbidden-secret",
        "forbidden-scope",
        "version-gated",
        "edition-gated",
        "os-gate",
        "disallowed-shape",
        "restricted-field",
        "partial-dropped",
        "malformed",
        "retryable",
        "allowed",
    }
)
REQUIRED_TAGS = frozenset(
    {
        "linux-positive",
        "macos-positive",
        "windows-positive",
        "missing-table",
        "signal-false",
        "unavailable",
        "permission-denied",
        "phase1-gate",
        "forbidden-secret",
        "forbidden-scope",
        "version-gated",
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

# Tables exposing credentials, secrets, raw config files, or key material.
FORBIDDEN_BLOB_TABLES = frozenset(
    {
        "authorized_keys",
        "certificates",
        "curlrc",
        "etc_hosts",
        "file",
        "keychain_items",
        "plist",
        "process_envs",
        "registry",
        "shadow",
        "ssh_configs",
        "system_controls",
    }
)

# Tables owned by adjacent work packages / deferred out of security config scope.
DEFERRED_TABLES = {
    "listening_ports": "network port inventory owned by network discovery deliverable",
    "processes": "process inventory owned by WP08 process discovery deliverable",
    "suid_bin": "privileged filesystem binary scan outside security posture scope",
    "users": "account classification owned by WP11 user account discovery deliverable",
}

RESTRICTED_COLUMNS = frozenset(
    {
        "board_serial",
        "device_id",
        "dst_ip",
        "dst_mask",
        "hardware_serial",
        "persistent_volume_id",
        "recovery_key",
        "remediation_path",
        "src_ip",
        "src_mask",
        "uid",
        "user_uuid",
        "uuid",
    }
)

FORBIDDEN_BLOB_KEYS = frozenset(
    {
        "access_token",
        "api_key",
        "auth_token",
        "bitlocker_recovery_key",
        "config_blob",
        "config_file",
        "configuration_blob",
        "credential",
        "credentials",
        "encryption_key",
        "enroll_secret",
        "env_dump",
        "environment",
        "file_content",
        "file_contents",
        "filevault_key",
        "password",
        "plist_dump",
        "private_key",
        "raw_config",
        "recovery_key",
        "registry_dump",
        "secret",
        "secret_string",
        "ssh_key",
    }
)

# Out-of-scope compliance roll-ups, exploit checks, and vulnerability verification.
FORBIDDEN_SCOPE_SIGNALS = frozenset(
    {
        "compliance_status",
        "compliance_verdict",
        "cve_check",
        "cve_verification",
        "device_compliance",
        "exploit_check",
        "exploit_probe",
        "overall_compliance",
        "pentest_probe",
        "vulnerability_verification",
    }
)
FORBIDDEN_SCOPE_KEYS = FORBIDDEN_SCOPE_SIGNALS | frozenset(
    {
        "compliant",
        "cve_verified",
        "exploit_result",
        "vulnerability_verified",
    }
)

_FORBIDDEN_BLOB_VALUE_PATTERNS = (
    re.compile(r"HKEY_(?:LOCAL_MACHINE|CURRENT_USER|CLASSES_ROOT|USERS)\\", re.IGNORECASE),
    re.compile(r"Windows Registry Editor Version", re.IGNORECASE),
    re.compile(r"<!DOCTYPE\s+plist|<plist\s+version=", re.IGNORECASE),
    re.compile(r"-----BEGIN\s+[A-Z0-9 ]+-----"),
)

FLEET_FORBIDDEN_BLOB_PATHS = frozenset(
    {
        "/api/v1/fleet/configuration_profiles",
        "/api/v1/fleet/mdm/apple/profiles",
        "/api/v1/fleet/mdm/windows/profiles",
        "/api/v1/fleet/spec/enroll_secret",
    }
)

_FLEET_ALLOWED_PATH_PATTERNS = (
    re.compile(r"^/api/v1/fleet/hosts/[a-zA-Z0-9_-]+$"),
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
        "observed_at",
        "requested_signals",
        "request",
        "recorded",
        "expected",
        "tags",
    }
)
CASE_OPTIONAL_FIELDS = frozenset({"notes"})
EXPECTED_FIELDS = frozenset({"disposition", "signal_states", "dropped_signals"})


class SecurityDiscoveryContractError(ValueError):
    """Raised when the fixture, request, or observation envelope violates the contract."""


@dataclass(frozen=True)
class OsquerySecurityTableSpec:
    table: str
    spec_path: str
    platforms: frozenset[str]
    permission_by_os: Mapping[str, str]
    columns: frozenset[str]
    restricted: frozenset[str]
    min_version: str = OSQUERY_PIN

    def required_permission_for(self, os_name: str | None) -> str:
        if os_name and os_name in self.permission_by_os:
            return self.permission_by_os[os_name]
        return next(iter(sorted(self.permission_by_os.values())))


@dataclass(frozen=True)
class SecuritySignalSpec:
    signal_id: str
    value_type: str
    surfaces: frozenset[str]
    platforms: frozenset[str]
    editions: frozenset[str]
    permission_by_surface_os: Mapping[str, Mapping[str, str]]
    min_osquery_version: str | None
    min_fleet_version: str | None
    verified_at_pin: bool
    description: str

    def required_permission(self, surface: str, os_name: str | None) -> str:
        os_map = self.permission_by_surface_os.get(surface, {})
        if os_name and os_name in os_map:
            return os_map[os_name]
        if "default" in os_map:
            return os_map["default"]
        if os_map:
            return next(iter(sorted(os_map.values())))
        return "observer" if surface == "fleet" else "unprivileged"


OSQUERY_SECURITY_TABLES: dict[str, OsquerySecurityTableSpec] = {
    "alf": OsquerySecurityTableSpec(
        table="alf",
        spec_path="specs/darwin/alf.table",
        platforms=frozenset({"macos"}),
        permission_by_os={"macos": "unprivileged"},
        columns=frozenset(
            {
                "allow_signed_enabled",
                "firewall_unload",
                "global_state",
                "logging_enabled",
                "stealth_enabled",
                "version",
            }
        ),
        restricted=frozenset(),
    ),
    "gatekeeper": OsquerySecurityTableSpec(
        table="gatekeeper",
        spec_path="specs/darwin/gatekeeper.table",
        platforms=frozenset({"macos"}),
        permission_by_os={"macos": "unprivileged"},
        columns=frozenset({"assessments_enabled", "dev_id_enabled", "opaque_version", "version"}),
        restricted=frozenset(),
    ),
    "sip_config": OsquerySecurityTableSpec(
        table="sip_config",
        spec_path="specs/darwin/sip_config.table",
        platforms=frozenset({"macos"}),
        permission_by_os={"macos": "unprivileged"},
        columns=frozenset({"config_flag", "enabled", "enabled_nvram"}),
        restricted=frozenset(),
    ),
    "disk_encryption": OsquerySecurityTableSpec(
        table="disk_encryption",
        spec_path="specs/posix/disk_encryption.table",
        platforms=frozenset({"linux", "macos"}),
        permission_by_os={"linux": "root", "macos": "unprivileged"},
        columns=frozenset({"encrypted", "name", "type"}),
        restricted=frozenset({"uid", "user_uuid", "uuid"}),
    ),
    "iptables": OsquerySecurityTableSpec(
        table="iptables",
        spec_path="specs/linux/iptables.table",
        platforms=frozenset({"linux"}),
        permission_by_os={"linux": "root"},
        columns=frozenset({"chain", "filter_name", "policy", "target"}),
        restricted=frozenset({"dst_ip", "dst_mask", "src_ip", "src_mask"}),
    ),
    "windows_security_center": OsquerySecurityTableSpec(
        table="windows_security_center",
        spec_path="specs/windows/windows_security_center.table",
        platforms=frozenset({"windows"}),
        permission_by_os={"windows": "unprivileged"},
        columns=frozenset(
            {"antispyware", "antivirus", "autoupdate", "firewall", "user_account_control"}
        ),
        restricted=frozenset(),
    ),
    "bitlocker_info": OsquerySecurityTableSpec(
        table="bitlocker_info",
        spec_path="specs/windows/bitlocker_info.table",
        platforms=frozenset({"windows"}),
        permission_by_os={"windows": "system"},
        columns=frozenset(
            {
                "conversion_status",
                "drive_letter",
                "encryption_method",
                "lock_status",
                "percentage_encrypted",
                "protection_status",
            }
        ),
        restricted=frozenset({"device_id", "persistent_volume_id", "recovery_key"}),
    ),
}

SECURITY_SIGNALS: dict[str, SecuritySignalSpec] = {
    "firewall_enabled": SecuritySignalSpec(
        signal_id="firewall_enabled",
        value_type="boolean",
        surfaces=frozenset({"fleet", "osquery"}),
        platforms=KNOWN_OSES,
        editions=frozenset({"free", "n/a", "premium"}),
        permission_by_surface_os={
            "osquery": {"linux": "root", "macos": "unprivileged", "windows": "unprivileged"},
            "fleet": {"default": "observer"},
        },
        min_osquery_version="5.14.1",
        min_fleet_version="4.62.0",
        verified_at_pin=True,
        description="Host firewall defensive posture flag (signal-only; never full compliance).",
    ),
    "disk_encryption_enabled": SecuritySignalSpec(
        signal_id="disk_encryption_enabled",
        value_type="boolean",
        surfaces=frozenset({"fleet", "osquery"}),
        platforms=KNOWN_OSES,
        editions=frozenset({"free", "n/a", "premium"}),
        permission_by_surface_os={
            "osquery": {"linux": "root", "macos": "unprivileged", "windows": "system"},
            "fleet": {"default": "observer"},
        },
        min_osquery_version="5.14.1",
        min_fleet_version="4.62.0",
        verified_at_pin=True,
        description="Host volume disk encryption status flag (FileVault, LUKS/dm-crypt, BitLocker).",
    ),
    "gatekeeper_enabled": SecuritySignalSpec(
        signal_id="gatekeeper_enabled",
        value_type="boolean",
        surfaces=frozenset({"fleet", "osquery"}),
        platforms=frozenset({"macos"}),
        editions=frozenset({"free", "n/a", "premium"}),
        permission_by_surface_os={
            "osquery": {"macos": "unprivileged"},
            "fleet": {"macos": "observer"},
        },
        min_osquery_version="5.14.1",
        min_fleet_version="4.62.0",
        verified_at_pin=True,
        description="macOS Gatekeeper assessment enforcement signal.",
    ),
    "sip_enabled": SecuritySignalSpec(
        signal_id="sip_enabled",
        value_type="boolean",
        surfaces=frozenset({"fleet", "osquery"}),
        platforms=frozenset({"macos"}),
        editions=frozenset({"free", "n/a", "premium"}),
        permission_by_surface_os={
            "osquery": {"macos": "unprivileged"},
            "fleet": {"macos": "observer"},
        },
        min_osquery_version="5.14.1",
        min_fleet_version="4.62.0",
        verified_at_pin=True,
        description="macOS System Integrity Protection (SIP) enabled signal.",
    ),
    "antivirus_enabled": SecuritySignalSpec(
        signal_id="antivirus_enabled",
        value_type="boolean",
        surfaces=frozenset({"fleet", "osquery"}),
        platforms=frozenset({"windows"}),
        editions=frozenset({"free", "n/a", "premium"}),
        permission_by_surface_os={
            "osquery": {"windows": "unprivileged"},
            "fleet": {"windows": "observer"},
        },
        min_osquery_version="5.14.1",
        min_fleet_version="4.62.0",
        verified_at_pin=True,
        description="Windows Security Center antivirus health signal.",
    ),
    "team_security_policy_scope": SecuritySignalSpec(
        signal_id="team_security_policy_scope",
        value_type="string",
        surfaces=frozenset({"fleet"}),
        platforms=KNOWN_OSES,
        editions=frozenset({"premium"}),
        permission_by_surface_os={"fleet": {"default": "observer"}},
        min_osquery_version=None,
        min_fleet_version="4.62.0",
        verified_at_pin=True,
        description="Fleet team security posture scope (Fleet Premium only; 402 on Free).",
    ),
    "secure_boot_verified": SecuritySignalSpec(
        signal_id="secure_boot_verified",
        value_type="boolean",
        surfaces=frozenset({"fleet", "osquery"}),
        platforms=KNOWN_OSES,
        editions=frozenset({"free", "n/a", "premium"}),
        permission_by_surface_os={
            "osquery": {"default": "unprivileged"},
            "fleet": {"default": "observer"},
        },
        min_osquery_version="5.16.0",
        min_fleet_version="4.65.0",
        verified_at_pin=False,
        description="Approved Secure Boot posture signal gated above current pinned versions.",
    ),
}


@dataclass(frozen=True)
class SecuritySignalClaim:
    signal: str
    state: str
    value: Any
    observed_at: str
    permission_declared: str
    permission_granted: bool
    source: str
    source_version: str | None
    reason: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "signal": self.signal,
            "state": self.state,
            "value": self.value,
            "observed_at": self.observed_at,
            "permission_declared": self.permission_declared,
            "permission_granted": self.permission_granted,
            "source": self.source,
            "source_version": self.source_version,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class SecurityConfigCollectionResult:
    case_id: str
    source: str
    disposition: str
    observed_at: str | None
    signal_only: bool
    compliance_verdict: None
    signal_states: dict[str, dict[str, Any]]
    dropped_signals: tuple[str, ...]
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


def _validate_iso_timestamp(value: Any) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    candidate = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        dt = datetime.fromisoformat(candidate)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    return text


def _sanitize_detail(message: str) -> str:
    return " ".join(str(message).split())[:300]


def _inspect_payload_safety(payload: Any, path: str = "$") -> tuple[str, str] | None:
    """Recursively reject forbidden secrets/blobs and compliance/exploit scope smuggling."""
    if isinstance(payload, dict):
        for key, value in payload.items():
            key_str = str(key).lower()
            if key_str in FORBIDDEN_BLOB_KEYS:
                return REJECTED_FORBIDDEN_BLOB, f"forbidden secret/blob key {key!r} at {path}"
            if key_str in FORBIDDEN_SCOPE_KEYS:
                return REJECTED_FORBIDDEN_SCOPE, f"forbidden compliance/exploit key {key!r} at {path}"
            found = _inspect_payload_safety(value, f"{path}.{key}")
            if found is not None:
                return found
    elif isinstance(payload, list):
        for idx, item in enumerate(payload):
            found = _inspect_payload_safety(item, f"{path}[{idx}]")
            if found is not None:
                return found
    elif isinstance(payload, str):
        for pattern in _FORBIDDEN_BLOB_VALUE_PATTERNS:
            if pattern.search(payload):
                return REJECTED_FORBIDDEN_BLOB, f"forbidden raw configuration/secret content at {path}"
    return None


def capabilities() -> dict[str, Any]:
    """Return the JSON-serializable capability contract for security configuration discovery."""
    return {
        "schema_version": SCHEMA_VERSION,
        "phase": 2,
        "requires_phase1_gate": True,
        "read_only": True,
        "signal_only": True,
        "compliance_equated": False,
        "max_rows": MAX_ROWS,
        "max_limit": MAX_LIMIT,
        "pins": {"fleet": FLEET_PIN, "osquery": OSQUERY_PIN},
        "osquery_tables": [
            {
                "table": spec.table,
                "spec_path": spec.spec_path,
                "platforms": sorted(spec.platforms),
                "permission_by_os": dict(sorted(spec.permission_by_os.items())),
                "columns": sorted(spec.columns),
                "restricted": sorted(spec.restricted),
                "min_version": spec.min_version,
            }
            for spec in OSQUERY_SECURITY_TABLES.values()
        ],
        "security_signals": [
            {
                "signal_id": spec.signal_id,
                "value_type": spec.value_type,
                "surfaces": sorted(spec.surfaces),
                "platforms": sorted(spec.platforms),
                "editions": sorted(spec.editions),
                "permission_by_surface_os": {
                    s: dict(sorted(m.items()))
                    for s, m in sorted(spec.permission_by_surface_os.items())
                },
                "min_osquery_version": spec.min_osquery_version,
                "min_fleet_version": spec.min_fleet_version,
                "verified_at_pin": spec.verified_at_pin,
            }
            for spec in SECURITY_SIGNALS.values()
        ],
        "forbidden_blob_tables": sorted(FORBIDDEN_BLOB_TABLES),
        "forbidden_scope_signals": sorted(FORBIDDEN_SCOPE_SIGNALS),
        "deferred_tables": [
            {"table": k, "reason": v} for k, v in sorted(DEFERRED_TABLES.items())
        ],
    }


def _evaluate_osquery_sql(sql: Any, os_name: str | None) -> tuple[str, str | None, tuple[str, ...], str]:
    """Conservative lexical gate for recorded osquery security configuration statements."""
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
            f"table {table!r} exposes credentials, secrets, or raw configuration files",
        )
    if table in DEFERRED_TABLES:
        return NOT_COLLECTED, table, (), f"table {table!r} is deferred: {DEFERRED_TABLES[table]}"
    spec = OSQUERY_SECURITY_TABLES.get(table)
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
            return REJECTED_FORBIDDEN_BLOB, table, (), f"column {col!r} is a forbidden secret field"
        if col not in spec.columns:
            return REJECTED_QUERY_SHAPE, table, (), f"column {col!r} is not allowlisted for {table!r}"
        cols.append(col)
    if not cols:
        return REJECTED_QUERY_SHAPE, table, (), "at least one column required"
    return ACCEPTED, table, tuple(cols), "approved read-only security posture query"


def _evaluate_fleet_request(
    method: Any, path: Any, os_name: str | None, edition: str
) -> tuple[str, str | None]:
    """Fail-closed Observer REST gate for mock Fleet requests."""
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
    if os_name is not None and os_name not in KNOWN_OSES:
        return NOT_YET_VERIFIED, f"OS {os_name!r} is not verified for Fleet {FLEET_PIN}"
    if path == "/api/v1/fleet/teams" and edition == "free":
        return REJECTED_EDITION_GATED, "Fleet /teams requires Fleet Premium edition"
    return ACCEPTED, None


def _classify_osquery_error(message: str) -> str:
    text = message.lower()
    if "no such table" in text:
        return MISSING_TABLE
    if any(
        marker in text
        for marker in (
            "permission denied",
            "operation not permitted",
            "not authorized",
            "access is denied",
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


def _uniform_signal_claims(
    specs: list[SecuritySignalSpec],
    *,
    state: str,
    observed_at: str,
    source: str,
    os_name: str | None,
    declared_permission: str,
    src_ver: str | None,
    reason: str | None,
) -> dict[str, dict[str, Any]]:
    return {
        spec.signal_id: SecuritySignalClaim(
            signal=spec.signal_id,
            state=state,
            value=None,
            observed_at=observed_at,
            permission_declared=declared_permission,
            permission_granted=state != SIGNAL_DENIED,
            source=source,
            source_version=src_ver,
            reason=reason,
        ).to_dict()
        for spec in specs
    }


def _gate_signal(
    spec: SecuritySignalSpec,
    *,
    source: str,
    os_name: str | None,
    edition: str,
    declared_permission: str,
    runtime_versions: Mapping[str, Any],
    observed_at: str,
    table_spec: OsquerySecurityTableSpec | None = None,
) -> SecuritySignalClaim | None:
    """Apply surface, OS, edition, version, and permission gates before reading signal values."""
    src_ver = runtime_versions.get(source)
    req_perm = spec.required_permission(source, os_name)
    if table_spec is not None and source == "osquery":
        table_perm = table_spec.required_permission_for(os_name)
        if table_perm in {"root", "system"}:
            req_perm = table_perm

    if source not in spec.surfaces:
        return SecuritySignalClaim(
            spec.signal_id,
            SIGNAL_UNKNOWN,
            None,
            observed_at,
            declared_permission,
            False,
            source,
            src_ver,
            "unsupported_surface",
        )
    if os_name is not None:
        if os_name not in KNOWN_OSES:
            return SecuritySignalClaim(
                spec.signal_id,
                SIGNAL_UNKNOWN,
                None,
                observed_at,
                declared_permission,
                False,
                source,
                src_ver,
                "not_yet_verified",
            )
        if os_name not in spec.platforms:
            return SecuritySignalClaim(
                spec.signal_id,
                SIGNAL_UNKNOWN,
                None,
                observed_at,
                declared_permission,
                False,
                source,
                src_ver,
                "unsupported_for_os",
            )
    if source == "fleet" and edition not in spec.editions:
        return SecuritySignalClaim(
            spec.signal_id,
            SIGNAL_UNKNOWN,
            None,
            observed_at,
            declared_permission,
            False,
            source,
            src_ver,
            "edition_gated",
        )
    if not spec.verified_at_pin:
        return SecuritySignalClaim(
            spec.signal_id,
            SIGNAL_UNKNOWN,
            None,
            observed_at,
            declared_permission,
            False,
            source,
            src_ver,
            "version_gated",
        )
    min_req = spec.min_fleet_version if source == "fleet" else spec.min_osquery_version
    if min_req is not None and not _version_at_least(src_ver, min_req):
        return SecuritySignalClaim(
            spec.signal_id,
            SIGNAL_UNKNOWN,
            None,
            observed_at,
            declared_permission,
            False,
            source,
            src_ver,
            "version_gated",
        )
    if not _permission_sufficient(declared_permission, req_perm, source=source):
        return SecuritySignalClaim(
            spec.signal_id,
            SIGNAL_DENIED,
            None,
            observed_at,
            declared_permission,
            False,
            source,
            src_ver,
            f"insufficient_permission:requires_{req_perm}",
        )
    return None


def _boolean_signal_claim(
    spec: SecuritySignalSpec,
    raw_val: Any,
    *,
    observed_at: str,
    declared_permission: str,
    source: str,
    src_ver: str | None,
    absent_reason: str = "unavailable",
) -> SecuritySignalClaim:
    if raw_val is True:
        return SecuritySignalClaim(
            spec.signal_id,
            SIGNAL_SUPPORTED,
            True,
            observed_at,
            declared_permission,
            True,
            source,
            src_ver,
            None,
        )
    if raw_val is False:
        return SecuritySignalClaim(
            spec.signal_id,
            SIGNAL_SUPPORTED,
            False,
            observed_at,
            declared_permission,
            True,
            source,
            src_ver,
            "signal_disabled",
        )
    return SecuritySignalClaim(
        spec.signal_id,
        SIGNAL_UNKNOWN,
        None,
        observed_at,
        declared_permission,
        True,
        source,
        src_ver,
        absent_reason,
    )


def _extract_fleet_signal(
    spec: SecuritySignalSpec,
    body: Mapping[str, Any],
    *,
    observed_at: str,
    declared_permission: str,
    src_ver: str | None,
) -> SecuritySignalClaim:
    """Extract one approved defensive posture signal from a mock Fleet REST body."""
    sid = spec.signal_id
    if sid == "disk_encryption_enabled":
        return _boolean_signal_claim(
            spec,
            body.get("disk_encryption_enabled"),
            observed_at=observed_at,
            declared_permission=declared_permission,
            source="fleet",
            src_ver=src_ver,
        )

    policy_name_map = {
        "firewall_enabled": "firewall-enabled",
        "gatekeeper_enabled": "gatekeeper-enabled",
        "sip_enabled": "sip-enabled",
        "antivirus_enabled": "antivirus-enabled",
    }
    if sid in policy_name_map:
        if sid in body and isinstance(body.get(sid), bool):
            return _boolean_signal_claim(
                spec,
                body.get(sid),
                observed_at=observed_at,
                declared_permission=declared_permission,
                source="fleet",
                src_ver=src_ver,
            )
        target_policy = policy_name_map[sid]
        policies = body.get("policies")
        if isinstance(policies, list):
            for pol in policies:
                if isinstance(pol, dict) and pol.get("name") == target_policy:
                    resp = pol.get("response")
                    if resp == "pass":
                        return _boolean_signal_claim(
                            spec,
                            True,
                            observed_at=observed_at,
                            declared_permission=declared_permission,
                            source="fleet",
                            src_ver=src_ver,
                        )
                    if resp == "fail":
                        return _boolean_signal_claim(
                            spec,
                            False,
                            observed_at=observed_at,
                            declared_permission=declared_permission,
                            source="fleet",
                            src_ver=src_ver,
                        )
                    return _boolean_signal_claim(
                        spec,
                        None,
                        observed_at=observed_at,
                        declared_permission=declared_permission,
                        source="fleet",
                        src_ver=src_ver,
                        absent_reason="unavailable",
                    )
        return _boolean_signal_claim(
            spec,
            None,
            observed_at=observed_at,
            declared_permission=declared_permission,
            source="fleet",
            src_ver=src_ver,
            absent_reason="unavailable",
        )

    if sid == "team_security_policy_scope":
        teams = body.get("teams")
        if isinstance(teams, list) and teams:
            names = [t.get("name") for t in teams if isinstance(t, dict) and isinstance(t.get("name"), str)]
            if names:
                return SecuritySignalClaim(
                    sid,
                    SIGNAL_SUPPORTED,
                    ", ".join(names),
                    observed_at,
                    declared_permission,
                    True,
                    "fleet",
                    src_ver,
                    None,
                )
        team_name = body.get("team_name")
        if isinstance(team_name, str) and team_name:
            return SecuritySignalClaim(
                sid,
                SIGNAL_SUPPORTED,
                team_name,
                observed_at,
                declared_permission,
                True,
                "fleet",
                src_ver,
                None,
            )
        return SecuritySignalClaim(
            sid,
            SIGNAL_UNKNOWN,
            None,
            observed_at,
            declared_permission,
            True,
            "fleet",
            src_ver,
            "unavailable",
        )

    return SecuritySignalClaim(
        sid,
        SIGNAL_UNKNOWN,
        None,
        observed_at,
        declared_permission,
        True,
        "fleet",
        src_ver,
        "unavailable",
    )


def _parse_osquery_bool(raw: Any) -> bool | None:
    if raw is True or raw == 1 or raw == "1":
        return True
    if raw is False or raw == 0 or raw == "0":
        return False
    return None


def _parse_wsc_health(raw: Any) -> bool | None:
    if not isinstance(raw, str):
        return None
    norm = raw.strip().lower()
    if norm == "good":
        return True
    if norm in {"poor", "snoozed", "out of date", "off"}:
        return False
    return None


def _extract_osquery_signal(
    spec: SecuritySignalSpec,
    table: str,
    projected_rows: list[dict[str, Any]],
    *,
    observed_at: str,
    declared_permission: str,
    src_ver: str | None,
) -> SecuritySignalClaim:
    """Extract one defensive posture signal from projected osquery rows."""
    sid = spec.signal_id
    first_row = projected_rows[0]

    if sid == "firewall_enabled":
        if table == "alf":
            gs = first_row.get("global_state")
            if gs in {1, 2, "1", "2"}:
                val: bool | None = True
            elif gs in {0, "0"}:
                val = False
            else:
                val = None
            return _boolean_signal_claim(
                spec,
                val,
                observed_at=observed_at,
                declared_permission=declared_permission,
                source="osquery",
                src_ver=src_ver,
            )
        if table == "windows_security_center":
            return _boolean_signal_claim(
                spec,
                _parse_wsc_health(first_row.get("firewall")),
                observed_at=observed_at,
                declared_permission=declared_permission,
                source="osquery",
                src_ver=src_ver,
            )
        if table == "iptables":
            input_rows = [
                r
                for r in projected_rows
                if str(r.get("chain", "")).upper() == "INPUT"
            ]
            if not input_rows:
                return _boolean_signal_claim(
                    spec,
                    None,
                    observed_at=observed_at,
                    declared_permission=declared_permission,
                    source="osquery",
                    src_ver=src_ver,
                )
            has_enforcing_policy = any(
                str(r.get("policy", "")).upper() in {"DROP", "REJECT"}
                or str(r.get("target", "")).upper() in {"DROP", "REJECT"}
                for r in input_rows
            )
            if has_enforcing_policy:
                return _boolean_signal_claim(
                    spec,
                    True,
                    observed_at=observed_at,
                    declared_permission=declared_permission,
                    source="osquery",
                    src_ver=src_ver,
                )
            has_accept_only = any(
                str(r.get("policy", "")).upper() == "ACCEPT" for r in input_rows
            )
            if has_accept_only:
                return _boolean_signal_claim(
                    spec,
                    False,
                    observed_at=observed_at,
                    declared_permission=declared_permission,
                    source="osquery",
                    src_ver=src_ver,
                )
            return _boolean_signal_claim(
                spec,
                None,
                observed_at=observed_at,
                declared_permission=declared_permission,
                source="osquery",
                src_ver=src_ver,
            )

    if sid == "disk_encryption_enabled":
        if table == "disk_encryption":
            parsed = [_parse_osquery_bool(r.get("encrypted")) for r in projected_rows]
            known = [v for v in parsed if v is not None]
            if not known:
                val = None
            elif all(v is True for v in known):
                val = True
            else:
                val = False
            return _boolean_signal_claim(
                spec,
                val,
                observed_at=observed_at,
                declared_permission=declared_permission,
                source="osquery",
                src_ver=src_ver,
            )
        if table == "bitlocker_info":
            parsed = [_parse_osquery_bool(r.get("protection_status")) for r in projected_rows]
            known = [v for v in parsed if v is not None]
            if not known:
                val = None
            elif all(v is True for v in known):
                val = True
            else:
                val = False
            return _boolean_signal_claim(
                spec,
                val,
                observed_at=observed_at,
                declared_permission=declared_permission,
                source="osquery",
                src_ver=src_ver,
            )

    if sid == "gatekeeper_enabled" and table == "gatekeeper":
        return _boolean_signal_claim(
            spec,
            _parse_osquery_bool(first_row.get("assessments_enabled")),
            observed_at=observed_at,
            declared_permission=declared_permission,
            source="osquery",
            src_ver=src_ver,
        )

    if sid == "sip_enabled" and table == "sip_config":
        return _boolean_signal_claim(
            spec,
            _parse_osquery_bool(first_row.get("enabled")),
            observed_at=observed_at,
            declared_permission=declared_permission,
            source="osquery",
            src_ver=src_ver,
        )

    if sid == "antivirus_enabled" and table == "windows_security_center":
        return _boolean_signal_claim(
            spec,
            _parse_wsc_health(first_row.get("antivirus")),
            observed_at=observed_at,
            declared_permission=declared_permission,
            source="osquery",
            src_ver=src_ver,
        )

    return _boolean_signal_claim(
        spec,
        None,
        observed_at=observed_at,
        declared_permission=declared_permission,
        source="osquery",
        src_ver=src_ver,
    )


def _summarize_disposition(
    claims: dict[str, SecuritySignalClaim], dropped: list[str], *, source: str
) -> str:
    if not claims:
        return ACCEPTED_EMPTY
    states = {c.state for c in claims.values()}
    if states == {SIGNAL_SUPPORTED} and not dropped:
        return ACCEPTED
    if SIGNAL_SUPPORTED in states:
        return ACCEPTED_PARTIAL
    if states == {SIGNAL_DENIED}:
        return OS_PERMISSION_LIMITED if source == "osquery" else REJECTED_PERMISSION
    reasons = {c.reason for c in claims.values()}
    if reasons == {"version_gated"}:
        return VERSION_GATED
    if reasons == {"edition_gated"}:
        return REJECTED_EDITION_GATED
    if reasons == {"unsupported_for_os"}:
        return UNSUPPORTED_FOR_OS
    if reasons == {"not_yet_verified"}:
        return NOT_YET_VERIFIED
    return UNAVAILABLE


def collect(case: Mapping[str, Any]) -> SecurityConfigCollectionResult:
    """Replay one synthetic security-configuration-discovery case through all gates."""
    case_id = str(case.get("id", ""))
    kind = str(case.get("kind", ""))
    source = "osquery" if kind == "osquery-recorded" else "fleet"
    os_name = case.get("os")
    edition = str(case.get("edition", "n/a"))
    declared_perm = str(case.get("declared_permission", ""))
    runtime_versions = case.get("runtime_versions") or {}
    requested_signals = list(case.get("requested_signals") or [])
    request = case.get("request") or {}
    recorded = case.get("recorded")
    src_ver = runtime_versions.get(source)

    observed_at = _validate_iso_timestamp(case.get("observed_at"))

    # 1. Phase 1 passive inventory gate + explicit security posture opt-in.
    gate = case.get("phase1_gate")
    if (
        not isinstance(gate, dict)
        or gate.get("passed") is not True
        or gate.get("opt_in_security_discovery") is not True
    ):
        return SecurityConfigCollectionResult(
            case_id,
            source,
            REJECTED_PHASE1_GATE,
            observed_at,
            True,
            None,
            {},
            (),
            {},
            "Phase 1 passive inventory gate and security discovery opt-in must pass before Phase 2",
        )

    # 2. Observed time is mandatory for all signal claims (AC1).
    if observed_at is None:
        return SecurityConfigCollectionResult(
            case_id,
            source,
            REJECTED_UNEXPECTED_RESULT,
            None,
            True,
            None,
            {},
            (),
            {},
            "observed_at must be a timezone-aware ISO-8601 timestamp",
        )

    # 3. Reject forbidden scope (compliance roll-ups, exploit checks, vulnerability verification)
    #    and forbidden secret/blob signal names before touching endpoints or payloads.
    for sig_name in requested_signals:
        lower_sig = str(sig_name).lower()
        if lower_sig in FORBIDDEN_SCOPE_SIGNALS:
            return SecurityConfigCollectionResult(
                case_id,
                source,
                REJECTED_FORBIDDEN_SCOPE,
                observed_at,
                True,
                None,
                {},
                (),
                {},
                f"signal {sig_name!r} violates signal-only defensive posture scope",
            )
        if lower_sig in FORBIDDEN_BLOB_KEYS:
            return SecurityConfigCollectionResult(
                case_id,
                source,
                REJECTED_FORBIDDEN_BLOB,
                observed_at,
                True,
                None,
                {},
                (),
                {},
                f"signal {sig_name!r} requests forbidden secret or key material",
            )

    # Separate approved vs unapproved requested signals.
    dropped_signals: list[str] = []
    approved_specs: list[SecuritySignalSpec] = []
    for sig_name in requested_signals:
        spec = SECURITY_SIGNALS.get(sig_name)
        if spec is None:
            dropped_signals.append(sig_name)
        else:
            approved_specs.append(spec)

    # 4. Pre-replay query / Fleet REST endpoint gate.
    if kind == "osquery-recorded":
        disp, table, cols, detail = _evaluate_osquery_sql(request.get("query"), os_name)
        if disp != ACCEPTED:
            signal_states: dict[str, dict[str, Any]] = {}
            if disp in {UNSUPPORTED_FOR_OS, NOT_YET_VERIFIED}:
                reason = "unsupported_for_os" if disp == UNSUPPORTED_FOR_OS else "not_yet_verified"
                signal_states = _uniform_signal_claims(
                    approved_specs,
                    state=SIGNAL_UNKNOWN,
                    observed_at=observed_at,
                    source=source,
                    os_name=os_name,
                    declared_permission=declared_perm,
                    src_ver=src_ver,
                    reason=reason,
                )
            return SecurityConfigCollectionResult(
                case_id,
                source,
                disp,
                observed_at,
                True,
                None,
                signal_states,
                tuple(sorted(dropped_signals)) if signal_states else (),
                {},
                detail,
            )
    elif kind == "fleet-mock-rest":
        disp, detail = _evaluate_fleet_request(
            request.get("method"), request.get("path"), os_name, edition
        )
        if disp != ACCEPTED:
            signal_states = {}
            if disp in {REJECTED_EDITION_GATED, UNSUPPORTED_FOR_OS, NOT_YET_VERIFIED}:
                reason = (
                    "edition_gated"
                    if disp == REJECTED_EDITION_GATED
                    else "unsupported_for_os"
                    if disp == UNSUPPORTED_FOR_OS
                    else "not_yet_verified"
                )
                signal_states = _uniform_signal_claims(
                    approved_specs,
                    state=SIGNAL_UNKNOWN,
                    observed_at=observed_at,
                    source=source,
                    os_name=os_name,
                    declared_permission=declared_perm,
                    src_ver=src_ver,
                    reason=reason,
                )
            return SecurityConfigCollectionResult(
                case_id,
                source,
                disp,
                observed_at,
                True,
                None,
                signal_states,
                tuple(sorted(dropped_signals)) if signal_states else (),
                {},
                detail,
            )
        table = None
        cols = ()
    else:
        return SecurityConfigCollectionResult(
            case_id,
            source,
            REJECTED_UNEXPECTED_RESULT,
            observed_at,
            True,
            None,
            {},
            (),
            {},
            f"unsupported case kind {kind!r}",
        )

    # 5. Recorded payload safety scan (forbidden secrets/blobs and compliance/exploit keys).
    safety_hit = _inspect_payload_safety(recorded)
    if safety_hit is not None:
        hit_disp, hit_detail = safety_hit
        return SecurityConfigCollectionResult(
            case_id, source, hit_disp, observed_at, True, None, {}, (), {}, hit_detail
        )

    # 6. Replay recorded response.
    if kind == "fleet-mock-rest":
        if (
            not isinstance(recorded, dict)
            or not isinstance(recorded.get("http_status"), int)
            or isinstance(recorded.get("http_status"), bool)
        ):
            return SecurityConfigCollectionResult(
                case_id,
                source,
                REJECTED_UNEXPECTED_RESULT,
                observed_at,
                True,
                None,
                {},
                tuple(sorted(dropped_signals)),
                {},
                "mock REST payload requires integer http_status",
            )
        http_status = recorded["http_status"]
        http_disp = _classify_http_status(http_status)
        if http_disp != ACCEPTED:
            signal_states = {}
            if http_disp in {REJECTED_PERMISSION, REJECTED_EDITION_GATED}:
                target_state = SIGNAL_DENIED if http_disp == REJECTED_PERMISSION else SIGNAL_UNKNOWN
                reason = (
                    "http_403_forbidden"
                    if http_disp == REJECTED_PERMISSION
                    else "edition_gated"
                )
                signal_states = _uniform_signal_claims(
                    approved_specs,
                    state=target_state,
                    observed_at=observed_at,
                    source="fleet",
                    os_name=os_name,
                    declared_permission=declared_perm,
                    src_ver=src_ver,
                    reason=reason,
                )
            return SecurityConfigCollectionResult(
                case_id,
                source,
                http_disp,
                observed_at,
                True,
                None,
                signal_states,
                tuple(sorted(dropped_signals)),
                {},
                f"mock Fleet REST status {http_status}",
            )
        body = recorded.get("body")
        if not isinstance(body, dict):
            return SecurityConfigCollectionResult(
                case_id,
                source,
                REJECTED_UNEXPECTED_RESULT,
                observed_at,
                True,
                None,
                {},
                tuple(sorted(dropped_signals)),
                {},
                "mock Fleet REST body must be an object",
            )
        claims: dict[str, SecuritySignalClaim] = {}
        for spec in approved_specs:
            gated = _gate_signal(
                spec,
                source="fleet",
                os_name=os_name,
                edition=edition,
                declared_permission=declared_perm,
                runtime_versions=runtime_versions,
                observed_at=observed_at,
            )
            if gated is not None:
                claims[spec.signal_id] = gated
            else:
                claims[spec.signal_id] = _extract_fleet_signal(
                    spec,
                    body,
                    observed_at=observed_at,
                    declared_permission=declared_perm,
                    src_ver=src_ver,
                )
        raw_projected = {
            k: claims[k].value
            for k in sorted(claims)
            if claims[k].state == SIGNAL_SUPPORTED
        }
        final_disp = _summarize_disposition(claims, dropped_signals, source="fleet")
        return SecurityConfigCollectionResult(
            case_id,
            source,
            final_disp,
            observed_at,
            True,
            None,
            {k: claims[k].to_dict() for k in claims},
            tuple(sorted(dropped_signals)),
            raw_projected,
            None,
        )

    # kind == "osquery-recorded"
    assert table is not None
    table_spec = OSQUERY_SECURITY_TABLES[table]

    if isinstance(recorded, dict):
        status = recorded.get("status")
        if isinstance(status, int) and not isinstance(status, bool) and status != 0:
            msg = str(recorded.get("message") or recorded.get("error") or f"osquery status {status}")
            err_disp = _classify_osquery_error(msg)
            signal_states = {}
            if err_disp == OS_PERMISSION_LIMITED:
                signal_states = _uniform_signal_claims(
                    approved_specs,
                    state=SIGNAL_DENIED,
                    observed_at=observed_at,
                    source="osquery",
                    os_name=os_name,
                    declared_permission=declared_perm,
                    src_ver=src_ver,
                    reason=_sanitize_detail(msg),
                )
            elif err_disp == MISSING_TABLE:
                signal_states = _uniform_signal_claims(
                    approved_specs,
                    state=SIGNAL_UNKNOWN,
                    observed_at=observed_at,
                    source="osquery",
                    os_name=os_name,
                    declared_permission=declared_perm,
                    src_ver=src_ver,
                    reason="missing_table",
                )
            return SecurityConfigCollectionResult(
                case_id,
                source,
                err_disp,
                observed_at,
                True,
                None,
                signal_states,
                tuple(sorted(dropped_signals)),
                {},
                _sanitize_detail(msg),
            )
        if "error" in recorded and "rows" not in recorded and "columns" not in recorded:
            msg = str(recorded["error"])
            err_disp = _classify_osquery_error(msg)
            signal_states = {}
            if err_disp == OS_PERMISSION_LIMITED:
                signal_states = _uniform_signal_claims(
                    approved_specs,
                    state=SIGNAL_DENIED,
                    observed_at=observed_at,
                    source="osquery",
                    os_name=os_name,
                    declared_permission=declared_perm,
                    src_ver=src_ver,
                    reason=_sanitize_detail(msg),
                )
            elif err_disp == MISSING_TABLE:
                signal_states = _uniform_signal_claims(
                    approved_specs,
                    state=SIGNAL_UNKNOWN,
                    observed_at=observed_at,
                    source="osquery",
                    os_name=os_name,
                    declared_permission=declared_perm,
                    src_ver=src_ver,
                    reason="missing_table",
                )
            return SecurityConfigCollectionResult(
                case_id,
                source,
                err_disp,
                observed_at,
                True,
                None,
                signal_states,
                tuple(sorted(dropped_signals)),
                {},
                _sanitize_detail(msg),
            )

    rows, malformed = _normalize_osquery_payload(recorded)
    if rows is None:
        return SecurityConfigCollectionResult(
            case_id,
            source,
            REJECTED_UNEXPECTED_RESULT,
            observed_at,
            True,
            None,
            {},
            tuple(sorted(dropped_signals)),
            {},
            malformed,
        )

    if not rows:
        # Gate checks (such as permission denial or version gate) still apply before reporting empty.
        empty_claims: dict[str, SecuritySignalClaim] = {}
        for spec in approved_specs:
            gated = _gate_signal(
                spec,
                source="osquery",
                os_name=os_name,
                edition=edition,
                declared_permission=declared_perm,
                runtime_versions=runtime_versions,
                observed_at=observed_at,
                table_spec=table_spec,
            )
            if gated is not None:
                empty_claims[spec.signal_id] = gated
            else:
                empty_claims[spec.signal_id] = SecuritySignalClaim(
                    spec.signal_id,
                    SIGNAL_UNKNOWN,
                    None,
                    observed_at,
                    declared_perm,
                    True,
                    "osquery",
                    src_ver,
                    "unavailable_empty_result",
                )
        empty_states = {c.state for c in empty_claims.values()}
        empty_disp = OS_PERMISSION_LIMITED if empty_states == {SIGNAL_DENIED} else ACCEPTED_EMPTY
        return SecurityConfigCollectionResult(
            case_id,
            source,
            empty_disp,
            observed_at,
            True,
            None,
            {k: empty_claims[k].to_dict() for k in empty_claims},
            tuple(sorted(dropped_signals)),
            {},
            "empty result set",
        )

    bounded_rows = rows[:MAX_ROWS]
    projected_rows: list[dict[str, Any]] = []
    for row in bounded_rows:
        projected_rows.append({col: row.get(col) for col in cols})
        for extra_col in set(row) - set(cols):
            if extra_col not in table_spec.columns:
                dropped_signals.append(f"{table}.{extra_col}")

    claims = {}
    for spec in approved_specs:
        gated = _gate_signal(
            spec,
            source="osquery",
            os_name=os_name,
            edition=edition,
            declared_permission=declared_perm,
            runtime_versions=runtime_versions,
            observed_at=observed_at,
            table_spec=table_spec,
        )
        if gated is not None:
            claims[spec.signal_id] = gated
        else:
            claims[spec.signal_id] = _extract_osquery_signal(
                spec,
                table,
                projected_rows,
                observed_at=observed_at,
                declared_permission=declared_perm,
                src_ver=src_ver,
            )

    final_disp = _summarize_disposition(claims, dropped_signals, source="osquery")
    return SecurityConfigCollectionResult(
        case_id,
        source,
        final_disp,
        observed_at,
        True,
        None,
        {k: claims[k].to_dict() for k in claims},
        tuple(sorted(set(dropped_signals))),
        projected_rows[0] if len(projected_rows) == 1 else {"rows": projected_rows},
        None,
    )


def _fail(where: str, msg: str) -> None:
    raise SecurityDiscoveryContractError(f"{where}: {msg}")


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
    """Validate the security-configuration-discovery fixture fail-closed."""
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
        if set(gate) != {"passed", "opt_in_security_discovery"} or not all(
            isinstance(gate[k], bool) for k in gate
        ):
            _fail(f"{where}.phase1_gate", "expected boolean passed and opt_in_security_discovery")

        os_val = case["os"]
        if os_val is not None and (not isinstance(os_val, str) or os_val not in ALL_OSES_OR_UNVERIFIED):
            _fail(f"{where}.os", f"unsupported OS {os_val!r}")
        if case["edition"] not in ALLOWED_EDITIONS:
            _fail(f"{where}.edition", f"expected one of {sorted(ALLOWED_EDITIONS)}")
        if case["declared_permission"] not in ALLOWED_PERMISSIONS:
            _fail(f"{where}.declared_permission", f"expected one of {sorted(ALLOWED_PERMISSIONS)}")
        if _validate_iso_timestamp(case["observed_at"]) is None:
            _fail(f"{where}.observed_at", "expected timezone-aware ISO-8601 timestamp")

        rver = _mapping(case["runtime_versions"], f"{where}.runtime_versions")
        if set(rver) != {"osquery", "fleet"}:
            _fail(f"{where}.runtime_versions", "expected exactly osquery and fleet keys")

        _string_list(case["requested_signals"], f"{where}.requested_signals", allow_empty=False)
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
        sstates = _mapping(exp["signal_states"], f"{where}.expected.signal_states")
        for sid, sobj in sstates.items():
            smap = _mapping(sobj, f"{where}.expected.signal_states[{sid}]")
            if smap.get("state") not in SIGNAL_STATES:
                _fail(f"{where}.expected.signal_states[{sid}].state", "must be supported/unknown/denied")
            if "value" not in smap:
                _fail(f"{where}.expected.signal_states[{sid}]", "missing value key")
            if smap.get("observed_at") != case["observed_at"]:
                _fail(
                    f"{where}.expected.signal_states[{sid}].observed_at",
                    "must match case observed_at",
                )
        _string_list(exp["dropped_signals"], f"{where}.expected.dropped_signals", allow_empty=True)

    missing_tags = REQUIRED_TAGS - seen_tags
    if missing_tags:
        _fail("cases", f"missing required replay categories: {sorted(missing_tags)}")
    return dict(doc)


def load_fixture(path: str | Path) -> dict[str, Any]:
    """Read and validate the security configuration discovery fixture."""
    p = Path(path)
    try:
        raw = p.read_text(encoding="utf-8")
    except OSError as exc:
        raise SecurityDiscoveryContractError(f"{p}: cannot read fixture: {exc}") from exc
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise SecurityDiscoveryContractError(f"{p}: invalid JSON: {exc}") from exc
    return validate_fixture(parsed)


def fixture_digest(path: str | Path) -> str:
    """Return the SHA-256 hex digest of the fixture file bytes."""
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def replay(fixture: Mapping[str, Any]) -> tuple[SecurityConfigCollectionResult, ...]:
    """Replay all cases in a validated fixture."""
    return tuple(collect(case) for case in fixture["cases"])


def build_observation(
    result: SecurityConfigCollectionResult,
    *,
    source_id: str,
    device_id: str,
    observation_id: str,
    ingested_at: str,
    collector_version: str,
) -> dict[str, Any]:
    """Wrap an observable signal-only result in schemas/observations/v1.json for user_data."""
    observable = {
        ACCEPTED,
        ACCEPTED_PARTIAL,
        ACCEPTED_EMPTY,
        UNAVAILABLE,
        MISSING_TABLE,
        VERSION_GATED,
        UNSUPPORTED_FOR_OS,
        NOT_YET_VERIFIED,
        OS_PERMISSION_LIMITED,
        REJECTED_PERMISSION,
        REJECTED_EDITION_GATED,
    }
    if result.disposition not in observable:
        raise SecurityDiscoveryContractError(
            f"case {result.case_id}: disposition {result.disposition!r} cannot be admitted to user_data"
        )
    if result.observed_at is None or _validate_iso_timestamp(result.observed_at) is None:
        raise SecurityDiscoveryContractError(
            f"case {result.case_id}: valid observed_at is required for observation"
        )
    for name, value in (
        ("source_id", source_id),
        ("device_id", device_id),
        ("observation_id", observation_id),
    ):
        if not isinstance(value, str) or not _UUID_RE.fullmatch(value):
            raise SecurityDiscoveryContractError(f"{name} must be a lowercase UUID")
    if _validate_iso_timestamp(ingested_at) is None:
        raise SecurityDiscoveryContractError("ingested_at must be a timezone-aware ISO-8601 timestamp")
    if not isinstance(collector_version, str) or not collector_version:
        raise SecurityDiscoveryContractError("collector_version must be a non-empty string")

    payload_for_digest = {
        "source": result.source,
        "disposition": result.disposition,
        "observed_at": result.observed_at,
        "signal_states": result.signal_states,
        "raw_projected": result.raw_projected,
    }
    digest = hashlib.sha256(
        json.dumps(payload_for_digest, sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()[:16]

    states = {info["state"] for info in result.signal_states.values()}
    if states == {SIGNAL_SUPPORTED} and not result.dropped_signals:
        q_state = "observed"
        q_reasons: list[str] = []
    elif SIGNAL_SUPPORTED in states:
        q_state = "partial"
        q_reasons = sorted(
            f"{info['state']}:{sid}"
            for sid, info in result.signal_states.items()
            if info["state"] != SIGNAL_SUPPORTED
        )
        if result.dropped_signals:
            q_reasons.extend(f"dropped:{s}" for s in result.dropped_signals)
    else:
        q_state = "unknown"
        q_reasons = sorted(
            f"{info['state']}:{sid}" for sid, info in result.signal_states.items()
        )
        q_reasons.append(f"disposition:{result.disposition}")

    return {
        "source_id": source_id,
        "source_record_id": f"{result.source}:secconfig:{result.case_id}:{digest}",
        "device_id": device_id,
        "observation_id": observation_id,
        "observed_at": result.observed_at,
        "ingested_at": ingested_at,
        "schema_version": SCHEMA_VERSION,
        "collector_version": collector_version,
        "raw_value": {
            "source": result.source,
            "observed_at": result.observed_at,
            "projected": dict(result.raw_projected),
        },
        "normalized_value": {
            "disposition": result.disposition,
            "signal_only": True,
            "compliance_verdict": None,
            "security_signals": dict(result.signal_states),
        },
        "catalog_id": None,
        "match_confidence": None,
        "quality": {
            "state": q_state,
            "reasons": q_reasons,
        },
    }


def render_capability_table() -> str:
    """Render the bounded security signals table as Markdown."""
    lines = [
        "| signal | type | surfaces | OSes | editions | permission | min version | verified at pin |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for spec in SECURITY_SIGNALS.values():
        min_parts = []
        if spec.min_osquery_version:
            min_parts.append(f"osquery>={spec.min_osquery_version}")
        if spec.min_fleet_version:
            min_parts.append(f"fleet>={spec.min_fleet_version}")
        perm_parts = []
        for surf, os_map in sorted(spec.permission_by_surface_os.items()):
            entries = ", ".join(f"{os_k}={perm_v}" for os_k, perm_v in sorted(os_map.items()))
            perm_parts.append(f"{surf}({entries})")
        lines.append(
            "| `{sid}` | {vtype} | {surfaces} | {oses} | {editions} | {perm} | {min_ver} | {ver} |".format(
                sid=spec.signal_id,
                vtype=spec.value_type,
                surfaces=", ".join(sorted(spec.surfaces)),
                oses=", ".join(sorted(spec.platforms)),
                editions=", ".join(sorted(spec.editions)),
                perm="; ".join(perm_parts),
                min_ver="; ".join(min_parts) or "n/a",
                ver="yes" if spec.verified_at_pin else "no (version-gated)",
            )
        )
    return "\n".join(lines)


def render_case_table(fixture: Mapping[str, Any]) -> str:
    """Render the fixture replay cases as Markdown."""
    lines = [
        "| case | kind | OS | permission | observed_at | expected disposition | signal states |",
        "|---|---|---|---|---|---|---|",
    ]
    for case in fixture["cases"]:
        sstates = ", ".join(
            f"`{k}`={v['state']}({v['value']})"
            for k, v in sorted(case["expected"]["signal_states"].items())
        ) or "none"
        lines.append(
            "| `{cid}` | {kind} | {os_name} | {perm} | `{obs}` | `{disp}` | {sstates} |".format(
                cid=case["id"],
                kind=case["kind"],
                os_name=case["os"] or "any",
                perm=case["declared_permission"],
                obs=case["observed_at"],
                disp=case["expected"]["disposition"],
                sstates=sstates,
            )
        )
    return "\n".join(lines)
