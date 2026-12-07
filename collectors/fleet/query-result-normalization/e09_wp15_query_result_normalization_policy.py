"""Policy, versioned column contracts, type/unit/time guards, and redaction for Fleet/osquery query result normalization.

Stdlib only (Python 3.12+). Phase 2 passive inventory normalizer operating
strictly after the Phase 1 passive inventory gate. Executes zero network,
socket, filesystem scan, privilege elevation, or osquery runtime operations.

Pinned upstream references (no upstream source vendored):
- Fleet: ``fleet-v4.62.0`` (``0105dc68e6d702a911db54f99206d0dfff8f0d3f``)
- osquery: ``5.14.1``
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
import re
from typing import Any
from urllib.parse import parse_qsl, urlparse
import uuid

SCHEMA_VERSION = "1.0.0"
ENVELOPE_SCHEMA_VERSION = "2.0.0"
FLEET_PIN = "fleet-v4.62.0"
FLEET_VERSION = "4.62.0"
FLEET_COMMIT = "0105dc68e6d702a911db54f99206d0dfff8f0d3f"
FLEET_DOCS_URL = "https://fleetdm.com/docs/api/rest-api"
OSQUERY_PIN = "5.14.1"
OSQUERY_SCHEMA_URL = "https://osquery.io/schema/"
COLLECTOR_VERSION = "uad-fleet-query-normalizer/1.0.0"

UPSTREAM_LICENSE_EXPRESSION = (
    "MIT AND CC-BY-SA-4.0 AND Fleet-EE-Proprietary AND (Apache-2.0 OR GPL-2.0-only)"
)
SELECTED_LICENSE_ROUTE = None
VENDORS_UPSTREAM_SOURCE = False

COLLECTION_TARGET = "user_data"
CATALOG_WRITES_ALLOWED = False

INT64_MIN = -(2**63)
INT64_MAX = 2**63 - 1
UINT64_MAX = 2**64 - 1
JS_SAFE_INT_MAX = 2**53 - 1
MAX_INLINE_RAW_BYTES = 65536
MAX_SOURCE_RECORD_ID_LEN = 256
DEFAULT_MAX_STALENESS_SECONDS = 30 * 86400

SOURCE_KINDS = frozenset({"recorded-osquery", "mock-fleet-rest"})
KNOWN_RUNTIME_OSES = frozenset({"linux", "macos", "windows"})
UNSUPPORTED_MOBILE_OSES = frozenset({"android", "ios", "ipados"})
FLEET_EDITIONS = frozenset({"free", "premium"})
ALLOWED_READ_ONLY_ROLES = frozenset({"observer", "observer_plus"})
REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})

# Dispositions
ACCEPTED = "accepted"
ACCEPTED_PARTIAL = "accepted_partial"
ACCEPTED_EMPTY = "accepted_empty"
QUARANTINED = "quarantined"
REJECTED_GATE_NOT_MET = "rejected_gate_not_met"
REJECTED_NOT_APPROVED = "rejected_not_approved"
REJECTED_TENANT_MISMATCH = "rejected_tenant_mismatch"
REJECTED_ORG_SCOPE = "rejected_org_scope"
REJECTED_AUTH = "rejected_auth"
REJECTED_PERMISSION = "rejected_permission"
REJECTED_NON_READONLY_IDENTITY = "rejected_non_readonly_identity"
REJECTED_EDITION_GATED = "rejected_edition_gated"
REJECTED_REDIRECT = "rejected_redirect"
PROHIBITED_WRITE = "prohibited_write"
UNSUPPORTED_FOR_OS = "unsupported_for_os"
NOT_YET_VERIFIED = "not-yet-verified"
OS_PERMISSION_LIMITED = "os_permission_limited"
VERSION_GATED = "version_gated"
REJECTED_QUERY_SHAPE = "rejected_query_shape"
REJECTED_RESTRICTED_COLUMN = "rejected_restricted_column"
RETRYABLE_RATE_LIMITED = "retryable_rate_limited"
RETRYABLE_UPSTREAM_ERROR = "retryable_upstream_error"

DISPOSITIONS = frozenset(
    {
        ACCEPTED,
        ACCEPTED_PARTIAL,
        ACCEPTED_EMPTY,
        QUARANTINED,
        REJECTED_GATE_NOT_MET,
        REJECTED_NOT_APPROVED,
        REJECTED_TENANT_MISMATCH,
        REJECTED_ORG_SCOPE,
        REJECTED_AUTH,
        REJECTED_PERMISSION,
        REJECTED_NON_READONLY_IDENTITY,
        REJECTED_EDITION_GATED,
        REJECTED_REDIRECT,
        PROHIBITED_WRITE,
        UNSUPPORTED_FOR_OS,
        NOT_YET_VERIFIED,
        OS_PERMISSION_LIMITED,
        VERSION_GATED,
        REJECTED_QUERY_SHAPE,
        REJECTED_RESTRICTED_COLUMN,
        RETRYABLE_RATE_LIMITED,
        RETRYABLE_UPSTREAM_ERROR,
    }
)

# Quarantine reasons
REASON_INVALID_JSON = "invalid_json"
REASON_DUPLICATE_FIELD_CONFLICT = "duplicate_field_conflict"
REASON_INVALID_TYPE = "invalid_type"
REASON_PRECISION_LOSS_64BIT = "precision_loss_64bit"
REASON_OUT_OF_RANGE_64BIT = "out_of_range_64bit"
REASON_INVALID_TIMESTAMP = "invalid_timestamp"
REASON_INVALID_CLOCK_COHERENCE = "invalid_clock_coherence"
REASON_INVALID_UNIT = "invalid_unit"
REASON_STALE_RESULT = "stale_result"
REASON_UNRESOLVED_DEVICE_BINDING = "unresolved_device_binding"
REASON_UNSUPPORTED_CONTRACT_VERSION = "unsupported_contract_version"
REASON_EMPTY_ALLOWLIST_PROJECTION = "empty_allowlist_projection"
REASON_RAW_INLINE_TOO_LARGE = "raw_inline_too_large"

QUARANTINE_REASONS = frozenset(
    {
        REASON_INVALID_JSON,
        REASON_DUPLICATE_FIELD_CONFLICT,
        REASON_INVALID_TYPE,
        REASON_PRECISION_LOSS_64BIT,
        REASON_OUT_OF_RANGE_64BIT,
        REASON_INVALID_TIMESTAMP,
        REASON_INVALID_CLOCK_COHERENCE,
        REASON_INVALID_UNIT,
        REASON_STALE_RESULT,
        REASON_UNRESOLVED_DEVICE_BINDING,
        REASON_UNSUPPORTED_CONTRACT_VERSION,
        REASON_EMPTY_ALLOWLIST_PROJECTION,
        REASON_RAW_INLINE_TOO_LARGE,
    }
)

REQUIRED_TAGS = frozenset(
    {
        "allowed",
        "platform-version-unit",
        "allowlisted-raw",
        "stale-out-of-order",
        "stale-beyond-window",
        "duplicate-fields-identical",
        "duplicate-fields-conflict",
        "missing-time",
        "invalid-time",
        "invalid-json",
        "invalid-type",
        "invalid-unit",
        "int64-precision",
        "int64-precision-loss",
        "unresolved-device",
        "phase1-gate",
        "os-gate",
        "edition-gate",
        "version-gate",
        "prohibited-write",
        "restricted-column",
    }
)

RESTRICTED_COLUMNS = frozenset(
    {
        "hardware_serial",
        "board_serial",
        "cpu_serial",
        "chassis_serial",
        "asset_tag",
        "primary_mac",
        "primary_ip",
        "mac",
        "ip_address",
        "node_key",
        "enroll_secret",
        "token",
        "api_token",
        "password",
        "secret",
        "environment",
        "identifying_number",
        "uninstall_string",
        "installed_paths",
        "path",
        "install_location",
        "install_source",
        "user_home",
        "username",
        "uid",
        "hostname",
        "computer_name",
        "local_hostname",
    }
)

DEFERRED_PRIVILEGED_TABLES = frozenset({"listening_ports", "processes"})
VERSION_GATED_TABLES: dict[str, str] = {"npu_accelerators": "5.16.0"}

PROHIBITED_FLEET_PATH_TOKENS = (
    "/queries/run",
    "/targets",
    "/scripts",
    "/enroll",
    "/secrets",
)

ALLOWED_FLEET_PATHS = (
    "/api/v1/fleet/version",
    "/api/v1/fleet/me",
    "/api/v1/fleet/hosts",
    "/api/v1/fleet/teams",
)

_HOST_DETAIL_PATH_RE = re.compile(r"^/api/v1/fleet/hosts/[0-9]+$")
_QUERY_REPORT_PATH_RE = re.compile(r"^/api/v1/fleet/queries/[0-9]+/report$")
_INT_STRING_RE = re.compile(r"^[+-]?\d+$")
_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_SELECT_RE = re.compile(
    r"^\s*SELECT\s+(?P<cols>.+?)\s+FROM\s+(?P<table>[A-Za-z_][A-Za-z0-9_]*)"
    r"(?:\s+LIMIT\s+(?P<limit>[0-9]+))?\s*;?\s*$",
    re.IGNORECASE,
)
_BARE_COLUMN_RE = re.compile(r"^(?:[A-Za-z_][A-Za-z0-9_]*\.)?(?P<col>[A-Za-z_][A-Za-z0-9_]*)$")
_DISALLOWED_SQL_TOKENS = (
    "--",
    "/*",
    "*/",
    ";",
    " union ",
    " intersect ",
    " except ",
    " join ",
    " pragma ",
    " attach ",
    " detach ",
    " insert ",
    " update ",
    " delete ",
    " drop ",
    " alter ",
    " create ",
    " replace ",
    " vacuum ",
    " load_extension",
    " into ",
    " outfile",
)

_PLATFORM_TO_OS: dict[str, str] = {
    "linux": "linux",
    "ubuntu": "linux",
    "debian": "linux",
    "rhel": "linux",
    "centos": "linux",
    "rocky": "linux",
    "almalinux": "linux",
    "fedora": "linux",
    "amzn": "linux",
    "arch": "linux",
    "sles": "linux",
    "darwin": "macos",
    "macos": "macos",
    "windows": "windows",
}


@dataclass(frozen=True)
class ColumnSpec:
    name: str
    canonical_field: str
    data_type: str  # "string" | "uint64" | "int64" | "platform_token"
    unit: str | None = None
    allowlisted_raw: bool = True
    min_value: int | None = None
    max_value: int | None = None
    preserve_exact_int64: bool = False


@dataclass(frozen=True)
class ResultContract:
    table: str
    version: str
    payload_schema_id: str
    source_kinds: frozenset[str]
    platforms: frozenset[str]
    permission: str
    min_osquery_version: str
    min_fleet_version: str
    verified_at_pin: bool
    columns: Mapping[str, ColumnSpec]
    row_key_columns: tuple[str, ...]


def _col_map(*specs: ColumnSpec) -> dict[str, ColumnSpec]:
    return {spec.name: spec for spec in specs}


RESULT_COLUMN_CONTRACTS: dict[tuple[str, str], ResultContract] = {
    ("system_info", "1.0.0"): ResultContract(
        table="system_info",
        version="1.0.0",
        payload_schema_id="uad.payload.fleet_system_info",
        source_kinds=frozenset({"recorded-osquery", "mock-fleet-rest"}),
        platforms=frozenset({"linux", "macos", "windows"}),
        permission="unprivileged",
        min_osquery_version="5.14.1",
        min_fleet_version="4.62.0",
        verified_at_pin=True,
        row_key_columns=("uuid", "hardware_model"),
        columns=_col_map(
            ColumnSpec("uuid", "hardware.host_uuid", "string"),
            ColumnSpec("hardware_vendor", "hardware.vendor", "string"),
            ColumnSpec("hardware_model", "hardware.model", "string"),
            ColumnSpec("hardware_version", "hardware.version", "string"),
            ColumnSpec("board_vendor", "board.vendor", "string"),
            ColumnSpec("board_model", "board.model", "string"),
            ColumnSpec("board_version", "board.version", "string"),
            ColumnSpec("cpu_type", "cpu.type", "string"),
            ColumnSpec("cpu_subtype", "cpu.subtype", "string"),
            ColumnSpec("cpu_brand", "cpu.brand", "string"),
            ColumnSpec("cpu_physical_cores", "cpu.physical_cores", "uint64", unit="cores", min_value=1),
            ColumnSpec("cpu_logical_cores", "cpu.logical_cores", "uint64", unit="cores", min_value=1),
            ColumnSpec("cpu_sockets", "cpu.sockets", "uint64", unit="sockets", min_value=1),
            ColumnSpec(
                "physical_memory",
                "memory.physical_bytes",
                "uint64",
                unit="bytes",
                min_value=0,
                preserve_exact_int64=True,
            ),
        ),
    ),
    ("os_version", "1.0.0"): ResultContract(
        table="os_version",
        version="1.0.0",
        payload_schema_id="uad.payload.fleet_os_version",
        source_kinds=frozenset({"recorded-osquery", "mock-fleet-rest"}),
        platforms=frozenset({"linux", "macos", "windows"}),
        permission="unprivileged",
        min_osquery_version="5.14.1",
        min_fleet_version="4.62.0",
        verified_at_pin=True,
        row_key_columns=("platform", "version", "arch"),
        columns=_col_map(
            ColumnSpec("name", "os.name", "string"),
            ColumnSpec("version", "os.version", "string"),
            ColumnSpec("major", "os.major", "uint64", min_value=0),
            ColumnSpec("minor", "os.minor", "uint64", min_value=0),
            ColumnSpec("patch", "os.patch", "uint64", min_value=0),
            ColumnSpec("build", "os.build", "string"),
            ColumnSpec("platform", "os.platform", "platform_token"),
            ColumnSpec("platform_like", "os.platform_like", "string"),
            ColumnSpec("codename", "os.codename", "string"),
            ColumnSpec("arch", "os.arch", "string"),
        ),
    ),
    ("cpu_info", "1.0.0"): ResultContract(
        table="cpu_info",
        version="1.0.0",
        payload_schema_id="uad.payload.fleet_cpu_info",
        source_kinds=frozenset({"recorded-osquery"}),
        platforms=frozenset({"linux", "macos", "windows"}),
        permission="unprivileged",
        min_osquery_version="5.14.1",
        min_fleet_version="4.62.0",
        verified_at_pin=True,
        row_key_columns=("device_id", "socket_designation"),
        columns=_col_map(
            ColumnSpec("device_id", "cpu.device_slot", "string"),
            ColumnSpec("model", "cpu.model", "string"),
            ColumnSpec("manufacturer", "cpu.manufacturer", "string"),
            ColumnSpec("number_of_cores", "cpu.cores", "uint64", unit="cores", min_value=1),
            ColumnSpec("logical_processors", "cpu.logical_processors", "uint64", unit="cores", min_value=1),
            ColumnSpec("address_width", "cpu.address_width_bits", "uint64", unit="bits", min_value=1),
            ColumnSpec("max_clock_speed", "cpu.max_clock_speed_mhz", "uint64", unit="MHz", min_value=0),
            ColumnSpec("socket_designation", "cpu.socket_designation", "string"),
        ),
    ),
    ("memory_info", "1.0.0"): ResultContract(
        table="memory_info",
        version="1.0.0",
        payload_schema_id="uad.payload.fleet_memory_info",
        source_kinds=frozenset({"recorded-osquery", "mock-fleet-rest"}),
        platforms=frozenset({"linux", "macos", "windows"}),
        permission="unprivileged",
        min_osquery_version="5.14.1",
        min_fleet_version="4.62.0",
        verified_at_pin=True,
        row_key_columns=("memory_total",),
        columns=_col_map(
            ColumnSpec("memory_total", "memory.total_bytes", "uint64", unit="bytes", min_value=0, preserve_exact_int64=True),
            ColumnSpec("memory_free", "memory.free_bytes", "uint64", unit="bytes", min_value=0, preserve_exact_int64=True),
            ColumnSpec("buffers", "memory.buffers_bytes", "uint64", unit="bytes", min_value=0, preserve_exact_int64=True),
            ColumnSpec("cached", "memory.cached_bytes", "uint64", unit="bytes", min_value=0, preserve_exact_int64=True),
            ColumnSpec("swap_total", "memory.swap_total_bytes", "uint64", unit="bytes", min_value=0, preserve_exact_int64=True),
            ColumnSpec("swap_free", "memory.swap_free_bytes", "uint64", unit="bytes", min_value=0, preserve_exact_int64=True),
            ColumnSpec("uptime_seconds", "host.uptime_seconds", "uint64", unit="seconds", min_value=0, preserve_exact_int64=True),
            ColumnSpec("counter_64", "telemetry.counter_64", "uint64", unit="count", min_value=0, preserve_exact_int64=True),
        ),
    ),
    ("rpm_packages", "1.0.0"): ResultContract(
        table="rpm_packages",
        version="1.0.0",
        payload_schema_id="uad.payload.fleet_rpm_packages",
        source_kinds=frozenset({"recorded-osquery"}),
        platforms=frozenset({"linux"}),
        permission="unprivileged",
        min_osquery_version="5.14.1",
        min_fleet_version="4.62.0",
        verified_at_pin=True,
        row_key_columns=("name", "epoch", "version", "release", "arch"),
        columns=_col_map(
            ColumnSpec("name", "package.name", "string"),
            ColumnSpec("version", "package.version", "string"),
            ColumnSpec("release", "package.release", "string"),
            ColumnSpec("epoch", "package.epoch", "uint64", unit="epoch", min_value=0),
            ColumnSpec("arch", "package.arch", "string"),
            ColumnSpec("size", "package.size_bytes", "uint64", unit="bytes", min_value=0, preserve_exact_int64=True),
            ColumnSpec("install_time", "package.install_time_unix", "int64", unit="unix_seconds", preserve_exact_int64=True),
            ColumnSpec("source", "package.source", "string"),
            ColumnSpec("vendor", "package.vendor", "string"),
        ),
    ),
    ("deb_packages", "1.0.0"): ResultContract(
        table="deb_packages",
        version="1.0.0",
        payload_schema_id="uad.payload.fleet_deb_packages",
        source_kinds=frozenset({"recorded-osquery"}),
        platforms=frozenset({"linux"}),
        permission="unprivileged",
        min_osquery_version="5.14.1",
        min_fleet_version="4.62.0",
        verified_at_pin=True,
        row_key_columns=("name", "version", "revision", "arch"),
        columns=_col_map(
            ColumnSpec("name", "package.name", "string"),
            ColumnSpec("version", "package.version", "string"),
            ColumnSpec("revision", "package.revision", "string"),
            ColumnSpec("arch", "package.arch", "string"),
            ColumnSpec("size", "package.size_bytes", "uint64", unit="bytes", min_value=0, preserve_exact_int64=True),
            ColumnSpec("source", "package.source", "string"),
            ColumnSpec("status", "package.status", "string"),
        ),
    ),
    ("apps", "1.0.0"): ResultContract(
        table="apps",
        version="1.0.0",
        payload_schema_id="uad.payload.fleet_macos_apps",
        source_kinds=frozenset({"recorded-osquery"}),
        platforms=frozenset({"macos"}),
        permission="unprivileged",
        min_osquery_version="5.14.1",
        min_fleet_version="4.62.0",
        verified_at_pin=True,
        row_key_columns=("bundle_identifier", "bundle_version"),
        columns=_col_map(
            ColumnSpec("name", "package.name", "string"),
            ColumnSpec("bundle_identifier", "package.bundle_identifier", "string"),
            ColumnSpec("bundle_name", "package.bundle_name", "string"),
            ColumnSpec("bundle_short_version", "package.bundle_short_version", "string"),
            ColumnSpec("bundle_version", "package.bundle_version", "string"),
            ColumnSpec("minimum_system_version", "package.minimum_system_version", "string"),
            ColumnSpec("category", "package.category", "string"),
        ),
    ),
    ("programs", "1.0.0"): ResultContract(
        table="programs",
        version="1.0.0",
        payload_schema_id="uad.payload.fleet_windows_programs",
        source_kinds=frozenset({"recorded-osquery"}),
        platforms=frozenset({"windows"}),
        permission="unprivileged",
        min_osquery_version="5.14.1",
        min_fleet_version="4.62.0",
        verified_at_pin=True,
        row_key_columns=("name", "version", "publisher"),
        columns=_col_map(
            ColumnSpec("name", "package.name", "string"),
            ColumnSpec("version", "package.version", "string"),
            ColumnSpec("publisher", "package.publisher", "string"),
            ColumnSpec("install_date", "package.install_date", "string"),
            ColumnSpec("language", "package.language", "string"),
        ),
    ),
    ("fleet_host_summary", "1.0.0"): ResultContract(
        table="fleet_host_summary",
        version="1.0.0",
        payload_schema_id="uad.payload.fleet_host_summary",
        source_kinds=frozenset({"mock-fleet-rest"}),
        platforms=frozenset({"linux", "macos", "windows"}),
        permission="observer",
        min_osquery_version="5.14.1",
        min_fleet_version="4.62.0",
        verified_at_pin=True,
        row_key_columns=("platform", "os_version", "osquery_version"),
        columns=_col_map(
            ColumnSpec("platform", "os.platform", "platform_token"),
            ColumnSpec("os_version", "os.version", "string"),
            ColumnSpec("osquery_version", "collector.osquery_version", "string"),
            ColumnSpec("memory", "memory.physical_bytes", "uint64", unit="bytes", min_value=0, preserve_exact_int64=True),
            ColumnSpec("uptime", "host.uptime_ns", "uint64", unit="nanoseconds", min_value=0, preserve_exact_int64=True),
            ColumnSpec("cpu_type", "cpu.type", "string"),
            ColumnSpec("hardware_vendor", "hardware.vendor", "string"),
            ColumnSpec("hardware_model", "hardware.model", "string"),
        ),
    ),
}


def is_valid_uuid(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    lowered = value.strip().lower()
    if not _UUID_RE.fullmatch(lowered):
        return False
    try:
        uuid.UUID(lowered)
    except ValueError:
        return False
    return True


def canonical_os(platform: Any) -> tuple[str | None, str]:
    """Return (canonical_os, raw_platform_token) without collapsing unknown platforms."""
    if not isinstance(platform, str) or not platform.strip():
        return None, ""
    token = platform.strip().lower()
    return _PLATFORM_TO_OS.get(token), token


def parse_timestamp(value: Any) -> tuple[datetime | None, str | None]:
    """Parse RFC 3339 date-time (with tz) or integer unixTime/calendarTime UTC into UTC datetime."""
    if value is None:
        return None, None
    if isinstance(value, bool):
        return None, REASON_INVALID_TIMESTAMP
    if isinstance(value, int):
        if value < 0 or value > 253402300799:  # 0 .. 9999-12-31T23:59:59Z
            return None, REASON_INVALID_TIMESTAMP
        return datetime.fromtimestamp(value, tz=timezone.utc), None
    if isinstance(value, float):
        return None, REASON_INVALID_TIMESTAMP
    if not isinstance(value, str):
        return None, REASON_INVALID_TIMESTAMP

    text = value.strip()
    if not text:
        return None, REASON_INVALID_TIMESTAMP

    # Allow string integer unixTime if non-negative digits only
    if _INT_STRING_RE.fullmatch(text):
        sec = int(text)
        if sec < 0 or sec > 253402300799:
            return None, REASON_INVALID_TIMESTAMP
        return datetime.fromtimestamp(sec, tz=timezone.utc), None

    # Try ISO-8601 / RFC 3339 with explicit offset
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        parsed = None

    if parsed is not None:
        if parsed.tzinfo is None:
            return None, REASON_INVALID_TIMESTAMP
        return parsed.astimezone(timezone.utc), None

    # Try osquery calendarTime format: "Wed Jan  1 00:00:00 2026 UTC"
    if text.endswith(" UTC"):
        try:
            naive = datetime.strptime(text[:-4].strip(), "%a %b %d %H:%M:%S %Y")
            return naive.replace(tzinfo=timezone.utc), None
        except ValueError:
            return None, REASON_INVALID_TIMESTAMP

    return None, REASON_INVALID_TIMESTAMP


def format_utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def parse_exact_64bit_int(
    value: Any,
    *,
    signed: bool = False,
    min_value: int | None = None,
    max_value: int | None = None,
) -> tuple[int | None, str | None]:
    """Parse 64-bit integer without float precision loss. Rejects bools and floats."""
    if isinstance(value, bool):
        return None, REASON_INVALID_TYPE
    if isinstance(value, float):
        if abs(value) >= float(JS_SAFE_INT_MAX) or not value.is_integer():
            return None, REASON_PRECISION_LOSS_64BIT
        return None, REASON_INVALID_TYPE
    if isinstance(value, int):
        parsed = value
    elif isinstance(value, str):
        stripped = value.strip()
        if not _INT_STRING_RE.fullmatch(stripped):
            return None, REASON_INVALID_TYPE
        parsed = int(stripped)
    else:
        return None, REASON_INVALID_TYPE

    low = INT64_MIN if signed else 0
    high = INT64_MAX if signed else UINT64_MAX
    if parsed < low or parsed > high:
        return None, REASON_OUT_OF_RANGE_64BIT
    if min_value is not None and parsed < min_value:
        return None, REASON_INVALID_UNIT if min_value >= 0 and parsed < 0 else REASON_INVALID_TYPE
    if max_value is not None and parsed > max_value:
        return None, REASON_OUT_OF_RANGE_64BIT
    return parsed, None


def get_contract(table: str, version: str) -> ResultContract | None:
    return RESULT_COLUMN_CONTRACTS.get((table, version))


def is_restricted_column(name: str) -> bool:
    return name.strip().lower() in RESTRICTED_COLUMNS


def evaluate_osquery_sql(sql: str, host_os: str, osquery_version: str) -> tuple[str, str]:
    """Conservative lexical gate for recorded osquery SELECT statements."""
    if osquery_version != OSQUERY_PIN:
        return NOT_YET_VERIFIED, f"osquery_version {osquery_version!r} != {OSQUERY_PIN!r}"

    os_norm = (host_os or "").strip().lower()
    if os_norm in UNSUPPORTED_MOBILE_OSES:
        return UNSUPPORTED_FOR_OS, f"mobile OS {os_norm!r} has no osquery runtime"
    if os_norm not in KNOWN_RUNTIME_OSES:
        return NOT_YET_VERIFIED, f"host_os {host_os!r} is not verified"

    lowered = f" {sql.strip().lower()} "
    if any(tok in lowered for tok in _DISALLOWED_SQL_TOKENS[:-1]) and ";" in sql.strip()[:-1]:
        return REJECTED_QUERY_SHAPE, "multi-statement or semicolon inside SQL rejected"
    for tok in _DISALLOWED_SQL_TOKENS:
        if tok == ";":
            continue
        if tok in lowered:
            return REJECTED_QUERY_SHAPE, f"disallowed SQL construct {tok.strip()!r}"

    match = _SELECT_RE.fullmatch(sql)
    if not match:
        return REJECTED_QUERY_SHAPE, "only single bounded SELECT <columns> FROM <table> [LIMIT n] allowed"

    table = match.group("table").lower()
    if table in VERSION_GATED_TABLES:
        return VERSION_GATED, f"table {table!r} requires osquery >= {VERSION_GATED_TABLES[table]}"
    if table in DEFERRED_PRIVILEGED_TABLES:
        return OS_PERMISSION_LIMITED, f"table {table!r} requires privileged scope"

    contract = get_contract(table, "1.0.0")
    if contract is None:
        return REJECTED_QUERY_SHAPE, f"table {table!r} is not in allowlist"
    if os_norm not in contract.platforms:
        return UNSUPPORTED_FOR_OS, f"table {table!r} is not supported on {os_norm!r}"

    cols_raw = [c.strip() for c in match.group("cols").split(",") if c.strip()]
    if not cols_raw:
        return REJECTED_QUERY_SHAPE, "empty projection list"
    for raw_col in cols_raw:
        if "*" in raw_col:
            return REJECTED_QUERY_SHAPE, "wildcard SELECT * is prohibited"
        col_match = _BARE_COLUMN_RE.fullmatch(raw_col)
        if not col_match:
            return REJECTED_QUERY_SHAPE, f"non-bare column expression {raw_col!r}"
        col_name = col_match.group("col").lower()
        if is_restricted_column(col_name):
            return REJECTED_RESTRICTED_COLUMN, f"restricted column {col_name!r} rejected"
        if col_name not in contract.columns:
            return REJECTED_QUERY_SHAPE, f"unlisted column {col_name!r} for table {table!r}"

    limit_raw = match.group("limit")
    if limit_raw is not None:
        limit_val = int(limit_raw)
        if limit_val < 1 or limit_val > 1000:
            return REJECTED_QUERY_SHAPE, f"LIMIT {limit_val} out of bounds 1..1000"

    return ACCEPTED, "ok"


def evaluate_fleet_endpoint(
    method: str,
    path: str,
    query: Mapping[str, Any] | None,
    *,
    fleet_version: str,
    fleet_edition: str,
) -> tuple[str, str]:
    """Validate Fleet REST read-only endpoint, version pin, and edition boundary."""
    if fleet_version != FLEET_VERSION and fleet_version != FLEET_PIN:
        return NOT_YET_VERIFIED, f"fleet_version {fleet_version!r} != {FLEET_PIN!r}"
    if fleet_edition not in FLEET_EDITIONS:
        return NOT_YET_VERIFIED, f"unknown fleet_edition {fleet_edition!r}"

    method_upper = (method or "").strip().upper()
    if method_upper != "GET":
        return PROHIBITED_WRITE, f"non-GET method {method_upper!r} prohibited"

    parsed = urlparse(path)
    norm_path = parsed.path.rstrip("/") or "/"
    for token in PROHIBITED_FLEET_PATH_TOKENS:
        if token in norm_path:
            return PROHIBITED_WRITE, f"prohibited path segment {token!r}"

    allowed = (
        norm_path in ALLOWED_FLEET_PATHS
        or bool(_HOST_DETAIL_PATH_RE.fullmatch(norm_path))
        or bool(_QUERY_REPORT_PATH_RE.fullmatch(norm_path))
    )
    if not allowed:
        return REJECTED_QUERY_SHAPE, f"endpoint {norm_path!r} is outside read-only allowlist"

    has_team_query = bool(query and "team_id" in query) or any(
        k == "team_id" for k, _ in parse_qsl(parsed.query)
    )
    if (norm_path == "/api/v1/fleet/teams" or has_team_query) and fleet_edition != "premium":
        return REJECTED_EDITION_GATED, "team_id and /teams require Fleet Premium"

    return ACCEPTED, "ok"


def capabilities() -> dict[str, Any]:
    return {
        "phase": "phase_2_passive_inventory",
        "requires_phase1_gate": True,
        "read_only": True,
        "collection_target": COLLECTION_TARGET,
        "catalog_writes_allowed": CATALOG_WRITES_ALLOWED,
        "envelope_schema_version": ENVELOPE_SCHEMA_VERSION,
        "fleet_pin": FLEET_PIN,
        "osquery_pin": OSQUERY_PIN,
        "verified_oses": sorted(KNOWN_RUNTIME_OSES),
        "unsupported_oses": sorted(UNSUPPORTED_MOBILE_OSES),
        "contracts": [f"{t}@{v}" for t, v in sorted(RESULT_COLUMN_CONTRACTS)],
        "max_inline_raw_bytes": MAX_INLINE_RAW_BYTES,
        "int64_bounds": [INT64_MIN, INT64_MAX],
        "uint64_bounds": [0, UINT64_MAX],
    }


def render_contract_table() -> str:
    lines = [
        "| table | contract version | payload schema | OSes | permission | typed unit columns |",
        "|---|---|---|---|---|---|",
    ]
    for (table, version), contract in sorted(RESULT_COLUMN_CONTRACTS.items()):
        unit_cols = [
            f"`{c.name}` ({c.unit})"
            for c in contract.columns.values()
            if c.unit is not None
        ]
        unit_str = ", ".join(unit_cols) if unit_cols else "none"
        oses = ", ".join(sorted(contract.platforms))
        lines.append(
            f"| `{table}` | `{version}` | `{contract.payload_schema_id}` | {oses} | "
            f"{contract.permission} | {unit_str} |"
        )
    return "\n".join(lines)
