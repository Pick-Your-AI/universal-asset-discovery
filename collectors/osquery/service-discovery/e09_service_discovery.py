"""Bounded read-only local service discovery contract (UAD-E09-WP09-T01).

Stdlib only (Python 3.12+). This module never runs osquery, never opens a
socket, never calls subprocesses, never probes remote hosts, and never performs
service-control operations. It validates and replays recorded osquery service
tables (``systemd_units``, ``launchd``, ``services``), mock Fleet Observer REST
responses, and sequential state-transition snapshots against strict Phase 2
read-only gates.

Input contract: ``tests/fixtures/uad/fleet-osquery/service-discovery.json``.
Unknown fields, unpinned versions, duplicate case IDs, missing required tags,
and unlicensed claims fail closed with :class:`ServiceDiscoveryError`.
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

OSQUERY_PIN = "5.14.1"
OSQUERY_SCHEMA_URL = "https://osquery.io/schema/"
OSQUERY_LICENSE_EXPRESSION = "Apache-2.0 OR GPL-2.0-only"

FLEET_PIN = "fleet-v4.62.0"
FLEET_REST_DOC = "docs/REST API/rest-api.md"
FLEET_API_PREFIX = "/api/v1/fleet/"

SELECTED_LICENSE_ROUTE = None

MAX_ROWS = 1000
MAX_LIMIT = 1000
READ_ONLY_STATEMENTS = ("SELECT",)

KNOWN_RUNTIME_OSES = frozenset({"linux", "macos", "windows"})
FLEET_EDITIONS = frozenset({"free", "premium"})

STATE_ENABLED = "enabled"
STATE_MANUAL = "manual"
STATE_DISABLED = "disabled"
STATE_NOT_INSTALLED = "not_installed"
STATE_UNKNOWN = "unknown"

DECLARED_STATES = frozenset(
    {
        STATE_ENABLED,
        STATE_MANUAL,
        STATE_DISABLED,
        STATE_NOT_INSTALLED,
        STATE_UNKNOWN,
    }
)

ACCESSIBLE = "accessible"
INACCESSIBLE = "inaccessible"
ABSENT = "absent"
ACCESSIBILITY_STATES = frozenset({ACCESSIBLE, INACCESSIBLE, ABSENT})
QUALITY_STATES = frozenset({"observed", "partial", "unknown", "conflicting"})

ACCEPTED = "accepted"
ACCEPTED_EMPTY = "accepted_empty"
ACCEPTED_PARTIAL = "accepted_partial"
NOT_COLLECTED = "not_collected"
UNSUPPORTED_FOR_OS = "unsupported_for_os"
NOT_YET_VERIFIED = "not-yet-verified"
REJECTED_QUERY_SHAPE = "rejected_query_shape"
REJECTED_RESTRICTED_COLUMN = "rejected_restricted_column"
REJECTED_PHASE_GATE = "rejected_phase_gate"
REJECTED_EDITION_GATED = "rejected_edition_gated"
REJECTED_AUTH = "rejected_auth"
REJECTED_PERMISSION = "rejected_permission"
PROHIBITED_SERVICE_CONTROL = "prohibited_service_control"
PROHIBITED_REMOTE_PROBE = "prohibited_remote_probe"
PROHIBITED_WRITE = "prohibited_write"
OS_PERMISSION_LIMITED = "os_permission_limited"
REJECTED_UNEXPECTED_RESULT = "rejected_unexpected_result"
RETRYABLE_RUNTIME_ERROR = "retryable_runtime_error"
UNKNOWN_TARGET = "unknown_target"

DISPOSITIONS = frozenset(
    {
        ACCEPTED,
        ACCEPTED_EMPTY,
        ACCEPTED_PARTIAL,
        NOT_COLLECTED,
        UNSUPPORTED_FOR_OS,
        NOT_YET_VERIFIED,
        REJECTED_QUERY_SHAPE,
        REJECTED_RESTRICTED_COLUMN,
        REJECTED_PHASE_GATE,
        REJECTED_EDITION_GATED,
        REJECTED_AUTH,
        REJECTED_PERMISSION,
        PROHIBITED_SERVICE_CONTROL,
        PROHIBITED_REMOTE_PROBE,
        PROHIBITED_WRITE,
        OS_PERMISSION_LIMITED,
        REJECTED_UNEXPECTED_RESULT,
        RETRYABLE_RUNTIME_ERROR,
        UNKNOWN_TARGET,
    }
)

CASE_KINDS = frozenset(
    {"recorded-osquery", "sandbox-json", "mock-rest", "state-sequence", "remote-probe"}
)

TAGS = frozenset(
    {
        "allowed",
        "empty",
        "disabled",
        "not-installed",
        "unknown-state",
        "duplicate-labels",
        "inaccessible-row",
        "changing-state",
        "permission-denied",
        "table-absent",
        "disallowed-shape",
        "disallowed-column",
        "privileged",
        "os-gate",
        "phase-gate",
        "service-control",
        "remote-probe",
        "mock-rest",
        "edition-gate",
        "malformed",
        "retryable",
        "restricted-column-dropped",
    }
)

REQUIRED_TAGS = frozenset(
    {
        "allowed",
        "disabled",
        "not-installed",
        "unknown-state",
        "duplicate-labels",
        "inaccessible-row",
        "changing-state",
        "permission-denied",
        "service-control",
        "remote-probe",
        "phase-gate",
        "mock-rest",
    }
)

TOP_LEVEL_FIELDS = frozenset(
    {"schema_version", "synthetic", "description", "pins", "license", "capabilities", "cases"}
)
CASE_REQUIRED_FIELDS = frozenset({"id", "kind", "os", "expected", "tags"})
CASE_OPTIONAL_FIELDS = frozenset(
    {
        "phase1_passive_gate",
        "operation",
        "query",
        "recorded",
        "request",
        "snapshots",
        "notes",
    }
)
EXPECTED_FIELDS = frozenset(
    {
        "disposition",
        "table",
        "columns",
        "dropped_columns",
        "services",
        "control_operations",
        "state_transitions",
    }
)

_UUID = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
_CASE_ID = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$")
_SELECT = re.compile(
    r"^SELECT\s+(?P<columns>.+?)\s+FROM\s+(?P<table>[a-z_][a-z0-9_]*)"
    r"(?:\s+LIMIT\s+(?P<limit>[0-9]+))?$",
    re.IGNORECASE | re.DOTALL,
)
_COLUMN = re.compile(
    r"^(?:[a-z_][a-z0-9_]*\.)?(?P<column>[a-z_][a-z0-9_]*)$", re.IGNORECASE
)
_FORBIDDEN_KEYWORDS = (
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
_SERVICE_CONTROL_OPERATIONS = frozenset(
    {
        "start",
        "stop",
        "restart",
        "reload",
        "enable",
        "disable",
        "mask",
        "unmask",
        "bootstrap",
        "bootout",
        "kickstart",
        "kill",
        "activate",
        "control",
    }
)
_SERVICE_CONTROL_PATTERNS = (
    "systemctl",
    "launchctl",
    "sc.exe",
    "chkconfig",
    "update-rc.d",
    "svcadm",
    "rcctl",
    "net start",
    "net stop",
    "service_control",
    "activate_service",
)


class ServiceDiscoveryError(ValueError):
    """Raised when the service discovery fixture or payload violates its contract."""


@dataclass(frozen=True)
class TablePolicy:
    table: str
    spec_path: str
    platforms: frozenset[str]
    permission: str
    columns: frozenset[str]
    restricted: frozenset[str]


SERVICE_TABLE_POLICIES: dict[str, TablePolicy] = {
    "systemd_units": TablePolicy(
        table="systemd_units",
        spec_path="specs/linux/systemd_units.table",
        platforms=frozenset({"linux"}),
        permission="unprivileged",
        columns=frozenset(
            {"id", "description", "load_state", "active_state", "sub_state", "unit_file_state"}
        ),
        restricted=frozenset(
            {"user", "fragment_path", "object_path", "job_path", "following"}
        ),
    ),
    "launchd": TablePolicy(
        table="launchd",
        spec_path="specs/darwin/launchd.table",
        platforms=frozenset({"macos"}),
        permission="unprivileged",
        columns=frozenset(
            {
                "label",
                "name",
                "disabled",
                "run_at_load",
                "keep_alive",
                "on_demand",
                "process_type",
            }
        ),
        restricted=frozenset(
            {
                "program",
                "program_arguments",
                "username",
                "groupname",
                "stdout_path",
                "stderr_path",
                "root_directory",
                "working_directory",
                "watch_paths",
                "queue_directories",
                "path",
            }
        ),
    ),
    "services": TablePolicy(
        table="services",
        spec_path="specs/windows/services.table",
        platforms=frozenset({"windows"}),
        permission="unprivileged",
        columns=frozenset(
            {"name", "display_name", "service_type", "status", "start_type", "description"}
        ),
        restricted=frozenset({"path", "module_path", "user_account", "pid"}),
    ),
}

DEFERRED_SERVICE_TABLES: dict[str, str] = {
    "launchd_overrides": (
        "privileged macOS override database (specs/darwin/launchd_overrides.table); "
        "deferred outside unprivileged local service inventory"
    ),
}


@dataclass(frozen=True)
class RestSurface:
    method: str
    pattern: re.Pattern[str]
    display: str
    editions: frozenset[str]
    permission: str


FLEET_REST_SURFACES: tuple[RestSurface, ...] = (
    RestSurface(
        method="GET",
        pattern=re.compile(r"^/api/v1/fleet/hosts/[0-9]+$"),
        display="GET /api/v1/fleet/hosts/{id}",
        editions=frozenset({"free", "premium"}),
        permission="observer",
    ),
    RestSurface(
        method="GET",
        pattern=re.compile(r"^/api/v1/fleet/queries/[0-9]+$"),
        display="GET /api/v1/fleet/queries/{id}",
        editions=frozenset({"free", "premium"}),
        permission="observer",
    ),
    RestSurface(
        method="GET",
        pattern=re.compile(r"^/api/v1/fleet/teams$"),
        display="GET /api/v1/fleet/teams",
        editions=frozenset({"premium"}),
        permission="observer",
    ),
)

REST_ALLOWED_SERVICE_FIELDS = frozenset(
    {"name", "canonical_name", "declared_state", "category"}
)
REST_RESTRICTED_SERVICE_FIELDS = frozenset(
    {
        "program",
        "program_arguments",
        "environment",
        "username",
        "groupname",
        "user_account",
        "path",
        "module_path",
        "pid",
        "hardware_serial",
    }
)


@dataclass(frozen=True)
class QueryDecision:
    disposition: str
    table: str | None
    columns: tuple[str, ...]
    detail: str


@dataclass(frozen=True)
class ReadOnlyTrace:
    operations: tuple[str, ...]
    control_operations: tuple[str, ...]
    blocked_operations: tuple[str, ...]
    remote_probes: tuple[str, ...]
    phase1_gate_verified: bool


@dataclass(frozen=True)
class ServiceRecord:
    canonical_name: str
    declared_state: str
    category: str | None
    accessibility: str
    quality_state: str
    quality_reasons: tuple[str, ...]
    duplicate_count: int
    raw_rows: tuple[dict[str, Any], ...]


@dataclass(frozen=True)
class StateTransition:
    canonical_name: str
    previous_state: str
    current_state: str
    previous_observed_at: str
    current_observed_at: str
    changed: bool


@dataclass(frozen=True)
class CollectionResult:
    case_id: str
    disposition: str
    table: str | None
    columns: tuple[str, ...]
    services: tuple[ServiceRecord, ...]
    dropped_columns: tuple[str, ...]
    trace: ReadOnlyTrace
    state_transitions: tuple[StateTransition, ...]
    detail: str | None


def _fail(where: str, message: str) -> None:
    raise ServiceDiscoveryError(f"{where}: {message}")


def _mapping(value: Any, where: str) -> Mapping[str, Any]:
    if not isinstance(value, dict):
        _fail(where, "expected an object")
    return value


def _string_list(value: Any, where: str, *, allow_duplicates: bool = False) -> tuple[str, ...]:
    if not isinstance(value, list):
        _fail(where, "expected a list of strings")
    result: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item:
            _fail(where, "expected non-empty strings")
        result.append(item)
    if not allow_duplicates and len(set(result)) != len(result):
        _fail(where, "duplicate values")
    return tuple(result)


def capabilities() -> dict[str, Any]:
    """Return the explicit, JSON-serializable service discovery capability surface."""
    return {
        "osquery_version": OSQUERY_PIN,
        "fleet_version": FLEET_PIN,
        "read_only": True,
        "service_control_allowed": False,
        "remote_probes_allowed": False,
        "phase1_gate_required": True,
        "statements": list(READ_ONLY_STATEMENTS),
        "max_rows": MAX_ROWS,
        "max_limit": MAX_LIMIT,
        "declared_states": sorted(DECLARED_STATES),
        "tables": [
            {
                "table": tp.table,
                "spec_path": tp.spec_path,
                "platforms": sorted(tp.platforms),
                "permission": tp.permission,
                "columns": sorted(tp.columns),
                "restricted": sorted(tp.restricted),
            }
            for tp in SERVICE_TABLE_POLICIES.values()
        ],
        "deferred_tables": [
            {"table": table, "reason": reason}
            for table, reason in sorted(DEFERRED_SERVICE_TABLES.items())
        ],
        "rest_surfaces": [
            {
                "operation": surface.display,
                "editions": sorted(surface.editions),
                "permission": surface.permission,
            }
            for surface in FLEET_REST_SURFACES
        ],
    }


def _check_capabilities(value: Any) -> None:
    caps = _mapping(value, "capabilities")
    expected = capabilities()
    if set(caps) != set(expected):
        _fail("capabilities", f"expected exactly {sorted(expected)}")
    for key in (
        "osquery_version",
        "fleet_version",
        "read_only",
        "service_control_allowed",
        "remote_probes_allowed",
        "phase1_gate_required",
        "statements",
        "max_rows",
        "max_limit",
        "declared_states",
        "deferred_tables",
        "rest_surfaces",
    ):
        if caps[key] != expected[key]:
            _fail(f"capabilities.{key}", f"expected {expected[key]!r}")
    tables = caps["tables"]
    if not isinstance(tables, list):
        _fail("capabilities.tables", "expected a list")
    by_name: dict[str, Mapping[str, Any]] = {}
    table_keys = {"table", "spec_path", "platforms", "permission", "columns", "restricted"}
    for idx, entry in enumerate(tables):
        table = _mapping(entry, f"capabilities.tables[{idx}]")
        if set(table) != table_keys:
            _fail(f"capabilities.tables[{idx}]", f"expected exactly {sorted(table_keys)}")
        name = table["table"]
        if name in by_name:
            _fail(f"capabilities.tables[{idx}]", f"duplicate table {name!r}")
        by_name[name] = table
    if set(by_name) != set(SERVICE_TABLE_POLICIES):
        _fail("capabilities.tables", "must list exactly the allowlisted service tables")
    for expected_table in expected["tables"]:
        name = expected_table["table"]
        recorded = by_name[name]
        for key in ("spec_path", "platforms", "permission", "columns", "restricted"):
            if recorded[key] != expected_table[key]:
                _fail(f"capabilities.tables[{name}].{key}", f"expected {expected_table[key]!r}")


def load_fixture(path: str | Path) -> dict[str, Any]:
    """Read and validate the service discovery fixture from disk."""
    source = Path(path)
    try:
        text = source.read_text(encoding="utf-8")
    except OSError as exc:
        raise ServiceDiscoveryError(f"{source}: cannot read fixture: {exc}") from exc
    try:
        document = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ServiceDiscoveryError(f"{source}: invalid JSON: {exc}") from exc
    return validate_fixture(document)


def fixture_digest(path: str | Path) -> str:
    """Return the SHA-256 digest of the fixture bytes."""
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def validate_fixture(document: Any) -> dict[str, Any]:
    """Validate a parsed service discovery fixture and return it unchanged."""
    fixture = _mapping(document, "fixture")
    keys = set(fixture)
    missing = TOP_LEVEL_FIELDS - keys
    if missing:
        _fail("fixture", f"missing required fields: {sorted(missing)}")
    extra = keys - TOP_LEVEL_FIELDS
    if extra:
        _fail("fixture", f"unknown fields: {sorted(extra)}")
    if fixture["schema_version"] != SCHEMA_VERSION:
        _fail("schema_version", f"expected {SCHEMA_VERSION!r}")
    if fixture["synthetic"] is not True:
        _fail("synthetic", "expected true: only synthetic fixtures are allowed")
    if not isinstance(fixture["description"], str) or not fixture["description"].strip():
        _fail("description", "expected a non-empty string")

    pins = _mapping(fixture["pins"], "pins")
    expected_pins = {
        "osquery": OSQUERY_PIN,
        "osquery_schema_url": OSQUERY_SCHEMA_URL,
        "fleet": FLEET_PIN,
        "fleet_rest_doc": FLEET_REST_DOC,
    }
    if set(pins) != set(expected_pins):
        _fail("pins", f"expected exactly {sorted(expected_pins)}")
    for k, v in expected_pins.items():
        if pins[k] != v:
            _fail(f"pins.{k}", f"expected {v!r}")

    lic = _mapping(fixture["license"], "license")
    expected_lic_keys = {
        "osquery_expression",
        "fleet_note",
        "selected_route",
        "vendored_upstream_source",
    }
    if set(lic) != expected_lic_keys:
        _fail("license", f"expected exactly {sorted(expected_lic_keys)}")
    if lic["osquery_expression"] != OSQUERY_LICENSE_EXPRESSION:
        _fail("license.osquery_expression", f"expected {OSQUERY_LICENSE_EXPRESSION!r}")
    if not isinstance(lic["fleet_note"], str) or not lic["fleet_note"].strip():
        _fail("license.fleet_note", "expected a non-empty string")
    if lic["selected_route"] is not None:
        _fail("license.selected_route", "expected null while nothing is vendored")
    if lic["vendored_upstream_source"] is not False:
        _fail("license.vendored_upstream_source", "expected false")

    _check_capabilities(fixture["capabilities"])

    cases = fixture["cases"]
    if not isinstance(cases, list) or not cases:
        _fail("cases", "expected a non-empty list")

    ids: set[str] = set()
    tags: set[str] = set()
    for index, raw in enumerate(cases):
        where = f"cases[{index}]"
        case = _mapping(raw, where)
        case_keys = set(case)
        missing_case = CASE_REQUIRED_FIELDS - case_keys
        if missing_case:
            _fail(where, f"missing required fields: {sorted(missing_case)}")
        extra_case = case_keys - CASE_REQUIRED_FIELDS - CASE_OPTIONAL_FIELDS
        if extra_case:
            _fail(where, f"unknown fields: {sorted(extra_case)}")
        case_id = case["id"]
        if not isinstance(case_id, str) or not _CASE_ID.fullmatch(case_id):
            _fail(f"{where}.id", "expected kebab-case starting with a letter")
        if case_id in ids:
            _fail(where, f"duplicate case id {case_id!r}")
        ids.add(case_id)
        if case["kind"] not in CASE_KINDS:
            _fail(f"{where}.kind", f"expected one of {sorted(CASE_KINDS)}")
        if case["os"] is not None and (not isinstance(case["os"], str) or not case["os"]):
            _fail(f"{where}.os", "expected null or a non-empty string")

        case_tags = _string_list(case["tags"], f"{where}.tags")
        for tag in case_tags:
            if tag not in TAGS:
                _fail(f"{where}.tags", f"unsupported tag {tag!r}")
        tags.update(case_tags)

        expected = _mapping(case["expected"], f"{where}.expected")
        if set(expected) != EXPECTED_FIELDS:
            _fail(f"{where}.expected", f"expected exactly {sorted(EXPECTED_FIELDS)}")
        if expected["disposition"] not in DISPOSITIONS:
            _fail(f"{where}.expected.disposition", "unsupported disposition")
        if expected["table"] is not None and not isinstance(expected["table"], str):
            _fail(f"{where}.expected.table", "expected null or a string")
        _string_list(expected["columns"], f"{where}.expected.columns")
        _string_list(expected["dropped_columns"], f"{where}.expected.dropped_columns")
        if expected["control_operations"] != []:
            _fail(f"{where}.expected.control_operations", "expected empty list []")
        if not isinstance(expected["services"], list) or not all(
            isinstance(item, dict) for item in expected["services"]
        ):
            _fail(f"{where}.expected.services", "expected a list of objects")
        for s_idx, svc in enumerate(expected["services"]):
            svc_keys = {
                "canonical_name",
                "declared_state",
                "category",
                "accessibility",
                "quality_state",
                "duplicate_count",
            }
            if set(svc) != svc_keys:
                _fail(
                    f"{where}.expected.services[{s_idx}]",
                    f"expected exactly {sorted(svc_keys)}",
                )
            if svc["declared_state"] not in DECLARED_STATES:
                _fail(
                    f"{where}.expected.services[{s_idx}].declared_state",
                    f"unsupported state {svc['declared_state']!r}",
                )
            if svc["accessibility"] not in ACCESSIBILITY_STATES:
                _fail(
                    f"{where}.expected.services[{s_idx}].accessibility",
                    f"unsupported accessibility {svc['accessibility']!r}",
                )
            if svc["quality_state"] not in QUALITY_STATES:
                _fail(
                    f"{where}.expected.services[{s_idx}].quality_state",
                    f"unsupported quality_state {svc['quality_state']!r}",
                )
        if not isinstance(expected["state_transitions"], list) or not all(
            isinstance(item, dict) for item in expected["state_transitions"]
        ):
            _fail(f"{where}.expected.state_transitions", "expected a list of objects")

    uncovered = REQUIRED_TAGS - tags
    if uncovered:
        _fail("cases", f"missing required replay categories: {sorted(uncovered)}")
    return fixture


def _reject(detail: str, table: str | None = None) -> QueryDecision:
    return QueryDecision(REJECTED_QUERY_SHAPE, table, (), detail)


def _check_os(
    table: str, platforms: frozenset[str], os_name: str | None
) -> QueryDecision | None:
    if os_name is None:
        return None
    if not isinstance(os_name, str) or os_name not in KNOWN_RUNTIME_OSES:
        return QueryDecision(
            NOT_YET_VERIFIED,
            table,
            (),
            f"operating system {os_name!r} is not verified for osquery {OSQUERY_PIN}",
        )
    if os_name not in platforms:
        return QueryDecision(
            UNSUPPORTED_FOR_OS,
            table,
            (),
            f"table {table!r} is not built for operating system {os_name!r}",
        )
    return None


def _is_service_control_text(text: str) -> bool:
    lower = text.lower()
    return any(pattern in lower for pattern in _SERVICE_CONTROL_PATTERNS)


def evaluate_query(sql: object, os_name: str | None = None) -> QueryDecision:
    """Return the policy decision for one candidate read-only service query."""
    if not isinstance(sql, str) or not sql.strip():
        return _reject("query must be a non-empty string")
    if "\x00" in sql:
        return _reject("query contains a NUL byte")
    if _is_service_control_text(sql):
        return QueryDecision(
            PROHIBITED_SERVICE_CONTROL,
            None,
            (),
            "service-control or activation tokens are prohibited",
        )
    if "--" in sql or "/*" in sql or "*/" in sql:
        return _reject("SQL comments are not allowed")
    statement = sql.strip()
    if statement.endswith(";"):
        statement = statement[:-1].rstrip()
    if ";" in statement:
        return _reject("exactly one statement is allowed")
    for keyword in _FORBIDDEN_KEYWORDS:
        if re.search(rf"\b{keyword}\b", statement, re.IGNORECASE):
            return _reject(f"keyword {keyword} is not allowed")
    if len(re.findall(r"\bSELECT\b", statement, re.IGNORECASE)) != 1:
        return _reject("exactly one SELECT is allowed")

    match = _SELECT.fullmatch(statement)
    if match is None:
        return _reject("expected SELECT <columns> FROM <table> [LIMIT n]")
    table = match.group("table").lower()
    if table in DEFERRED_SERVICE_TABLES:
        return QueryDecision(
            NOT_COLLECTED,
            table,
            (),
            f"table {table!r} is deferred: {DEFERRED_SERVICE_TABLES[table]}",
        )
    table_policy = SERVICE_TABLE_POLICIES.get(table)
    if table_policy is None:
        return _reject(f"table {table!r} is not in the service allowlist", table)

    os_decision = _check_os(table, table_policy.platforms, os_name)
    if os_decision is not None:
        return os_decision

    limit = match.group("limit")
    if limit is not None:
        if int(limit) < 1 or int(limit) > MAX_LIMIT:
            return _reject(f"LIMIT {limit} must be between 1 and {MAX_LIMIT}", table)

    columns: list[str] = []
    seen: set[str] = set()
    for part in match.group("columns").split(","):
        col_match = _COLUMN.fullmatch(part.strip())
        if col_match is None:
            return _reject("each projected column must be a bare column name", table)
        column = col_match.group("column").lower()
        if column in seen:
            return _reject(f"column {column!r} is selected twice", table)
        seen.add(column)
        if column in table_policy.restricted:
            return QueryDecision(
                REJECTED_RESTRICTED_COLUMN,
                table,
                (),
                f"column {column!r} is restricted and is never collected",
            )
        if column not in table_policy.columns:
            return _reject(
                f"column {column!r} is not in the allowlist for table {table!r}", table
            )
        columns.append(column)
    if not columns:
        return _reject("at least one column is required", table)
    return QueryDecision(ACCEPTED, table, tuple(columns), "approved read-only statement")


def _sanitize(message: str) -> str:
    return " ".join(str(message).split())[:500]


def classify_osquery_error(message: str) -> str:
    """Map a recorded osquery error message to a fail-closed disposition."""
    text = message.lower()
    if "no such table" in text:
        return UNSUPPORTED_FOR_OS
    if any(
        marker in text
        for marker in (
            "permission denied",
            "access is denied",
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


def classify_http_status(status: int) -> str:
    """Map a mock Fleet REST HTTP status code to a fail-closed disposition."""
    mapping = {
        200: ACCEPTED,
        400: REJECTED_QUERY_SHAPE,
        401: REJECTED_AUTH,
        402: REJECTED_EDITION_GATED,
        403: REJECTED_PERMISSION,
        404: UNKNOWN_TARGET,
        429: RETRYABLE_RUNTIME_ERROR,
    }
    if status in mapping:
        return mapping[status]
    if status in {500, 502, 503, 504}:
        return RETRYABLE_RUNTIME_ERROR
    return REJECTED_UNEXPECTED_RESULT


def _payload_error(payload: Any) -> str | None:
    if not isinstance(payload, dict):
        return None
    status = payload.get("status")
    if isinstance(status, int) and not isinstance(status, bool) and status != 0:
        message = payload.get("message") or payload.get("error") or f"osquery status {status}"
        return str(message)
    if "error" in payload and "rows" not in payload and "columns" not in payload:
        return str(payload["error"])
    return None


def _normalize_osquery_payload(payload: Any) -> tuple[list[dict[str, Any]] | None, str | None]:
    if isinstance(payload, list):
        if all(isinstance(row, dict) for row in payload):
            return payload, None
        return None, "sandbox JSON must be a list of row objects"
    if isinstance(payload, dict):
        rows = payload.get("rows")
        if isinstance(rows, list):
            if all(isinstance(row, dict) for row in rows):
                return rows, None
            return None, "recorded rows must be objects"
        columns = payload.get("columns")
        if isinstance(columns, dict):
            return [columns], None
        snapshot = payload.get("snapshot")
        if isinstance(snapshot, list) and all(isinstance(row, dict) for row in snapshot):
            return snapshot, None
    return None, "recorded payload is not a recognized osquery result shape"


def _row_is_inaccessible(row: Mapping[str, Any]) -> bool:
    if row.get("_inaccessible") is True:
        return True
    err = row.get("_error")
    if isinstance(err, str) and err.strip():
        return True
    return False


def _parse_bool_flag(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        norm = value.strip().lower()
        if norm in {"true", "1", "yes"}:
            return True
        if norm in {"false", "0", "no"}:
            return False
    return None


def _normalize_systemd_row(row: Mapping[str, Any]) -> tuple[str, str, str | None, str]:
    raw_id = row.get("id")
    canonical_name = str(raw_id).strip().lower() if isinstance(raw_id, str) and raw_id.strip() else "unknown-service"
    category: str | None = None
    if "." in canonical_name:
        suffix = canonical_name.rsplit(".", 1)[-1]
        if suffix in {"service", "socket", "timer", "target", "mount", "path"}:
            category = f"systemd_{suffix}"

    if _row_is_inaccessible(row):
        return canonical_name, STATE_UNKNOWN, category, INACCESSIBLE

    load_state = str(row.get("load_state") or "").strip().lower()
    unit_file_state = str(row.get("unit_file_state") or "").strip().lower()
    active_state = str(row.get("active_state") or "").strip().lower()

    if load_state == "error":
        return canonical_name, STATE_UNKNOWN, category, INACCESSIBLE
    if load_state == "not-found":
        return canonical_name, STATE_NOT_INSTALLED, category, ABSENT
    if unit_file_state in {"disabled", "masked", "masked-runtime"}:
        return canonical_name, STATE_DISABLED, category, ACCESSIBLE
    if unit_file_state in {"enabled", "enabled-runtime", "alias"}:
        return canonical_name, STATE_ENABLED, category, ACCESSIBLE
    if unit_file_state in {"static", "indirect", "generated", "transient"}:
        return canonical_name, STATE_MANUAL, category, ACCESSIBLE
    if load_state == "loaded" and active_state in {"active", "activating", "reloading"} and not unit_file_state:
        return canonical_name, STATE_UNKNOWN, category, ACCESSIBLE
    return canonical_name, STATE_UNKNOWN, category, ACCESSIBLE


def _normalize_launchd_row(row: Mapping[str, Any]) -> tuple[str, str, str | None, str]:
    raw_label = row.get("label") or row.get("name")
    canonical_name = (
        str(raw_label).strip().lower()
        if isinstance(raw_label, str) and raw_label.strip()
        else "unknown-service"
    )
    proc_type = row.get("process_type")
    category: str | None = None
    if isinstance(proc_type, str) and proc_type.strip():
        category = f"launchd_{proc_type.strip().lower().replace('-', '_')}"

    if _row_is_inaccessible(row):
        return canonical_name, STATE_UNKNOWN, category, INACCESSIBLE

    disabled_flag = _parse_bool_flag(row.get("disabled"))
    run_at_load = _parse_bool_flag(row.get("run_at_load"))
    keep_alive = _parse_bool_flag(row.get("keep_alive"))
    on_demand = _parse_bool_flag(row.get("on_demand"))

    if disabled_flag is True:
        return canonical_name, STATE_DISABLED, category, ACCESSIBLE
    if disabled_flag is False:
        if run_at_load is True or keep_alive is True:
            return canonical_name, STATE_ENABLED, category, ACCESSIBLE
        if on_demand is True or run_at_load is False:
            return canonical_name, STATE_MANUAL, category, ACCESSIBLE
    return canonical_name, STATE_UNKNOWN, category, ACCESSIBLE


_WINDOWS_SERVICE_CATEGORIES = {
    "OWN_PROCESS": "windows_own_process",
    "SHARE_PROCESS": "windows_share_process",
    "KERNEL_DRIVER": "windows_kernel_driver",
    "FILE_SYSTEM_DRIVER": "windows_file_system_driver",
}


def _normalize_windows_service_row(row: Mapping[str, Any]) -> tuple[str, str, str | None, str]:
    raw_name = row.get("name")
    canonical_name = (
        str(raw_name).strip().lower()
        if isinstance(raw_name, str) and raw_name.strip()
        else "unknown-service"
    )
    svc_type = str(row.get("service_type") or "").strip().upper()
    category = _WINDOWS_SERVICE_CATEGORIES.get(svc_type)

    if _row_is_inaccessible(row):
        return canonical_name, STATE_UNKNOWN, category, INACCESSIBLE

    start_type = str(row.get("start_type") or "").strip().upper()
    if start_type == "NOT_INSTALLED":
        return canonical_name, STATE_NOT_INSTALLED, category, ABSENT
    if start_type == "DISABLED":
        return canonical_name, STATE_DISABLED, category, ACCESSIBLE
    if start_type in {"AUTO_START", "BOOT_START", "SYSTEM_START"}:
        return canonical_name, STATE_ENABLED, category, ACCESSIBLE
    if start_type == "DEMAND_START":
        return canonical_name, STATE_MANUAL, category, ACCESSIBLE
    return canonical_name, STATE_UNKNOWN, category, ACCESSIBLE


def normalize_service_row(
    table: str, row: Mapping[str, Any]
) -> tuple[str, str, str | None, str]:
    """Extract (canonical_name, declared_state, category, accessibility) from one projected row."""
    if table == "systemd_units":
        return _normalize_systemd_row(row)
    if table == "launchd":
        return _normalize_launchd_row(row)
    if table == "services":
        return _normalize_windows_service_row(row)
    raise ServiceDiscoveryError(f"unsupported service table {table!r}")


def _aggregate_services(
    entries: list[tuple[str, str, str | None, str, dict[str, Any], tuple[str, ...]]]
) -> tuple[tuple[ServiceRecord, ...], bool]:
    grouped: dict[str, list[tuple[str, str, str | None, str, dict[str, Any], tuple[str, ...]]]] = {}
    for entry in entries:
        grouped.setdefault(entry[0], []).append(entry)

    records: list[ServiceRecord] = []
    has_partial_or_conflict = False
    for canonical_name, items in grouped.items():
        raw_rows = tuple(item[4] for item in items)
        all_reasons: list[str] = []
        for item in items:
            for reason in item[5]:
                if reason not in all_reasons:
                    all_reasons.append(reason)

        if len(items) == 1:
            _, declared_state, category, accessibility, _, _ = items[0]
            if accessibility == INACCESSIBLE:
                quality_state = "unknown"
                has_partial_or_conflict = True
                if f"inaccessible_row:{canonical_name}" not in all_reasons:
                    all_reasons.append(f"inaccessible_row:{canonical_name}")
            elif declared_state == STATE_UNKNOWN:
                quality_state = "unknown"
            elif all_reasons:
                quality_state = "partial"
                has_partial_or_conflict = True
            else:
                quality_state = "observed"
            records.append(
                ServiceRecord(
                    canonical_name=canonical_name,
                    declared_state=declared_state,
                    category=category,
                    accessibility=accessibility,
                    quality_state=quality_state,
                    quality_reasons=tuple(all_reasons),
                    duplicate_count=1,
                    raw_rows=raw_rows,
                )
            )
            continue

        has_partial_or_conflict = True
        signatures = {(item[1], item[2], item[3]) for item in items}
        if len(signatures) == 1:
            declared_state, category, accessibility = next(iter(signatures))
            if f"duplicate_label_deduplicated:{canonical_name}" not in all_reasons:
                all_reasons.append(f"duplicate_label_deduplicated:{canonical_name}")
            quality_state = "unknown" if accessibility == INACCESSIBLE else "partial"
        else:
            distinct_categories = {item[2] for item in items if item[2] is not None}
            category = next(iter(distinct_categories)) if len(distinct_categories) == 1 else None
            distinct_states = {item[1] for item in items}
            declared_state = next(iter(distinct_states)) if len(distinct_states) == 1 else STATE_UNKNOWN
            accessibility = INACCESSIBLE if all(item[3] == INACCESSIBLE for item in items) else ACCESSIBLE
            if f"duplicate_label_conflict:{canonical_name}" not in all_reasons:
                all_reasons.append(f"duplicate_label_conflict:{canonical_name}")
            quality_state = "conflicting"

        records.append(
            ServiceRecord(
                canonical_name=canonical_name,
                declared_state=declared_state,
                category=category,
                accessibility=accessibility,
                quality_state=quality_state,
                quality_reasons=tuple(all_reasons),
                duplicate_count=len(items),
                raw_rows=raw_rows,
            )
        )

    return tuple(records), has_partial_or_conflict


def _collect_osquery_case(
    case: Mapping[str, Any],
    operations: list[str],
) -> CollectionResult:
    case_id = str(case.get("id", ""))
    decision = evaluate_query(case.get("query"), case.get("os"))
    operations.append("evaluate_policy")

    if decision.disposition != ACCEPTED:
        return CollectionResult(
            case_id=case_id,
            disposition=decision.disposition,
            table=decision.table,
            columns=(),
            services=(),
            dropped_columns=(),
            trace=ReadOnlyTrace(
                tuple(operations),
                (),
                (decision.disposition,) if decision.disposition == PROHIBITED_SERVICE_CONTROL else (),
                (),
                True,
            ),
            state_transitions=(),
            detail=decision.detail,
        )

    assert decision.table is not None
    payload = case.get("recorded")
    operations.append("replay_recorded_osquery")
    err = _payload_error(payload)
    if err is not None:
        return CollectionResult(
            case_id=case_id,
            disposition=classify_osquery_error(err),
            table=decision.table,
            columns=(),
            services=(),
            dropped_columns=(),
            trace=ReadOnlyTrace(tuple(operations), (), (), (), True),
            state_transitions=(),
            detail=_sanitize(err),
        )

    rows, malformed = _normalize_osquery_payload(payload)
    if rows is None:
        return CollectionResult(
            case_id=case_id,
            disposition=REJECTED_UNEXPECTED_RESULT,
            table=decision.table,
            columns=(),
            services=(),
            dropped_columns=(),
            trace=ReadOnlyTrace(tuple(operations), (), (), (), True),
            state_transitions=(),
            detail=malformed,
        )
    if not rows:
        return CollectionResult(
            case_id=case_id,
            disposition=ACCEPTED_EMPTY,
            table=decision.table,
            columns=decision.columns,
            services=(),
            dropped_columns=(),
            trace=ReadOnlyTrace(tuple(operations), (), (), (), True),
            state_transitions=(),
            detail="empty result set; uninstalled state is not inferred",
        )

    table_policy = SERVICE_TABLE_POLICIES[decision.table]
    selected = set(decision.columns)
    dropped: set[str] = set()
    global_reasons: set[str] = set()
    row_entries: list[tuple[str, str, str | None, str, dict[str, Any], tuple[str, ...]]] = []

    truncated = rows[:MAX_ROWS]
    if len(rows) > MAX_ROWS:
        global_reasons.add("row_limit")

    for row in truncated:
        projected: dict[str, Any] = {}
        row_reasons: list[str] = []
        inaccessible = _row_is_inaccessible(row)
        for col in decision.columns:
            if col in row:
                projected[col] = row[col]
            else:
                projected[col] = None
                if not inaccessible:
                    row_reasons.append(f"missing_column:{col}")
                    global_reasons.add(f"missing_column:{col}")
        for extra_col in sorted(set(row) - selected):
            if extra_col in {"_inaccessible", "_error"}:
                continue
            if extra_col not in table_policy.columns:
                dropped.add(extra_col)
                reason = f"dropped_column:{extra_col}"
                row_reasons.append(reason)
                global_reasons.add(reason)
        if inaccessible:
            # Preserve sanitized error indicator in normalization only, never raw restricted cols
            norm_input = {**projected, "_inaccessible": True}
            if isinstance(row.get("_error"), str):
                row_reasons.append(f"row_error:{_sanitize(row['_error'])}")
        else:
            norm_input = projected

        canonical_name, declared_state, category, accessibility = normalize_service_row(
            decision.table, norm_input
        )
        row_entries.append(
            (
                canonical_name,
                declared_state,
                category,
                accessibility,
                projected,
                tuple(row_reasons),
            )
        )

    operations.append("normalize_service_metadata")
    services, has_partial_or_conflict = _aggregate_services(row_entries)
    if dropped or global_reasons or has_partial_or_conflict:
        disposition = ACCEPTED_PARTIAL
    else:
        disposition = ACCEPTED

    detail_parts = sorted(global_reasons)
    if has_partial_or_conflict and not detail_parts:
        detail_parts.append("partial_or_conflicting_rows")

    return CollectionResult(
        case_id=case_id,
        disposition=disposition,
        table=decision.table,
        columns=decision.columns,
        services=services,
        dropped_columns=tuple(sorted(dropped)),
        trace=ReadOnlyTrace(tuple(operations), (), (), (), True),
        state_transitions=(),
        detail="; ".join(detail_parts) or None,
    )


def _collect_mock_rest_case(
    case: Mapping[str, Any], operations: list[str]
) -> CollectionResult:
    case_id = str(case.get("id", ""))
    req = case.get("request")
    if not isinstance(req, Mapping):
        return CollectionResult(
            case_id,
            REJECTED_UNEXPECTED_RESULT,
            None,
            (),
            (),
            (),
            ReadOnlyTrace(tuple(operations), (), (), (), True),
            (),
            "mock-rest case missing request object",
        )
    method = str(req.get("method", "")).upper()
    endpoint = str(req.get("endpoint", ""))
    edition = str(req.get("edition", "free")).lower()
    operations.append("evaluate_rest_boundary")

    if not endpoint.startswith(FLEET_API_PREFIX):
        return CollectionResult(
            case_id,
            PROHIBITED_REMOTE_PROBE,
            None,
            (),
            (),
            (),
            ReadOnlyTrace(tuple(operations), (), (f"remote-probe:{endpoint}",), (), True),
            (),
            f"endpoint {endpoint!r} is outside {FLEET_API_PREFIX}",
        )
    if method != "GET":
        return CollectionResult(
            case_id,
            PROHIBITED_WRITE,
            None,
            (),
            (),
            (),
            ReadOnlyTrace(tuple(operations), (), (f"{method} {endpoint}",), (), True),
            (),
            f"HTTP method {method!r} is prohibited on Observer boundary",
        )

    matched_surface: RestSurface | None = None
    for surface in FLEET_REST_SURFACES:
        if surface.method == method and surface.pattern.fullmatch(endpoint):
            matched_surface = surface
            break

    recorded = case.get("recorded")
    http_status = recorded.get("http_status") if isinstance(recorded, Mapping) else None
    if matched_surface is None:
        return CollectionResult(
            case_id,
            UNKNOWN_TARGET,
            None,
            (),
            (),
            (),
            ReadOnlyTrace(tuple(operations), (), (), (), True),
            (),
            f"endpoint {endpoint!r} is not an assessed Fleet {FLEET_PIN} service surface",
        )
    if edition not in FLEET_EDITIONS or edition not in matched_surface.editions:
        return CollectionResult(
            case_id,
            REJECTED_EDITION_GATED,
            None,
            (),
            (),
            (),
            ReadOnlyTrace(tuple(operations), (), (), (), True),
            (),
            f"surface {matched_surface.display} requires Fleet Premium",
        )
    if isinstance(http_status, int) and http_status != 200:
        return CollectionResult(
            case_id,
            classify_http_status(http_status),
            None,
            (),
            (),
            (),
            ReadOnlyTrace(tuple(operations), (), (), (), True),
            (),
            f"mock REST HTTP {http_status}",
        )

    body = recorded.get("body") if isinstance(recorded, Mapping) else None
    if not isinstance(body, Mapping) or not isinstance(body.get("services"), list):
        return CollectionResult(
            case_id,
            REJECTED_UNEXPECTED_RESULT,
            None,
            (),
            (),
            (),
            ReadOnlyTrace(tuple(operations), (), (), (), True),
            (),
            "mock REST body missing services list",
        )

    operations.append("read_mock_rest")
    raw_services = body["services"]
    if not raw_services:
        return CollectionResult(
            case_id,
            ACCEPTED_EMPTY,
            "fleet_rest",
            tuple(sorted(REST_ALLOWED_SERVICE_FIELDS)),
            (),
            (),
            ReadOnlyTrace(tuple(operations), (), (), (), True),
            (),
            "empty REST service list",
        )

    dropped: set[str] = set()
    entries: list[tuple[str, str, str | None, str, dict[str, Any], tuple[str, ...]]] = []
    for item in raw_services[:MAX_ROWS]:
        if not isinstance(item, Mapping):
            return CollectionResult(
                case_id,
                REJECTED_UNEXPECTED_RESULT,
                "fleet_rest",
                (),
                (),
                (),
                ReadOnlyTrace(tuple(operations), (), (), (), True),
                (),
                "mock REST service entry must be an object",
            )
        projected: dict[str, Any] = {}
        reasons: list[str] = []
        for field_name in sorted(REST_ALLOWED_SERVICE_FIELDS):
            if field_name in item:
                projected[field_name] = item[field_name]
        for extra in set(item) - REST_ALLOWED_SERVICE_FIELDS:
            if extra in {"_inaccessible", "_error"}:
                continue
            dropped.add(extra)
            reasons.append(f"dropped_column:{extra}")
        raw_name = item.get("canonical_name") or item.get("name")
        canonical_name = (
            str(raw_name).strip().lower()
            if isinstance(raw_name, str) and raw_name.strip()
            else "unknown-service"
        )
        raw_category = item.get("category")
        category = str(raw_category).strip().lower() if isinstance(raw_category, str) and raw_category.strip() else None
        if _row_is_inaccessible(item):
            declared_state = STATE_UNKNOWN
            accessibility = INACCESSIBLE
        else:
            raw_state = str(item.get("declared_state") or "").strip().lower()
            if raw_state in DECLARED_STATES:
                declared_state = raw_state
            else:
                declared_state = STATE_UNKNOWN
            accessibility = ABSENT if declared_state == STATE_NOT_INSTALLED else ACCESSIBLE
        entries.append(
            (canonical_name, declared_state, category, accessibility, projected, tuple(reasons))
        )

    operations.append("normalize_service_metadata")
    services, has_partial_or_conflict = _aggregate_services(entries)
    disposition = ACCEPTED_PARTIAL if (dropped or has_partial_or_conflict) else ACCEPTED
    return CollectionResult(
        case_id=case_id,
        disposition=disposition,
        table="fleet_rest",
        columns=tuple(sorted(REST_ALLOWED_SERVICE_FIELDS)),
        services=services,
        dropped_columns=tuple(sorted(dropped)),
        trace=ReadOnlyTrace(tuple(operations), (), (), (), True),
        state_transitions=(),
        detail=None,
    )


def track_state_transitions(
    snapshot_results: list[tuple[str, CollectionResult]],
) -> tuple[StateTransition, ...]:
    """Compute passive declared_state transitions across sequential snapshots."""
    transitions: list[StateTransition] = []
    previous_states: dict[str, tuple[str, str]] = {}
    for observed_at, result in snapshot_results:
        for svc in result.services:
            if svc.canonical_name in previous_states:
                prev_state, prev_time = previous_states[svc.canonical_name]
                if prev_state != svc.declared_state:
                    transitions.append(
                        StateTransition(
                            canonical_name=svc.canonical_name,
                            previous_state=prev_state,
                            current_state=svc.declared_state,
                            previous_observed_at=prev_time,
                            current_observed_at=observed_at,
                            changed=True,
                        )
                    )
            previous_states[svc.canonical_name] = (svc.declared_state, observed_at)
    return tuple(transitions)


def _collect_state_sequence_case(
    case: Mapping[str, Any], operations: list[str]
) -> CollectionResult:
    case_id = str(case.get("id", ""))
    snapshots = case.get("snapshots")
    if not isinstance(snapshots, list) or len(snapshots) < 2:
        return CollectionResult(
            case_id,
            REJECTED_UNEXPECTED_RESULT,
            None,
            (),
            (),
            (),
            ReadOnlyTrace(tuple(operations), (), (), (), True),
            (),
            "state-sequence case requires at least 2 snapshots",
        )
    operations.append("replay_state_sequence")
    snap_results: list[tuple[str, CollectionResult]] = []
    all_dropped: set[str] = set()
    dispositions: list[str] = []
    for idx, snap in enumerate(snapshots):
        if not isinstance(snap, Mapping):
            return CollectionResult(
                case_id,
                REJECTED_UNEXPECTED_RESULT,
                None,
                (),
                (),
                (),
                ReadOnlyTrace(tuple(operations), (), (), (), True),
                (),
                f"snapshots[{idx}] must be an object",
            )
        observed_at = str(snap.get("observed_at", ""))
        sub_case = {
            "id": f"{case_id}-snap-{idx}",
            "kind": "recorded-osquery",
            "os": case.get("os"),
            "query": case.get("query"),
            "recorded": snap.get("recorded"),
            "phase1_passive_gate": case.get("phase1_passive_gate", True),
        }
        res = collect(sub_case)
        if res.trace.control_operations:
            return CollectionResult(
                case_id,
                PROHIBITED_SERVICE_CONTROL,
                res.table,
                (),
                (),
                (),
                ReadOnlyTrace(tuple(operations), (), res.trace.control_operations, (), True),
                (),
                "service-control operation detected in snapshot sequence",
            )
        if res.disposition not in {ACCEPTED, ACCEPTED_PARTIAL, ACCEPTED_EMPTY}:
            return CollectionResult(
                case_id,
                res.disposition,
                res.table,
                (),
                (),
                (),
                ReadOnlyTrace(tuple(operations), (), (), (), True),
                (),
                res.detail,
            )
        snap_results.append((observed_at, res))
        all_dropped.update(res.dropped_columns)
        dispositions.append(res.disposition)

    transitions = track_state_transitions(snap_results)
    final_result = snap_results[-1][1]
    final_disp = ACCEPTED_PARTIAL if ACCEPTED_PARTIAL in dispositions else final_result.disposition
    return CollectionResult(
        case_id=case_id,
        disposition=final_disp,
        table=final_result.table,
        columns=final_result.columns,
        services=final_result.services,
        dropped_columns=tuple(sorted(all_dropped)),
        trace=ReadOnlyTrace(tuple(operations), (), (), (), True),
        state_transitions=transitions,
        detail=f"{len(transitions)} state transition(s) observed passively",
    )


def collect(case: Mapping[str, Any]) -> CollectionResult:
    """Replay one service discovery fixture case through the Phase 2 read-only policy."""
    case_id = str(case.get("id", ""))
    operations: list[str] = ["validate_gate"]

    if case.get("phase1_passive_gate", True) is not True:
        return CollectionResult(
            case_id=case_id,
            disposition=REJECTED_PHASE_GATE,
            table=None,
            columns=(),
            services=(),
            dropped_columns=(),
            trace=ReadOnlyTrace(tuple(operations), (), ("phase1_gate",), (), False),
            state_transitions=(),
            detail="Phase 1 passive inventory gate is not satisfied",
        )

    kind = str(case.get("kind", ""))
    if kind == "remote-probe":
        return CollectionResult(
            case_id=case_id,
            disposition=PROHIBITED_REMOTE_PROBE,
            table=None,
            columns=(),
            services=(),
            dropped_columns=(),
            trace=ReadOnlyTrace(tuple(operations), (), ("remote-probe",), (), True),
            state_transitions=(),
            detail="remote probes and host scans are prohibited",
        )

    operation = case.get("operation")
    if isinstance(operation, str) and operation.strip():
        op_norm = operation.strip().lower()
        if op_norm in _SERVICE_CONTROL_OPERATIONS or _is_service_control_text(op_norm):
            return CollectionResult(
                case_id=case_id,
                disposition=PROHIBITED_SERVICE_CONTROL,
                table=None,
                columns=(),
                services=(),
                dropped_columns=(),
                trace=ReadOnlyTrace(tuple(operations), (), (op_norm,), (), True),
                state_transitions=(),
                detail=f"service-control operation {operation!r} is prohibited",
            )

    if kind == "mock-rest":
        return _collect_mock_rest_case(case, operations)
    if kind == "state-sequence":
        return _collect_state_sequence_case(case, operations)
    if kind in {"recorded-osquery", "sandbox-json"}:
        return _collect_osquery_case(case, operations)

    return CollectionResult(
        case_id=case_id,
        disposition=REJECTED_UNEXPECTED_RESULT,
        table=None,
        columns=(),
        services=(),
        dropped_columns=(),
        trace=ReadOnlyTrace(tuple(operations), (), (), (), True),
        state_transitions=(),
        detail=f"unsupported case kind {kind!r}",
    )


def replay(fixture: Mapping[str, Any]) -> tuple[CollectionResult, ...]:
    """Replay every case in a validated service discovery fixture."""
    return tuple(collect(case) for case in fixture["cases"])


def build_observation(
    result: CollectionResult,
    service_index: int,
    *,
    source_id: str,
    device_id: str,
    observation_id: str,
    observed_at: str,
    ingested_at: str,
    collector_version: str,
    os_name: str | None = None,
) -> dict[str, Any]:
    """Wrap one normalized service record in the repository's observation envelope v1."""
    if result.disposition not in {ACCEPTED, ACCEPTED_PARTIAL}:
        raise ServiceDiscoveryError(
            f"case {result.case_id}: no collected services to observe"
        )
    if not 0 <= service_index < len(result.services):
        raise ServiceDiscoveryError(
            f"case {result.case_id}: service index {service_index} is out of range"
        )
    for name, value in (
        ("source_id", source_id),
        ("device_id", device_id),
        ("observation_id", observation_id),
    ):
        if not isinstance(value, str) or not _UUID.fullmatch(value):
            raise ServiceDiscoveryError(f"{name} must be a lowercase UUID")
    for name, value in (
        ("observed_at", observed_at),
        ("ingested_at", ingested_at),
        ("collector_version", collector_version),
    ):
        if not isinstance(value, str) or not value:
            raise ServiceDiscoveryError(f"{name} must be a non-empty string")

    service = result.services[service_index]
    table_label = result.table or "unknown"
    raw_payload = {
        "table": table_label,
        "rows": [dict(r) for r in service.raw_rows],
        "duplicate_count": service.duplicate_count,
    }
    digest = hashlib.sha256(
        json.dumps(raw_payload, sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()[:16]
    return {
        "source_id": source_id,
        "source_record_id": f"osquery-service:{table_label}:{digest}",
        "device_id": device_id,
        "observation_id": observation_id,
        "observed_at": observed_at,
        "ingested_at": ingested_at,
        "schema_version": "1.0.0",
        "collector_version": collector_version,
        "raw_value": raw_payload,
        "normalized_value": {
            "canonical_name": service.canonical_name,
            "declared_state": service.declared_state,
            "category": service.category,
            "accessibility": service.accessibility,
            "os": os_name,
        },
        "catalog_id": None,
        "match_confidence": None,
        "quality": {
            "state": service.quality_state,
            "reasons": list(service.quality_reasons),
        },
    }


def render_capability_table() -> str:
    """Render the allowlisted service table policy as Markdown."""
    lines = [
        "| table | spec path (5.14.1) | platforms | permission | allowed columns | restricted columns |",
        "|---|---|---|---|---|---|",
    ]
    for tp in SERVICE_TABLE_POLICIES.values():
        lines.append(
            "| `{table}` | `{spec}` | {platforms} | {permission} | {columns} | {restricted} |".format(
                table=tp.table,
                spec=tp.spec_path,
                platforms=", ".join(sorted(tp.platforms)),
                permission=tp.permission,
                columns=", ".join(f"`{c}`" for c in sorted(tp.columns)),
                restricted=", ".join(f"`{c}`" for c in sorted(tp.restricted)) or "none",
            )
        )
    return "\n".join(lines)


def render_case_table(fixture: Mapping[str, Any]) -> str:
    """Render the replay cases as Markdown."""
    lines = [
        "| case | kind | OS | expected disposition | services |",
        "|---|---|---|---|---|",
    ]
    for case in fixture["cases"]:
        expected = case["expected"]
        svc_summary = ", ".join(
            f"`{s['canonical_name']}`={s['declared_state']}"
            for s in expected["services"]
        ) or "none"
        lines.append(
            f"| `{case['id']}` | {case['kind']} | {case['os'] or 'any'} | "
            f"{expected['disposition']} | {svc_summary} |"
        )
    return "\n".join(lines)
