"""Separately opted-in, minimized Phase 2 process discovery contract (UAD-E09-WP08-T01).

Stdlib only (Python 3.12+). This module never executes osquery, never opens a
network socket, never scans a live host, and never collects credentials,
command lines, environment variables, owner names, or filesystem paths.

It enforces three fail-closed gates before emitting minimized process counts
and known product identifiers into ``user_data``:
  1. Phase 1 passive inventory gate must have passed.
  2. Tenant and ``process_discovery`` collection category must have an active,
     separate opt-in consent grant (passive inventory and compute grants do not
     authorize process discovery, and cross-tenant grants never match).
  3. Version, edition, OS, permission, transport (GET-only Fleet Observer REST),
     and SQL allowlist gates must pass; unknown process identities remain
     ``unknown`` (``known_product_id = None``) and are never guessed.

Pinned upstream:
  - osquery ``5.14.1`` (``specs/processes.table``)
  - Fleet ``fleet-v4.62.0`` (Observer read-only ``GET /api/v1/fleet/*``)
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
OSQUERY_PIN = "5.14.1"
OSQUERY_SCHEMA_URL = "https://osquery.io/schema/"
FLEET_PIN = "fleet-v4.62.0"

UPSTREAM_LICENSE_EXPRESSION = "Apache-2.0 OR GPL-2.0-only"
SELECTED_LICENSE_ROUTE = None

COLLECTION_CATEGORY = "process_discovery"
COLLECTION_TARGET = "user_data"
MAX_ROWS = 1000
MAX_LIMIT = 1000

ALLOWED_OSQUERY_TABLES = frozenset({"processes"})
ALLOWED_RAW_COLUMNS = frozenset({"name", "process_name", "count", "process_count"})
ALLOWED_SQL_COLUMNS = frozenset({"name"})
ALLOWED_OUTPUT_COLUMNS = (
    "process_name",
    "known_product_id",
    "identity_status",
    "process_count",
)

FORBIDDEN_COLUMNS = frozenset(
    {
        "cmdline",
        "command_line",
        "args",
        "argv",
        "arguments",
        "environment",
        "env",
        "env_vars",
        "owner",
        "owner_name",
        "username",
        "user",
        "uid",
        "gid",
        "euid",
        "egid",
        "suid",
        "sgid",
        "path",
        "cwd",
        "root",
        "exe",
        "executable",
        "binary_path",
        "password",
        "passwd",
        "pwd",
        "secret",
        "token",
        "api_key",
        "apikey",
        "access_token",
        "auth_token",
        "refresh_token",
        "bearer",
        "credential",
        "credentials",
        "private_key",
        "pid",
        "parent",
        "pgroup",
    }
)

FORBIDDEN_CATEGORIES_DESCRIPTION = (
    "credentials",
    "command_lines",
    "environment",
    "owner_names",
    "paths",
)

KNOWN_PROCESS_PRODUCTS: dict[str, str] = {
    "boinc": "boinc-client",
    "boinccmd": "boinc-client",
    "fahclient": "folding-at-home-client",
    "osqueryd": "osquery",
    "osqueryi": "osquery",
    "fleetd": "fleet-orbit",
    "orbit": "fleet-orbit",
    "postgres": "postgresql",
    "mysqld": "mysql",
    "nginx": "nginx",
    "dockerd": "docker-engine",
}

KNOWN_RUNTIME_OSES = frozenset({"linux", "macos", "windows"})
UNSUPPORTED_MOBILE_OSES = frozenset({"ios", "ipados", "android"})
FLEET_EDITIONS = frozenset({"free", "premium"})
PERMISSION_SCOPES = frozenset({"unprivileged", "all_users", "privileged"})
SOURCE_KINDS = frozenset({"recorded-osquery", "mock-fleet-rest"})

ACCEPTED = "accepted"
ACCEPTED_EMPTY = "accepted_empty"
ACCEPTED_PARTIAL = "accepted_partial"
PHASE1_GATE_REQUIRED = "phase1_gate_required"
REJECTED_UNAPPROVED_TENANT = "rejected_unapproved_tenant"
REJECTED_UNAPPROVED_CATEGORY = "rejected_unapproved_category"
REJECTED_OPT_IN_REQUIRED = "rejected_opt_in_required"
PROHIBITED_WRITE = "prohibited_write"
REJECTED_EDITION_GATED = "rejected_edition_gated"
UNSUPPORTED_FOR_OS = "unsupported_for_os"
NOT_YET_VERIFIED = "not-yet-verified"
OS_PERMISSION_LIMITED = "os_permission_limited"
REJECTED_QUERY_SHAPE = "rejected_query_shape"
REJECTED_RESTRICTED_COLUMN = "rejected_restricted_column"
REJECTED_UNEXPECTED_RESULT = "rejected_unexpected_result"
RETRYABLE_RUNTIME_ERROR = "retryable_runtime_error"

DISPOSITIONS = frozenset(
    {
        ACCEPTED,
        ACCEPTED_EMPTY,
        ACCEPTED_PARTIAL,
        PHASE1_GATE_REQUIRED,
        REJECTED_UNAPPROVED_TENANT,
        REJECTED_UNAPPROVED_CATEGORY,
        REJECTED_OPT_IN_REQUIRED,
        PROHIBITED_WRITE,
        REJECTED_EDITION_GATED,
        UNSUPPORTED_FOR_OS,
        NOT_YET_VERIFIED,
        OS_PERMISSION_LIMITED,
        REJECTED_QUERY_SHAPE,
        REJECTED_RESTRICTED_COLUMN,
        REJECTED_UNEXPECTED_RESULT,
        RETRYABLE_RUNTIME_ERROR,
    }
)

TAGS = frozenset(
    {
        "allowed",
        "secret-arguments",
        "unknown-identity",
        "unapproved-tenant",
        "unapproved-category",
        "phase1-gate",
        "opt-in-gate",
        "disallowed-query",
        "prohibited-write",
        "edition-gate",
        "os-gate",
        "permission-denied",
        "empty",
        "malformed",
    }
)
REQUIRED_TAGS = frozenset(
    {
        "allowed",
        "secret-arguments",
        "unknown-identity",
        "unapproved-tenant",
        "unapproved-category",
        "phase1-gate",
        "opt-in-gate",
        "disallowed-query",
        "prohibited-write",
        "edition-gate",
        "os-gate",
        "permission-denied",
        "empty",
        "malformed",
    }
)

TOP_LEVEL_FIELDS = frozenset(
    {
        "schema_version",
        "synthetic",
        "description",
        "pins",
        "license",
        "capabilities",
        "approved_tenants",
        "opt_in_grants",
        "known_products",
        "cases",
    }
)
GRANT_FIELDS = frozenset(
    {
        "grant_id",
        "tenant_id",
        "purpose",
        "category",
        "status",
        "effective_at",
        "withdrawn_at",
        "expires_at",
        "device_id",
    }
)
CASE_REQUIRED_FIELDS = frozenset(
    {"id", "kind", "request", "recorded", "expected", "tags"}
)
CASE_OPTIONAL_FIELDS = frozenset({"notes"})
REQUEST_REQUIRED_FIELDS = frozenset(
    {
        "tenant_id",
        "device_id",
        "collection_category",
        "phase1_passed",
        "evaluated_at",
        "os",
        "permission_scope",
        "query",
    }
)
REQUEST_OPTIONAL_FIELDS = frozenset(
    {"osquery_version", "fleet_version", "fleet_edition"}
)
EXPECTED_FIELDS = frozenset(
    {"disposition", "observation_count", "columns", "dropped_columns", "rows"}
)

_CASE_ID_RE = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$")
_UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
_PROCESS_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$")
_SELECT_RE = re.compile(
    r"^SELECT\s+(?P<columns>.+?)\s+FROM\s+(?P<table>[a-z_][a-z0-9_]*)"
    r"(?:\s+LIMIT\s+(?P<limit>[0-9]+))?$",
    re.IGNORECASE | re.DOTALL,
)
_COLUMN_RE = re.compile(
    r"^(?:[a-z_][a-z0-9_]*\.)?(?P<column>[a-z_][a-z0-9_]*)$",
    re.IGNORECASE,
)
_REST_RE = re.compile(r"^(?P<method>[A-Z]+)\s+(?P<path>/\S+)$")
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


class ProcessDiscoveryError(ValueError):
    """Raised when the process-discovery fixture or envelope violates its contract."""


@dataclass(frozen=True)
class GateDecision:
    disposition: str
    detail: str
    columns: tuple[str, ...] = ()


@dataclass(frozen=True)
class ProcessCollectionResult:
    case_id: str
    disposition: str
    columns: tuple[str, ...]
    rows: tuple[dict[str, Any], ...]
    dropped_columns: tuple[str, ...]
    observation_count: int
    detail: str | None


def capabilities() -> dict[str, Any]:
    """Return the explicit, JSON-serializable capability contract."""
    return {
        "phase": "phase_2_opt_in",
        "requires_phase1_gate": True,
        "requires_separate_opt_in": True,
        "collection_category": COLLECTION_CATEGORY,
        "collection_target": COLLECTION_TARGET,
        "read_only": True,
        "max_rows": MAX_ROWS,
        "max_limit": MAX_LIMIT,
        "allowed_osquery_tables": sorted(ALLOWED_OSQUERY_TABLES),
        "allowed_sql_columns": sorted(ALLOWED_SQL_COLUMNS),
        "allowed_output_columns": list(ALLOWED_OUTPUT_COLUMNS),
        "forbidden_categories": list(FORBIDDEN_CATEGORIES_DESCRIPTION),
        "forbidden_columns": sorted(FORBIDDEN_COLUMNS),
        "verified_oses": sorted(KNOWN_RUNTIME_OSES),
        "unsupported_oses": sorted(UNSUPPORTED_MOBILE_OSES),
        "permission_requirement": "unprivileged_only",
        "fleet_rest_methods": ["GET"],
        "fleet_rest_prefix": "/api/v1/fleet/",
    }


def load_fixture(path: str | Path) -> dict[str, Any]:
    """Read and validate the process-discovery replay fixture from disk."""
    source = Path(path)
    try:
        text = source.read_text(encoding="utf-8")
    except OSError as exc:
        raise ProcessDiscoveryError(f"{source}: cannot read fixture: {exc}") from exc
    try:
        document = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ProcessDiscoveryError(f"{source}: invalid JSON: {exc}") from exc
    return validate_fixture(document)


def fixture_digest(path: str | Path) -> str:
    """Return the SHA-256 hex digest of the fixture bytes."""
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _fail(where: str, message: str) -> None:
    raise ProcessDiscoveryError(f"{where}: {message}")


def _mapping(value: Any, where: str) -> Mapping[str, Any]:
    if not isinstance(value, dict):
        _fail(where, "expected an object")
    return value


def _string_list(value: Any, where: str, *, allow_empty: bool = True) -> tuple[str, ...]:
    if not isinstance(value, list):
        _fail(where, "expected a list of strings")
    if not allow_empty and not value:
        _fail(where, "expected a non-empty list of strings")
    result: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item:
            _fail(where, "expected non-empty strings")
        result.append(item)
    if len(set(result)) != len(result):
        _fail(where, "duplicate values")
    return tuple(result)


def _parse_utc(value: Any, where: str) -> datetime:
    if not isinstance(value, str) or not value.endswith("Z"):
        _fail(where, "expected an ISO-8601 UTC timestamp ending with 'Z'")
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        _fail(where, f"invalid ISO-8601 timestamp: {exc}")
    raise AssertionError("unreachable")


def _validate_grants(raw_grants: Any) -> None:
    if not isinstance(raw_grants, list) or not raw_grants:
        _fail("opt_in_grants", "expected a non-empty list")
    grant_ids: set[str] = set()
    for index, raw in enumerate(raw_grants):
        where = f"opt_in_grants[{index}]"
        grant = _mapping(raw, where)
        if set(grant) != GRANT_FIELDS:
            _fail(where, f"expected exactly {sorted(GRANT_FIELDS)}")
        grant_id = grant["grant_id"]
        if not isinstance(grant_id, str) or not grant_id:
            _fail(f"{where}.grant_id", "expected a non-empty string")
        if grant_id in grant_ids:
            _fail(where, f"duplicate grant_id {grant_id!r}")
        grant_ids.add(grant_id)
        for field in ("tenant_id", "purpose", "category", "status"):
            if not isinstance(grant[field], str) or not grant[field]:
                _fail(f"{where}.{field}", "expected a non-empty string")
        _parse_utc(grant["effective_at"], f"{where}.effective_at")
        if grant["withdrawn_at"] is not None:
            _parse_utc(grant["withdrawn_at"], f"{where}.withdrawn_at")
        if grant["expires_at"] is not None:
            _parse_utc(grant["expires_at"], f"{where}.expires_at")
        if grant["device_id"] is not None and (
            not isinstance(grant["device_id"], str)
            or not _UUID_RE.fullmatch(grant["device_id"])
        ):
            _fail(f"{where}.device_id", "expected null or lowercase UUID")


def validate_fixture(document: Any) -> dict[str, Any]:
    """Validate a parsed process-discovery fixture and return it unchanged."""
    fixture = _mapping(document, "fixture")
    missing = TOP_LEVEL_FIELDS - set(fixture)
    if missing:
        _fail("fixture", f"missing required fields: {sorted(missing)}")
    extra = set(fixture) - TOP_LEVEL_FIELDS
    if extra:
        _fail("fixture", f"unknown fields: {sorted(extra)}")
    if fixture["schema_version"] != SCHEMA_VERSION:
        _fail("schema_version", f"expected {SCHEMA_VERSION!r}")
    if fixture["synthetic"] is not True:
        _fail("synthetic", "fixture must declare synthetic: true")
    if not isinstance(fixture["description"], str) or not fixture["description"].strip():
        _fail("description", "expected a non-empty string")

    pins = _mapping(fixture["pins"], "pins")
    if pins != {"osquery": OSQUERY_PIN, "fleet": FLEET_PIN}:
        _fail("pins", f"expected {{'osquery': {OSQUERY_PIN!r}, 'fleet': {FLEET_PIN!r}}}")

    license_entry = _mapping(fixture["license"], "license")
    if license_entry != {
        "expression": UPSTREAM_LICENSE_EXPRESSION,
        "selected_route": SELECTED_LICENSE_ROUTE,
        "vendored_upstream_source": False,
    }:
        _fail("license", "must record unvendored Apache-2.0 OR GPL-2.0-only separation")

    if fixture["capabilities"] != capabilities():
        _fail("capabilities", "must match e09_wp08_process_discovery.capabilities()")
    if fixture["known_products"] != KNOWN_PROCESS_PRODUCTS:
        _fail("known_products", "must match KNOWN_PROCESS_PRODUCTS")

    _string_list(fixture["approved_tenants"], "approved_tenants", allow_empty=False)
    _validate_grants(fixture["opt_in_grants"])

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
        if not isinstance(case_id, str) or not _CASE_ID_RE.fullmatch(case_id):
            _fail(f"{where}.id", "expected kebab-case, starting with a letter")
        if case_id in ids:
            _fail(where, f"duplicate case id {case_id!r}")
        ids.add(case_id)
        if case["kind"] not in SOURCE_KINDS:
            _fail(f"{where}.kind", f"expected one of {sorted(SOURCE_KINDS)}")

        req = _mapping(case["request"], f"{where}.request")
        req_keys = set(req)
        missing_req = REQUEST_REQUIRED_FIELDS - req_keys
        if missing_req:
            _fail(f"{where}.request", f"missing fields: {sorted(missing_req)}")
        extra_req = req_keys - REQUEST_REQUIRED_FIELDS - REQUEST_OPTIONAL_FIELDS
        if extra_req:
            _fail(f"{where}.request", f"unknown fields: {sorted(extra_req)}")
        if not isinstance(req["tenant_id"], str) or not req["tenant_id"]:
            _fail(f"{where}.request.tenant_id", "expected a non-empty string")
        if not isinstance(req["device_id"], str) or not _UUID_RE.fullmatch(req["device_id"]):
            _fail(f"{where}.request.device_id", "expected a lowercase UUID")
        if not isinstance(req["collection_category"], str) or not req["collection_category"]:
            _fail(f"{where}.request.collection_category", "expected a non-empty string")
        if not isinstance(req["phase1_passed"], bool):
            _fail(f"{where}.request.phase1_passed", "expected a boolean")
        _parse_utc(req["evaluated_at"], f"{where}.request.evaluated_at")
        if req["os"] is not None and (not isinstance(req["os"], str) or not req["os"]):
            _fail(f"{where}.request.os", "expected null or a non-empty string")
        if req["permission_scope"] not in PERMISSION_SCOPES:
            _fail(
                f"{where}.request.permission_scope",
                f"expected one of {sorted(PERMISSION_SCOPES)}",
            )
        if not isinstance(req["query"], str) or not req["query"].strip():
            _fail(f"{where}.request.query", "expected a non-empty string")
        if "fleet_edition" in req and req["fleet_edition"] is not None:
            if req["fleet_edition"] not in FLEET_EDITIONS:
                _fail(
                    f"{where}.request.fleet_edition",
                    f"expected null or one of {sorted(FLEET_EDITIONS)}",
                )

        case_tags = _string_list(case["tags"], f"{where}.tags", allow_empty=False)
        for tag in case_tags:
            if tag not in TAGS:
                _fail(f"{where}.tags", f"unsupported tag {tag!r}")
        tags.update(case_tags)

        expected = _mapping(case["expected"], f"{where}.expected")
        if set(expected) != EXPECTED_FIELDS:
            _fail(f"{where}.expected", f"expected exactly {sorted(EXPECTED_FIELDS)}")
        if expected["disposition"] not in DISPOSITIONS:
            _fail(f"{where}.expected.disposition", "unsupported disposition")
        obs_count = expected["observation_count"]
        if not isinstance(obs_count, int) or isinstance(obs_count, bool) or obs_count < 0:
            _fail(f"{where}.expected.observation_count", "expected a non-negative integer")
        _string_list(expected["columns"], f"{where}.expected.columns")
        _string_list(expected["dropped_columns"], f"{where}.expected.dropped_columns")
        if not isinstance(expected["rows"], list) or not all(
            isinstance(row, dict) for row in expected["rows"]
        ):
            _fail(f"{where}.expected.rows", "expected a list of objects")
        if obs_count != len(expected["rows"]):
            _fail(
                f"{where}.expected.observation_count",
                "must equal len(expected.rows)",
            )

    uncovered = REQUIRED_TAGS - tags
    if uncovered:
        _fail("cases", f"missing required replay categories: {sorted(uncovered)}")
    return fixture


def evaluate_opt_in(
    request: Mapping[str, Any],
    approved_tenants: set[str] | frozenset[str] | list[str] | tuple[str, ...],
    opt_in_grants: list[Mapping[str, Any]] | tuple[Mapping[str, Any], ...],
) -> GateDecision | None:
    """Enforce Phase 1, tenant isolation, category, and separate opt-in gates."""
    if request.get("phase1_passed") is not True:
        return GateDecision(
            PHASE1_GATE_REQUIRED,
            "Phase 2 process discovery requires Phase 1 passive inventory gate to pass",
        )

    tenant_id = request.get("tenant_id")
    if not isinstance(tenant_id, str) or tenant_id not in set(approved_tenants):
        return GateDecision(
            REJECTED_UNAPPROVED_TENANT,
            f"tenant {tenant_id!r} is not approved for process discovery",
        )

    category = request.get("collection_category")
    if category != COLLECTION_CATEGORY:
        return GateDecision(
            REJECTED_UNAPPROVED_CATEGORY,
            f"collection category {category!r} is not approved for process discovery",
        )

    device_id = request.get("device_id")
    evaluated_at = _parse_utc(request.get("evaluated_at"), "request.evaluated_at")

    # Tenant scoping: only grants belonging to the requesting tenant are ever considered.
    tenant_grants = [
        grant for grant in opt_in_grants if grant.get("tenant_id") == tenant_id
    ]
    matching = [
        grant
        for grant in tenant_grants
        if grant.get("purpose") == COLLECTION_CATEGORY
        and grant.get("category") == COLLECTION_CATEGORY
        and (grant.get("device_id") is None or grant.get("device_id") == device_id)
    ]
    if not matching:
        return GateDecision(
            REJECTED_OPT_IN_REQUIRED,
            "separate active process_discovery opt-in grant is required",
        )

    for grant in matching:
        if grant.get("status") != "active":
            continue
        effective_at = _parse_utc(grant.get("effective_at"), "grant.effective_at")
        if evaluated_at < effective_at:
            continue
        withdrawn_raw = grant.get("withdrawn_at")
        if withdrawn_raw is not None:
            withdrawn_at = _parse_utc(withdrawn_raw, "grant.withdrawn_at")
            if evaluated_at >= withdrawn_at:
                continue
        expires_raw = grant.get("expires_at")
        if expires_raw is not None:
            expires_at = _parse_utc(expires_raw, "grant.expires_at")
            if evaluated_at >= expires_at:
                continue
        return None

    return GateDecision(
        REJECTED_OPT_IN_REQUIRED,
        "no active, non-withdrawn, non-expired process_discovery opt-in grant for device",
    )


def evaluate_sql_query(sql: object) -> GateDecision:
    """Conservatively verify an osquery process-discovery SELECT statement."""
    if not isinstance(sql, str) or not sql.strip():
        return GateDecision(REJECTED_QUERY_SHAPE, "query must be a non-empty string")
    if "\x00" in sql:
        return GateDecision(REJECTED_QUERY_SHAPE, "query contains a NUL byte")
    if "--" in sql or "/*" in sql or "*/" in sql:
        return GateDecision(REJECTED_QUERY_SHAPE, "SQL comments are not allowed")
    statement = sql.strip()
    if statement.endswith(";"):
        statement = statement[:-1].rstrip()
    if ";" in statement:
        return GateDecision(REJECTED_QUERY_SHAPE, "exactly one statement is allowed")
    for keyword in _FORBIDDEN_SQL_KEYWORDS:
        if re.search(rf"\b{keyword}\b", statement, re.IGNORECASE):
            return GateDecision(REJECTED_QUERY_SHAPE, f"keyword {keyword} is not allowed")
    if len(re.findall(r"\bSELECT\b", statement, re.IGNORECASE)) != 1:
        return GateDecision(REJECTED_QUERY_SHAPE, "exactly one SELECT is allowed")

    match = _SELECT_RE.fullmatch(statement)
    if match is None:
        return GateDecision(
            REJECTED_QUERY_SHAPE,
            "expected SELECT <columns> FROM processes [LIMIT n]",
        )
    table = match.group("table").lower()
    if table not in ALLOWED_OSQUERY_TABLES:
        return GateDecision(
            REJECTED_QUERY_SHAPE,
            f"table {table!r} is not allowlisted for process discovery",
        )
    limit = match.group("limit")
    if limit is not None and (int(limit) < 1 or int(limit) > MAX_LIMIT):
        return GateDecision(
            REJECTED_QUERY_SHAPE,
            f"LIMIT {limit} must be between 1 and {MAX_LIMIT}",
        )

    columns: list[str] = []
    seen: set[str] = set()
    for part in match.group("columns").split(","):
        col_match = _COLUMN_RE.fullmatch(part.strip())
        if col_match is None:
            return GateDecision(
                REJECTED_QUERY_SHAPE,
                "each projected column must be a bare allowlisted column name",
            )
        col = col_match.group("column").lower()
        if col in seen:
            return GateDecision(REJECTED_QUERY_SHAPE, f"column {col!r} is duplicated")
        seen.add(col)
        if col in FORBIDDEN_COLUMNS:
            return GateDecision(
                REJECTED_RESTRICTED_COLUMN,
                f"column {col!r} is restricted and never collected",
            )
        if col not in ALLOWED_SQL_COLUMNS:
            return GateDecision(
                REJECTED_QUERY_SHAPE,
                f"column {col!r} is not allowlisted for process discovery",
            )
        columns.append(col)
    if not columns:
        return GateDecision(REJECTED_QUERY_SHAPE, "at least one column is required")
    return GateDecision(ACCEPTED, "approved minimized process query", tuple(columns))


def evaluate_rest_request(
    query: object, fleet_edition: str | None
) -> GateDecision:
    """Verify a mock Fleet REST endpoint satisfies Observer GET-only and edition rules."""
    if not isinstance(query, str) or not query.strip():
        return GateDecision(REJECTED_QUERY_SHAPE, "REST operation must be non-empty")
    match = _REST_RE.fullmatch(query.strip())
    if match is None:
        return GateDecision(
            REJECTED_QUERY_SHAPE, "expected '<METHOD> /api/v1/fleet/<path>'"
        )
    method = match.group("method")
    path = match.group("path")
    if method != "GET":
        return GateDecision(
            PROHIBITED_WRITE,
            f"HTTP {method} is prohibited on passive Fleet Observer boundary",
        )
    if not path.startswith("/api/v1/fleet/"):
        return GateDecision(
            REJECTED_QUERY_SHAPE,
            "REST path must remain inside /api/v1/fleet/",
        )
    if ("/teams" in path or "team_id=" in path) and fleet_edition == "free":
        return GateDecision(
            REJECTED_EDITION_GATED,
            "Fleet team-scoped surfaces require Fleet Premium edition",
        )
    return GateDecision(ACCEPTED, "approved read-only Fleet Observer GET", ())


def evaluate_capability(kind: str, request: Mapping[str, Any]) -> GateDecision | None:
    """Enforce version, edition, OS, permission, and query/REST gates."""
    osquery_version = request.get("osquery_version", OSQUERY_PIN)
    if osquery_version != OSQUERY_PIN:
        return GateDecision(
            NOT_YET_VERIFIED,
            f"osquery version {osquery_version!r} is not pinned ({OSQUERY_PIN})",
        )

    if kind == "mock-fleet-rest":
        fleet_version = request.get("fleet_version", FLEET_PIN)
        if fleet_version != FLEET_PIN:
            return GateDecision(
                NOT_YET_VERIFIED,
                f"Fleet version {fleet_version!r} is not pinned ({FLEET_PIN})",
            )
        rest_decision = evaluate_rest_request(
            request.get("query"), request.get("fleet_edition")
        )
        if rest_decision.disposition != ACCEPTED:
            return rest_decision

    os_name = request.get("os")
    if not isinstance(os_name, str) or not os_name:
        return GateDecision(
            NOT_YET_VERIFIED,
            "operating system must be explicitly verified before process discovery",
        )
    if os_name in UNSUPPORTED_MOBILE_OSES:
        return GateDecision(
            UNSUPPORTED_FOR_OS,
            f"mobile OS {os_name!r} has no osquery process-discovery runtime",
        )
    if os_name not in KNOWN_RUNTIME_OSES:
        return GateDecision(
            NOT_YET_VERIFIED,
            f"operating system {os_name!r} is not verified for osquery {OSQUERY_PIN}",
        )

    permission_scope = request.get("permission_scope")
    if permission_scope != "unprivileged":
        return GateDecision(
            OS_PERMISSION_LIMITED,
            f"permission scope {permission_scope!r} exceeds unprivileged collector boundary",
        )

    if kind == "recorded-osquery":
        sql_decision = evaluate_sql_query(request.get("query"))
        if sql_decision.disposition != ACCEPTED:
            return sql_decision

    return None


def classify_runtime_error(message: str) -> str:
    """Map a recorded osquery or mock REST runtime error to a fail-closed disposition."""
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
            "eperm",
        )
    ):
        return OS_PERMISSION_LIMITED
    if any(marker in text for marker in ("timeout", "timed out", "deadline exceeded")):
        return RETRYABLE_RUNTIME_ERROR
    return REJECTED_UNEXPECTED_RESULT


def _payload_error(payload: Any) -> str | None:
    if not isinstance(payload, dict):
        return None
    status = payload.get("status")
    if isinstance(status, int) and not isinstance(status, bool) and status != 0:
        return str(
            payload.get("message") or payload.get("error") or f"runtime status {status}"
        )
    http_status = payload.get("http_status")
    if (
        isinstance(http_status, int)
        and not isinstance(http_status, bool)
        and http_status >= 400
    ):
        if http_status == 402:
            return "402 Payment Required: Fleet Premium required"
        if http_status in (401, 403):
            return f"permission denied (HTTP {http_status})"
        return str(payload.get("message") or payload.get("error") or f"HTTP {http_status}")
    if "error" in payload and not any(
        key in payload for key in ("rows", "snapshot", "processes")
    ):
        return str(payload["error"])
    return None


def _normalize_payload(payload: Any) -> tuple[list[dict[str, Any]] | None, str | None]:
    if isinstance(payload, list):
        if all(isinstance(row, dict) for row in payload):
            return payload, None
        return None, "recorded payload list must contain objects"
    if isinstance(payload, dict):
        for key in ("rows", "snapshot", "processes"):
            if key in payload:
                value = payload[key]
                if isinstance(value, list) and all(
                    isinstance(row, dict) for row in value
                ):
                    return value, None
                return None, f"recorded {key!r} must be a list of objects"
    return None, "recorded payload is not a recognized process discovery shape"


def _sanitize_detail(message: str) -> str:
    return " ".join(str(message).split())[:500]


def collect(
    case: Mapping[str, Any],
    *,
    approved_tenants: set[str] | frozenset[str] | list[str] | tuple[str, ...],
    opt_in_grants: list[Mapping[str, Any]] | tuple[Mapping[str, Any], ...],
) -> ProcessCollectionResult:
    """Replay one case through all admission gates and strict column minimization."""
    case_id = str(case.get("id", ""))
    kind = str(case.get("kind", ""))
    request = case.get("request")
    if not isinstance(request, Mapping):
        return ProcessCollectionResult(
            case_id, REJECTED_UNEXPECTED_RESULT, (), (), (), 0, "request must be an object"
        )

    opt_in_decision = evaluate_opt_in(request, approved_tenants, opt_in_grants)
    if opt_in_decision is not None:
        return ProcessCollectionResult(
            case_id, opt_in_decision.disposition, (), (), (), 0, opt_in_decision.detail
        )

    cap_decision = evaluate_capability(kind, request)
    if cap_decision is not None:
        return ProcessCollectionResult(
            case_id, cap_decision.disposition, (), (), (), 0, cap_decision.detail
        )

    payload = case.get("recorded")
    error = _payload_error(payload)
    if error is not None:
        if "402 Payment Required" in error:
            disposition = REJECTED_EDITION_GATED
        else:
            disposition = classify_runtime_error(error)
        return ProcessCollectionResult(
            case_id, disposition, (), (), (), 0, _sanitize_detail(error)
        )

    raw_rows, malformed = _normalize_payload(payload)
    if raw_rows is None:
        return ProcessCollectionResult(
            case_id, REJECTED_UNEXPECTED_RESULT, (), (), (), 0, malformed
        )
    if not raw_rows:
        return ProcessCollectionResult(
            case_id,
            ACCEPTED_EMPTY,
            ALLOWED_OUTPUT_COLUMNS,
            (),
            (),
            0,
            "empty process result set",
        )

    dropped_columns: set[str] = set()
    aggregates: dict[tuple[str, str | None, str], int] = {}
    for row in raw_rows:
        raw_name = row.get("process_name") if "process_name" in row else row.get("name")
        if not isinstance(raw_name, str) or not _PROCESS_NAME_RE.fullmatch(raw_name):
            return ProcessCollectionResult(
                case_id,
                REJECTED_UNEXPECTED_RESULT,
                (),
                (),
                (),
                0,
                "invalid process_name: must be a bare executable name without paths or arguments",
            )
        if "process_count" in row:
            raw_count = row["process_count"]
        elif "count" in row:
            raw_count = row["count"]
        else:
            raw_count = 1
        if (
            not isinstance(raw_count, int)
            or isinstance(raw_count, bool)
            or raw_count < 1
        ):
            return ProcessCollectionResult(
                case_id,
                REJECTED_UNEXPECTED_RESULT,
                (),
                (),
                (),
                0,
                "process_count must be a positive integer",
            )

        # Record ONLY dropped column names; never retain or emit their values.
        for key in set(row) - ALLOWED_RAW_COLUMNS:
            dropped_columns.add(str(key))

        # Exact product-identifier match only; unknown process identity is never guessed.
        known_product_id = KNOWN_PROCESS_PRODUCTS.get(raw_name)
        identity_status = "known_product" if known_product_id is not None else "unknown"
        bucket = (raw_name, known_product_id, identity_status)
        aggregates[bucket] = aggregates.get(bucket, 0) + raw_count

    minimized_rows = [
        {
            "process_name": process_name,
            "known_product_id": known_product_id,
            "identity_status": identity_status,
            "process_count": count,
        }
        for (process_name, known_product_id, identity_status), count in sorted(
            aggregates.items(), key=lambda item: item[0][0]
        )
    ]

    reasons: list[str] = []
    if len(minimized_rows) > MAX_ROWS:
        minimized_rows = minimized_rows[:MAX_ROWS]
        reasons.append("row_limit")
    for col in sorted(dropped_columns):
        reasons.append(f"dropped_column:{col}")

    disposition = ACCEPTED_PARTIAL if reasons else ACCEPTED
    return ProcessCollectionResult(
        case_id=case_id,
        disposition=disposition,
        columns=ALLOWED_OUTPUT_COLUMNS,
        rows=tuple(minimized_rows),
        dropped_columns=tuple(sorted(dropped_columns)),
        observation_count=len(minimized_rows),
        detail="; ".join(reasons) or None,
    )


def replay(fixture: Mapping[str, Any]) -> tuple[ProcessCollectionResult, ...]:
    """Replay every case in a validated process-discovery fixture."""
    approved_tenants = tuple(fixture["approved_tenants"])
    opt_in_grants = tuple(fixture["opt_in_grants"])
    return tuple(
        collect(
            case,
            approved_tenants=approved_tenants,
            opt_in_grants=opt_in_grants,
        )
        for case in fixture["cases"]
    )


def build_observation(
    result: ProcessCollectionResult,
    row_index: int,
    *,
    source_id: str,
    device_id: str,
    observation_id: str,
    observed_at: str,
    ingested_at: str,
    collector_version: str,
) -> dict[str, Any]:
    """Wrap one minimized process aggregate row in schemas/observations/v1.json for user_data."""
    if result.disposition not in {ACCEPTED, ACCEPTED_PARTIAL}:
        raise ProcessDiscoveryError(
            f"case {result.case_id}: refused or empty results emit zero observations"
        )
    if not 0 <= row_index < len(result.rows):
        raise ProcessDiscoveryError(
            f"case {result.case_id}: row index {row_index} is out of range"
        )
    for name, value in (
        ("source_id", source_id),
        ("device_id", device_id),
        ("observation_id", observation_id),
    ):
        if not isinstance(value, str) or not _UUID_RE.fullmatch(value):
            raise ProcessDiscoveryError(f"{name} must be a lowercase UUID")
    for name, value in (
        ("observed_at", observed_at),
        ("ingested_at", ingested_at),
        ("collector_version", collector_version),
    ):
        if not isinstance(value, str) or not value:
            raise ProcessDiscoveryError(f"{name} must be a non-empty string")

    row = dict(result.rows[row_index])
    digest = hashlib.sha256(
        json.dumps(row, sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()[:16]
    quality_state = "partial" if result.disposition == ACCEPTED_PARTIAL else "observed"
    quality_reasons = (
        [result.detail] if result.detail and quality_state == "partial" else []
    )
    return {
        "source_id": source_id,
        "source_record_id": f"osquery:process_discovery:{digest}",
        "device_id": device_id,
        "observation_id": observation_id,
        "observed_at": observed_at,
        "ingested_at": ingested_at,
        "schema_version": "1.0.0",
        "collector_version": collector_version,
        "raw_value": {
            "collection_target": COLLECTION_TARGET,
            "category": COLLECTION_CATEGORY,
            "row": dict(row),
        },
        "normalized_value": {
            "collection_target": COLLECTION_TARGET,
            "category": COLLECTION_CATEGORY,
            "fields": dict(row),
        },
        "catalog_id": None,
        "match_confidence": None,
        "quality": {"state": quality_state, "reasons": quality_reasons},
    }


def render_capability_table() -> str:
    """Render the capability surface as a Markdown table."""
    caps = capabilities()
    rows = [
        ("phase", caps["phase"]),
        ("requires_phase1_gate", str(caps["requires_phase1_gate"]).lower()),
        ("requires_separate_opt_in", str(caps["requires_separate_opt_in"]).lower()),
        ("collection_category", f"`{caps['collection_category']}`"),
        ("collection_target", f"`{caps['collection_target']}`"),
        ("osquery_pin", f"`{OSQUERY_PIN}`"),
        ("fleet_pin", f"`{FLEET_PIN}`"),
        ("allowed_osquery_tables", ", ".join(f"`{t}`" for t in caps["allowed_osquery_tables"])),
        ("allowed_sql_columns", ", ".join(f"`{c}`" for c in caps["allowed_sql_columns"])),
        ("allowed_output_columns", ", ".join(f"`{c}`" for c in caps["allowed_output_columns"])),
        ("forbidden_categories", ", ".join(f"`{c}`" for c in caps["forbidden_categories"])),
        ("verified_oses", ", ".join(caps["verified_oses"])),
        ("unsupported_oses", ", ".join(caps["unsupported_oses"])),
        ("permission_requirement", f"`{caps['permission_requirement']}`"),
        ("fleet_rest_methods", ", ".join(f"`{m}`" for m in caps["fleet_rest_methods"])),
        ("max_rows", str(caps["max_rows"])),
    ]
    lines = ["| capability | value |", "|---|---|"]
    for key, val in rows:
        lines.append(f"| `{key}` | {val} |")
    return "\n".join(lines)


def render_case_table(fixture: Mapping[str, Any]) -> str:
    """Render the replay cases as a Markdown table."""
    lines = [
        "| case | kind | OS | tenant | category | expected disposition | observations | dropped columns |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for case in fixture["cases"]:
        req = case["request"]
        exp = case["expected"]
        dropped = ", ".join(f"`{c}`" for c in exp["dropped_columns"]) or "none"
        lines.append(
            "| `{id}` | {kind} | {os} | `{tenant}` | `{cat}` | `{disp}` | {count} | {dropped} |".format(
                id=case["id"],
                kind=case["kind"],
                os=req["os"] or "null",
                tenant=req["tenant_id"],
                cat=req["collection_category"],
                disp=exp["disposition"],
                count=exp["observation_count"],
                dropped=dropped,
            )
        )
    return "\n".join(lines)
