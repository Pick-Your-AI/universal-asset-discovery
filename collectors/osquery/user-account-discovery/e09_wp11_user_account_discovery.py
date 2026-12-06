"""Optional, privacy-minimized user account discovery contract (UAD-E09-WP11-T01).

Stdlib only (Python 3.12+). This module never runs osquery, never reads live
Windows registry hives, never executes host scans and never contacts Fleet
endpoints. It enforces the Phase 2 opt-in and privacy-minimization gates over
recorded osquery evidence, synthetic Windows ProfileList/SAM hive payloads and
mock Fleet Observer REST responses.

Input contract: ``tests/fixtures/uad/fleet-osquery/user-account-discovery.json``.
Unknown fields, unpinned versions, duplicate case ids, missing replay tags and
unlicensed claims fail closed with :class:`UserDiscoveryError`.

Pinned upstream references (no upstream source vendored):
- osquery 5.14.1 (``specs/users.table``; ``Apache-2.0 OR GPL-2.0-only``,
  ``SELECTED_LICENSE_ROUTE = None``)
- Fleet ``fleet-v4.62.0`` (Observer read-only REST contract)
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
FLEET_PIN = "fleet-v4.62.0"
UPSTREAM_LICENSE_EXPRESSION = "Apache-2.0 OR GPL-2.0-only"
SELECTED_LICENSE_ROUTE = None

MAX_ROWS = 1000
MAX_LIMIT = 1000
CATEGORIES = ("system", "service", "regular", "unknown")

KNOWN_OSQUERY_OSES = frozenset({"linux", "macos", "windows"})
MOBILE_UNSUPPORTED_OSES = frozenset({"ios", "ipados", "android"})
FLEET_API_PREFIX = "/api/v1/fleet/"
HIVE_VALID_HEADER = "regf-synthetic-v1"

# Dispositions
ACCEPTED = "accepted"
ACCEPTED_EMPTY = "accepted_empty"
ACCEPTED_PARTIAL = "accepted_partial"
NOT_COLLECTED = "not_collected"
UNSUPPORTED_FOR_OS = "unsupported_for_os"
NOT_YET_VERIFIED = "not-yet-verified"
OS_PERMISSION_LIMITED = "os_permission_limited"
REJECTED_QUERY_SHAPE = "rejected_query_shape"
REJECTED_RESTRICTED_COLUMN = "rejected_restricted_column"
REJECTED_UNAPPROVED_SCOPE = "rejected_unapproved_scope"
REJECTED_MALFORMED_HIVE = "rejected_malformed_hive"
REJECTED_UNEXPECTED_RESULT = "rejected_unexpected_result"
REJECTED_EDITION_GATED = "rejected_edition_gated"
REJECTED_AUTH = "rejected_auth"
REJECTED_PERMISSION = "rejected_permission"
PROHIBITED_WRITE = "prohibited_write"
RETRYABLE_RUNTIME_ERROR = "retryable_runtime_error"

DISPOSITIONS = frozenset(
    {
        ACCEPTED,
        ACCEPTED_EMPTY,
        ACCEPTED_PARTIAL,
        NOT_COLLECTED,
        UNSUPPORTED_FOR_OS,
        NOT_YET_VERIFIED,
        OS_PERMISSION_LIMITED,
        REJECTED_QUERY_SHAPE,
        REJECTED_RESTRICTED_COLUMN,
        REJECTED_UNAPPROVED_SCOPE,
        REJECTED_MALFORMED_HIVE,
        REJECTED_UNEXPECTED_RESULT,
        REJECTED_EDITION_GATED,
        REJECTED_AUTH,
        REJECTED_PERMISSION,
        PROHIBITED_WRITE,
        RETRYABLE_RUNTIME_ERROR,
    }
)

SOURCES = frozenset({"osquery-table", "windows-hive", "fleet-rest"})
EDITIONS = frozenset({"free", "premium", "n/a"})
CONSENT_OWNERS = frozenset({"tenant", "device-owner"})

TAGS = frozenset(
    {
        "system-users",
        "service-users",
        "regular-users",
        "unknown-classification",
        "redaction",
        "opt-out",
        "phase-gate",
        "unapproved-scope",
        "restricted-secret",
        "disallowed-shape",
        "malformed-hive",
        "permission-denied",
        "empty",
        "unsupported-os",
        "unverified-os",
        "fleet-rest",
        "edition-gated",
        "prohibited-write",
        "scoped-approval",
    }
)
REQUIRED_TAGS = frozenset(
    {
        "system-users",
        "service-users",
        "regular-users",
        "unknown-classification",
        "redaction",
        "opt-out",
        "malformed-hive",
        "permission-denied",
    }
)

# Fields that are ALWAYS secrets and NEVER collected or emitted in any mode.
ACCOUNT_SECRET_FIELDS = frozenset(
    {
        "password",
        "password_hash",
        "passwd",
        "nt_hash",
        "lm_hash",
        "shadow",
        "secret",
        "token",
        "access_token",
        "api_key",
        "private_key",
        "ssh_key",
        "authorized_keys",
        "credential",
        "keychain_secret",
    }
)

# Personal identifiers / unit-level user attributes redacted by default.
PERSONAL_IDENTIFIER_FIELDS = frozenset(
    {
        "username",
        "user",
        "name",
        "full_name",
        "display_name",
        "description",
        "gecos",
        "directory",
        "home",
        "home_directory",
        "home_path",
        "profile_path",
        "profile_image_path",
        "email",
        "mail",
        "upn",
        "principal_name",
        "uid",
        "gid",
        "uid_signed",
        "gid_signed",
        "rid",
        "uuid",
        "sid",
        "object_sid",
        "phone",
        "groupname",
    }
)

# Columns allowed in SQL projection on osquery `users` in default minimized mode.
USERS_DEFAULT_ALLOWED_COLUMNS = frozenset(
    {"uid", "gid", "uid_signed", "gid_signed", "shell", "type", "is_hidden"}
)
# Non-secret identifier columns eligible ONLY when separately scoped & approved.
SCOPED_IDENTIFIER_COLUMNS = frozenset({"username", "uid", "gid", "directory", "uuid"})

DEFERRED_PRIVILEGED_TABLES = {
    "shadow": "privileged password hash store, permanently out of scope",
    "processes": "privileged and outside user-account discovery scope",
    "listening_ports": "process attribution needs root or SYSTEM",
    "suid_bin": "privileged file scan, outside user-account discovery scope",
    "alf": "privileged macOS firewall state, outside scope",
}

_NON_INTERACTIVE_SHELLS = frozenset(
    {
        "/sbin/nologin",
        "/usr/sbin/nologin",
        "/bin/false",
        "/usr/bin/false",
        "/dev/null",
        "/bin/sync",
        "/sbin/halt",
        "/sbin/shutdown",
    }
)
_INTERACTIVE_SHELLS = frozenset(
    {
        "/bin/bash",
        "/usr/bin/bash",
        "/bin/sh",
        "/bin/zsh",
        "/usr/bin/zsh",
        "/bin/dash",
        "/usr/bin/fish",
        "/bin/ksh",
        "/usr/bin/tcsh",
    }
)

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

_SID_RE = re.compile(r"^S-1-[0-9]+(?:-[0-9]+)*$")
_UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
_CASE_ID_RE = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$")

TOP_LEVEL_FIELDS = frozenset(
    {"synthetic", "schema_version", "pins", "license", "capabilities", "cases"}
)
CASE_REQUIRED_FIELDS = frozenset(
    {
        "id",
        "source",
        "os",
        "opt_in",
        "phase1_gate_passed",
        "include_identifiers",
        "edition",
        "request",
        "recorded",
        "expected",
        "tags",
    }
)
CASE_OPTIONAL_FIELDS = frozenset({"scoped_approval", "notes"})
EXPECTED_FIELDS = frozenset(
    {"disposition", "counts", "total_accounts", "redacted_fields", "identifiers_emitted"}
)


class UserDiscoveryError(ValueError):
    """Raised when the fixture or discovery input violates its contract."""


@dataclass(frozen=True)
class DiscoveryResult:
    case_id: str
    disposition: str
    source: str
    os: str | None
    surface: str
    counts: dict[str, int]
    total_accounts: int
    redacted_fields: tuple[str, ...]
    identifiers_emitted: bool
    scoped_records: tuple[dict[str, Any], ...]
    detail: str | None


def _zero_counts() -> dict[str, int]:
    return {category: 0 for category in CATEGORIES}


def _fail(where: str, message: str) -> None:
    raise UserDiscoveryError(f"{where}: {message}")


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


def capabilities() -> dict[str, Any]:
    """Return the explicit capability and privacy boundary surface."""
    return {
        "default_opt_in": False,
        "default_privacy_mode": "minimized",
        "phase_gate": "phase-2-after-passive-inventory",
        "read_only": True,
        "max_rows": MAX_ROWS,
        "max_limit": MAX_LIMIT,
        "categories": list(CATEGORIES),
        "surfaces": [
            {
                "source": "osquery-table",
                "surface": "users",
                "spec_path": "specs/users.table",
                "platforms": sorted(KNOWN_OSQUERY_OSES),
                "permission": "unprivileged",
                "default_columns": sorted(USERS_DEFAULT_ALLOWED_COLUMNS),
                "restricted_secrets": sorted(ACCOUNT_SECRET_FIELDS),
            },
            {
                "source": "windows-hive",
                "surface": "ProfileList",
                "spec_path": "osquery/tables/system/windows/users.cpp",
                "platforms": ["windows"],
                "permission": "system_or_unprivileged_read",
                "default_columns": ["rid", "type"],
                "restricted_secrets": sorted(ACCOUNT_SECRET_FIELDS),
            },
            {
                "source": "fleet-rest",
                "surface": "GET /api/v1/fleet/hosts/{id}",
                "spec_path": "docs/REST API/rest-api.md",
                "platforms": sorted(KNOWN_OSQUERY_OSES),
                "permission": "observer",
                "default_columns": ["shell", "type", "uid"],
                "restricted_secrets": sorted(ACCOUNT_SECRET_FIELDS),
            },
        ],
        "deferred_tables": [
            {"table": table, "reason": reason}
            for table, reason in sorted(DEFERRED_PRIVILEGED_TABLES.items())
        ],
    }


def load_fixture(path: str | Path) -> dict[str, Any]:
    """Read and validate the user-account-discovery fixture from disk."""
    source = Path(path)
    try:
        text = source.read_text(encoding="utf-8")
    except OSError as exc:
        raise UserDiscoveryError(f"{source}: cannot read fixture: {exc}") from exc
    try:
        document = json.loads(text)
    except json.JSONDecodeError as exc:
        raise UserDiscoveryError(f"{source}: invalid JSON: {exc}") from exc
    return validate_fixture(document)


def fixture_digest(path: str | Path) -> str:
    """Return the SHA-256 digest of the fixture bytes."""
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def validate_fixture(document: Any) -> dict[str, Any]:
    """Validate a parsed fixture document fail-closed and return it unchanged."""
    fixture = _mapping(document, "fixture")
    keys = set(fixture)
    missing = TOP_LEVEL_FIELDS - keys
    if missing:
        _fail("fixture", f"missing required fields: {sorted(missing)}")
    extra = keys - TOP_LEVEL_FIELDS
    if extra:
        _fail("fixture", f"unknown fields: {sorted(extra)}")
    if fixture["synthetic"] is not True:
        _fail("synthetic", "expected true: fixture must contain synthetic records only")
    if fixture["schema_version"] != SCHEMA_VERSION:
        _fail("schema_version", f"expected {SCHEMA_VERSION!r}")

    pins = _mapping(fixture["pins"], "pins")
    if set(pins) != {"osquery", "fleet"}:
        _fail("pins", "expected exactly osquery and fleet")
    if pins["osquery"] != OSQUERY_PIN:
        _fail("pins.osquery", f"expected {OSQUERY_PIN!r}")
    if pins["fleet"] != FLEET_PIN:
        _fail("pins.fleet", f"expected {FLEET_PIN!r}")

    license_entry = _mapping(fixture["license"], "license")
    if set(license_entry) != {
        "expression",
        "selected_route",
        "vendored_upstream_source",
    }:
        _fail(
            "license",
            "expected exactly expression, selected_route and vendored_upstream_source",
        )
    if license_entry["expression"] != UPSTREAM_LICENSE_EXPRESSION:
        _fail("license.expression", f"expected {UPSTREAM_LICENSE_EXPRESSION!r}")
    if license_entry["selected_route"] is not None:
        _fail("license.selected_route", "expected null while no source is vendored")
    if license_entry["vendored_upstream_source"] is not False:
        _fail("license.vendored_upstream_source", "expected false")

    if fixture["capabilities"] != capabilities():
        _fail("capabilities", "must match e09_wp11_user_account_discovery.capabilities()")

    cases = fixture["cases"]
    if not isinstance(cases, list) or not cases:
        _fail("cases", "expected a non-empty list")

    ids: set[str] = set()
    tags_seen: set[str] = set()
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
            _fail(f"{where}.id", "expected kebab-case starting with a letter")
        if case_id in ids:
            _fail(where, f"duplicate case id {case_id!r}")
        ids.add(case_id)

        if case["source"] not in SOURCES:
            _fail(f"{where}.source", f"expected one of {sorted(SOURCES)}")
        if case["os"] is not None and (not isinstance(case["os"], str) or not case["os"]):
            _fail(f"{where}.os", "expected null or a non-empty string")
        for bool_field in ("opt_in", "phase1_gate_passed", "include_identifiers"):
            if not isinstance(case[bool_field], bool):
                _fail(f"{where}.{bool_field}", "expected a boolean")
        if case["edition"] not in EDITIONS:
            _fail(f"{where}.edition", f"expected one of {sorted(EDITIONS)}")
        _mapping(case["request"], f"{where}.request")

        case_tags = _string_list(case["tags"], f"{where}.tags", allow_empty=False)
        for tag in case_tags:
            if tag not in TAGS:
                _fail(f"{where}.tags", f"unsupported tag {tag!r}")
        tags_seen.update(case_tags)

        expected = _mapping(case["expected"], f"{where}.expected")
        if set(expected) != EXPECTED_FIELDS:
            _fail(f"{where}.expected", f"expected exactly {sorted(EXPECTED_FIELDS)}")
        if expected["disposition"] not in DISPOSITIONS:
            _fail(f"{where}.expected.disposition", "unsupported disposition")
        counts = _mapping(expected["counts"], f"{where}.expected.counts")
        if set(counts) != set(CATEGORIES):
            _fail(f"{where}.expected.counts", f"expected exactly {list(CATEGORIES)}")
        for cat in CATEGORIES:
            val = counts[cat]
            if not isinstance(val, int) or isinstance(val, bool) or val < 0:
                _fail(f"{where}.expected.counts.{cat}", "expected non-negative int")
        total = expected["total_accounts"]
        if not isinstance(total, int) or isinstance(total, bool) or total < 0:
            _fail(f"{where}.expected.total_accounts", "expected non-negative int")
        if total != sum(counts.values()):
            _fail(f"{where}.expected.total_accounts", "must equal sum(counts)")
        _string_list(expected["redacted_fields"], f"{where}.expected.redacted_fields")
        if not isinstance(expected["identifiers_emitted"], bool):
            _fail(f"{where}.expected.identifiers_emitted", "expected a boolean")

    uncovered = REQUIRED_TAGS - tags_seen
    if uncovered:
        _fail("cases", f"missing required replay tags: {sorted(uncovered)}")
    return fixture


def _sanitize(message: Any) -> str:
    return " ".join(str(message).split())[:300]


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _coerce_int(value: Any) -> int | None:
    if _is_int(value):
        return int(value)
    if isinstance(value, str):
        stripped = value.strip()
        if re.fullmatch(r"-?[0-9]+", stripped):
            return int(stripped)
    return None


def _validate_scoped_approval(
    approval: Any,
) -> tuple[bool, tuple[str, ...], str | None]:
    """Validate explicit separate scoped approval for identifier emission."""
    if not isinstance(approval, dict):
        return False, (), "scoped_approval object is required when include_identifiers=true"
    if approval.get("approved") is not True:
        return False, (), "scoped_approval.approved must be true"
    if approval.get("consent_owner") not in CONSENT_OWNERS:
        return False, (), "scoped_approval.consent_owner must be 'tenant' or 'device-owner'"
    approval_id = approval.get("approval_id")
    if not isinstance(approval_id, str) or not approval_id.strip():
        return False, (), "scoped_approval.approval_id must be a non-empty string"
    purpose = approval.get("purpose")
    if not isinstance(purpose, str) or len(purpose.strip()) < 10 or "\n" in purpose:
        return False, (), "scoped_approval.purpose must be a single line of >= 10 chars"
    fields = approval.get("allowed_fields")
    if not isinstance(fields, list) or not fields:
        return False, (), "scoped_approval.allowed_fields must be a non-empty list"
    normalized: list[str] = []
    for item in fields:
        if not isinstance(item, str) or not item.strip():
            return False, (), "scoped_approval.allowed_fields must contain strings"
        col = item.strip().lower()
        if col in ACCOUNT_SECRET_FIELDS:
            return False, (), f"account secret field {col!r} can never be approved"
        if col not in SCOPED_IDENTIFIER_COLUMNS:
            return False, (), f"field {col!r} is not eligible for scoped approval"
        if col not in normalized:
            normalized.append(col)
    return True, tuple(sorted(normalized)), None


def classify_osquery_error(message: str) -> str:
    """Map a recorded osquery or Windows hive error message to a fail-closed disposition."""
    text = message.lower()
    if "no such table" in text:
        return UNSUPPORTED_FOR_OS
    if any(
        marker in text
        for marker in (
            "permission denied",
            "access is denied",
            "error_access_denied",
            "operation not permitted",
            "not authorized",
            "privilege not held",
            "full disk access",
            "tcc",
        )
    ):
        return OS_PERMISSION_LIMITED
    if any(marker in text for marker in ("timeout", "timed out", "deadline exceeded")):
        return RETRYABLE_RUNTIME_ERROR
    return REJECTED_UNEXPECTED_RESULT


def _check_os_support(source: str, os_name: Any) -> tuple[str | None, str | None]:
    if not isinstance(os_name, str) or not os_name.strip():
        return NOT_YET_VERIFIED, "missing operating system cannot be verified"
    normalized = os_name.lower()
    if normalized in MOBILE_UNSUPPORTED_OSES:
        return UNSUPPORTED_FOR_OS, f"{source} has no runtime on mobile OS {normalized!r}"
    if source == "windows-hive":
        if normalized == "windows":
            return None, None
        if normalized in KNOWN_OSQUERY_OSES:
            return UNSUPPORTED_FOR_OS, f"windows-hive is unsupported on {normalized!r}"
        return NOT_YET_VERIFIED, f"operating system {normalized!r} is not verified"
    if normalized not in KNOWN_OSQUERY_OSES:
        return (
            NOT_YET_VERIFIED,
            f"operating system {normalized!r} is not verified for osquery {OSQUERY_PIN}",
        )
    return None, None


def _evaluate_users_sql(
    sql: Any,
    os_name: str,
    *,
    include_identifiers: bool,
    approved_columns: tuple[str, ...],
) -> tuple[str, str | None, tuple[str, ...], str]:
    """Validate a read-only osquery SQL query for user discovery."""
    if not isinstance(sql, str) or not sql.strip():
        return REJECTED_QUERY_SHAPE, None, (), "query must be a non-empty string"
    if "\x00" in sql:
        return REJECTED_QUERY_SHAPE, None, (), "query contains a NUL byte"
    if "--" in sql or "/*" in sql or "*/" in sql:
        return REJECTED_QUERY_SHAPE, None, (), "SQL comments are not allowed"
    statement = sql.strip()
    if statement.endswith(";"):
        statement = statement[:-1].rstrip()
    if ";" in statement:
        return REJECTED_QUERY_SHAPE, None, (), "exactly one statement is allowed"
    for keyword in _FORBIDDEN_KEYWORDS:
        if re.search(rf"\b{keyword}\b", statement, re.IGNORECASE):
            return REJECTED_QUERY_SHAPE, None, (), f"keyword {keyword} is not allowed"
    if len(re.findall(r"\bSELECT\b", statement, re.IGNORECASE)) != 1:
        return REJECTED_QUERY_SHAPE, None, (), "exactly one SELECT is allowed"

    match = _SELECT.fullmatch(statement)
    if match is None:
        return (
            REJECTED_QUERY_SHAPE,
            None,
            (),
            "expected SELECT <columns> FROM <table> [LIMIT n]",
        )
    table = match.group("table").lower()
    if table in DEFERRED_PRIVILEGED_TABLES:
        return (
            NOT_COLLECTED,
            table,
            (),
            f"table {table!r} is deferred: {DEFERRED_PRIVILEGED_TABLES[table]}",
        )
    if table != "users":
        return REJECTED_QUERY_SHAPE, table, (), f"table {table!r} is not in allowlist"

    os_disp, os_detail = _check_os_support("osquery-table", os_name)
    if os_disp is not None:
        return os_disp, table, (), os_detail or ""

    limit = match.group("limit")
    if limit is not None and (int(limit) < 1 or int(limit) > MAX_LIMIT):
        return (
            REJECTED_QUERY_SHAPE,
            table,
            (),
            f"LIMIT {limit} must be between 1 and {MAX_LIMIT}",
        )

    columns: list[str] = []
    seen: set[str] = set()
    allowed_identifiers = set(approved_columns) if include_identifiers else set()
    for part in match.group("columns").split(","):
        col_match = _COLUMN.fullmatch(part.strip())
        if col_match is None:
            return (
                REJECTED_QUERY_SHAPE,
                table,
                (),
                "each projected column must be a bare column name",
            )
        col = col_match.group("column").lower()
        if col in seen:
            return REJECTED_QUERY_SHAPE, table, (), f"column {col!r} selected twice"
        seen.add(col)
        if col in ACCOUNT_SECRET_FIELDS:
            return (
                REJECTED_RESTRICTED_COLUMN,
                table,
                (),
                f"account secret column {col!r} is never collected",
            )
        if col in PERSONAL_IDENTIFIER_FIELDS and col not in USERS_DEFAULT_ALLOWED_COLUMNS:
            if col not in allowed_identifiers:
                return (
                    REJECTED_RESTRICTED_COLUMN,
                    table,
                    (),
                    f"personal identifier column {col!r} requires separate scoped approval",
                )
        elif col not in USERS_DEFAULT_ALLOWED_COLUMNS and col not in allowed_identifiers:
            return (
                REJECTED_QUERY_SHAPE,
                table,
                (),
                f"column {col!r} is not allowlisted on 'users'",
            )
        columns.append(col)
    if not columns:
        return REJECTED_QUERY_SHAPE, table, (), "at least one column is required"
    return ACCEPTED, table, tuple(columns), "approved read-only statement"


def _classify_linux_account(row: Mapping[str, Any]) -> str:
    uid = _coerce_int(row.get("uid"))
    if uid is None:
        uid = _coerce_int(row.get("uid_signed"))
    shell = row.get("shell")
    shell_norm = shell.strip() if isinstance(shell, str) else ""
    if uid is None or uid < 0:
        return "unknown"
    if uid == 0 or uid == 65534:
        return "system"
    if 1 <= uid <= 999:
        if shell_norm in _NON_INTERACTIVE_SHELLS:
            return "system" if uid <= 99 else "service"
        return "unknown"
    # uid >= 1000
    if shell_norm in _INTERACTIVE_SHELLS:
        return "regular"
    return "unknown"


def _classify_macos_account(row: Mapping[str, Any]) -> str:
    uid = _coerce_int(row.get("uid"))
    uid_signed = _coerce_int(row.get("uid_signed"))
    effective_uid = uid_signed if uid_signed is not None else uid
    shell = row.get("shell")
    shell_norm = shell.strip() if isinstance(shell, str) else ""
    if effective_uid is None:
        return "unknown"
    if effective_uid in {0, 1, -2} or uid == 4294967294:
        return "system"
    if 2 <= effective_uid <= 499:
        if shell_norm in _NON_INTERACTIVE_SHELLS:
            return "service"
        return "unknown"
    if effective_uid >= 500:
        if row.get("is_hidden") in {1, True, "1"}:
            return "unknown"
        if shell_norm in _INTERACTIVE_SHELLS:
            return "regular"
        return "unknown"
    return "unknown"


def _classify_windows_account(row: Mapping[str, Any]) -> str:
    sid_raw = row.get("sid") or row.get("uuid")
    sid = sid_raw.strip() if isinstance(sid_raw, str) else ""
    rid = _coerce_int(row.get("rid"))
    if rid is None:
        rid = _coerce_int(row.get("uid"))
    acc_type_raw = row.get("type")
    acc_type = acc_type_raw.strip().lower() if isinstance(acc_type_raw, str) else ""

    if acc_type == "temp":
        return "unknown"

    if sid:
        if not _SID_RE.fullmatch(sid):
            return "unknown"
        if sid == "S-1-5-18":
            return "system"
        if sid in {"S-1-5-19", "S-1-5-20"} or sid.startswith(
            ("S-1-5-80-", "S-1-5-82-", "S-1-5-90-", "S-1-5-96-")
        ):
            return "service"
        parts = sid.split("-")
        if len(parts) >= 5 and parts[2] == "5" and parts[3] == "21":
            try:
                sid_rid = int(parts[-1])
            except ValueError:
                return "unknown"
            if sid_rid in {500, 501, 503}:
                return "system"
            if sid_rid >= 1000:
                if not acc_type or acc_type in {"local", "roaming", "domain"}:
                    return "regular"
            return "unknown"
        return "unknown"

    if rid is None or rid < 0:
        return "unknown"
    if rid in {18, 500, 501, 503}:
        return "system"
    if rid in {19, 20}:
        return "service"
    if rid >= 1000 and acc_type in {"local", "roaming", "domain"}:
        return "regular"
    return "unknown"


def classify_account_record(row: Mapping[str, Any], os_name: str) -> str:
    """Classify a single account row into system, service, regular or unknown."""
    if not isinstance(row, Mapping):
        return "unknown"
    norm_os = os_name.lower()
    if norm_os == "linux":
        return _classify_linux_account(row)
    if norm_os == "macos":
        return _classify_macos_account(row)
    if norm_os == "windows":
        return _classify_windows_account(row)
    return "unknown"


def _payload_error(payload: Any) -> str | None:
    if not isinstance(payload, dict):
        return None
    status = payload.get("status")
    if _is_int(status) and status != 0:
        msg = payload.get("message") or payload.get("error") or f"osquery status {status}"
        return str(msg)
    if (
        "error" in payload
        and "rows" not in payload
        and "columns" not in payload
        and "profiles" not in payload
        and "host" not in payload
        and "hosts" not in payload
    ):
        return str(payload["error"])
    return None


def _extract_osquery_rows(payload: Any) -> tuple[list[dict[str, Any]] | None, str | None]:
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


def _extract_windows_hive_rows(
    payload: Any,
) -> tuple[list[dict[str, Any]] | None, str | None]:
    """Validate and extract profile entries from a synthetic Windows hive fixture."""
    if not isinstance(payload, dict):
        return None, "malformed hive: expected object payload"
    if payload.get("corrupt") is True or payload.get("truncated") is True:
        return None, "malformed hive: corrupt or truncated registry hive"
    if payload.get("hive_header") != HIVE_VALID_HEADER:
        return None, f"malformed hive: expected header {HIVE_VALID_HEADER!r}"
    profiles = payload.get("profiles")
    if not isinstance(profiles, list):
        return None, "malformed hive: profiles must be a list"
    for index, entry in enumerate(profiles):
        if not isinstance(entry, dict):
            return None, f"malformed hive: profiles[{index}] must be an object"
        sid = entry.get("sid")
        rid = entry.get("rid")
        if sid is not None and (not isinstance(sid, str) or not _SID_RE.fullmatch(sid)):
            return None, f"malformed hive: profiles[{index}].sid is invalid"
        if sid is None and _coerce_int(rid) is None:
            return None, f"malformed hive: profiles[{index}] missing valid sid or rid"
    return profiles, None


def observer_request_allowed(method: Any, path: Any) -> tuple[bool, str]:
    """Check whether a Fleet REST call respects the read-only Observer boundary."""
    if not isinstance(method, str) or method.upper() != "GET":
        return False, "only GET requests are permitted for Fleet Observer"
    if not isinstance(path, str) or not path.startswith(FLEET_API_PREFIX):
        return False, f"path must start with {FLEET_API_PREFIX!r}"
    if ".." in path or "://" in path:
        return False, "path traversal or external scheme is not allowed"
    return True, "allowed read-only Observer request"


def _classify_fleet_http_status(status_code: int) -> str:
    mapping = {
        401: REJECTED_AUTH,
        402: REJECTED_EDITION_GATED,
        403: REJECTED_PERMISSION,
        429: RETRYABLE_RUNTIME_ERROR,
        502: RETRYABLE_RUNTIME_ERROR,
        503: RETRYABLE_RUNTIME_ERROR,
        504: RETRYABLE_RUNTIME_ERROR,
    }
    return mapping.get(status_code, REJECTED_UNEXPECTED_RESULT)


def _summarize_rows(
    case_id: str,
    source: str,
    os_name: str,
    surface: str,
    rows: list[dict[str, Any]],
    *,
    include_identifiers: bool,
    approved_columns: tuple[str, ...],
) -> DiscoveryResult:
    if not rows:
        return DiscoveryResult(
            case_id=case_id,
            disposition=ACCEPTED_EMPTY,
            source=source,
            os=os_name,
            surface=surface,
            counts=_zero_counts(),
            total_accounts=0,
            redacted_fields=(),
            identifiers_emitted=False,
            scoped_records=(),
            detail="empty result set",
        )

    truncated = len(rows) > MAX_ROWS
    bounded = rows[:MAX_ROWS]
    counts = _zero_counts()
    redacted: set[str] = set()
    scoped_records: list[dict[str, Any]] = []
    approved_set = set(approved_columns) if include_identifiers else set()

    for row in bounded:
        category = classify_account_record(row, os_name)
        counts[category] += 1
        scoped_row: dict[str, Any] = {"category": category}
        for raw_key, raw_val in row.items():
            key_lower = str(raw_key).lower()
            if key_lower in ACCOUNT_SECRET_FIELDS:
                redacted.add(key_lower)
                continue
            if include_identifiers and key_lower in approved_set:
                scoped_row[key_lower] = raw_val
            elif key_lower in PERSONAL_IDENTIFIER_FIELDS:
                redacted.add(key_lower)
        if include_identifiers:
            scoped_records.append(scoped_row)

    reasons: list[str] = []
    if counts["unknown"] > 0:
        reasons.append(f"unknown_classification:{counts['unknown']}")
    if truncated:
        reasons.append("row_limit")
    disposition = ACCEPTED_PARTIAL if reasons else ACCEPTED
    return DiscoveryResult(
        case_id=case_id,
        disposition=disposition,
        source=source,
        os=os_name,
        surface=surface,
        counts=counts,
        total_accounts=sum(counts.values()),
        redacted_fields=tuple(sorted(redacted)),
        identifiers_emitted=bool(include_identifiers and scoped_records),
        scoped_records=tuple(scoped_records) if include_identifiers else (),
        detail="; ".join(reasons) or None,
    )


def collect(case: Mapping[str, Any]) -> DiscoveryResult:
    """Evaluate one synthetic user-account-discovery case fail-closed."""
    case_id = str(case.get("id", ""))
    source = str(case.get("source", ""))
    os_name = case.get("os")
    request = case.get("request") if isinstance(case.get("request"), dict) else {}

    surface_hint = (
        str(request.get("hive_path", "ProfileList"))
        if source == "windows-hive"
        else str(request.get("path", "fleet-rest"))
        if source == "fleet-rest"
        else "users"
    )

    def _refuse(disposition: str, detail: str, surface: str = surface_hint) -> DiscoveryResult:
        return DiscoveryResult(
            case_id=case_id,
            disposition=disposition,
            source=source,
            os=os_name if isinstance(os_name, str) else None,
            surface=surface,
            counts=_zero_counts(),
            total_accounts=0,
            redacted_fields=(),
            identifiers_emitted=False,
            scoped_records=(),
            detail=detail,
        )

    # Gate 1: Optional opt-in & Phase 1 passive inventory gate
    if case.get("opt_in") is not True:
        return _refuse(NOT_COLLECTED, "local-user discovery is disabled by default (opt-in required)")
    if case.get("phase1_gate_passed") is not True:
        return _refuse(NOT_COLLECTED, "phase 1 passive inventory gate has not passed")

    # Gate 2: Privacy minimization & separate scoped approval check
    include_identifiers = case.get("include_identifiers") is True
    approved_columns: tuple[str, ...] = ()
    if include_identifiers:
        valid_approval, approved_columns, approval_err = _validate_scoped_approval(
            case.get("scoped_approval")
        )
        if not valid_approval:
            assert approval_err is not None
            if "secret" in approval_err:
                return _refuse(REJECTED_RESTRICTED_COLUMN, approval_err)
            return _refuse(REJECTED_UNAPPROVED_SCOPE, approval_err)

    payload = case.get("recorded")

    if source == "osquery-table":
        if not isinstance(os_name, str) or not os_name.strip():
            return _refuse(NOT_YET_VERIFIED, "operating system is required")
        decision, table, _, sql_detail = _evaluate_users_sql(
            request.get("query"),
            os_name,
            include_identifiers=include_identifiers,
            approved_columns=approved_columns,
        )
        surface = table or "users"
        if decision != ACCEPTED:
            return _refuse(decision, sql_detail, surface=surface)
        err = _payload_error(payload)
        if err is not None:
            return _refuse(classify_osquery_error(err), _sanitize(err), surface=surface)
        rows, malformed = _extract_osquery_rows(payload)
        if rows is None:
            return _refuse(REJECTED_UNEXPECTED_RESULT, malformed or "malformed payload", surface=surface)
        return _summarize_rows(
            case_id,
            source,
            os_name.lower(),
            surface,
            rows,
            include_identifiers=include_identifiers,
            approved_columns=approved_columns,
        )

    if source == "windows-hive":
        os_disp, os_detail = _check_os_support(source, os_name)
        if os_disp is not None:
            return _refuse(os_disp, os_detail or "unsupported OS", surface="ProfileList")
        assert isinstance(os_name, str)
        # Check OS permission / error status BEFORE attempting to parse hive structure
        err = _payload_error(payload)
        if err is not None:
            return _refuse(classify_osquery_error(err), _sanitize(err), surface="ProfileList")
        rows, hive_err = _extract_windows_hive_rows(payload)
        if rows is None:
            return _refuse(REJECTED_MALFORMED_HIVE, hive_err or "malformed hive", surface="ProfileList")
        return _summarize_rows(
            case_id,
            source,
            os_name.lower(),
            "ProfileList",
            rows,
            include_identifiers=include_identifiers,
            approved_columns=approved_columns,
        )

    if source == "fleet-rest":
        method = request.get("method")
        path = request.get("path")
        ok, boundary_msg = observer_request_allowed(method, path)
        if not ok:
            return _refuse(PROHIBITED_WRITE, boundary_msg, surface=str(path or "fleet-rest"))
        assert isinstance(path, str)
        edition = case.get("edition")
        if edition == "free" and ("team_id=" in path or "/teams" in path):
            return _refuse(
                REJECTED_EDITION_GATED,
                "team-scoped Fleet endpoints require Fleet Premium",
                surface=path,
            )
        os_disp, os_detail = _check_os_support(source, os_name)
        if os_disp is not None:
            return _refuse(os_disp, os_detail or "unsupported OS", surface=path)
        assert isinstance(os_name, str)
        if not isinstance(payload, dict):
            return _refuse(REJECTED_UNEXPECTED_RESULT, "expected mock REST response object", surface=path)
        status_code = payload.get("status_code")
        if not _is_int(status_code):
            return _refuse(REJECTED_UNEXPECTED_RESULT, "missing integer HTTP status_code", surface=path)
        if status_code != 200:
            return _refuse(
                _classify_fleet_http_status(status_code),
                _sanitize(payload.get("error") or f"HTTP {status_code}"),
                surface=path,
            )
        body = payload.get("body")
        if not isinstance(body, dict):
            return _refuse(REJECTED_UNEXPECTED_RESULT, "HTTP 200 response missing body object", surface=path)
        if "host" in body and isinstance(body["host"], dict):
            users = body["host"].get("users")
        elif "hosts" in body and isinstance(body["hosts"], list):
            users = []
            for host in body["hosts"]:
                if not isinstance(host, dict) or not isinstance(host.get("users"), list):
                    return _refuse(REJECTED_UNEXPECTED_RESULT, "host entry missing users list", surface=path)
                users.extend(host["users"])
        else:
            return _refuse(REJECTED_UNEXPECTED_RESULT, "response missing host.users or hosts", surface=path)
        if not isinstance(users, list) or not all(isinstance(u, dict) for u in users):
            return _refuse(REJECTED_UNEXPECTED_RESULT, "users must be a list of objects", surface=path)
        return _summarize_rows(
            case_id,
            source,
            os_name.lower(),
            path,
            users,
            include_identifiers=include_identifiers,
            approved_columns=approved_columns,
        )

    return _refuse(REJECTED_UNEXPECTED_RESULT, f"unknown source {source!r}")


def replay(fixture: Mapping[str, Any]) -> tuple[DiscoveryResult, ...]:
    """Replay every case in a validated fixture."""
    return tuple(collect(case) for case in fixture["cases"])


def build_observation(
    result: DiscoveryResult,
    *,
    source_id: str,
    device_id: str,
    observation_id: str,
    observed_at: str,
    ingested_at: str,
    collector_version: str,
) -> dict[str, Any]:
    """Wrap one collected account-category summary in UAD observation envelope v1.

    All unit-specific user discovery outputs remain in ``user_data`` with
    ``catalog_id = None`` and ``match_confidence = None``. Never emits personal
    identifiers or secrets in default privacy-minimized mode.
    """
    if result.disposition not in {ACCEPTED, ACCEPTED_EMPTY, ACCEPTED_PARTIAL}:
        raise UserDiscoveryError(
            f"case {result.case_id}: cannot build observation for refusal {result.disposition}"
        )
    if result.identifiers_emitted:
        raise UserDiscoveryError(
            f"case {result.case_id}: default observation envelope forbids identifier emission"
        )
    for name, value in (
        ("source_id", source_id),
        ("device_id", device_id),
        ("observation_id", observation_id),
    ):
        if not isinstance(value, str) or not _UUID_RE.fullmatch(value):
            raise UserDiscoveryError(f"{name} must be a lowercase UUID")
    for name, value in (
        ("observed_at", observed_at),
        ("ingested_at", ingested_at),
        ("collector_version", collector_version),
    ):
        if not isinstance(value, str) or not value:
            raise UserDiscoveryError(f"{name} must be a non-empty string")

    raw_summary = {
        "source": result.source,
        "os": result.os,
        "surface": result.surface,
        "row_count": result.total_accounts,
        "redacted_fields": list(result.redacted_fields),
        "identifiers_emitted": False,
    }
    normalized_summary = {
        "collection": "user_data",
        "record_type": "local_account_summary",
        "os": result.os,
        "counts": dict(result.counts),
        "total_accounts": result.total_accounts,
        "identifiers_emitted": False,
    }
    digest = hashlib.sha256(
        json.dumps(normalized_summary, sort_keys=True).encode("utf-8")
    ).hexdigest()[:16]

    if result.total_accounts > 0 and result.counts["unknown"] == result.total_accounts:
        quality_state = "unknown"
    elif result.disposition == ACCEPTED_PARTIAL or result.counts["unknown"] > 0:
        quality_state = "partial"
    else:
        quality_state = "observed"

    quality_reasons = (
        [result.detail]
        if result.detail and quality_state in {"partial", "unknown"}
        else []
    )

    return {
        "source_id": source_id,
        "source_record_id": f"{result.source}:users:{digest}",
        "device_id": device_id,
        "observation_id": observation_id,
        "observed_at": observed_at,
        "ingested_at": ingested_at,
        "schema_version": SCHEMA_VERSION,
        "collector_version": collector_version,
        "raw_value": raw_summary,
        "normalized_value": normalized_summary,
        "catalog_id": None,
        "match_confidence": None,
        "quality": {"state": quality_state, "reasons": quality_reasons},
    }


def render_capability_table() -> str:
    """Render the supported user-discovery surfaces as Markdown."""
    caps = capabilities()
    lines = [
        "| source | surface | spec path | platforms | permission | default columns |",
        "|---|---|---|---|---|---|",
    ]
    for entry in caps["surfaces"]:
        lines.append(
            "| `{source}` | `{surface}` | `{spec}` | {platforms} | {perm} | {cols} |".format(
                source=entry["source"],
                surface=entry["surface"],
                spec=entry["spec_path"],
                platforms=", ".join(entry["platforms"]),
                perm=entry["permission"],
                cols=", ".join(f"`{c}`" for c in entry["default_columns"]),
            )
        )
    return "\n".join(lines)


def render_case_table(fixture: Mapping[str, Any]) -> str:
    """Render the fixture cases and expected dispositions/counts as Markdown."""
    lines = [
        "| case | source | OS | opt-in | expected disposition | counts (sys/svc/reg/unk) | redacted fields |",
        "|---|---|---|---|---|---|---|",
    ]
    for case in fixture["cases"]:
        exp = case["expected"]
        c = exp["counts"]
        counts_str = f"{c['system']}/{c['service']}/{c['regular']}/{c['unknown']}"
        redacted = ", ".join(f"`{f}`" for f in exp["redacted_fields"]) or "none"
        lines.append(
            f"| `{case['id']}` | {case['source']} | {case['os'] or 'none'} | "
            f"{str(case['opt_in']).lower()} | {exp['disposition']} | {counts_str} | {redacted} |"
        )
    return "\n".join(lines)
