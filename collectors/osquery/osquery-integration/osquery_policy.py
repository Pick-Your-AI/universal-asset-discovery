"""Bounded read-only policy for the osquery inventory adapter.

Stdlib only (Python 3.12+). This module never executes SQL and never talks to
an osquery runtime: it decides whether an already-approved statement is inside
the allowlist and which columns may leave the host.

Pinned upstream: osquery 5.14.1
(https://github.com/osquery/osquery/tree/5.14.1/specs). osquery is licensed
Apache-2.0 OR GPL-2.0-only at the repository level
(third-party/notices/upstream-review.md). No upstream source is vendored here
and no license route is selected, so the two notice families stay separate
(see NOTICE.md).
"""

from __future__ import annotations

from dataclasses import dataclass
import re

OSQUERY_PIN = "5.14.1"
OSQUERY_SCHEMA_URL = "https://osquery.io/schema/"
UPSTREAM_LICENSE_EXPRESSION = "Apache-2.0 OR GPL-2.0-only"
SELECTED_LICENSE_ROUTE = None

MAX_ROWS = 1000
MAX_LIMIT = 1000
READ_ONLY_STATEMENTS = ("SELECT",)

ACCEPTED = "accepted"
NOT_COLLECTED = "not_collected"
UNSUPPORTED_FOR_OS = "unsupported_for_os"
NOT_YET_VERIFIED = "not-yet-verified"
REJECTED_QUERY_SHAPE = "rejected_query_shape"
REJECTED_RESTRICTED_COLUMN = "rejected_restricted_column"

KNOWN_RUNTIME_OSES = frozenset({"linux", "macos", "windows"})


@dataclass(frozen=True)
class TablePolicy:
    table: str
    spec_path: str
    platforms: frozenset[str]
    permission: str
    columns: frozenset[str]
    restricted: frozenset[str]


TABLE_POLICIES = {
    "system_info": TablePolicy(
        table="system_info",
        spec_path="specs/system_info.table",
        platforms=frozenset({"linux", "macos", "windows"}),
        permission="unprivileged",
        columns=frozenset(
            {
                "hostname",
                "uuid",
                "cpu_type",
                "cpu_subtype",
                "cpu_brand",
                "cpu_physical_cores",
                "cpu_logical_cores",
                "cpu_sockets",
                "cpu_microcode",
                "physical_memory",
                "hardware_vendor",
                "hardware_model",
                "hardware_version",
                "board_vendor",
                "board_model",
                "board_version",
                "computer_name",
                "local_hostname",
            }
        ),
        restricted=frozenset({"hardware_serial", "board_serial"}),
    ),
    "cpu_info": TablePolicy(
        table="cpu_info",
        spec_path="specs/cpu_info.table",
        platforms=frozenset({"linux", "macos", "windows"}),
        permission="unprivileged",
        columns=frozenset(
            {
                "device_id",
                "model",
                "manufacturer",
                "processor_type",
                "number_of_cores",
                "logical_processors",
                "address_width",
                "max_clock_speed",
                "socket_designation",
            }
        ),
        restricted=frozenset(),
    ),
    "pci_devices": TablePolicy(
        table="pci_devices",
        spec_path="specs/posix/pci_devices.table",
        platforms=frozenset({"linux", "macos"}),
        permission="unprivileged",
        columns=frozenset(
            {
                "pci_slot",
                "pci_class",
                "driver",
                "vendor",
                "vendor_id",
                "model",
                "model_id",
                "pci_class_id",
                "pci_subclass_id",
                "pci_subclass",
                "subsystem_vendor_id",
                "subsystem_vendor",
                "subsystem_model_id",
                "subsystem_model",
            }
        ),
        restricted=frozenset(),
    ),
    "deb_packages": TablePolicy(
        table="deb_packages",
        spec_path="specs/linux/deb_packages.table",
        platforms=frozenset({"linux"}),
        permission="unprivileged",
        columns=frozenset(
            {"name", "version", "source", "size", "arch", "revision", "status"}
        ),
        restricted=frozenset(),
    ),
    "rpm_packages": TablePolicy(
        table="rpm_packages",
        spec_path="specs/linux/rpm_packages.table",
        platforms=frozenset({"linux"}),
        permission="unprivileged",
        columns=frozenset(
            {
                "name",
                "version",
                "release",
                "source",
                "size",
                "arch",
                "epoch",
                "install_time",
                "vendor",
            }
        ),
        restricted=frozenset(),
    ),
    "apps": TablePolicy(
        table="apps",
        spec_path="specs/darwin/apps.table",
        platforms=frozenset({"macos"}),
        permission="unprivileged",
        columns=frozenset(
            {
                "name",
                "path",
                "bundle_executable",
                "bundle_identifier",
                "bundle_name",
                "bundle_short_version",
                "bundle_version",
                "bundle_package_type",
                "display_name",
                "minimum_system_version",
                "category",
                "development_region",
            }
        ),
        restricted=frozenset({"environment"}),
    ),
    "programs": TablePolicy(
        table="programs",
        spec_path="specs/windows/programs.table",
        platforms=frozenset({"windows"}),
        permission="unprivileged",
        columns=frozenset(
            {
                "name",
                "version",
                "install_location",
                "install_source",
                "language",
                "publisher",
                "install_date",
            }
        ),
        restricted=frozenset({"identifying_number", "uninstall_string"}),
    ),
}

DEFERRED_TABLES = {
    "alf": "privileged macOS firewall state, outside inventory scope",
    "listening_ports": "process attribution needs root or SYSTEM",
    "processes": "privileged and outside static inventory scope",
    "suid_bin": "privileged file scan, outside inventory scope",
}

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


@dataclass(frozen=True)
class QueryDecision:
    disposition: str
    table: str | None
    columns: tuple[str, ...]
    detail: str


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


def evaluate_query(sql: object, os_name: str | None = None) -> QueryDecision:
    """Return the policy decision for one candidate read statement.

    The policy is lexical and conservative: it is defense in depth around an
    approved pack, not a SQL parser. Anything it cannot prove safe is rejected.
    """
    if not isinstance(sql, str) or not sql.strip():
        return _reject("query must be a non-empty string")
    if "\x00" in sql:
        return _reject("query contains a NUL byte")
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
    if table in DEFERRED_TABLES:
        return QueryDecision(
            NOT_COLLECTED,
            table,
            (),
            f"table {table!r} is deferred: {DEFERRED_TABLES[table]}",
        )
    table_policy = TABLE_POLICIES.get(table)
    if table_policy is None:
        return _reject(f"table {table!r} is not in the allowlist", table)

    os_decision = _check_os(table, table_policy.platforms, os_name)
    if os_decision is not None:
        return os_decision

    limit = match.group("limit")
    if limit is not None:
        if int(limit) < 1 or int(limit) > MAX_LIMIT:
            return _reject(f"LIMIT {limit} must be between 1 and {MAX_LIMIT}", table)

    columns = []
    seen = set()
    for part in match.group("columns").split(","):
        column_match = _COLUMN.fullmatch(part.strip())
        if column_match is None:
            return _reject("each projected column must be a bare column name", table)
        column = column_match.group("column").lower()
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
    return QueryDecision(
        ACCEPTED, table, tuple(columns), "approved read-only statement"
    )


def capabilities() -> dict:
    """Return the explicit, JSON-serializable capability surface."""
    return {
        "osquery_version": OSQUERY_PIN,
        "schema_url": OSQUERY_SCHEMA_URL,
        "license_expression": UPSTREAM_LICENSE_EXPRESSION,
        "selected_license_route": SELECTED_LICENSE_ROUTE,
        "read_only": True,
        "statements": list(READ_ONLY_STATEMENTS),
        "max_rows": MAX_ROWS,
        "max_limit": MAX_LIMIT,
        "tables": [
            {
                "table": table_policy.table,
                "spec_path": table_policy.spec_path,
                "platforms": sorted(table_policy.platforms),
                "permission": table_policy.permission,
                "columns": sorted(table_policy.columns),
                "restricted": sorted(table_policy.restricted),
            }
            for table_policy in TABLE_POLICIES.values()
        ],
        "deferred_tables": [
            {"table": table, "reason": reason}
            for table, reason in sorted(DEFERRED_TABLES.items())
        ],
    }
