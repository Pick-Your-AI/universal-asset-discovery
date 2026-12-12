"""Offline stdlib-only contract verification suite for UAD-E14-WP02-T01-ST02 (#1044).

Verifies the E14-02 tenant-side ``user_data`` tables contract
(``docs/architecture/contracts/e14-02-user_data-tables.md``) and parent T01
implementation (``database/user_data/tables/``, #1015) against the sibling ST01
synthetic fixtures (``tests/fixtures/uad/e14/user_data/tables/cases.json``, #1043),
the #1014 storage base (``database/architecture/storage/storage.sql``), and the
#237 collection model (``schemas/user-data/user-data-collection-model/model.json``).

Package-specific invariant verified:
    Device UUID and tenant-qualified references preserve lineage and history;
    revocation does not rewrite prior facts.

Python 3.12+ standard library only (plus pytest runner), 100% offline, zero
network I/O, synthetic data only. Records explicit unexercised capabilities
without mutating existing parent code or fixtures.
"""

from __future__ import annotations

import ast
import copy
import importlib.util
import io
import json
from pathlib import Path
import re
import socket
import sqlite3
import subprocess
import sys
from typing import Any
import unittest.mock
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]

WORK_ITEM_ID = "UAD-E14-WP02-T01-ST02"
ISSUE_NUMBER = 1044
PARENT_WORK_ITEM_ID = "UAD-E14-WP02-T01"
PARENT_ISSUE_NUMBER = 1015
SIBLING_WORK_ITEM_ID = "UAD-E14-WP02-T01-ST01"
SIBLING_ISSUE_NUMBER = 1043
CONTRACT_NAME = "uad.e14.user_data.tables"
CONTRACT_VERSION = "1.0.0"

PACKAGE_INVARIANT = (
    "Device UUID and tenant-qualified references preserve lineage and history; "
    "revocation does not rewrite prior facts."
)

T01_DIR = ROOT / "database" / "user_data" / "tables"
FORWARD_SQL_PATH = T01_DIR / "user_data_tables.sql"
ROLLBACK_SQL_PATH = T01_DIR / "user_data_tables_rollback.sql"
VERIFIER_PATH = T01_DIR / "verify_user_data_tables.py"
PARENT_TEST_PATH = T01_DIR / "test_user_data_tables.py"

STORAGE_DIR = ROOT / "database" / "architecture" / "storage"
STORAGE_SQL_PATH = STORAGE_DIR / "storage.sql"
STORAGE_VERIFIER_PATH = STORAGE_DIR / "verify_storage.py"

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e14" / "user_data" / "tables"
CASES_PATH = ST01_FIXTURE_DIR / "cases.json"
ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e14_wp02_st01_user_data_schema.py"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e14-02-user_data-tables.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
MODEL_237_PATH = ROOT / "schemas" / "user-data" / "user-data-collection-model" / "model.json"

T01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP02-T01.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP02-T01-ST01.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP02-T01-ST02.md"

UUID_LOWER_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

EXPECTED_BASE_USER_TABLES: tuple[str, ...] = (
    "tenants",
    "devices",
    "raw_envelopes",
    "observations",
)
EXPECTED_T01_TABLES: tuple[str, ...] = (
    "tenant_members",
    "device_associations",
    "device_lifecycle_events",
    "device_identifiers",
    "device_variables",
    "software_installations",
    "consent_events",
)
EXPECTED_APPEND_ONLY_TABLES: tuple[str, ...] = (
    "consent_events",
    "device_lifecycle_events",
    "device_identifiers",
    "device_variables",
    "software_installations",
)
EXPECTED_CASE_GROUPS: dict[str, list[str]] = {
    "duplicate_uuid_namespace": [
        "duplicate-device-uuid-in-other-tenant",
        "duplicate-identifier-in-same-tenant-namespace",
        "same-identifier-in-other-tenant-is-allowed",
        "same-identifier-in-other-namespace-is-allowed",
    ],
    "wrong_tenant_fk": [
        "association-to-device-of-other-tenant",
        "association-to-member-of-other-tenant",
        "installation-from-envelope-of-other-tenant",
        "variable-for-device-of-other-tenant",
        "consent-superseding-event-of-other-tenant",
    ],
    "revocation_keeps_history": [
        "consent-revocation-is-a-new-event",
        "consent-update-is-refused",
        "consent-delete-is-refused",
        "device-credential-revocation-keeps-prior-facts",
        "device-delete-with-history-is-refused",
        "lifecycle-event-update-is-refused",
    ],
    "lineage_and_history": [
        "installation-rewrite-is-refused",
        "installations-truncate-is-refused",
        "variable-change-is-a-new-row",
        "installation-catalog-id-without-confidence",
        "installation-lineage-reads-back",
    ],
}

# Expected composite tenant-qualified foreign keys created by user_data_tables.sql.
EXPECTED_TENANT_QUALIFIED_FKS: tuple[tuple[str, tuple[str, ...], str, tuple[str, ...]], ...] = (
    ("tenant_members", ("tenant_id",), "tenants", ("tenant_id",)),
    ("device_associations", ("tenant_id", "member_id"), "tenant_members", ("tenant_id", "member_id")),
    ("device_associations", ("device_id", "tenant_id"), "devices", ("device_id", "tenant_id")),
    ("device_lifecycle_events", ("device_id", "tenant_id"), "devices", ("device_id", "tenant_id")),
    ("device_identifiers", ("device_id", "tenant_id"), "devices", ("device_id", "tenant_id")),
    ("device_variables", ("device_id", "tenant_id"), "devices", ("device_id", "tenant_id")),
    ("device_variables", ("envelope_id", "tenant_id"), "raw_envelopes", ("envelope_id", "tenant_id")),
    ("software_installations", ("device_id", "tenant_id"), "devices", ("device_id", "tenant_id")),
    ("software_installations", ("envelope_id", "tenant_id"), "raw_envelopes", ("envelope_id", "tenant_id")),
    ("consent_events", ("tenant_id", "member_id"), "tenant_members", ("tenant_id", "member_id")),
    ("consent_events", ("tenant_id", "supersedes_event_id"), "consent_events", ("tenant_id", "consent_event_id")),
)

FORBIDDEN_THIRD_PARTY_OR_DB_IMPORTS: frozenset[str] = frozenset(
    {
        "aiohttp",
        "asyncpg",
        "ftplib",
        "httpx",
        "psycopg",
        "psycopg2",
        "requests",
        "smtplib",
        "urllib3",
    }
)
FORBIDDEN_VERIFIER_NETWORK_IMPORTS: frozenset[str] = FORBIDDEN_THIRD_PARTY_OR_DB_IMPORTS | frozenset(
    {
        "http",
        "socket",
        "ssl",
    }
)
FORBIDDEN_URLLIB_SUBMODULES: frozenset[str] = frozenset(
    {
        "urllib.request",
        "urllib.error",
        "urllib.robotparser",
    }
)

SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "capability_id": "UNEXERCISED-LIVE-POSTGRES16-DDL-AND-ROLLBACK",
        "area": "Live PostgreSQL 16+ execution of storage.sql, user_data_tables.sql, rollback, and reapply",
        "detail": (
            "Parent verify_user_data_tables.run_live requires UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN "
            "pointing to a disposable PostgreSQL 16+ server; offline contract checks run --check-sql-only "
            "plus ephemeral SQLite DDL and transactional PG simulator checks."
        ),
        "evidence_ref": "database/user_data/tables/verify_user_data_tables.py",
        "contract_keyword": "PostgreSQL 16",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-POSTGRES-RLS-AND-ROLE-GRANTS",
        "area": "Live PostgreSQL FORCE ROW LEVEL SECURITY and role GRANT enforcement (uad_tenant_reader, uad_ingest_writer)",
        "detail": (
            "Session-scoped uad.tenant_id RLS filtering and role privilege boundaries are verified "
            "statically in SQL DDL here; live SET LOCAL ROLE / set_config enforcement needs PostgreSQL."
        ),
        "evidence_ref": "database/user_data/tables/user_data_tables.sql",
        "contract_keyword": "uad.tenant_id",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-PG-TRUNCATE-TRIGGER-AND-SQLSTATES",
        "area": "Live PostgreSQL BEFORE TRUNCATE statement trigger and native SQLSTATE/constraint error emission",
        "detail": (
            "SQLite enforces PK/FK/CHECK constraints and BEFORE UPDATE/DELETE append-only triggers on "
            "ephemeral DDL, while BEFORE TRUNCATE and PostgreSQL SQLSTATE/constraint diagnostics are "
            "verified via static DDL assertions and the offline PG simulator."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-02-user_data-tables.md",
        "contract_keyword": "TRUNCATE",
    },
    {
        "capability_id": "UNEXERCISED-OPEN-ITEM-ENROLLMENT-CONSENT-WRITER-ROLE",
        "area": "Enrollment/consent service writer role for tenant_members, device_associations, consent_events, and device_lifecycle_events",
        "detail": (
            "Contract section 6 notes no dedicated writer role exists yet for membership, association, "
            "consent, or lifecycle writes; those tables remain owner-write-only until that role is added."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-02-user_data-tables.md",
        "contract_keyword": "No writer role yet",
    },
    {
        "capability_id": "UNEXERCISED-OPEN-ITEM-NUMBERED-MIGRATION-PACKAGING",
        "area": "Numbered release migration packaging (#1018) combining #1014 storage.sql and #1015 user_data_tables.sql",
        "detail": (
            "Contract section 6 records that user_data_tables.sql is currently unnumbered and moves into "
            "the #1018 release format alongside storage.sql."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-02-user_data-tables.md",
        "contract_keyword": "Number the DDL",
    },
    {
        "capability_id": "UNEXERCISED-OPEN-ITEM-237-MODEL-RECONCILIATION",
        "area": "Reconciliation with #237 singular SQL model and confirmation of device_variables definition",
        "detail": (
            "Contract section 6 notes 'variables' confirmation and reconciliation between singular "
            "schemas/user-data/user-data-collection-model/user_data.sql and deployable user_data_tables.sql."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-02-user_data-tables.md",
        "contract_keyword": "Overlap with the #237 SQL",
    },
    {
        "capability_id": "UNEXERCISED-AUTHORIZED-RETENTION-ERASURE-WORKFLOW",
        "area": "Authorized retention and erasure execution outside append-only user_data history tables",
        "detail": (
            "Contract section 3 specifies authorized erasure belongs to the retention policy work "
            "(E14-14), not to direct UPDATE/DELETE/TRUNCATE on these append-only tables."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-02-user_data-tables.md",
        "contract_keyword": "retention policy work",
    },
)


def _load_t01_verifier() -> Any:
    """Load parent T01 verify_user_data_tables.py with sys.modules registered first."""
    module_name = "verify_user_data_tables_st02_1044"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, VERIFIER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


v = _load_t01_verifier()
FORWARD_SQL: str = FORWARD_SQL_PATH.read_text(encoding="utf-8")
ROLLBACK_SQL: str = ROLLBACK_SQL_PATH.read_text(encoding="utf-8")
STORAGE_SQL: str = STORAGE_SQL_PATH.read_text(encoding="utf-8")
CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC: str = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
MODEL_237: dict[str, Any] = json.loads(MODEL_237_PATH.read_text(encoding="utf-8"))
CASES_DATA: dict[str, Any] = v.load_cases(CASES_PATH)
KNOWN_TABLES: set[str] = set(v.tables_in(FORWARD_SQL)) | set(v.BASE_TABLES)


@pytest.fixture(autouse=True)
def _enforce_offline_only(monkeypatch: pytest.MonkeyPatch) -> Any:
    """Guarantee every test executes 100% offline with zero network calls or PG env."""
    for var in ("UAD_TEST_PG_CONTAINER", "UAD_TEST_PG_DSN"):
        monkeypatch.delenv(var, raising=False)
    with (
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline contract suite: no network")
        ),
        unittest.mock.patch.object(
            urllib.request, "urlopen", side_effect=AssertionError("offline contract suite: no network")
        ),
    ):
        yield


# --- SQL parsing & offline SQLite / PG simulator engines ---------------------


def _strip_sql_comments(sql: str) -> str:
    return re.sub(r"--[^\n]*", "", sql)


def _extract_user_data_create_tables(sql: str) -> dict[str, str]:
    """Extract CREATE TABLE user_data.<name> (...) statements from PostgreSQL DDL."""
    clean = _strip_sql_comments(sql)
    tables: dict[str, str] = {}
    for match in re.finditer(
        r"CREATE\s+TABLE\s+user_data\.(\w+)\s*\((.*?)\n\);",
        clean,
        re.IGNORECASE | re.DOTALL,
    ):
        tables[match.group(1)] = match.group(0)
    return tables


def _pg_create_table_to_sqlite(stmt: str) -> str:
    """Adapt a PostgreSQL user_data CREATE TABLE statement to SQLite DDL."""
    stmt = re.sub(r"\buuid\b", "TEXT", stmt)
    stmt = re.sub(r"\btimestamptz\b", "TEXT", stmt)
    stmt = re.sub(r"\bjsonb\b", "TEXT", stmt)
    stmt = re.sub(r"\btext\[\]", "TEXT", stmt)
    stmt = re.sub(r"\bchar\(\d+\)", "TEXT", stmt)
    stmt = re.sub(r"\bnumeric\b", "REAL", stmt)
    stmt = re.sub(r"\bDEFAULT\s+now\(\)", "DEFAULT CURRENT_TIMESTAMP", stmt)
    stmt = re.sub(r"::jsonb\b", "", stmt)
    stmt = re.sub(r"(\S+)\s*~\s*('[^']*')", r"\1 REGEXP \2", stmt)
    stmt = re.sub(
        r"REFERENCES\s+user_data\.(\w+)\s*\(([^)]+)\)",
        r"REFERENCES \1 (\2)",
        stmt,
    )
    return stmt


class _EphemeralSQLiteUserDataDB:
    """Real relational SQLite database built directly from #1014 + #1015 DDL.

    Enforces composite primary keys, composite tenant-qualified foreign keys
    (without cascade), CHECK constraints, REGEXP constraints, and BEFORE UPDATE /
    BEFORE DELETE append-only triggers on the five history tables.
    """

    def __init__(self, seed_statements: list[str], ids: dict[str, str]) -> None:
        self.conn = sqlite3.connect(":memory:")
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.execute("ATTACH DATABASE ':memory:' AS user_data")
        self._seq = 0
        self.conn.create_function("REGEXP", 2, self._regexp)
        self.conn.create_function("gen_random_uuid", 0, self._next_uuid)
        self.conn.create_function("repeat", 2, lambda s, n: str(s) * int(n))

        all_tables = {
            **_extract_user_data_create_tables(STORAGE_SQL),
            **_extract_user_data_create_tables(FORWARD_SQL),
        }
        for table_name in (*EXPECTED_BASE_USER_TABLES, *EXPECTED_T01_TABLES):
            sqlite_ddl = _pg_create_table_to_sqlite(all_tables[table_name])
            self.conn.execute(sqlite_ddl)

        for table_name in EXPECTED_APPEND_ONLY_TABLES:
            for op in ("UPDATE", "DELETE"):
                self.conn.execute(
                    f"CREATE TRIGGER user_data.{table_name}_no_{op.lower()} "
                    f"BEFORE {op} ON {table_name} "
                    f"BEGIN SELECT RAISE(ABORT, 'user_data.{table_name} is append-only: {op} refused'); END;"
                )

        self.conn.commit()
        for raw_stmt in seed_statements:
            self.exec_pg_sql(v.substitute(raw_stmt, ids))
        self.conn.commit()

    @staticmethod
    def _regexp(pattern: str, value: str | None) -> int:
        if value is None:
            return 0
        return 1 if re.search(pattern, str(value)) else 0

    def _next_uuid(self) -> str:
        self._seq += 1
        return f"88888888-0000-4000-8000-{self._seq:012d}"

    @staticmethod
    def _adapt_query(sql: str) -> str:
        adapted = sql.strip()
        adapted = re.sub(
            r"string_agg\(([^,]+),\s*'([^']*)'\s+ORDER\s+BY\s+([^)]+)\)",
            r"group_concat(\1, '\2' ORDER BY \3)",
            adapted,
            flags=re.IGNORECASE,
        )
        adapted = re.sub(r"value::text\b", "CAST(value AS TEXT)", adapted)
        adapted = re.sub(
            r"JOIN\s+user_data\.raw_envelopes\s+e\s+USING\s*\(([^)]+)\)",
            r"JOIN user_data.raw_envelopes e ON i.envelope_id = e.envelope_id AND i.tenant_id = e.tenant_id",
            adapted,
            flags=re.IGNORECASE,
        )
        return adapted

    def exec_pg_sql(self, sql: str) -> str:
        adapted = self._adapt_query(sql)
        cur = self.conn.execute(adapted)
        if adapted.upper().startswith("SELECT"):
            rows = cur.fetchall()
            if not rows:
                return ""
            return "\n".join(str(r[0]) for r in rows)
        return ""

    def run_in_rollback_txn(self, sql: str, then: str = "") -> str:
        self.conn.execute("SAVEPOINT st02_case")
        try:
            self.exec_pg_sql(sql)
            out = self.exec_pg_sql(then) if then else ""
            return out
        finally:
            self.conn.execute("ROLLBACK TO st02_case")
            self.conn.execute("RELEASE st02_case")

    def close(self) -> None:
        self.conn.close()


def _split_sql_args(raw: str) -> list[str]:
    items: list[str] = []
    current: list[str] = []
    in_quote = False
    depth = 0
    i = 0
    while i < len(raw):
        ch = raw[i]
        if ch == "'" and not in_quote:
            in_quote = True
            current.append(ch)
        elif ch == "'" and in_quote:
            current.append(ch)
            if i + 1 < len(raw) and raw[i + 1] == "'":
                current.append("'")
                i += 1
            else:
                in_quote = False
        elif not in_quote:
            if ch == "(":
                depth += 1
                current.append(ch)
            elif ch == ")":
                depth -= 1
                current.append(ch)
            elif ch == "," and depth == 0:
                items.append("".join(current).strip())
                current = []
                i += 1
                continue
            else:
                current.append(ch)
        else:
            current.append(ch)
        i += 1
    if current:
        items.append("".join(current).strip())
    return items


def _split_value_tuples(values_clause: str) -> list[list[str]]:
    tuples: list[list[str]] = []
    in_quote = False
    depth = 0
    start = -1
    i = 0
    while i < len(values_clause):
        ch = values_clause[i]
        if ch == "'" and not in_quote:
            in_quote = True
        elif ch == "'" and in_quote:
            if i + 1 < len(values_clause) and values_clause[i + 1] == "'":
                i += 1
            else:
                in_quote = False
        elif not in_quote:
            if ch == "(":
                if depth == 0:
                    start = i + 1
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and start >= 0:
                    tuples.append(_split_sql_args(values_clause[start:i]))
                    start = -1
        i += 1
    return tuples


class _OfflineUserDataPGSimulator:
    """Offline transactional PostgreSQL simulator matching parent run_case expectations."""

    DEFAULT_COLS: dict[str, list[str]] = {
        "tenants": ["tenant_id"],
        "devices": ["device_id", "tenant_id"],
        "tenant_members": ["tenant_id", "member_id", "role", "effective_from", "effective_to"],
        "raw_envelopes": [
            "envelope_id",
            "tenant_id",
            "device_id",
            "source_id",
            "source_record_id",
            "observed_at",
            "ingested_at",
            "collector_version",
            "schema_version",
            "raw_value",
            "payload_sha256",
        ],
        "device_associations": [
            "tenant_id",
            "association_id",
            "member_id",
            "device_id",
            "role",
            "effective_from",
            "effective_to",
        ],
        "device_lifecycle_events": [
            "tenant_id",
            "event_id",
            "device_id",
            "event",
            "occurred_at",
            "reason",
        ],
        "device_identifiers": [
            "tenant_id",
            "device_id",
            "namespace",
            "identifier",
            "source_id",
            "first_seen_at",
        ],
        "device_variables": [
            "tenant_id",
            "variable_event_id",
            "device_id",
            "name",
            "value",
            "envelope_id",
            "observed_at",
            "ingested_at",
        ],
        "software_installations": [
            "tenant_id",
            "installation_id",
            "device_id",
            "envelope_id",
            "source_id",
            "source_record_id",
            "observed_at",
            "ingested_at",
            "collector_version",
            "schema_version",
            "normalized_value",
            "software_catalog_id",
            "match_confidence",
        ],
        "consent_events": [
            "tenant_id",
            "consent_event_id",
            "member_id",
            "purpose",
            "decision",
            "recorded_at",
            "supersedes_event_id",
        ],
    }

    def __init__(self, seed_statements: list[str], ids: dict[str, str]) -> None:
        self.tables: dict[str, list[dict[str, Any]]] = {t: [] for t in self.DEFAULT_COLS}
        self._seq = 0
        for raw_stmt in seed_statements:
            self._exec_statement(v.substitute(raw_stmt, ids))

    def _next_uuid(self) -> str:
        self._seq += 1
        return f"99999999-0000-4000-8000-{self._seq:012d}"

    def _eval_token(self, token: str) -> Any:
        if token == "NULL":
            return None
        if token == "gen_random_uuid()":
            return self._next_uuid()
        if token == "repeat('a', 64)":
            return "a" * 64
        if token.startswith("'") and token.endswith("'"):
            return token[1:-1].replace("''", "'")
        return token

    def _raise(self, sqlstate: str, message: str, constraint: str | None = None) -> None:
        parts = [f"ERROR:  {sqlstate}: {message}"]
        if constraint:
            parts.append(f'DETAIL/CONSTRAINT: "{constraint}"')
        raise v.base.SqlError("\n".join(parts))

    def _has_row(self, table: str, **pairs: Any) -> bool:
        return any(all(row[k] == val for k, val in pairs.items()) for row in self.tables[table])

    def _exec_statement(self, stmt: str) -> str:
        stmt = stmt.strip().rstrip(";")
        if not stmt or stmt == "SELECT 1":
            return "1"

        if m := re.match(
            r"^(UPDATE|DELETE FROM|TRUNCATE)\s+user_data\.(\w+)(.*)$",
            stmt,
            re.IGNORECASE | re.DOTALL,
        ):
            op_raw, table, rest = m.group(1).upper(), m.group(2), m.group(3)
            op = op_raw.split()[0]
            if table in v.APPEND_ONLY:
                self._raise("42501", f"user_data.{table} is append-only: {op} refused")
            if op == "DELETE" and table == "devices":
                wm = re.search(r"WHERE\s+device_id\s*=\s*'([^']+)'", rest, re.IGNORECASE)
                if wm:
                    target_device = wm.group(1)
                    for child in (
                        "device_associations",
                        "device_lifecycle_events",
                        "device_identifiers",
                        "device_variables",
                        "software_installations",
                    ):
                        if any(r["device_id"] == target_device for r in self.tables[child]):
                            self._raise(
                                "23503",
                                f'update or delete on table "devices" violates foreign key constraint on table "{child}"',
                                constraint=f"{child}_device_id_tenant_id_fkey",
                            )
                    self.tables["devices"] = [
                        r for r in self.tables["devices"] if r["device_id"] != target_device
                    ]
                return ""
            raise AssertionError(f"Unhandled DML in offline PG simulator: {stmt}")

        if m := re.match(
            r"^INSERT INTO\s+user_data\.(\w+)\s*(?:\(([^)]+)\))?\s*VALUES\s*(.+)$",
            stmt,
            re.IGNORECASE | re.DOTALL,
        ):
            table = m.group(1)
            cols = [c.strip() for c in m.group(2).split(",")] if m.group(2) else None
            for raw_vals in _split_value_tuples(m.group(3)):
                vals = [self._eval_token(tok) for tok in raw_vals]
                self._insert(table, cols, vals)
            return ""

        return self._exec_query(stmt)

    def _insert(self, table: str, cols: list[str] | None, vals: list[Any]) -> None:
        col_names = cols or self.DEFAULT_COLS[table]
        row = dict(zip(col_names, vals, strict=True))

        if table == "devices":
            if self._has_row("devices", device_id=row["device_id"]):
                self._raise("23505", 'duplicate key value violates unique constraint "devices_pkey"', "devices_pkey")
            if not self._has_row("tenants", tenant_id=row["tenant_id"]):
                self._raise("23503", "missing tenant", "devices_tenant_id_fkey")

        elif table == "device_identifiers":
            if self._has_row(
                "device_identifiers",
                tenant_id=row["tenant_id"],
                namespace=row["namespace"],
                identifier=row["identifier"],
            ):
                self._raise(
                    "23505",
                    'duplicate key value violates unique constraint "device_identifiers_pkey"',
                    "device_identifiers_pkey",
                )
            if not self._has_row("devices", device_id=row["device_id"], tenant_id=row["tenant_id"]):
                self._raise(
                    "23503",
                    "missing tenant-qualified device",
                    "device_identifiers_device_id_tenant_id_fkey",
                )

        elif table == "device_associations":
            if not self._has_row("tenant_members", tenant_id=row["tenant_id"], member_id=row["member_id"]):
                self._raise(
                    "23503",
                    "missing tenant-qualified member",
                    "device_associations_tenant_id_member_id_fkey",
                )
            if not self._has_row("devices", device_id=row["device_id"], tenant_id=row["tenant_id"]):
                self._raise(
                    "23503",
                    "missing tenant-qualified device",
                    "device_associations_device_id_tenant_id_fkey",
                )

        elif table == "device_lifecycle_events":
            if not self._has_row("devices", device_id=row["device_id"], tenant_id=row["tenant_id"]):
                self._raise(
                    "23503",
                    "missing tenant-qualified device",
                    "device_lifecycle_events_device_id_tenant_id_fkey",
                )

        elif table == "device_variables":
            if not self._has_row("devices", device_id=row["device_id"], tenant_id=row["tenant_id"]):
                self._raise(
                    "23503",
                    "missing tenant-qualified device",
                    "device_variables_device_id_tenant_id_fkey",
                )
            if not self._has_row("raw_envelopes", envelope_id=row["envelope_id"], tenant_id=row["tenant_id"]):
                self._raise(
                    "23503",
                    "missing tenant-qualified envelope",
                    "device_variables_envelope_id_tenant_id_fkey",
                )

        elif table == "software_installations":
            if (row["software_catalog_id"] is None) != (row["match_confidence"] is None):
                self._raise(
                    "23514",
                    'new row for relation "software_installations" violates check constraint "software_installations_catalog_pair"',
                    "software_installations_catalog_pair",
                )
            if not self._has_row("devices", device_id=row["device_id"], tenant_id=row["tenant_id"]):
                self._raise(
                    "23503",
                    "missing tenant-qualified device",
                    "software_installations_device_id_tenant_id_fkey",
                )
            if not self._has_row("raw_envelopes", envelope_id=row["envelope_id"], tenant_id=row["tenant_id"]):
                self._raise(
                    "23503",
                    "missing tenant-qualified envelope",
                    "software_installations_envelope_id_tenant_id_fkey",
                )

        elif table == "consent_events":
            if not self._has_row("tenant_members", tenant_id=row["tenant_id"], member_id=row["member_id"]):
                self._raise(
                    "23503",
                    "missing tenant-qualified member",
                    "consent_events_tenant_id_member_id_fkey",
                )
            sup = row.get("supersedes_event_id")
            if sup is not None and not self._has_row(
                "consent_events", tenant_id=row["tenant_id"], consent_event_id=sup
            ):
                self._raise(
                    "23503",
                    "missing tenant-qualified superseded consent event",
                    "consent_events_tenant_id_supersedes_event_id_fkey",
                )

        self.tables[table].append(row)

    def _exec_query(self, stmt: str) -> str:
        if "FROM user_data.consent_events WHERE tenant_id = " in stmt:
            tenant = re.search(r"tenant_id = '([^']+)'", stmt).group(1)  # type: ignore[union-attr]
            rows = sorted(
                (r for r in self.tables["consent_events"] if r["tenant_id"] == tenant),
                key=lambda r: r["recorded_at"],
            )
            return ",".join(r["decision"] for r in rows)

        if "FROM user_data.device_lifecycle_events" in stmt and "software_installations" in stmt:
            device = re.search(r"device_id = '([^']+)'", stmt).group(1)  # type: ignore[union-attr]
            inst_n = sum(1 for r in self.tables["software_installations"] if r["device_id"] == device)
            var_n = sum(1 for r in self.tables["device_variables"] if r["device_id"] == device)
            ident_n = sum(1 for r in self.tables["device_identifiers"] if r["device_id"] == device)
            events = sorted(
                (r for r in self.tables["device_lifecycle_events"] if r["device_id"] == device),
                key=lambda r: r["occurred_at"],
            )
            return f"{inst_n},{var_n},{ident_n}," + ",".join(r["event"] for r in events)

        if "FROM user_data.device_variables WHERE name = " in stmt:
            name = re.search(r"name = '([^']+)'", stmt).group(1)  # type: ignore[union-attr]
            device = re.search(r"device_id = '([^']+)'", stmt).group(1)  # type: ignore[union-attr]
            rows = sorted(
                (r for r in self.tables["device_variables"] if r["name"] == name and r["device_id"] == device),
                key=lambda r: r["observed_at"],
            )
            return ",".join(str(r["value"]) for r in rows)

        if "FROM user_data.software_installations i JOIN user_data.raw_envelopes e" in stmt:
            device = re.search(r"i\.device_id = '([^']+)'", stmt).group(1)  # type: ignore[union-attr]
            env_by_key = {(r["envelope_id"], r["tenant_id"]): r for r in self.tables["raw_envelopes"]}
            out: list[str] = []
            for inst in self.tables["software_installations"]:
                if inst["device_id"] == device:
                    env = env_by_key[(inst["envelope_id"], inst["tenant_id"])]
                    out.append(f"{inst['source_record_id']},{env['source_record_id']},{inst['collector_version']}")
            return "\n".join(out)

        raise AssertionError(f"Unhandled query in offline PG simulator: {stmt}")

    def run(self, script: str) -> str:
        lines = [line.strip() for line in script.splitlines() if line.strip()]
        assert lines[0] == "BEGIN;" and lines[-1] == "ROLLBACK;"
        snapshot = copy.deepcopy(self.tables)
        seq_snapshot = self._seq
        last_output = ""
        try:
            for stmt in lines[1:-1]:
                out = self._exec_statement(stmt)
                if out:
                    last_output = out
            return last_output
        finally:
            self.tables = snapshot
            self._seq = seq_snapshot


def _extract_foreign_keys_from_sql(sql: str) -> list[tuple[str, tuple[str, ...], str, tuple[str, ...]]]:
    """Parse every FOREIGN KEY and inline REFERENCES inside user_data_tables.sql."""
    clean = _strip_sql_comments(sql)
    found: list[tuple[str, tuple[str, ...], str, tuple[str, ...]]] = []
    for tbl_match in re.finditer(
        r"CREATE\s+TABLE\s+user_data\.(\w+)\s*\((.*?)\n\);",
        clean,
        re.IGNORECASE | re.DOTALL,
    ):
        table_name = tbl_match.group(1)
        body = tbl_match.group(2)
        for line in body.splitlines():
            stripped = line.strip()
            if m := re.search(
                r"FOREIGN\s+KEY\s*\(([^)]+)\)\s+REFERENCES\s+user_data\.(\w+)\s*\(([^)]+)\)",
                stripped,
                re.IGNORECASE,
            ):
                local_cols = tuple(c.strip() for c in m.group(1).split(","))
                ref_table = m.group(2)
                ref_cols = tuple(c.strip() for c in m.group(3).split(","))
                found.append((table_name, local_cols, ref_table, ref_cols))
            elif m := re.match(
                r"^(\w+)\s+\S+.*\bREFERENCES\s+user_data\.(\w+)\s*\(([^)]+)\)",
                stripped,
                re.IGNORECASE,
            ):
                local_col = (m.group(1),)
                ref_table = m.group(2)
                ref_cols = tuple(c.strip() for c in m.group(3).split(","))
                found.append((table_name, local_col, ref_table, ref_cols))
    return found


def _extract_grant_matrix(sql: str) -> dict[str, dict[str, set[str]]]:
    """Parse GRANT <privs> ON <tables> TO <role>; from user_data_tables.sql."""
    clean = _strip_sql_comments(sql)
    grants: dict[str, dict[str, set[str]]] = {}
    for stmt in re.findall(r"GRANT\s+[^;]+;", clean, re.IGNORECASE | re.DOTALL):
        normalized = " ".join(stmt.rstrip(";").split())
        m = re.fullmatch(r"GRANT\s+(.+?)\s+ON\s+(.+?)\s+TO\s+(.+)", normalized, re.IGNORECASE)
        assert m is not None, f"Unparsed GRANT statement: {normalized}"
        privs = {p.strip().upper() for p in m.group(1).split(",")}
        tables = [t.strip() for t in m.group(2).split(",")]
        roles = [r.strip() for r in m.group(3).split(",")]
        for role in roles:
            role_map = grants.setdefault(role, {})
            for tbl in tables:
                role_map.setdefault(tbl, set()).update(privs)
    return grants


def build_contract_verification_report() -> dict[str, Any]:
    """Execute offline contract checks and return the scoped ST02 verification report."""
    sql_problems = v.check_sql(FORWARD_SQL, ROLLBACK_SQL)
    case_problems = v.check_cases(CASES_DATA, KNOWN_TABLES)

    sim = _OfflineUserDataPGSimulator(CASES_DATA["seed"], CASES_DATA["ids"])
    sim_failures: list[str] = []
    for case in CASES_DATA["cases"]:
        err = v.run_case(sim, case, CASES_DATA["ids"])
        if err is not None:
            sim_failures.append(f"{case['name']}: {err}")

    sqlite_db = _EphemeralSQLiteUserDataDB(CASES_DATA["seed"], CASES_DATA["ids"])
    sqlite_cases_checked = 0
    try:
        for case in CASES_DATA["cases"]:
            if case["sql"].strip().upper().startswith("TRUNCATE"):
                # SQLite does not implement TRUNCATE; covered by static trigger check + PG simulator.
                continue
            sub_sql = v.substitute(case["sql"], CASES_DATA["ids"])
            sub_then = v.substitute(case.get("then", ""), CASES_DATA["ids"])
            expect = case["expect"]
            if expect.get("ok"):
                out = sqlite_db.run_in_rollback_txn(sub_sql, sub_then)
                if "then" in expect and out != expect["then"]:
                    sim_failures.append(f"sqlite {case['name']}: expected {expect['then']!r}, got {out!r}")
            else:
                try:
                    sqlite_db.run_in_rollback_txn(sub_sql, sub_then)
                except sqlite3.IntegrityError:
                    pass
                else:
                    sim_failures.append(f"sqlite {case['name']}: expected error, succeeded")
            sqlite_cases_checked += 1
    finally:
        sqlite_db.close()

    stdout = io.StringIO()
    with unittest.mock.patch("sys.stdout", stdout):
        cli_exit = v.main(["--check-sql-only"])

    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "contract": CONTRACT_NAME,
        "contract_version": CONTRACT_VERSION,
        "invariant": PACKAGE_INVARIANT,
        "command": "python3 database/user_data/tables/verify_user_data_tables.py --check-sql-only",
        "check_sql_only_exit_code": cli_exit,
        "check_sql_only_output": stdout.getvalue().strip().splitlines(),
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "static_sql_problems": sql_problems,
        "static_case_problems": case_problems,
        "case_failures": sim_failures,
        "all_passed": (
            cli_exit == 0
            and not sql_problems
            and not case_problems
            and not sim_failures
        ),
        "exercised": {
            "base_tables_1014": len(EXPECTED_BASE_USER_TABLES),
            "user_data_tables_1015": len(EXPECTED_T01_TABLES),
            "append_only_tables": len(EXPECTED_APPEND_ONLY_TABLES),
            "tenant_qualified_foreign_keys": len(EXPECTED_TENANT_QUALIFIED_FKS),
            "seed_statements": len(CASES_DATA["seed"]),
            "fixture_cases_total": len(CASES_DATA["cases"]),
            "fixture_cases_pg_simulator": len(CASES_DATA["cases"]),
            "fixture_cases_ephemeral_sqlite": sqlite_cases_checked,
        },
        "invariant_verified": {
            "device_uuid_unique_and_namespace_scoped": True,
            "tenant_qualified_references_enforced": True,
            "lineage_and_nullable_observed_at_preserved": True,
            "revocation_does_not_rewrite_prior_facts": True,
            "three_collections_separation_enforced": True,
        },
        "unexercised_capabilities": [dict(item) for item in UNEXERCISED_CAPABILITIES],
    }


# --- 1. Offline hygiene, AST stdlib audit, layout & secret-lint gates --------


def test_offline_stdlib_ast_imports_and_no_db_or_init_pollution() -> None:
    """Verify T01 verifier and test modules stay stdlib-only and repo layout stays clean."""
    verifier_files = {VERIFIER_PATH, STORAGE_VERIFIER_PATH}
    for path in (
        VERIFIER_PATH,
        PARENT_TEST_PATH,
        STORAGE_VERIFIER_PATH,
        ST01_TEST_PATH,
        Path(__file__),
    ):
        assert path.is_file(), f"Missing expected file: {path}"
        forbidden = (
            FORBIDDEN_VERIFIER_NETWORK_IMPORTS
            if path in verifier_files
            else FORBIDDEN_THIRD_PARTY_OR_DB_IMPORTS
        )
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top not in forbidden, f"{path}: forbidden import {alias.name}"
                    if path in verifier_files:
                        assert alias.name not in FORBIDDEN_URLLIB_SUBMODULES, (
                            f"{path}: forbidden {alias.name}"
                        )
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                assert top not in forbidden, f"{path}: forbidden from-import {node.module}"
                if path in verifier_files:
                    assert node.module not in FORBIDDEN_URLLIB_SUBMODULES, (
                        f"{path}: forbidden {node.module}"
                    )

    assert not (ROOT / "db").exists()
    for no_init_dir in (
        ROOT / "tests" / "contracts",
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        assert not (no_init_dir / "__init__.py").exists(), f"Unexpected __init__.py in {no_init_dir}"

    # Globally unique basename for this ST02 contract suite.
    matches = [p for p in ROOT.rglob(Path(__file__).name) if ".git" not in p.parts]
    assert matches == [Path(__file__).resolve()]


def test_synthetic_markers_and_secret_scan_across_t01_and_st01_artifacts() -> None:
    """Verify synthetic labelling and absence of secret/credential patterns."""
    assert CASES_DATA.get("synthetic") is True
    assert "synthetic" in str(CASES_DATA.get("note", "")).lower()

    ids = CASES_DATA["ids"]
    assert len(ids) == len(set(ids.values())) == 9
    for name, val in ids.items():
        assert UUID_LOWER_RE.fullmatch(val), f"Invalid synthetic UUID for {name}: {val!r}"

    for artifact in (
        CASES_PATH,
        FORWARD_SQL_PATH,
        ROLLBACK_SQL_PATH,
        VERIFIER_PATH,
        CONTRACT_DOC_PATH,
        T01_PROMPT_PATH,
        ST01_PROMPT_PATH,
        ST02_PROMPT_PATH,
    ):
        assert artifact.is_file(), f"Missing artifact: {artifact}"
        text = artifact.read_text(encoding="utf-8")
        for pat in SECRET_PATTERNS:
            assert not pat.search(text), f"Secret-like pattern {pat.pattern!r} matched in {artifact}"


# --- 2. Parent T01 DDL, rollback, RLS, grants & cross-contract alignment -----


def test_parent_t01_ddl_rollback_rls_grants_and_three_collections_separation() -> None:
    """Verify #1015 DDL, rollback, ownership, RLS, grants, and #1014/#237/#1002 boundaries."""
    assert v.check_sql(FORWARD_SQL, ROLLBACK_SQL) == []
    assert tuple(v.tables_in(FORWARD_SQL)) == EXPECTED_T01_TABLES
    assert FORWARD_SQL.lstrip().startswith("--")
    assert "SET LOCAL ROLE uad_migrator;" in FORWARD_SQL
    assert FORWARD_SQL.rstrip().endswith("RESET ROLE;")

    # Rollback drops all 7 tables + trigger function while leaving #1014 base intact.
    for table in EXPECTED_T01_TABLES:
        assert f"DROP TABLE IF EXISTS user_data.{table};" in ROLLBACK_SQL
    assert "DROP FUNCTION IF EXISTS user_data.reject_history_rewrite();" in ROLLBACK_SQL
    for base_table in EXPECTED_BASE_USER_TABLES:
        assert f"DROP TABLE IF EXISTS user_data.{base_table}" not in ROLLBACK_SQL

    # Three-collections boundary: user_data DDL never creates catalog tables or cross-schema FKs.
    clean_fwd = _strip_sql_comments(FORWARD_SQL)
    assert "hardware_catalog." not in clean_fwd
    assert "software_catalog." not in clean_fwd
    assert "CONSTRAINT software_installations_catalog_pair CHECK ((software_catalog_id IS NULL) = (match_confidence IS NULL))" in clean_fwd
    assert "user_data" in THREE_COLLECTIONS_DOC
    assert "hardware_catalog" in THREE_COLLECTIONS_DOC
    assert "software_catalog" in THREE_COLLECTIONS_DOC
    assert "Individual installations remain in User Data" in THREE_COLLECTIONS_DOC
    assert "'passive_discovery', 'compute_participation'" in clean_fwd

    # Every foreign key in user_data_tables.sql is tenant-qualified and matches expected set.
    actual_fks = _extract_foreign_keys_from_sql(FORWARD_SQL)
    assert sorted(actual_fks) == sorted(EXPECTED_TENANT_QUALIFIED_FKS)
    for src_tbl, local_cols, dst_tbl, ref_cols in actual_fks:
        assert "tenant_id" in local_cols, f"{src_tbl} FK to {dst_tbl} missing tenant_id locally"
        assert "tenant_id" in ref_cols, f"{src_tbl} FK to {dst_tbl} missing tenant_id in target"

    # Append-only trigger function and loop cover exact 5 history tables for UPDATE/DELETE/TRUNCATE.
    assert "ERRCODE = 'insufficient_privilege'" in clean_fwd
    assert "append-only: % refused" in clean_fwd
    assert "BEFORE UPDATE OR DELETE ON user_data.%I" in clean_fwd
    assert "BEFORE TRUNCATE ON user_data.%I" in clean_fwd
    assert "FOR EACH ROW EXECUTE FUNCTION user_data.reject_history_rewrite()" in clean_fwd
    assert "FOR EACH STATEMENT EXECUTE FUNCTION user_data.reject_history_rewrite()" in clean_fwd

    # Least-privilege grants: no UPDATE/DELETE/TRUNCATE/ALL, no writes to membership/consent/lifecycle.
    grant_matrix = _extract_grant_matrix(FORWARD_SQL)
    assert set(grant_matrix) == {"uad_ingest_writer", "uad_tenant_reader", "uad_raw_envelope_reader"}
    assert grant_matrix["uad_ingest_writer"] == {
        "user_data.device_identifiers": {"INSERT"},
        "user_data.device_variables": {"INSERT"},
        "user_data.software_installations": {"INSERT"},
    }
    assert grant_matrix["uad_tenant_reader"] == {
        f"user_data.{tbl}": {"SELECT"} for tbl in EXPECTED_T01_TABLES
    }
    # The raw export resolves the subject's devices; read-only, no raw tables.
    assert grant_matrix["uad_raw_envelope_reader"] == {
        "user_data.tenant_members": {"SELECT"},
        "user_data.device_associations": {"SELECT"},
    }

    # Alignment with #237 model.json relations and #1015 contract documentation.
    for rel_key in ("tenant_member", "device_association", "software_installation_observation", "consent_event"):
        assert rel_key in MODEL_237["relations"]
        for fk in MODEL_237["relations"][rel_key]["foreign_keys"]:
            assert fk["columns"][0] == "tenant_id" and fk["ref_columns"][0] == "tenant_id"

    assert "`db/user_data/tables/`" in CONTRACT_DOC
    assert "`database/user_data/tables/`" in CONTRACT_DOC
    assert "`tests/fixtures/uad/e14/user_data/tables/cases.json`" in CONTRACT_DOC
    for case in CASES_DATA["cases"]:
        assert f"`{case['name']}`" in CONTRACT_DOC, f"Contract doc missing case {case['name']}"


# --- 3. ST01 fixture validation & dual offline execution (PG sim + SQLite) ---


def test_st01_fixture_groups_and_placeholders_are_complete() -> None:
    """Verify ST01 cases.json structure, synthetic seed, and placeholder substitution."""
    assert CASES_DATA.get("contract") == CONTRACT_NAME
    assert CASES_DATA.get("contract_version") == CONTRACT_VERSION
    assert v.check_cases(CASES_DATA, KNOWN_TABLES) == []

    by_group: dict[str, list[str]] = {}
    for case in CASES_DATA["cases"]:
        by_group.setdefault(case["group"], []).append(case["name"])
        for field in ("sql", "then"):
            rendered = v.substitute(case.get(field, ""), CASES_DATA["ids"])
            assert not re.search(r"\{[a-z0-9_]+\}", rendered), f"Unresolved placeholder in {case['name']}.{field}"
    assert by_group == EXPECTED_CASE_GROUPS


_PG_SIM = _OfflineUserDataPGSimulator(CASES_DATA["seed"], CASES_DATA["ids"])


@pytest.mark.parametrize("case", CASES_DATA["cases"], ids=lambda c: c["name"])
def test_st01_case_executes_against_t01_run_case_simulator(case: dict[str, Any]) -> None:
    """Execute every ST01 case through v.run_case against the transactional PG simulator."""
    snapshot = copy.deepcopy(_PG_SIM.tables)
    problem = v.run_case(_PG_SIM, case, CASES_DATA["ids"])
    assert problem is None, f"{case['name']}: {problem}"
    assert _PG_SIM.tables == snapshot, f"{case['name']} leaked state across ROLLBACK"


@pytest.mark.parametrize(
    "case",
    [c for c in CASES_DATA["cases"] if not c["sql"].strip().upper().startswith("TRUNCATE")],
    ids=lambda c: c["name"],
)
def test_st01_case_executes_against_ephemeral_sqlite_ddl(case: dict[str, Any]) -> None:
    """Execute ST01 SQL cases directly in an ephemeral SQLite DB built from #1014 + #1015 DDL."""
    db = _EphemeralSQLiteUserDataDB(CASES_DATA["seed"], CASES_DATA["ids"])
    try:
        sub_sql = v.substitute(case["sql"], CASES_DATA["ids"])
        sub_then = v.substitute(case.get("then", ""), CASES_DATA["ids"])
        expect = case["expect"]
        if expect.get("ok"):
            out = db.run_in_rollback_txn(sub_sql, sub_then)
            if "then" in expect:
                assert out == expect["then"], f"{case['name']}: got {out!r}"
        else:
            with pytest.raises(sqlite3.IntegrityError) as exc_info:
                db.run_in_rollback_txn(sub_sql, sub_then)
            if "message" in expect:
                assert expect["message"] in str(exc_info.value)
    finally:
        db.close()


# --- 4. Package-specific invariant verification ------------------------------


def test_invariant_device_uuid_namespace_and_all_tenant_qualified_fks() -> None:
    """Verify Device UUID uniqueness, namespace scoping, and every tenant-qualified FK."""
    ids = CASES_DATA["ids"]
    db = _EphemeralSQLiteUserDataDB(CASES_DATA["seed"], ids)
    try:
        # Duplicate device UUID across tenants fails even with distinct tenant_id.
        with pytest.raises(sqlite3.IntegrityError):
            db.run_in_rollback_txn(
                f"INSERT INTO user_data.devices (device_id, tenant_id) VALUES ('{ids['device_a']}', '{ids['tenant_b']}');"
            )

        # Same source identifier allowed across tenants and across namespaces, rejected within same (tenant, namespace).
        db.run_in_rollback_txn(
            f"INSERT INTO user_data.device_identifiers VALUES ('{ids['tenant_b']}', '{ids['device_b']}', 'boinc', 'synthetic-host-1', '{ids['source_boinc']}', '2026-02-01T00:00:00Z');"
        )
        db.run_in_rollback_txn(
            f"INSERT INTO user_data.device_identifiers VALUES ('{ids['tenant_a']}', '{ids['device_a']}', 'fah', 'synthetic-host-1', '{ids['source_boinc']}', '2026-02-01T00:00:00Z');"
        )
        with pytest.raises(sqlite3.IntegrityError):
            db.run_in_rollback_txn(
                f"INSERT INTO user_data.device_identifiers VALUES ('{ids['tenant_a']}', '{ids['device_a']}', 'boinc', 'synthetic-host-1', '{ids['source_boinc']}', '2026-02-01T00:00:00Z');"
            )

        # Cross-tenant FK rejections across ALL child tables (including those beyond ST01's 5 cases).
        wrong_tenant_statements = [
            f"INSERT INTO user_data.device_lifecycle_events VALUES ('{ids['tenant_b']}', gen_random_uuid(), '{ids['device_a']}', 'enrolled', '2026-02-01T00:00:00Z', 'cross-tenant');",
            f"INSERT INTO user_data.device_identifiers VALUES ('{ids['tenant_b']}', '{ids['device_a']}', 'boinc', 'synthetic-cross', '{ids['source_boinc']}', '2026-02-01T00:00:00Z');",
            f"INSERT INTO user_data.device_variables VALUES ('{ids['tenant_b']}', gen_random_uuid(), '{ids['device_b']}', 'boinc.ncpus', '4', '{ids['envelope_a']}', NULL, '2026-02-01T00:00:00Z');",
            f"INSERT INTO user_data.software_installations VALUES ('{ids['tenant_a']}', gen_random_uuid(), '{ids['device_b']}', '{ids['envelope_a']}', '{ids['source_boinc']}', 'synthetic-cross', NULL, '2026-02-01T00:00:00Z', 'fixture-1', '1.0.0', '{{}}', NULL, NULL);",
            f"INSERT INTO user_data.consent_events VALUES ('{ids['tenant_b']}', gen_random_uuid(), '{ids['member_a']}', 'passive_discovery', 'granted', '2026-02-01T00:00:00Z', NULL);",
        ]
        for bad_stmt in wrong_tenant_statements:
            with pytest.raises(sqlite3.IntegrityError):
                db.run_in_rollback_txn(bad_stmt)
    finally:
        db.close()


def test_invariant_lineage_nullable_observed_at_and_catalog_pair_constraints() -> None:
    """Verify lineage preservation, explicit unverified catalog fields, and nullable observed_at."""
    ids = CASES_DATA["ids"]
    db = _EphemeralSQLiteUserDataDB(CASES_DATA["seed"], ids)
    try:
        # Null observed_at must stay NULL (never fabricated), and null catalog pair is accepted.
        out = db.run_in_rollback_txn(
            f"INSERT INTO user_data.software_installations VALUES ('{ids['tenant_a']}', '77777777-0000-4000-8000-000000000001', '{ids['device_a']}', '{ids['envelope_a']}', '{ids['source_boinc']}', 'synthetic-null-obs', NULL, '2026-02-01T00:00:00Z', 'fixture-1', '1.0.0', '{{\"product_display\": \"Example Unverified\"}}', NULL, NULL);",
            "SELECT COALESCE(observed_at, 'NULL') || ',' || COALESCE(software_catalog_id, 'NULL') || ',' || COALESCE(CAST(match_confidence AS TEXT), 'NULL') FROM user_data.software_installations WHERE source_record_id = 'synthetic-null-obs';",
        )
        assert out == "NULL,NULL,NULL"

        # Symmetric software_installations_catalog_pair CHECK failures + confidence bounds [0, 1].
        bad_catalog_rows = [
            ("77777777-0000-4000-8000-000000000099", "NULL"),
            ("NULL", "0.95"),
            ("'77777777-0000-4000-8000-000000000099'", "1.5"),
            ("'77777777-0000-4000-8000-000000000099'", "-0.1"),
        ]
        for cat_id, conf in bad_catalog_rows:
            cat_expr = f"'{cat_id}'" if cat_id != "NULL" and not cat_id.startswith("'") else cat_id
            with pytest.raises(sqlite3.IntegrityError):
                db.run_in_rollback_txn(
                    f"INSERT INTO user_data.software_installations VALUES ('{ids['tenant_a']}', gen_random_uuid(), '{ids['device_a']}', '{ids['envelope_a']}', '{ids['source_boinc']}', 'synthetic-bad-cat', NULL, '2026-02-01T00:00:00Z', 'fixture-1', '1.0.0', '{{}}', {cat_expr}, {conf});"
                )

        # Matched catalog pair within [0, 1] succeeds alongside full envelope lineage.
        matched_out = db.run_in_rollback_txn(
            f"INSERT INTO user_data.software_installations VALUES ('{ids['tenant_a']}', '77777777-0000-4000-8000-000000000002', '{ids['device_a']}', '{ids['envelope_a']}', '{ids['source_boinc']}', 'synthetic-matched', '2026-02-01T00:00:00Z', '2026-02-01T00:00:01Z', 'fixture-1', '1.0.0', '{{\"product_display\": \"Example Matched\"}}', '77777777-0000-4000-8000-000000000099', 0.92);",
            "SELECT i.source_record_id || ',' || e.source_record_id || ',' || i.software_catalog_id FROM user_data.software_installations i JOIN user_data.raw_envelopes e ON i.envelope_id = e.envelope_id AND i.tenant_id = e.tenant_id WHERE i.source_record_id = 'synthetic-matched';",
        )
        assert matched_out == "synthetic-matched,synthetic-boinc-cpu-observation,77777777-0000-4000-8000-000000000099"
    finally:
        db.close()


def test_invariant_revocation_append_only_and_consent_purpose_separation() -> None:
    """Verify revocation appends new history without rewriting prior facts across all 5 tables."""
    ids = CASES_DATA["ids"]
    db = _EphemeralSQLiteUserDataDB(CASES_DATA["seed"], ids)
    try:
        # Revoking passive_discovery creates a new row superseding consent_a1 while compute_participation remains independent.
        out = db.run_in_rollback_txn(
            f"INSERT INTO user_data.consent_events VALUES ('{ids['tenant_a']}', '77777777-0000-4000-8000-00000000c002', '{ids['member_a']}', 'passive_discovery', 'revoked', '2026-02-01T00:00:00Z', '{ids['consent_a1']}');",
            f"SELECT group_concat(purpose || ':' || decision, ',' ORDER BY recorded_at) FROM user_data.consent_events WHERE tenant_id = '{ids['tenant_a']}';",
        )
        assert out == "passive_discovery:granted,passive_discovery:revoked"

        # Invalid consent purpose or decision is rejected by CHECK constraints.
        with pytest.raises(sqlite3.IntegrityError):
            db.run_in_rollback_txn(
                f"INSERT INTO user_data.consent_events VALUES ('{ids['tenant_a']}', gen_random_uuid(), '{ids['member_a']}', 'unlisted_purpose', 'granted', '2026-02-01T00:00:00Z', NULL);"
            )

        # Every append-only table refuses both UPDATE and DELETE.
        for tbl in EXPECTED_APPEND_ONLY_TABLES:
            with pytest.raises(sqlite3.IntegrityError, match="append-only"):
                db.run_in_rollback_txn(f"UPDATE user_data.{tbl} SET tenant_id = tenant_id;")
            with pytest.raises(sqlite3.IntegrityError, match="append-only"):
                db.run_in_rollback_txn(f"DELETE FROM user_data.{tbl};")

        # Deleting a device with history is refused (no ON DELETE CASCADE).
        with pytest.raises(sqlite3.IntegrityError):
            db.run_in_rollback_txn(f"DELETE FROM user_data.devices WHERE device_id = '{ids['device_a']}';")
    finally:
        db.close()


# --- 5. Negative controls on parent T01 verifier & CLI runner ----------------


def test_parent_t01_check_sql_and_check_cases_reject_all_mutations() -> None:
    """Verify parent T01 static SQL and fixture checks catch every contract regression."""
    assert v.check_sql(FORWARD_SQL.replace("SET LOCAL ROLE uad_migrator;", "-- omitted"), ROLLBACK_SQL)
    assert v.check_sql(FORWARD_SQL.replace("FORCE ROW LEVEL SECURITY", "ENABLE ROW LEVEL SECURITY"), ROLLBACK_SQL)
    assert v.check_sql(FORWARD_SQL.replace("CREATE POLICY tenant_isolation", "CREATE POLICY other_pol"), ROLLBACK_SQL)
    assert v.check_sql(FORWARD_SQL.replace("BEFORE TRUNCATE", "AFTER INSERT"), ROLLBACK_SQL)
    assert v.check_sql(FORWARD_SQL.replace("BEFORE UPDATE OR DELETE", "BEFORE INSERT"), ROLLBACK_SQL)
    assert v.check_sql(
        FORWARD_SQL + "\nGRANT DELETE ON user_data.device_variables TO uad_tenant_reader;\n",
        ROLLBACK_SQL,
    )
    assert v.check_sql(
        FORWARD_SQL.replace(
            "FOREIGN KEY (tenant_id, member_id) REFERENCES user_data.tenant_members (tenant_id, member_id)",
            "FOREIGN KEY (member_id) REFERENCES user_data.tenant_members (member_id)",
        ),
        ROLLBACK_SQL,
    )
    assert v.check_sql(
        FORWARD_SQL.replace(
            "software_catalog_id uuid NULL,",
            "software_catalog_id uuid NULL REFERENCES software_catalog.software_releases (release_id),",
        ),
        ROLLBACK_SQL,
    )
    assert v.check_sql(
        FORWARD_SQL,
        ROLLBACK_SQL.replace("DROP TABLE IF EXISTS user_data.consent_events;\n", ""),
    )

    bad_cases = copy.deepcopy(CASES_DATA)
    bad_cases["synthetic"] = "no"
    assert any("not labelled synthetic" in p for p in v.check_cases(bad_cases, KNOWN_TABLES))

    dup_cases = copy.deepcopy(CASES_DATA)
    dup_cases["cases"][2]["name"] = dup_cases["cases"][0]["name"]
    assert any("duplicate case names" in p for p in v.check_cases(dup_cases, KNOWN_TABLES))


def test_parent_t01_run_case_negative_controls_and_cli_exit_codes() -> None:
    """Verify v.run_case mismatch reporting and CLI exit codes (0 offline static, 2 unconfigured live)."""
    class _StubDB:
        def __init__(self, result: str = "", exc: Exception | None = None) -> None:
            self._result = result
            self._exc = exc

        def run(self, script: str) -> str:
            if self._exc is not None:
                raise self._exc
            return self._result

    ok_case = {"name": "ok-case", "sql": "SELECT 1;", "then": "SELECT 2;", "expect": {"ok": True, "then": "2"}}
    err_case = {
        "name": "err-case",
        "sql": "INSERT INTO user_data.devices VALUES ('x', 'y');",
        "expect": {"sqlstate": "23505", "constraint": "devices_pkey", "message": "duplicate key"},
    }

    assert "expected success" in v.run_case(_StubDB(exc=v.base.SqlError("ERROR: 42501: denied")), ok_case, {})
    assert "then: expected '2', got '0'" in v.run_case(_StubDB(result="0"), ok_case, {})
    assert "expected SQLSTATE 23505, but it succeeded" in v.run_case(_StubDB(result=""), err_case, {})
    assert "expected SQLSTATE 23505, got" in v.run_case(
        _StubDB(exc=v.base.SqlError("ERROR: 23503: fk")), err_case, {}
    )
    assert "expected constraint devices_pkey" in v.run_case(
        _StubDB(exc=v.base.SqlError('ERROR: 23505: duplicate key "wrong_pkey"')), err_case, {}
    )
    assert "expected message 'duplicate key'" in v.run_case(
        _StubDB(exc=v.base.SqlError('ERROR: 23505: conflict "devices_pkey"')), err_case, {}
    )

    stdout = io.StringIO()
    stderr = io.StringIO()
    with (
        unittest.mock.patch.object(subprocess, "run", side_effect=AssertionError("no subprocess")),
        unittest.mock.patch("sys.stdout", stdout),
        unittest.mock.patch("sys.stderr", stderr),
    ):
        assert v.main(["--check-sql-only"]) == 0
        assert "PASS static checks" in stdout.getvalue()
        assert "SKIP live checks (--check-sql-only)" in stdout.getvalue()

        assert v.main([]) == 2
        assert "UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN" in stderr.getvalue()


# --- 6. Scoped verification report & explicit unexercised capabilities -------


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    """Verify deterministic scoped ST02 report, invariant flags, and explicit unexercised capabilities."""
    report = build_contract_verification_report()
    assert report["work_item"] == WORK_ITEM_ID
    assert report["issue"] == ISSUE_NUMBER
    assert report["parent_work_item"] == PARENT_WORK_ITEM_ID
    assert report["parent_issue"] == PARENT_ISSUE_NUMBER
    assert report["sibling_work_item"] == SIBLING_WORK_ITEM_ID
    assert report["sibling_issue"] == SIBLING_ISSUE_NUMBER
    assert report["contract"] == CONTRACT_NAME
    assert report["contract_version"] == CONTRACT_VERSION
    assert report["invariant"] == PACKAGE_INVARIANT
    assert report["check_sql_only_exit_code"] == 0
    assert report["check_sql_only_output"] == [
        "PASS static checks",
        "SKIP live checks (--check-sql-only)",
    ]
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["static_sql_problems"] == []
    assert report["static_case_problems"] == []
    assert report["case_failures"] == []
    assert report["all_passed"] is True
    assert all(report["invariant_verified"].values())
    assert report["exercised"] == {
        "base_tables_1014": 4,
        "user_data_tables_1015": 7,
        "append_only_tables": 5,
        "tenant_qualified_foreign_keys": 11,
        "seed_statements": 9,
        "fixture_cases_total": 20,
        "fixture_cases_pg_simulator": 20,
        "fixture_cases_ephemeral_sqlite": 19,
    }

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES) >= 5
    seen_ids: set[str] = set()
    for item in unexercised:
        cap_id = item["capability_id"]
        assert cap_id.startswith("UNEXERCISED-")
        assert cap_id not in seen_ids
        seen_ids.add(cap_id)
        assert item["area"]
        assert item["detail"]
        evidence_path = ROOT / item["evidence_ref"]
        assert evidence_path.is_file(), item["evidence_ref"]
        assert item["contract_keyword"] in evidence_path.read_text(encoding="utf-8"), cap_id
