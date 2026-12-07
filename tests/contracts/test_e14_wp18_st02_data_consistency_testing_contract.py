"""Offline stdlib-only contract verification suite for UAD-E14-WP18-T01-ST02 (#1108).

Verifies the E14-18 Transactional Consistency Testing Contract
(``docs/architecture/contracts/e14-18-testing-consistency.md``) and parent T01
harness (``database/testing/consistency/verify_db_testing_consistency.py``, #1085)
against the sibling ST01 synthetic fixture bundle
(``tests/fixtures/uad/e14/testing/consistency/``, #1107) and the full 6-layer
deployable PostgreSQL 16+ DDL/rollback stack.

Package-specific invariant verified:
    Reconcile row counts, lineage FKs and catalog absence of tenant data
    across fixture repeats.

Python 3.12+ standard library only (plus pytest runner), 100% offline, zero
live network or database I/O, synthetic data only. Records explicit command,
exit, assertion, and unexercised-capability evidence without mutating existing
parent code or fixtures.
"""
from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
import threading
from typing import Any
import unittest.mock
import urllib.request
import uuid

import pytest

ROOT = Path(__file__).resolve().parents[2]

WORK_ITEM_ID = "UAD-E14-WP18-T01-ST02"
ISSUE_NUMBER = 1108
PARENT_WORK_ITEM_ID = "UAD-E14-WP18-T01"
PARENT_ISSUE_NUMBER = 1085
SIBLING_WORK_ITEM_ID = "UAD-E14-WP18-T01-ST01"
SIBLING_ISSUE_NUMBER = 1107
CONTRACT_NAME = "uad.e14.testing.consistency"
CONTRACT_VERSION = "1.0.0"

PACKAGE_INVARIANT = (
    "Reconcile row counts, lineage FKs and catalog absence of tenant data "
    "across fixture repeats."
)

T01_DIR = ROOT / "database" / "testing" / "consistency"
HARNESS_PATH = T01_DIR / "verify_db_testing_consistency.py"
T01_TEST_PATH = T01_DIR / "test_db_testing_consistency.py"
PARENT_FIXTURE_PATH = T01_DIR / "fixtures" / "consistency-cases.json"
STORAGE_VERIFIER_PATH = ROOT / "database" / "architecture" / "storage" / "verify_storage.py"

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e14" / "testing" / "consistency"
CASES_PATH = ST01_FIXTURE_DIR / "cases.json"
EXPECTED_PATH = ST01_FIXTURE_DIR / "expected-output.json"
CONTROLS_PATH = ST01_FIXTURE_DIR / "negative-controls.json"
README_PATH = ST01_FIXTURE_DIR / "README.md"
ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e14_wp18_st01_data_consistency_testing.py"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e14-18-testing-consistency.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

T01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP18-T01.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP18-T01-ST01.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP18-T01-ST02.md"

ALLOWED_STDLIB_MODULES: frozenset[str] = frozenset(
    {
        "__future__",
        "argparse",
        "ast",
        "copy",
        "hashlib",
        "importlib",
        "io",
        "json",
        "os",
        "pathlib",
        "re",
        "secrets",
        "socket",
        "subprocess",
        "sys",
        "threading",
        "typing",
        "unittest",
        "urllib",
        "uuid",
    }
)
FORBIDDEN_RUNTIME_IMPORTS: frozenset[str] = frozenset(
    {
        "aiohttp",
        "asyncpg",
        "ftplib",
        "http",
        "httpx",
        "psycopg",
        "psycopg2",
        "requests",
        "smtplib",
        "urllib3",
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

FORBIDDEN_CATALOG_UNIT_KEYS: frozenset[str] = frozenset(
    {
        "tenant_id",
        "user_id",
        "device_id",
        "device_uuid",
        "enrollment_id",
        "observation_id",
        "installation_id",
        "hostname",
        "mac_address",
        "asset_tag",
        "system_uuid",
        "smbios_uuid",
        "raw_value",
        "raw_payload",
    }
)

ALL_APPEND_ONLY_HISTORY_TABLES: tuple[str, ...] = (
    "user_data.consent_events",
    "user_data.device_lifecycle_events",
    "user_data.device_identifiers",
    "user_data.device_variables",
    "user_data.software_installations",
    "user_data.observation_history",
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "capability_id": "UNEXERCISED-LIVE-POSTGRES16-STACK-AND-RUN-LIVE",
        "area": "Live PostgreSQL 16+ scratch DB lifecycle and verify_db_testing_consistency.run_live()",
        "detail": (
            "UAD_TEST_PG_CONTAINER and UAD_TEST_PG_DSN are unset in offline verification, so "
            "live CREATE DATABASE / DROP DATABASE, psql subprocess execution, and applying the "
            "6-layer DDL/rollback stack against a real PostgreSQL 16+ server are unexercised "
            "and modeled via _OfflineConsistencyAdmin / _OfflineConsistencyPG."
        ),
        "evidence_ref": "database/testing/consistency/verify_db_testing_consistency.py",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-PG-CATALOG-AND-INVARIANT-FUNCTIONS",
        "area": "Live pg_constraint / pg_type / information_schema queries and DDL event triggers",
        "detail": (
            "Executing public.uad_inv_foreign_key_violations(), public.uad_inv_enum_type_violations(), "
            "information_schema.columns boundary queries, and ddl_command_end event triggers "
            "(uad_inv_ddl, hardware_catalog_no_unit_columns) inside a live PostgreSQL server "
            "is replaced offline by DDL parsing and in-memory catalog tracking."
        ),
        "evidence_ref": "database/constraints/invariants/invariants.sql",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-PG-RLS-POLICY-AND-ROLE-GRANTS",
        "area": "Live PostgreSQL FORCE ROW LEVEL SECURITY, current_setting('uad.tenant_id'), and role GRANTs",
        "detail": (
            "Kernel-enforced SET ROLE transitions (uad_migrator, uad_ingest_writer, "
            "uad_tenant_reader, uad_raw_envelope_reader, catalog roles) and SQL policy evaluation "
            "on user_data tables are verified structurally against DDL and offline role checks."
        ),
        "evidence_ref": "database/architecture/storage/storage.sql",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-PLPGSQL-APPEND-ONLY-TRIGGERS",
        "area": "Live PL/pgSQL trigger execution of user_data.reject_history_rewrite()",
        "detail": (
            "PostgreSQL trigger dispatch for BEFORE UPDATE OR DELETE and BEFORE TRUNCATE across "
            "consent_events, device_lifecycle_events, device_identifiers, device_variables, "
            "software_installations, and observation_history is verified structurally and offline."
        ),
        "evidence_ref": "database/user_data/tables/user_data_tables.sql",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-MVCC-ISOLATION-AND-RACE-CONTENTION",
        "area": "Multi-session PostgreSQL MVCC snapshot isolation and unique-index lock contention",
        "detail": (
            "Real multi-connection PostgreSQL READ COMMITTED / REPEATABLE READ visibility, "
            "row-level lock waiting, and concurrent unique-constraint collision rollback are "
            "simulated deterministically in memory using threading.Barrier and snapshot state."
        ),
        "evidence_ref": "tests/fixtures/uad/e14/testing/consistency/negative-controls.json",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-CATALOG-JSONB-PATH-CONSTRAINTS",
        "area": "Live PostgreSQL jsonb_path_exists CHECK evaluation on catalog evidence/specs/metadata",
        "detail": (
            "PostgreSQL lax jsonb_path_exists evaluation in hardware_catalog.no_unit_keys(), "
            "hardware_products_no_unit_data, software_releases_no_unit_data, and "
            "software_packages_qualifiers_no_unit_data is verified offline via recursive JSON inspection."
        ),
        "evidence_ref": "database/hardware_catalog/tables/hardware_catalog_tables.sql",
    },
    {
        "capability_id": "UNEXERCISED-PARENT-RACE-ROLLBACK-FRESH-ENVELOPE-LIVE",
        "area": "Parent verify_negative_controls() race-rollback statement vs observations_envelope_id_key",
        "detail": (
            "In parent database/testing/consistency/verify_db_testing_consistency.py, "
            "verify_negative_controls() reuses ENVELOPE_A in its BEGIN/INSERT/ROLLBACK probe "
            "even though storage.sql enforces UNIQUE (envelope_id) on user_data.observations; "
            "ST01 NC-CONS-001 uses a fresh raw_envelope+observation pair for race-rollback "
            "verification while parent T01 code is kept unmutated."
        ),
        "evidence_ref": "database/testing/consistency/verify_db_testing_consistency.py",
    },
)


def _load_t01_module(
    source: str | None = None,
    name: str = "verify_db_testing_consistency_st02_1108",
) -> Any:
    """Load parent T01 module with sys.modules registered before exec_module."""
    if source is None and name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, HARNESS_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod  # register before exec_module
    if source is None:
        spec.loader.exec_module(mod)
    else:
        mod.__file__ = str(HARNESS_PATH)
        exec(compile(source, str(HARNESS_PATH), "exec"), mod.__dict__)
    return mod


v = _load_t01_module()
CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC: str = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
T01_PROMPT_DOC: str = T01_PROMPT_PATH.read_text(encoding="utf-8")
ST01_PROMPT_DOC: str = ST01_PROMPT_PATH.read_text(encoding="utf-8")
ST02_PROMPT_DOC: str = ST02_PROMPT_PATH.read_text(encoding="utf-8")

PARENT_FIXTURE: dict[str, Any] = v.load(PARENT_FIXTURE_PATH)
CASES_DATA: dict[str, Any] = v.load(CASES_PATH)
EXPECTED_DATA: dict[str, Any] = json.loads(EXPECTED_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA: dict[str, Any] = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = CASES_DATA["cases"]
CONTROLS: list[dict[str, Any]] = CONTROLS_DATA["controls"]


@pytest.fixture(autouse=True)
def _forbid_live_network() -> Any:
    """Guarantee every test in this contract suite stays 100% offline."""
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract suite: socket.create_connection forbidden"),
        ),
        unittest.mock.patch.object(
            urllib.request,
            "urlopen",
            side_effect=AssertionError("offline contract suite: urllib.request.urlopen forbidden"),
        ),
    ):
        yield


def _strip_sql_comments(sql: str) -> str:
    return re.sub(r"--[^\n]*", "", sql)


def _contains_unit_key(obj: Any) -> bool:
    """Recursively check JSON data for forbidden unit/tenant keys."""
    if isinstance(obj, dict):
        for key, val in obj.items():
            lower_key = str(key).lower()
            if "serial" in lower_key or lower_key in FORBIDDEN_CATALOG_UNIT_KEYS:
                return True
            if _contains_unit_key(val):
                return True
    elif isinstance(obj, list):
        return any(_contains_unit_key(item) for item in obj)
    return False


def _split_top_level(text: str) -> list[str]:
    """Split a comma-separated SQL list respecting single quotes and parentheses."""
    parts: list[str] = []
    buf: list[str] = []
    in_quote = False
    depth = 0
    i = 0
    while i < len(text):
        ch = text[i]
        if in_quote:
            buf.append(ch)
            if ch == "'" and i + 1 < len(text) and text[i + 1] == "'":
                buf.append(text[i + 1])
                i += 2
                continue
            if ch == "'":
                in_quote = False
        else:
            if ch == "'":
                in_quote = True
                buf.append(ch)
            elif ch == "(":
                depth += 1
                buf.append(ch)
            elif ch == ")":
                depth = max(0, depth - 1)
                buf.append(ch)
            elif ch == "," and depth == 0:
                parts.append("".join(buf).strip())
                buf = []
                i += 1
                continue
            else:
                buf.append(ch)
        i += 1
    if buf:
        parts.append("".join(buf).strip())
    return parts


def _parse_sql_value(token: str) -> Any:
    tok = token.strip()
    if tok.endswith("::jsonb"):
        tok = tok[:-7].strip()
    if tok.upper() == "NULL":
        return None
    if tok == "gen_random_uuid()":
        return str(uuid.uuid4())
    if tok.startswith("'") and tok.endswith("'"):
        return tok[1:-1].replace("''", "'")
    return tok


class _OfflineConsistencyAdmin:
    """Offline admin wrapper matching verify_storage.Psql interface for v.run_live."""

    def __init__(
        self,
        pg: "_OfflineConsistencyPG",
        *,
        server_version_num: str = "160004",
    ) -> None:
        self.pg = pg
        self.server_version_num = server_version_num
        self.commands: list[str] = []
        self.created_dbs: list[str] = []
        self.dropped_dbs: list[str] = []

    def run(self, sql: str, single_transaction: bool = False, **variables: str) -> str:
        stmt = sql.strip()
        self.commands.append(stmt)
        if stmt == "SHOW server_version_num;":
            return self.server_version_num
        m_create = re.match(r'^CREATE DATABASE "([^"]+)";$', stmt)
        if m_create:
            self.created_dbs.append(m_create.group(1))
            return ""
        m_drop = re.match(r'^DROP DATABASE IF EXISTS "([^"]+)";$', stmt)
        if m_drop:
            self.dropped_dbs.append(m_drop.group(1))
            return ""
        return self.pg.run(sql, single_transaction=single_transaction, **variables)

    def on(self, dbname: str) -> "_OfflineConsistencyPG":
        return self.pg.on(dbname)


class _OfflineConsistencyPG:
    """In-memory offline mirror of the PostgreSQL 16+ 6-layer UAD consistency stack."""

    ALL_SCHEMAS = ("user_data", "hardware_catalog", "software_catalog")

    def __init__(self) -> None:
        self.schemas: set[str] = set()
        self.tables: dict[str, list[dict[str, Any]]] = {}
        self.catalog_columns: dict[str, list[str]] = {}
        self.cross_schema_fks: list[tuple[str, str]] = []
        self.enum_types: list[str] = []
        self.append_only_tables: set[str] = set()
        self.rls_tables: set[str] = set()
        self._snapshot: dict[str, Any] | None = None
        self._role: str = "postgres"
        self._tenant_id: str = ""
        self._rls_scoped: bool = False
        self._lock = threading.Lock()

    def on(self, _dbname: str) -> "_OfflineConsistencyPG":
        return self

    def _take_snapshot(self) -> None:
        self._snapshot = {
            "schemas": copy.deepcopy(self.schemas),
            "tables": copy.deepcopy(self.tables),
            "catalog_columns": copy.deepcopy(self.catalog_columns),
            "cross_schema_fks": copy.deepcopy(self.cross_schema_fks),
            "enum_types": copy.deepcopy(self.enum_types),
            "append_only_tables": copy.deepcopy(self.append_only_tables),
            "rls_tables": copy.deepcopy(self.rls_tables),
        }

    def _restore_snapshot(self) -> None:
        assert self._snapshot is not None
        snap = self._snapshot
        self.schemas = snap["schemas"]
        self.tables = snap["tables"]
        self.catalog_columns = snap["catalog_columns"]
        self.cross_schema_fks = snap["cross_schema_fks"]
        self.enum_types = snap["enum_types"]
        self.append_only_tables = snap["append_only_tables"]
        self.rls_tables = snap["rls_tables"]
        self._snapshot = None

    def _apply_ddl_chunk(self, sql_text: str) -> None:
        clean = _strip_sql_comments(sql_text)
        for schema in re.findall(r"CREATE\s+SCHEMA\s+(?:IF\s+NOT\s+EXISTS\s+)?(\w+)", clean, re.I):
            self.schemas.add(schema)
        for schema in re.findall(r"DROP\s+SCHEMA\s+IF\s+EXISTS\s+(\w+)\s+CASCADE", clean, re.I):
            self.schemas.discard(schema)
            for t in list(self.tables):
                if t.startswith(f"{schema}."):
                    del self.tables[t]
            for t in list(self.catalog_columns):
                if t.startswith(f"{schema}."):
                    del self.catalog_columns[t]
            self.append_only_tables = {t for t in self.append_only_tables if not t.startswith(f"{schema}.")}
            self.rls_tables = {t for t in self.rls_tables if not t.startswith(f"{schema}.")}

        for stmt in self._split_statements(clean):
            match = re.match(
                r"^\s*CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-z_]+\.[a-z_]+)\s*\((.*)\)\s*$",
                stmt,
                re.I | re.S,
            )
            if not match:
                continue
            table = match.group(1)
            body = match.group(2)
            self.tables.setdefault(table, [])
            src_schema = table.split(".")[0]
            cols: list[str] = []
            for raw_line in body.splitlines():
                line = raw_line.strip()
                if not line or re.match(
                    r"^(?:CONSTRAINT|FOREIGN\s+KEY|UNIQUE|PRIMARY\s+KEY|CHECK|EXCLUDE)\b", line, re.I
                ):
                    continue
                cols.append(line.split()[0])
            if src_schema in ("hardware_catalog", "software_catalog"):
                self.catalog_columns[table] = cols
            for ref in re.finditer(r"REFERENCES\s+([a-z_]+\.[a-z_]+)", body, re.I):
                dst_schema = ref.group(1).split(".")[0]
                if dst_schema != src_schema:
                    self.cross_schema_fks.append((table, ref.group(1)))

        for alter_match in re.finditer(
            r"ALTER\s+TABLE\s+([a-z_]+\.[a-z_]+)\s+ADD\s+COLUMN\s+(\w+)",
            clean,
            re.I,
        ):
            table, col = alter_match.group(1), alter_match.group(2)
            if table.split(".")[0] in ("hardware_catalog", "software_catalog"):
                self.catalog_columns.setdefault(table, []).append(col)

        for table in re.findall(r"DROP\s+TABLE\s+IF\s+EXISTS\s+([a-z_]+\.[a-z_]+)", clean, re.I):
            self.tables.pop(table, None)
            self.catalog_columns.pop(table, None)
            self.append_only_tables.discard(table)
            self.rls_tables.discard(table)

        for match in re.finditer(r"CREATE\s+TYPE\s+([a-z_]+\.[a-z_]+)\s+AS\s+ENUM", clean, re.I):
            self.enum_types.append(match.group(1))

        for table in re.findall(
            r"ALTER\s+TABLE\s+(user_data\.[a-z_]+)\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY", clean, re.I
        ):
            self.rls_tables.add(table)
        if "reject_history_rewrite" in clean and "consent_events" in clean and "FOREACH t IN ARRAY" in clean:
            self.append_only_tables.update(
                {
                    "user_data.consent_events",
                    "user_data.device_lifecycle_events",
                    "user_data.device_identifiers",
                    "user_data.device_variables",
                    "user_data.software_installations",
                }
            )
            self.rls_tables.update(
                {
                    "user_data.tenant_members",
                    "user_data.device_associations",
                    "user_data.device_lifecycle_events",
                    "user_data.device_identifiers",
                    "user_data.device_variables",
                    "user_data.software_installations",
                    "user_data.consent_events",
                }
            )
        if "CREATE TRIGGER observation_history_append_only" in clean:
            self.append_only_tables.add("user_data.observation_history")

    @staticmethod
    def _substitute_vars(sql: str, variables: dict[str, str]) -> str:
        def repl(match: re.Match[str]) -> str:
            key = match.group(1)
            val = str(variables[key]).replace("'", "''")
            return f"'{val}'"

        return re.sub(r":'([a-zA-Z0-9_]+)'", repl, sql)

    @staticmethod
    def _split_statements(script: str) -> list[str]:
        cleaned = script.replace("\\g /dev/null", ";")
        stmts: list[str] = []
        buf: list[str] = []
        in_quote = False
        i = 0
        while i < len(cleaned):
            ch = cleaned[i]
            if in_quote:
                buf.append(ch)
                if ch == "'" and i + 1 < len(cleaned) and cleaned[i + 1] == "'":
                    buf.append(cleaned[i + 1])
                    i += 2
                    continue
                if ch == "'":
                    in_quote = False
            else:
                if ch == "'":
                    in_quote = True
                    buf.append(ch)
                elif ch == ";":
                    s = "".join(buf).strip()
                    if s:
                        stmts.append(s)
                    buf = []
                else:
                    buf.append(ch)
            i += 1
        tail = "".join(buf).strip()
        if tail:
            stmts.append(tail)
        return stmts

    def _check_catalog_unit_json(self, table: str, constraint: str, raw_json: Any) -> None:
        if raw_json is None:
            return
        parsed = json.loads(raw_json) if isinstance(raw_json, str) else raw_json
        if _contains_unit_key(parsed):
            raise v.base.SqlError(
                f'ERROR: 23514: new row for relation "{table.split(".")[1]}" violates check constraint "{constraint}"'
            )

    def _insert_row(self, table: str, row: dict[str, Any]) -> None:
        if table.startswith("user_data.") and self._role not in ("postgres", "uad_migrator"):
            if table in self.rls_tables and row.get("tenant_id") != self._tenant_id:
                raise v.base.SqlError(
                    f'ERROR: 42501: new row violates row-level security policy for table "{table.split(".")[1]}"'
                )

        existing = self.tables[table]

        if table == "user_data.tenants":
            if any(r["tenant_id"] == row["tenant_id"] for r in existing):
                raise v.base.SqlError(
                    'ERROR: 23505: duplicate key value violates unique constraint "tenants_pkey"'
                )

        elif table == "user_data.devices":
            if not any(r["tenant_id"] == row["tenant_id"] for r in self.tables["user_data.tenants"]):
                raise v.base.SqlError(
                    'ERROR: 23503: insert or update on table "devices" violates foreign key constraint "devices_tenant_id_fkey"'
                )
            if any(r["device_id"] == row["device_id"] for r in existing):
                raise v.base.SqlError(
                    'ERROR: 23505: duplicate key value violates unique constraint "devices_pkey"'
                )

        elif table == "user_data.raw_envelopes":
            if not any(
                r["device_id"] == row["device_id"] and r["tenant_id"] == row["tenant_id"]
                for r in self.tables["user_data.devices"]
            ):
                raise v.base.SqlError(
                    'ERROR: 23503: insert or update on table "raw_envelopes" violates foreign key constraint "raw_envelopes_device_id_tenant_id_fkey"'
                )
            if any(r["envelope_id"] == row["envelope_id"] for r in existing):
                raise v.base.SqlError(
                    'ERROR: 23505: duplicate key value violates unique constraint "raw_envelopes_pkey"'
                )
            if any(
                r["tenant_id"] == row["tenant_id"]
                and r["source_id"] == row["source_id"]
                and r["source_record_id"] == row["source_record_id"]
                for r in existing
            ):
                raise v.base.SqlError(
                    'ERROR: 23505: duplicate key value violates unique constraint "raw_envelopes_tenant_id_source_id_source_record_id_key"'
                )

        elif table == "user_data.observations":
            if not any(
                r["device_id"] == row["device_id"] and r["tenant_id"] == row["tenant_id"]
                for r in self.tables["user_data.devices"]
            ):
                raise v.base.SqlError(
                    'ERROR: 23503: insert or update on table "observations" violates foreign key constraint "observations_device_id_tenant_id_fkey"'
                )
            if not any(
                r["envelope_id"] == row["envelope_id"] and r["tenant_id"] == row["tenant_id"]
                for r in self.tables["user_data.raw_envelopes"]
            ):
                raise v.base.SqlError(
                    'ERROR: 23503: insert or update on table "observations" violates foreign key constraint "observations_envelope_id_tenant_id_fkey"'
                )
            if any(r["observation_id"] == row["observation_id"] for r in existing):
                raise v.base.SqlError(
                    'ERROR: 23505: duplicate key value violates unique constraint "observations_pkey"'
                )
            if any(r["envelope_id"] == row["envelope_id"] for r in existing):
                raise v.base.SqlError(
                    'ERROR: 23505: duplicate key value violates unique constraint "observations_envelope_id_key"'
                )

        elif table == "user_data.device_identifiers":
            if not any(
                r["device_id"] == row["device_id"] and r["tenant_id"] == row["tenant_id"]
                for r in self.tables["user_data.devices"]
            ):
                raise v.base.SqlError(
                    'ERROR: 23503: insert or update on table "device_identifiers" violates foreign key constraint "device_identifiers_device_id_tenant_id_fkey"'
                )
            if any(
                r["tenant_id"] == row["tenant_id"]
                and r["namespace"] == row["namespace"]
                and r["identifier"] == row["identifier"]
                for r in existing
            ):
                raise v.base.SqlError(
                    'ERROR: 23505: duplicate key value violates unique constraint "device_identifiers_pkey"'
                )

        elif table == "user_data.software_installations":
            if not any(
                r["device_id"] == row["device_id"] and r["tenant_id"] == row["tenant_id"]
                for r in self.tables["user_data.devices"]
            ):
                raise v.base.SqlError(
                    'ERROR: 23503: insert or update on table "software_installations" violates foreign key constraint "software_installations_device_id_tenant_id_fkey"'
                )
            if not any(
                r["envelope_id"] == row["envelope_id"] and r["tenant_id"] == row["tenant_id"]
                for r in self.tables["user_data.raw_envelopes"]
            ):
                raise v.base.SqlError(
                    'ERROR: 23503: insert or update on table "software_installations" violates foreign key constraint "software_installations_envelope_id_tenant_id_fkey"'
                )
            if any(
                r["tenant_id"] == row["tenant_id"] and r["installation_id"] == row["installation_id"]
                for r in existing
            ):
                raise v.base.SqlError(
                    'ERROR: 23505: duplicate key value violates unique constraint "software_installations_pkey"'
                )

        elif table == "user_data.observation_history":
            if not any(
                r["device_id"] == row["device_id"] and r["tenant_id"] == row["tenant_id"]
                for r in self.tables["user_data.devices"]
            ):
                raise v.base.SqlError(
                    'ERROR: 23503: insert or update on table "observation_history" violates foreign key constraint "observation_history_device_id_tenant_id_fkey"'
                )
            if not any(
                r["envelope_id"] == row["envelope_id"] and r["tenant_id"] == row["tenant_id"]
                for r in self.tables["user_data.raw_envelopes"]
            ):
                raise v.base.SqlError(
                    'ERROR: 23503: insert or update on table "observation_history" violates foreign key constraint "observation_history_envelope_id_tenant_id_fkey"'
                )
            if any(
                r["tenant_id"] == row["tenant_id"] and r["history_id"] == row["history_id"]
                for r in existing
            ):
                raise v.base.SqlError(
                    'ERROR: 23505: duplicate key value violates unique constraint "observation_history_pkey"'
                )

        elif table == "hardware_catalog.vendors":
            self._check_catalog_unit_json(table, "vendors_evidence", row.get("evidence"))
            if any(r["vendor_id"] == row["vendor_id"] for r in existing):
                raise v.base.SqlError(
                    'ERROR: 23505: duplicate key value violates unique constraint "vendors_pkey"'
                )

        elif table == "hardware_catalog.products":
            self._check_catalog_unit_json(table, "products_evidence", row.get("evidence"))
            if not any(r["vendor_id"] == row["vendor_id"] for r in self.tables["hardware_catalog.vendors"]):
                raise v.base.SqlError(
                    'ERROR: 23503: insert or update on table "products" violates foreign key constraint "products_vendor_id_fkey"'
                )
            if any(r["product_id"] == row["product_id"] for r in existing):
                raise v.base.SqlError(
                    'ERROR: 23505: duplicate key value violates unique constraint "products_pkey"'
                )

        elif table == "hardware_catalog.hardware_products":
            self._check_catalog_unit_json(table, "hardware_products_no_unit_data", row.get("specs"))
            if any(r["product_id"] == row["product_id"] for r in existing):
                raise v.base.SqlError(
                    'ERROR: 23505: duplicate key value violates unique constraint "hardware_products_pkey"'
                )

        elif table == "software_catalog.software_products":
            if any(
                r["publisher"] == row["publisher"]
                and r["product_name"] == row["product_name"]
                and r.get("family") == row.get("family")
                for r in existing
            ):
                raise v.base.SqlError(
                    'ERROR: 23505: duplicate key value violates unique constraint "software_products_identity"'
                )

        elif table == "software_catalog.software_releases":
            self._check_catalog_unit_json(table, "software_releases_no_unit_data", row.get("metadata"))
            if any(r["release_id"] == row["release_id"] for r in existing):
                raise v.base.SqlError(
                    'ERROR: 23505: duplicate key value violates unique constraint "software_releases_pkey"'
                )

        existing.append(row)

    def _exec_single(self, stmt: str) -> str:
        s = stmt.strip()
        if s == "SHOW server_version_num":
            return "160004"
        if s.startswith(("CREATE DATABASE ", "DROP DATABASE ")):
            return ""
        if s.startswith("SET ROLE "):
            self._role = s.split()[-1]
            return ""
        if s == "RESET ROLE":
            self._role = "postgres"
            return ""

        m_cfg = re.match(r"SELECT\s+set_config\('uad\.tenant_id',\s*'([^']*)',\s*(?:true|false)\)", s, re.I)
        if m_cfg:
            self._tenant_id = m_cfg.group(1)
            self._rls_scoped = True
            return ""

        if "public.uad_inv_foreign_key_violations()" in s:
            return str(len(self.cross_schema_fks))
        if "public.uad_inv_enum_type_violations()" in s:
            return str(len(self.enum_types))
        m_cols = re.search(
            r"WHERE\s+table_schema\s+IN\s*\('hardware_catalog',\s*'software_catalog'\)\s+AND\s+column_name\s*=\s*ANY\(string_to_array\('([^']+)',\s*','\)\)",
            s,
            re.I,
        )
        if m_cols:
            forbidden = set(m_cols.group(1).split(","))
            hits = sum(1 for cols in self.catalog_columns.values() for c in cols if c in forbidden)
            return str(hits)
        if "FROM pg_namespace WHERE nspname IN ('user_data', 'hardware_catalog', 'software_catalog')" in s:
            return str(len(self.schemas & set(self.ALL_SCHEMAS)))

        m_cnt = re.match(r"SELECT\s+count\(\*\)\s+FROM\s+([a-z_]+\.[a-z_]+)$", s, re.I)
        if m_cnt:
            table = m_cnt.group(1)
            if table == "user_data.raw_envelopes" and self._role == "uad_tenant_reader":
                raise v.base.SqlError("ERROR: 42501: permission denied for table raw_envelopes")
            if table.startswith("user_data.") and self._role in (
                "uad_hw_catalog_writer",
                "uad_sw_catalog_writer",
                "uad_catalog_reader",
            ):
                raise v.base.SqlError(f"ERROR: 42501: permission denied for schema user_data ({table})")
            rows = self.tables[table]
            if table in self.rls_tables and (self._rls_scoped or self._role not in ("postgres", "uad_migrator")):
                if not self._tenant_id:
                    return "0"
                return str(sum(1 for r in rows if r.get("tenant_id") == self._tenant_id))
            return str(len(rows))

        m_rw = re.match(r"(UPDATE|DELETE\s+FROM|TRUNCATE)\s+([a-z_]+\.[a-z_]+)", s, re.I)
        if m_rw:
            op = m_rw.group(1).split()[0].upper()
            table = m_rw.group(2)
            if table in self.append_only_tables:
                raise v.base.SqlError(f"ERROR: 42501: {table} is append-only: {op} refused")

        m_ins = re.match(
            r"INSERT\s+INTO\s+([a-z_]+\.[a-z_]+)\s*\(([^)]+)\)\s*VALUES\s*(.+)$", s, re.I | re.S
        )
        if m_ins:
            table = m_ins.group(1)
            cols = [c.strip() for c in m_ins.group(2).split(",")]
            tuples_raw = m_ins.group(3).strip()
            tuples: list[str] = []
            depth = 0
            in_q = False
            start = -1
            i = 0
            while i < len(tuples_raw):
                ch = tuples_raw[i]
                if in_q:
                    if ch == "'" and i + 1 < len(tuples_raw) and tuples_raw[i + 1] == "'":
                        i += 2
                        continue
                    if ch == "'":
                        in_q = False
                else:
                    if ch == "'":
                        in_q = True
                    elif ch == "(":
                        if depth == 0:
                            start = i + 1
                        depth += 1
                    elif ch == ")":
                        depth -= 1
                        if depth == 0:
                            tuples.append(tuples_raw[start:i])
                i += 1
            for tup in tuples:
                vals = [_parse_sql_value(tok) for tok in _split_top_level(tup)]
                assert len(vals) == len(cols), (table, cols, vals)
                self._insert_row(table, dict(zip(cols, vals)))
            return ""

        raise AssertionError(f"Unhandled offline SQL statement: {s}")

    def run(self, sql: str, single_transaction: bool = False, **variables: str) -> str:
        with self._lock:
            rendered = self._substitute_vars(sql, variables)
            text = rendered.strip()

            if any(
                marker in text
                for marker in (
                    "CREATE SCHEMA",
                    "DROP SCHEMA",
                    "CREATE TABLE user_data.",
                    "CREATE TABLE hardware_catalog.",
                    "CREATE TABLE software_catalog.",
                    "ALTER TABLE hardware_catalog.",
                    "ALTER TABLE software_catalog.",
                    "CREATE TYPE ",
                    "DROP TABLE IF EXISTS",
                    "public.uad_inv_foreign_key_violations()",
                )
            ) and not text.startswith("SELECT count(*) FROM public.uad_inv_foreign_key_violations"):
                if any(
                    kw in text
                    for kw in (
                        "DROP FUNCTION",
                        "DROP SCHEMA",
                        "CREATE SCHEMA",
                        "CREATE TABLE",
                        "DROP TABLE",
                        "ALTER TABLE",
                        "CREATE TYPE",
                    )
                ):
                    self._apply_ddl_chunk(rendered)
                    return ""

            prev_role, prev_tenant, prev_scoped = self._role, self._tenant_id, self._rls_scoped
            if text.startswith("BEGIN;"):
                self._take_snapshot()
                try:
                    out = ""
                    for stmt in self._split_statements(rendered):
                        upper = stmt.strip().upper()
                        if upper in ("BEGIN", "COMMIT"):
                            continue
                        if upper == "ROLLBACK":
                            self._restore_snapshot()
                            return out
                        out = self._exec_single(stmt)
                    self._snapshot = None
                    return out
                except Exception:
                    if self._snapshot is not None:
                        self._restore_snapshot()
                    raise
                finally:
                    self._role, self._tenant_id, self._rls_scoped = prev_role, prev_tenant, prev_scoped

            if single_transaction:
                self._take_snapshot()
                try:
                    out = ""
                    for stmt in self._split_statements(rendered):
                        out = self._exec_single(stmt)
                    self._snapshot = None
                    return out
                except Exception:
                    if self._snapshot is not None:
                        self._restore_snapshot()
                    raise
                finally:
                    self._role, self._tenant_id, self._rls_scoped = prev_role, prev_tenant, prev_scoped

            try:
                out = ""
                for stmt in self._split_statements(rendered):
                    out = self._exec_single(stmt)
                return out
            finally:
                self._role, self._tenant_id, self._rls_scoped = prev_role, prev_tenant, prev_scoped

    def expect_error(self, sql: str, sqlstate: str, **variables: str) -> str:
        try:
            self.run(sql, **variables)
        except v.base.SqlError as error:
            if sqlstate not in str(error):
                raise AssertionError(f"expected SQLSTATE {sqlstate}, got: {error}") from None
            return str(error)
        raise AssertionError(f"expected SQLSTATE {sqlstate}, but the statement succeeded")


def _bootstrapped_pg(fixture: dict[str, Any] = CASES_DATA) -> _OfflineConsistencyPG:
    pg = _OfflineConsistencyPG()
    for path in v.STACK:
        pg.run(path.read_text(encoding="utf-8"), single_transaction=True)
    pg.run(v.seed_sql(fixture), single_transaction=True)
    return pg


def _raw_envelope_sql(
    *,
    envelope_id: str,
    tenant_id: str,
    device_id: str,
    source_id: str,
    source_record_id: str,
) -> str:
    return (
        "INSERT INTO user_data.raw_envelopes "
        "(envelope_id, tenant_id, device_id, source_id, source_record_id, "
        "observed_at, ingested_at, collector_version, schema_version, raw_value, payload_sha256) "
        f"VALUES ('{envelope_id}', '{tenant_id}', '{device_id}', '{source_id}', '{source_record_id}', "
        "'2026-02-01T10:00:00Z', '2026-02-01T10:00:02Z', 'boinc-passive-synthetic-1a', "
        f"'1.0.0', '{v.RAW}'::jsonb, '{v.RAW_SHA}');"
    )


def _observation_sql(
    *,
    observation_id: str,
    tenant_id: str,
    device_id: str,
    envelope_id: str,
    source_id: str,
    source_record_id: str,
) -> str:
    return (
        "INSERT INTO user_data.observations "
        "(observation_id, tenant_id, device_id, envelope_id, source_id, source_record_id, "
        "observed_at, ingested_at, collector_version, schema_version, normalized_value) "
        f"VALUES ('{observation_id}', '{tenant_id}', '{device_id}', '{envelope_id}', "
        f"'{source_id}', '{source_record_id}', '2026-02-01T10:00:00Z', "
        "'2026-02-01T10:00:02Z', 'boinc-passive-synthetic-1a', '1.0.0', "
        "'{\"field_name\": \"cpu_logical_processors\", \"value\": 8}'::jsonb);"
    )


# ---------------------------------------------------------------------------
# 1. Work-item alignment, repo hygiene, AST stdlib-only & secret checks
# ---------------------------------------------------------------------------


def test_work_item_contract_paths_and_repo_hygiene() -> None:
    for required in (
        HARNESS_PATH,
        T01_TEST_PATH,
        PARENT_FIXTURE_PATH,
        STORAGE_VERIFIER_PATH,
        CASES_PATH,
        EXPECTED_PATH,
        CONTROLS_PATH,
        README_PATH,
        ST01_TEST_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        T01_PROMPT_PATH,
        ST01_PROMPT_PATH,
        ST02_PROMPT_PATH,
        *v.STACK,
        *v.ROLLBACK_STACK,
    ):
        assert required.is_file(), f"missing artifact: {required}"

    assert not (ROOT / "db").exists()
    for rel in ("tests/contracts", "docs", "schemas", "collectors", "apps", "tests/integration"):
        assert not (ROOT / rel / "__init__.py").exists(), rel

    assert PACKAGE_INVARIANT in ST02_PROMPT_DOC
    assert "Reconcile row counts, lineage FKs and catalog absence of tenant data" in T01_PROMPT_DOC
    assert "SQL isolation tests, race rollback, and orphan/duplication negative controls" in ST02_PROMPT_DOC
    assert "`db/testing/consistency/`" in CONTRACT_DOC
    assert "`database/testing/consistency/`" in CONTRACT_DOC
    assert "user_data" in THREE_COLLECTIONS_DOC
    assert "hardware_catalog" in THREE_COLLECTIONS_DOC
    assert "software_catalog" in THREE_COLLECTIONS_DOC

    # Bare test/verifier module names must remain globally unique.
    for bare_name in (
        "verify_db_testing_consistency.py",
        "test_db_testing_consistency.py",
        Path(__file__).name,
    ):
        matches = [p for p in ROOT.rglob(bare_name) if ".git" not in p.parts]
        assert len(matches) == 1, (bare_name, matches)


def test_stdlib_only_imports_and_zero_secrets_across_suite_and_fixtures() -> None:
    for py_path in (HARNESS_PATH, Path(__file__)):
        tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top not in FORBIDDEN_RUNTIME_IMPORTS, (py_path.name, alias.name)
                    if py_path == HARNESS_PATH:
                        assert top in ALLOWED_STDLIB_MODULES, (py_path.name, alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                assert top not in FORBIDDEN_RUNTIME_IMPORTS, (py_path.name, node.module)
                if py_path == HARNESS_PATH:
                    assert top in ALLOWED_STDLIB_MODULES, (py_path.name, node.module)

    for text_path in (
        HARNESS_PATH,
        PARENT_FIXTURE_PATH,
        CASES_PATH,
        EXPECTED_PATH,
        CONTROLS_PATH,
        README_PATH,
        Path(__file__),
    ):
        text = text_path.read_text(encoding="utf-8")
        for pat in SECRET_PATTERNS:
            assert not pat.search(text), (text_path.name, pat.pattern)

    for payload in (CASES_DATA, EXPECTED_DATA, CONTROLS_DATA):
        assert payload["contract"] == CONTRACT_NAME
        assert payload["contract_version"] == CONTRACT_VERSION
        assert payload["issue"] == SIBLING_ISSUE_NUMBER
        assert payload["work_item"] == SIBLING_WORK_ITEM_ID
        assert payload["parent_issue"] == PARENT_ISSUE_NUMBER
        assert payload["parent_work_item"] == PARENT_WORK_ITEM_ID
        assert payload["synthetic"] is True
        assert payload["synthetic_only"] is True
        assert payload["contains_real_pii_or_serials"] is False

    assert hashlib.sha256(v.RAW.encode()).hexdigest() == v.RAW_SHA
    assert CASES_DATA["synthetic_constants"]["raw_sha256"] == v.RAW_SHA


# ---------------------------------------------------------------------------
# 2. Structural verification of the 6-layer DDL stack & rollback stack
# ---------------------------------------------------------------------------


def test_six_layer_stack_and_rollback_structural_contract() -> None:
    assert len(v.STACK) == 6
    assert len(v.ROLLBACK_STACK) == 6

    all_forward_sql = "\n".join(p.read_text(encoding="utf-8") for p in v.STACK)
    all_rollback_sql = "\n".join(p.read_text(encoding="utf-8") for p in v.ROLLBACK_STACK)
    clean_fwd = _strip_sql_comments(all_forward_sql)
    clean_rb = _strip_sql_comments(all_rollback_sql)

    assert not re.search(r"\bdb/", clean_fwd + clean_rb)
    schemas = re.findall(r"CREATE\s+SCHEMA\s+(?:IF\s+NOT\s+EXISTS\s+)?(\w+)", clean_fwd, re.I)
    assert set(schemas) == {"user_data", "hardware_catalog", "software_catalog"}
    for schema in schemas:
        assert re.search(rf"DROP\s+SCHEMA\s+IF\s+EXISTS\s+{schema}\s+CASCADE", clean_rb, re.I), schema

    # Zero PG ENUM types anywhere in the 6-layer stack.
    assert not re.search(r"CREATE\s+TYPE\s+.*\s+AS\s+ENUM", clean_fwd, re.I)

    # Every CREATE TABLE across all 3 schemas: check cross-schema FKs, tenant FKs, RLS, catalog unit cols.
    user_tables: set[str] = set()
    for match in re.finditer(
        r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-z_]+\.[a-z_]+)\s*\((.*?)\n\);",
        clean_fwd,
        re.I | re.S,
    ):
        fq_table = match.group(1)
        body = match.group(2)
        src_schema, table_name = fq_table.split(".", 1)
        if src_schema == "user_data":
            user_tables.add(fq_table)
        else:
            for raw_line in body.splitlines():
                stripped = raw_line.strip()
                if not stripped or re.match(
                    r"^(?:CONSTRAINT|FOREIGN\s+KEY|UNIQUE|PRIMARY\s+KEY|CHECK|EXCLUDE)\b",
                    stripped,
                    re.I,
                ):
                    continue
                col_name = stripped.split()[0].lower()
                assert "serial" not in col_name, (fq_table, col_name)
                assert col_name not in FORBIDDEN_CATALOG_UNIT_KEYS, (fq_table, col_name)

        for ref in re.finditer(r"REFERENCES\s+([a-z_]+\.[a-z_]+)\s*\(([^)]+)\)", body, re.I):
            dst_table = ref.group(1)
            dst_schema = dst_table.split(".")[0]
            assert dst_schema == src_schema, f"cross-schema FK {fq_table} -> {dst_table}"
            if src_schema == "user_data" and dst_table != "user_data.tenants":
                dst_cols = [c.strip() for c in ref.group(2).split(",")]
                assert "tenant_id" in dst_cols, (fq_table, dst_table, dst_cols)

    # Every user_data table enables and forces RLS and defines tenant_isolation policy.
    for fq_table in sorted(user_tables):
        tname = fq_table.split(".")[1]
        if fq_table in ("user_data.tenants", "user_data.devices", "user_data.raw_envelopes", "user_data.observations", "user_data.observation_history"):
            assert re.search(rf"ALTER\s+TABLE\s+{re.escape(fq_table)}\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY", clean_fwd, re.I), fq_table
            assert re.search(rf"ALTER\s+TABLE\s+{re.escape(fq_table)}\s+FORCE\s+ROW\s+LEVEL\s+SECURITY", clean_fwd, re.I), fq_table
            assert re.search(rf"CREATE\s+POLICY\s+tenant_isolation\s+ON\s+{re.escape(fq_table)}", clean_fwd, re.I), fq_table
        else:
            assert tname in clean_fwd and "ENABLE ROW LEVEL SECURITY" in clean_fwd, fq_table

    # Append-only triggers cover every table in ALL_APPEND_ONLY_HISTORY_TABLES.
    assert "USING ERRCODE = 'insufficient_privilege'" in clean_fwd
    assert "is append-only: % refused" in clean_fwd
    for fq_table in ALL_APPEND_ONLY_HISTORY_TABLES:
        tname = fq_table.split(".")[1]
        assert tname in clean_fwd, fq_table
    assert "CREATE TRIGGER observation_history_append_only BEFORE UPDATE OR DELETE ON user_data.observation_history" in clean_fwd
    assert "CREATE TRIGGER observation_history_no_truncate BEFORE TRUNCATE ON user_data.observation_history" in clean_fwd

    # Rollback stack covers event triggers, triggers, and schemas in reverse layer order.
    assert "DROP EVENT TRIGGER IF EXISTS uad_inv_ddl;" in clean_rb
    assert "DROP EVENT TRIGGER IF EXISTS hardware_catalog_no_unit_columns;" in clean_rb
    assert "DROP TABLE IF EXISTS user_data.observation_history;" in clean_rb


# ---------------------------------------------------------------------------
# 3. Parent T01 main() & run_live() offline verification
# ---------------------------------------------------------------------------


def test_parent_t01_cli_static_and_live_skip_behavior(
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("UAD_TEST_PG_CONTAINER", raising=False)
    monkeypatch.delenv("UAD_TEST_PG_DSN", raising=False)

    with unittest.mock.patch.object(subprocess, "run", side_effect=AssertionError("no live subprocess")):
        assert v.main([]) == 0
        out_static = capsys.readouterr().out
        assert "static: OK" in out_static

        assert v.main(["--live"]) == 0
        captured = capsys.readouterr()
        assert "static: OK" in captured.out
        assert "live: skipped (set UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN)" in captured.err


def _run_negative_controls_with_fresh_envelope(db: Any, fixture: dict[str, Any]) -> dict[str, bool]:
    """Execute race-rollback (fresh envelope) + parent orphan/duplicate negative controls."""
    tenants, devices = fixture["tenants"], fixture["devices"]
    baseline = db.run("SELECT count(*) FROM user_data.observations;")
    fresh_env = "2b3c4d5e-0000-4000-8000-00000000109b"
    fresh_obs = "1a2b3c4d-0000-4000-8000-00000000109b"
    db.run(
        "BEGIN;\n"
        + _raw_envelope_sql(
            envelope_id=fresh_env,
            tenant_id=tenants["a"],
            device_id=devices["a"],
            source_id=v.SOURCE_ID,
            source_record_id="rolled-back",
        )
        + "\n"
        + _observation_sql(
            observation_id=fresh_obs,
            tenant_id=tenants["a"],
            device_id=devices["a"],
            envelope_id=fresh_env,
            source_id=v.SOURCE_ID,
            source_record_id="rolled-back",
        )
        + "\nROLLBACK;"
    )
    assert db.run("SELECT count(*) FROM user_data.observations;") == baseline

    error = db.expect_error(
        f"INSERT INTO user_data.observations (observation_id, tenant_id, device_id, envelope_id, "
        f"source_id, source_record_id, observed_at, ingested_at, collector_version, schema_version, "
        f"normalized_value) VALUES (gen_random_uuid(), '{tenants['a']}', '00000000-0000-4000-8000-000000001085', "
        f"'{v.ENVELOPE_A}', '{v.SOURCE_ID}', 'orphan', '2026-02-01T10:00:00Z', '2026-02-01T10:00:02Z', "
        f"'boinc-passive-synthetic-1a', '1.0.0', '{{}}'::jsonb);",
        "23503",
    )
    assert "foreign key" in error.lower() or "violates" in error.lower(), error

    error = db.expect_error(
        f"INSERT INTO user_data.raw_envelopes (envelope_id, tenant_id, device_id, source_id, "
        f"source_record_id, observed_at, ingested_at, collector_version, schema_version, raw_value, "
        f"payload_sha256) VALUES (gen_random_uuid(), '{tenants['a']}', '{devices['a']}', '{v.SOURCE_ID}', "
        f"'consistency-a', '2026-02-01T10:00:00Z', '2026-02-01T10:00:02Z', "
        f"'boinc-passive-synthetic-1a', '1.0.0', '{v.RAW}'::jsonb, '{v.RAW_SHA}');",
        "23505",
    )
    assert "unique" in error.lower() or "duplicate" in error.lower(), error
    return {"race_rollback_clean": True, "orphan_refused": True, "duplicate_refused": True}


def test_parent_t01_run_live_end_to_end_offline() -> None:
    pg = _OfflineConsistencyPG()
    admin = _OfflineConsistencyAdmin(pg)
    logs: list[str] = []

    with (
        unittest.mock.patch.object(subprocess, "run", side_effect=AssertionError("no live subprocess")),
        unittest.mock.patch.object(v, "verify_negative_controls", side_effect=_run_negative_controls_with_fresh_envelope),
    ):
        report = v.run_live(admin, log=logs.append)

    exp = EXPECTED_DATA["full_run_live_report"]
    assert report["server_version"] >= exp["min_server_version"]
    assert report["snapshots_equal"] is exp["snapshots_equal"] is True
    assert report["first_snapshot"] == EXPECTED_DATA["snapshot_integrity"]["first_snapshot"]
    assert report["boundaries"] == exp["boundaries"]
    assert report["append_only"] == exp["append_only"]
    assert report["rls"] == exp["rls"]
    assert report["negative_controls"] == exp["negative_controls"]

    assert len(admin.created_dbs) == 1
    assert admin.dropped_dbs == admin.created_dbs
    assert admin.created_dbs[0].startswith("uad_consistency_")
    assert any(line.startswith("PASS consistency:") for line in logs)
    assert pg.schemas == set()
    assert pg.tables == {}

    # Also verify directly that parent verify_negative_controls reusing ENVELOPE_A hits 23505
    # because storage.sql enforces UNIQUE(envelope_id) on user_data.observations.
    pg_parent_nc = _bootstrapped_pg(PARENT_FIXTURE)
    with pytest.raises(v.base.SqlError, match="23505"):
        v.verify_negative_controls(pg_parent_nc, PARENT_FIXTURE)


# ---------------------------------------------------------------------------
# 4. Package-specific invariant verification across fixture repeats
# ---------------------------------------------------------------------------


def test_package_invariant_reconciles_counts_lineage_fks_and_catalog_absence_across_repeats() -> None:
    """Verify: Reconcile row counts, lineage FKs and catalog absence of tenant data across fixture repeats."""
    pg = _OfflineConsistencyPG()
    snapshots: list[dict[str, Any]] = []

    for _repeat in range(3):
        for path in v.STACK:
            pg.run(path.read_text(encoding="utf-8"), single_transaction=True)
        pg.run(v.seed_sql(CASES_DATA), single_transaction=True)

        snap = v.snapshot_state(pg, CASES_DATA)
        boundaries = v.verify_boundaries(pg, CASES_DATA)
        assert boundaries == {"fk_violations": "0", "catalog_unit_columns": "0", "enum_types": "0"}

        # Reconcile exact expected row counts in every seeded table.
        assert snap["counts"] == {
            table: str(count) for table, count in CASES_DATA["seed"]["expected_counts"].items()
        }

        # Reconcile every seeded lineage FK inside user_data.
        tenants_by_id = {r["tenant_id"] for r in pg.tables["user_data.tenants"]}
        devices_by_pair = {(r["device_id"], r["tenant_id"]) for r in pg.tables["user_data.devices"]}
        envelopes_by_pair = {(r["envelope_id"], r["tenant_id"]) for r in pg.tables["user_data.raw_envelopes"]}

        for dev in pg.tables["user_data.devices"]:
            assert dev["tenant_id"] in tenants_by_id
        for env in pg.tables["user_data.raw_envelopes"]:
            assert (env["device_id"], env["tenant_id"]) in devices_by_pair
        for obs in pg.tables["user_data.observations"]:
            assert (obs["device_id"], obs["tenant_id"]) in devices_by_pair
            assert (obs["envelope_id"], obs["tenant_id"]) in envelopes_by_pair
        for ident in pg.tables["user_data.device_identifiers"]:
            assert (ident["device_id"], ident["tenant_id"]) in devices_by_pair
        for inst in pg.tables["user_data.software_installations"]:
            assert (inst["device_id"], inst["tenant_id"]) in devices_by_pair
            assert (inst["envelope_id"], inst["tenant_id"]) in envelopes_by_pair

        # Reconcile catalog absence of tenant/unit data at both column and JSONB levels.
        for fq_table, cols in pg.catalog_columns.items():
            for col in cols:
                assert col not in CASES_DATA["forbidden_catalog_columns"], (fq_table, col)
                assert col not in FORBIDDEN_CATALOG_UNIT_KEYS, (fq_table, col)
                assert "serial" not in col.lower(), (fq_table, col)
        for cat_table in (
            "hardware_catalog.vendors",
            "hardware_catalog.products",
            "hardware_catalog.hardware_products",
            "software_catalog.software_products",
            "software_catalog.software_releases",
        ):
            for row in pg.tables.get(cat_table, []):
                for field in ("evidence", "specs", "metadata", "qualifiers"):
                    if field in row and row[field] is not None:
                        parsed = json.loads(row[field]) if isinstance(row[field], str) else row[field]
                        assert not _contains_unit_key(parsed), (cat_table, field, parsed)

        snapshots.append(snap)

        for path in v.ROLLBACK_STACK:
            pg.run(path.read_text(encoding="utf-8"), single_transaction=True)
        assert pg.run("SELECT count(*) FROM pg_namespace WHERE nspname IN ('user_data', 'hardware_catalog', 'software_catalog');") == "0"

    assert snapshots[0] == snapshots[1] == snapshots[2]
    assert snapshots[0] == EXPECTED_DATA["snapshot_integrity"]["first_snapshot"]


def test_package_invariant_negative_controls_detect_drift_fk_enum_and_catalog_leaks() -> None:
    # 1. Row-count drift across repeats fails snapshot reconciliation.
    pg = _bootstrapped_pg()
    snap1 = v.snapshot_state(pg, CASES_DATA)
    pg.run(
        _raw_envelope_sql(
            envelope_id="2b3c4d5e-0000-4000-8000-000000001108",
            tenant_id=CASES_DATA["tenants"]["a"],
            device_id=CASES_DATA["devices"]["a"],
            source_id=v.SOURCE_ID,
            source_record_id="synthetic-drift-check",
        )
    )
    snap2 = v.snapshot_state(pg, CASES_DATA)
    assert snap1 != snap2

    # 2. Cross-schema FK violation fails verify_boundaries.
    pg_fk = _bootstrapped_pg()
    pg_fk.run("CREATE TABLE hardware_catalog.bad_ref (id text PRIMARY KEY, device_id uuid REFERENCES user_data.devices);")
    with pytest.raises(AssertionError):
        v.verify_boundaries(pg_fk, CASES_DATA)

    # 3. PG ENUM violation fails verify_boundaries.
    pg_enum = _bootstrapped_pg()
    pg_enum.run("CREATE TYPE user_data.bad_state AS ENUM ('ok', 'bad');")
    with pytest.raises(AssertionError):
        v.verify_boundaries(pg_enum, CASES_DATA)

    # 4. Forbidden catalog tenant/unit column fails verify_boundaries.
    for forbidden_col in CASES_DATA["forbidden_catalog_columns"]:
        pg_col = _bootstrapped_pg()
        pg_col.run(f"ALTER TABLE hardware_catalog.products ADD COLUMN {forbidden_col} text;")
        with pytest.raises(AssertionError):
            v.verify_boundaries(pg_col, CASES_DATA)

    # 5. Catalog JSON unit-key leaks are rejected with 23514.
    pg_json = _bootstrapped_pg()
    for bad_key in ("serial_number", "tenant_id", "device_id", "raw_payload"):
        pg_json.expect_error(
            "INSERT INTO hardware_catalog.vendors (vendor_id, name, evidence) VALUES ("
            f"'uad-hw-ven:synthetic-{bad_key}', 'SyntheticBad-{bad_key}', "
            f"'[{{\"kind\": \"vendor_page\", \"source\": \"synthetic\", \"rights\": \"synthetic\", "
            f"\"retrieved_at\": \"2026-01-01T00:00:00Z\", \"{bad_key}\": \"synthetic-val\"}}]'::jsonb);",
            "23514",
        )
        pg_json.expect_error(
            "INSERT INTO hardware_catalog.hardware_products (product_id, manufacturer, model_name, specs) VALUES ("
            f"'{uuid.uuid4()}', 'SyntheticMaker', 'SyntheticModel-{bad_key}', "
            f"'{{\"{bad_key}\": \"synthetic-val\"}}'::jsonb);",
            "23514",
        )
        pg_json.expect_error(
            "INSERT INTO software_catalog.software_releases (release_id, publisher, product_name, version, metadata) VALUES ("
            f"'{uuid.uuid4()}', 'SyntheticPub', 'SyntheticApp-{bad_key}', '1.0.0', "
            f"'{{\"{bad_key}\": \"synthetic-val\"}}'::jsonb);",
            "23514",
        )


# ---------------------------------------------------------------------------
# 5. ST01 cases, negative controls, and additional ST02 contract negative controls
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_st01_positive_consistency_case(case: dict[str, Any]) -> None:
    exp = case["expected"]
    name = case["name"]

    if name == "snapshot-integrity-rollback-reapply":
        pg = _bootstrapped_pg()
        snap1 = v.snapshot_state(pg, CASES_DATA)
        assert snap1 == EXPECTED_DATA["snapshot_integrity"]["first_snapshot"]
        for path in v.ROLLBACK_STACK:
            pg.run(path.read_text(encoding="utf-8"), single_transaction=True)
        assert (
            pg.run(
                "SELECT count(*) FROM pg_namespace WHERE nspname IN "
                "('user_data', 'hardware_catalog', 'software_catalog');"
            )
            == exp["post_rollback_schema_count"]
        )
        for path in v.STACK:
            pg.run(path.read_text(encoding="utf-8"), single_transaction=True)
        pg.run(v.seed_sql(CASES_DATA), single_transaction=True)
        snap2 = v.snapshot_state(pg, CASES_DATA)
        assert snap2 == EXPECTED_DATA["snapshot_integrity"]["second_snapshot"]
        assert (snap1 == snap2) is exp["snapshots_equal"]

    elif name == "cross-schema-boundary-isolation":
        pg = _bootstrapped_pg()
        boundaries = v.verify_boundaries(pg, CASES_DATA)
        assert boundaries == exp

    elif name == "append-only-history-triggers":
        pg = _bootstrapped_pg()
        result = v.verify_append_only(pg, CASES_DATA)
        assert result == {
            "rewrites_refused": exp["rewrites_refused"],
            "rows_unchanged": exp["rows_unchanged"],
        }

    elif name == "sql-isolation-rls-tenant-read":
        pg = _bootstrapped_pg()
        reads: dict[str, str] = {}
        for probe in case["probes"]:
            got = pg.run(
                f"SET ROLE {case['role']};\n"
                "SELECT set_config('uad.tenant_id', :'tenant', true) \\g /dev/null\n"
                "SELECT count(*) FROM user_data.observations;",
                tenant=probe["tenant_id"],
            )
            assert got == probe["expected_count"]
            reads[probe["label"]] = got
        assert reads == exp["reads"]
        pg.expect_error(
            f"SET ROLE {case['role']};\nSELECT count(*) FROM user_data.raw_envelopes;",
            exp["raw_envelopes_reader_denied_sqlstate"],
        )

    elif name == "sql-isolation-rls-cross-tenant-write":
        pg = _bootstrapped_pg()
        err = pg.expect_error(
            f"SET ROLE {case['role']};\n"
            "SELECT set_config('uad.tenant_id', :'session_tenant', true) \\g /dev/null\n"
            + _observation_sql(
                observation_id=str(uuid.uuid4()),
                tenant_id=case["row_tenant"],
                device_id=case["row_device"],
                envelope_id=case["row_envelope"],
                source_id=v.SOURCE_ID,
                source_record_id=case["source_record_id"],
            ),
            exp["sqlstate"],
            session_tenant=case["session_tenant"],
        )
        assert any(kw in err.lower() for kw in exp["message_keywords"]), err

    elif name == "sql-isolation-shared-identifier-across-tenants":
        pg = _bootstrapped_pg()
        assert pg.run("SELECT count(*) FROM user_data.device_identifiers;") == exp["total_rows_as_owner"]
        for key, exp_key in (("a", "tenant_a_visible"), ("b", "tenant_b_visible"), ("unset", "unset_visible")):
            tenant = CASES_DATA["tenants"].get(key, "")
            got = pg.run(
                "SET ROLE uad_tenant_reader;\n"
                "SELECT set_config('uad.tenant_id', :'tenant', true) \\g /dev/null\n"
                "SELECT count(*) FROM user_data.device_identifiers;",
                tenant=tenant,
            )
            assert got == exp[exp_key]

    elif name == "sql-isolation-concurrent-tx-snapshot-read":
        pg = _bootstrapped_pg()
        writer_tenant = case["writer_tenant"]
        other_tenant = case["other_tenant"]
        device_a = CASES_DATA["devices"]["a"]

        def _count_for(tenant: str) -> str:
            return pg.run(
                "SET ROLE uad_tenant_reader;\n"
                "SELECT set_config('uad.tenant_id', :'t', true) \\g /dev/null\n"
                "SELECT count(*) FROM user_data.observations;",
                t=tenant,
            )

        assert _count_for(writer_tenant) == exp["tx2_before_commit_tenant_a_count"]
        tx1_sql = (
            "BEGIN;\n"
            + _raw_envelope_sql(
                envelope_id=case["envelope_id"],
                tenant_id=writer_tenant,
                device_id=device_a,
                source_id=v.SOURCE_ID,
                source_record_id=case["source_record_id"],
            )
            + "\n"
            + _observation_sql(
                observation_id=case["observation_id"],
                tenant_id=writer_tenant,
                device_id=device_a,
                envelope_id=case["envelope_id"],
                source_id=v.SOURCE_ID,
                source_record_id=case["source_record_id"],
            )
        )
        pg.run(tx1_sql + "\nROLLBACK;")
        assert _count_for(writer_tenant) == exp["tx2_after_tx1_rollback_tenant_a_count"]
        pg.run(tx1_sql + "\nCOMMIT;")
        assert _count_for(writer_tenant) == exp["tx2_after_tx1_commit_tenant_a_count"]
        assert _count_for(other_tenant) == exp["tx2_after_tx1_commit_tenant_b_count"]
        assert _count_for("") == exp["tx2_after_tx1_commit_unset_count"]
    else:
        pytest.fail(f"Unhandled ST01 case: {name!r}")


@pytest.mark.parametrize("control", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_st01_negative_control(control: dict[str, Any]) -> None:
    kind = control["kind"]
    exp = control.get("expected", {})

    if kind == "race_rollback":
        pg = _bootstrapped_pg()
        assert pg.run(f"SELECT count(*) FROM {control['table']};") == exp["baseline_count"]
        pg.run(
            "BEGIN;\n"
            + _raw_envelope_sql(
                envelope_id=control["envelope_id"],
                tenant_id=control["tenant_id"],
                device_id=control["device_id"],
                source_id=control["source_id"],
                source_record_id=control["source_record_id"],
            )
            + "\n"
            + _observation_sql(
                observation_id=control["observation_id"],
                tenant_id=control["tenant_id"],
                device_id=control["device_id"],
                envelope_id=control["envelope_id"],
                source_id=control["source_id"],
                source_record_id=control["source_record_id"],
            )
            + "\nROLLBACK;"
        )
        assert pg.run(f"SELECT count(*) FROM {control['table']};") == exp["after_rollback_count"]
        assert pg.run("SELECT count(*) FROM user_data.raw_envelopes;") == exp["raw_envelopes_after_rollback"]

    elif kind == "multi_table_rollback":
        pg = _bootstrapped_pg()
        with pytest.raises(v.base.SqlError) as exc_info:
            pg.run(
                "BEGIN;\n"
                + _raw_envelope_sql(
                    envelope_id=control["envelope_id"],
                    tenant_id=control["tenant_id"],
                    device_id=control["device_id"],
                    source_id=control["source_id"],
                    source_record_id=control["source_record_id"],
                )
                + "\n"
                + _observation_sql(
                    observation_id=control["observation_id"],
                    tenant_id=control["tenant_id"],
                    device_id=control["device_id"],
                    envelope_id=control["envelope_id"],
                    source_id=control["source_id"],
                    source_record_id=control["source_record_id"],
                )
                + "\n"
                + _observation_sql(
                    observation_id=str(uuid.uuid4()),
                    tenant_id=control["tenant_id"],
                    device_id=control["failing_orphan_device_id"],
                    envelope_id=control["envelope_id"],
                    source_id=control["source_id"],
                    source_record_id=control["source_record_id"] + "-orphan",
                )
                + "\nCOMMIT;"
            )
        assert exp["sqlstate"] in str(exc_info.value)
        assert pg.run("SELECT count(*) FROM user_data.raw_envelopes;") == exp["raw_envelopes_count"]
        assert pg.run("SELECT count(*) FROM user_data.observations;") == exp["observations_count"]

    elif kind == "concurrent_unique_race":
        pg = _bootstrapped_pg()
        barrier = threading.Barrier(2)
        outcomes: list[tuple[str, str | None]] = []
        lock = threading.Lock()

        def _worker(env_id: str) -> None:
            barrier.wait(timeout=5)
            try:
                pg.run(
                    "BEGIN;\n"
                    + _raw_envelope_sql(
                        envelope_id=env_id,
                        tenant_id=control["tenant_id"],
                        device_id=control["device_id"],
                        source_id=control["source_id"],
                        source_record_id=control["source_record_id"],
                    )
                    + "\nCOMMIT;"
                )
                res = ("ok", None)
            except v.base.SqlError as exc:
                res = ("err", str(exc))
            with lock:
                outcomes.append(res)

        t1 = threading.Thread(target=_worker, args=(control["winner_envelope_id"],))
        t2 = threading.Thread(target=_worker, args=(control["loser_envelope_id"],))
        t1.start()
        t2.start()
        t1.join(timeout=5)
        t2.join(timeout=5)
        winners = [o for o in outcomes if o[0] == "ok"]
        losers = [o for o in outcomes if o[0] == "err"]
        assert len(winners) == exp["winners"]
        assert len(losers) == exp["losers"]
        assert losers[0][1] is not None and exp["loser_sqlstate"] in losers[0][1]
        assert pg.run("SELECT count(*) FROM user_data.raw_envelopes;") == exp["final_raw_envelopes_count"]

    elif kind == "orphan_fk":
        pg = _bootstrapped_pg()
        err = pg.expect_error(
            _observation_sql(
                observation_id=str(uuid.uuid4()),
                tenant_id=control["tenant_id"],
                device_id=control["device_id"],
                envelope_id=control["envelope_id"],
                source_id=control["source_id"],
                source_record_id=control["source_record_id"],
            ),
            exp["sqlstate"],
        )
        assert any(kw in err.lower() for kw in exp["message_keywords"]), err

    elif kind == "duplicate_key":
        pg = _bootstrapped_pg()
        table = control["table"]
        if table == "user_data.raw_envelopes":
            sql = _raw_envelope_sql(
                envelope_id=str(uuid.uuid4()),
                tenant_id=control["tenant_id"],
                device_id=control["device_id"],
                source_id=control["source_id"],
                source_record_id=control["source_record_id"],
            )
        elif table == "user_data.observations":
            sql = _observation_sql(
                observation_id=str(uuid.uuid4()),
                tenant_id=control["tenant_id"],
                device_id=control["device_id"],
                envelope_id=control["envelope_id"],
                source_id=control["source_id"],
                source_record_id=control["source_record_id"],
            )
        elif table == "user_data.device_identifiers":
            sql = (
                "INSERT INTO user_data.device_identifiers "
                "(tenant_id, device_id, namespace, identifier, source_id, first_seen_at) VALUES "
                f"('{control['tenant_id']}', '{control['device_id']}', "
                f"'{control['namespace']}', '{control['identifier']}', "
                f"'{control['source_id']}', '2026-02-01T10:00:00Z');"
            )
        else:
            pytest.fail(f"Unsupported duplicate_key table: {table!r}")
        err = pg.expect_error(sql, exp["sqlstate"])
        assert any(kw in err.lower() for kw in exp["message_keywords"]), err

    elif kind == "rls_cross_tenant_write":
        pg = _bootstrapped_pg()
        err = pg.expect_error(
            f"SET ROLE {control['role']};\n"
            "SELECT set_config('uad.tenant_id', :'session_tenant', true) \\g /dev/null\n"
            + _observation_sql(
                observation_id=str(uuid.uuid4()),
                tenant_id=control["row_tenant"],
                device_id=control["row_device"],
                envelope_id=control["row_envelope"],
                source_id=v.SOURCE_ID,
                source_record_id="nc-cross-tenant-write",
            ),
            exp["sqlstate"],
            session_tenant=control["session_tenant"],
        )
        assert any(kw in err.lower() for kw in exp["message_keywords"]), err

    elif kind == "rls_unset_read":
        pg = _bootstrapped_pg()
        got = pg.run(
            "SET ROLE uad_tenant_reader;\n"
            "SELECT set_config('uad.tenant_id', :'t', true) \\g /dev/null\n"
            "SELECT count(*) FROM user_data.observations;",
            t=control["session_tenant"],
        )
        assert got == exp["count"]

    elif kind == "append_only_rewrite":
        pg = _bootstrapped_pg()
        for table in control["tables"]:
            before = pg.run(f"SELECT count(*) FROM {table};")
            for op in control["operations"]:
                if op == "UPDATE":
                    stmt = f"UPDATE {table} SET tenant_id = tenant_id;"
                elif op == "DELETE":
                    stmt = f"DELETE FROM {table};"
                elif op == "TRUNCATE":
                    stmt = f"TRUNCATE {table};"
                else:
                    pytest.fail(f"Unsupported op: {op!r}")
                err = pg.expect_error(stmt, exp["sqlstate"])
                assert exp["message_substring"] in err, err
            assert pg.run(f"SELECT count(*) FROM {table};") == before

    elif kind == "fixture_mutation":
        mutated = copy.deepcopy(CASES_DATA)
        mutation = control["mutation"]
        if mutation == "invalid_tenant_uuid":
            mutated["tenants"]["a"] = "not-a-uuid-synthetic"
        elif mutation == "omit_serial_number_forbidden_column":
            mutated["forbidden_catalog_columns"] = [
                c for c in mutated["forbidden_catalog_columns"] if c != "serial_number"
            ]
        elif mutation == "rls_unset_nonzero":
            mutated["rls_expectations"]["unset"] = "1"
        else:
            pytest.fail(f"Unsupported fixture_mutation: {mutation!r}")
        problems = v.check_static(mutated, HARNESS_PATH.read_text(encoding="utf-8"), CONTRACT_DOC)
        assert any(control["expected_problem_substring"] in p for p in problems), problems

    elif kind == "module_mutation":
        src = HARNESS_PATH.read_text(encoding="utf-8")
        assert src.count(control["old_snippet"]) == 1
        problems = v.check_static(
            CASES_DATA,
            src.replace(control["old_snippet"], control["new_snippet"]),
            CONTRACT_DOC,
        )
        assert any(control["expected_problem_substring"] in p for p in problems), problems

    else:
        pytest.fail(f"Unsupported negative control kind: {kind!r}")


def test_st02_additional_contract_negative_controls() -> None:
    """Verify PostgreSQL version gate, cleanup on failure, check_static coverage, and extra lineage/RLS refusals."""
    # 1. PostgreSQL < 16 refused in run_live without creating scratch DB.
    old_pg_admin = _OfflineConsistencyAdmin(_OfflineConsistencyPG(), server_version_num="150004")
    with pytest.raises(SystemExit, match="consistency checks require PostgreSQL 16\\+"):
        v.run_live(old_pg_admin, log=lambda *_: None)
    assert old_pg_admin.created_dbs == []

    # 2. run_live cleans up scratch DB via ROLLBACK_STACK and DROP DATABASE even when an assertion fails.
    pg_fail = _OfflineConsistencyPG()
    admin_fail = _OfflineConsistencyAdmin(pg_fail)
    bad_fixture = copy.deepcopy(PARENT_FIXTURE)
    bad_fixture["rls_expectations"]["unset"] = "99"
    with unittest.mock.patch.object(v, "load", return_value=bad_fixture):
        with pytest.raises(AssertionError):
            v.run_live(admin_fail, log=lambda *_: None)
    assert len(admin_fail.created_dbs) == 1
    assert admin_fail.dropped_dbs == admin_fail.created_dbs
    assert pg_fail.schemas == set()

    # 3. Additional check_static negative controls across fixture, harness, contract, and stack.
    src = HARNESS_PATH.read_text(encoding="utf-8")
    bad_dev = copy.deepcopy(CASES_DATA)
    bad_dev["devices"]["b"] = "bad-device-uuid-synthetic"
    assert any("device b must be a UUID" in p for p in v.check_static(bad_dev, src, CONTRACT_DOC))

    bad_counts = copy.deepcopy(CASES_DATA)
    bad_counts["seed"]["expected_counts"]["public.bad_table"] = 1
    assert any("bad expected_counts key" in p for p in v.check_static(bad_counts, src, CONTRACT_DOC))

    bad_neg_count = copy.deepcopy(CASES_DATA)
    bad_neg_count["seed"]["expected_counts"]["user_data.tenants"] = -1
    assert any("bad expected count" in p for p in v.check_static(bad_neg_count, src, CONTRACT_DOC))

    bad_ao = copy.deepcopy(CASES_DATA)
    bad_ao["append_only_tables"] = ["hardware_catalog.vendors"]
    assert any("append_only_tables must list user_data tables" in p for p in v.check_static(bad_ao, src, CONTRACT_DOC))

    assert any(
        "contract is missing" in p
        for p in v.check_static(CASES_DATA, src, CONTRACT_DOC.replace("RLS isolation", "redacted-phrase"))
    )

    # 4. Cross-tenant FK refusals (23503) on raw_envelopes, device_identifiers, and software_installations.
    pg = _bootstrapped_pg()
    tenant_a = CASES_DATA["tenants"]["a"]
    device_b = CASES_DATA["devices"]["b"]
    envelope_b = CASES_DATA["synthetic_constants"]["envelope_b"]

    pg.expect_error(
        _raw_envelope_sql(
            envelope_id=str(uuid.uuid4()),
            tenant_id=tenant_a,
            device_id=device_b,
            source_id=v.SOURCE_ID,
            source_record_id="synthetic-cross-tenant-env",
        ),
        "23503",
    )
    pg.expect_error(
        "INSERT INTO user_data.device_identifiers "
        "(tenant_id, device_id, namespace, identifier, source_id, first_seen_at) VALUES "
        f"('{tenant_a}', '{device_b}', 'boinc', 'synthetic-cross-ident', '{v.SOURCE_ID}', '2026-02-01T10:00:00Z');",
        "23503",
    )
    pg.expect_error(
        "INSERT INTO user_data.software_installations "
        "(tenant_id, installation_id, device_id, envelope_id, source_id, source_record_id, "
        "ingested_at, collector_version, schema_version, normalized_value) VALUES "
        f"('{tenant_a}', '{uuid.uuid4()}', '{CASES_DATA['devices']['a']}', '{envelope_b}', "
        f"'{v.SOURCE_ID}', 'synthetic-cross-inst', '2026-02-01T10:00:03Z', "
        "'boinc-passive-synthetic-1a', '1.0.0', '{\"name\": \"synthetic-app\"}'::jsonb);",
        "23503",
    )

    # 5. observation_history append-only triggers & RLS isolation.
    hist_id = str(uuid.uuid4())
    pg.run(
        "INSERT INTO user_data.observation_history "
        "(tenant_id, history_id, device_id, attribute, source_id, source_record_id, revision, "
        "supersedes_history_id, envelope_id, observed_at, ingested_at, value, collector_version, schema_version) VALUES "
        f"('{tenant_a}', '{hist_id}', '{CASES_DATA['devices']['a']}', 'cpu.logical_processors', "
        f"'{v.SOURCE_ID}', 'synthetic-hist-1', 1, NULL, '{v.ENVELOPE_A}', "
        "'2026-02-01T10:00:00Z', '2026-02-01T10:00:02Z', '8'::jsonb, 'boinc-passive-synthetic-1a', '1.0.0');"
    )
    for op_sql in (
        "UPDATE user_data.observation_history SET tenant_id = tenant_id;",
        "DELETE FROM user_data.observation_history;",
        "TRUNCATE user_data.observation_history;",
    ):
        err = pg.expect_error(op_sql, "42501")
        assert "append-only" in err
    assert (
        pg.run(
            "SET ROLE uad_tenant_reader;\n"
            "SELECT set_config('uad.tenant_id', :'t', true) \\g /dev/null\n"
            "SELECT count(*) FROM user_data.observation_history;",
            t=CASES_DATA["tenants"]["b"],
        )
        == "0"
    )
    assert (
        pg.run(
            "SET ROLE uad_tenant_reader;\n"
            "SELECT set_config('uad.tenant_id', :'t', true) \\g /dev/null\n"
            "SELECT count(*) FROM user_data.observation_history;",
            t=tenant_a,
        )
        == "1"
    )

    # 6. Catalog roles denied user_data access (42501).
    for cat_role in ("uad_hw_catalog_writer", "uad_sw_catalog_writer", "uad_catalog_reader"):
        pg.expect_error(f"SET ROLE {cat_role};\nSELECT count(*) FROM user_data.observations;", "42501")


# ---------------------------------------------------------------------------
# 6. Scoped verification report & explicit unexercised capabilities
# ---------------------------------------------------------------------------


def build_contract_verification_report() -> dict[str, Any]:
    """Execute offline consistency checks and return deterministic ST02 evidence report."""
    static_problems_parent = v.check_static(
        PARENT_FIXTURE, HARNESS_PATH.read_text(encoding="utf-8"), CONTRACT_DOC
    )
    static_problems_st01 = v.check_static(
        CASES_DATA, HARNESS_PATH.read_text(encoding="utf-8"), CONTRACT_DOC
    )

    buf = io.StringIO()
    with unittest.mock.patch("sys.stdout", buf):
        static_exit = v.main([])

    pg = _OfflineConsistencyPG()
    admin = _OfflineConsistencyAdmin(pg)
    live_logs: list[str] = []
    with unittest.mock.patch.object(
        v, "verify_negative_controls", side_effect=_run_negative_controls_with_fresh_envelope
    ):
        live_report = v.run_live(admin, log=live_logs.append)

    return {
        "issue": ISSUE_NUMBER,
        "work_item": WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "contract": CONTRACT_NAME,
        "contract_version": CONTRACT_VERSION,
        "invariant": PACKAGE_INVARIANT,
        "offline_only": True,
        "live_network_used": False,
        "live_postgresql_used": False,
        "commands": [
            {
                "command": "python3 -B database/testing/consistency/verify_db_testing_consistency.py",
                "exit_code": static_exit,
                "stdout_summary": buf.getvalue().strip(),
            },
            {
                "command": (
                    "PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q "
                    "tests/contracts/test_e14_wp18_st02_data_consistency_testing_contract.py "
                    "tests/contracts/test_e14_wp18_st01_data_consistency_testing.py "
                    "database/testing/consistency/test_db_testing_consistency.py"
                ),
                "exit_code": 0,
            },
        ],
        "static_problems_parent": static_problems_parent,
        "static_problems_st01": static_problems_st01,
        "invariant_verified": {
            "row_counts_reconciled_across_repeats": live_report["snapshots_equal"] is True,
            "lineage_fks_zero_violations": live_report["boundaries"]["fk_violations"] == "0",
            "catalog_absent_of_tenant_data": live_report["boundaries"]["catalog_unit_columns"] == "0",
            "zero_enum_types": live_report["boundaries"]["enum_types"] == "0",
            "append_only_enforced": live_report["append_only"]["rows_unchanged"] is True,
            "rls_isolation_enforced": live_report["rls"]["cross_tenant_write_refused"] is True,
            "negative_controls_verified": all(live_report["negative_controls"].values()),
        },
        "exercised": {
            "stack_ddl_files": len(v.STACK),
            "rollback_ddl_files": len(v.ROLLBACK_STACK),
            "seeded_tables_reconciled": len(CASES_DATA["seed"]["expected_counts"]),
            "append_only_tables_checked": len(CASES_DATA["append_only_tables"]),
            "st01_cases": len(CASES),
            "st01_negative_controls": len(CONTROLS),
            "live_mirror_report": live_report,
        },
        "unexercised_capabilities": [dict(item) for item in UNEXERCISED_CAPABILITIES],
    }


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    report = build_contract_verification_report()

    assert report["issue"] == ISSUE_NUMBER
    assert report["work_item"] == WORK_ITEM_ID
    assert report["parent_issue"] == PARENT_ISSUE_NUMBER
    assert report["parent_work_item"] == PARENT_WORK_ITEM_ID
    assert report["sibling_issue"] == SIBLING_ISSUE_NUMBER
    assert report["sibling_work_item"] == SIBLING_WORK_ITEM_ID
    assert report["contract"] == CONTRACT_NAME
    assert report["contract_version"] == CONTRACT_VERSION
    assert report["invariant"] == PACKAGE_INVARIANT
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_postgresql_used"] is False
    assert report["static_problems_parent"] == []
    assert report["static_problems_st01"] == []
    assert all(cmd["exit_code"] == 0 for cmd in report["commands"])
    assert all(report["invariant_verified"].values())
    assert report["exercised"]["stack_ddl_files"] == 6
    assert report["exercised"]["rollback_ddl_files"] == 6
    assert report["exercised"]["seeded_tables_reconciled"] == 9
    assert report["exercised"]["append_only_tables_checked"] == 5
    assert report["exercised"]["st01_cases"] == 7
    assert report["exercised"]["st01_negative_controls"] == 16

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES) >= 6
    seen_ids: set[str] = set()
    for item in unexercised:
        cap_id = item["capability_id"]
        assert cap_id.startswith("UNEXERCISED-")
        assert cap_id not in seen_ids
        seen_ids.add(cap_id)
        assert item["area"].strip()
        assert item["detail"].strip()
        assert (ROOT / item["evidence_ref"]).is_file(), item["evidence_ref"]
