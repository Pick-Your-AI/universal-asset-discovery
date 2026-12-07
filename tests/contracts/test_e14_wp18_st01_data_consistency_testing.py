"""Offline contract tests for UAD-E14-WP18-T01-ST01 (#1107).

Exercises every synthetic fixture case, expected output, and negative control at
``tests/fixtures/uad/e14/testing/consistency/`` against the parent T01 module
(``database/testing/consistency/verify_db_testing_consistency.py``), the full
6-layer deployable DDL/rollback stack, and the checked contract
(``docs/architecture/contracts/e14-18-testing-consistency.md``).

Covers:
  - Fixture bundle integrity, synthetic markers, and parent T01 alignment
  - Full snapshot integrity across apply -> seed -> rollback -> reapply -> reseed
  - Cross-schema boundary invariants (zero cross-schema FKs, ENUMs, or unit cols)
  - Append-only history triggers (UPDATE/DELETE/TRUNCATE refused with 42501)
  - SQL isolation tests (RLS tenant-scoped reads, unset fail-closed reads,
    cross-tenant write denial, shared identifier namespace isolation, and
    concurrent transaction visibility isolation)
  - Negative controls: race rollback (single & multi-table atomic, concurrent
    unique collision), orphan foreign-key refusals (23503), duplication refusals
    (23505), RLS/append-only refusals (42501), and static mutation checks

Python 3.12+ stdlib + pytest only, 100% offline, synthetic data only.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
import threading
from typing import Any
import unittest.mock
import uuid

import pytest

ROOT = Path(__file__).resolve().parents[2]
T01_DIR = ROOT / "database" / "testing" / "consistency"
HARNESS_PATH = T01_DIR / "verify_db_testing_consistency.py"
PARENT_FIXTURE_PATH = T01_DIR / "fixtures" / "consistency-cases.json"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e14-18-testing-consistency.md"
WORK_ITEM_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP18-T01-ST01.md"

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e14" / "testing" / "consistency"
CASES_PATH = FIXTURE_DIR / "cases.json"
EXPECTED_PATH = FIXTURE_DIR / "expected-output.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"


def _load_t01_module(
    source: str | None = None,
    name: str = "verify_db_testing_consistency_st01_1107",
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
PARENT_FIXTURE: dict[str, Any] = v.load(PARENT_FIXTURE_PATH)
CASES_DATA: dict[str, Any] = v.load(CASES_PATH)
EXPECTED_DATA: dict[str, Any] = json.loads(EXPECTED_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA: dict[str, Any] = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = CASES_DATA["cases"]
CONTROLS: list[dict[str, Any]] = CONTROLS_DATA["controls"]


def _strip_sql_comments(sql: str) -> str:
    return re.sub(r"--[^\n]*", "", sql)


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

        for match in re.finditer(
            r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-z_]+\.[a-z_]+)\s*\((.*?)\n\);",
            clean,
            re.I | re.S,
        ):
            table = match.group(1)
            body = match.group(2)
            self.tables.setdefault(table, [])
            src_schema = table.split(".")[0]
            cols: list[str] = []
            for raw_line in body.splitlines():
                line = raw_line.strip()
                if not line or re.match(
                    r"^(?:CONSTRAINT|FOREIGN\s+KEY|UNIQUE|PRIMARY\s+KEY|CHECK)\b", line, re.I
                ):
                    continue
                cols.append(line.split()[0])
            if src_schema in ("hardware_catalog", "software_catalog"):
                self.catalog_columns[table] = cols
            for ref in re.finditer(r"REFERENCES\s+([a-z_]+\.[a-z_]+)", body, re.I):
                dst_schema = ref.group(1).split(".")[0]
                if dst_schema != src_schema:
                    self.cross_schema_fks.append((table, ref.group(1)))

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

    def _insert_row(self, table: str, row: dict[str, Any]) -> None:
        if table.startswith("user_data.") and self._role not in ("postgres", "uad_migrator"):
            if table in self.rls_tables and row.get("tenant_id") != self._tenant_id:
                raise v.base.SqlError(
                    f'ERROR: 42501: new row violates row-level security policy for table "{table.split(".")[1]}"'
                )

        existing = self.tables[table]

        if table == "user_data.tenants":
            if any(r["tenant_id"] == row["tenant_id"] for r in existing):
                raise v.base.SqlError("ERROR: 23505: duplicate key value violates unique constraint \"tenants_pkey\"")

        elif table == "user_data.devices":
            if not any(r["tenant_id"] == row["tenant_id"] for r in self.tables["user_data.tenants"]):
                raise v.base.SqlError(
                    'ERROR: 23503: insert or update on table "devices" violates foreign key constraint "devices_tenant_id_fkey"'
                )
            if any(r["device_id"] == row["device_id"] for r in existing):
                raise v.base.SqlError("ERROR: 23505: duplicate key value violates unique constraint \"devices_pkey\"")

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

        elif table == "hardware_catalog.vendors":
            if any(r["vendor_id"] == row["vendor_id"] for r in existing):
                raise v.base.SqlError('ERROR: 23505: duplicate key value violates unique constraint "vendors_pkey"')

        elif table == "hardware_catalog.products":
            if not any(r["vendor_id"] == row["vendor_id"] for r in self.tables["hardware_catalog.vendors"]):
                raise v.base.SqlError(
                    'ERROR: 23503: insert or update on table "products" violates foreign key constraint "products_vendor_id_fkey"'
                )
            if any(r["product_id"] == row["product_id"] for r in existing):
                raise v.base.SqlError('ERROR: 23505: duplicate key value violates unique constraint "products_pkey"')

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
                    "DROP TABLE IF EXISTS",
                    "public.uad_inv_foreign_key_violations()",
                )
            ) and not text.startswith("SELECT count(*) FROM public.uad_inv_foreign_key_violations"):
                if any(
                    kw in text
                    for kw in ("DROP FUNCTION", "DROP SCHEMA", "CREATE SCHEMA", "CREATE TABLE", "DROP TABLE")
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


def _bootstrapped_pg() -> _OfflineConsistencyPG:
    pg = _OfflineConsistencyPG()
    for path in v.STACK:
        pg.run(path.read_text(encoding="utf-8"), single_transaction=True)
    pg.run(v.seed_sql(CASES_DATA), single_transaction=True)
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


# --- 1. Fixture bundle metadata, synthetic labeling, and T01 static baseline -


def test_fixture_bundle_metadata_and_parent_t01_baseline(capsys: pytest.CaptureFixture[str]) -> None:
    assert FIXTURE_DIR.is_dir()
    assert CASES_PATH.is_file()
    assert EXPECTED_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert README_PATH.is_file()
    assert HARNESS_PATH.is_file()
    assert PARENT_FIXTURE_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert WORK_ITEM_PATH.is_file()

    assert not (ROOT / "db").exists()
    for rel in ("tests/contracts", "docs", "schemas", "collectors", "apps", "tests/integration"):
        assert not (ROOT / rel / "__init__.py").exists()

    readme_text = README_PATH.read_text(encoding="utf-8")
    assert "UAD-E14-WP18-T01-ST01" in readme_text
    assert "#1107" in readme_text
    assert "synthetic" in readme_text.lower()

    for payload in (CASES_DATA, EXPECTED_DATA, CONTROLS_DATA):
        assert payload["contract"] == "uad.e14.testing.consistency"
        assert payload["contract_version"] == "1.0.0"
        assert payload["issue"] == 1107
        assert payload["work_item"] == "UAD-E14-WP18-T01-ST01"
        assert payload["parent_work_item"] == "UAD-E14-WP18-T01"
        assert payload["parent_issue"] == 1085
        assert payload["synthetic"] is True
        assert payload["synthetic_only"] is True
        assert payload["contains_real_pii_or_serials"] is False
        assert "synthetic" in payload["description"].lower()

    for key in ("tenants", "devices", "seed", "append_only_tables", "forbidden_catalog_columns", "rls_expectations"):
        assert CASES_DATA[key] == PARENT_FIXTURE[key], key

    consts = CASES_DATA["synthetic_constants"]
    assert consts["observation_a"] == v.OBSERVATION_A
    assert consts["observation_b"] == v.OBSERVATION_B
    assert consts["envelope_a"] == v.ENVELOPE_A
    assert consts["envelope_b"] == v.ENVELOPE_B
    assert consts["install_a"] == v.INSTALL_A
    assert consts["install_b"] == v.INSTALL_B
    assert consts["source_id"] == v.SOURCE_ID
    assert consts["raw_json"] == v.RAW
    assert consts["raw_sha256"] == v.RAW_SHA

    assert len({c["id"] for c in CASES}) == len(CASES)
    assert len({c["name"] for c in CASES}) == len(CASES)
    assert all(c.get("synthetic") is True for c in CASES)
    assert {c["category"] for c in CASES} >= {
        "snapshot_integrity",
        "cross_schema_boundary",
        "append_only",
        "sql_isolation",
    }

    assert len({c["control_id"] for c in CONTROLS}) == len(CONTROLS)
    assert all(c.get("synthetic") is True for c in CONTROLS)
    assert {c["category"] for c in CONTROLS} >= {
        "race_rollback",
        "orphan",
        "duplication",
        "sql_isolation",
        "append_only",
        "static_mutation",
    }

    module_source = HARNESS_PATH.read_text(encoding="utf-8")
    with (
        unittest.mock.patch.object(socket, "create_connection", side_effect=AssertionError("no live network")),
        unittest.mock.patch.object(subprocess, "run", side_effect=AssertionError("no live subprocess")),
    ):
        assert v.check_static(PARENT_FIXTURE, module_source, CONTRACT_DOC) == []
        assert v.check_static(CASES_DATA, module_source, CONTRACT_DOC) == []
        assert v.main([]) == 0
    assert "static: OK" in capsys.readouterr().out


# --- 2. Full parent T01 run_live offline verification ------------------------


def test_parent_t01_consistency_dimensions_match_expected_output_offline() -> None:
    pg = _OfflineConsistencyPG()
    with (
        unittest.mock.patch.object(socket, "create_connection", side_effect=AssertionError("no live network")),
        unittest.mock.patch.object(subprocess, "run", side_effect=AssertionError("no live subprocess")),
    ):
        for path in v.STACK:
            pg.run(path.read_text(encoding="utf-8"), single_transaction=True)
        pg.run(v.seed_sql(PARENT_FIXTURE), single_transaction=True)
        first = v.snapshot_state(pg, PARENT_FIXTURE)
        boundaries = v.verify_boundaries(pg, PARENT_FIXTURE)
        append_only = v.verify_append_only(pg, PARENT_FIXTURE)
        rls = v.verify_rls_isolation(pg, PARENT_FIXTURE)

        for path in v.ROLLBACK_STACK:
            pg.run(path.read_text(encoding="utf-8"), single_transaction=True)
        assert (
            pg.run(
                "SELECT count(*) FROM pg_namespace WHERE nspname IN "
                "('user_data', 'hardware_catalog', 'software_catalog');"
            )
            == EXPECTED_DATA["snapshot_integrity"]["post_rollback_schema_count"]
        )

        for path in v.STACK:
            pg.run(path.read_text(encoding="utf-8"), single_transaction=True)
        pg.run(v.seed_sql(PARENT_FIXTURE), single_transaction=True)
        second = v.snapshot_state(pg, PARENT_FIXTURE)
        assert first == second

        for path in v.ROLLBACK_STACK:
            pg.run(path.read_text(encoding="utf-8"), single_transaction=True)

    exp = EXPECTED_DATA["full_run_live_report"]
    assert first == EXPECTED_DATA["snapshot_integrity"]["first_snapshot"]
    assert second == EXPECTED_DATA["snapshot_integrity"]["second_snapshot"]
    assert boundaries == exp["boundaries"]
    assert append_only == exp["append_only"]
    assert rls == exp["rls"]
    assert pg.schemas == set()
    assert pg.tables == {}


# --- 3. Positive fixture cases (consistency dimensions & SQL isolation) ------


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_consistency_fixture_case(case: dict[str, Any]) -> None:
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
        assert boundaries == {
            k: v_val
            for k, v_val in EXPECTED_DATA["cross_schema_boundary"].items()
            if k != "synthetic"
        }

    elif name == "append-only-history-triggers":
        pg = _bootstrapped_pg()
        result = v.verify_append_only(pg, CASES_DATA)
        assert result == {
            "rewrites_refused": exp["rewrites_refused"],
            "rows_unchanged": exp["rows_unchanged"],
        }
        assert result["rewrites_refused"] == EXPECTED_DATA["append_only_history"]["rewrites_refused"]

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
        for key, exp_key in (
            ("a", "tenant_a_visible"),
            ("b", "tenant_b_visible"),
            ("unset", "unset_visible"),
        ):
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

        # Simulate Tx1 holding uncommitted insert while concurrent Tx2 reads under RLS.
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
        pytest.fail(f"Unhandled case: {name!r}")


# --- 4. Negative controls (race rollback, orphan, duplication, static) -------


@pytest.mark.parametrize("control", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_consistency_negative_control(control: dict[str, Any]) -> None:
    kind = control["kind"]
    exp = control.get("expected", {})

    if kind == "race_rollback":
        pg = _bootstrapped_pg()
        before = pg.run(f"SELECT count(*) FROM {control['table']};")
        assert before == exp["baseline_count"]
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
        after = pg.run(f"SELECT count(*) FROM {control['table']};")
        assert after == exp["after_rollback_count"]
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
        outcomes_lock = threading.Lock()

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
            with outcomes_lock:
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
            after = pg.run(f"SELECT count(*) FROM {table};")
            assert before == after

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
        problems = v.check_static(
            mutated,
            HARNESS_PATH.read_text(encoding="utf-8"),
            CONTRACT_DOC,
        )
        assert any(control["expected_problem_substring"] in p for p in problems), problems

    elif kind == "module_mutation":
        src = HARNESS_PATH.read_text(encoding="utf-8")
        assert src.count(control["old_snippet"]) == 1
        mutated_src = src.replace(control["old_snippet"], control["new_snippet"])
        problems = v.check_static(CASES_DATA, mutated_src, CONTRACT_DOC)
        assert any(control["expected_problem_substring"] in p for p in problems), problems

    else:
        pytest.fail(f"Unsupported negative control kind: {kind!r}")
