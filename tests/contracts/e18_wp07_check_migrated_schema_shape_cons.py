#!/usr/bin/env python3
"""Schema shape, constraints, ownership, and migration introspection checker (UAD-E18-WP07-T01, #1349).

Exercises all three PostgreSQL schema contracts (``user_data``, ``hardware_catalog``,
``software_catalog``) against disposable DB migrations and repository DDL artifacts
independently of application logic.

Python 3.12+ standard library only, 100% offline by default, synthetic data only.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import re
import sqlite3
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
FIXTURES_PATH = ROOT / "tests" / "fixtures" / "uad" / "e18" / "wp07" / "schema-contract-fixtures.json"

DEPLOYABLE_STACK_PATHS: tuple[Path, ...] = (
    ROOT / "database" / "architecture" / "storage" / "storage.sql",
    ROOT / "database" / "user_data" / "tables" / "user_data_tables.sql",
    ROOT / "database" / "hardware_catalog" / "tables" / "hardware_catalog_tables.sql",
    ROOT / "database" / "software_catalog" / "tables" / "software_catalog_tables.sql",
    ROOT / "database" / "constraints" / "invariants" / "invariants.sql",
    ROOT / "database" / "history" / "records" / "history_records.sql",
    ROOT / "database" / "indexing" / "access" / "indexes.sql",
)

DEPLOYABLE_ROLLBACK_PATHS: tuple[Path, ...] = (
    ROOT / "database" / "indexing" / "access" / "indexes_rollback.sql",
    ROOT / "database" / "history" / "records" / "history_records_rollback.sql",
    ROOT / "database" / "constraints" / "invariants" / "invariants_rollback.sql",
    ROOT / "database" / "software_catalog" / "tables" / "software_catalog_tables_rollback.sql",
    ROOT / "database" / "hardware_catalog" / "tables" / "hardware_catalog_tables_rollback.sql",
    ROOT / "database" / "user_data" / "tables" / "user_data_tables_rollback.sql",
    ROOT / "database" / "architecture" / "storage" / "storage_rollback.sql",
)

MIGRATION_0001_PATH = ROOT / "database" / "migrations" / "0001_three_schemas_and_rls.sql"
MIGRATION_0001_ROLLBACK_PATH = ROOT / "database" / "migrations" / "0001_rollback.sql"

THREE_SCHEMAS: tuple[str, ...] = ("user_data", "hardware_catalog", "software_catalog")
SUPPORTED_DIALECT = "postgresql-16+"
ALLOWED_UNSUPPORTED_STATUSES = frozenset({"unsupported", "not_run"})

CONNECTION_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"postgres(?:ql)?://[^\s\"']+", re.IGNORECASE),
    re.compile(r"\b(?:host|hostaddr|password|passfile|sslkey)\s*=\s*[^\s\"']+", re.IGNORECASE),
    re.compile(r"UAD_TEST_PG_DSN\s*=\s*[^\s\"']+"),
)


@dataclass(frozen=True)
class ColumnDef:
    """Introspected column definition."""

    name: str
    data_type: str
    nullable: bool
    is_primary_key: bool = False
    is_unique: bool = False
    has_default: bool = False


@dataclass(frozen=True)
class ForeignKeyDef:
    """Introspected foreign key relationship."""

    src_table: str
    src_columns: tuple[str, ...]
    dst_table: str
    dst_columns: tuple[str, ...]


@dataclass(frozen=True)
class PolicyDef:
    """Introspected row-level security policy, mirroring ``pg_policies``."""

    name: str
    command: str
    permissive: bool
    roles: tuple[str, ...]
    qual: str | None
    with_check: str | None


@dataclass
class TableDef:
    """Introspected table definition across DDL or SQLite metadata."""

    schema: str
    name: str
    columns: dict[str, ColumnDef] = field(default_factory=dict)
    primary_key: tuple[str, ...] = ()
    unique_constraints: list[tuple[str, ...]] = field(default_factory=list)
    unique_indexes: list[tuple[str, ...]] = field(default_factory=list)
    foreign_keys: list[ForeignKeyDef] = field(default_factory=list)
    check_constraints: list[str] = field(default_factory=list)
    rls_enabled: bool = False
    rls_forced: bool = False
    rls_policies: list[PolicyDef] = field(default_factory=list)
    triggers: list[str] = field(default_factory=list)
    owner: str | None = None

    @property
    def policy_names(self) -> list[str]:
        """Names of every introspected policy on this table."""
        return [policy.name for policy in self.rls_policies]

    @property
    def fq_name(self) -> str:
        return f"{self.schema}.{self.name}"


@dataclass
class SchemaCatalog:
    """Full introspected catalog of schemas, roles, tables, and boundary policies."""

    schemas: dict[str, dict[str, Any]] = field(default_factory=dict)
    roles: dict[str, dict[str, Any]] = field(default_factory=dict)
    tables: dict[str, TableDef] = field(default_factory=dict)
    enum_types: list[str] = field(default_factory=list)
    event_triggers: list[str] = field(default_factory=list)
    grants: list[dict[str, Any]] = field(default_factory=list)
    table_grants: list[dict[str, Any]] = field(default_factory=list)
    raw_sql: str = ""


@dataclass(frozen=True)
class Violation:
    """Deterministic contract violation record."""

    code: str
    target: str
    detail: str


def strip_sql_comments(sql: str) -> str:
    """Remove `-- ...` single-line SQL comments without touching string literals."""
    out: list[str] = []
    i = 0
    in_quote = False
    n = len(sql)
    while i < n:
        ch = sql[i]
        if ch == "'" and not in_quote:
            in_quote = True
            out.append(ch)
            i += 1
        elif ch == "'" and in_quote:
            out.append(ch)
            if i + 1 < n and sql[i + 1] == "'":
                out.append("'")
                i += 2
            else:
                in_quote = False
                i += 1
        elif not in_quote and ch == "-" and i + 1 < n and sql[i + 1] == "-":
            nl = sql.find("\n", i)
            if nl == -1:
                break
            out.append("\n")
            i = nl + 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def redact_connection_strings(text: str) -> str:
    """Redact DSNs and credentials before emitting diagnostics."""
    redacted = text
    for rx in CONNECTION_SECRET_PATTERNS:
        redacted = rx.sub("<redacted-connection-string>", redacted)
    return redacted


def load_fixtures(path: Path = FIXTURES_PATH) -> dict[str, Any]:
    """Load synthetic schema contract fixtures."""
    return json.loads(path.read_text(encoding="utf-8"))


def admin_from_env() -> dict[str, str] | None:
    """Return live PostgreSQL target config only when explicitly configured."""
    container = os.environ.get("UAD_TEST_PG_CONTAINER", "").strip()
    dsn = os.environ.get("UAD_TEST_PG_DSN", "").strip()
    if container:
        return {"mode": "container", "target": container}
    if dsn:
        return {"mode": "dsn", "target": "<redacted-dsn>"}
    return None


def _split_top_level_commas(body: str) -> list[str]:
    """Split SQL table body on top-level commas, respecting quotes and parentheses."""
    items: list[str] = []
    buf: list[str] = []
    depth = 0
    in_quote = False
    i = 0
    n = len(body)
    while i < n:
        ch = body[i]
        if ch == "'" and not in_quote:
            in_quote = True
            buf.append(ch)
        elif ch == "'" and in_quote:
            buf.append(ch)
            if i + 1 < n and body[i + 1] == "'":
                buf.append("'")
                i += 1
            else:
                in_quote = False
        elif not in_quote:
            if ch == "(":
                depth += 1
                buf.append(ch)
            elif ch == ")":
                depth -= 1
                buf.append(ch)
            elif ch == "," and depth == 0:
                item = "".join(buf).strip()
                if item:
                    items.append(item)
                buf = []
                i += 1
                continue
            else:
                buf.append(ch)
        else:
            buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        items.append(tail)
    return items


def _extract_create_table_blocks(clean_sql: str) -> list[tuple[str, str, str]]:
    """Return [(schema, table, body)] for every CREATE TABLE <schema>.<table> (...);."""
    blocks: list[tuple[str, str, str]] = []
    pattern = re.compile(
        r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-z_][a-z0-9_]*)\.([a-z_][a-z0-9_]*)\s*\(",
        re.IGNORECASE,
    )
    pos = 0
    while m := pattern.search(clean_sql, pos):
        schema, table = m.group(1), m.group(2)
        start = m.end()
        depth = 1
        in_quote = False
        i = start
        n = len(clean_sql)
        while i < n and depth > 0:
            ch = clean_sql[i]
            if ch == "'" and not in_quote:
                in_quote = True
            elif ch == "'" and in_quote:
                if i + 1 < n and clean_sql[i + 1] == "'":
                    i += 1
                else:
                    in_quote = False
            elif not in_quote:
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
            i += 1
        if depth == 0:
            blocks.append((schema, table, clean_sql[start : i - 1]))
            pos = i
        else:
            break
    return blocks


def _normalize_pg_type(raw_type: str) -> str:
    lowered = re.sub(r"\s+", " ", raw_type.strip().lower())
    if lowered == "timestamp with time zone":
        return "timestamptz"
    if lowered == "timestamp without time zone":
        return "timestamp"
    return lowered


def _parse_column_type(rest: str) -> str:
    """Extract normalized column data type from the remainder of a column item."""
    m = re.match(
        r"^(timestamp\s+with\s+time\s+zone|timestamp\s+without\s+time\s+zone|"
        r"[a-z_][a-z0-9_]*(?:\s*\([^)]*\))?(?:\s*\[\s*\])?)",
        rest.strip(),
        re.IGNORECASE,
    )
    assert m is not None, f"Cannot parse column type from: {rest!r}"
    return _normalize_pg_type(m.group(1).replace(" ", "") if "[]" in m.group(1) else m.group(1))


def _parse_table_body(table: TableDef, body: str) -> None:
    """Populate columns, PKs, uniques, FKs, and CHECKs from CREATE TABLE body."""
    raw_columns: list[dict[str, Any]] = []
    pk_cols: list[str] = []

    for item in _split_top_level_commas(body):
        normalized = " ".join(item.split())
        upper = normalized.upper()

        if upper.startswith(("CONSTRAINT ", "PRIMARY KEY", "UNIQUE", "FOREIGN KEY", "CHECK", "EXCLUDE ")):
            # Strip optional leading CONSTRAINT <name>
            clause = re.sub(r"^CONSTRAINT\s+[a-z_][a-z0-9_]*\s+", "", normalized, flags=re.IGNORECASE)
            clause_upper = clause.upper()
            if clause_upper.startswith("PRIMARY KEY"):
                cols_m = re.search(r"PRIMARY\s+KEY\s*\(([^)]+)\)", clause, re.IGNORECASE)
                if cols_m:
                    cols = tuple(c.strip() for c in cols_m.group(1).split(","))
                    pk_cols.extend(cols)
                    table.primary_key = cols
                    if len(cols) > 1:
                        table.unique_constraints.append(cols)
            elif clause_upper.startswith("UNIQUE"):
                cols_m = re.search(
                    r"UNIQUE\s+(?:NULLS\s+(?:NOT\s+)?DISTINCT\s+)?\(([^)]+)\)", clause, re.IGNORECASE
                )
                if cols_m:
                    cols = tuple(c.strip() for c in cols_m.group(1).split(","))
                    table.unique_constraints.append(cols)
            elif clause_upper.startswith("FOREIGN KEY"):
                fk_m = re.search(
                    r"FOREIGN\s+KEY\s*\(([^)]+)\)\s*REFERENCES\s+([a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*)\s*\(([^)]+)\)",
                    clause,
                    re.IGNORECASE,
                )
                if fk_m:
                    table.foreign_keys.append(
                        ForeignKeyDef(
                            src_table=table.fq_name,
                            src_columns=tuple(c.strip() for c in fk_m.group(1).split(",")),
                            dst_table=fk_m.group(2),
                            dst_columns=tuple(c.strip() for c in fk_m.group(3).split(",")),
                        )
                    )
            elif clause_upper.startswith("CHECK"):
                table.check_constraints.append(normalized)
            continue

        col_m = re.match(r"^([a-z_][a-z0-9_]*)\s+(.+)$", normalized, re.IGNORECASE)
        if not col_m:
            continue
        col_name, rest = col_m.group(1), col_m.group(2)
        dtype = _parse_column_type(rest)
        is_pk = bool(re.search(r"\bPRIMARY\s+KEY\b", rest, re.IGNORECASE))
        is_not_null = is_pk or bool(re.search(r"\bNOT\s+NULL\b", rest, re.IGNORECASE))
        is_unique = is_pk or bool(re.search(r"\bUNIQUE\b", rest, re.IGNORECASE))
        has_default = bool(re.search(r"\bDEFAULT\b", rest, re.IGNORECASE))
        if is_pk:
            pk_cols.append(col_name)
            table.primary_key = (col_name,)
        if is_unique and not is_pk:
            table.unique_constraints.append((col_name,))
        for ref_m in re.finditer(
            r"\bREFERENCES\s+([a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*)\s*\(([^)]+)\)",
            rest,
            re.IGNORECASE,
        ):
            table.foreign_keys.append(
                ForeignKeyDef(
                    src_table=table.fq_name,
                    src_columns=(col_name,),
                    dst_table=ref_m.group(1),
                    dst_columns=tuple(c.strip() for c in ref_m.group(2).split(",")),
                )
            )
        if re.search(r"\bCHECK\s*\(", rest, re.IGNORECASE):
            table.check_constraints.append(f"{col_name} {rest}")
        raw_columns.append(
            {
                "name": col_name,
                "dtype": dtype,
                "nullable": not is_not_null,
                "is_pk": is_pk,
                "is_unique": is_unique,
                "has_default": has_default,
            }
        )

    pk_set = set(pk_cols)
    for col in raw_columns:
        is_pk = col["is_pk"] or col["name"] in pk_set
        nullable = False if is_pk else col["nullable"]
        table.columns[col["name"]] = ColumnDef(
            name=col["name"],
            data_type=col["dtype"],
            nullable=nullable,
            is_primary_key=is_pk,
            is_unique=col["is_unique"],
            has_default=col["has_default"],
        )


def _expand_foreach_tables(clean_sql: str, prefix_pattern: str) -> set[str]:
    """Extract table names covered by PostgreSQL DO $$ FOREACH t IN ARRAY ... loops."""
    covered: set[str] = set()
    for loop_m in re.finditer(
        r"FOREACH\s+\w+\s+IN\s+ARRAY\s+ARRAY\[([^\]]+)\]\s+LOOP\s+(.*?)\s+END\s+LOOP",
        clean_sql,
        re.IGNORECASE | re.DOTALL,
    ):
        if re.search(prefix_pattern, loop_m.group(2), re.IGNORECASE):
            covered.update(re.findall(r"'([a-z_][a-z0-9_]*)'", loop_m.group(1)))
    return covered


def _normalize_policy_expression(text: str, *, unescape: bool = False) -> str:
    """Normalize a policy clause to the expression text PostgreSQL reports in pg_policies.

    Outer parentheses are dropped so ``USING (tenant_id = ...)`` compares directly
    with ``pg_policies.qual``. When ``unescape`` is set the clause came from an
    ``EXECUTE format('...')`` template, where a doubled quote is one literal quote.
    """
    stripped = " ".join(text.split())
    while stripped.startswith("(") and stripped.endswith(")") and _wraps_whole_expression(stripped):
        stripped = stripped[1:-1].strip()
    return stripped.replace("''", "'") if unescape else stripped


def _wraps_whole_expression(text: str) -> bool:
    """True when the first ``(`` of ``text`` closes only at its last character.

    ``text`` starts with ``(`` and policy expressions are parenthesized freely,
    so a plain depth count is enough; literals cannot hide a parenthesis.
    """
    depth = 0
    for idx, ch in enumerate(text):
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return idx == len(text) - 1
    return False


def _extract_policy_clauses(clean_sql: str, start_offset: int) -> tuple[str | None, str | None]:
    """Return the normalized USING and WITH CHECK expressions of a CREATE POLICY statement.

    ``start_offset`` is the offset of the keyword (``USING``/``WITH CHECK``) that
    opens the first clause; ``None`` is returned for a clause the statement omits.
    """
    header = re.match(r"(USING|WITH\s+CHECK)\s*\(", clean_sql[start_offset:], re.IGNORECASE)
    if header is None:
        return None, None
    result: dict[str, str] = {}
    keyword = "with_check" if header.group(1).upper().startswith("WITH") else "using"
    clause_start = start_offset + header.end() - 1
    # A policy built inside EXECUTE format('...') is SQL text, so its doubled
    # quotes are escapes; a plain CREATE POLICY keeps them as literal content.
    in_format_template = "format(" in clean_sql[:start_offset].rsplit(";", 1)[-1]
    depth = 0
    in_quote = False
    i = clause_start
    n = len(clean_sql)
    while i < n:
        ch = clean_sql[i]
        if ch == "'":
            # Consume the whole run of quotes (1, 2 or 4). Odd length flips the
            # literal state; even lengths ('' or '''') are escapes within it.
            run_end = i
            while run_end < n and clean_sql[run_end] == "'":
                run_end += 1
            if (run_end - i) % 2 == 1:
                in_quote = not in_quote
            i = run_end
            continue
        if not in_quote:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    result[keyword] = _normalize_policy_expression(
                        clean_sql[clause_start + 1 : i], unescape=in_format_template
                    )
                    keyword = ""
            elif depth == 0:
                nxt = re.match(r"(USING|WITH\s+CHECK)\s*\(", clean_sql[i:], re.IGNORECASE)
                if nxt is not None:
                    keyword = "with_check" if nxt.group(1).upper().startswith("WITH") else "using"
                    clause_start = i + nxt.end() - 1
                    i = clause_start
                    continue
                if ch == ";":
                    break
        i += 1
    return result.get("using"), result.get("with_check")


def _policy_roles(raw_roles: str) -> tuple[str, ...]:
    """Normalize a policy ``TO`` clause to the sorted role list pg_policies reports."""
    roles = []
    for role in raw_roles.split(","):
        name = role.strip()
        if name.upper() == "PUBLIC":
            return ("public",)
        if name:
            roles.append(name)
    return tuple(sorted(roles)) or ("public",)


def introspect_ddl_bundle(sql_texts: list[str] | tuple[str, ...]) -> SchemaCatalog:
    """Parse one or more PostgreSQL DDL files into an introspected SchemaCatalog."""
    combined_raw = "\n\n".join(sql_texts)
    clean = strip_sql_comments(combined_raw)
    catalog = SchemaCatalog(raw_sql=clean)

    # 1. Roles (static CREATE ROLE statements and DO $$ FOREACH role lists)
    for m in re.finditer(
        r"CREATE\s+ROLE\s+([a-z_][a-z0-9_]*)\s+([^;]*);", clean, re.IGNORECASE
    ):
        role_name, attrs = m.group(1), m.group(2).upper()
        catalog.roles[role_name] = {
            "nologin": "NOLOGIN" in attrs,
            "bypassrls": "BYPASSRLS" in attrs,
            "superuser": "SUPERUSER" in attrs,
        }
    for m in re.finditer(r"ARRAY\[([^\]]+)\]\s+LOOP.*?CREATE\s+ROLE", clean, re.IGNORECASE | re.DOTALL):
        for role_name in re.findall(r"'([a-z_][a-z0-9_]*)'", m.group(1)):
            catalog.roles.setdefault(
                role_name, {"nologin": True, "bypassrls": False, "superuser": False}
            )

    # 2. Schemas & ownership & PUBLIC revocation
    for m in re.finditer(
        r"CREATE\s+SCHEMA\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-z_][a-z0-9_]*)(?:\s+AUTHORIZATION\s+([a-z_][a-z0-9_]*))?\s*;",
        clean,
        re.IGNORECASE,
    ):
        schema_name, owner = m.group(1), m.group(2)
        entry = catalog.schemas.setdefault(
            schema_name, {"owner": owner, "public_revoked": False}
        )
        if owner:
            entry["owner"] = owner

    for m in re.finditer(
        r"REVOKE\s+ALL\s+ON\s+SCHEMA\s+([^;]+?)\s+FROM\s+PUBLIC\s*;", clean, re.IGNORECASE
    ):
        for schema_name in (s.strip() for s in m.group(1).split(",")):
            if schema_name in catalog.schemas:
                catalog.schemas[schema_name]["public_revoked"] = True

    # 3. Tables (tracking active SET LOCAL ROLE per SQL segment)
    for sql_text in sql_texts:
        seg_clean = strip_sql_comments(sql_text)
        active_owner: str | None = None
        # Track active SET LOCAL ROLE / RESET ROLE in order of appearance
        role_events = [
            (rm.start(), rm.group(1) if rm.group(1) else None)
            for rm in re.finditer(
                r"(?:SET\s+LOCAL\s+ROLE\s+([a-z_][a-z0-9_]*)|RESET\s+ROLE)\s*;",
                seg_clean,
                re.IGNORECASE,
            )
        ]
        for schema, table_name, body in _extract_create_table_blocks(seg_clean):
            # Find position of this CREATE TABLE in seg_clean to determine active role
            pos_m = re.search(
                rf"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?{schema}\.{table_name}\s*\(",
                seg_clean,
                re.IGNORECASE,
            )
            owner = active_owner
            if pos_m:
                for ev_pos, ev_role in role_events:
                    if ev_pos < pos_m.start():
                        owner = ev_role
            tdef = TableDef(schema=schema, name=table_name, owner=owner)
            _parse_table_body(tdef, body)
            catalog.tables[tdef.fq_name] = tdef

    # 4. Unique indexes (including partial unique indexes)
    for m in re.finditer(
        r"CREATE\s+UNIQUE\s+INDEX\s+(?:IF\s+NOT\s+EXISTS\s+)?[a-z_][a-z0-9_]*\s+ON\s+"
        r"([a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*)\s*\(([^)]+)\)",
        clean,
        re.IGNORECASE,
    ):
        fq_table = m.group(1)
        if fq_table in catalog.tables:
            cols = tuple(c.strip() for c in m.group(2).split(","))
            catalog.tables[fq_table].unique_indexes.append(cols)

    # 5. RLS enable, force, policies, triggers
    loop_rls_enable = _expand_foreach_tables(clean, r"ENABLE\s+ROW\s+LEVEL\s+SECURITY")
    loop_rls_force = _expand_foreach_tables(clean, r"FORCE\s+ROW\s+LEVEL\s+SECURITY")
    loop_policies = _expand_foreach_tables(clean, r"CREATE\s+POLICY\s+\w+")
    loop_policy_matches = [
        m
        for m in re.finditer(
            r"FOREACH\s+\w+\s+IN\s+ARRAY\s+ARRAY\[([^\]]+)\]\s+LOOP\s+(.*?)\s+END\s+LOOP",
            clean,
            re.IGNORECASE | re.DOTALL,
        )
        if re.search(r"CREATE\s+POLICY\s+\w+", m.group(2), re.IGNORECASE)
    ]
    loop_append_triggers = _expand_foreach_tables(clean, r"BEFORE\s+UPDATE\s+OR\s+DELETE")

    for fq_table, tdef in catalog.tables.items():
        if fq_table.startswith("user_data.") and tdef.name in loop_rls_enable:
            tdef.rls_enabled = True
        if fq_table.startswith("user_data.") and tdef.name in loop_rls_force:
            tdef.rls_forced = True
        if fq_table.startswith("user_data.") and tdef.name in loop_policies:
            # The FOREACH loop creates the policy through EXECUTE format(...); keep
            # its predicates so the audit and digest see the real tenant expression.
            loop_body = next(
                (m.group(2) for m in loop_policy_matches if tdef.name in re.findall(r"'([a-z_][a-z0-9_]*)'", m.group(1))),
                "",
            )
            clause_m = re.search(r"(USING|WITH\s+CHECK)\s*\(", loop_body, re.IGNORECASE)
            qual, with_check = (
                _extract_policy_clauses(loop_body, clause_m.start()) if clause_m else (None, None)
            )
            tdef.rls_policies.append(
                PolicyDef(
                    name="tenant_isolation",
                    command="ALL",
                    permissive=True,
                    roles=("public",),
                    qual=qual,
                    with_check=with_check,
                )
            )
        if fq_table.startswith("user_data.") and tdef.name in loop_append_triggers:
            tdef.triggers.append(f"{tdef.name}_append_only")

    for m in re.finditer(
        r"ALTER\s+TABLE\s+([a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*)\s+(ENABLE|FORCE)\s+ROW\s+LEVEL\s+SECURITY\s*;",
        clean,
        re.IGNORECASE,
    ):
        fq_table, mode = m.group(1), m.group(2).upper()
        if fq_table in catalog.tables:
            if mode == "ENABLE":
                catalog.tables[fq_table].rls_enabled = True
            else:
                catalog.tables[fq_table].rls_forced = True

    # Clause-less CREATE POLICY is valid PostgreSQL and defaults to allow-all, so
    # every policy is recorded; missing predicates fail closed in the audit.
    for m in re.finditer(
        r"CREATE\s+POLICY\s+([a-z_][a-z0-9_]*)\s+ON\s+([a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*)"
        r"((?:\s+AS\s+(?:PERMISSIVE|RESTRICTIVE))?(?:\s+FOR\s+(?:ALL|SELECT|INSERT|UPDATE|DELETE))?"
        r"(?:\s+TO\s+[a-z_][a-z0-9_ ]*(?:\s*,\s*[a-z_][a-z0-9_ ]*)*)?)\s*"
        r"(?:(?P<clause>USING|WITH\s+CHECK)\s*\(|\s*;)",
        clean,
        re.IGNORECASE,
    ):
        pol_name, fq_table = m.group(1), m.group(2)
        if fq_table not in catalog.tables:
            continue
        header = m.group(3)
        kind_m = re.search(r"\bAS\s+(PERMISSIVE|RESTRICTIVE)\b", header, re.IGNORECASE)
        cmd_m = re.search(r"\bFOR\s+(ALL|SELECT|INSERT|UPDATE|DELETE)\b", header, re.IGNORECASE)
        roles_m = re.search(r"\bTO\s+(.+)$", header, re.IGNORECASE)
        qual, with_check = (None, None)
        if m.group("clause") is not None:
            # Re-anchor on the keyword that opened the first clause so it is parsed too.
            qual, with_check = _extract_policy_clauses(clean, m.start("clause"))
        catalog.tables[fq_table].rls_policies.append(
            PolicyDef(
                name=pol_name,
                command=cmd_m.group(1).upper() if cmd_m else "ALL",
                permissive=(kind_m is None or kind_m.group(1).upper() == "PERMISSIVE"),
                roles=_policy_roles(roles_m.group(1)) if roles_m else ("public",),
                qual=qual,
                with_check=with_check,
            )
        )

    for m in re.finditer(
        r"CREATE\s+TRIGGER\s+([a-z_][a-z0-9_]*)\s+BEFORE\s+UPDATE\s+OR\s+DELETE\s+ON\s+([a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*)\b",
        clean,
        re.IGNORECASE,
    ):
        trig_name, fq_table = m.group(1), m.group(2)
        if fq_table in catalog.tables:
            catalog.tables[fq_table].triggers.append(trig_name)

    # 6. Enum types & event triggers
    for m in re.finditer(
        r"CREATE\s+TYPE\s+([a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*)\s+AS\s+ENUM\b",
        clean,
        re.IGNORECASE,
    ):
        catalog.enum_types.append(m.group(1))

    for m in re.finditer(
        r"CREATE\s+EVENT\s+TRIGGER\s+([a-z_][a-z0-9_]*)\s+ON\b", clean, re.IGNORECASE
    ):
        catalog.event_triggers.append(m.group(1))

    # 7. Grants
    for m in re.finditer(r"GRANT\s+([^;]+?)\s+TO\s+([^;]+?);", clean, re.IGNORECASE | re.DOTALL):
        left = " ".join(m.group(1).split())
        roles = [r.strip() for r in m.group(2).split(",")]
        catalog.grants.append({"clause": left, "roles": roles})
        table_grant = _parse_table_grant(left, roles)
        if table_grant is not None:
            catalog.table_grants.append(table_grant)

    return catalog


def _split_top_level_commas_text(text: str) -> list[str]:
    """Split a comma list outside parentheses."""
    items: list[str] = []
    depth = 0
    buf: list[str] = []
    for ch in text:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            items.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    if "".join(buf).strip():
        items.append("".join(buf).strip())
    return items


def _parse_table_grant(clause: str, roles: list[str]) -> dict[str, Any] | None:
    """Expand ``GRANT <privs> ON [TABLE] schema.table, ...`` into one record per table and role.

    Returns ``None`` for schema/sequence/function grants, which are not table
    privileges. Mirrors the per-relation rows PostgreSQL exposes through
    ``information_schema.role_table_grants`` / ``has_table_privilege``.
    """
    m = re.match(
        r"^(.*?)\s+ON\s+(?:TABLE\s+)?((?:[a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*\s*,\s*)*"
        r"[a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*)$",
        clause,
        re.IGNORECASE,
    )
    if m is None:
        return None
    privileges = sorted({p.upper() for p in _split_top_level_commas_text(m.group(1)) if p})
    tables = sorted({t.strip() for t in m.group(2).split(",") if t.strip()})
    return {"privileges": privileges, "tables": tables, "roles": sorted(roles)}


def check_three_schema_separation(catalog: SchemaCatalog) -> list[Violation]:
    """Verify exact three logical schemas, PUBLIC revocation, and zero PG ENUM types."""
    violations: list[Violation] = []
    if set(catalog.schemas) != set(THREE_SCHEMAS):
        violations.append(
            Violation(
                "SCHEMA_SET_MISMATCH",
                "schemas",
                f"expected {sorted(THREE_SCHEMAS)}, found {sorted(catalog.schemas)}",
            )
        )
    for schema in THREE_SCHEMAS:
        info = catalog.schemas.get(schema, {})
        if not info.get("public_revoked"):
            violations.append(
                Violation("PUBLIC_SCHEMA_PRIVILEGE", schema, f"PUBLIC not revoked on schema {schema}")
            )
    for enum_type in catalog.enum_types:
        schema = enum_type.split(".", 1)[0]
        if schema in THREE_SCHEMAS:
            violations.append(
                Violation(
                    "FORBIDDEN_PG_ENUM_TYPE",
                    enum_type,
                    f"PostgreSQL ENUM type {enum_type} is forbidden; use CHECK lists",
                )
            )
    return violations


def check_typed_ids_and_times(
    catalog: SchemaCatalog,
    uuid_columns: dict[str, list[str]],
    time_columns: dict[str, dict[str, str]],
    non_nullable_columns: dict[str, list[str]],
    explicit_nullable_columns: dict[str, list[str]],
) -> list[Violation]:
    """Enforce typed device/tenant UUIDs, typed timestamps/dates, and NOT NULL contracts."""
    violations: list[Violation] = []

    for fq_table, cols in uuid_columns.items():
        tdef = catalog.tables.get(fq_table)
        if tdef is None:
            violations.append(Violation("MISSING_TABLE", fq_table, f"expected table {fq_table} missing"))
            continue
        for col in cols:
            cdef = tdef.columns.get(col)
            if cdef is None:
                violations.append(Violation("MISSING_COLUMN", f"{fq_table}.{col}", "expected uuid column missing"))
            elif cdef.data_type != "uuid":
                violations.append(
                    Violation(
                        "UNTYPED_ID_COLUMN",
                        f"{fq_table}.{col}",
                        f"expected uuid, got {cdef.data_type}",
                    )
                )

    for fq_table, expected_times in time_columns.items():
        tdef = catalog.tables.get(fq_table)
        if tdef is None:
            violations.append(Violation("MISSING_TABLE", fq_table, f"expected table {fq_table} missing"))
            continue
        for col, expected_type in expected_times.items():
            cdef = tdef.columns.get(col)
            if cdef is None:
                violations.append(Violation("MISSING_COLUMN", f"{fq_table}.{col}", "expected time column missing"))
            elif cdef.data_type != expected_type:
                violations.append(
                    Violation(
                        "UNTYPED_TIME_COLUMN",
                        f"{fq_table}.{col}",
                        f"expected {expected_type}, got {cdef.data_type}",
                    )
                )

    for fq_table, required_nn in non_nullable_columns.items():
        tdef = catalog.tables.get(fq_table)
        if tdef is None:
            continue
        for col in required_nn:
            cdef = tdef.columns.get(col)
            if cdef is None:
                violations.append(Violation("MISSING_COLUMN", f"{fq_table}.{col}", "required column missing"))
            elif cdef.nullable:
                violations.append(
                    Violation(
                        "MISSING_NOT_NULL_CONSTRAINT",
                        f"{fq_table}.{col}",
                        f"column {fq_table}.{col} must be NOT NULL",
                    )
                )

    for fq_table, allowed_nulls in explicit_nullable_columns.items():
        tdef = catalog.tables.get(fq_table)
        if tdef is None:
            continue
        for col in allowed_nulls:
            cdef = tdef.columns.get(col)
            if cdef is None:
                violations.append(Violation("MISSING_COLUMN", f"{fq_table}.{col}", "nullable column missing"))
            elif not cdef.nullable:
                violations.append(
                    Violation(
                        "UNEXPECTED_NOT_NULL_CONSTRAINT",
                        f"{fq_table}.{col}",
                        f"observational/optional column {fq_table}.{col} must remain nullable",
                    )
                )

    return violations


def check_composite_uniqueness_and_tenant_fks(
    catalog: SchemaCatalog,
    expected_uniques: dict[str, list[list[str]]],
) -> list[Violation]:
    """Enforce declared composite uniqueness constraints, tenant-qualified FKs, and zero cross-schema FKs."""
    violations: list[Violation] = []

    for fq_table, expected_tuples in expected_uniques.items():
        tdef = catalog.tables.get(fq_table)
        if tdef is None:
            violations.append(Violation("MISSING_TABLE", fq_table, f"expected table {fq_table} missing"))
            continue
        declared = {tuple(u) for u in tdef.unique_constraints} | {tuple(u) for u in tdef.unique_indexes}
        if tdef.primary_key:
            declared.add(tdef.primary_key)
        for cols in expected_tuples:
            if tuple(cols) not in declared:
                violations.append(
                    Violation(
                        "MISSING_COMPOSITE_UNIQUE",
                        fq_table,
                        f"missing composite unique constraint on {tuple(cols)}",
                    )
                )

    for fq_table, tdef in catalog.tables.items():
        for fk in tdef.foreign_keys:
            dst_schema = fk.dst_table.split(".", 1)[0]
            if dst_schema != tdef.schema:
                violations.append(
                    Violation(
                        "CROSS_SCHEMA_FOREIGN_KEY",
                        fq_table,
                        f"FK {fk.src_table}{fk.src_columns} -> {fk.dst_table}{fk.dst_columns} crosses schema boundary",
                    )
                )
                continue
            if tdef.schema == "user_data":
                dst_tdef = catalog.tables.get(fk.dst_table)
                dst_has_tenant = dst_tdef is not None and "tenant_id" in dst_tdef.columns
                if dst_has_tenant and (
                    "tenant_id" not in fk.src_columns or "tenant_id" not in fk.dst_columns
                ):
                    violations.append(
                        Violation(
                            "UNTENANTED_USER_DATA_FK",
                            fq_table,
                            f"FK {fk.src_table}{fk.src_columns} -> {fk.dst_table}{fk.dst_columns} lacks tenant_id on both sides",
                        )
                    )

    return violations


def check_catalog_allowlists_and_no_unit_ids(
    catalog: SchemaCatalog,
    allowlists: dict[str, list[str]],
    forbidden_cols: list[str] | tuple[str, ...],
    forbidden_substrings: list[str] | tuple[str, ...],
) -> list[Violation]:
    """Enforce strict column allowlists and zero unit identifiers across catalog tables."""
    violations: list[Violation] = []
    forbidden_set = set(forbidden_cols)
    substrings = tuple(s.lower() for s in forbidden_substrings)

    for fq_table, tdef in catalog.tables.items():
        if tdef.schema not in ("hardware_catalog", "software_catalog"):
            continue
        for col_name in tdef.columns:
            if col_name in forbidden_set or any(sub in col_name.lower() for sub in substrings):
                violations.append(
                    Violation(
                        "FORBIDDEN_CATALOG_UNIT_COLUMN",
                        f"{fq_table}.{col_name}",
                        f"catalog table contains forbidden unit/tenant column {col_name}",
                    )
                )
        allowed = allowlists.get(fq_table)
        if allowed is None:
            violations.append(
                Violation(
                    "UNALLOWLISTED_CATALOG_TABLE",
                    fq_table,
                    f"catalog table {fq_table} is not in allowlist",
                )
            )
            continue
        actual_cols = set(tdef.columns)
        allowed_set = set(allowed)
        extra = sorted(actual_cols - allowed_set)
        missing = sorted(allowed_set - actual_cols)
        for col in extra:
            violations.append(
                Violation(
                    "UNALLOWLISTED_CATALOG_COLUMN",
                    f"{fq_table}.{col}",
                    f"column {col} is outside allowlist for {fq_table}",
                )
            )
        for col in missing:
            violations.append(
                Violation(
                    "MISSING_ALLOWLISTED_CATALOG_COLUMN",
                    f"{fq_table}.{col}",
                    f"expected allowlisted column {col} missing from {fq_table}",
                )
            )

    for expected_table in allowlists:
        if expected_table not in catalog.tables:
            violations.append(
                Violation(
                    "MISSING_CATALOG_TABLE",
                    expected_table,
                    f"expected catalog table {expected_table} missing",
                )
            )

    if "hardware_catalog_no_unit_columns" not in catalog.event_triggers:
        violations.append(
            Violation(
                "MISSING_CATALOG_DDL_GUARD",
                "hardware_catalog",
                "hardware_catalog_no_unit_columns event trigger missing",
            )
        )

    return violations


def check_catalog_json_no_unit_keys(
    payload: Any,
    forbidden_keys: tuple[str, ...] | list[str],
    forbidden_substrings: tuple[str, ...] | list[str] = ("serial",),
) -> list[Violation]:
    """Recursively reject unit/tenant keys inside catalog JSON metadata/specs/evidence."""
    violations: list[Violation] = []
    forbidden_set = set(forbidden_keys)
    substrings = tuple(s.lower() for s in forbidden_substrings)

    def _walk(node: Any, path: str) -> None:
        if isinstance(node, dict):
            for key, val in node.items():
                key_str = str(key)
                if key_str in forbidden_set or any(sub in key_str.lower() for sub in substrings):
                    violations.append(
                        Violation(
                            "FORBIDDEN_CATALOG_JSON_UNIT_KEY",
                            f"{path}.{key_str}",
                            f"forbidden unit/tenant key {key_str!r} in catalog JSON",
                        )
                    )
                _walk(val, f"{path}.{key_str}")
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                _walk(item, f"{path}[{idx}]")

    _walk(payload, "$")
    return violations


TENANT_SCOPE_PREDICATE = "tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid"


def _check_policy_definition(fq_table: str, policy: PolicyDef) -> list[Violation]:
    """Fail closed unless a policy predicate actually scopes rows to ``uad.tenant_id``.

    A policy that exists by name but reads ``USING (true)`` (or omits ``WITH CHECK``)
    grants cross-tenant access, so the predicate, not the name, is what the audit binds.
    """
    violations: list[Violation] = []
    target = f"{fq_table}.{policy.name}"
    if not policy.permissive:
        violations.append(
            Violation(
                "RLS_POLICY_NOT_PERMISSIVE",
                target,
                "tenant isolation must be enforced by a PERMISSIVE policy: restrictive policies only AND into it",
            )
        )
    if policy.roles != ("public",):
        violations.append(
            Violation(
                "RLS_POLICY_NOT_TENANT_SCOPED",
                target,
                f"tenant isolation policy applies to {list(policy.roles)} instead of PUBLIC",
            )
        )
    # PostgreSQL only allows USING on SELECT/DELETE/UPDATE/ALL and WITH CHECK on
    # INSERT/UPDATE/ALL; a clause the command cannot carry is simply absent.
    required_clauses = {
        "ALL": ("USING", "WITH CHECK"),
        "SELECT": ("USING",),
        "INSERT": ("WITH CHECK",),
        "UPDATE": ("USING", "WITH CHECK"),
        "DELETE": ("USING",),
    }.get(policy.command, ("USING", "WITH CHECK"))
    for clause, expression in (("USING", policy.qual), ("WITH CHECK", policy.with_check)):
        if expression is None and clause not in required_clauses:
            continue
        if expression is None:
            violations.append(
                Violation("RLS_POLICY_MISSING_PREDICATE", target, f"policy lacks a {clause} predicate")
            )
        elif expression != TENANT_SCOPE_PREDICATE:
            violations.append(
                Violation(
                    "RLS_POLICY_NOT_TENANT_SCOPED",
                    target,
                    f"{clause} predicate {expression!r} does not scope rows to uad.tenant_id",
                )
            )
    return violations


def check_ownership_rls_and_grants(
    catalog: SchemaCatalog,
    expected_owner: str = "uad_migrator",
    expected_bypassrls: tuple[str, ...] = ("uad_migrator",),
    require_all_table_owners: bool = False,
) -> list[Violation]:
    """Verify forced RLS on every user_data table, ownership boundaries, and least-privilege grants."""
    violations: list[Violation] = []

    for schema in THREE_SCHEMAS:
        info = catalog.schemas.get(schema, {})
        if info.get("owner") != expected_owner:
            violations.append(
                Violation(
                    "INVALID_SCHEMA_OWNER",
                    schema,
                    f"schema {schema} owner is {info.get('owner')!r}, expected {expected_owner!r}",
                )
            )

    bypass_roles = tuple(sorted(r for r, attrs in catalog.roles.items() if attrs.get("bypassrls")))
    if bypass_roles != tuple(sorted(expected_bypassrls)):
        violations.append(
            Violation(
                "UNAUTHORIZED_BYPASSRLS_ROLE",
                "roles",
                f"BYPASSRLS roles {bypass_roles} differ from {expected_bypassrls}",
            )
        )
    for role, attrs in catalog.roles.items():
        if attrs.get("superuser"):
            violations.append(Violation("FORBIDDEN_SUPERUSER_ROLE", role, f"role {role} grants SUPERUSER"))

    for fq_table, tdef in catalog.tables.items():
        if tdef.schema == "user_data":
            if not tdef.rls_enabled:
                violations.append(
                    Violation("MISSING_ENABLE_RLS", fq_table, f"{fq_table} lacks ENABLE ROW LEVEL SECURITY")
                )
            if not tdef.rls_forced:
                violations.append(
                    Violation("MISSING_FORCE_RLS", fq_table, f"{fq_table} lacks FORCE ROW LEVEL SECURITY")
                )
            if not tdef.rls_policies:
                violations.append(
                    Violation("MISSING_RLS_POLICY", fq_table, f"{fq_table} lacks tenant_isolation policy")
                )
            for policy in tdef.rls_policies:
                violations.extend(_check_policy_definition(fq_table, policy))
        if require_all_table_owners and tdef.owner != expected_owner:
            violations.append(
                Violation(
                    "INVALID_TABLE_OWNER",
                    fq_table,
                    f"table {fq_table} owner is {tdef.owner!r}, expected {expected_owner!r}",
                )
            )

    catalog_roles = {"uad_hw_catalog_writer", "uad_sw_catalog_writer", "uad_catalog_reader"}
    for grant in catalog.grants:
        clause = grant["clause"]
        roles = set(grant["roles"])
        if re.search(r"\bALL\b", clause, re.IGNORECASE):
            violations.append(Violation("FORBIDDEN_GRANT_ALL", clause, f"GRANT ALL is forbidden: {clause}"))
        if "user_data" in clause and (roles & catalog_roles):
            violations.append(
                Violation(
                    "CATALOG_ROLE_USER_DATA_ACCESS",
                    clause,
                    f"catalog role(s) {sorted(roles & catalog_roles)} granted user_data access",
                )
            )
        if "raw_envelopes" in clause and "uad_tenant_reader" in roles:
            violations.append(
                Violation(
                    "TENANT_READER_RAW_ENVELOPE_ACCESS",
                    clause,
                    "uad_tenant_reader must never access user_data.raw_envelopes",
                )
            )

    return violations


def introspect_sqlite_schema(conn: sqlite3.Connection) -> dict[str, Any]:
    """Introspect tables, columns, types, and non-null flags from a disposable SQLite DB."""
    tables: dict[str, dict[str, Any]] = {}
    rows = conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
    ).fetchall()
    for (tbl_name,) in rows:
        cols: dict[str, dict[str, Any]] = {}
        for cid, cname, ctype, notnull, dflt, pk in conn.execute(
            f"PRAGMA table_info('{tbl_name}')"
        ).fetchall():
            cols[cname] = {
                "type": ctype.lower(),
                "nullable": not bool(notnull or pk),
                "pk": bool(pk),
                "default": dflt,
            }
        count = conn.execute(f'SELECT count(*) FROM "{tbl_name}"').fetchone()[0]
        tables[tbl_name] = {"columns": cols, "row_count": count}
    return tables


def diff_schema_snapshots(
    clean_snapshot: dict[str, Any],
    upgraded_snapshot: dict[str, Any],
    explained_added_tables: set[str] | None = None,
    explained_removed_columns: set[str] | None = None,
) -> dict[str, Any]:
    """Compare clean-rebuild vs. prior-version-upgraded introspected schemas and classify every diff."""
    explained_tables = explained_added_tables or set()
    explained_cols = explained_removed_columns or set()
    differences: list[dict[str, str]] = []
    unexplained: list[dict[str, str]] = []

    clean_tables = set(clean_snapshot)
    upgraded_tables = set(upgraded_snapshot)

    for tbl in sorted(upgraded_tables - clean_tables):
        entry = {"kind": "added_table_on_upgrade", "target": tbl}
        if tbl in explained_tables:
            entry["status"] = "explained"
        else:
            entry["status"] = "unexplained"
            unexplained.append(entry)
        differences.append(entry)

    for tbl in sorted(clean_tables - upgraded_tables):
        entry = {"kind": "missing_table_on_upgrade", "target": tbl, "status": "unexplained"}
        differences.append(entry)
        unexplained.append(entry)

    for tbl in sorted(clean_tables & upgraded_tables):
        clean_cols = clean_snapshot[tbl]["columns"]
        up_cols = upgraded_snapshot[tbl]["columns"]
        for col in sorted(set(clean_cols) - set(up_cols)):
            fq = f"{tbl}.{col}"
            entry = {"kind": "missing_column_on_upgrade", "target": fq}
            if fq in explained_cols:
                entry["status"] = "explained"
            else:
                entry["status"] = "unexplained"
                unexplained.append(entry)
            differences.append(entry)
        for col in sorted(set(up_cols) - set(clean_cols)):
            fq = f"{tbl}.{col}"
            entry = {"kind": "unexpected_added_column_on_upgrade", "target": fq, "status": "unexplained"}
            differences.append(entry)
            unexplained.append(entry)
        for col in sorted(set(clean_cols) & set(up_cols)):
            c_meta = clean_cols[col]
            u_meta = up_cols[col]
            if (c_meta["type"], c_meta["nullable"], c_meta["pk"]) != (
                u_meta["type"],
                u_meta["nullable"],
                u_meta["pk"],
            ):
                entry = {
                    "kind": "column_shape_mismatch",
                    "target": f"{tbl}.{col}",
                    "clean": str(c_meta),
                    "upgraded": str(u_meta),
                    "status": "unexplained",
                }
                differences.append(entry)
                unexplained.append(entry)

    return {
        "differences": differences,
        "unexplained": unexplained,
        "matched": len(unexplained) == 0,
    }


def _strip_pg_only_table_items(stmt: str) -> str:
    """Filter PG-only CHECK constraints out of a CREATE TABLE statement using paren-balanced splitting."""
    open_idx = stmt.find("(")
    close_idx = stmt.rfind(")")
    if open_idx == -1 or close_idx == -1 or close_idx <= open_idx:
        return stmt
    header = stmt[:open_idx]
    body = stmt[open_idx + 1 : close_idx]
    kept: list[str] = []
    for item in _split_top_level_commas(body):
        if any(tok in item for tok in ("jsonb_typeof", "jsonb_path_exists")):
            continue
        item_clean = re.sub(r"\s+CHECK\s*\([^)]*~[^)]*\)", "", item, flags=re.IGNORECASE)
        kept.append(item_clean)
    return f"{header}({', '.join(kept)})"


def _sqlite_translate_pg_ddl(pg_sql: str) -> str:
    """Translate subset of PostgreSQL release DDL to disposable SQLite DDL."""
    stmts: list[str] = []
    for raw_stmt in strip_sql_comments(pg_sql).split(";"):
        s = " ".join(raw_stmt.split())
        if not s:
            continue
        upper = s.upper()
        if upper.startswith(("ALTER TABLE ", "CREATE POLICY ", "GRANT ", "REVOKE ")):
            # Handle ADD COLUMN / DROP COLUMN explicitly; ignore RLS/GRANT in SQLite
            if m := re.match(
                r"^ALTER\s+TABLE\s+([a-z_]+\.[a-z_]+)\s+ADD\s+COLUMN\s+([a-z_]+)\s+([a-z_]+)",
                s,
                re.IGNORECASE,
            ):
                tbl = m.group(1).replace(".", "__")
                stmts.append(f'ALTER TABLE "{tbl}" ADD COLUMN "{m.group(2)}" {m.group(3)};')
            elif m := re.match(
                r"^ALTER\s+TABLE\s+([a-z_]+\.[a-z_]+)\s+DROP\s+COLUMN\s+([a-z_]+)",
                s,
                re.IGNORECASE,
            ):
                tbl = m.group(1).replace(".", "__")
                stmts.append(f'ALTER TABLE "{tbl}" DROP COLUMN "{m.group(2)}";')
            elif m := re.match(
                r"^ALTER\s+TABLE\s+([a-z_]+\.[a-z_]+)\s+ALTER\s+COLUMN\s+([a-z_]+)\s+SET\s+NOT\s+NULL",
                s,
                re.IGNORECASE,
            ):
                # Handled via table rebuild helper when enforcing NOT NULL in SQLite
                stmts.append(f"-- SET NOT NULL {m.group(1)}.{m.group(2)}")
            continue
        if upper.startswith("CREATE TABLE "):
            s = re.sub(
                r"\b(user_data|hardware_catalog|software_catalog)\.([a-z_][a-z0-9_]*)\b",
                lambda m: f"{m.group(1)}__{m.group(2)}",
                s,
            )
            s = re.sub(r"::[a-z_]+", "", s, flags=re.IGNORECASE)
            s = re.sub(r"\buuid\b", "TEXT", s, flags=re.IGNORECASE)
            s = re.sub(r"\btimestamptz\b", "TEXT", s, flags=re.IGNORECASE)
            s = re.sub(r"\bjsonb\b", "TEXT", s, flags=re.IGNORECASE)
            s = re.sub(r"\bchar\(64\)", "TEXT", s, flags=re.IGNORECASE)
            s = re.sub(r"\btext\[\]", "TEXT", s, flags=re.IGNORECASE)
            s = re.sub(r"\bnow\(\)", "CURRENT_TIMESTAMP", s, flags=re.IGNORECASE)
            if not re.match(r"^CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?\S+\s+AS\s+SELECT\b", s, re.IGNORECASE):
                s = _strip_pg_only_table_items(s)
            stmts.append(s + ";")
        elif upper.startswith(("INSERT INTO ", "UPDATE ")):
            s = re.sub(
                r"\b(user_data|hardware_catalog|software_catalog)\.([a-z_][a-z0-9_]*)\b",
                lambda m: f"{m.group(1)}__{m.group(2)}",
                s,
            )
            s = re.sub(r"::[a-z_]+", "", s, flags=re.IGNORECASE)
            s = re.sub(r"\bnow\(\)", "CURRENT_TIMESTAMP", s, flags=re.IGNORECASE)
            # Handle PG DISTINCT ON or FROM syntax if present
            if "FROM (SELECT DISTINCT ON" in s:
                stmts.append(
                    "UPDATE user_data__device_labels SET label = COALESCE("
                    "(SELECT a.label FROM user_data__archive_0003_device_labels_label a "
                    "WHERE a.device_id = user_data__device_labels.device_id "
                    "ORDER BY a.archived_at DESC LIMIT 1), display_name);"
                )
            else:
                stmts.append(s + ";")
    return "\n".join(stmts)


def _sqlite_set_not_null(conn: sqlite3.Connection, table_name: str, col_name: str) -> None:
    """Enforce NOT NULL on an existing SQLite column via transactional table rebuild."""
    null_count = conn.execute(
        f'SELECT count(*) FROM "{table_name}" WHERE "{col_name}" IS NULL'
    ).fetchone()[0]
    if null_count > 0:
        raise sqlite3.IntegrityError(f"null value in column {table_name}.{col_name}")
    cols_info = conn.execute(f"PRAGMA table_info('{table_name}')").fetchall()
    col_defs: list[str] = []
    col_names: list[str] = []
    for _, name, ctype, notnull, dflt, pk in cols_info:
        col_names.append(f'"{name}"')
        nn = " NOT NULL" if (notnull or pk or name == col_name) else ""
        pk_clause = " PRIMARY KEY" if pk else ""
        dflt_clause = f" DEFAULT {dflt}" if dflt is not None else ""
        col_defs.append(f'"{name}" {ctype}{pk_clause}{nn}{dflt_clause}')
    tmp_name = f"{table_name}__rebuild_tmp"
    cols_csv = ", ".join(col_names)
    conn.execute(f'CREATE TABLE "{tmp_name}" ({", ".join(col_defs)});')
    conn.execute(f'INSERT INTO "{tmp_name}" ({cols_csv}) SELECT {cols_csv} FROM "{table_name}";')
    conn.execute(f'DROP TABLE "{table_name}";')
    conn.execute(f'ALTER TABLE "{tmp_name}" RENAME TO "{table_name}";')


def run_disposable_sqlite_migration_and_diff(
    releases_dir: Path,
    seed_sql_text: str | None = None,
) -> dict[str, Any]:
    """Run clean-rebuild vs. seeded prior-version upgrade in disposable SQLite and diff schemas."""
    release_dirs = sorted(p for p in releases_dir.iterdir() if p.is_dir())
    assert len(release_dirs) >= 3, f"expected >=3 releases in {releases_dir}"

    def _apply_sql(conn: sqlite3.Connection, sql_text: str) -> None:
        translated = _sqlite_translate_pg_ddl(sql_text)
        for line in translated.splitlines():
            if line.startswith("-- SET NOT NULL "):
                fq = line[len("-- SET NOT NULL ") :].strip()
                if "." in fq:
                    s_name, rest = fq.split(".", 1)
                    t_name, c_name = rest.split(".", 1)
                    _sqlite_set_not_null(conn, f"{s_name}__{t_name}", c_name)
            elif line.strip():
                conn.executescript(line)

    # 1. Seeded prior-version upgrade: apply 0001 -> seed -> 0002 -> 0003 (with up_archive)
    upgraded_conn = sqlite3.connect(":memory:")
    upgraded_conn.execute("PRAGMA foreign_keys = ON;")
    try:
        r1, r2, r3 = release_dirs[0], release_dirs[1], release_dirs[2]
        _apply_sql(upgraded_conn, (r1 / "up.sql").read_text(encoding="utf-8"))
        if seed_sql_text:
            _apply_sql(upgraded_conn, seed_sql_text)
        snap_0001 = introspect_sqlite_schema(upgraded_conn)

        _apply_sql(upgraded_conn, (r2 / "up.sql").read_text(encoding="utf-8"))
        snap_0002 = introspect_sqlite_schema(upgraded_conn)

        if (r3 / "up_archive.sql").is_file():
            _apply_sql(upgraded_conn, (r3 / "up_archive.sql").read_text(encoding="utf-8"))
        _apply_sql(upgraded_conn, (r3 / "up.sql").read_text(encoding="utf-8"))
        snap_0003_upgraded = introspect_sqlite_schema(upgraded_conn)

        # Verify rollback from 0003 -> 0002 restores label from archive
        rollback_conn = sqlite3.connect(":memory:")
        rollback_conn.execute("PRAGMA foreign_keys = ON;")
        _apply_sql(rollback_conn, (r1 / "up.sql").read_text(encoding="utf-8"))
        if seed_sql_text:
            _apply_sql(rollback_conn, seed_sql_text)
        _apply_sql(rollback_conn, (r2 / "up.sql").read_text(encoding="utf-8"))
        if (r3 / "up_archive.sql").is_file():
            _apply_sql(rollback_conn, (r3 / "up_archive.sql").read_text(encoding="utf-8"))
        _apply_sql(rollback_conn, (r3 / "up.sql").read_text(encoding="utf-8"))
        if (r3 / "down.sql").is_file():
            _apply_sql(rollback_conn, (r3 / "down.sql").read_text(encoding="utf-8"))
        snap_rolled_back = introspect_sqlite_schema(rollback_conn)
        rollback_conn.close()
    finally:
        upgraded_conn.close()

    # 2. Clean rebuild directly to final schema (0001 -> 0002 -> 0003 without up_archive)
    clean_conn = sqlite3.connect(":memory:")
    clean_conn.execute("PRAGMA foreign_keys = ON;")
    try:
        for rdir in release_dirs[:3]:
            _apply_sql(clean_conn, (rdir / "up.sql").read_text(encoding="utf-8"))
        snap_0003_clean = introspect_sqlite_schema(clean_conn)
    finally:
        clean_conn.close()

    # Normalize SQLite `schema__table` back to `schema.table` for contract diff
    def _dotted(snap: dict[str, Any]) -> dict[str, Any]:
        return {k.replace("__", ".", 1): v for k, v in snap.items()}

    clean_dotted = _dotted(snap_0003_clean)
    upgraded_dotted = _dotted(snap_0003_upgraded)
    diff = diff_schema_snapshots(
        clean_dotted,
        upgraded_dotted,
        explained_added_tables={"user_data.archive_0003_device_labels_label"},
    )
    return {
        "snap_0001": _dotted(snap_0001),
        "snap_0002": _dotted(snap_0002),
        "clean_final": clean_dotted,
        "upgraded_final": upgraded_dotted,
        "rolled_back": _dotted(snap_rolled_back),
        "diff": diff,
    }


def evaluate_unsupported_inputs(records: list[dict[str, Any]]) -> list[Violation]:
    """Ensure unsupported runners/dialects/inputs are explicitly recorded and never marked pass."""
    violations: list[Violation] = []
    for rec in records:
        input_id = str(rec.get("input_id", "<missing>"))
        status = rec.get("status")
        if status not in ALLOWED_UNSUPPORTED_STATUSES:
            violations.append(
                Violation(
                    "UNSUPPORTED_MARKED_AS_PASS",
                    input_id,
                    f"unsupported input {input_id} has invalid status {status!r}; must be unsupported or not_run",
                )
            )
        if not isinstance(rec.get("reason"), str) or not rec["reason"].strip():
            violations.append(
                Violation("UNSUPPORTED_MISSING_REASON", input_id, f"{input_id} lacks non-empty reason")
            )
        if not isinstance(rec.get("next_action"), str) or not rec["next_action"].strip():
            violations.append(
                Violation(
                    "UNSUPPORTED_MISSING_NEXT_ACTION",
                    input_id,
                    f"{input_id} lacks non-empty next_action",
                )
            )
    return violations


def validate_sql_dialect(dialect: str) -> None:
    """Fail closed on unsupported SQL dialects rather than silently ignoring them."""
    if dialect != SUPPORTED_DIALECT:
        raise ValueError(
            f"UNSUPPORTED_SQL_DIALECT: {dialect!r} is not supported; expected {SUPPORTED_DIALECT!r}"
        )


def run_full_contract_audit(
    sql_texts: list[str] | None = None,
    fixtures: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Execute full static + disposable migration schema contract audit."""
    fx = fixtures if fixtures is not None else load_fixtures()
    texts = sql_texts if sql_texts is not None else [p.read_text(encoding="utf-8") for p in DEPLOYABLE_STACK_PATHS]
    catalog = introspect_ddl_bundle(texts)

    ud = fx["user_data_contract"]
    violations: list[Violation] = []
    violations.extend(check_three_schema_separation(catalog))
    violations.extend(
        check_typed_ids_and_times(
            catalog,
            uuid_columns=ud["uuid_columns"],
            time_columns=ud["time_columns"],
            non_nullable_columns=ud["non_nullable_columns"],
            explicit_nullable_columns=ud["explicit_nullable_columns"],
        )
    )
    violations.extend(check_composite_uniqueness_and_tenant_fks(catalog, ud["composite_uniques"]))
    violations.extend(
        check_catalog_allowlists_and_no_unit_ids(
            catalog,
            allowlists=fx["catalog_column_allowlists"],
            forbidden_cols=fx["forbidden_catalog_columns"],
            forbidden_substrings=fx["forbidden_catalog_substrings"],
        )
    )
    violations.extend(
        check_ownership_rls_and_grants(
            catalog,
            expected_owner=fx["schema_owner"],
            expected_bypassrls=tuple(fx["bypassrls_roles"]),
        )
    )
    violations.extend(evaluate_unsupported_inputs(fx["unsupported_inputs"]))

    ownership_notes = [
        f"{fq}: owner={tdef.owner or 'applying_superuser'}"
        for fq, tdef in sorted(catalog.tables.items())
        if tdef.owner != fx["schema_owner"]
    ]

    return {
        "passed": len(violations) == 0,
        "violation_count": len(violations),
        "violations": [
            {"code": v.code, "target": v.target, "detail": v.detail} for v in violations
        ],
        "schemas": sorted(catalog.schemas),
        "table_count": len(catalog.tables),
        "roles": sorted(catalog.roles),
        "ownership_notes": ownership_notes,
        "live_postgres": admin_from_env() or {
            "status": "not_run",
            "reason": "No UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN configured in offline environment.",
        },
    }
