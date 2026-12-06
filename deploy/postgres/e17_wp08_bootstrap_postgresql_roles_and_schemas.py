#!/usr/bin/env python3
"""Static, synthetic-matrix, and optional live verifier for deploy/postgres/bootstrap.sql.

Covers UAD-E17-WP08-T01 (#1285) and UAD-E17-WP08-T01-ST01 (#1308).
100% offline by default (Python >= 3.12 stdlib only). Live PostgreSQL 16 checks
run only when UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN is explicitly set and
never print actual connection data.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
from typing import Any
from urllib.parse import urlsplit, urlunsplit

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BOOTSTRAP_SQL = HERE / "bootstrap.sql"
ACCESS_MATRIX = HERE / "access_matrix.json"

OWNER = "uad_migrator"
BACKUP_ROLE = "uad_backup_reader"
SCHEMAS = ("user_data", "hardware_catalog", "software_catalog")
USER_DATA_TABLES = ("tenants", "devices", "raw_envelopes", "observations")
CATALOG_TABLES = (
    "hardware_catalog.hardware_products",
    "software_catalog.software_releases",
)
FORBIDDEN_CATALOG_COLUMNS = frozenset(
    {"serial", "serial_number", "device_id", "tenant_id", "raw_payload", "raw_value"}
)
FORBIDDEN_CATALOG_KEYS = ("serial_number", "device_id", "tenant_id", "raw_payload")

# Synthetic fixture identities (never real tenants/devices).
SYNTHETIC_TENANT_A = "00000000-0000-4000-8000-000000000001"
SYNTHETIC_TENANT_B = "00000000-0000-4000-8000-000000000002"
SYNTHETIC_DEVICE_A = "00000000-0000-4000-8000-000000000101"
SYNTHETIC_SOURCE_ID = "00000000-0000-4000-8000-000000000201"
SYNTHETIC_ENVELOPE_ID = "00000000-0000-4000-8000-000000000301"
SYNTHETIC_OBSERVATION_ID = "00000000-0000-4000-8000-000000000401"
SYNTHETIC_HW_PRODUCT_ID = "00000000-0000-4000-8000-000000000501"
SYNTHETIC_SW_RELEASE_ID = "00000000-0000-4000-8000-000000000601"

CONNECTION_DATA_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"postgres(?:ql)?://\S+", re.IGNORECASE),
    re.compile(r"\b(?:host|hostaddr|password|passfile|sslkey)\s*=\s*\S+", re.IGNORECASE),
    re.compile(r"UAD_TEST_PG_DSN\s*=\s*\S+"),
)


def strip_comments(sql: str) -> str:
    """Remove SQL line comments (-- ...)."""
    return re.sub(r"--[^\n]*", "", sql)


def load_matrix(path: Path = ACCESS_MATRIX) -> dict[str, Any]:
    """Load the bootstrap access matrix contract JSON."""
    return json.loads(path.read_text(encoding="utf-8"))


def contains_connection_data(text: str) -> list[str]:
    """Return any connection-string or credential patterns found in text."""
    hits: list[str] = []
    for rx in CONNECTION_DATA_PATTERNS:
        if rx.search(text):
            hits.append(rx.pattern)
    return hits


def assert_no_connection_data(payload: Any) -> None:
    """Raise ValueError if a serialized report contains connection data."""
    serialized = payload if isinstance(payload, str) else json.dumps(payload, sort_keys=True)
    hits = contains_connection_data(serialized)
    if hits:
        raise ValueError(f"Connection data detected in output: {hits}")


def _split_csv(chunk: str) -> list[str]:
    return [item.strip() for item in chunk.split(",") if item.strip()]


def parse_grants(sql: str) -> tuple[dict[str, list[str]], dict[str, dict[str, list[str]]]]:
    """Parse explicit schema USAGE and table GRANT statements from SQL."""
    cleaned = strip_comments(sql)
    # Remove ALTER DEFAULT PRIVILEGES ... GRANT ...; before parsing explicit grants.
    without_default = re.sub(
        r"ALTER\s+DEFAULT\s+PRIVILEGES\b[^;]*;", "", cleaned, flags=re.IGNORECASE | re.DOTALL
    )
    usage: dict[str, set[str]] = {}
    grants: dict[str, dict[str, set[str]]] = {}

    for stmt in re.findall(r"GRANT\s+[^;]*;", without_default, re.IGNORECASE | re.DOTALL):
        norm = " ".join(stmt.rstrip(";").split())
        m = re.fullmatch(r"GRANT USAGE ON SCHEMA (.+?) TO (.+)", norm, re.IGNORECASE)
        if m:
            schemas = _split_csv(m.group(1))
            for role in _split_csv(m.group(2)):
                usage.setdefault(role, set()).update(schemas)
            continue

        m = re.fullmatch(
            r"GRANT (.+?) ON ALL TABLES IN SCHEMA (.+?) TO (.+)", norm, re.IGNORECASE
        )
        if m:
            privs = {p.upper() for p in _split_csv(m.group(1))}
            schemas = set(_split_csv(m.group(2)))
            for role in _split_csv(m.group(3)):
                for table in (
                    "user_data.tenants",
                    "user_data.devices",
                    "user_data.raw_envelopes",
                    "user_data.observations",
                    "hardware_catalog.hardware_products",
                    "software_catalog.software_releases",
                ):
                    if table.split(".", 1)[0] in schemas:
                        grants.setdefault(role, {}).setdefault(table, set()).update(privs)
            continue

        if re.fullmatch(r"GRANT SELECT ON ALL SEQUENCES IN SCHEMA .+? TO .+", norm, re.IGNORECASE):
            continue

        m = re.fullmatch(r"GRANT (.+?) ON (?:TABLE )?(.+?) TO (.+)", norm, re.IGNORECASE)
        if not m:
            raise ValueError(f"Unrecognized GRANT statement: {norm}")
        privs = {p.upper() for p in _split_csv(m.group(1))}
        tables = _split_csv(m.group(2))
        for role in _split_csv(m.group(3)):
            for table in tables:
                grants.setdefault(role, {}).setdefault(table, set()).update(privs)

    return (
        {r: sorted(v) for r, v in usage.items()},
        {r: {t: sorted(p) for t, p in tbls.items()} for r, tbls in grants.items()},
    )


def parse_default_privileges(sql: str) -> dict[str, dict[str, dict[str, list[str]]]]:
    """Parse ALTER DEFAULT PRIVILEGES FOR ROLE uad_migrator GRANT statements."""
    cleaned = strip_comments(sql)
    parsed: dict[str, dict[str, dict[str, set[str]]]] = {}
    pattern = re.compile(
        r"ALTER\s+DEFAULT\s+PRIVILEGES\s+FOR\s+ROLE\s+(\w+)\s+"
        r"IN\s+SCHEMA\s+([^;]+?)\s+GRANT\s+(.+?)\s+ON\s+(TABLES|SEQUENCES)\s+TO\s+([^;]+);",
        re.IGNORECASE | re.DOTALL,
    )
    for m in pattern.finditer(cleaned):
        for_role = m.group(1).strip()
        if for_role != OWNER:
            continue
        schemas = _split_csv(m.group(2))
        privs = {p.upper() for p in _split_csv(m.group(3))}
        obj_kind = m.group(4).strip().lower()
        roles = _split_csv(m.group(5))
        for role in roles:
            for schema in schemas:
                parsed.setdefault(role, {}).setdefault(schema, {}).setdefault(
                    obj_kind, set()
                ).update(privs)
    return {
        role: {
            schema: {kind: sorted(privs) for kind, privs in kinds.items()}
            for schema, kinds in schemas.items()
        }
        for role, schemas in parsed.items()
    }


def _extract_table_columns(fwd: str, qualified_table: str) -> list[str]:
    m = re.search(
        rf"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?{re.escape(qualified_table)}\s*\((.*?)\n\);",
        fwd,
        re.IGNORECASE | re.DOTALL,
    )
    if not m:
        return []
    cols: list[str] = []
    in_constraint = False
    for raw_line in m.group(1).splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if in_constraint:
            if line.endswith((",", ")")) and line.count("(") <= line.count(")"):
                in_constraint = False
            continue
        first_m = re.match(r"^([a-z_][a-z0-9_]*)\b", line, re.IGNORECASE)
        if not first_m:
            continue
        first = first_m.group(1).lower()
        if first in {"constraint", "unique", "foreign", "primary", "check"}:
            if line.count("(") > line.count(")") or not line.endswith(","):
                in_constraint = True
            continue
        cols.append(first)
    return cols


def _check_roles_and_version(fwd: str, matrix: dict[str, Any], problems: list[str]) -> None:
    pin = matrix["pinned_postgres_release"]
    min_ver = str(pin["min_version_num"])
    upper_ver = str(pin["max_version_num"] + 1)
    if min_ver not in fwd or upper_ver not in fwd:
        problems.append(
            f"bootstrap.sql must enforce pinned PostgreSQL {pin['major']} "
            f"server_version_num bounds ({min_ver}..{pin['max_version_num']})"
        )

    if re.search(r"\bSUPERUSER\b", re.sub(r"\bNOSUPERUSER\b", "", fwd, flags=re.I), re.I):
        problems.append("bootstrap.sql must never grant SUPERUSER")
    if re.search(r"\bLOGIN\b", re.sub(r"\bNOLOGIN\b", "", fwd, flags=re.I), re.I):
        problems.append("bootstrap.sql must create NOLOGIN group roles only")
    if re.search(r"\bCREATEDB\b", re.sub(r"\bNOCREATEDB\b", "", fwd, flags=re.I), re.I):
        problems.append("bootstrap.sql must never grant CREATEDB")
    if re.search(r"\bCREATEROLE\b", re.sub(r"\bNOCREATEROLE\b", "", fwd, flags=re.I), re.I):
        problems.append("bootstrap.sql must never grant CREATEROLE")

    bypass_matches = re.findall(
        r"(?:CREATE|ALTER)\s+ROLE\s+([^\s;]+)[^;]*\bBYPASSRLS\b",
        re.sub(r"\bNOBYPASSRLS\b", "", fwd, flags=re.IGNORECASE),
        re.IGNORECASE,
    )
    allowed_bypass = {role for role, attrs in matrix["roles"].items() if attrs["bypassrls"]}
    unexpected_bypass = [r for r in bypass_matches if r not in allowed_bypass]
    if unexpected_bypass:
        problems.append(
            f"application role(s) must not have BYPASSRLS: {sorted(set(unexpected_bypass))}"
        )

    for role_name, attrs in matrix["roles"].items():
        if f"'{role_name}'" not in fwd:
            problems.append(f"bootstrap.sql does not create/reconcile role {role_name}")
            continue
        if attrs["bypassrls"]:
            if not re.search(
                rf"(?:CREATE|ALTER)\s+ROLE\s+{re.escape(role_name)}\s+NOLOGIN\s+BYPASSRLS\b",
                fwd,
                re.IGNORECASE,
            ):
                problems.append(f"role {role_name} must be NOLOGIN BYPASSRLS")


def _check_schemas_and_tables(fwd: str, problems: list[str]) -> None:
    created = re.findall(r"CREATE\s+SCHEMA\s+IF\s+NOT\s+EXISTS\s+(\w+)\s+AUTHORIZATION\s+(\w+)\s*;", fwd, re.I)
    if sorted(s for s, _ in created) != sorted(SCHEMAS):
        problems.append(f"must idempotently create exactly schemas {SCHEMAS}, found {created}")
    for schema, auth in created:
        if auth != OWNER:
            problems.append(f"schema {schema} AUTHORIZATION must be {OWNER}, got {auth}")
        if not re.search(rf"ALTER\s+SCHEMA\s+{schema}\s+OWNER\s+TO\s+{OWNER}\s*;", fwd, re.I):
            problems.append(f"schema {schema} lacks idempotent ALTER SCHEMA ... OWNER TO {OWNER}")
    if re.search(r"CREATE\s+SCHEMA\s+(?!IF\s+NOT\s+EXISTS\b)\w+", fwd, re.I):
        problems.append("non-idempotent CREATE SCHEMA without IF NOT EXISTS detected")

    if not re.search(r"REVOKE\s+CREATE\s+ON\s+DATABASE\s+%I\s+FROM\s+PUBLIC", fwd, re.I):
        problems.append("bootstrap.sql must revoke CREATE ON DATABASE from PUBLIC")
    if not re.search(r"REVOKE\s+ALL\s+ON\s+SCHEMA\s+user_data,\s*hardware_catalog,\s*software_catalog\s+FROM\s+PUBLIC", fwd, re.I):
        problems.append("bootstrap.sql must revoke ALL on the three schemas from PUBLIC")

    for tbl in USER_DATA_TABLES:
        if not re.search(rf"CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+user_data\.{tbl}\b", fwd, re.I):
            problems.append(f"user_data.{tbl} missing or not IF NOT EXISTS")
        for clause in ("ENABLE", "FORCE"):
            if not re.search(rf"ALTER\s+TABLE\s+user_data\.{tbl}\s+{clause}\s+ROW\s+LEVEL\s+SECURITY", fwd, re.I):
                problems.append(f"user_data.{tbl} lacks {clause} ROW LEVEL SECURITY")
        if not re.search(rf"ALTER\s+TABLE\s+user_data\.{tbl}\s+OWNER\s+TO\s+{OWNER}", fwd, re.I):
            problems.append(f"user_data.{tbl} lacks OWNER TO {OWNER}")
    if not re.search(r"pg_policies", fwd, re.I) or not re.search(r"CREATE\s+POLICY\s+tenant_isolation", fwd, re.I):
        problems.append("user_data tables require idempotent tenant_isolation RLS policies")

    for qual_tbl in CATALOG_TABLES:
        cols = _extract_table_columns(fwd, qual_tbl)
        if not cols:
            problems.append(f"{qual_tbl} missing or not IF NOT EXISTS")
            continue
        bad_cols = sorted(c for c in cols if c in FORBIDDEN_CATALOG_COLUMNS or "serial" in c)
        if bad_cols:
            problems.append(f"{qual_tbl} contains forbidden unit/serial columns: {bad_cols}")
        body_m = re.search(
            rf"CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+{re.escape(qual_tbl)}\s*\((.*?)\n\);",
            fwd,
            re.IGNORECASE | re.DOTALL,
        )
        constraint = f"{qual_tbl.split('.', 1)[1]}_no_unit_data"
        check_m = re.search(
            rf"CONSTRAINT\s+{constraint}\s+CHECK\s*\((.*?)\)\s*\)?\s*(?:,|$)",
            body_m.group(1) if body_m else "",
            re.IGNORECASE | re.DOTALL,
        )
        if not check_m:
            problems.append(f"{qual_tbl} lacks CHECK constraint {constraint}")
        else:
            for key in FORBIDDEN_CATALOG_KEYS:
                if key not in check_m.group(1):
                    problems.append(f"{qual_tbl} CHECK {constraint} does not block {key}")

    # Cross-schema foreign keys are forbidden by ADR 0001.
    for schema in SCHEMAS:
        other_schemas = [s for s in SCHEMAS if s != schema]
        for match in re.finditer(
            rf"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?{schema}\.\w+\s*\((.*?)\n\);",
            fwd,
            re.IGNORECASE | re.DOTALL,
        ):
            body = match.group(1)
            for other in other_schemas:
                if re.search(rf"\bREFERENCES\s+{other}\.", body, re.IGNORECASE):
                    problems.append(f"cross-schema foreign key from {schema} to {other}")


def _check_grants_and_defaults(sql: str, fwd: str, matrix: dict[str, Any], problems: list[str]) -> None:
    if re.search(r"\bdb/", sql):
        problems.append("bootstrap.sql references db/; use database/")
    if contains_connection_data(sql):
        problems.append("bootstrap.sql contains connection-string or credential patterns")
    if re.search(r"GRANT\s+ALL(?:\s+PRIVILEGES)?\b", fwd, re.I):
        problems.append("bootstrap.sql must not issue GRANT ALL")
    if re.search(r"GRANT\s+(?:CREATE\b|[^;]*,\s*CREATE\b)", fwd, re.I):
        problems.append("bootstrap.sql must not grant CREATE to non-migrator roles")

    try:
        usage, grants = parse_grants(sql)
    except ValueError as exc:
        problems.append(str(exc))
        return

    expected_usage = {r: sorted(v) for r, v in matrix["usage"].items() if v}
    expected_grants = {
        r: {t: sorted(p) for t, p in tbls.items()}
        for r, tbls in matrix["grants"].items()
        if tbls
    }
    if usage != expected_usage:
        problems.append(f"schema USAGE grants differ from access_matrix.json: sql={usage}")
    if grants != expected_grants:
        problems.append(f"table grants differ from access_matrix.json: sql={grants}")

    # Ensure backup role is strictly read-only.
    backup_grants = grants.get(BACKUP_ROLE, {})
    for tbl, privs in backup_grants.items():
        if set(privs) - {"SELECT"}:
            problems.append(f"{BACKUP_ROLE} granted non-SELECT privileges on {tbl}: {privs}")

    # Ensure no application role other than uad_raw_envelope_reader reads raw_envelopes.
    for role, tbls in grants.items():
        if role in {"uad_raw_envelope_reader", BACKUP_ROLE}:
            continue
        if "SELECT" in tbls.get("user_data.raw_envelopes", []):
            problems.append(f"role {role} must not have SELECT on user_data.raw_envelopes")

    defaults = parse_default_privileges(sql)
    expected_defaults = {
        role: {
            schema: {kind: sorted(privs) for kind, privs in kinds.items()}
            for schema, kinds in schemas.items()
        }
        for role, schemas in matrix["default_privileges"].items()
    }
    if defaults != expected_defaults:
        problems.append(f"default privileges differ from access_matrix.json: sql={defaults}")

    if not re.search(
        r"ALTER\s+DEFAULT\s+PRIVILEGES\s+FOR\s+ROLE\s+uad_migrator\s+"
        r"IN\s+SCHEMA\s+user_data,\s*hardware_catalog,\s*software_catalog\s+"
        r"REVOKE\s+ALL\s+ON\s+TABLES\s+FROM\s+PUBLIC",
        fwd,
        re.IGNORECASE,
    ):
        problems.append("bootstrap.sql must revoke default table privileges from PUBLIC")


def check_bootstrap_sql(sql: str, matrix: dict[str, Any] | None = None) -> list[str]:
    """Run all static SQL and matrix checks against bootstrap.sql."""
    mat = matrix if matrix is not None else load_matrix()
    fwd = strip_comments(sql)
    problems: list[str] = []
    _check_roles_and_version(fwd, mat, problems)
    _check_schemas_and_tables(fwd, problems)
    _check_grants_and_defaults(sql, fwd, mat, problems)
    return problems


# ---------------------------------------------------------------------------
# Offline synthetic pg_catalog fact capture and role-matrix simulation
# ---------------------------------------------------------------------------
def simulate_synthetic_role_matrix(
    sql: str, matrix: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Simulate every (role, target, operation) cell against parsed SQL grants."""
    mat = matrix if matrix is not None else load_matrix()
    fwd = strip_comments(sql)
    usage, grants = parse_grants(sql)
    roles = list(mat["roles"].keys())

    # Check which roles had CREATE revoked on schemas / database.
    db_create_revoked_public = bool(
        re.search(r"REVOKE\s+CREATE\s+ON\s+DATABASE\s+%I\s+FROM\s+PUBLIC", fwd, re.I)
    )
    granted_create = bool(re.search(r"GRANT\s+(?:CREATE\b|[^;]*,\s*CREATE\b)", fwd, re.I))
    cells: list[dict[str, Any]] = []
    mismatches: list[str] = []

    for role in roles:
        is_owner = role == OWNER
        role_db_revoked = db_create_revoked_public and (
            is_owner or f"'{role}'" in fwd
        )
        for table in mat["tables"]:
            schema = table.split(".", 1)[0]
            has_usage = is_owner or schema in usage.get(role, [])
            granted_ops = set(grants.get(role, {}).get(table, []))
            for op in mat["operations"]:
                got = is_owner or (has_usage and op in granted_ops)
                expected = is_owner or op in mat["grants"].get(role, {}).get(table, [])
                cells.append(
                    {"role": role, "target": table, "operation": op, "allowed": got}
                )
                if got != expected:
                    mismatches.append(f"{role} {op} {table}: expected {expected}, got {got}")

        for schema in mat["schemas"]:
            got_create = is_owner or granted_create
            expected_create = bool(mat["roles"][role]["can_create_in_schemas"])
            cells.append(
                {"role": role, "target": schema, "operation": "CREATE", "allowed": got_create}
            )
            if got_create != expected_create:
                mismatches.append(
                    f"{role} CREATE {schema}: expected {expected_create}, got {got_create}"
                )

        got_create_schema = is_owner or not role_db_revoked or granted_create
        expected_create_schema = is_owner
        cells.append(
            {
                "role": role,
                "target": "database",
                "operation": "CREATE_SCHEMA",
                "allowed": got_create_schema,
            }
        )
        if got_create_schema != expected_create_schema:
            mismatches.append(
                f"{role} CREATE_SCHEMA database: expected {expected_create_schema}, got {got_create_schema}"
            )

    return {
        "total_cells": len(cells),
        "allowed_cells": sum(1 for c in cells if c["allowed"]),
        "denied_cells": sum(1 for c in cells if not c["allowed"]),
        "mismatches": mismatches,
        "cells": cells,
    }


def _has_tenant_rls(fwd: str, table: str) -> bool:
    """Return True when user_data.<table> has ENABLE + FORCE RLS and tenant_isolation policy."""
    has_enable = bool(
        re.search(rf"ALTER\s+TABLE\s+user_data\.{table}\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY", fwd, re.I)
    )
    has_force = bool(
        re.search(rf"ALTER\s+TABLE\s+user_data\.{table}\s+FORCE\s+ROW\s+LEVEL\s+SECURITY", fwd, re.I)
    )
    has_direct_policy = bool(
        re.search(rf"CREATE\s+POLICY\s+tenant_isolation\s+ON\s+user_data\.{table}\b", fwd, re.I)
    )
    loop_m = re.search(
        r"FOREACH\s+tbl\s+IN\s+ARRAY\s+ARRAY\s*\[([^\]]+)\]\s*LOOP.*?CREATE\s+POLICY\s+tenant_isolation\s+ON\s+user_data\.%I",
        fwd,
        re.IGNORECASE | re.DOTALL,
    )
    has_loop_policy = bool(loop_m and f"'{table}'" in loop_m.group(1))
    return has_enable and has_force and (has_direct_policy or has_loop_policy)


def evaluate_allowed_denied_statements(
    sql: str, matrix: dict[str, Any] | None = None
) -> list[dict[str, Any]]:
    """Evaluate known allowed and denied statements using synthetic fixture identities."""
    mat = matrix if matrix is not None else load_matrix()
    fwd = strip_comments(sql)
    usage, grants = parse_grants(sql)
    has_rls = all(_has_tenant_rls(fwd, t) for t in USER_DATA_TABLES)
    hw_check = "hardware_products_no_unit_data" in fwd and "serial_number" in fwd
    sw_check = "software_releases_no_unit_data" in fwd and "device_id" in fwd

    def can_table(role: str, table: str, op: str) -> bool:
        if role == OWNER:
            return True
        schema = table.split(".", 1)[0]
        return schema in usage.get(role, []) and op in grants.get(role, {}).get(table, [])

    results: list[dict[str, Any]] = []

    def record(case_id: str, role: str, statement: str, expected: str, actual: str, reason: str) -> None:
        results.append(
            {
                "case_id": case_id,
                "role": role,
                "statement": statement,
                "expected": expected,
                "actual": actual,
                "reason": reason,
            }
        )

    # 1. Ingest writer: allowed own-tenant insert, denied cross-tenant insert, denied SELECT, denied DDL.
    ok_insert = can_table("uad_ingest_writer", "user_data.observations", "INSERT")
    record(
        "ingest-insert-active-tenant",
        "uad_ingest_writer",
        f"INSERT INTO user_data.observations (tenant_id={SYNTHETIC_TENANT_A}, ...)",
        "allowed",
        "allowed" if ok_insert else "denied",
        "INSERT granted on user_data.observations and tenant_id matches uad.tenant_id",
    )
    cross_tenant_blocked = has_rls
    record(
        "ingest-insert-unrelated-tenant",
        "uad_ingest_writer",
        f"SET uad.tenant_id='{SYNTHETIC_TENANT_A}'; INSERT INTO user_data.devices (tenant_id='{SYNTHETIC_TENANT_B}')",
        "denied",
        "denied" if cross_tenant_blocked else "allowed",
        "SQLSTATE 42501: RLS WITH CHECK rejects unrelated tenant_id",
    )
    record(
        "ingest-select-observations",
        "uad_ingest_writer",
        "SELECT * FROM user_data.observations",
        "denied",
        "denied" if not can_table("uad_ingest_writer", "user_data.observations", "SELECT") else "allowed",
        "SQLSTATE 42501: permission denied for table observations",
    )
    ingest_ddl_blocked = (
        bool(re.search(r"REVOKE\s+CREATE\s+ON\s+DATABASE\s+%I\s+FROM\s+PUBLIC", fwd, re.I))
        and not bool(re.search(r"GRANT\s+(?:CREATE\b|[^;]*,\s*CREATE\b)", fwd, re.I))
        and "'uad_ingest_writer'" in fwd
    )
    record(
        "ingest-migration-ddl",
        "uad_ingest_writer",
        "CREATE SCHEMA rogue_schema; CREATE TABLE user_data.rogue (id int);",
        "denied",
        "denied" if ingest_ddl_blocked else "allowed",
        "SQLSTATE 42501: permission denied for database / schema user_data",
    )

    # 2. Tenant reader: own-tenant read allowed, unrelated tenant 0 rows, raw_envelopes denied.
    record(
        "tenant-reader-own-tenant",
        "uad_tenant_reader",
        f"SET uad.tenant_id='{SYNTHETIC_TENANT_A}'; SELECT * FROM user_data.observations",
        "allowed",
        "allowed" if can_table("uad_tenant_reader", "user_data.observations", "SELECT") else "denied",
        "SELECT granted and RLS returns active tenant rows",
    )
    record(
        "tenant-reader-unrelated-tenant-rls",
        "uad_tenant_reader",
        f"SET uad.tenant_id='{SYNTHETIC_TENANT_B}'; SELECT * FROM user_data.observations -- target tenant A",
        "empty_0_rows",
        "empty_0_rows" if has_rls else "leaked",
        "FORCE ROW LEVEL SECURITY hides unrelated tenant rows",
    )
    record(
        "tenant-reader-raw-envelopes-denied",
        "uad_tenant_reader",
        "SELECT * FROM user_data.raw_envelopes",
        "denied",
        "denied" if not can_table("uad_tenant_reader", "user_data.raw_envelopes", "SELECT") else "allowed",
        "SQLSTATE 42501: raw_envelopes isolated from uad_tenant_reader",
    )

    # 3. Raw envelope reader: allowed for own tenant, denied for catalogs.
    record(
        "raw-envelope-reader-own-tenant",
        "uad_raw_envelope_reader",
        f"SET uad.tenant_id='{SYNTHETIC_TENANT_A}'; SELECT raw_value FROM user_data.raw_envelopes",
        "allowed",
        "allowed" if can_table("uad_raw_envelope_reader", "user_data.raw_envelopes", "SELECT") else "denied",
        "SELECT granted on user_data.raw_envelopes under tenant RLS",
    )

    # 4. Hardware and software catalog writers: product write allowed, serial/device rejected, user_data denied.
    record(
        "hw-writer-valid-product",
        "uad_hw_catalog_writer",
        f"INSERT INTO hardware_catalog.hardware_products (product_id='{SYNTHETIC_HW_PRODUCT_ID}', ...)",
        "allowed",
        "allowed" if can_table("uad_hw_catalog_writer", "hardware_catalog.hardware_products", "INSERT") else "denied",
        "INSERT granted on hardware_catalog.hardware_products",
    )
    record(
        "hw-writer-reject-serial-json",
        "uad_hw_catalog_writer",
        "INSERT INTO hardware_catalog.hardware_products (..., specs='{\"serial_number\":\"SYNTHETIC-0001\"}')",
        "denied",
        "denied" if hw_check else "allowed",
        "SQLSTATE 23514: hardware_products_no_unit_data rejects serial_number",
    )
    record(
        "hw-writer-user-data-denied",
        "uad_hw_catalog_writer",
        "SELECT * FROM user_data.devices",
        "denied",
        "denied" if not can_table("uad_hw_catalog_writer", "user_data.devices", "SELECT") else "allowed",
        "SQLSTATE 42501: catalog writer cannot access user_data",
    )
    record(
        "sw-writer-reject-device-json",
        "uad_sw_catalog_writer",
        "INSERT INTO software_catalog.software_releases (..., metadata='{\"device_id\":\"00000000-0000-4000-8000-000000000101\"}')",
        "denied",
        "denied" if sw_check else "allowed",
        "SQLSTATE 23514: software_releases_no_unit_data rejects device_id",
    )

    # 5. Backup reader: reads all 3 schemas, cannot write or run DDL.
    backup_reads_all = all(
        can_table(BACKUP_ROLE, t, "SELECT") for t in mat["tables"]
    )
    backup_cannot_write = not any(
        can_table(BACKUP_ROLE, t, op)
        for t in mat["tables"]
        for op in ("INSERT", "UPDATE", "DELETE")
    )
    record(
        "backup-reader-select-all-schemas",
        BACKUP_ROLE,
        "SELECT count(*) FROM user_data.raw_envelopes, hardware_catalog.hardware_products, software_catalog.software_releases",
        "allowed",
        "allowed" if backup_reads_all else "denied",
        "SELECT granted across all three schemas for logical dump",
    )
    record(
        "backup-reader-write-denied",
        BACKUP_ROLE,
        "INSERT INTO user_data.tenants (tenant_id) VALUES (...)",
        "denied",
        "denied" if backup_cannot_write else "allowed",
        "SQLSTATE 42501: uad_backup_reader has zero write privileges",
    )

    # 6. Migrator: owns schemas and executes migration DDL.
    migrator_owns_all = all(
        re.search(rf"CREATE\s+SCHEMA\s+IF\s+NOT\s+EXISTS\s+{s}\s+AUTHORIZATION\s+{OWNER}", fwd, re.I)
        for s in SCHEMAS
    )
    record(
        "migrator-ddl-allowed",
        OWNER,
        "CREATE TABLE user_data.synthetic_probe (id uuid PRIMARY KEY)",
        "allowed",
        "allowed" if migrator_owns_all else "denied",
        "uad_migrator owns user_data, hardware_catalog, software_catalog",
    )
    return results


def capture_catalog_facts(
    sql: str, matrix: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Capture synthetic pg_catalog ownership, default grants, and cross-schema read facts.

    Never accepts or emits connection strings, DSNs, hostnames, or credentials.
    """
    mat = matrix if matrix is not None else load_matrix()
    fwd = strip_comments(sql)
    defaults = parse_default_privileges(sql)
    hw_cols = _extract_table_columns(fwd, "hardware_catalog.hardware_products")
    sw_cols = _extract_table_columns(fwd, "software_catalog.software_releases")
    matrix_summary = simulate_synthetic_role_matrix(sql, mat)
    statement_probes = evaluate_allowed_denied_statements(sql, mat)

    report = {
        "schema_version": "1.0.0",
        "pinned_postgres_release": mat["pinned_postgres_release"],
        "connection_data_redacted": True,
        "pg_catalog_facts": {
            "pg_namespace": [
                {"nspname": s, "owner": OWNER, "public_usage": False, "public_create": False}
                for s in mat["schemas"]
            ],
            "pg_roles": [
                {
                    "rolname": role,
                    "category": attrs["category"],
                    "rolcanlogin": attrs["login"],
                    "rolbypassrls": attrs["bypassrls"],
                    "rolsuper": attrs["superuser"],
                    "rolcreatedb": attrs["createdb"],
                    "rolcreaterole": attrs["createrole"],
                }
                for role, attrs in mat["roles"].items()
            ],
            "pg_default_acl": defaults,
            "hardware_catalog_columns": hw_cols,
            "software_catalog_columns": sw_cols,
            "hardware_catalog_has_serial_column": any(
                c in FORBIDDEN_CATALOG_COLUMNS or "serial" in c for c in hw_cols
            ),
            "rls_enforced_tables": [
                f"user_data.{t}"
                for t in USER_DATA_TABLES
                if re.search(rf"ALTER\s+TABLE\s+user_data\.{t}\s+FORCE\s+ROW\s+LEVEL\s+SECURITY", fwd, re.I)
            ],
        },
        "role_matrix_summary": {
            "total_cells": matrix_summary["total_cells"],
            "allowed_cells": matrix_summary["allowed_cells"],
            "denied_cells": matrix_summary["denied_cells"],
            "mismatches": matrix_summary["mismatches"],
        },
        "statement_probes": statement_probes,
    }
    assert_no_connection_data(report)
    return report


# ---------------------------------------------------------------------------
# Optional live PostgreSQL 16 verification (disposable DB only)
# ---------------------------------------------------------------------------
class SqlError(Exception):
    """Raised when psql exits non-zero."""


class Psql:
    """Thin psql runner over docker exec or host psql; never logs DSNs."""

    def __init__(self, container: str | None = None, dsn: str | None = None,
                 user: str = "postgres", database: str = "postgres") -> None:
        self.container = container
        self.dsn = dsn
        self.user = user
        self.database = database

    def on(self, database: str) -> Psql:
        return Psql(self.container, self.dsn, self.user, database)

    def _command(self, variables: dict[str, str]) -> list[str]:
        flags = ["-X", "-q", "-At", "-v", "ON_ERROR_STOP=1", "-v", "VERBOSITY=verbose"]
        for name, value in variables.items():
            flags += ["-v", f"{name}={value}"]
        if self.container:
            return ["docker", "exec", "-i", self.container, "psql", "-U", self.user, "-d", self.database, *flags]
        return ["psql", "-d", _dsn_for(self.dsn or "", self.database), *flags]

    def run(self, sql: str, single_transaction: bool = False, **variables: str) -> str:
        cmd = self._command(variables)
        if single_transaction:
            cmd.append("--single-transaction")
        result = subprocess.run(cmd, input=sql, capture_output=True, text=True, timeout=120)
        if result.returncode != 0:
            raise SqlError(result.stderr.strip() or f"psql exited {result.returncode}")
        return result.stdout.strip()

    def expect_error(self, sql: str, sqlstate: str, **variables: str) -> str:
        try:
            self.run(sql, **variables)
        except SqlError as error:
            if sqlstate not in str(error):
                raise AssertionError(f"expected SQLSTATE {sqlstate}, got: {error}") from None
            return str(error)
        raise AssertionError(f"expected SQLSTATE {sqlstate}, but the statement succeeded")


def _dsn_for(dsn: str, database: str | None) -> str:
    if database is None:
        return dsn
    if dsn.startswith(("postgres://", "postgresql://")):
        parts = urlsplit(dsn)
        return urlunsplit((parts.scheme, parts.netloc, "/" + database, parts.query, parts.fragment))
    return f"{dsn} dbname={database}"


def admin_from_env() -> Psql | None:
    """Return a Psql handle if UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN is set."""
    container = os.environ.get("UAD_TEST_PG_CONTAINER")
    dsn = os.environ.get("UAD_TEST_PG_DSN")
    if container:
        return Psql(container=container, user=os.environ.get("UAD_TEST_PG_USER", "postgres"))
    if dsn:
        return Psql(dsn=dsn, database=None)
    return None


def run_live(admin: Psql, log=print) -> dict[str, Any]:
    """Run bootstrap twice on a disposable DB and inspect pg_catalog + role matrix."""
    version = int(admin.run("SHOW server_version_num;"))
    if version < 160000 or version >= 170000:
        raise AssertionError(f"Pinned PostgreSQL 16 required, got server_version_num={version}")

    scratch = "uad_bootstrap_test_" + secrets.token_hex(4)
    admin.run(f'CREATE DATABASE "{scratch}";')
    db = admin.on(scratch)
    sql = BOOTSTRAP_SQL.read_text(encoding="utf-8")
    matrix = load_matrix()
    try:
        # Apply twice to verify clean idempotent rerun.
        db.run(sql, single_transaction=True)
        db.run(sql, single_transaction=True)
        log("PASS bootstrap.sql applied and rerun cleanly")

        owners = db.run(
            "SELECT string_agg(nspname || ':' || pg_get_userbyid(nspowner), ',' ORDER BY nspname) "
            "FROM pg_namespace WHERE nspname IN ('user_data', 'hardware_catalog', 'software_catalog');"
        )
        assert owners == (
            "hardware_catalog:uad_migrator,software_catalog:uad_migrator,user_data:uad_migrator"
        ), owners

        serial_cols = db.run(
            "SELECT count(*) FROM information_schema.columns "
            "WHERE table_schema = 'hardware_catalog' "
            "AND (column_name ILIKE '%serial%' OR column_name IN ('device_id', 'tenant_id', 'raw_payload'));"
        )
        assert serial_cols == "0", serial_cols

        # Allowed/denied probes with synthetic fixture identities.
        db.run(
            "INSERT INTO user_data.tenants (tenant_id) VALUES (:'a'), (:'b');",
            a=SYNTHETIC_TENANT_A,
            b=SYNTHETIC_TENANT_B,
        )
        db.run(
            "SET ROLE uad_ingest_writer;\n"
            "SELECT set_config('uad.tenant_id', :'a', false);\n"
            "INSERT INTO user_data.devices (device_id, tenant_id) VALUES (:'d', :'a');",
            a=SYNTHETIC_TENANT_A,
            d=SYNTHETIC_DEVICE_A,
        )
        db.expect_error("SET ROLE uad_ingest_writer;\nCREATE SCHEMA rogue_schema;", "42501")
        db.expect_error(
            "SET ROLE uad_ingest_writer;\nSELECT count(*) FROM user_data.devices;", "42501"
        )
        db.expect_error(
            "SET ROLE uad_ingest_writer;\n"
            "SELECT set_config('uad.tenant_id', :'b', false);\n"
            "INSERT INTO user_data.devices (device_id, tenant_id) VALUES (gen_random_uuid(), :'a');",
            "42501",
            a=SYNTHETIC_TENANT_A,
            b=SYNTHETIC_TENANT_B,
        )
        rows_a = db.run(
            "SET ROLE uad_tenant_reader;\n"
            "SELECT set_config('uad.tenant_id', :'a', false) \\g /dev/null\n"
            "SELECT count(*) FROM user_data.devices;",
            a=SYNTHETIC_TENANT_A,
        )
        rows_b = db.run(
            "SET ROLE uad_tenant_reader;\n"
            "SELECT set_config('uad.tenant_id', :'b', false) \\g /dev/null\n"
            "SELECT count(*) FROM user_data.devices;",
            b=SYNTHETIC_TENANT_B,
        )
        assert rows_a == "1" and rows_b == "0", (rows_a, rows_b)
        db.expect_error("SET ROLE uad_tenant_reader;\nSELECT count(*) FROM user_data.raw_envelopes;", "42501")
        db.expect_error("SET ROLE uad_backup_reader;\nINSERT INTO user_data.tenants (tenant_id) VALUES (gen_random_uuid());", "42501")
        backup_cnt = db.run("SET ROLE uad_backup_reader;\nSELECT count(*) FROM user_data.devices;")
        assert backup_cnt == "1", backup_cnt
        log("PASS live pg_catalog ownership, no-serial check, and role probes")
        return capture_catalog_facts(sql, matrix)
    finally:
        admin.run(f'DROP DATABASE IF EXISTS "{scratch}";')


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check-sql-only", action="store_true", help="run static and synthetic checks only")
    parser.add_argument("--json", action="store_true", help="emit redacted catalog-facts JSON")
    args = parser.parse_args(argv)

    sql = BOOTSTRAP_SQL.read_text(encoding="utf-8")
    matrix = load_matrix()
    problems = check_bootstrap_sql(sql, matrix)
    sim = simulate_synthetic_role_matrix(sql, matrix)
    problems.extend(sim["mismatches"])
    probes = evaluate_allowed_denied_statements(sql, matrix)
    for probe in probes:
        if probe["actual"] != probe["expected"]:
            problems.append(f"probe {probe['case_id']} failed: {probe}")

    if problems:
        for problem in problems:
            print(f"FAIL static: {problem}")
        return 1

    facts = capture_catalog_facts(sql, matrix)
    if args.json:
        out = json.dumps(facts, indent=2, sort_keys=True)
        assert_no_connection_data(out)
        print(out)
    else:
        print(
            f"PASS static bootstrap checks ({sim['total_cells']} matrix cells, "
            f"{len(probes)} synthetic statement probes)"
        )

    if args.check_sql_only:
        print("SKIP live checks (--check-sql-only)")
        return 0

    admin = admin_from_env()
    if admin is None:
        print("ERROR set UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN, or pass --check-sql-only", file=sys.stderr)
        return 2
    try:
        run_live(admin)
    except (AssertionError, SqlError, subprocess.SubprocessError, OSError) as error:
        assert_no_connection_data(str(error))
        print(f"FAIL live: {error}")
        return 1
    print("PASS live checks")
    return 0


if __name__ == "__main__":
    sys.exit(main())
