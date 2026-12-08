#!/usr/bin/env python3
"""Static and optional live verifier for consolidated PostgreSQL 16 migrations.

Standard library only (Python 3.12+).
Offline static checks run by default; pass --live with UAD_TEST_PG_DSN or
UAD_TEST_PG_CONTAINER set to verify against a disposable PostgreSQL 16 server.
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

EXPECTED_FILES: tuple[str, ...] = (
    "0000_bootstrap.sql",
    "0001_expand_core_storage.sql",
    "0002_expand_user_data_tables.sql",
    "0003_expand_hardware_catalog.sql",
    "0004_expand_software_catalog.sql",
    "0005_expand_raw_and_retention.sql",
    "0006_expand_runtime_and_outbox.sql",
    "0007_expand_history_records.sql",
    "0008_expand_partitioned_history.sql",
    "0009_expand_catalog_updates.sql",
    "0010_expand_access_and_covering_indexes.sql",
    "0011_expand_search_indexes.sql",
    "0012_expand_invariants.sql",
)

ALL_13_ROLES: tuple[str, ...] = (
    "uad_migrator",
    "uad_backup_reader",
    "uad_app_reader",
    "uad_ingest_writer",
    "uad_tenant_reader",
    "uad_raw_envelope_reader",
    "uad_hw_catalog_writer",
    "uad_sw_catalog_writer",
    "uad_catalog_reader",
    "uad_raw_writer",
    "uad_raw_reader",
    "uad_raw_redactor",
    "uad_retention_worker",
)

BYPASSRLS_ROLES: frozenset[str] = frozenset({"uad_migrator", "uad_backup_reader"})
SCHEMAS: tuple[str, ...] = ("user_data", "hardware_catalog", "software_catalog")
CATALOG_SCHEMAS: frozenset[str] = frozenset({"hardware_catalog", "software_catalog"})
CATALOG_ROLES: frozenset[str] = frozenset(
    {"uad_hw_catalog_writer", "uad_sw_catalog_writer", "uad_catalog_reader"}
)

RUNTIME_TABLES_0006: tuple[str, ...] = (
    "enrollments",
    "collector_credentials",
    "user_profiles",
    "raw_receipts",
    "outbox",
    "dead_letters",
    "tenant_service",
    "processed",
    "backfill_jobs",
    "backfill_periods",
    "backfill_payloads",
    "projection_rows",
    "replay_checkpoints",
)

FORBIDDEN_CATALOG_COLUMNS: frozenset[str] = frozenset(
    {
        "serial",
        "serial_number",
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

FORBIDDEN_CATALOG_KEYS: tuple[str, ...] = (
    "serial_number",
    "device_id",
    "tenant_id",
    "raw_payload",
)

LOCAL_HOME_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)


def strip_comments(sql: str) -> str:
    """Remove SQL line comments (-- ...)."""
    return re.sub(r"--[^\n]*", "", sql)


def _split_top_level_clauses(body: str) -> list[str]:
    """Split a CREATE TABLE body on top-level commas outside parentheses/quotes."""
    items: list[str] = []
    current: list[str] = []
    depth = 0
    in_quote = False
    i = 0
    while i < len(body):
        ch = body[i]
        if ch == "'" and (i + 1 >= len(body) or body[i + 1] != "'"):
            in_quote = not in_quote
            current.append(ch)
        elif ch == "'" and in_quote and i + 1 < len(body) and body[i + 1] == "'":
            current.append("''")
            i += 1
        elif not in_quote:
            if ch == "(":
                depth += 1
            elif ch == ")" and depth > 0:
                depth -= 1
            elif ch == "," and depth == 0:
                items.append("".join(current).strip())
                current = []
                i += 1
                continue
            current.append(ch)
        else:
            current.append(ch)
        i += 1
    tail = "".join(current).strip()
    if tail:
        items.append(tail)
    return items


def _extract_create_tables(sql: str) -> list[tuple[str, str, str]]:
    """Return list of (schema, table, body) for CREATE TABLE statements."""
    cleaned = strip_comments(sql)
    pattern = re.compile(
        r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(\w+)\.(\w+)\s*\((.*?)\n\)\s*(?:PARTITION\s+BY[^;]*)?;",
        re.IGNORECASE | re.DOTALL,
    )
    return [(m.group(1), m.group(2), m.group(3)) for m in pattern.finditer(cleaned)]


def _extract_rls_targets(cleaned_sql: str) -> tuple[set[str], set[str], set[str]]:
    """Return sets of user_data tables with ENABLE RLS, FORCE RLS, and tenant_isolation policy."""
    enabled: set[str] = set()
    forced: set[str] = set()
    policied: set[str] = set()

    for m in re.finditer(
        r"ALTER\s+TABLE\s+user_data\.(\w+)\s+(ENABLE|FORCE)\s+ROW\s+LEVEL\s+SECURITY",
        cleaned_sql,
        re.IGNORECASE,
    ):
        (enabled if m.group(2).upper() == "ENABLE" else forced).add(m.group(1))
    for m in re.finditer(
        r"CREATE\s+POLICY\s+tenant_isolation\s+ON\s+user_data\.(\w+)\b",
        cleaned_sql,
        re.IGNORECASE,
    ):
        policied.add(m.group(1))

    # Support FOREACH t IN ARRAY ARRAY[...] loops used in 0002.
    for block in re.finditer(
        r"FOREACH\s+\w+\s+IN\s+ARRAY\s+ARRAY\[(.*?)\]\s+LOOP(.*?)END\s+LOOP",
        cleaned_sql,
        re.IGNORECASE | re.DOTALL,
    ):
        tables = re.findall(r"'([a-z0-9_]+)'", block.group(1))
        loop_body = block.group(2)
        if re.search(r"ENABLE\s+ROW\s+LEVEL\s+SECURITY", loop_body, re.IGNORECASE):
            enabled.update(tables)
        if re.search(r"FORCE\s+ROW\s+LEVEL\s+SECURITY", loop_body, re.IGNORECASE):
            forced.update(tables)
        if re.search(r"CREATE\s+POLICY\s+tenant_isolation\s+ON\s+user_data\.%I", loop_body, re.IGNORECASE):
            policied.update(tables)

    return enabled, forced, policied


def _check_ordering(consolidated_dir: Path, problems: list[str]) -> dict[str, str]:
    sql_files = sorted(p.name for p in consolidated_dir.glob("*.sql") if p.is_file())
    if tuple(sql_files) != EXPECTED_FILES:
        missing = sorted(set(EXPECTED_FILES) - set(sql_files))
        extra = sorted(set(sql_files) - set(EXPECTED_FILES))
        problems.append(f"ordering mismatch: missing={missing}, extra={extra}")
        return {}
    texts: dict[str, str] = {}
    prev_id = -1
    for name in sql_files:
        prefix = int(name.split("_", 1)[0])
        if prefix != prev_id + 1:
            problems.append(f"non-contiguous migration prefix on {name}")
        prev_id = prefix
        texts[name] = (consolidated_dir / name).read_text(encoding="utf-8")
    return texts


def _check_bootstrap(sql: str, problems: list[str]) -> None:
    cleaned = strip_comments(sql)
    if "160000" not in cleaned or "170000" not in cleaned:
        problems.append("0000_bootstrap.sql lacks PostgreSQL 16 version guard (160000..169999)")
    for role in ALL_13_ROLES:
        if f"'{role}'" not in cleaned and f"ROLE {role}" not in cleaned:
            problems.append(f"0000_bootstrap.sql missing role {role}")
    for m in re.finditer(r"(?:CREATE|ALTER)\s+ROLE\s+(\w+)\s+([^;]+);", cleaned, re.IGNORECASE):
        role, opts = m.group(1), m.group(2).upper()
        if "BYPASSRLS" in opts and "NOBYPASSRLS" not in opts and role not in BYPASSRLS_ROLES:
            problems.append(f"0000_bootstrap.sql grants BYPASSRLS to unauthorized role {role}")
        if re.search(r"\bSUPERUSER\b", opts):
            problems.append(f"0000_bootstrap.sql grants SUPERUSER to {role}")
    if "REVOKE CREATE ON DATABASE" not in cleaned.upper():
        problems.append("0000_bootstrap.sql lacks database CREATE lockdown")
    if not re.search(r"REVOKE\s+CREATE\s+ON\s+SCHEMA\s+public\s+FROM\s+PUBLIC", cleaned, re.IGNORECASE):
        problems.append("0000_bootstrap.sql lacks public schema CREATE lockdown")
    for schema in SCHEMAS:
        if not re.search(
            rf"CREATE\s+SCHEMA\s+(?:IF\s+NOT\s+EXISTS\s+)?{schema}\s+AUTHORIZATION\s+uad_migrator",
            cleaned,
            re.IGNORECASE,
        ):
            problems.append(f"0000_bootstrap.sql must create schema {schema} AUTHORIZATION uad_migrator")
    for ext in ("pg_trgm", "btree_gin", "btree_gist"):
        if not re.search(rf"CREATE\s+EXTENSION\s+IF\s+NOT\s+EXISTS\s+{ext}\b", cleaned, re.IGNORECASE):
            problems.append(f"0000_bootstrap.sql missing extension {ext}")
    if "public.uad_migration_ledger" not in cleaned:
        problems.append("0000_bootstrap.sql missing public.uad_migration_ledger")
    if "ALTER DEFAULT PRIVILEGES FOR ROLE uad_migrator" not in cleaned:
        problems.append("0000_bootstrap.sql missing ALTER DEFAULT PRIVILEGES FOR ROLE uad_migrator")


def _check_per_file_hygiene(name: str, sql: str, problems: list[str]) -> None:
    if LOCAL_HOME_RE.search(sql):
        problems.append(f"{name} contains a local home directory path")
    if re.search(r"\bdb/", sql):
        problems.append(f"{name} references a db/ path; use database/")
    cleaned = strip_comments(sql)
    if name == "0000_bootstrap.sql":
        return
    if not re.search(r"SET\s+LOCAL\s+ROLE\s+uad_migrator\s*;", cleaned, re.IGNORECASE):
        problems.append(f"{name} missing SET LOCAL ROLE uad_migrator;")
    if not re.search(r"RESET\s+ROLE\s*;", cleaned, re.IGNORECASE):
        problems.append(f"{name} missing RESET ROLE;")
    for forbidden in (
        (r"\bCREATE\s+ROLE\b", "CREATE ROLE"),
        (r"\bCREATE\s+SCHEMA\b", "CREATE SCHEMA"),
        (r"\bCREATE\s+EXTENSION\b", "CREATE EXTENSION"),
        (r"GRANT\s+[^;]*\bALL\b", "GRANT ALL"),
        (r"\bSUPERUSER\b", "SUPERUSER"),
        (r"\bBYPASSRLS\b", "BYPASSRLS"),
        (r"CREATE\s+TYPE\s+[^;]*\bAS\s+ENUM\b", "ENUM type"),
    ):
        if re.search(forbidden[0], cleaned, re.IGNORECASE):
            problems.append(f"{name} contains forbidden {forbidden[1]}")


def _check_foreign_keys(name: str, schema: str, table: str, body: str, problems: list[str]) -> None:
    for clause in _split_top_level_clauses(body):
        fk_match = re.search(
            r"FOREIGN\s+KEY\s*\(([^)]+)\)\s*REFERENCES\s+(\w+)\.(\w+)\s*\(([^)]+)\)",
            clause,
            re.IGNORECASE,
        )
        if fk_match:
            src_cols = [c.strip().lower() for c in fk_match.group(1).split(",")]
            dst_schema, dst_table = fk_match.group(2), fk_match.group(3)
            dst_cols = [c.strip().lower() for c in fk_match.group(4).split(",")]
            if dst_schema != schema:
                problems.append(
                    f"{name}: cross-schema FK {schema}.{table} -> {dst_schema}.{dst_table}"
                )
            elif schema == "user_data" and ("tenant_id" not in src_cols or "tenant_id" not in dst_cols):
                problems.append(
                    f"{name}: user_data.{table} FK to {dst_table} missing tenant_id on both sides"
                )
            continue

        col_ref = re.search(
            r"^(\w+)\s+[^,]*?\bREFERENCES\s+(\w+)\.(\w+)\s*\(([^)]+)\)",
            clause,
            re.IGNORECASE,
        )
        if col_ref:
            src_col = col_ref.group(1).strip().lower()
            dst_schema, dst_table = col_ref.group(2), col_ref.group(3)
            dst_cols = [c.strip().lower() for c in col_ref.group(4).split(",")]
            if dst_schema != schema:
                problems.append(
                    f"{name}: cross-schema column FK {schema}.{table}.{src_col} -> {dst_schema}.{dst_table}"
                )
            elif schema == "user_data" and (src_col != "tenant_id" or dst_cols != ["tenant_id"]):
                problems.append(
                    f"{name}: user_data.{table}.{src_col} column FK must be tenant_id -> tenants(tenant_id)"
                )


def _check_catalog_table(name: str, schema: str, table: str, body: str, problems: list[str]) -> None:
    for clause in _split_top_level_clauses(body):
        if re.match(r"^(?:CONSTRAINT|PRIMARY\s+KEY|UNIQUE|FOREIGN\s+KEY|CHECK|EXCLUDE)\b", clause, re.I):
            continue
        col_name = clause.split()[0].strip('"').lower()
        if "serial" in col_name or col_name in FORBIDDEN_CATALOG_COLUMNS:
            problems.append(f"{name}: forbidden unit column {schema}.{table}.{col_name}")

    if table in ("hardware_products", "software_releases", "software_packages", "staged_updates"):
        for key in FORBIDDEN_CATALOG_KEYS:
            if key not in body:
                problems.append(f"{name}: {schema}.{table} JSON guard does not block {key}")


def _check_grants(name: str, cleaned: str, problems: list[str]) -> None:
    for grant in re.findall(r"GRANT\s+[^;]*;", cleaned, re.IGNORECASE | re.DOTALL):
        roles = set(re.findall(r"\buad_\w+", grant.split(" TO ")[-1]))
        if "user_data" in grant and roles & CATALOG_ROLES:
            problems.append(f"{name}: catalog role granted user_data access")
        if "raw_envelopes" in grant and "uad_tenant_reader" in roles:
            problems.append(f"{name}: uad_tenant_reader granted raw_envelopes")


def _check_domain_rules(texts: dict[str, str], problems: list[str]) -> None:
    enabled_rls: set[str] = set()
    forced_rls: set[str] = set()
    policied_rls: set[str] = set()
    user_tables: list[tuple[str, str]] = []
    table_bodies: dict[str, str] = {}

    for name in EXPECTED_FILES[1:]:
        cleaned = strip_comments(texts[name])
        _check_grants(name, cleaned, problems)
        en, fo, po = _extract_rls_targets(cleaned)
        enabled_rls.update(en)
        forced_rls.update(fo)
        policied_rls.update(po)

        for schema, table, body in _extract_create_tables(cleaned):
            fq = f"{schema}.{table}"
            table_bodies[fq] = body
            _check_foreign_keys(name, schema, table, body, problems)
            if schema == "user_data":
                user_tables.append((name, table))
                if not re.search(
                    r"\btenant_id\s+uuid\s+(?:NOT\s+NULL|PRIMARY\s+KEY)\b",
                    body,
                    re.IGNORECASE,
                ):
                    problems.append(f"{name}: user_data.{table} lacks tenant_id uuid NOT NULL")
            elif schema in CATALOG_SCHEMAS:
                _check_catalog_table(name, schema, table, body, problems)

    for src_file, table in user_tables:
        if table not in enabled_rls:
            problems.append(f"{src_file}: user_data.{table} lacks ENABLE ROW LEVEL SECURITY")
        if table not in forced_rls:
            problems.append(f"{src_file}: user_data.{table} lacks FORCE ROW LEVEL SECURITY")
        if table not in policied_rls:
            problems.append(f"{src_file}: user_data.{table} lacks tenant_isolation policy")

    # Specific consolidated Phase B requirements.
    obs_body = table_bodies.get("user_data.observations", "")
    if "observations_confidence_needs_catalog" not in obs_body:
        problems.append("0001: user_data.observations missing observations_confidence_needs_catalog")

    raw_obs = table_bodies.get("user_data.raw_observations", "")
    if not re.search(
        r"FOREIGN\s+KEY\s*\(\s*device_id\s*,\s*tenant_id\s*\)\s*REFERENCES\s+user_data\.devices\s*\(\s*device_id\s*,\s*tenant_id\s*\)",
        raw_obs,
        re.IGNORECASE,
    ):
        problems.append("0005: user_data.raw_observations missing device_id/tenant_id FK to user_data.devices")

    sql_0006 = strip_comments(texts["0006_expand_runtime_and_outbox.sql"])
    for tbl in RUNTIME_TABLES_0006:
        if f"user_data.{tbl}" not in table_bodies:
            problems.append(f"0006: missing runtime table user_data.{tbl}")
    for col in ("catalog_subject_id", "catalog_kind"):
        if not re.search(rf"ADD\s+COLUMN\s+{col}\b", sql_0006, re.IGNORECASE):
            problems.append(f"0006: missing ALTER TABLE user_data.observations ADD COLUMN {col}")

    outbox_body = table_bodies.get("user_data.outbox", "")
    for label, rx in (
        ("kind = 'observation'", r"kind\s+text\s+NOT\s+NULL\s+CHECK\s*\(\s*kind\s*=\s*'observation'\s*\)"),
        ("state IN ('ready', 'leased', 'done')", r"state\s+text\s+NOT\s+NULL\s+CHECK\s*\(\s*state\s+IN\s*\(\s*'ready'\s*,\s*'leased'\s*,\s*'done'\s*\)\s*\)"),
        ("attempts >= 0", r"attempts\s+integer\s+NOT\s+NULL\s+DEFAULT\s+0\s+CHECK\s*\(\s*attempts\s*>=\s*0\s*\)"),
        ("outbox_lease_consistency", r"CONSTRAINT\s+outbox_lease_consistency\s+CHECK"),
        ("FK to raw_receipts", r"FOREIGN\s+KEY\s*\(\s*tenant_id\s*,\s*envelope_id\s*\)\s*REFERENCES\s+user_data\.raw_receipts"),
        ("FK to devices", r"FOREIGN\s+KEY\s*\(\s*device_id\s*,\s*tenant_id\s*\)\s*REFERENCES\s+user_data\.devices"),
    ):
        if not re.search(rx, outbox_body, re.IGNORECASE):
            problems.append(f"0006: user_data.outbox missing {label}")

    sql_0010 = strip_comments(texts["0010_expand_access_and_covering_indexes.sql"])
    if "DROP INDEX" in sql_0010.upper():
        problems.append("0010: must create final #1023 covering indexes directly without DROP INDEX")
    if "INCLUDE (history_id, value)" not in sql_0010:
        problems.append("0010: missing #1023 INCLUDE (history_id, value) covering index")
    if "software_installations_tenant_device_observed_id_idx" not in sql_0010:
        problems.append("0010: missing #1023 tie-broken software_installations index")

    sql_0012 = strip_comments(texts["0012_expand_invariants.sql"])
    for token in (
        "uad_inv_foreign_key_violations",
        "uad_inv_enum_type_violations",
        "uad_inv_check_ingested_at",
        "device_associations_one_primary_user",
        "CREATE EVENT TRIGGER uad_inv_ddl",
    ):
        if token not in sql_0012:
            problems.append(f"0012: missing {token}")


def _check_enumerations(consolidated_dir: Path, texts: dict[str, str], problems: list[str]) -> None:
    reg_path = consolidated_dir / "enumerations.json"
    if not reg_path.is_file():
        return
    registry = json.loads(reg_path.read_text(encoding="utf-8")).get("enumerations", {})
    found: dict[str, list[str]] = {}
    for name in EXPECTED_FILES[1:]:
        cleaned = strip_comments(texts[name])
        for schema, table, body in _extract_create_tables(cleaned):
            for col, values in re.findall(r"CHECK\s*\(\s*(\w+)\s+IN\s*\(([^)]*)\)\s*\)", body, re.I):
                found[f"{schema}.{table}.{col}"] = re.findall(r"'([^']*)'", values)
        for m in re.finditer(
            r"ALTER\s+TABLE\s+(\w+)\.(\w+)\s+(.*?);",
            cleaned,
            re.IGNORECASE | re.DOTALL,
        ):
            schema, table, alter_body = m.group(1), m.group(2), m.group(3)
            for col, values in re.findall(r"CHECK\s*\([^)]*?\b(\w+)\s+IN\s*\(([^)]*)\)\s*\)", alter_body, re.I):
                found[f"{schema}.{table}.{col}"] = re.findall(r"'([^']*)'", values)

    if set(registry) != set(found):
        only_reg = sorted(set(registry) - set(found))
        only_ddl = sorted(set(found) - set(registry))
        problems.append(f"enumerations.json mismatch: only_registry={only_reg}, only_ddl={only_ddl}")
        return
    for key, entry in registry.items():
        kind = entry.get("kind")
        if kind == "observational":
            if entry.get("unknown") not in found.get(key, []):
                problems.append(f"enumerations.json: observational {key} lacks unknown token {entry.get('unknown')!r}")
        elif kind == "closed":
            if not entry.get("reason"):
                problems.append(f"enumerations.json: closed {key} lacks reason")
        else:
            problems.append(f"enumerations.json: {key} has invalid kind {kind!r}")


def validate_directory(consolidated_dir: Path = HERE) -> list[str]:
    """Run all static checks on consolidated_dir. Returns a list of problem strings."""
    problems: list[str] = []
    texts = _check_ordering(consolidated_dir, problems)
    if not texts:
        return problems
    _check_bootstrap(texts["0000_bootstrap.sql"], problems)
    for name, sql in texts.items():
        _check_per_file_hygiene(name, sql, problems)
    _check_domain_rules(texts, problems)
    _check_enumerations(consolidated_dir, texts, problems)
    return problems


# ---------------------------------------------------------------------------
# Optional live PostgreSQL 16 verification
# ---------------------------------------------------------------------------
class SqlError(RuntimeError):
    """Raised when psql exits non-zero."""


def _dsn_for(dsn: str, database: str) -> str:
    if dsn.startswith(("postgres://", "postgresql://")):
        parts = urlsplit(dsn)
        return urlunsplit((parts.scheme, parts.netloc, "/" + database, parts.query, parts.fragment))
    return f"{dsn} dbname={database}"


class PsqlRunner:
    """Thin psql wrapper supporting UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN."""

    def __init__(self, container: str | None = None, dsn: str | None = None, user: str = "postgres", database: str = "postgres") -> None:
        self.container = container
        self.dsn = dsn
        self.user = user
        self.database = database

    def on(self, database: str) -> PsqlRunner:
        return PsqlRunner(self.container, self.dsn, self.user, database)

    def run(self, sql: str, *, single_transaction: bool = False) -> str:
        flags = ["-X", "-q", "-At", "-v", "ON_ERROR_STOP=1", "-v", "VERBOSITY=verbose"]
        if single_transaction:
            flags.append("--single-transaction")
        if self.container:
            cmd = ["docker", "exec", "-i", self.container, "psql", "-U", self.user, "-d", self.database, *flags]
        else:
            assert self.dsn is not None
            cmd = ["psql", "-d", _dsn_for(self.dsn, self.database), *flags]
        proc = subprocess.run(cmd, input=sql, capture_output=True, text=True, timeout=120)
        if proc.returncode != 0:
            raise SqlError(proc.stderr.strip() or f"psql exited {proc.returncode}")
        return proc.stdout.strip()


def run_live(consolidated_dir: Path = HERE, *, container: str | None = None, dsn: str | None = None) -> dict[str, Any]:
    """Apply 0000..0012 in a scratch database and verify live PostgreSQL 16 invariants."""
    if not container and not dsn:
        raise ValueError("UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN is required for --live")
    root_db = PsqlRunner(container=container, dsn=dsn, user=os.environ.get("UAD_TEST_PG_USER", "postgres"))
    scratch = f"uad_consolidated_{secrets.token_hex(6)}"
    root_db.run(f"CREATE DATABASE {scratch};")
    try:
        db = root_db.on(scratch)
        for name in EXPECTED_FILES:
            db.run((consolidated_dir / name).read_text(encoding="utf-8"), single_transaction=True)

        fk_bad = db.run("SELECT count(*) FROM public.uad_inv_foreign_key_violations();")
        enum_bad = db.run("SELECT count(*) FROM public.uad_inv_enum_type_violations();")
        if fk_bad != "0" or enum_bad != "0":
            raise AssertionError(f"live invariant violations: fk={fk_bad}, enum={enum_bad}")

        unforced = db.run(
            "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = 'user_data' AND c.relkind IN ('r', 'p') "
            "AND NOT (c.relrowsecurity AND c.relforcerowsecurity);"
        )
        if unforced != "0":
            raise AssertionError(f"{unforced} user_data tables lack forced RLS")

        table_count = int(
            db.run(
                "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
                "WHERE n.nspname IN ('user_data', 'hardware_catalog', 'software_catalog') "
                "AND c.relkind IN ('r', 'p') AND NOT c.relispartition;"
            )
        )
        return {"scratch_db": scratch, "applied_files": len(EXPECTED_FILES), "tables": table_count}
    finally:
        root_db.run(f"DROP DATABASE IF EXISTS {scratch} WITH (FORCE);")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dir", type=Path, default=HERE, help="Consolidated migrations directory")
    parser.add_argument("--live", action="store_true", help="Apply 0000..0012 on disposable PG 16")
    args = parser.parse_args(argv)

    problems = validate_directory(args.dir)
    if problems:
        for item in problems:
            print(f"FAIL: {item}", file=sys.stderr)
        return 1

    if args.live:
        container = os.environ.get("UAD_TEST_PG_CONTAINER")
        dsn = os.environ.get("UAD_TEST_PG_DSN")
        if not container and not dsn:
            print("ERROR: --live requires UAD_TEST_PG_DSN or UAD_TEST_PG_CONTAINER", file=sys.stderr)
            return 2
        summary = run_live(args.dir, container=container, dsn=dsn)
        print(json.dumps({"status": "ok", "mode": "live", **summary}, sort_keys=True))
        return 0

    print(json.dumps({"status": "ok", "mode": "static", "files": len(EXPECTED_FILES)}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
