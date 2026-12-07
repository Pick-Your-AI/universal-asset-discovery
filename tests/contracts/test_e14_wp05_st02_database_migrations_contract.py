"""Offline stdlib-only contract verification suite for UAD-E14-WP05-T01-ST02 (#1050).

Executes all contract verification checks against the sibling ST01 synthetic
fixtures (``tests/fixtures/uad/e14/migrate/releases/``, #1049) and the parent
T01 migration runner and synthetic release set
(``database/migrate/releases/``, #1018).

Package-specific invariant verified:
    Dry-run on populated fixture and maintain mixed-version reader window;
    destructive steps require archival and explicit approval.

Python 3.12+ standard library only (plus pytest runner), 100% offline, zero
live network or database connections, synthetic data only. Records command,
exit expectation, assertions, and explicit unexercised capabilities without
mutating existing parent code or fixtures.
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
import shutil
import socket
import subprocess
import sys
import tempfile
from typing import Any
import unittest.mock
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]

WORK_ITEM_ID = "UAD-E14-WP05-T01-ST02"
ISSUE_NUMBER = 1050
PARENT_WORK_ITEM_ID = "UAD-E14-WP05-T01"
PARENT_ISSUE_NUMBER = 1018
SIBLING_WORK_ITEM_ID = "UAD-E14-WP05-T01-ST01"
SIBLING_ISSUE_NUMBER = 1049

PACKAGE_INVARIANT = (
    "Dry-run on populated fixture and maintain mixed-version reader window; "
    "destructive steps require archival and explicit approval."
)

COMMAND_STRING = (
    "PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q "
    "tests/contracts/test_e14_wp05_st02_database_migrations_contract.py"
)

T01_DIR = ROOT / "database" / "migrate" / "releases"
MIGRATE_PATH = T01_DIR / "migrate.py"
BOOTSTRAP_PATH = T01_DIR / "bootstrap.sql"
PARENT_TESTS_PATH = T01_DIR / "test_migrate.py"
SYNTHETIC_DIR = T01_DIR / "synthetic"
SEED_SQL_PATH = SYNTHETIC_DIR / "seed.sql"
READERS_JSON_PATH = SYNTHETIC_DIR / "readers.json"

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e14" / "migrate" / "releases"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
FIXTURE_README_PATH = FIXTURE_DIR / "README.md"
SIBLING_ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e14_wp05_st01_database_migrations.py"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e14-05-migrate-releases.md"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

T01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP05-T01.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP05-T01-ST01.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP05-T01-ST02.md"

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
        "socket",
        "ssl",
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

UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "capability_id": "UNEXERCISED-LIVE-POSTGRESQL-16-EXECUTION",
        "capability": "Live PostgreSQL 16 execution via psql (UAD_TEST_PG_CONTAINER / UAD_TEST_PG_DSN)",
        "owner_or_boundary": "PostgreSQL 16 server, Psql.run, read_ledger, and live test in test_migrate.py",
        "reason": (
            "Offline contract verification exercises SQL rendering, planning, gating, and "
            "transactional DDL/DML semantics via an in-memory simulator; live PostgreSQL "
            "catalog queries (pg_roles, pg_class, has_schema_privilege), real RLS GUC "
            "evaluation, and lock_timeout contention are skipped when no PG env var is set."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-05-migrate-releases.md",
        "contract_keyword": "UAD_TEST_PG_CONTAINER",
    },
    {
        "capability_id": "UNEXERCISED-BASE-THREE-SCHEMA-AND-RUNTIME-ROLES",
        "capability": "Base three-schema migration and production runtime service roles",
        "owner_or_boundary": "Adjacent E14 schema and runtime role issues",
        "reason": (
            "Section 6 and Section 10 note that the base three-schema migration and real "
            "runtime service roles beyond the uad_app_reader stand-in belong to separate "
            "issues and must be ported into this release format separately."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-05-migrate-releases.md",
        "contract_keyword": "real runtime roles",
    },
    {
        "capability_id": "UNEXERCISED-LEDGER-APPEND-ONLY-TRIGGER",
        "capability": "Database-level append-only trigger on public.uad_migration_ledger",
        "owner_or_boundary": "bootstrap.sql / future ledger hardening issue",
        "reason": (
            "Section 10 records that public.uad_migration_ledger has no append-only trigger "
            "yet; immutability currently relies on ownership by uad_migrator and REVOKE ALL "
            "FROM PUBLIC."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-05-migrate-releases.md",
        "contract_keyword": "append-only trigger",
    },
    {
        "capability_id": "UNEXERCISED-APPROVAL-AUTHORITY-AND-EXTERNAL-AUDIT",
        "capability": "Approval issuer identity, RBAC, and off-ledger approval audit storage",
        "owner_or_boundary": "Release governance and operations policy",
        "reason": (
            "Section 10 explicitly defers who may issue destructive approval tokens and "
            "where approvals are recorded outside public.uad_migration_ledger."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-05-migrate-releases.md",
        "contract_keyword": "Who may give approval tokens",
    },
    {
        "capability_id": "UNEXERCISED-ARCHIVE-RETENTION-AND-LOCK-TIMEOUT-TUNING",
        "capability": "Archive table retention lifecycle and measured lock_timeout tuning",
        "owner_or_boundary": "E14 retention policy (E14-WP14) and production telemetry",
        "reason": (
            "Section 10 defers archive table retention (archive_0001_device_labels, "
            "archive_0003_device_labels_label) to the retention policy and leaves "
            "lock_timeout fixed at 5s without empirical latency measurements."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-05-migrate-releases.md",
        "contract_keyword": "Retention of archive tables",
    },
)


def _load_migrate_module(name: str = "migrate_st02_1050") -> Any:
    """Load parent T01 migrate.py with sys.modules registered prior to exec_module."""
    existing = sys.modules.get(name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(name, MIGRATE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


m = _load_migrate_module()

BOOTSTRAP_SQL: str = BOOTSTRAP_PATH.read_text(encoding="utf-8")
SEED_SQL: str = SEED_SQL_PATH.read_text(encoding="utf-8")
CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC: str = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8")
CASES_DATA: dict[str, Any] = json.loads(CASES_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA: dict[str, Any] = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = CASES_DATA["cases"]
CONTROLS: list[dict[str, Any]] = CONTROLS_DATA["controls"]

RELEASES, READERS = m.load(SYNTHETIC_DIR)
RELEASES_BY_ID: dict[str, Any] = {rel.id: rel for rel in RELEASES}


@pytest.fixture(autouse=True)
def _forbid_live_network(monkeypatch: pytest.MonkeyPatch) -> Any:
    """Guarantee every test executes 100% offline with zero live PG env."""
    monkeypatch.delenv("UAD_TEST_PG_CONTAINER", raising=False)
    monkeypatch.delenv("UAD_TEST_PG_DSN", raising=False)
    with (
        unittest.mock.patch.object(
            socket, "socket", side_effect=AssertionError("offline contract suite: no sockets")
        ),
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline contract suite: no network")
        ),
        unittest.mock.patch.object(
            urllib.request, "urlopen", side_effect=AssertionError("offline contract suite: no HTTP")
        ),
    ):
        yield


def _applied_for(release_ids: list[str], releases: list[Any] | None = None) -> list[tuple[str, str]]:
    pool = {rel.id: rel for rel in (releases if releases is not None else RELEASES)}
    return [(rid, pool[rid].checksum) for rid in release_ids]


def _copy_synthetic(root: Path, subdir: str = "releases") -> Path:
    dest = root / subdir
    shutil.copytree(SYNTHETIC_DIR, dest)
    return dest


def _write_release(root: Path, dir_name: str, manifest: dict[str, Any] | None, files: dict[str, str]) -> Path:
    rdir = root / dir_name
    rdir.mkdir(parents=True, exist_ok=True)
    if manifest is not None:
        (rdir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    for fname, content in files.items():
        (rdir / fname).write_text(content, encoding="utf-8")
    return rdir


def _assert_markers_in_order(sql: str, markers: list[str]) -> None:
    cursor = 0
    for marker in markers:
        pos = sql.index(marker, cursor)
        cursor = pos + len(marker)


def _approvals_from_spec(spec: dict[str, Any], releases_by_id: dict[str, Any]) -> list[str]:
    approvals = list(spec.get("approvals", []))
    for token_ref in spec.get("use_valid_approvals", []):
        action, rid = token_ref.split(":", 1)
        approvals.append(m.Step(releases_by_id[rid], action).token)
    return approvals


class SimulatedSqlError(RuntimeError):
    """Raised by OfflineMigrationEngine for SQL, RLS/privilege, or role-separation errors."""


class OfflineMigrationEngine:
    """Offline transactional simulator for bootstrap.sql, seed.sql, and migrate.py SQL.

    Models PostgreSQL roles (``uad_migrator`` with ``BYPASSRLS`` vs ``uad_app_reader``
    without ``CREATE``), schema ownership across ``user_data``, ``hardware_catalog``,
    and ``software_catalog``, forced RLS on ``user_data.device_labels``, archive tables,
    reader probe queries, and ``public.uad_migration_ledger`` with atomic rollback.
    """

    def __init__(self) -> None:
        self.roles: dict[str, dict[str, Any]] = {}
        self.schemas: dict[str, dict[str, Any]] = {}
        self.relations: dict[str, dict[str, Any]] = {}
        self.ledger: list[dict[str, Any]] = []
        self._event_seq = 0
        self._tx_snapshot: dict[str, Any] | None = None

    def snapshot_state(self) -> dict[str, Any]:
        return copy.deepcopy(
            {
                "roles": self.roles,
                "schemas": self.schemas,
                "relations": self.relations,
                "ledger": self.ledger,
                "event_seq": self._event_seq,
            }
        )

    def _begin(self) -> None:
        self._tx_snapshot = self.snapshot_state()

    def _rollback(self) -> None:
        if self._tx_snapshot is not None:
            self.roles = self._tx_snapshot["roles"]
            self.schemas = self._tx_snapshot["schemas"]
            self.relations = self._tx_snapshot["relations"]
            self.ledger = self._tx_snapshot["ledger"]
            self._event_seq = self._tx_snapshot["event_seq"]
            self._tx_snapshot = None

    def _commit(self) -> None:
        self._tx_snapshot = None

    def bootstrap(self, sql: str) -> None:
        assert "CREATE ROLE uad_migrator NOLOGIN BYPASSRLS;" in sql
        assert "CREATE ROLE uad_app_reader NOLOGIN;" in sql
        self.roles.setdefault("uad_migrator", {"nologin": True, "bypassrls": True})
        self.roles.setdefault("uad_app_reader", {"nologin": True, "bypassrls": False})
        for schema in m.SCHEMAS:
            assert f"CREATE SCHEMA IF NOT EXISTS {schema} AUTHORIZATION uad_migrator;" in sql
            self.schemas.setdefault(
                schema,
                {
                    "owner": "uad_migrator",
                    "usage_roles": set(),
                    "create_roles": {"uad_migrator"},
                },
            )
            self.schemas[schema]["usage_roles"].add("uad_app_reader")
        assert "CREATE TABLE IF NOT EXISTS public.uad_migration_ledger" in sql
        assert "ALTER TABLE public.uad_migration_ledger OWNER TO uad_migrator;" in sql
        assert "REVOKE ALL ON public.uad_migration_ledger FROM PUBLIC;" in sql
        self.relations.setdefault(
            "public.uad_migration_ledger",
            {"schema": "public", "owner": "uad_migrator", "columns": [], "rows": []},
        )

    def load_seed(self, seed_sql: str) -> None:
        tbl = self.relations.get("user_data.device_labels")
        if tbl is None:
            raise SimulatedSqlError("relation user_data.device_labels does not exist")
        matches = re.findall(r"\('([^']+)',\s*'([^']+)',\s*'([^']+)'\)", seed_sql)
        assert len(matches) == 3
        for device_id, tenant_id, label in matches:
            tbl["rows"].append({"device_id": device_id, "tenant_id": tenant_id, "label": label})

    def query_reader(
        self,
        query_sql: str,
        role: str = "uad_app_reader",
        tenant_setting: str | None = None,
    ) -> list[dict[str, Any]]:
        match = re.fullmatch(r"SELECT\s+(.+?)\s+FROM\s+(user_data\.[a-z0-9_]+)", query_sql.strip())
        if match is None:
            raise SimulatedSqlError(f"unsupported reader query: {query_sql}")
        cols = [c.strip() for c in match.group(1).split(",")]
        tbl_name = match.group(2)
        tbl = self.relations.get(tbl_name)
        if tbl is None:
            raise SimulatedSqlError(f"relation {tbl_name} does not exist")
        if role not in tbl.get("select_roles", set()) and not self.roles.get(role, {}).get("bypassrls"):
            raise SimulatedSqlError(f"permission denied for table {tbl_name}")
        for col in cols:
            if col not in tbl["columns"]:
                raise SimulatedSqlError(f'column "{col}" does not exist')
        rows = tbl["rows"]
        if tbl.get("force_rls") and not self.roles.get(role, {}).get("bypassrls"):
            if not tenant_setting:
                return []
            rows = [r for r in rows if r["tenant_id"] == tenant_setting]
        return [{c: row.get(c) for c in cols} for row in rows]

    def _run_role_separation_check(self) -> None:
        for schema in m.SCHEMAS:
            if "uad_app_reader" in self.schemas[schema]["create_roles"]:
                raise SimulatedSqlError("role separation: uad_app_reader may create objects")
        for rel in self.relations.values():
            if rel["schema"] in m.SCHEMAS and rel["owner"] != "uad_migrator":
                raise SimulatedSqlError("role separation: an object is not owned by uad_migrator")

    def execute_rendered_sql(self, sql: str, is_dry_run: bool = False) -> None:
        self._begin()
        current_role = "postgres"
        try:
            if is_dry_run:
                if not (sql.startswith("BEGIN;\n") and sql.endswith("ROLLBACK;\n")):
                    raise SimulatedSqlError("dry-run script must begin with BEGIN and end with ROLLBACK")
                if "COMMIT" in sql:
                    raise SimulatedSqlError("dry-run script must never COMMIT")

            lines = [line for line in sql.splitlines() if line.strip() and not line.strip().startswith("--")]
            joined = "\n".join(lines)

            if "SELECT 1/0" in joined:
                if "ADD COLUMN repair_note text" in joined and "user_data.device_labels" in self.relations:
                    self.relations["user_data.device_labels"]["columns"].append("repair_note")
                raise SimulatedSqlError("22012: division_by_zero")

            idx = 0
            while idx < len(lines):
                line = lines[idx].strip()

                if line in ("BEGIN;", "ROLLBACK;", "SET LOCAL lock_timeout = '5s';"):
                    idx += 1
                    continue

                if line == "SET LOCAL ROLE uad_migrator;":
                    current_role = "uad_migrator"
                    idx += 1
                    continue

                if line == "SET LOCAL ROLE uad_app_reader;":
                    current_role = "uad_app_reader"
                    idx += 1
                    continue

                if line.startswith("DO $$"):
                    block_lines = [line]
                    while not line.endswith("END $$;"):
                        idx += 1
                        line = lines[idx].strip()
                        block_lines.append(line)
                    if "role separation:" in "\n".join(block_lines):
                        self._run_role_separation_check()
                    idx += 1
                    continue

                if line.startswith("SELECT count(*) AS reader_"):
                    inner = re.search(r"FROM \((.+)\) AS reader_\d+;$", line)
                    assert inner is not None, line
                    self.query_reader(inner.group(1), role=current_role)
                    idx += 1
                    continue

                if line.startswith("INSERT INTO public.uad_migration_ledger"):
                    stmt = line
                    while not stmt.endswith(";"):
                        idx += 1
                        stmt += " " + lines[idx].strip()
                    vals = re.search(
                        r"VALUES\s*\('(\d{4})',\s*'(up|down)',\s*'([0-9a-f]{64})',\s*(NULL|'[^']+')\);",
                        stmt,
                    )
                    assert vals is not None, stmt
                    self._event_seq += 1
                    approval_raw = vals.group(4)
                    self.ledger.append(
                        {
                            "event_id": self._event_seq,
                            "release_id": vals.group(1),
                            "action": vals.group(2),
                            "checksum": vals.group(3),
                            "approval": None if approval_raw == "NULL" else approval_raw.strip("'"),
                        }
                    )
                    idx += 1
                    continue

                stmt_lines = [line]
                while not stmt_lines[-1].endswith(";"):
                    idx += 1
                    stmt_lines.append(lines[idx].strip())
                self._apply_ddl_or_dml(" ".join(stmt_lines), current_role)
                idx += 1

            if is_dry_run:
                self._rollback()
            else:
                self._commit()
        except Exception:
            self._rollback()
            raise

    def _apply_ddl_or_dml(self, stmt: str, current_role: str) -> None:
        if stmt.startswith("GRANT CREATE ON SCHEMA user_data TO uad_app_reader"):
            self.schemas["user_data"]["create_roles"].add("uad_app_reader")
            return

        if stmt.startswith("CREATE TABLE IF NOT EXISTS user_data.archive_0003_device_labels_label"):
            self.relations.setdefault(
                "user_data.archive_0003_device_labels_label",
                {
                    "schema": "user_data",
                    "owner": current_role,
                    "columns": ["device_id", "tenant_id", "label", "archived_at"],
                    "rows": [],
                },
            )
            return

        if stmt.startswith("INSERT INTO user_data.archive_0003_device_labels_label"):
            arch = self.relations["user_data.archive_0003_device_labels_label"]
            seq = len(arch["rows"])
            for row in self.relations["user_data.device_labels"]["rows"]:
                seq += 1
                arch["rows"].append(
                    {
                        "device_id": row["device_id"],
                        "tenant_id": row["tenant_id"],
                        "label": row["label"],
                        "archived_at": seq,
                    }
                )
            return

        if stmt.startswith("CREATE TABLE IF NOT EXISTS user_data.archive_0001_device_labels"):
            self.relations.setdefault(
                "user_data.archive_0001_device_labels",
                {
                    "schema": "user_data",
                    "owner": current_role,
                    "columns": ["device_id", "tenant_id", "label", "archived_at"],
                    "rows": [],
                },
            )
            return

        if stmt.startswith("INSERT INTO user_data.archive_0001_device_labels"):
            arch = self.relations["user_data.archive_0001_device_labels"]
            for row in self.relations["user_data.device_labels"]["rows"]:
                arch["rows"].append({**row, "archived_at": len(arch["rows"]) + 1})
            return

        if stmt.startswith("CREATE TABLE user_data.device_labels"):
            self.relations["user_data.device_labels"] = {
                "schema": "user_data",
                "owner": current_role,
                "columns": ["device_id", "tenant_id", "label"],
                "rows": [],
                "rls": False,
                "force_rls": False,
                "select_roles": {current_role},
            }
            return

        if stmt.startswith("CREATE TABLE user_data.synthetic_rogue"):
            self.relations["user_data.synthetic_rogue"] = {
                "schema": "user_data",
                "owner": current_role,
                "columns": ["id"],
                "rows": [],
            }
            return

        if stmt.startswith("ALTER TABLE user_data.synthetic_rogue OWNER TO "):
            new_owner = stmt.split("OWNER TO ", 1)[1].rstrip(";").strip()
            self.relations["user_data.synthetic_rogue"]["owner"] = new_owner
            return

        if stmt == "ALTER TABLE user_data.device_labels ENABLE ROW LEVEL SECURITY;":
            self.relations["user_data.device_labels"]["rls"] = True
            return

        if stmt == "ALTER TABLE user_data.device_labels FORCE ROW LEVEL SECURITY;":
            self.relations["user_data.device_labels"]["force_rls"] = True
            return

        if stmt.startswith("CREATE POLICY tenant_isolation ON user_data.device_labels"):
            self.relations["user_data.device_labels"]["policy"] = "tenant_isolation"
            return

        if stmt == "GRANT SELECT ON user_data.device_labels TO uad_app_reader;":
            self.relations["user_data.device_labels"]["select_roles"].add("uad_app_reader")
            return

        if stmt == "ALTER TABLE user_data.device_labels ADD COLUMN display_name text;":
            self.relations["user_data.device_labels"]["columns"].append("display_name")
            for row in self.relations["user_data.device_labels"]["rows"]:
                row["display_name"] = None
            return

        if stmt == "UPDATE user_data.device_labels SET display_name = label WHERE display_name IS NULL;":
            for row in self.relations["user_data.device_labels"]["rows"]:
                if row.get("display_name") is None:
                    row["display_name"] = row["label"]
            return

        if stmt == "ALTER TABLE user_data.device_labels ALTER COLUMN display_name SET NOT NULL;":
            for row in self.relations["user_data.device_labels"]["rows"]:
                if row.get("display_name") is None:
                    raise SimulatedSqlError("null value in column display_name")
            return

        if stmt == "ALTER TABLE user_data.device_labels DROP COLUMN label;":
            tbl = self.relations["user_data.device_labels"]
            tbl["columns"] = [c for c in tbl["columns"] if c != "label"]
            for row in tbl["rows"]:
                row.pop("label", None)
            return

        if stmt == "ALTER TABLE user_data.device_labels DROP COLUMN display_name;":
            tbl = self.relations["user_data.device_labels"]
            tbl["columns"] = [c for c in tbl["columns"] if c != "display_name"]
            for row in tbl["rows"]:
                row.pop("display_name", None)
            return

        if stmt == "ALTER TABLE user_data.device_labels ADD COLUMN label text;":
            tbl = self.relations["user_data.device_labels"]
            tbl["columns"].append("label")
            for row in tbl["rows"]:
                row["label"] = None
            return

        if stmt.startswith("UPDATE user_data.device_labels AS d SET label = a.label"):
            arch = self.relations["user_data.archive_0003_device_labels_label"]["rows"]
            newest: dict[str, str] = {}
            for arow in sorted(arch, key=lambda r: r["archived_at"], reverse=True):
                newest.setdefault(arow["device_id"], arow["label"])
            for row in self.relations["user_data.device_labels"]["rows"]:
                if row["device_id"] in newest:
                    row["label"] = newest[row["device_id"]]
            return

        if stmt == "UPDATE user_data.device_labels SET label = display_name WHERE label IS NULL;":
            for row in self.relations["user_data.device_labels"]["rows"]:
                if row.get("label") is None:
                    row["label"] = row["display_name"]
            return

        if stmt == "ALTER TABLE user_data.device_labels ALTER COLUMN label SET NOT NULL;":
            for row in self.relations["user_data.device_labels"]["rows"]:
                if row.get("label") is None:
                    raise SimulatedSqlError("null value in column label")
            return

        if stmt == "DROP TABLE user_data.device_labels;":
            self.relations.pop("user_data.device_labels", None)
            return

        if stmt == "ALTER TABLE user_data.device_labels ADD COLUMN repair_note text;":
            tbl = self.relations["user_data.device_labels"]
            tbl["columns"].append("repair_note")
            for row in tbl["rows"]:
                row["repair_note"] = None
            return

        if stmt.startswith("UPDATE user_data.device_labels SET repair_note = '"):
            val = stmt.split("'", 2)[1]
            for row in self.relations["user_data.device_labels"]["rows"]:
                if "WHERE repair_note IS NULL" in stmt and row.get("repair_note") is None:
                    row["repair_note"] = val
                elif "WHERE repair_note IS NOT NULL" in stmt and row.get("repair_note") is not None:
                    row["repair_note"] = val
            return

        raise SimulatedSqlError(f"unexpected SQL statement in offline simulator: {stmt}")

    def ledger_events(self) -> list[tuple[str, str, str]]:
        return [(e["release_id"], e["action"], e["checksum"]) for e in self.ledger]

    def applied(self) -> list[tuple[str, str]]:
        return m.applied_from_ledger(self.ledger_events())


def _setup_db_at_0003(releases: list[Any]) -> OfflineMigrationEngine:
    db = OfflineMigrationEngine()
    db.bootstrap(BOOTSTRAP_SQL)
    r3 = next(rel for rel in releases if rel.id == "0003")
    token3 = m.Step(r3, "up").token
    for step in m.plan_upgrade(releases, db.applied(), set(), target="0001"):
        db.execute_rendered_sql(m.render_step(step, READERS, releases, approved=False))
    db.load_seed(SEED_SQL)
    for step in m.plan_upgrade(releases, db.applied(), {2}, target="0003", approvals=[token3]):
        db.execute_rendered_sql(
            m.render_step(step, READERS, releases, approved=step.release.destructive(step.action))
        )
    return db


def _verify_positive_case(case: dict[str, Any], tmp_path: Path) -> None:
    action = case["action"]
    expect = case["expect"]

    if action == "load":
        loaded_1, readers_1 = m.load(SYNTHETIC_DIR)
        loaded_2, readers_2 = m.load(SYNTHETIC_DIR)
        assert [r.name for r in loaded_1] == expect["release_names"]
        assert sorted(readers_1) == expect["reader_versions"]
        if expect["deterministic"]:
            assert loaded_1 == loaded_2
            assert readers_1 == readers_2
        return

    if action == "plan_upgrade":
        applied = _applied_for(case["applied_ids"])
        approvals = _approvals_from_spec(case, RELEASES_BY_ID)
        steps = m.plan_upgrade(
            RELEASES, applied, set(case["active_readers"]), target=case.get("target"), approvals=approvals
        )
        assert [{"action": s.action, "release_id": s.release.id} for s in steps] == expect["planned_steps"]
        if "readers_after_final_step" in expect:
            assert sorted(steps[-1].release.readers) == expect["readers_after_final_step"]
        if "rendered_markers_in_order" in expect:
            sql = m.render_step(steps[-1], READERS, RELEASES, approved=bool(approvals))
            _assert_markers_in_order(sql, expect["rendered_markers_in_order"])
            for forbidden in expect.get("forbidden_markers", []):
                assert forbidden not in sql
            if expect.get("records_approval_token"):
                assert f"'{steps[-1].token}'" in sql
        return

    if action == "render_dry_run":
        applied = _applied_for(case["applied_ids"])
        approvals = _approvals_from_spec(case, RELEASES_BY_ID)
        steps = m.plan_upgrade(
            RELEASES, applied, set(case["active_readers"]), target=case.get("target"), approvals=approvals
        )
        assert [{"action": s.action, "release_id": s.release.id} for s in steps] == expect["planned_steps"]
        dry_sql = m.render_dry_run(steps, READERS, RELEASES)
        assert dry_sql.startswith(expect["starts_with"])
        assert dry_sql.endswith(expect["ends_with"])
        for forbidden in expect["forbid_tokens"]:
            assert forbidden not in dry_sql
        _assert_markers_in_order(dry_sql, expect["required_markers_in_order"])
        return

    if action == "repeated_invocation":
        for sub in case["subcases"]:
            applied = _applied_for(sub["applied_ids"])
            steps = m.plan_upgrade(RELEASES, applied, set(sub["active_readers"]), target=sub.get("target"))
            assert steps == sub["expect_steps"]
        return

    if action == "plan_rollback":
        applied = _applied_for(case["applied_ids"])
        approvals = _approvals_from_spec(case, RELEASES_BY_ID)
        steps = m.plan_rollback(
            RELEASES, applied, set(case["active_readers"]), target=case["target"], approvals=approvals
        )
        assert [{"action": s.action, "release_id": s.release.id} for s in steps] == expect["planned_steps"]
        sql = m.render_step(steps[-1], READERS, RELEASES, approved=bool(approvals))
        _assert_markers_in_order(sql, expect["rendered_markers_in_order"])
        if expect.get("records_approval_token"):
            assert f"'{steps[-1].token}'" in sql
        if expect.get("approval_recorded") is None and "approval_recorded" in expect:
            assert sql.rstrip().endswith("NULL);")
        return

    if action == "forward_repair":
        repair_defs = CASES_DATA["synthetic_repair_releases"]
        root_a = _copy_synthetic(tmp_path, "repair_pre")
        pre_def = repair_defs[case["pre_apply_fixture"]]
        r4_dir = _write_release(root_a, "0004_repair_note", pre_def["manifest"], pre_def["files"])
        rels_a, _ = m.load(root_a)
        db = _setup_db_at_0003(rels_a)
        with pytest.raises(SimulatedSqlError, match="22012"):
            for step in m.plan_upgrade(rels_a, db.applied(), set(case["active_readers"])):
                db.execute_rendered_sql(m.render_step(step, READERS, rels_a, approved=False))
        assert [rid for rid, _ in db.applied()] == expect["pre_apply_failure_leaves_applied_ids"]

        (r4_dir / "up.sql").write_text(pre_def["fixed_up_sql"], encoding="utf-8")
        rels_a_fixed, _ = m.load(root_a)
        fixed_steps = m.plan_upgrade(rels_a_fixed, db.applied(), set(case["active_readers"]))
        assert [{"action": s.action, "release_id": s.release.id} for s in fixed_steps] == [
            expect["pre_apply_fixed_step"]
        ]
        for step in fixed_steps:
            db.execute_rendered_sql(m.render_step(step, READERS, rels_a_fixed, approved=False))
        assert "repair_note" in db.relations["user_data.device_labels"]["columns"]

        root_b = _copy_synthetic(tmp_path, "repair_post")
        base_def = repair_defs[case["post_apply_base_fixture"]]
        _write_release(root_b, "0004_no_down", base_def["manifest"], base_def["files"])
        rels_b, _ = m.load(root_b)
        db_b = _setup_db_at_0003(rels_b)
        for step in m.plan_upgrade(rels_b, db_b.applied(), set(case["active_readers"])):
            db_b.execute_rendered_sql(m.render_step(step, READERS, rels_b, approved=False))

        post_def = repair_defs[case["post_apply_repair_fixture"]]
        _write_release(root_b, "0005_forward_repair_backfill", post_def["manifest"], post_def["files"])
        rels_b_repaired, _ = m.load(root_b)
        repair_steps = m.plan_upgrade(rels_b_repaired, db_b.applied(), set(case["active_readers"]))
        assert [{"action": s.action, "release_id": s.release.id} for s in repair_steps] == [
            expect["post_apply_repair_step"]
        ]
        for step in repair_steps:
            db_b.execute_rendered_sql(m.render_step(step, READERS, rels_b_repaired, approved=False))
        assert all(
            row["repair_note"] == "synthetic-repaired-v2"
            for row in db_b.relations["user_data.device_labels"]["rows"]
        )
        return

    if action == "applied_from_ledger":
        events = [(e["release_id"], e["action"], RELEASES_BY_ID[e["release_id"]].checksum) for e in case["events"]]
        applied = m.applied_from_ledger(events)
        assert [rid for rid, _ in applied] == expect["applied_ids"]
        return

    if action == "verify_roles_and_bootstrap":
        db = OfflineMigrationEngine()
        db.bootstrap(BOOTSTRAP_SQL)
        db.bootstrap(BOOTSTRAP_SQL)
        assert db.roles["uad_migrator"] == {"nologin": True, "bypassrls": True}
        assert db.roles["uad_app_reader"] == {"nologin": True, "bypassrls": False}
        for schema in expect["schemas_owned_by_migrator"]:
            assert db.schemas[schema]["owner"] == "uad_migrator"
            assert "uad_app_reader" not in db.schemas[schema]["create_roles"]
            assert "uad_app_reader" in db.schemas[schema]["usage_roles"]
        assert db.relations[expect["ledger_owned_by_migrator"]]["owner"] == "uad_migrator"
        step1 = m.Step(RELEASES_BY_ID["0001"], "up")
        db.execute_rendered_sql(m.render_step(step1, READERS, RELEASES, approved=False))
        for tbl_name in expect["rls_forced_tables"]:
            assert db.relations[tbl_name]["rls"] is True
            assert db.relations[tbl_name]["force_rls"] is True
        return

    if action == "simulate_snapshot_lifecycle":
        _verify_snapshot_lifecycle(tmp_path)
        return

    if action == "cli_offline":
        with unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("offline CLI must not spawn psql/docker")
        ):
            out_buf = io.StringIO()
            with unittest.mock.patch.object(sys, "stdout", out_buf):
                rc_check = m.main(["check", "--releases", str(SYNTHETIC_DIR)])
            assert rc_check == expect["check_exit_code"]
            assert expect["check_stdout_contains"] in out_buf.getvalue()

            err_buf = io.StringIO()
            with unittest.mock.patch.object(sys, "stderr", err_buf):
                rc_plan = m.main(["plan", "--releases", str(SYNTHETIC_DIR), "--active-readers", "1"])
            assert rc_plan == expect["plan_without_env_exit_code"]
            assert expect["plan_without_env_stderr_contains"] in err_buf.getvalue()
        return

    raise AssertionError(f"Unhandled case action: {action}")


def _verify_snapshot_lifecycle(tmp_path: Path) -> None:
    snapshots = CASES_DATA["snapshot_states"]
    db = OfflineMigrationEngine()
    db.bootstrap(BOOTSTRAP_SQL)

    s0 = snapshots["S0_bootstrapped"]
    assert [rid for rid, _ in db.applied()] == s0["applied_ids"]
    assert "user_data.device_labels" not in db.relations

    for step in m.plan_upgrade(RELEASES, db.applied(), {1}, target="0001"):
        db.execute_rendered_sql(m.render_step(step, READERS, RELEASES, approved=False))
    db.load_seed(SEED_SQL)
    s1 = snapshots["S1_populated_0001"]
    assert [rid for rid, _ in db.applied()] == s1["applied_ids"]
    assert sorted(db.relations["user_data.device_labels"]["columns"]) == s1["columns"]
    assert len(db.relations["user_data.device_labels"]["rows"]) == s1["row_count"]
    assert db.query_reader(READERS[1]) == []
    with pytest.raises(SimulatedSqlError, match="display_name"):
        db.query_reader(READERS[2])

    original_labels = {
        row["device_id"]: row["label"] for row in db.relations["user_data.device_labels"]["rows"]
    }

    token3 = m.Step(RELEASES_BY_ID["0003"], "up").token
    dry_steps = m.plan_upgrade(RELEASES, db.applied(), set(), approvals=[token3])
    snap_before_dry = db.snapshot_state()
    db.execute_rendered_sql(m.render_dry_run(dry_steps, READERS, RELEASES), is_dry_run=True)
    assert db.snapshot_state() == snap_before_dry

    for step in m.plan_upgrade(RELEASES, db.applied(), {1}, target="0002"):
        db.execute_rendered_sql(m.render_step(step, READERS, RELEASES, approved=False))
    s2 = snapshots["S2_expand_0002"]
    assert [rid for rid, _ in db.applied()] == s2["applied_ids"]
    assert sorted(db.relations["user_data.device_labels"]["columns"]) == s2["columns"]
    assert db.query_reader(READERS[1]) == []
    assert db.query_reader(READERS[2]) == []
    assert all(
        row["display_name"] == row["label"] for row in db.relations["user_data.device_labels"]["rows"]
    )

    assert m.plan_upgrade(RELEASES, db.applied(), {1}, target="0002") == []
    assert m.plan_upgrade(RELEASES, db.applied(), {1, 2}, target="0002") == []
    assert len(db.ledger) == 2

    for step in m.plan_upgrade(RELEASES, db.applied(), {2}, target="0003", approvals=[token3]):
        db.execute_rendered_sql(m.render_step(step, READERS, RELEASES, approved=True))
    s3 = snapshots["S3_contract_0003"]
    assert [rid for rid, _ in db.applied()] == s3["applied_ids"]
    assert sorted(db.relations["user_data.device_labels"]["columns"]) == s3["columns"]
    assert len(db.relations["user_data.archive_0003_device_labels_label"]["rows"]) == 3
    assert db.ledger[-1]["approval"] == token3
    with pytest.raises(SimulatedSqlError, match="label"):
        db.query_reader(READERS[1])
    assert db.query_reader(READERS[2]) == []

    for step in m.plan_rollback(RELEASES, db.applied(), {2}, target="0002"):
        db.execute_rendered_sql(m.render_step(step, READERS, RELEASES, approved=False))
    s2_restored = snapshots["S2_restored_rollback_0003"]
    assert [rid for rid, _ in db.applied()] == s2_restored["applied_ids"]
    assert sorted(db.relations["user_data.device_labels"]["columns"]) == s2_restored["columns"]
    restored_labels = {
        row["device_id"]: row["label"] for row in db.relations["user_data.device_labels"]["rows"]
    }
    assert restored_labels == original_labels
    assert db.query_reader(READERS[1]) == []
    assert db.query_reader(READERS[2]) == []

    root = _copy_synthetic(tmp_path, "lifecycle_repair")
    r4_def = CASES_DATA["synthetic_repair_releases"]["0004_no_down"]
    _write_release(root, "0004_no_down", r4_def["manifest"], r4_def["files"])
    rels4, _ = m.load(root)
    token3_copy = m.Step(rels4[2], "up").token
    for step in m.plan_upgrade(rels4, db.applied(), {2}, approvals=[token3_copy]):
        db.execute_rendered_sql(
            m.render_step(step, READERS, rels4, approved=step.release.destructive(step.action))
        )
    s4 = snapshots["S4_forward_repair_0004"]
    assert [rid for rid, _ in db.applied()] == s4["applied_ids"]
    assert sorted(db.relations["user_data.device_labels"]["columns"]) == s4["columns"]
    assert len(db.relations["user_data.device_labels"]["rows"]) == s4["row_count"]
    assert m.plan_upgrade(rels4, db.applied(), {2}) == []


def _verify_negative_control(control: dict[str, Any], tmp_path: Path) -> None:
    kind = control["kind"]
    expect = control["expect"]
    assert expect["ok"] is False

    if kind == "load_rejection":
        root = _copy_synthetic(tmp_path, control["control_id"])
        _write_release(root, control["dir_name"], control["manifest"], control["files"])
        with pytest.raises(m.ReleaseError, match=expect["message_match"]):
            m.load(root)
        return

    if kind == "plan_rejection":
        err_cls = getattr(m, expect["error_type"])
        action = control["action"]
        scenario = control.get("scenario")

        if scenario == "modified_applied_checksum":
            applied = [(RELEASES[0].id, control["fake_checksum"])]
            with pytest.raises(err_cls, match=expect["message_match"]):
                m.plan_upgrade(RELEASES, applied, set(control["active_readers"]))
            return

        if scenario == "ledger_gap":
            applied = [(RELEASES[1].id, RELEASES[1].checksum)]
            with pytest.raises(err_cls, match=expect["message_match"]):
                m.plan_upgrade(RELEASES, applied, set(control["active_readers"]))
            return

        if scenario == "ledger_ahead_of_files":
            applied = _applied_for(["0001", "0002"])
            with pytest.raises(err_cls, match=expect["message_match"]):
                m.plan_upgrade(RELEASES[:1], applied, set(control["active_readers"]))
            return

        if scenario == "missing_down_sql":
            root = _copy_synthetic(tmp_path, control["control_id"])
            r4_def = CASES_DATA["synthetic_repair_releases"]["0004_no_down"]
            _write_release(root, "0004_no_down", r4_def["manifest"], r4_def["files"])
            rels, _ = m.load(root)
            applied = _applied_for([r.id for r in rels], rels)
            with pytest.raises(err_cls, match=expect["message_match"]):
                m.plan_rollback(rels, applied, set(control["active_readers"]), target=control["target"])
            return

        applied = _applied_for(control["applied_ids"])
        approvals = _approvals_from_spec(control, RELEASES_BY_ID)
        with pytest.raises(err_cls, match=expect["message_match"]):
            if action == "plan_upgrade":
                m.plan_upgrade(
                    RELEASES,
                    applied,
                    set(control["active_readers"]),
                    target=control.get("target"),
                    approvals=approvals,
                )
            elif action == "plan_rollback":
                m.plan_rollback(
                    RELEASES,
                    applied,
                    set(control["active_readers"]),
                    target=control["target"],
                    approvals=approvals,
                )
            else:
                raise AssertionError(f"Unknown plan_rejection action: {action}")
        return

    if kind == "ledger_replay_rejection":
        err_cls = getattr(m, expect["error_type"])
        assert control["scenario"] == "down_not_last_applied"
        events = [
            ("0001", "up", RELEASES[0].checksum),
            ("0002", "down", RELEASES[1].checksum),
        ]
        with pytest.raises(err_cls, match=expect["message_match"]):
            m.applied_from_ledger(events)
        return

    if kind == "execution_rollback":
        root = _copy_synthetic(tmp_path, control["control_id"])
        _write_release(root, control["dir_name"], control["manifest"], control["files"])
        rels, _ = m.load(root)
        db = _setup_db_at_0003(rels)
        ledger_before = list(db.ledger)
        step = m.Step(rels[3], "up")
        with pytest.raises(SimulatedSqlError, match=expect["error_contains"]):
            db.execute_rendered_sql(m.render_step(step, READERS, rels, approved=False))
        if expect.get("ledger_unchanged"):
            assert db.ledger == ledger_before
        if "app_reader_has_create" in expect:
            assert ("uad_app_reader" in db.schemas["user_data"]["create_roles"]) is expect["app_reader_has_create"]
        if "column_absent" in expect:
            assert expect["column_absent"] not in db.relations["user_data.device_labels"]["columns"]
        return

    if kind == "filesystem_invariant":
        assert (ROOT / control["forbidden_path"]).exists() is expect["forbidden_exists"]
        assert (ROOT / control["required_path"]).is_dir() is expect["required_exists"]
        return

    raise AssertionError(f"Unhandled control kind: {kind}")


# --- 1. Deliverables, AST stdlib hygiene, contract alignment & secret scan ----


def test_deliverables_contract_alignment_and_repo_hygiene() -> None:
    required_paths = (
        MIGRATE_PATH,
        BOOTSTRAP_PATH,
        PARENT_TESTS_PATH,
        SYNTHETIC_DIR,
        SEED_SQL_PATH,
        READERS_JSON_PATH,
        FIXTURE_DIR,
        CASES_PATH,
        CONTROLS_PATH,
        FIXTURE_README_PATH,
        SIBLING_ST01_TEST_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_DOC_PATH,
        T01_PROMPT_PATH,
        ST01_PROMPT_PATH,
        ST02_PROMPT_PATH,
    )
    for path in required_paths:
        assert path.exists(), f"Missing required path: {path}"

    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    st02_prompt = ST02_PROMPT_PATH.read_text(encoding="utf-8")
    assert PACKAGE_INVARIANT in st02_prompt
    assert "issues/1050" in st02_prompt
    assert "issues/1018" in st02_prompt

    assert "database/migrate/releases/" in CONTRACT_DOC
    assert "three schemas" in CONTRACT_DOC
    for schema in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema in BOOTSTRAP_SQL
        assert schema in THREE_COLLECTIONS_DOC

    for payload in (CASES_DATA, CONTROLS_DATA):
        assert payload["issue"] == SIBLING_ISSUE_NUMBER
        assert payload["work_item"] == SIBLING_WORK_ITEM_ID
        assert payload["parent_issue"] == PARENT_ISSUE_NUMBER
        assert payload["parent_work_item"] == PARENT_WORK_ITEM_ID
        assert payload["synthetic"] is True
        assert payload["synthetic_only"] is True
        assert payload["contains_real_pii_or_serials"] is False

    for text_path in (CASES_PATH, CONTROLS_PATH, FIXTURE_README_PATH, SEED_SQL_PATH, BOOTSTRAP_PATH, Path(__file__)):
        text = text_path.read_text(encoding="utf-8")
        for rx in SECRET_PATTERNS:
            assert not rx.search(text), f"{text_path.name}: matched forbidden pattern {rx.pattern}"


def test_stdlib_only_imports_and_sys_modules_registration() -> None:
    for py_path in (MIGRATE_PATH, Path(__file__)):
        tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
        imported_roots: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported_roots.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported_roots.add(node.module.split(".")[0])
        if py_path == MIGRATE_PATH:
            disallowed = imported_roots & FORBIDDEN_RUNTIME_IMPORTS
            assert not disallowed, f"{py_path.name} imported disallowed modules: {sorted(disallowed)}"
            assert imported_roots <= sys.stdlib_module_names, sorted(imported_roots - sys.stdlib_module_names)
        else:
            allowed_external = {"pytest"}
            assert imported_roots - allowed_external <= sys.stdlib_module_names

    self_src = Path(__file__).read_text(encoding="utf-8")
    reg_pos = self_src.index("sys.modules[spec.name] = mod")
    exec_pos = self_src.index("spec.loader.exec_module(mod)")
    assert reg_pos < exec_pos


# --- 2. Full ST01 positive cases and negative controls -----------------------


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_st01_positive_case_against_parent_t01(case: dict[str, Any], tmp_path: Path) -> None:
    _verify_positive_case(case, tmp_path)


@pytest.mark.parametrize("control", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_st01_negative_control_against_parent_t01(control: dict[str, Any], tmp_path: Path) -> None:
    _verify_negative_control(control, tmp_path)


# --- 3. Package-specific invariant & boundary verification -------------------


def test_invariant_dry_run_populated_fixture_across_states_and_rollback(tmp_path: Path) -> None:
    """Dry-run executes all planned steps on populated data and rolls back completely."""
    db = OfflineMigrationEngine()
    db.bootstrap(BOOTSTRAP_SQL)

    # Dry-run from empty S0 through 0003 leaves S0 intact and ledger empty.
    token3 = m.Step(RELEASES_BY_ID["0003"], "up").token
    full_steps = m.plan_upgrade(RELEASES, db.applied(), set(), approvals=[token3])
    s0_before = db.snapshot_state()
    dry_s0 = m.render_dry_run(full_steps, READERS, RELEASES)
    assert dry_s0.startswith("BEGIN;\n") and dry_s0.endswith("ROLLBACK;\n")
    assert "COMMIT" not in dry_s0
    db.execute_rendered_sql(dry_s0, is_dry_run=True)
    assert db.snapshot_state() == s0_before

    # Populate S1 with synthetic seed.sql rows and dry-run 0002 + 0003.
    for step in m.plan_upgrade(RELEASES, db.applied(), {1}, target="0001"):
        db.execute_rendered_sql(m.render_step(step, READERS, RELEASES, approved=False))
    db.load_seed(SEED_SQL)
    s1_before = db.snapshot_state()
    dry_s1 = m.render_dry_run(
        m.plan_upgrade(RELEASES, db.applied(), set(), approvals=[token3]),
        READERS,
        RELEASES,
    )
    db.execute_rendered_sql(dry_s1, is_dry_run=True)
    assert db.snapshot_state() == s1_before
    assert len(db.ledger) == 1

    # Dry-run of rollback from S3 back to S1 leaves S3 intact.
    for step in m.plan_upgrade(RELEASES, db.applied(), {2}, approvals=[token3]):
        db.execute_rendered_sql(
            m.render_step(step, READERS, RELEASES, approved=step.release.destructive(step.action))
        )
    s3_before = db.snapshot_state()
    down_steps = m.plan_rollback(RELEASES, db.applied(), set(), target="0001")
    dry_down = m.render_dry_run(down_steps, READERS, RELEASES)
    db.execute_rendered_sql(dry_down, is_dry_run=True)
    assert db.snapshot_state() == s3_before
    assert len(db.ledger) == 3

    # Empty plan dry-run produces minimal BEGIN/ROLLBACK without mutating state.
    assert m.render_dry_run([], READERS, RELEASES) == "BEGIN;\nROLLBACK;\n"
    db.execute_rendered_sql(m.render_dry_run([], READERS, RELEASES), is_dry_run=True)
    assert db.snapshot_state() == s3_before


def test_invariant_mixed_version_reader_window_and_forced_rls_isolation() -> None:
    """Mixed-version reader window keeps old+new readers passing under forced RLS."""
    db = OfflineMigrationEngine()
    db.bootstrap(BOOTSTRAP_SQL)

    # Apply 0001 and populate synthetic rows across two synthetic tenants.
    for step in m.plan_upgrade(RELEASES, db.applied(), {1}, target="0001"):
        db.execute_rendered_sql(m.render_step(step, READERS, RELEASES, approved=False))
    db.load_seed(SEED_SQL)

    # Under forced RLS without uad.tenant_id, uad_app_reader receives 0 rows; with tenant GUC, only its tenant's rows.
    assert db.query_reader(READERS[1], role="uad_app_reader") == []
    tenant_a_rows = db.query_reader(
        READERS[1],
        role="uad_app_reader",
        tenant_setting="00000000-0000-4000-8000-00000000000a",
    )
    tenant_b_rows = db.query_reader(
        READERS[1],
        role="uad_app_reader",
        tenant_setting="00000000-0000-4000-8000-00000000000b",
    )
    assert [r["label"] for r in tenant_a_rows] == ["Example CPU A", "Example CPU B"]
    assert [r["label"] for r in tenant_b_rows] == ["Example GPU C"]

    # Expand 0002: migrator BYPASSRLS backfills all tenants; both reader 1 and reader 2 succeed.
    for step in m.plan_upgrade(RELEASES, db.applied(), {1}, target="0002"):
        sql = m.render_step(step, READERS, RELEASES, approved=False)
        assert "reader_1_ok" in sql and "reader_2_ok" in sql
        db.execute_rendered_sql(sql)

    assert [r["display_name"] for r in db.query_reader(READERS[2], tenant_setting="00000000-0000-4000-8000-00000000000a")] == [
        "Example CPU A",
        "Example CPU B",
    ]
    assert [r["display_name"] for r in db.query_reader(READERS[2], tenant_setting="00000000-0000-4000-8000-00000000000b")] == [
        "Example GPU C",
    ]

    # Contract 0003 cannot execute while reader 1 is active, even with valid approval token.
    token3 = m.Step(RELEASES_BY_ID["0003"], "up").token
    for active in ({1}, {1, 2}):
        with pytest.raises(m.GateError, match=r"breaks deployed readers \[1\]"):
            m.plan_upgrade(RELEASES, db.applied(), active, approvals=[token3])

    # Retiring reader 1 allows 0003; rollback from 0003 restores reader 1+2 window, while rollback to 0001 blocks reader 2.
    for step in m.plan_upgrade(RELEASES, db.applied(), {2}, approvals=[token3]):
        sql = m.render_step(step, READERS, RELEASES, approved=True)
        assert "reader_1_ok" not in sql and "reader_2_ok" in sql
        db.execute_rendered_sql(sql)
    with pytest.raises(m.GateError, match=r"breaks deployed readers \[2\]"):
        m.plan_rollback(RELEASES, db.applied(), {2}, target="0001")


def test_invariant_destructive_archival_content_bound_approval_and_newest_restore(tmp_path: Path) -> None:
    """Destructive steps require archive-first SQL and content-bound approval tokens."""
    # Checksum covers both filenames and contents; 1-byte file edit invalidates prior approval token.
    root = _copy_synthetic(tmp_path, "content_bound")
    rels, _ = m.load(root)
    token3 = m.Step(rels[2], "up").token
    assert token3 == f"up:0003:{rels[2].checksum[:16]}"

    up_path = root / "0003_drop_label_contract" / "up.sql"
    up_path.write_text(up_path.read_text(encoding="utf-8") + "-- synthetic touch\n", encoding="utf-8")
    rels_edited, _ = m.load(root)
    assert rels_edited[2].checksum != rels[2].checksum
    assert m.Step(rels_edited[2], "up").token != token3
    with pytest.raises(m.GateError, match="approve with up:0003:"):
        m.plan_upgrade(rels_edited, _applied_for(["0001", "0002"], rels_edited), {2}, approvals=[token3])

    # Approval token is scoped to exact action and release id.
    token1_down = m.Step(RELEASES_BY_ID["0001"], "down").token
    with pytest.raises(m.GateError, match="approve with up:0003:"):
        m.plan_upgrade(RELEASES, _applied_for(["0001", "0002"]), {2}, approvals=[token1_down])

    # Checksum helper hashes sorted names + null delimiters + file contents.
    expected_digest = hashlib.sha256()
    for name in sorted(RELEASES_BY_ID["0003"].files):
        expected_digest.update(name.encode() + b"\0" + RELEASES_BY_ID["0003"].files[name].encode() + b"\0")
    assert RELEASES_BY_ID["0003"].checksum == expected_digest.hexdigest()

    # Rollback of 0003 restores newest archived label per device_id and falls back to display_name for post-contract rows.
    db = _setup_db_at_0003(RELEASES)
    arch_rows = db.relations["user_data.archive_0003_device_labels_label"]["rows"]
    # Simulate an older archived entry for device 1 (archived_at=0) and a post-contract row with no archive entry.
    arch_rows.append(
        {
            "device_id": "15941709-aeca-49bd-bad5-7bda6f21a620",
            "tenant_id": "00000000-0000-4000-8000-00000000000a",
            "label": "Example Obsolete CPU A",
            "archived_at": 0,
        }
    )
    db.relations["user_data.device_labels"]["rows"].append(
        {
            "device_id": "00000000-0000-4000-8000-000000000d04",
            "tenant_id": "00000000-0000-4000-8000-00000000000b",
            "display_name": "Example Post-Contract Node D",
        }
    )
    for step in m.plan_rollback(RELEASES, db.applied(), {2}, target="0002"):
        db.execute_rendered_sql(m.render_step(step, READERS, RELEASES, approved=False))
    by_dev = {r["device_id"]: r["label"] for r in db.relations["user_data.device_labels"]["rows"]}
    assert by_dev["15941709-aeca-49bd-bad5-7bda6f21a620"] == "Example CPU A"
    assert by_dev["00000000-0000-4000-8000-000000000d04"] == "Example Post-Contract Node D"


def test_invariant_edge_cases_cli_mocked_psql_and_live_skip_contract(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify CLI mocked-psql dispatch, literal escaping, ledger replay, and live skip."""
    # _literal single-quote escaping and NULL formatting.
    assert m._literal(None) == "NULL"
    assert m._literal("synth'quote") == "'synth''quote'"

    # Empty ledger cannot process a down event.
    with pytest.raises(m.DriftError, match="not the last applied release"):
        m.applied_from_ledger([("0001", "down", RELEASES[0].checksum)])

    # Non-sequential decreasing ID rejected on load.
    root = _copy_synthetic(tmp_path, "bad_order")
    _write_release(
        root,
        "0003_earlier_alpha",
        {"phase": "expand", "readers": [2], "up": {"destructive": False}, "down": {"destructive": False}},
        {"up.sql": "SELECT 1;"},
    )
    with pytest.raises(m.ReleaseError, match="duplicate or out-of-order id"):
        m.load(root)

    # plan_rollback when target >= highest applied id returns no-op [].
    assert m.plan_rollback(RELEASES, _applied_for(["0001", "0002"]), {1}, target="0002") == []

    # Mocked Psql verifies CLI status, plan, dry-run, upgrade, rollback, and exit 1 on GateError.
    monkeypatch.setenv("UAD_TEST_PG_DSN", "postgresql://synthetic-user@localhost:5432/synthetic_db")
    sim = OfflineMigrationEngine()
    sim.bootstrap(BOOTSTRAP_SQL)

    class MockPsql:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        @classmethod
        def from_env(cls, database: str | None = None) -> "MockPsql":
            return cls()

        def run(self, sql: str, transaction: bool = True) -> str:
            if sql.startswith("SELECT release_id || ' ' || action"):
                return "\n".join(
                    f"{e['release_id']} {e['action']} {e['checksum']}" for e in sim.ledger
                )
            if sql == BOOTSTRAP_SQL:
                sim.bootstrap(sql)
                return ""
            sim.execute_rendered_sql(sql, is_dry_run=not transaction)
            return ""

    with unittest.mock.patch.object(m, "Psql", MockPsql):
        out = io.StringIO()
        with unittest.mock.patch.object(sys, "stdout", out):
            assert m.main(["status", "--releases", str(SYNTHETIC_DIR)]) == 0
        assert "nothing applied" in out.getvalue()

        out = io.StringIO()
        with unittest.mock.patch.object(sys, "stdout", out):
            assert m.main(["upgrade", "--releases", str(SYNTHETIC_DIR), "--active-readers", "1", "--target", "0002"]) == 0
        assert "applied 2 steps" in out.getvalue()

        err = io.StringIO()
        with unittest.mock.patch.object(sys, "stderr", err):
            assert m.main(["upgrade", "--releases", str(SYNTHETIC_DIR), "--active-readers", "2"]) == 1
        assert "refused:" in err.getvalue()

        token3 = m.Step(RELEASES_BY_ID["0003"], "up").token
        out = io.StringIO()
        with unittest.mock.patch.object(sys, "stdout", out):
            assert (
                m.main(
                    [
                        "dry-run",
                        "--releases",
                        str(SYNTHETIC_DIR),
                        "--active-readers",
                        "2",
                        "--approve",
                        token3,
                    ]
                )
                == 0
            )
        assert "dry run ok, rolled back: 1 steps" in out.getvalue()
        assert [rid for rid, _ in sim.applied()] == ["0001", "0002"]

        out = io.StringIO()
        with unittest.mock.patch.object(sys, "stdout", out):
            assert m.main(["upgrade", "--releases", str(SYNTHETIC_DIR), "--active-readers", "2", "--approve", token3]) == 0
        assert [rid for rid, _ in sim.applied()] == ["0001", "0002", "0003"]

        out = io.StringIO()
        with unittest.mock.patch.object(sys, "stdout", out):
            assert m.main(["rollback", "--releases", str(SYNTHETIC_DIR), "--active-readers", "2", "--target", "0002"]) == 0
        assert [rid for rid, _ in sim.applied()] == ["0001", "0002"]

    # Confirm parent test_migrate.py explicitly skips live PG when unconfigured rather than passing falsely.
    parent_tests_src = PARENT_TESTS_PATH.read_text(encoding="utf-8")
    assert '@pytest.mark.skipif(ADMIN is None' in parent_tests_src
    assert "otherwise it is skipped, never reported as passed" in parent_tests_src


# --- 4. Scoped verification report & explicit unexercised capabilities --------


def build_contract_verification_report() -> dict[str, Any]:
    """Execute the ST02 verification suite offline and return a deterministic report."""
    with (
        unittest.mock.patch.object(
            socket, "socket", side_effect=AssertionError("offline report: no sockets")
        ),
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline report: no network")
        ),
        unittest.mock.patch.object(
            urllib.request, "urlopen", side_effect=AssertionError("offline report: no HTTP")
        ),
        tempfile.TemporaryDirectory() as tmp_str,
    ):
        tmp_dir = Path(tmp_str)
        for idx, case in enumerate(CASES):
            _verify_positive_case(case, tmp_dir / f"pos_{idx}")
        for idx, control in enumerate(CONTROLS):
            _verify_negative_control(control, tmp_dir / f"neg_{idx}")

    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "command": COMMAND_STRING,
        "expected_exit_code": 0,
        "invariant": PACKAGE_INVARIANT,
        "offline_only": True,
        "synthetic_only": True,
        "live_database_verified": False,
        "live_network_verified": False,
        "passed": True,
        "assertions": {
            "st01_positive_cases_verified": len(CASES),
            "st01_negative_controls_verified": len(CONTROLS),
            "synthetic_snapshots_verified": len(CASES_DATA["snapshot_states"]),
            "synthetic_releases_verified": len(RELEASES),
            "reader_versions_verified": sorted(READERS),
            "invariant_pillars_verified": 4,
        },
        "exercised_capabilities": [
            "deterministic_release_load_and_sha256_checksums",
            "static_rules_expand_contract_and_archive_requirements",
            "dry_run_single_transaction_begin_rollback_on_populated_snapshot",
            "mixed_version_reader_window_and_forced_rls_isolation",
            "destructive_archival_before_ddl_and_content_bound_approval_tokens",
            "role_separation_uad_migrator_vs_uad_app_reader",
            "rollback_newest_archive_restore_and_post_contract_fallback",
            "forward_repair_pre_apply_in_place_and_post_apply_new_release",
            "repeated_invocation_no_op_and_ledger_drift_detection",
        ],
        "unexercised_capabilities": list(UNEXERCISED_CAPABILITIES),
    }


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == WORK_ITEM_ID
    assert report["issue"] == ISSUE_NUMBER
    assert report["parent_work_item"] == PARENT_WORK_ITEM_ID
    assert report["parent_issue"] == PARENT_ISSUE_NUMBER
    assert report["sibling_work_item"] == SIBLING_WORK_ITEM_ID
    assert report["sibling_issue"] == SIBLING_ISSUE_NUMBER
    assert report["command"] == COMMAND_STRING
    assert report["expected_exit_code"] == 0
    assert report["invariant"] == PACKAGE_INVARIANT
    assert report["offline_only"] is True
    assert report["synthetic_only"] is True
    assert report["live_database_verified"] is False
    assert report["live_network_verified"] is False
    assert report["passed"] is True

    assert report["assertions"] == {
        "st01_positive_cases_verified": 12,
        "st01_negative_controls_verified": 28,
        "synthetic_snapshots_verified": 6,
        "synthetic_releases_verified": 3,
        "reader_versions_verified": [1, 2],
        "invariant_pillars_verified": 4,
    }

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES) == 5
    for item in unexercised:
        assert item["capability_id"].startswith("UNEXERCISED-")
        assert item["capability"].strip()
        assert item["owner_or_boundary"].strip()
        assert item["reason"].strip()
        evidence_path = ROOT / item["evidence_ref"]
        assert evidence_path.exists(), item["evidence_ref"]
        assert item["contract_keyword"] in evidence_path.read_text(encoding="utf-8"), item["capability_id"]

    # Report must serialize cleanly to JSON without non-standard objects.
    roundtripped = json.loads(json.dumps(report))
    assert roundtripped == report
