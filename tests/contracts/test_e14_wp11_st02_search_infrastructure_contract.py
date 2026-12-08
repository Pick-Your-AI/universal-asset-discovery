"""Offline stdlib-only contract verification suite for UAD-E14-WP11-T01-ST02 (#1062).

Verifies the Search Infrastructure contract
(``docs/architecture/contracts/e14-11-search-index.md``) and parent T01
implementation (``database/search/index/verify_db_search_index.py``,
``search_index.sql``, ``search_index_rollback.sql``, #1024) against the sibling
ST01 synthetic fixtures under ``tests/fixtures/uad/e14/search/index/`` (#1061)
and upstream E14 DDL contracts.

Package-specific invariant verified:
    Match vendor and package aliases with explicit normalization and keep
    tenant results isolated.

Python 3.12+ standard library only (plus pytest test runner), 100% offline,
zero live network, synthetic data only. Records deterministic verification
output, assertions, and explicit unexercised capabilities without mutating
existing parent code or fixtures.
"""

from __future__ import annotations

import ast
import contextlib
import copy
import importlib.util
import json
from pathlib import Path
import re
import socket
import sqlite3
import subprocess
import sys
from typing import Any, Iterator
import unicodedata
import unittest.mock
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]

ISSUE_NUMBER = 1062
WORK_ITEM_ID = "UAD-E14-WP11-T01-ST02"
PARENT_ISSUE_NUMBER = 1024
PARENT_WORK_ITEM_ID = "UAD-E14-WP11-T01"
SIBLING_ISSUE_NUMBER = 1061
SIBLING_WORK_ITEM_ID = "UAD-E14-WP11-T01-ST01"

PACKAGE_INVARIANT = (
    "Match vendor and package aliases with explicit normalization and keep "
    "tenant results isolated."
)

T01_DIR = ROOT / "database" / "search" / "index"
VERIFY_PATH = T01_DIR / "verify_db_search_index.py"
PARENT_TEST_PATH = T01_DIR / "test_db_search_index.py"
FORWARD_PATH = T01_DIR / "search_index.sql"
ROLLBACK_PATH = T01_DIR / "search_index_rollback.sql"
PARENT_FIXTURE_PATH = T01_DIR / "fixtures" / "normalization-cases.json"
VERIFY_STORAGE_PATH = ROOT / "database" / "architecture" / "storage" / "verify_storage.py"

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e14" / "search" / "index"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e14_wp11_st01_search_infrastructure.py"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e14-11-search-index.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
T01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP11-T01.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP11-T01-ST01.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP11-T01-ST02.md"

STACK_SQL_PATHS: tuple[Path, ...] = (
    ROOT / "database" / "architecture" / "storage" / "storage.sql",
    ROOT / "database" / "user_data" / "tables" / "user_data_tables.sql",
    ROOT / "database" / "hardware_catalog" / "tables" / "hardware_catalog_tables.sql",
    ROOT / "database" / "software_catalog" / "tables" / "software_catalog_tables.sql",
    ROOT / "database" / "indexing" / "access" / "indexes.sql",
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

UNEXERCISED_CAPABILITIES: tuple[dict[str, Any], ...] = (
    {
        "capability_id": "UNEXERCISED-LIVE-POSTGRESQL16-SERVER",
        "area": "verify_db_search_index.run_live against live PostgreSQL 16+",
        "verified_offline": False,
        "detail": (
            "Live PostgreSQL 16+ server execution (pg_trgm and btree_gin extension installation, "
            "PostgreSQL normalize(..., NFKC) and [[:punct:][:space:]]+ execution, server-side "
            "FORCE ROW LEVEL SECURITY enforcement, and pg_indexes catalog checks) is unexercised "
            "in offline mode because UAD_TEST_PG_CONTAINER and UAD_TEST_PG_DSN are unset."
        ),
        "evidence_ref": "database/search/index/verify_db_search_index.py",
        "contract_keyword": "UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-TRIGRAM-GIN-INDEX-PLANS",
        "area": "PostgreSQL pg_trgm / btree_gin query planner index selection",
        "verified_offline": False,
        "detail": (
            "Live PostgreSQL planner selection proving GIN trigram index scans on vendor/package "
            "aliases and leading tenant_id btree_gin scans on user_data is replaced offline by "
            "SQLite functional evaluation and DDL inspection."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-11-search-index.md",
        "contract_keyword": "via the trigram indexes (asserted live)",
    },
    {
        "capability_id": "UNEXERCISED-PGSQL-REGEX-VS-PYTHON-EDGE-CASES",
        "area": "Rare Unicode symbols and uncomposed combining marks across regex engines",
        "verified_offline": False,
        "detail": (
            "Potential divergence between PostgreSQL POSIX [[:punct:][:space:]] and Python's "
            "ASCII punctuation regex on rare Unicode symbols or uncomposed combining marks "
            "outside ASCII, full-width, ligature, and tested non-ASCII fixtures is unexercised."
        ),
        "evidence_ref": "docs/architecture/contracts/e13-12-search-query.md",
        "contract_keyword": "rare symbols and uncomposed combining marks",
    },
    {
        "capability_id": "UNEXERCISED-RUNTIME-CONSENT-OPT-IN-GATE",
        "area": "Runtime opt-in transition from passive discovery to compute participation",
        "verified_offline": False,
        "detail": (
            "Three-collection schema isolation and user_data.consent_events purpose separation "
            "are verified in DDL; live runtime consent enforcement before compute participation "
            "lies outside search-index scope."
        ),
        "evidence_ref": "prompts/work-items/UAD-E14-WP11-T01-ST02.md",
        "contract_keyword": "Passive discovery requires a separate opt-in",
    },
)


def _load_t01_verifier(
    source: str | None = None,
    name: str = "verify_db_search_index_st02_1062",
) -> Any:
    """Load parent T01 verify_db_search_index.py registering sys.modules before exec_module."""
    if source is None and name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, VERIFY_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot build module spec for {VERIFY_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    if source is None:
        spec.loader.exec_module(mod)
    else:
        mod.__file__ = str(VERIFY_PATH)
        exec(compile(source, str(VERIFY_PATH), "exec"), mod.__dict__)
    return mod


v = _load_t01_verifier()

FORWARD_SQL: str = FORWARD_PATH.read_text(encoding="utf-8")
ROLLBACK_SQL: str = ROLLBACK_PATH.read_text(encoding="utf-8")
PARENT_FIXTURE: dict[str, Any] = v.load(PARENT_FIXTURE_PATH)
CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC: str = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")

CASES_DATA: dict[str, Any] = json.loads(CASES_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA: dict[str, Any] = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))

NORMALIZATION_CASES: list[dict[str, Any]] = CASES_DATA["normalization_cases"]
SEARCH_CASES: list[dict[str, Any]] = CASES_DATA["cases"]
CONTROLS: list[dict[str, Any]] = CONTROLS_DATA["controls"]

TENANT_ISOLATION_CONTROLS = [c for c in CONTROLS if c["kind"] == "tenant_isolation_negative"]
NORMALIZATION_CONTROLS = [c for c in CONTROLS if c["kind"] == "normalization_negative"]
DDL_MUTATION_CONTROLS = [c for c in CONTROLS if c["kind"] == "ddl_mutation"]
PLANE_BOUNDARY_CONTROLS = [c for c in CONTROLS if c["kind"] == "plane_boundary_negative"]


def _strip_comments(sql: str) -> str:
    return re.sub(r"--[^\n]*", "", sql)


def _find_forbidden_keys(obj: Any, forbidden: set[str]) -> list[str]:
    hits: list[str] = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            if key in forbidden:
                hits.append(key)
            hits.extend(_find_forbidden_keys(value, forbidden))
    elif isinstance(obj, list):
        for item in obj:
            hits.extend(_find_forbidden_keys(item, forbidden))
    return hits


def _sql_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


@contextlib.contextmanager
def _offline_guard() -> Iterator[None]:
    """Fail immediately if any code path attempts live network or subprocess calls."""
    with (
        unittest.mock.patch.object(
            socket, "socket", side_effect=AssertionError("offline-only: socket forbidden")
        ),
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline-only: network connections forbidden"),
        ),
        unittest.mock.patch.object(
            urllib.request,
            "urlopen",
            side_effect=AssertionError("offline-only: urllib.request.urlopen forbidden"),
        ),
        unittest.mock.patch.object(
            subprocess, "Popen", side_effect=AssertionError("offline-only: subprocess.Popen forbidden")
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("offline-only: subprocess.run forbidden")
        ),
    ):
        yield


@pytest.fixture(autouse=True)
def _forbid_network_and_subprocesses() -> Iterator[None]:
    """Guarantee every test in this suite runs 100% offline."""
    with _offline_guard():
        yield


def _create_search_sqlite_connection(seed: dict[str, Any] | None = None) -> sqlite3.Connection:
    """Create an in-memory SQLite database mirroring all three search schemas."""
    conn = sqlite3.connect(":memory:")
    conn.create_function("normalize_search_text", 1, v.normalize_search_text_py)
    conn.execute("ATTACH DATABASE ':memory:' AS hardware_catalog")
    conn.execute("ATTACH DATABASE ':memory:' AS software_catalog")
    conn.execute("ATTACH DATABASE ':memory:' AS user_data")

    conn.executescript(
        """
        CREATE TABLE hardware_catalog.vendors (
            vendor_id TEXT PRIMARY KEY,
            name TEXT NOT NULL UNIQUE,
            evidence TEXT NOT NULL
        );
        CREATE TABLE hardware_catalog.products (
            product_id TEXT PRIMARY KEY,
            vendor_id TEXT NOT NULL,
            category TEXT NOT NULL,
            title TEXT NOT NULL,
            evidence TEXT NOT NULL
        );
        CREATE TABLE hardware_catalog.aliases (
            alias_id TEXT PRIMARY KEY,
            product_id TEXT NOT NULL,
            vendor_id TEXT NOT NULL,
            alias TEXT NOT NULL,
            evidence TEXT NOT NULL
        );
        CREATE TABLE hardware_catalog.identifiers (
            identifier_id TEXT PRIMARY KEY,
            product_id TEXT NULL,
            revision_id TEXT NULL,
            namespace TEXT NOT NULL,
            value TEXT NOT NULL,
            evidence TEXT NOT NULL
        );
        CREATE TABLE software_catalog.software_products (
            product_id TEXT PRIMARY KEY,
            publisher TEXT NOT NULL,
            product_name TEXT NOT NULL,
            family TEXT NULL,
            source_id TEXT NOT NULL,
            source_record_id TEXT NOT NULL
        );
        CREATE TABLE software_catalog.software_product_aliases (
            product_id TEXT NOT NULL,
            ecosystem TEXT NOT NULL,
            alias TEXT NOT NULL,
            PRIMARY KEY (product_id, ecosystem, alias)
        );
        CREATE TABLE software_catalog.software_editions (
            edition_id TEXT PRIMARY KEY,
            product_id TEXT NOT NULL,
            edition_name TEXT NOT NULL,
            source_id TEXT NOT NULL,
            source_record_id TEXT NOT NULL
        );
        CREATE TABLE software_catalog.software_release_versions (
            release_id TEXT PRIMARY KEY,
            edition_id TEXT NOT NULL,
            version TEXT NOT NULL,
            version_scheme TEXT NOT NULL,
            source_id TEXT NOT NULL,
            source_record_id TEXT NOT NULL
        );
        CREATE TABLE software_catalog.software_packages (
            package_id TEXT PRIMARY KEY,
            release_id TEXT NOT NULL,
            package_type TEXT NOT NULL,
            namespace TEXT NULL,
            name TEXT NOT NULL,
            version TEXT NULL,
            canonical_purl TEXT NOT NULL UNIQUE,
            source_id TEXT NOT NULL,
            source_record_id TEXT NOT NULL
        );
        CREATE TABLE user_data.tenants (
            tenant_id TEXT PRIMARY KEY
        );
        CREATE TABLE user_data.devices (
            device_id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL
        );
        CREATE TABLE user_data.device_identifiers (
            row_id TEXT NULL,
            tenant_id TEXT NOT NULL,
            device_id TEXT NOT NULL,
            namespace TEXT NOT NULL,
            identifier TEXT NOT NULL,
            source_id TEXT NOT NULL,
            first_seen_at TEXT NOT NULL,
            PRIMARY KEY (tenant_id, namespace, identifier)
        );
        CREATE TABLE user_data.software_installations (
            installation_id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            device_id TEXT NOT NULL,
            envelope_id TEXT NOT NULL,
            source_id TEXT NOT NULL,
            source_record_id TEXT NOT NULL,
            ingested_at TEXT NOT NULL,
            collector_version TEXT NOT NULL,
            schema_version TEXT NOT NULL,
            normalized_value TEXT NOT NULL
        );
        CREATE TABLE user_data.device_variables (
            variable_event_id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            device_id TEXT NOT NULL,
            name TEXT NOT NULL,
            value TEXT NOT NULL,
            envelope_id TEXT NOT NULL,
            ingested_at TEXT NOT NULL
        );
        """
    )

    if seed is not None:
        hw = seed["hardware_catalog"]
        sw = seed["software_catalog"]
        ud = seed["user_data"]
        with conn:
            conn.executemany(
                "INSERT INTO hardware_catalog.vendors VALUES (?, ?, ?)",
                [(r["vendor_id"], r["name"], json.dumps(r["evidence"])) for r in hw["vendors"]],
            )
            conn.executemany(
                "INSERT INTO hardware_catalog.products VALUES (?, ?, ?, ?, ?)",
                [
                    (r["product_id"], r["vendor_id"], r["category"], r["title"], json.dumps(r["evidence"]))
                    for r in hw["products"]
                ],
            )
            conn.executemany(
                "INSERT INTO hardware_catalog.aliases VALUES (?, ?, ?, ?, ?)",
                [
                    (r["alias_id"], r["product_id"], r["vendor_id"], r["alias"], json.dumps(r["evidence"]))
                    for r in hw["aliases"]
                ],
            )
            conn.executemany(
                "INSERT INTO hardware_catalog.identifiers VALUES (?, ?, ?, ?, ?, ?)",
                [
                    (
                        r["identifier_id"],
                        r["product_id"],
                        r["revision_id"],
                        r["namespace"],
                        r["value"],
                        json.dumps(r["evidence"]),
                    )
                    for r in hw["identifiers"]
                ],
            )
            conn.executemany(
                "INSERT INTO software_catalog.software_products VALUES (?, ?, ?, ?, ?, ?)",
                [
                    (
                        r["product_id"],
                        r["publisher"],
                        r["product_name"],
                        r["family"],
                        r["source_id"],
                        r["source_record_id"],
                    )
                    for r in sw["software_products"]
                ],
            )
            conn.executemany(
                "INSERT INTO software_catalog.software_product_aliases VALUES (?, ?, ?)",
                [(r["product_id"], r["ecosystem"], r["alias"]) for r in sw["software_product_aliases"]],
            )
            conn.executemany(
                "INSERT INTO software_catalog.software_packages VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    (
                        r["package_id"],
                        r["release_id"],
                        r["package_type"],
                        r["namespace"],
                        r["name"],
                        r["version"],
                        r["canonical_purl"],
                        r["source_id"],
                        r["source_record_id"],
                    )
                    for r in sw["software_packages"]
                ],
            )
            conn.executemany(
                "INSERT INTO user_data.tenants VALUES (?)",
                [(r["tenant_id"],) for r in ud["tenants"]],
            )
            conn.executemany(
                "INSERT INTO user_data.devices VALUES (?, ?)",
                [(r["device_id"], r["tenant_id"]) for r in ud["devices"]],
            )
            conn.executemany(
                "INSERT INTO user_data.device_identifiers VALUES (?, ?, ?, ?, ?, ?, ?)",
                [
                    (
                        r["row_id"],
                        r["tenant_id"],
                        r["device_id"],
                        r["namespace"],
                        r["identifier"],
                        r["source_id"],
                        r["first_seen_at"],
                    )
                    for r in ud["device_identifiers"]
                ],
            )
            conn.executemany(
                "INSERT INTO user_data.software_installations VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    (
                        r["installation_id"],
                        r["tenant_id"],
                        r["device_id"],
                        r["envelope_id"],
                        r["source_id"],
                        r["source_record_id"],
                        r["ingested_at"],
                        r["collector_version"],
                        r["schema_version"],
                        json.dumps(r["normalized_value"]),
                    )
                    for r in ud["software_installations"]
                ],
            )
            conn.executemany(
                "INSERT INTO user_data.device_variables VALUES (?, ?, ?, ?, ?, ?, ?)",
                [
                    (
                        r["variable_event_id"],
                        r["tenant_id"],
                        r["device_id"],
                        r["name"],
                        json.dumps(r["value"]),
                        r["envelope_id"],
                        r["ingested_at"],
                    )
                    for r in ud["device_variables"]
                ],
            )
    return conn


class SqliteSearchCatalogEngine:
    """SQLite-backed offline search engine mirroring all 11 E14-11 search indexes."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn

    def search(
        self,
        plane: str,
        table: str,
        session_tenant_id: str | None,
        query: dict[str, Any],
    ) -> list[dict[str, Any]]:
        if plane == "user_data":
            return self._query_user_data(table, session_tenant_id, query)
        if plane == "hardware_catalog":
            return self._query_hardware_catalog(table, query)
        if plane == "software_catalog":
            return self._query_software_catalog(table, query)
        raise ValueError(f"Unknown plane: {plane!r}")

    def _query_user_data(
        self,
        table: str,
        session_tenant_id: str | None,
        query: dict[str, Any],
    ) -> list[dict[str, Any]]:
        # FORCE ROW LEVEL SECURITY fails closed when uad.tenant_id is unset or blank.
        if not session_tenant_id:
            return []

        kind = query["kind"]
        if table == "device_identifiers" and kind == "normalized_substring":
            needle = v.normalize_search_text_py(query["term"])
            rows = self.conn.execute(
                """
                SELECT row_id, tenant_id, normalize_search_text(identifier) AS norm_val
                FROM user_data.device_identifiers
                WHERE tenant_id = ?
                  AND instr(normalize_search_text(identifier), ?) > 0
                """,
                (session_tenant_id, needle),
            ).fetchall()
            return [{"row_id": r[0], "tenant_id": r[1], "normalized": r[2]} for r in rows]

        if table == "software_installations" and kind == "normalized_substring":
            needle = v.normalize_search_text_py(query["term"])
            rows = self.conn.execute(
                """
                SELECT installation_id,
                       tenant_id,
                       normalize_search_text(
                           coalesce(
                               json_extract(normalized_value, '$.name'),
                               json_extract(normalized_value, '$.field_name'),
                               ''
                           )
                       ) AS norm_val
                FROM user_data.software_installations
                WHERE tenant_id = ?
                  AND instr(
                      normalize_search_text(
                          coalesce(
                              json_extract(normalized_value, '$.name'),
                              json_extract(normalized_value, '$.field_name'),
                              ''
                          )
                      ),
                      ?
                  ) > 0
                """,
                (session_tenant_id, needle),
            ).fetchall()
            return [{"row_id": r[0], "tenant_id": r[1], "normalized": r[2]} for r in rows]

        if table == "device_variables" and kind == "exact_variable_name":
            rows = self.conn.execute(
                """
                SELECT variable_event_id, tenant_id
                FROM user_data.device_variables
                WHERE tenant_id = ? AND name = ?
                """,
                (session_tenant_id, query["name"]),
            ).fetchall()
            return [{"row_id": r[0], "tenant_id": r[1]} for r in rows]

        raise ValueError(f"Unsupported user_data query {kind!r} on {table!r}")

    def _query_hardware_catalog(self, table: str, query: dict[str, Any]) -> list[dict[str, Any]]:
        kind = query["kind"]
        if kind == "normalized_substring":
            needle = v.normalize_search_text_py(query["term"])
            col_spec = {
                "vendors": ("vendor_id", "name"),
                "products": ("product_id", "title"),
                "aliases": ("alias_id", "alias"),
            }
            id_col, text_col = col_spec[table]
            rows = self.conn.execute(
                f"""
                SELECT {id_col}, normalize_search_text({text_col}) AS norm_val
                FROM hardware_catalog.{table}
                WHERE instr(normalize_search_text({text_col}), ?) > 0
                """,
                (needle,),
            ).fetchall()
            return [{"row_id": r[0], "normalized": r[1]} for r in rows]

        if table == "identifiers" and kind == "hw_identifier":
            rows = self.conn.execute(
                """
                SELECT identifier_id
                FROM hardware_catalog.identifiers
                WHERE namespace = ? AND lower(value) = lower(?)
                """,
                (query["namespace"], query["value"]),
            ).fetchall()
            return [{"row_id": r[0]} for r in rows]

        raise ValueError(f"Unsupported hardware_catalog query {kind!r} on {table!r}")

    def _query_software_catalog(self, table: str, query: dict[str, Any]) -> list[dict[str, Any]]:
        kind = query["kind"]
        if kind == "normalized_substring":
            needle = v.normalize_search_text_py(query["term"])
            if table == "software_products":
                sql = """
                    SELECT product_id,
                           normalize_search_text(publisher || ' ' || product_name || ' ' || coalesce(family, '')) AS norm_val
                    FROM software_catalog.software_products
                    WHERE instr(
                        normalize_search_text(publisher || ' ' || product_name || ' ' || coalesce(family, '')),
                        ?
                    ) > 0
                """
            elif table == "software_product_aliases":
                sql = """
                    SELECT product_id || ':' || ecosystem,
                           normalize_search_text(alias) AS norm_val
                    FROM software_catalog.software_product_aliases
                    WHERE instr(normalize_search_text(alias), ?) > 0
                """
            elif table == "software_packages":
                sql = """
                    SELECT package_id,
                           normalize_search_text(coalesce(namespace, '') || ' ' || name) AS norm_val
                    FROM software_catalog.software_packages
                    WHERE instr(normalize_search_text(coalesce(namespace, '') || ' ' || name), ?) > 0
                """
            else:
                raise ValueError(f"Unsupported software_catalog table {table!r}")
            rows = self.conn.execute(sql, (needle,)).fetchall()
            return [{"row_id": r[0], "normalized": r[1]} for r in rows]

        if table == "software_packages" and kind == "sw_package_identifier":
            rows = self.conn.execute(
                """
                SELECT package_id
                FROM software_catalog.software_packages
                WHERE package_type = ? AND name = ?
                """,
                (query["package_type"], query["name"]),
            ).fetchall()
            return [{"row_id": r[0]} for r in rows]

        raise ValueError(f"Unsupported software_catalog query {kind!r} on {table!r}")


class _SqliteLiveSearchDb:
    """Offline SQLite-backed PostgreSQL 16 test double for verify_db_search_index.run_live."""

    def __init__(self, *, regression: dict[str, Any] | None = None) -> None:
        self.conn = _create_search_sqlite_connection()
        self.regression = regression or {}
        self.extensions: set[str] = set()
        self.functions: set[str] = set()
        self.indexes: set[str] = set()
        self.stack_applied: int = 0
        self.rollback_count: int = 0
        self.active_tenant: str = ""

    def close(self) -> None:
        self.conn.close()

    def _substitute_psql_vars(self, sql: str, variables: dict[str, Any]) -> str:
        def repl(match: re.Match[str]) -> str:
            var_name = match.group(1)
            return _sql_quote(str(variables[var_name]))

        return re.sub(r":'(\w+)'", repl, sql)

    def run(self, sql: str, single_transaction: bool = False, **variables: Any) -> str:
        rendered = self._substitute_psql_vars(sql, variables)
        stripped = rendered.strip()

        if "CREATE SCHEMA user_data" in rendered or "CREATE TABLE user_data.device_identifiers" in rendered or "CREATE TABLE hardware_catalog.vendors" in rendered or "CREATE TABLE software_catalog.software_products" in rendered or "CREATE INDEX observations_tenant_device_observed_idx" in rendered:
            self.stack_applied += 1
            return ""

        if "CREATE FUNCTION hardware_catalog.normalize_search_text" in rendered:
            for ext in re.findall(r"CREATE EXTENSION IF NOT EXISTS (\w+);", rendered):
                if self.regression.get("drop_extension") != ext:
                    self.extensions.add(ext)
            for schema in re.findall(r"CREATE FUNCTION (\w+)\.normalize_search_text", rendered):
                self.functions.add(f"{schema}.normalize_search_text")
            for name, _, _ in v.indexes_in(rendered):
                self.indexes.add(name)
            return ""

        if "DROP INDEX IF EXISTS user_data.device_variables_search_identifier_idx;" in rendered:
            self.rollback_count += 1
            for name in re.findall(r"DROP INDEX IF EXISTS \w+\.(\w+);", rendered):
                if self.regression.get("keep_index_on_rollback") != name:
                    self.indexes.discard(name)
            for schema in re.findall(r"DROP FUNCTION IF EXISTS (\w+)\.normalize_search_text\(text\);", rendered):
                self.functions.discard(f"{schema}.normalize_search_text")
            return ""

        if "FROM pg_extension" in stripped:
            return str(len(self.extensions))

        if "hardware_catalog.normalize_search_text(" in stripped and "FROM " not in stripped:
            m = re.search(r"hardware_catalog\.normalize_search_text\((.*)\),\s*software_catalog", stripped, re.S)
            assert m is not None, stripped
            raw_literal = m.group(1)
            val = self.conn.execute(f"SELECT {raw_literal}").fetchone()[0]
            norm = v.normalize_search_text_py(val)
            if self.regression.get("mangle_locale") and not norm.isascii():
                norm = norm.lower()
            return f"{norm}|{norm}|{norm}"

        if "INSERT INTO user_data.tenants" in stripped:
            # Execute the three INSERT statements directly against SQLite.
            sql_fixed = stripped.replace("now()", "'2026-01-01T00:00:00Z'")
            for stmt in [s.strip() for s in sql_fixed.split(";") if s.strip()]:
                self.conn.execute(stmt)
            self.conn.commit()
            return ""

        if "set_config('uad.tenant_id'" in stripped:
            m_tenant = re.search(r"set_config\('uad\.tenant_id',\s*'([^']*)',\s*true\)", stripped)
            assert m_tenant is not None, stripped
            self.active_tenant = m_tenant.group(1)
            m_like = re.search(r"LIKE\s+'([^']+)'", stripped)
            assert m_like is not None, stripped
            pattern = m_like.group(1)
            if not self.active_tenant and not self.regression.get("leak_unset_tenant"):
                return "0"
            if self.regression.get("leak_unset_tenant") and not self.active_tenant:
                cnt = self.conn.execute(
                    "SELECT count(*) FROM user_data.device_identifiers WHERE normalize_search_text(identifier) LIKE ?",
                    (pattern,),
                ).fetchone()[0]
                return str(cnt)
            cnt = self.conn.execute(
                """
                SELECT count(*) FROM user_data.device_identifiers
                WHERE tenant_id = ? AND normalize_search_text(identifier) LIKE ?
                """,
                (self.active_tenant, pattern),
            ).fetchone()[0]
            return str(cnt)

        if "INSERT INTO hardware_catalog.vendors" in stripped:
            if self.regression.get("break_vendor_match"):
                return "0"
            parts = [s.strip() for s in stripped.split(";") if s.strip()]
            self.conn.execute(parts[0])
            self.conn.commit()
            select_sql = parts[1].replace("hardware_catalog.normalize_search_text(", "normalize_search_text(")
            return str(self.conn.execute(select_sql).fetchone()[0])

        if "INSERT INTO software_catalog.software_products" in stripped:
            if self.regression.get("break_package_match"):
                return "0"
            parts = [s.strip() for s in stripped.split(";") if s.strip()]
            # Populate deterministic UUIDs since SQLite has no DEFAULT gen_random_uuid().
            prod_id = "00000000-0000-4000-8000-102400000001"
            ed_id = "00000000-0000-4000-8000-102400000002"
            rel_id = "00000000-0000-4000-8000-102400000003"
            pkg_id = "00000000-0000-4000-8000-102400000004"
            self.conn.execute(
                "INSERT INTO software_catalog.software_products VALUES (?, 'SyntheticPub', 'SearchProduct', NULL, 'synthetic-source', 'search-0001')",
                (prod_id,),
            )
            self.conn.execute(
                "INSERT INTO software_catalog.software_editions SELECT ?, product_id, 'community', 'synthetic-source', 'search-0002' FROM software_catalog.software_products WHERE product_name = 'SearchProduct'",
                (ed_id,),
            )
            self.conn.execute(
                "INSERT INTO software_catalog.software_release_versions SELECT ?, edition_id, '1.0.0', 'semver', 'synthetic-source', 'search-0003' FROM software_catalog.software_editions WHERE edition_name = 'community'",
                (rel_id,),
            )
            self.conn.execute(
                "INSERT INTO software_catalog.software_packages SELECT ?, release_id, 'generic', NULL, 'C++ Toolkit', '1.0.0', 'pkg:generic/cpp-toolkit@1.0.0', 'synthetic-source', 'search-0004' FROM software_catalog.software_release_versions WHERE version = '1.0.0'",
                (pkg_id,),
            )
            self.conn.commit()
            select_sql = parts[-1].replace("software_catalog.normalize_search_text(", "normalize_search_text(")
            return str(self.conn.execute(select_sql).fetchone()[0])

        if "FROM pg_indexes" in stripped:
            return "\n".join(sorted(self.indexes))

        raise AssertionError(f"Unexpected SQL in _SqliteLiveSearchDb: {stripped}")


class _SqliteLiveSearchAdmin:
    """Offline admin adapter for verify_db_search_index.run_live."""

    def __init__(
        self,
        *,
        server_version_num: int = 160016,
        regression: dict[str, Any] | None = None,
    ) -> None:
        self.server_version_num = server_version_num
        self.regression = regression
        self.created_dbs: list[str] = []
        self.dropped_dbs: list[str] = []
        self.last_db: _SqliteLiveSearchDb | None = None

    def run(self, sql: str) -> str:
        stripped = sql.strip()
        if stripped == "SHOW server_version_num;":
            return str(self.server_version_num)
        m_create = re.match(r'CREATE DATABASE "([^"]+)";', stripped)
        if m_create:
            self.created_dbs.append(m_create.group(1))
            return ""
        m_drop = re.match(r'DROP DATABASE IF EXISTS "([^"]+)";', stripped)
        if m_drop:
            self.dropped_dbs.append(m_drop.group(1))
            if self.last_db is not None:
                self.last_db.close()
            return ""
        raise AssertionError(f"Unexpected admin SQL: {stripped}")

    def on(self, dbname: str) -> _SqliteLiveSearchDb:
        assert dbname.startswith("uad_search_")
        self.last_db = _SqliteLiveSearchDb(regression=self.regression)
        return self.last_db


@pytest.fixture(scope="module")
def seeded_engine() -> Iterator[SqliteSearchCatalogEngine]:
    conn = _create_search_sqlite_connection(CASES_DATA["seed"])
    try:
        yield SqliteSearchCatalogEngine(conn)
    finally:
        conn.close()


# --- 1. Layout, stdlib-only purity, sys.modules, and synthetic hygiene -----


def test_artifacts_layout_stdlib_only_and_synthetic_hygiene() -> None:
    """Verify ST02/T01/ST01 artifacts, zero db/__init__.py, stdlib purity, and synthetic markers."""
    assert sys.version_info >= (3, 12)
    for path in (
        VERIFY_PATH,
        PARENT_TEST_PATH,
        FORWARD_PATH,
        ROLLBACK_PATH,
        PARENT_FIXTURE_PATH,
        VERIFY_STORAGE_PATH,
        CASES_PATH,
        CONTROLS_PATH,
        README_PATH,
        ST01_TEST_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        T01_PROMPT_PATH,
        ST01_PROMPT_PATH,
        ST02_PROMPT_PATH,
        *STACK_SQL_PATHS,
    ):
        assert path.is_file(), f"Missing required artifact: {path}"

    assert not (ROOT / "db").exists()
    for no_init_dir in (
        ROOT / "tests" / "contracts",
        FIXTURE_DIR,
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        if no_init_dir.exists():
            assert not (no_init_dir / "__init__.py").exists(), no_init_dir

    # Globally unique basenames for contract suite and parent T01 files.
    for fname, expected_path in (
        (Path(__file__).name, Path(__file__).resolve()),
        ("verify_db_search_index.py", VERIFY_PATH.resolve()),
        ("test_db_search_index.py", PARENT_TEST_PATH.resolve()),
    ):
        matches = [p.resolve() for p in ROOT.rglob(fname) if ".git" not in p.parts]
        assert matches == [expected_path], matches

    # AST-verify stdlib-only imports and sys.modules registration before exec_module.
    stdlib_names = sys.stdlib_module_names
    for py_path, allowed_extra in (
        (Path(__file__), {"pytest"}),
        (VERIFY_PATH, set()),
        (VERIFY_STORAGE_PATH, set()),
    ):
        tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module is not None:
                imported.add(node.module.split(".")[0])
        assert not (imported & FORBIDDEN_RUNTIME_IMPORTS), (py_path, imported & FORBIDDEN_RUNTIME_IMPORTS)
        disallowed = imported - stdlib_names - allowed_extra
        assert not disallowed, (py_path, disallowed)

    loaded = _load_t01_verifier()
    assert "verify_db_search_index_st02_1062" in sys.modules
    assert sys.modules["verify_db_search_index_st02_1062"] is loaded

    # Secret lint and synthetic markers across fixtures.
    for path in (PARENT_FIXTURE_PATH, CASES_PATH, CONTROLS_PATH, README_PATH):
        text = path.read_text(encoding="utf-8")
        for pat in SECRET_PATTERNS:
            assert not pat.search(text), (path, pat.pattern)

    for payload in (CASES_DATA, CONTROLS_DATA):
        assert payload["contract"] == "uad.e14.search.index"
        assert payload["contract_version"] == "1.0.0"
        assert payload["issue"] == SIBLING_ISSUE_NUMBER
        assert payload["work_item"] == SIBLING_WORK_ITEM_ID
        assert payload["parent_work_item"] == PARENT_WORK_ITEM_ID
        assert payload["synthetic"] is True
        assert payload["synthetic_only"] is True
        assert payload["contains_real_pii_or_serials"] is False


# --- 2. Contract alignment, upstream DDL columns, and three collections ----


def test_contract_doc_prompts_and_upstream_ddl_alignment() -> None:
    """Verify contract doc, prompts, upstream stack columns, and RLS/three-collection rules."""
    t01_prompt = T01_PROMPT_PATH.read_text(encoding="utf-8")
    st02_prompt = ST02_PROMPT_PATH.read_text(encoding="utf-8")
    assert "docs/architecture/contracts/e14-11-search-index.md" in t01_prompt
    assert PACKAGE_INVARIANT in st02_prompt
    assert "tests/contracts/uad/e14/search/index/" in st02_prompt

    assert "`db/search/index/`" in CONTRACT_DOC
    assert "`database/search/index/`" in CONTRACT_DOC
    assert "normalize_search_text" in CONTRACT_DOC
    assert "FORCE ROW LEVEL SECURITY" in CONTRACT_DOC
    assert "independent `user_data`, `hardware_catalog`, and `software_catalog` schemas" in THREE_COLLECTIONS_DOC
    for index_name in v.EXPECTED_INDEXES:
        assert f"`{index_name}`" in CONTRACT_DOC, index_name

    # Verify every indexed table and column referenced in search_index.sql exists in upstream stack DDL.
    stack_sql = "\n".join(_strip_comments(p.read_text(encoding="utf-8")) for p in STACK_SQL_PATHS)
    expected_columns_by_table = {
        ("hardware_catalog", "vendors"): {"vendor_id", "name"},
        ("hardware_catalog", "products"): {"product_id", "title"},
        ("hardware_catalog", "aliases"): {"alias_id", "alias"},
        ("hardware_catalog", "identifiers"): {"identifier_id", "namespace", "value"},
        ("software_catalog", "software_products"): {"product_id", "publisher", "product_name", "family"},
        ("software_catalog", "software_product_aliases"): {"product_id", "ecosystem", "alias"},
        ("software_catalog", "software_packages"): {"package_id", "package_type", "namespace", "name"},
        ("user_data", "device_identifiers"): {"tenant_id", "identifier"},
        ("user_data", "software_installations"): {"tenant_id", "normalized_value"},
        ("user_data", "device_variables"): {"tenant_id", "name"},
    }
    for (schema, table), cols in expected_columns_by_table.items():
        m_tbl = re.search(rf"CREATE TABLE {schema}\.{table}\s*\((.*?)\n\);", stack_sql, re.S)
        assert m_tbl is not None, f"Missing upstream table {schema}.{table}"
        body = m_tbl.group(1)
        for col in cols:
            assert re.search(rf"^\s*{re.escape(col)}\s+", body, re.M), (
                f"Column {col} missing from {schema}.{table}"
            )

    # Upstream user_data tables enforce FORCE ROW LEVEL SECURITY and separate consent purposes.
    user_data_sql = (ROOT / "database" / "user_data" / "tables" / "user_data_tables.sql").read_text(
        encoding="utf-8"
    )
    assert "'device_identifiers', 'device_variables', 'software_installations'" in user_data_sql
    assert "'passive_discovery', 'compute_participation'" in user_data_sql
    assert "ALTER TABLE user_data.%I FORCE ROW LEVEL SECURITY" in user_data_sql

    # Catalog event trigger and unit-key CHECK remain intact in upstream DDL; search DDL adds no columns/FKs.
    hw_sql = (ROOT / "database" / "hardware_catalog" / "tables" / "hardware_catalog_tables.sql").read_text(
        encoding="utf-8"
    )
    assert "CREATE EVENT TRIGGER hardware_catalog_no_unit_columns" in hw_sql
    clean_fwd = _strip_comments(FORWARD_SQL)
    assert "CREATE TABLE" not in clean_fwd
    assert "ALTER TABLE" not in clean_fwd
    assert "REFERENCES " not in clean_fwd


def test_normalization_sql_functions_identical_and_locale_independent() -> None:
    """Verify all three schemas define identical IMMUTABLE PARALLEL SAFE SQL normalizers."""
    fn_bodies = re.findall(
        r"CREATE FUNCTION (hardware_catalog|software_catalog|user_data)\.normalize_search_text"
        r"\(input text\) RETURNS text\s+LANGUAGE sql IMMUTABLE PARALLEL SAFE AS \$\$(.*?)\$\$;",
        FORWARD_SQL,
        re.S,
    )
    assert [schema for schema, _ in fn_bodies] == [
        "hardware_catalog",
        "software_catalog",
        "user_data",
    ]
    normalized_bodies = {" ".join(body.split()) for _, body in fn_bodies}
    assert len(normalized_bodies) == 1
    body_sql = next(iter(normalized_bodies))
    assert "normalize(coalesce(input, ''), NFKC)" in body_sql
    assert "'ABCDEFGHIJKLMNOPQRSTUVWXYZ'" in body_sql
    assert "'abcdefghijklmnopqrstuvwxyz'" in body_sql
    assert "'[]!\"#$%&''()*+,./:;<=>?@[\\\\^_`{|}~ -]+'" in body_sql
    assert "btrim(" in body_sql
    # Text normalizer must NOT use locale-dependent lower().
    assert "lower(" not in body_sql


# --- 3. Package-specific invariant: normalization + aliases + isolation ----


@pytest.mark.parametrize(
    "case",
    NORMALIZATION_CASES,
    ids=[c["case_id"] for c in NORMALIZATION_CASES],
)
def test_invariant_explicit_normalization_and_unsupported_locale_preservation(
    seeded_engine: SqliteSearchCatalogEngine,
    case: dict[str, Any],
) -> None:
    """Verify explicit normalization matches Python mirror and SQLite UDF without mangling locales."""
    py_out = v.normalize_search_text_py(case["input"])
    sql_out = seeded_engine.conn.execute(
        "SELECT normalize_search_text(?)", (case["input"],)
    ).fetchone()[0]
    assert py_out == sql_out == case["expected"], case["case_id"]

    # Non-ASCII letters/symbols must match NFKC preservation without Unicode lowercasing.
    nfkc = unicodedata.normalize("NFKC", case["input"])
    for ch in nfkc:
        if ord(ch) > 127 and ch.isalpha():
            assert ch in sql_out, (case["case_id"], ch, sql_out)


@pytest.mark.parametrize("case", SEARCH_CASES, ids=[c["name"] for c in SEARCH_CASES])
def test_invariant_vendor_package_aliases_and_tenant_isolation_via_sqlite(
    seeded_engine: SqliteSearchCatalogEngine,
    case: dict[str, Any],
) -> None:
    """Execute every ST01 search case against real SQLite SQL queries and verify index mapping."""
    index_name = case["index"]
    assert index_name in v.EXPECTED_INDEXES, index_name
    assert v.EXPECTED_INDEXES[index_name] == (case["plane"], case["table"])

    results = seeded_engine.search(
        plane=case["plane"],
        table=case["table"],
        session_tenant_id=case["session_tenant_id"],
        query=case["query"],
    )
    expected = case["expected"]

    assert len(results) == expected["count"], case["name"]
    assert [r["row_id"] for r in results] == expected["row_ids"], case["name"]
    if "tenant_ids" in expected:
        assert sorted({r["tenant_id"] for r in results}) == sorted(expected["tenant_ids"]), case["name"]
    if "normalized_values" in expected:
        assert sorted({r["normalized"] for r in results}) == sorted(expected["normalized_values"]), case["name"]


def test_invariant_shared_catalog_visibility_independent_of_tenant_context(
    seeded_engine: SqliteSearchCatalogEngine,
) -> None:
    """Verify shared hardware/software catalog alias lookups stay identical across tenant contexts."""
    ids = CASES_DATA["ids"]
    for table, term, expected_ids in (
        ("vendors", "c builder", ["uad-hw-ven:synthetic-cpp-builder"]),
        ("aliases", "c builder", ["uad-hw-als:synthetic-cpp-slash"]),
        ("aliases", "full‐width c", ["uad-hw-als:synthetic-fullwidth"]),
        ("aliases", "Über node", ["uad-hw-als:synthetic-uber-node"]),
    ):
        baseline = seeded_engine.search("hardware_catalog", table, None, {"kind": "normalized_substring", "term": term})
        assert [r["row_id"] for r in baseline] == expected_ids
        for tid in (ids["tenant_alpha"], ids["tenant_beta"], ids["tenant_gamma"], ""):
            scoped = seeded_engine.search("hardware_catalog", table, tid, {"kind": "normalized_substring", "term": term})
            assert scoped == baseline

    for table, term, expected_ids in (
        ("software_product_aliases", "c workbench", ["00000000-0000-4000-8000-106100000401:generic"]),
        ("software_product_aliases", "apex toolkit", ["00000000-0000-4000-8000-106100000401:pypi"]),
        ("software_packages", "example ns c toolkit", [ids["sw_pkg_1"]]),
    ):
        baseline = seeded_engine.search("software_catalog", table, None, {"kind": "normalized_substring", "term": term})
        assert [r["row_id"] for r in baseline] == expected_ids
        for tid in (ids["tenant_alpha"], ids["tenant_beta"], ""):
            scoped = seeded_engine.search("software_catalog", table, tid, {"kind": "normalized_substring", "term": term})
            assert scoped == baseline


def test_parent_run_live_and_cli_verified_offline(tmp_path: Path) -> None:
    """Execute parent verify_db_search_index.run_live and main() offline via SQLite double."""
    assert v.check_static(FORWARD_SQL, ROLLBACK_SQL, PARENT_FIXTURE) == []
    assert v.main([]) == 0

    # Missing PG env under --live skips cleanly with exit 0.
    with unittest.mock.patch.object(v.base, "admin_from_env", return_value=None):
        assert v.main(["--live"]) == 0

    admin = _SqliteLiveSearchAdmin()
    logs: list[str] = []
    report = v.run_live(admin, log=logs.append)
    assert report["server_version"] == 160016
    assert report["normalization_checked"] == len(PARENT_FIXTURE["cases"])
    assert report["tenant_isolation"] == {"a": "1", "b": "1", "unset": "0"}
    assert report["vendor_match"] == "1"
    assert report["package_match"] == "1"
    assert report["new_indexes"] == sorted(v.EXPECTED_INDEXES)
    assert report["created_search_indexes"] == sorted(v.EXPECTED_INDEXES)
    assert admin.last_db is not None
    assert admin.last_db.stack_applied == len(v.STACK)
    assert admin.last_db.rollback_count == 2
    assert admin.last_db.indexes == set()
    assert admin.last_db.functions == set()
    assert admin.last_db.extensions == {"pg_trgm", "btree_gin"}
    assert admin.dropped_dbs == admin.created_dbs and len(admin.created_dbs) == 1
    assert len(logs) == 1 and "PASS search indexes:" in logs[0]

    with unittest.mock.patch.object(v.base, "admin_from_env", return_value=_SqliteLiveSearchAdmin()):
        assert v.main(["--live"]) == 0

    # Broken static forward SQL exits 1 before contacting admin_from_env.
    bad_fwd = tmp_path / "bad_search_index.sql"
    bad_fwd.write_text(FORWARD_SQL.replace("btree_gin", "pg_stat_statements"), encoding="utf-8")
    with (
        unittest.mock.patch.object(v, "FORWARD", bad_fwd),
        unittest.mock.patch.object(v.base, "admin_from_env", side_effect=AssertionError("must not call live")),
    ):
        assert v.main(["--live"]) == 1


# --- 4. Negative controls: ST01 controls + additional ST02 fail-closed -----


@pytest.mark.parametrize(
    "ctrl",
    TENANT_ISOLATION_CONTROLS,
    ids=[c["control_id"] for c in TENANT_ISOLATION_CONTROLS],
)
def test_negative_control_tenant_isolation_sqlite(
    seeded_engine: SqliteSearchCatalogEngine,
    ctrl: dict[str, Any],
) -> None:
    """Verify ST01 tenant isolation negative controls return 0 rows in SQLite engine."""
    results = seeded_engine.search(
        plane=ctrl["plane"],
        table=ctrl["table"],
        session_tenant_id=ctrl["session_tenant_id"],
        query=ctrl["query"],
    )
    assert len(results) == ctrl["expect"]["count"] == 0, ctrl["control_id"]
    assert results == ctrl["expect"]["row_ids"] == [], ctrl["control_id"]


@pytest.mark.parametrize(
    "ctrl",
    NORMALIZATION_CONTROLS,
    ids=[c["control_id"] for c in NORMALIZATION_CONTROLS],
)
def test_negative_control_normalization_and_unsupported_locale(
    seeded_engine: SqliteSearchCatalogEngine,
    ctrl: dict[str, Any],
) -> None:
    """Verify ST01 normalization negative controls never mangle unsupported locales or leave punctuation raw."""
    actual = seeded_engine.conn.execute(
        "SELECT normalize_search_text(?)", (ctrl["input"],)
    ).fetchone()[0]
    assert actual == v.normalize_search_text_py(ctrl["input"]) == ctrl["expected"], ctrl["control_id"]
    for forbidden in ctrl["forbidden_outputs"]:
        assert actual != forbidden, (ctrl["control_id"], actual, forbidden)


@pytest.mark.parametrize(
    "ctrl",
    DDL_MUTATION_CONTROLS,
    ids=[c["control_id"] for c in DDL_MUTATION_CONTROLS],
)
def test_negative_control_ddl_mutations(ctrl: dict[str, Any]) -> None:
    """Verify every ST01 DDL/rollback mutation is rejected by verify_db_search_index.check_static."""
    fwd = FORWARD_SQL
    rb = ROLLBACK_SQL
    if ctrl["target"] == "forward_sql":
        assert ctrl["replace_target"] in fwd, ctrl["control_id"]
        fwd = fwd.replace(ctrl["replace_target"], ctrl["replace_with"], 1)
    elif ctrl["target"] == "rollback_sql":
        assert ctrl["replace_target"] in rb, ctrl["control_id"]
        rb = rb.replace(ctrl["replace_target"], ctrl["replace_with"], 1)
    else:
        pytest.fail(f"Unknown mutation target: {ctrl['target']!r}")

    problems = v.check_static(fwd, rb, PARENT_FIXTURE)
    assert any(ctrl["expect_problem_substring"] in p for p in problems), (ctrl["control_id"], problems)


@pytest.mark.parametrize(
    "ctrl",
    PLANE_BOUNDARY_CONTROLS,
    ids=[c["control_id"] for c in PLANE_BOUNDARY_CONTROLS],
)
def test_negative_control_plane_boundary(ctrl: dict[str, Any]) -> None:
    """Verify catalog seed records and catalog indexes never carry unit-data keys."""
    forbidden = set(ctrl["forbidden_keys"])
    for plane in ("hardware_catalog", "software_catalog"):
        assert _find_forbidden_keys(CASES_DATA["seed"][plane], forbidden) == [], plane

    for index_name, (schema, _) in v.EXPECTED_INDEXES.items():
        if index_name not in v.USER_DATA_INDEXES:
            assert schema in ("hardware_catalog", "software_catalog")
            stmt = FORWARD_SQL.split(f"CREATE INDEX {index_name}")[1].split(";")[0]
            for key in forbidden:
                assert key not in stmt, (index_name, key)


@pytest.mark.parametrize(
    ("mutator_id", "forward_sql", "rollback_sql", "fixture", "expected_substr"),
    [
        (
            "NC-ST02-MISSING-PG-TRGM-EXT",
            FORWARD_SQL.replace("CREATE EXTENSION IF NOT EXISTS pg_trgm;\n", ""),
            ROLLBACK_SQL,
            PARENT_FIXTURE,
            "missing CREATE EXTENSION pg_trgm",
        ),
        (
            "NC-ST02-EXTRA-INDEX-REJECTED",
            FORWARD_SQL + "\nCREATE INDEX rogue_extra_idx ON hardware_catalog.vendors (name);\n",
            ROLLBACK_SQL,
            PARENT_FIXTURE,
            "unexpected index set",
        ),
        (
            "NC-ST02-DEVICE-VARIABLES-NOT-LEADING-TENANT",
            FORWARD_SQL.replace(
                "CREATE INDEX device_variables_search_identifier_idx ON user_data.device_variables\n    (tenant_id, name);",
                "CREATE INDEX device_variables_search_identifier_idx ON user_data.device_variables\n    (name, tenant_id);",
            ),
            ROLLBACK_SQL,
            PARENT_FIXTURE,
            "user_data index device_variables_search_identifier_idx must lead with tenant_id",
        ),
        (
            "NC-ST02-SW-CATALOG-INDEX-TOUCHES-TENANT",
            FORWARD_SQL.replace(
                "CREATE INDEX software_packages_search_identifier_idx ON software_catalog.software_packages\n    (package_type, name);",
                "CREATE INDEX software_packages_search_identifier_idx ON software_catalog.software_packages\n    (tenant_id, package_type, name);",
            ),
            ROLLBACK_SQL,
            PARENT_FIXTURE,
            "catalog index software_packages_search_identifier_idx must not touch user_data",
        ),
        (
            "NC-ST02-DDL-TOUCHES-FORCE-RLS",
            FORWARD_SQL + "\nALTER TABLE user_data.device_identifiers NO FORCE ROW LEVEL SECURITY;\n",
            ROLLBACK_SQL,
            PARENT_FIXTURE,
            "search DDL must not alter RLS (FORCE ROW LEVEL SECURITY)",
        ),
        (
            "NC-ST02-FIXTURE-NORMALIZATION-MISMATCH",
            FORWARD_SQL,
            ROLLBACK_SQL,
            {
                "cases": [
                    *PARENT_FIXTURE["cases"][:-1],
                    {"case_id": "norm-bad-control", "input": "Über-cool", "expected": "über cool"},
                ]
            },
            "norm-bad-control: python mirror 'Über cool' != expected 'über cool'",
        ),
    ],
    ids=[
        "NC-ST02-MISSING-PG-TRGM-EXT",
        "NC-ST02-EXTRA-INDEX-REJECTED",
        "NC-ST02-DEVICE-VARIABLES-NOT-LEADING-TENANT",
        "NC-ST02-SW-CATALOG-INDEX-TOUCHES-TENANT",
        "NC-ST02-DDL-TOUCHES-FORCE-RLS",
        "NC-ST02-FIXTURE-NORMALIZATION-MISMATCH",
    ],
)
def test_additional_st02_static_fail_closed_controls(
    mutator_id: str,
    forward_sql: str,
    rollback_sql: str,
    fixture: dict[str, Any],
    expected_substr: str,
) -> None:
    """Verify additional ST02 static fail-closed negative controls."""
    problems = v.check_static(forward_sql, rollback_sql, fixture)
    assert any(expected_substr in p for p in problems), (mutator_id, problems)


def test_additional_st02_live_fail_closed_controls_and_comments_ignored() -> None:
    """Verify comment-only RLS text passes check_static and run_live regressions fail closed."""
    comment_only_fwd = FORWARD_SQL + "\n-- DISABLE ROW LEVEL SECURITY / DROP POLICY comment only\n"
    assert v.check_static(comment_only_fwd, ROLLBACK_SQL, PARENT_FIXTURE) == []
    assert "DROP EXTENSION" not in _strip_comments(ROLLBACK_SQL)

    # PostgreSQL < 16 fails closed before creating scratch DB.
    old_admin = _SqliteLiveSearchAdmin(server_version_num=150008)
    with pytest.raises(SystemExit, match="PostgreSQL 16"):
        v.run_live(old_admin, log=lambda *_: None)
    assert old_admin.created_dbs == []

    # Live assertions fail closed while still rolling back and dropping scratch DB.
    for regression, expected_exc, expected_msg in (
        ({"drop_extension": "pg_trgm"}, AssertionError, "extensions missing"),
        ({"mangle_locale": True}, AssertionError, "norm-04-unicode-preserved"),
        ({"leak_unset_tenant": True}, AssertionError, "('1', '1', '2')"),
        ({"break_vendor_match": True}, AssertionError, "0"),
        ({"break_package_match": True}, AssertionError, "0"),
    ):
        admin = _SqliteLiveSearchAdmin(regression=regression)
        with pytest.raises(expected_exc) as exc_info:
            v.run_live(admin, log=lambda *_: None)
        assert expected_msg in str(exc_info.value), (regression, exc_info.value)
        assert admin.dropped_dbs == admin.created_dbs and len(admin.created_dbs) == 1
        assert admin.last_db is not None and admin.last_db.rollback_count >= 1


# --- 5. Scoped verification report & explicit unexercised capabilities ----


def build_contract_verification_report() -> dict[str, Any]:
    """Run deterministic offline contract verification and assemble scoped evidence report."""
    static_problems = v.check_static(FORWARD_SQL, ROLLBACK_SQL, PARENT_FIXTURE)
    cli_rc = v.main([])
    admin = _SqliteLiveSearchAdmin()
    live_report = v.run_live(admin, log=lambda *_: None)

    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "invariant": PACKAGE_INVARIANT,
        "command": (
            "PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q "
            "tests/contracts/test_e14_wp11_st02_search_infrastructure_contract.py "
            "tests/contracts/test_e14_wp11_st01_search_infrastructure.py "
            "database/search/index/test_db_search_index.py"
        ),
        "expected_exit_code": 0,
        "all_passed": static_problems == [] and cli_rc == 0,
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "exercised": {
            "schemas_verified": 3,
            "search_indexes_verified": len(v.EXPECTED_INDEXES),
            "user_data_tenant_leading_indexes": len(v.USER_DATA_INDEXES),
            "parent_golden_normalization_cases": len(PARENT_FIXTURE["cases"]),
            "st01_normalization_cases": len(NORMALIZATION_CASES),
            "st01_search_cases": len(SEARCH_CASES),
            "st01_negative_controls": len(CONTROLS),
            "st02_additional_negative_controls": 12,
        },
        "assertions_summary": {
            "static_check_clean": static_problems == [],
            "cli_static_exit_0": cli_rc == 0,
            "offline_run_live_indexes_exact": live_report["created_search_indexes"]
            == sorted(v.EXPECTED_INDEXES),
            "offline_run_live_tenant_isolation": live_report["tenant_isolation"]
            == {"a": "1", "b": "1", "unset": "0"},
            "offline_run_live_vendor_and_package_match": (
                live_report["vendor_match"] == "1" and live_report["package_match"] == "1"
            ),
            "rollback_dropped_all_indexes_and_functions": (
                admin.last_db is not None
                and admin.last_db.indexes == set()
                and admin.last_db.functions == set()
                and admin.last_db.extensions == {"pg_trgm", "btree_gin"}
            ),
        },
        "unexercised_capabilities": list(UNEXERCISED_CAPABILITIES),
    }


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    """Verify deterministic scoped report, assertions, and explicit unexercised capabilities."""
    report = build_contract_verification_report()
    assert report["work_item"] == WORK_ITEM_ID
    assert report["issue"] == ISSUE_NUMBER
    assert report["parent_work_item"] == PARENT_WORK_ITEM_ID
    assert report["parent_issue"] == PARENT_ISSUE_NUMBER
    assert report["sibling_work_item"] == SIBLING_WORK_ITEM_ID
    assert report["sibling_issue"] == SIBLING_ISSUE_NUMBER
    assert report["invariant"] == PACKAGE_INVARIANT
    assert report["expected_exit_code"] == 0
    assert report["all_passed"] is True
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["exercised"] == {
        "schemas_verified": 3,
        "search_indexes_verified": 11,
        "user_data_tenant_leading_indexes": 3,
        "parent_golden_normalization_cases": 8,
        "st01_normalization_cases": 16,
        "st01_search_cases": 17,
        "st01_negative_controls": 18,
        "st02_additional_negative_controls": 12,
    }
    assert all(report["assertions_summary"].values())

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES) == 4
    for item in unexercised:
        assert item["capability_id"].startswith("UNEXERCISED-")
        assert item["verified_offline"] is False
        assert item["area"]
        assert item["detail"]
        evidence_path = ROOT / item["evidence_ref"]
        assert evidence_path.is_file(), item["evidence_ref"]
        assert item["contract_keyword"] in evidence_path.read_text(encoding="utf-8"), (
            item["capability_id"]
        )
