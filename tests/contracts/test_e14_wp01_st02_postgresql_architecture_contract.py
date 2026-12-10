"""Offline stdlib-only contract verification suite for UAD-E14-WP01-T01-ST02 (#1042).

Verifies the E14-01 PostgreSQL storage ownership and access-role contract
(``docs/architecture/contracts/e14-01-architecture-storage.md``) and parent T01
implementation (``database/architecture/storage/``, #1014) against the sibling
ST01 synthetic fixtures (``tests/fixtures/uad/e14/architecture/storage/``, #1041)
and the dual-source synthetic observation fixture
(``tests/fixtures/observations/dual-source.json``).

Package-specific invariant verified:
    Define tenant access roles, catalog writers, migration owner and raw
    observation isolation without shared catalog unit details.

Python 3.12+ standard library only (plus pytest runner), 100% offline, zero
network I/O, zero live database dependency, synthetic data only. Records
explicit unexercised capabilities without mutating existing parent code or
fixtures.
"""
from __future__ import annotations

import ast
import importlib.util
import json
from pathlib import Path
import re
import socket
import sys
from typing import Any
import unittest.mock
import urllib.request
import uuid

import pytest

ROOT = Path(__file__).resolve().parents[2]

WORK_ITEM_ID = "UAD-E14-WP01-T01-ST02"
ISSUE_NUMBER = 1042
PARENT_WORK_ITEM_ID = "UAD-E14-WP01-T01"
PARENT_ISSUE_NUMBER = 1014
SIBLING_WORK_ITEM_ID = "UAD-E14-WP01-T01-ST01"
SIBLING_ISSUE_NUMBER = 1041
CONTRACT_NAME = "uad.e14.architecture.storage"
CONTRACT_VERSION = "1.0.0"

PACKAGE_INVARIANT = (
    "Define tenant access roles, catalog writers, migration owner and raw "
    "observation isolation without shared catalog unit details."
)

PARENT_DIR = ROOT / "database" / "architecture" / "storage"
STORAGE_SQL_PATH = PARENT_DIR / "storage.sql"
ROLLBACK_SQL_PATH = PARENT_DIR / "storage_rollback.sql"
ACCESS_MATRIX_PATH = PARENT_DIR / "access_matrix.json"
VERIFY_STORAGE_PATH = PARENT_DIR / "verify_storage.py"
PARENT_TEST_PATH = PARENT_DIR / "test_storage.py"

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e14" / "architecture" / "storage"
ST01_CASES_PATH = ST01_FIXTURE_DIR / "cases.json"
ST01_CONTROLS_PATH = ST01_FIXTURE_DIR / "negative-controls.json"
ST01_README_PATH = ST01_FIXTURE_DIR / "README.md"
ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e14_wp01_st01_postgresql_architecture.py"

DUAL_SOURCE_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "observations" / "dual-source.json"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e14-01-architecture-storage.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ADR_0001_PATH = ROOT / "docs" / "adrs" / "0001-separate-collections.md"

T01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP01-T01.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP01-T01-ST01.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP01-T01-ST02.md"

FORBIDDEN_NON_STDLIB_OR_LIVE_IMPORTS: frozenset[str] = frozenset(
    {
        "aiohttp",
        "asyncpg",
        "httpx",
        "psycopg",
        "psycopg2",
        "psycopg_pool",
        "pymongo",
        "pytest",
        "requests",
        "sqlalchemy",
        "sqlite3",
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
        "capability_id": "UNEXERCISED-LIVE-POSTGRES-DDL-AND-ROLLBACK",
        "area": "Live PostgreSQL 16+ transaction apply, rollback, and reapply of storage.sql",
        "detail": (
            "verify_storage.run_live applies storage.sql, executes storage_rollback.sql, "
            "and reapplies storage.sql in a scratch database only when UAD_TEST_PG_CONTAINER "
            "or UAD_TEST_PG_DSN is set; this offline contract suite runs static checks only."
        ),
        "evidence_ref": "database/architecture/storage/verify_storage.py",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-245-CELL-PRIVILEGE-SWEEP",
        "area": "Live PostgreSQL SET LOCAL ROLE probes across all 245 access-matrix cells",
        "detail": (
            "Live execution of SELECT/INSERT/UPDATE/DELETE and schema CREATE probes for "
            "all 7 roles (expecting SQLSTATE 42501 permission denied on 192 denied cells) "
            "requires a live PostgreSQL 16+ instance and is skipped offline."
        ),
        "evidence_ref": "database/architecture/storage/access_matrix.json",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-RLS-AND-CHECK-EXECUTION",
        "area": "Live PostgreSQL RLS policy evaluation, jsonb_path_exists CHECK, and catalog introspection",
        "detail": (
            "Live server enforcement of uad.tenant_id RLS policies, SQLSTATE 23514 on "
            "hardware_products_no_unit_data / software_releases_no_unit_data / "
            "observations_confidence_needs_catalog, and pg_class/pg_constraint queries "
            "are verified statically from DDL and simulated in Python without a live server."
        ),
        "evidence_ref": "database/architecture/storage/storage.sql",
    },
    {
        "capability_id": "UNEXERCISED-LOGIN-ROLE-PROVISIONING-AND-AUTH",
        "area": "Service-specific LOGIN role provisioning and group-role membership grants",
        "detail": (
            "storage.sql defines the 7 NOLOGIN group roles only; concrete service LOGIN "
            "identities, password/token rotation, and GRANT <group> TO <login> bindings "
            "are deferred in E14-01 Section 8 to deployment and security issues."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-01-architecture-storage.md",
    },
    {
        "capability_id": "UNEXERCISED-RAW-ENVELOPE-ENCRYPTION-AT-REST",
        "area": "Envelope encryption at rest for user_data.raw_envelopes payloads",
        "detail": (
            "Encryption of raw_value payloads at rest is explicitly out of scope for "
            "E14-01 storage.sql and deferred in Section 8."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-01-architecture-storage.md",
    },
    {
        "capability_id": "UNEXERCISED-MIGRATION-RELEASE-PIPELINE-AND-DOWNSTREAM-TABLES",
        "area": "Migration release orchestration (#1018) and downstream user_data tables",
        "detail": (
            "Migration release journaling and reconciliation with downstream user_data "
            "tables (raw observations, retention, installations) are deferred in E14-01 "
            "Section 8 to their respective work items."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-01-architecture-storage.md",
    },
)


def _load_verify_storage() -> Any:
    """Load parent T01 verify_storage.py with sys.modules registered before exec_module."""
    module_name = "uad_e14_wp01_st02_verify_storage"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, VERIFY_STORAGE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


vs = _load_verify_storage()
SQL: str = vs.FORWARD.read_text(encoding="utf-8")
ROLLBACK: str = vs.ROLLBACK.read_text(encoding="utf-8")
MATRIX: dict[str, Any] = vs.load_matrix()
CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC: str = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
ADR_0001_DOC: str = ADR_0001_PATH.read_text(encoding="utf-8")

CASES_DATA: dict[str, Any] = json.loads(ST01_CASES_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA: dict[str, Any] = json.loads(ST01_CONTROLS_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = CASES_DATA["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["id"]: case for case in CASES}
MATRIX_CELLS: list[dict[str, Any]] = CASES_DATA["matrix_cells"]
CONTROLS: list[dict[str, Any]] = CONTROLS_DATA["controls"]
CONTROLS_BY_ID: dict[str, dict[str, Any]] = {ctrl["control_id"]: ctrl for ctrl in CONTROLS}
DUAL_SOURCE_RECORDS: list[dict[str, Any]] = json.loads(
    DUAL_SOURCE_FIXTURE_PATH.read_text(encoding="utf-8")
)

ACTUAL_CELLS: list[tuple[str, str, str, bool]] = vs.matrix_cells(MATRIX)
ACTUAL_CELL_MAP: dict[tuple[str, str, str], bool] = {
    (role, target, op): allowed for role, target, op, allowed in ACTUAL_CELLS
}
SQL_USAGE, SQL_GRANTS = vs.grants_from_sql(SQL)


@pytest.fixture(autouse=True)
def _forbid_live_network() -> Any:
    """Guarantee every test in this contract suite remains 100% offline."""
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract suite: no network"),
        ),
        unittest.mock.patch.object(
            urllib.request,
            "urlopen",
            side_effect=AssertionError("offline contract suite: no network"),
        ),
    ):
        yield


def _strip_sql_comments(sql: str) -> str:
    return re.sub(r"--[^\n]*", "", sql)


def _extract_table_body(sql: str, table: str) -> str:
    clean = _strip_sql_comments(sql)
    match = re.search(
        rf"CREATE\s+TABLE\s+{re.escape(table)}\s*\((.*?)\n\);",
        clean,
        re.I | re.S,
    )
    assert match is not None, f"Missing CREATE TABLE block for {table}"
    return match.group(1)


def _table_columns_from_sql(sql: str, table: str) -> list[str]:
    body = _extract_table_body(sql, table)
    cols: list[str] = []
    for raw_line in body.splitlines():
        line = raw_line.strip()
        if not line or re.match(
            r"^(?:CONSTRAINT|FOREIGN\s+KEY|UNIQUE|PRIMARY\s+KEY|CHECK)\b", line, re.I
        ):
            continue
        cols.append(line.split()[0])
    return cols


def _cross_schema_fks_in_sql(sql: str) -> list[tuple[str, str]]:
    clean = _strip_sql_comments(sql)
    cross: list[tuple[str, str]] = []
    for tbl_match in re.finditer(
        r"CREATE\s+TABLE\s+([a-z_]+\.[a-z_]+)\s*\((.*?)\n\);",
        clean,
        re.I | re.S,
    ):
        src_table = tbl_match.group(1)
        src_schema = src_table.split(".")[0]
        for ref_match in re.finditer(r"REFERENCES\s+([a-z_]+\.[a-z_]+)", tbl_match.group(2), re.I):
            dst_table = ref_match.group(1)
            dst_schema = dst_table.split(".")[0]
            if dst_schema != src_schema:
                cross.append((src_table, dst_table))
    return cross


def _contains_forbidden_key_recursive(obj: Any, forbidden: set[str]) -> list[str]:
    """Mirror PostgreSQL `lax $.** ? (exists(@.<key>))` semantics on JSON values."""
    hits: list[str] = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            if key in forbidden:
                hits.append(key)
            hits.extend(_contains_forbidden_key_recursive(value, forbidden))
    elif isinstance(obj, list):
        for item in obj:
            hits.extend(_contains_forbidden_key_recursive(item, forbidden))
    return hits


def _catalog_no_unit_data_accepts(payload: Any) -> bool:
    """Offline model of hardware_products_no_unit_data / software_releases_no_unit_data."""
    if not isinstance(payload, dict):
        return False
    return len(_contains_forbidden_key_recursive(payload, set(vs.FORBIDDEN_CATALOG_KEYS))) == 0


def _rls_tenant_allows(session_tenant: str | None, row_tenant: str) -> bool:
    """Offline model of `tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid`."""
    if session_tenant is None or session_tenant == "":
        return False
    try:
        parsed_session = uuid.UUID(session_tenant)
        parsed_row = uuid.UUID(row_tenant)
    except ValueError:
        return False
    return parsed_session == parsed_row


def _observation_confidence_valid(catalog_id: str | None, match_confidence: float | None) -> bool:
    """Offline model of `observations_confidence_needs_catalog` and range check."""
    if match_confidence is not None and not (0.0 <= match_confidence <= 1.0):
        return False
    return catalog_id is not None or match_confidence is None


def build_contract_verification_report() -> dict[str, Any]:
    """Build deterministic scoped verification report for UAD-E14-WP01-T01-ST02 (#1042)."""
    static_sql_problems = vs.check_sql(SQL, ROLLBACK)
    static_matrix_problems = vs.check_matrix(SQL, MATRIX)
    allowed_count = sum(1 for _, _, _, allowed in ACTUAL_CELLS if allowed)
    denied_count = len(ACTUAL_CELLS) - allowed_count

    invariant_verified = {
        "three_schemas_only_and_migrator_owner": (
            static_sql_problems == []
            and tuple(MATRIX["schemas"]) == ("user_data", "hardware_catalog", "software_catalog")
            and MATRIX["owner"] == "uad_migrator"
        ),
        "tenant_access_roles_and_forced_rls": (
            {"uad_ingest_writer", "uad_tenant_reader"} <= set(vs.ROLES)
            and ACTUAL_CELL_MAP[("uad_ingest_writer", "user_data.observations", "INSERT")]
            and not ACTUAL_CELL_MAP[("uad_ingest_writer", "user_data.observations", "SELECT")]
            and ACTUAL_CELL_MAP[("uad_tenant_reader", "user_data.observations", "SELECT")]
        ),
        "catalog_writers_and_reader_isolated_from_user_data": (
            static_matrix_problems == []
            and all(
                not allowed
                for role, target, _, allowed in ACTUAL_CELLS
                if role in {"uad_hw_catalog_writer", "uad_sw_catalog_writer", "uad_catalog_reader"}
                and target.startswith("user_data.")
            )
        ),
        "raw_observation_isolation": (
            {
                role
                for role, target, op, allowed in ACTUAL_CELLS
                if target == "user_data.raw_envelopes" and op == "SELECT" and allowed
            }
            == {"uad_migrator", "uad_raw_envelope_reader"}
            and not ACTUAL_CELL_MAP[("uad_tenant_reader", "user_data.raw_envelopes", "SELECT")]
        ),
        "no_shared_catalog_unit_details_or_cross_schema_fks": (
            _cross_schema_fks_in_sql(SQL) == []
            and not (set(_table_columns_from_sql(SQL, "hardware_catalog.hardware_products")) & set(vs.FORBIDDEN_CATALOG_KEYS))
            and not (set(_table_columns_from_sql(SQL, "software_catalog.software_releases")) & set(vs.FORBIDDEN_CATALOG_KEYS))
        ),
    }

    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "contract": CONTRACT_NAME,
        "contract_version": MATRIX["version"],
        "invariant": PACKAGE_INVARIANT,
        "invariant_verified": invariant_verified,
        "all_passed": (
            static_sql_problems == []
            and static_matrix_problems == []
            and all(invariant_verified.values())
        ),
        "exercised": {
            "matrix_cells_total": len(ACTUAL_CELLS),
            "matrix_cells_allowed": allowed_count,
            "matrix_cells_denied": denied_count,
            "st01_design_review_cases": len(CASES),
            "st01_negative_controls": len(CONTROLS),
            "roles_verified": len(vs.ROLES),
            "schemas_verified": len(vs.SCHEMAS),
            "tables_verified": len(MATRIX["tables"]),
        },
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "unexercised_capabilities": [dict(item) for item in UNEXERCISED_CAPABILITIES],
    }


# --- 1. Repository paths, stdlib-only purity & secret-safety checks ---------


def test_paths_layout_and_no_forbidden_directories() -> None:
    """Confirm expected deliverables exist without db/ or stray __init__.py files."""
    for path in (
        STORAGE_SQL_PATH,
        ROLLBACK_SQL_PATH,
        ACCESS_MATRIX_PATH,
        VERIFY_STORAGE_PATH,
        PARENT_TEST_PATH,
        ST01_CASES_PATH,
        ST01_CONTROLS_PATH,
        ST01_README_PATH,
        ST01_TEST_PATH,
        DUAL_SOURCE_FIXTURE_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        ADR_0001_PATH,
        T01_PROMPT_PATH,
        ST01_PROMPT_PATH,
        ST02_PROMPT_PATH,
    ):
        assert path.is_file(), f"Missing required path: {path}"

    assert not (ROOT / "db").exists(), "Top-level db/ directory is forbidden"
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ST01_FIXTURE_DIR / "__init__.py").exists()
    assert not (ROOT / "docs" / "__init__.py").exists()
    assert not (ROOT / "schemas" / "__init__.py").exists()
    assert not (ROOT / "collectors" / "__init__.py").exists()
    assert not (ROOT / "tests" / "integration" / "__init__.py").exists()


def test_parent_verifier_is_stdlib_only_and_fixtures_are_synthetic() -> None:
    """Verify verify_storage.py uses stdlib imports only and fixtures carry synthetic markers."""
    tree = ast.parse(VERIFY_STORAGE_PATH.read_text(encoding="utf-8"), filename=str(VERIFY_STORAGE_PATH))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])

    assert not (imported & FORBIDDEN_NON_STDLIB_OR_LIVE_IMPORTS), imported
    assert imported <= sys.stdlib_module_names, imported - sys.stdlib_module_names

    for payload in (CASES_DATA, CONTROLS_DATA):
        assert payload["synthetic"] is True
        assert payload["synthetic_only"] is True
        assert payload["contains_real_pii_or_serials"] is False
        assert "synthetic" in payload["description"].lower()

    for fixture_path in (
        ST01_CASES_PATH,
        ST01_CONTROLS_PATH,
        ACCESS_MATRIX_PATH,
        DUAL_SOURCE_FIXTURE_PATH,
        STORAGE_SQL_PATH,
        ROLLBACK_SQL_PATH,
    ):
        raw_text = fixture_path.read_text(encoding="utf-8")
        for rx in SECRET_PATTERNS:
            assert rx.search(raw_text) is None, (fixture_path, rx.pattern)


# --- 2. Contract documentation, ADR 0001 & three-collections traceability ---


def test_contract_doc_adr_and_three_collections_alignment() -> None:
    """Verify e14-01 contract doc, ADR 0001, and three-collections align on schemas & roles."""
    assert "UAD-E14-WP01-T01" in CONTRACT_DOC
    assert "#1014" in CONTRACT_DOC
    assert f"Contract version: `{CONTRACT_VERSION}`" in CONTRACT_DOC
    assert "db/architecture/storage/" in CONTRACT_DOC
    assert "database/architecture/storage/" in CONTRACT_DOC
    assert vs.matrix_markdown(MATRIX) in CONTRACT_DOC

    for schema in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema in CONTRACT_DOC
        assert schema in THREE_COLLECTIONS_DOC
        assert schema in ADR_0001_DOC

    for role in vs.ROLES:
        assert f"`{role}`" in CONTRACT_DOC

    for clause in (
        "Tenant access roles",
        "Catalog writers",
        "Migration owner",
        "Raw observation isolation",
        "No shared catalog unit details",
        "Matrix of allowed vs denied cross-schema queries",
    ):
        assert clause in CONTRACT_DOC, f"Missing acceptance traceability row for {clause}"

    st02_prompt = ST02_PROMPT_PATH.read_text(encoding="utf-8")
    assert PACKAGE_INVARIANT in st02_prompt


# --- 3. Parent T01 verifier execution & CLI offline contract ---------------


def test_parent_verify_storage_static_cli_and_offline_guards(
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Exercise verify_storage static checks, matrix checks, CLI flags, and helper behavior."""
    assert vs.check_sql(SQL, ROLLBACK) == []
    assert vs.check_matrix(SQL, MATRIX) == []

    exit_code = vs.main(["--check-sql-only"])
    captured = capsys.readouterr()
    assert exit_code == 0
    assert "PASS static SQL checks" in captured.out
    assert "SKIP live checks (--check-sql-only)" in captured.out

    monkeypatch.delenv("UAD_TEST_PG_CONTAINER", raising=False)
    monkeypatch.delenv("UAD_TEST_PG_DSN", raising=False)
    assert vs.admin_from_env() is None
    err_exit = vs.main([])
    err_captured = capsys.readouterr()
    assert err_exit == 2
    assert "UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN" in err_captured.err

    # Verify helper functions without launching docker/psql subprocesses.
    assert vs._dsn_for("postgresql://example-user@localhost:5432/postgres", "uad_test") == (
        "postgresql://example-user@localhost:5432/uad_test"
    )
    assert vs._dsn_for("host=localhost user=postgres", "uad_test") == (
        "host=localhost user=postgres dbname=uad_test"
    )
    docker_cmd = vs.Psql(container="uad-pg-test", user="postgres", database="uad_scratch")._command(
        {"tenant": "0d1a5d43-6c4e-4f41-9a55-1f6f0e5a0001"}
    )
    assert docker_cmd[:5] == ["docker", "exec", "-i", "uad-pg-test", "psql"]
    host_cmd = vs.Psql(dsn="postgresql://localhost/postgres", database="uad_scratch")._command({})
    assert host_cmd[:3] == ["psql", "-d", "postgresql://localhost/uad_scratch"]

    boinc = vs._boinc_fixture()
    assert boinc["source_record_id"] == "synthetic-boinc-cpu-observation"
    assert boinc["catalog_id"] is None
    assert boinc["match_confidence"] is None
    assert boinc["quality"] == {"state": "partial", "reasons": ["physical_core_count_unknown"]}
    assert len(DUAL_SOURCE_RECORDS) == 2
    assert len({r["device_id"] for r in DUAL_SOURCE_RECORDS}) == 1
    assert len({r["source_id"] for r in DUAL_SOURCE_RECORDS}) == 2


# --- 4. Package-specific invariant verification -----------------------------


def test_invariant_migration_owner_and_three_schema_separation() -> None:
    """Verify uad_migrator exclusively owns the three schemas, all DDL, and BYPASSRLS."""
    clean = _strip_sql_comments(SQL)
    schemas_created = re.findall(r"CREATE\s+SCHEMA\s+(?:IF\s+NOT\s+EXISTS\s+)?(\w+)", clean, re.I)
    assert schemas_created == ["user_data", "hardware_catalog", "software_catalog"]

    for schema in vs.SCHEMAS:
        assert f"CREATE SCHEMA {schema} AUTHORIZATION uad_migrator;" in clean
        assert f"REVOKE ALL ON SCHEMA {schema} FROM PUBLIC;" in clean

    assert "SET LOCAL ROLE uad_migrator;" in clean
    assert "RESET ROLE;" in clean

    # Only uad_migrator has BYPASSRLS; all roles are NOLOGIN; zero SUPERUSER.
    assert re.findall(r"CREATE ROLE (\w+)[^;]*\bBYPASSRLS\b", clean, re.I) == ["uad_migrator"]
    assert "CREATE ROLE uad_migrator NOLOGIN BYPASSRLS;" in clean
    assert len(re.findall(r"\bNOLOGIN\b", clean, re.I)) == 2
    assert "SUPERUSER" not in clean.upper()

    # Rollback drops all three schemas and all seven roles cleanly.
    clean_back = _strip_sql_comments(ROLLBACK)
    for schema in vs.SCHEMAS:
        assert f"DROP SCHEMA IF EXISTS {schema} CASCADE;" in clean_back
    for role in vs.ROLES:
        assert f"'{role}'" in clean_back
    assert "DROP OWNED BY" in clean_back
    assert "DROP ROLE" in clean_back


def test_invariant_tenant_access_roles_and_forced_rls_isolation() -> None:
    """Verify uad_ingest_writer, uad_tenant_reader, and fail-closed FORCE RLS."""
    # Role matrix privileges for tenant access roles.
    assert SQL_USAGE["uad_ingest_writer"] == ["user_data"]
    assert SQL_GRANTS["uad_ingest_writer"] == {
        "user_data.devices": ["INSERT"],
        "user_data.observations": ["INSERT"],
        "user_data.raw_envelopes": ["INSERT"],
    }

    assert SQL_USAGE["uad_tenant_reader"] == ["hardware_catalog", "software_catalog", "user_data"]
    assert SQL_GRANTS["uad_tenant_reader"] == {
        "hardware_catalog.hardware_products": ["SELECT"],
        "software_catalog.software_releases": ["SELECT"],
        "user_data.devices": ["SELECT"],
        "user_data.observations": ["SELECT"],
    }

    # Every user_data table enables and forces RLS with identical fail-closed tenant policy.
    clean = _strip_sql_comments(SQL)
    user_tables = re.findall(r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(user_data\.\w+)", clean, re.I)
    assert user_tables == [
        "user_data.tenants",
        "user_data.devices",
        "user_data.raw_envelopes",
        "user_data.observations",
        "user_data.tenant_members",
        "user_data.device_associations",
    ]
    for tbl in user_tables:
        assert f"ALTER TABLE {tbl} ENABLE ROW LEVEL SECURITY;" in clean
        assert f"ALTER TABLE {tbl} FORCE ROW LEVEL SECURITY;" in clean
        policy_rx = (
            rf"CREATE POLICY tenant_isolation ON {re.escape(tbl)}\s+"
            r"USING \(tenant_id = NULLIF\(current_setting\('uad\.tenant_id', true\), ''\)::uuid\)\s+"
            r"WITH CHECK \(tenant_id = NULLIF\(current_setting\('uad\.tenant_id', true\), ''\)::uuid\);"
        )
        assert re.search(policy_rx, clean, re.I), f"Missing fail-closed RLS policy on {tbl}"

    # Verify fail-closed semantics in Python model across tenant A, tenant B, empty, None, invalid.
    assert _rls_tenant_allows(vs.TENANT_A, vs.TENANT_A) is True
    assert _rls_tenant_allows(vs.TENANT_B, vs.TENANT_A) is False
    assert _rls_tenant_allows("", vs.TENANT_A) is False
    assert _rls_tenant_allows(None, vs.TENANT_A) is False
    assert _rls_tenant_allows("not-a-uuid", vs.TENANT_A) is False


def test_invariant_raw_observation_isolation_and_lineage() -> None:
    """Verify raw_envelopes isolation, SHA-256 lineage, and explicit unverified observation fields."""
    # Only owner and uad_raw_envelope_reader can SELECT user_data.raw_envelopes.
    raw_select_roles = {
        role
        for role, target, op, allowed in ACTUAL_CELLS
        if target == "user_data.raw_envelopes" and op == "SELECT" and allowed
    }
    assert raw_select_roles == {"uad_migrator", "uad_raw_envelope_reader"}

    assert SQL_USAGE["uad_raw_envelope_reader"] == ["user_data"]
    assert SQL_GRANTS["uad_raw_envelope_reader"] == {
        "user_data.raw_envelopes": ["SELECT"],
        "user_data.tenant_members": ["SELECT"],
        "user_data.device_associations": ["SELECT"],
    }

    # Verify raw_envelopes preserves immutable lineage and SHA-256 digest.
    raw_body = _extract_table_body(SQL, "user_data.raw_envelopes")
    for required_col in (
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
    ):
        assert required_col in _table_columns_from_sql(SQL, "user_data.raw_envelopes")
    assert "payload_sha256 ~ '^[0-9a-f]{64}$'" in raw_body
    assert "UNIQUE (tenant_id, source_id, source_record_id)" in raw_body
    assert "FOREIGN KEY (device_id, tenant_id) REFERENCES user_data.devices (device_id, tenant_id)" in raw_body

    # Verify observations keeps lineage FKs within user_data, plain uuid catalog_id, and confidence check.
    obs_body = _extract_table_body(SQL, "user_data.observations")
    assert "catalog_id uuid NULL" in obs_body
    assert "match_confidence numeric NULL CHECK (match_confidence BETWEEN 0 AND 1)" in obs_body
    assert "quality_state text NULL CHECK (quality_state IN ('observed', 'partial', 'unknown', 'conflicting'))" in obs_body
    assert "quality_reasons text[] NOT NULL DEFAULT '{}'" in obs_body
    assert "CONSTRAINT observations_confidence_needs_catalog" in obs_body
    assert "CHECK (catalog_id IS NOT NULL OR match_confidence IS NULL)" in obs_body
    assert "FOREIGN KEY (envelope_id, tenant_id) REFERENCES user_data.raw_envelopes (envelope_id, tenant_id)" in obs_body

    assert _observation_confidence_valid(None, None) is True
    assert _observation_confidence_valid(vs.HW_PRODUCT_ID, 0.92) is True
    assert _observation_confidence_valid(vs.HW_PRODUCT_ID, None) is True
    assert _observation_confidence_valid(None, 0.5) is False
    assert _observation_confidence_valid(vs.HW_PRODUCT_ID, 1.5) is False


def test_invariant_catalog_writers_and_no_shared_catalog_unit_details() -> None:
    """Verify catalog writers/readers cannot reach user_data and catalogs block unit details."""
    assert SQL_USAGE["uad_hw_catalog_writer"] == ["hardware_catalog"]
    assert SQL_GRANTS["uad_hw_catalog_writer"] == {
        "hardware_catalog.hardware_products": ["INSERT", "SELECT", "UPDATE"],
    }
    assert SQL_USAGE["uad_sw_catalog_writer"] == ["software_catalog"]
    assert SQL_GRANTS["uad_sw_catalog_writer"] == {
        "software_catalog.software_releases": ["INSERT", "SELECT", "UPDATE"],
    }
    assert SQL_USAGE["uad_catalog_reader"] == ["hardware_catalog", "software_catalog"]
    assert SQL_GRANTS["uad_catalog_reader"] == {
        "hardware_catalog.hardware_products": ["SELECT"],
        "software_catalog.software_releases": ["SELECT"],
    }

    # Zero cross-schema foreign keys.
    assert _cross_schema_fks_in_sql(SQL) == []

    # Neither catalog table has unit columns or RLS (shared catalog plane).
    forbidden = set(vs.FORBIDDEN_CATALOG_KEYS)
    for table, json_col, constraint_name in (
        ("hardware_catalog.hardware_products", "specs", "hardware_products_no_unit_data"),
        ("software_catalog.software_releases", "metadata", "software_releases_no_unit_data"),
    ):
        cols = _table_columns_from_sql(SQL, table)
        assert not (set(cols) & forbidden), (table, cols)
        body = _extract_table_body(SQL, table)
        assert f"jsonb_typeof({json_col}) = 'object'" in body
        assert f"CONSTRAINT {constraint_name} CHECK (NOT jsonb_path_exists({json_col}," in body
        for key in forbidden:
            assert f"exists(@.{key})" in body
        assert f"ROW LEVEL SECURITY" not in _strip_sql_comments(SQL).split(table)[1].split(";")[0]

    # Passive discovery separation: no compute-participation tables exist in storage.sql.
    created_tables = re.findall(r"CREATE\s+TABLE\s+([a-z_]+\.[a-z_]+)", _strip_sql_comments(SQL))
    assert created_tables == MATRIX["tables"]
    assert not any("compute" in tbl or "job" in tbl for tbl in created_tables)


# --- 5. Full 245-cell matrix, ST01 cases & negative controls ----------------


@pytest.mark.parametrize("cell", MATRIX_CELLS, ids=[c["cell_id"] for c in MATRIX_CELLS])
def test_st01_245_matrix_cells_match_sql_and_access_matrix(cell: dict[str, Any]) -> None:
    """Every cell of the 245-cell ST01 fixture matrix matches access_matrix.json and storage.sql."""
    role = cell["role"]
    target = cell["target"]
    op = cell["operation"]
    expected_allowed = cell["allowed"]

    assert ACTUAL_CELL_MAP[(role, target, op)] is expected_allowed, cell["cell_id"]
    assert cell["expected_sqlstate"] == (None if expected_allowed else "42501")

    if op == "CREATE":
        assert expected_allowed is (role == vs.OWNER)
    elif role == vs.OWNER:
        assert expected_allowed is True
    else:
        schema = target.split(".")[0]
        has_usage = schema in SQL_USAGE.get(role, [])
        has_priv = op in SQL_GRANTS.get(role, {}).get(target, [])
        assert (has_usage and has_priv) is expected_allowed, cell["cell_id"]


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_st01_design_review_cases_against_parent_contract(case: dict[str, Any]) -> None:
    """Execute all 8 ST01 design-review cases against parent T01 DDL, matrix, and fixtures."""
    case_id = case["id"]
    role = case["role"]
    target = case["target"]
    op = case["operation"]
    expected = case["expected"]

    assert ACTUAL_CELL_MAP[(role, target, op)] is expected["allowed"], case_id
    assert op in case["sql_probe"].upper(), case_id

    if case_id == "CASE-ARCH-001-MIGRATOR-OWNS-THREE-SCHEMAS":
        for schema in expected["schemas_created"]:
            assert ACTUAL_CELL_MAP[(role, schema, "CREATE")] is True
            assert f"CREATE SCHEMA {schema} AUTHORIZATION {vs.OWNER};" in SQL
        assert expected["bypassrls"] is True

    elif case_id == "CASE-ARCH-002-INGEST-WRITER-INSERTS-TENANT-OBSERVATION":
        assert case["fixture_record"] == vs._boinc_fixture()
        assert expected["preserves_raw_lineage"] is True
        assert expected["preserves_unverified_null_catalog"] is True
        assert expected["cross_schema_fk_count"] == len(_cross_schema_fks_in_sql(SQL)) == 0
        assert ACTUAL_CELL_MAP[(role, target, "SELECT")] is False
        assert ACTUAL_CELL_MAP[(role, "user_data.raw_envelopes", "INSERT")] is True
        assert ACTUAL_CELL_MAP[(role, "user_data.devices", "INSERT")] is True

    elif case_id == "CASE-ARCH-003-TENANT-READER-CROSS-SCHEMA-READ":
        for cross_target in case["cross_schema_targets"]:
            assert ACTUAL_CELL_MAP[(role, cross_target, "SELECT")] is True
        assert ACTUAL_CELL_MAP[(role, "user_data.raw_envelopes", "SELECT")] is expected["raw_envelopes_accessible"]
        assert expected["rls_scoped"] is True
        assert _rls_tenant_allows(case["tenant_context"], vs.TENANT_A) is True
        assert _rls_tenant_allows(vs.TENANT_B, vs.TENANT_A) is False

    elif case_id == "CASE-ARCH-004-RAW-ENVELOPE-READER-ISOLATED-REPLAY":
        assert expected["raw_value"] == vs._boinc_fixture()["raw_value"]
        assert ACTUAL_CELL_MAP[(role, "user_data.observations", "SELECT")] is False
        assert ACTUAL_CELL_MAP[(role, "user_data.devices", "SELECT")] is False
        assert _rls_tenant_allows(case["tenant_context"], vs.TENANT_A) is True

    elif case_id == "CASE-ARCH-005-HW-CATALOG-WRITER-PRODUCT-WRITE":
        for allowed_op in expected["allowed_operations"]:
            assert ACTUAL_CELL_MAP[(role, target, allowed_op)] is True
        for denied_op in expected["denied_operations"]:
            assert ACTUAL_CELL_MAP[(role, target, denied_op)] is False
        assert _catalog_no_unit_data_accepts(case["payload"]["specs"]) is True
        assert expected["contains_forbidden_unit_keys"] is False

    elif case_id == "CASE-ARCH-006-SW-CATALOG-WRITER-RELEASE-WRITE":
        for allowed_op in expected["allowed_operations"]:
            assert ACTUAL_CELL_MAP[(role, target, allowed_op)] is True
        for denied_op in expected["denied_operations"]:
            assert ACTUAL_CELL_MAP[(role, target, denied_op)] is False
        assert _catalog_no_unit_data_accepts(case["payload"]["metadata"]) is True
        assert expected["contains_forbidden_unit_keys"] is False

    elif case_id == "CASE-ARCH-007-CATALOG-READER-SHARED-CATALOGS-ONLY":
        for cross_target in case["cross_schema_targets"]:
            assert ACTUAL_CELL_MAP[(role, cross_target, "SELECT")] is True
        for tbl in MATRIX["tables"]:
            if tbl.startswith("user_data."):
                assert ACTUAL_CELL_MAP[(role, tbl, "SELECT")] is expected["user_data_access"]
            for write_op in ("INSERT", "UPDATE", "DELETE"):
                assert ACTUAL_CELL_MAP[(role, tbl, write_op)] is expected["write_access"]

    elif case_id == "CASE-ARCH-008-PASSIVE-DISCOVERY-SEPARATION-AND-LINEAGE":
        boinc = vs._boinc_fixture()
        assert boinc["catalog_id"] is expected["catalog_id"]
        assert boinc["match_confidence"] is expected["match_confidence"]
        assert boinc["quality"]["state"] == expected["quality_state"]
        assert boinc["quality"]["reasons"] == expected["quality_reasons"]
        assert expected["passive_discovery_implies_compute_opt_in"] is False
        assert _observation_confidence_valid(boinc["catalog_id"], boinc["match_confidence"]) is True

    else:
        pytest.fail(f"Unhandled ST01 case id: {case_id}")


@pytest.mark.parametrize("control", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_st01_negative_controls_reject_violations(control: dict[str, Any]) -> None:
    """Execute all 22 ST01 negative controls against parent T01 SQL, matrix, and checkers."""
    kind = control["kind"]

    if kind == "matrix_denial":
        roles = control["roles"] if "roles" in control else [control["role"]]
        for role in roles:
            for probe in control["probes"]:
                target = probe["target"]
                op = probe["operation"]
                assert ACTUAL_CELL_MAP[(role, target, op)] is control["expected"]["allowed"]
                if op != "CREATE":
                    assert op not in SQL_GRANTS.get(role, {}).get(target, [])

    elif kind == "sql_mutation":
        old_snippet = control["old_snippet"]
        new_snippet = control["new_snippet"]
        target_file = control["target_file"]
        expected_sub = control["expected"]["problem_substring"]

        if target_file == "storage.sql":
            assert SQL.count(old_snippet) == 1, control["control_id"]
            mutated_fwd = SQL.replace(old_snippet, new_snippet)
            mutated_back = ROLLBACK
        elif target_file == "storage_rollback.sql":
            assert ROLLBACK.count(old_snippet) == 1, control["control_id"]
            mutated_fwd = SQL
            mutated_back = ROLLBACK.replace(old_snippet, new_snippet)
        else:
            pytest.fail(f"Unexpected target_file: {target_file!r}")

        if control["check_fn"] == "check_sql":
            problems = vs.check_sql(mutated_fwd, mutated_back)
        elif control["check_fn"] == "check_matrix":
            problems = vs.check_matrix(mutated_fwd, MATRIX)
        else:
            pytest.fail(f"Unexpected check_fn: {control['check_fn']!r}")

        assert any(expected_sub in p for p in problems), (control["control_id"], problems)

    elif kind == "catalog_unit_payload":
        forbidden = set(control["forbidden_keys"])
        assert forbidden == set(vs.FORBIDDEN_CATALOG_KEYS)
        for cat in control["catalog_targets"]:
            table = cat["table"]
            assert vs.CATALOG_CHECKS[table] == cat["constraint"]
            assert not (set(_table_columns_from_sql(SQL, table)) & forbidden)
        for sample in control["samples"]:
            assert _catalog_no_unit_data_accepts(sample["payload"]) is False, sample["label"]

    elif kind == "rls_and_boundary_violation":
        for check in control["checks"]:
            name = check["name"]
            if name == "cross_tenant_insert_rejected":
                assert _rls_tenant_allows(check["session_tenant"], check["row_tenant"]) is False
            elif name in {"cross_tenant_select_empty", "unset_tenant_select_empty"}:
                assert _rls_tenant_allows(check["session_tenant"], check["owner_tenant"]) is False
            elif name == "zero_cross_schema_foreign_keys":
                assert len(_cross_schema_fks_in_sql(SQL)) == check["expected"]["cross_schema_fk_count"]
            elif name == "public_schema_rights_revoked":
                clean = _strip_sql_comments(SQL)
                for schema in check["schemas"]:
                    assert f"REVOKE ALL ON SCHEMA {schema} FROM PUBLIC;" in clean
            elif name == "confidence_requires_catalog_id":
                sample = check["sample"]
                assert _observation_confidence_valid(sample["catalog_id"], sample["match_confidence"]) is False
            else:
                pytest.fail(f"Unhandled boundary check: {name}")

    else:
        pytest.fail(f"Unsupported negative control kind: {kind!r}")


@pytest.mark.parametrize(
    "label, old, new, checker, expected_problem",
    [
        (
            "missing_raw_envelopes_table",
            "CREATE TABLE user_data.raw_envelopes (",
            "CREATE TABLE user_data.raw_staging (",
            "check_sql",
            "user_data.raw_envelopes is missing",
        ),
        (
            "role_granted_superuser",
            "CREATE ROLE uad_migrator NOLOGIN BYPASSRLS;",
            "CREATE ROLE uad_migrator NOLOGIN BYPASSRLS SUPERUSER;",
            "check_sql",
            "forward grants SUPERUSER",
        ),
        (
            "rollback_missing_migrator_role",
            "'uad_migrator',",
            "'uad_other_synthetic_role',",
            "check_sql",
            "rollback does not drop role uad_migrator",
        ),
        (
            "hw_writer_granted_delete_drift",
            "GRANT SELECT, INSERT, UPDATE ON hardware_catalog.hardware_products TO uad_hw_catalog_writer;",
            "GRANT SELECT, INSERT, UPDATE, DELETE ON hardware_catalog.hardware_products TO uad_hw_catalog_writer;",
            "check_matrix",
            "table grants differ from access_matrix.json",
        ),
        (
            "sw_writer_granted_user_data_rejected",
            "GRANT USAGE ON SCHEMA software_catalog TO uad_sw_catalog_writer;",
            "GRANT USAGE ON SCHEMA software_catalog, user_data TO uad_sw_catalog_writer;",
            "check_matrix",
            "schema USAGE grants differ from access_matrix.json",
        ),
        (
            "missing_hardware_products_check_constraint",
            "CONSTRAINT hardware_products_no_unit_data CHECK",
            "CONSTRAINT hardware_products_renamed CHECK",
            "check_sql",
            "hardware_catalog.hardware_products lacks CHECK hardware_products_no_unit_data",
        ),
    ],
)
def test_additional_contract_negative_sql_mutations(
    label: str,
    old: str,
    new: str,
    checker: str,
    expected_problem: str,
) -> None:
    """Additional negative controls beyond ST01 ensuring static gates catch every drift class."""
    target_sql = ROLLBACK if label.startswith("rollback_") else SQL
    assert target_sql.count(old) == 1, label
    if label.startswith("rollback_"):
        problems = vs.check_sql(SQL, ROLLBACK.replace(old, new))
    elif checker == "check_sql":
        problems = vs.check_sql(SQL.replace(old, new), ROLLBACK)
    else:
        problems = vs.check_matrix(SQL.replace(old, new), MATRIX)
    assert any(expected_problem in p for p in problems), (label, problems)


@pytest.mark.parametrize(
    "label, payload, expected_ok",
    [
        ("valid-hw-product-specs", {"logical_processors": 8, "synthetic": True}, True),
        ("non-object-array-rejected", ["synthetic-item"], False),
        ("deeply-nested-array-serial-rejected", {"items": [{"serial_number": "SYNTHETIC-0003"}]}, False),
        ("deeply-nested-device-id-rejected", {"a": {"b": {"device_id": "15941709-aeca-49bd-bad5-7bda6f21a620"}}}, False),
        ("deeply-nested-tenant-id-rejected", {"meta": [{"tenant_id": "0d1a5d43-6c4e-4f41-9a55-1f6f0e5a0001"}]}, False),
        ("deeply-nested-raw-payload-rejected", {"envelope": {"raw_payload": {"synthetic": True}}}, False),
    ],
)
def test_catalog_jsonb_unit_guard_edge_cases(
    label: str,
    payload: Any,
    expected_ok: bool,
) -> None:
    """Verify object-type and arbitrary-depth key rejection for catalog JSONB payloads."""
    assert _catalog_no_unit_data_accepts(payload) is expected_ok, label


# --- 6. Scoped verification report & explicit unexercised capabilities ----


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    """Verify deterministic report output, invariant booleans, and explicit unexercised list."""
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
    assert report["all_passed"] is True
    assert all(report["invariant_verified"].values())
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["exercised"] == {
        "matrix_cells_total": 245,
        "matrix_cells_allowed": 53,
        "matrix_cells_denied": 192,
        "st01_design_review_cases": 8,
        "st01_negative_controls": 22,
        "roles_verified": 7,
        "schemas_verified": 3,
        "tables_verified": 8,
    }

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) >= 6
    seen_ids: set[str] = set()
    for item in unexercised:
        cap_id = item["capability_id"]
        assert cap_id.startswith("UNEXERCISED-")
        assert cap_id not in seen_ids
        seen_ids.add(cap_id)
        assert item["area"]
        assert item["detail"]
        assert (ROOT / item["evidence_ref"]).exists(), item["evidence_ref"]
