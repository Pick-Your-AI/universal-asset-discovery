"""Tests for the storage ownership and access contract. Synthetic data only.

Static tests always run and execute no SQL. The live test runs the whole
verifier, including all 245 access-matrix cells, on PostgreSQL 16 only when
UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN is set; otherwise it is skipped,
never reported as passed.
"""
import importlib.util
import json
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("verify_storage", HERE / "verify_storage.py")
v = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(v)

SQL = v.FORWARD.read_text()
ROLLBACK = v.ROLLBACK.read_text()
MATRIX = v.load_matrix()
CONTRACT = (v.ROOT / "docs/architecture/contracts/e14-01-architecture-storage.md").read_text()


def test_static_sql_checks_pass():
    assert v.check_sql(SQL, ROLLBACK) == []


def test_sql_grants_equal_the_access_matrix():
    assert v.check_matrix(SQL, MATRIX) == []


def test_contract_contains_the_matrix_table_verbatim():
    assert v.matrix_markdown(MATRIX) in CONTRACT
    assert f"Contract version: `{MATRIX['version']}`" in CONTRACT


def test_matrix_shape():
    cells = v.matrix_cells(MATRIX)
    assert len(cells) == len(v.ROLES) * (len(MATRIX["tables"]) * len(MATRIX["operations"]) + len(MATRIX["schemas"]))
    assert len(cells) == 245 and sum(c[3] for c in cells) == 53
    # Raw observation isolation: only the owner and the raw envelope reader read raw envelopes.
    readers = {c[0] for c in cells if c[1] == "user_data.raw_envelopes" and c[2] == "SELECT" and c[3]}
    assert readers == {"uad_migrator", "uad_raw_envelope_reader"}
    # Catalog roles reach no user_data table; ingest and raw roles reach no catalog table.
    for role, target, op, allowed in cells:
        if allowed and role != "uad_migrator":
            if role in {"uad_hw_catalog_writer", "uad_sw_catalog_writer", "uad_catalog_reader"}:
                assert not target.startswith("user_data."), (role, target)
            if role in {"uad_ingest_writer", "uad_raw_envelope_reader"}:
                assert target.startswith("user_data."), (role, target)
    # Only the owner can create objects.
    assert {c[0] for c in cells if c[2] == "CREATE" and c[3]} == {"uad_migrator"}


@pytest.mark.parametrize("old, new, expected", [
    ("GRANT SELECT ON user_data.raw_envelopes TO uad_raw_envelope_reader;",
     "GRANT SELECT ON user_data.raw_envelopes TO uad_raw_envelope_reader, uad_tenant_reader;",
     "table grants differ"),
    ("GRANT USAGE ON SCHEMA hardware_catalog TO uad_hw_catalog_writer;",
     "GRANT USAGE ON SCHEMA hardware_catalog, user_data TO uad_hw_catalog_writer;",
     "schema USAGE grants differ"),
    ("CREATE SCHEMA software_catalog AUTHORIZATION uad_migrator;", "CREATE SCHEMA software_catalog;",
     "not created with AUTHORIZATION"),
])
def test_matrix_check_catches_drift(old, new, expected):
    assert SQL.count(old) == 1, old
    assert any(expected in p for p in v.check_matrix(SQL.replace(old, new), MATRIX))


@pytest.mark.parametrize("old, new, expected", [
    ("ALTER TABLE user_data.raw_envelopes FORCE ROW LEVEL SECURITY;", "",
     "user_data.raw_envelopes lacks FORCE ROW LEVEL SECURITY"),
    ("|| exists(@.raw_payload))'))\n);\n\nCREATE TABLE software_catalog", "))'))\n);\n\nCREATE TABLE software_catalog",
     "does not block raw_payload"),
    ("CREATE ROLE %I NOLOGIN", "CREATE ROLE %I NOLOGIN BYPASSRLS", "only uad_migrator may have BYPASSRLS"),
])
def test_static_checks_catch_mutations(old, new, expected):
    assert SQL.count(old) == 1, old
    assert any(expected in p for p in v.check_sql(SQL.replace(old, new), ROLLBACK))


def test_matrix_json_is_strict():
    raw = json.loads(v.MATRIX.read_text())
    assert set(raw) == {"version", "owner", "schemas", "tables", "operations", "usage", "grants"}
    assert set(raw["usage"]) == set(raw["grants"])


def test_check_sql_only_mode_needs_no_server(capsys):
    assert v.main(["--check-sql-only"]) == 0
    assert "SKIP live checks" in capsys.readouterr().out


def test_no_top_level_db_directory():
    assert not (v.ROOT / "db").exists()


@pytest.mark.skipif(v.admin_from_env() is None,
                    reason="live PostgreSQL not configured: set UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN")
def test_live_postgres():
    v.run_live(v.admin_from_env())
