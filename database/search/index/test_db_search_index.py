"""Tests for the data-plane-scoped search indexes (UAD-E14-WP11-T01, #1024).

Static tests always run and execute no SQL: index inventory per plane,
tenant-scoped leading columns on user_data indexes, untouched RLS, rollback
completeness, the db/ -> database/ path mapping, unique module names, and the
normalization golden cases against the Python mirror. The live test (golden
normalization in SQL, tenant isolation, vendor and package alias matching)
runs on PostgreSQL 16 only when UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN is
set; otherwise it is skipped, never reported as passed.
"""
import copy
import importlib.util
from pathlib import Path
import re

import pytest

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("verify_db_search_index", HERE / "verify_db_search_index.py")
v = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(v)

SQL = v.FORWARD.read_text()
ROLLBACK = v.ROLLBACK.read_text()
FIXTURE = v.load()
CONTRACT = (v.ROOT / "docs" / "architecture" / "contracts" / "e14-11-search-index.md").read_text()


def test_static_checks_pass():
    assert v.check_static(SQL, ROLLBACK, FIXTURE) == []


def test_index_inventory_is_scoped_by_data_plane():
    created = v.indexes_in(SQL)
    created_names = sorted(name for name, _, _ in created)
    assert created_names == sorted(v.EXPECTED_INDEXES)
    for name, schema, table in created:
        if name in v.USER_DATA_INDEXES:
            assert schema == "user_data", name
        else:
            assert schema in ("hardware_catalog", "software_catalog"), name


def test_user_data_indexes_lead_with_tenant_id_and_rls_is_untouched():
    statements = re.sub(r"--[^\n]*", "", SQL)
    for name in v.USER_DATA_INDEXES:
        schema, table = v.EXPECTED_INDEXES[name]
        assert re.search(
            rf"CREATE INDEX {name}\s+ON\s+{schema}\.{table}\s*(?:USING\s+\w+\s*)?\(\s*tenant_id",
            SQL,
        ), name
    assert "DISABLE ROW LEVEL SECURITY" not in statements
    assert "DROP POLICY" not in statements
    assert "FORCE ROW LEVEL SECURITY" not in statements


def test_catalog_indexes_never_reference_tenant_id():
    catalog_sql = "\n".join(
        SQL.split(f"CREATE INDEX {name}")[1].split(";")[0]
        for name in v.EXPECTED_INDEXES
        if name not in v.USER_DATA_INDEXES
    )
    assert "tenant_id" not in catalog_sql


def test_rollback_drops_every_index_and_function():
    for name, (schema, _) in v.EXPECTED_INDEXES.items():
        assert f"DROP INDEX IF EXISTS {schema}.{name};" in ROLLBACK, name
    for schema in ("hardware_catalog", "software_catalog", "user_data"):
        assert f"DROP FUNCTION IF EXISTS {schema}.normalize_search_text(text);" in ROLLBACK


def test_rollback_missing_index_is_flagged():
    broken = ROLLBACK.replace("DROP INDEX IF EXISTS hardware_catalog.vendors_search_trgm;\n", "")
    assert any("rollback does not drop vendors_search_trgm" in p
               for p in v.check_static(SQL, broken, FIXTURE))


def test_missing_extension_or_function_is_flagged():
    missing_extension = SQL.replace("CREATE EXTENSION IF NOT EXISTS pg_trgm;\n", "")
    assert any("missing CREATE EXTENSION pg_trgm" in p
               for p in v.check_static(missing_extension, ROLLBACK, FIXTURE))
    missing_function = SQL.replace(
        "CREATE FUNCTION user_data.normalize_search_text(input text) RETURNS text",
        "CREATE FUNCTION user_data.normalize_search_text(input text) RETURNS varchar",
    )
    assert any("missing normalization function in user_data" in p
               for p in v.check_static(missing_function, ROLLBACK, FIXTURE))


def test_normalization_fixture_cases_match_python_mirror():
    for case in FIXTURE["cases"]:
        assert v.normalize_search_text_py(case["input"]) == case["expected"], case["case_id"]


def test_unsupported_locale_is_preserved_never_mangled():
    case = next(c for c in FIXTURE["cases"] if c["case_id"] == "norm-06-unsupported-locale")
    assert "ファンタジー" in case["expected"]
    assert v.normalize_search_text_py(case["input"]) == "ファンタジー os"


def test_contract_states_mapping_and_plane_separation():
    assert "`db/search/index/`" in CONTRACT and "`database/search/index/`" in CONTRACT
    for name in v.EXPECTED_INDEXES:
        assert f"`{name}`" in CONTRACT, name
    assert "tenant_id" in CONTRACT and "ROW LEVEL SECURITY" in CONTRACT


def test_no_duplicate_bare_module_names_and_no_db_directory():
    assert not (v.ROOT / "db").exists()
    for name in ("verify_db_search_index.py", "test_db_search_index.py"):
        found = [p for p in v.ROOT.rglob(name) if ".git" not in p.parts]
        assert found == [HERE / name], found


@pytest.mark.skipif(v.base.admin_from_env() is None,
                    reason="live PostgreSQL not configured: set UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN")
def test_live_normalization_tenant_isolation_and_alias_matching():
    report = v.run_live(v.base.admin_from_env(), log=lambda *_: None)
    assert report["normalization_checked"] == len(FIXTURE["cases"])
    assert report["tenant_isolation"] == {"a": "1", "b": "1", "unset": "0"}
    assert report["vendor_match"] == "1"
    assert report["package_match"] == "1"
    assert report["new_indexes"] == sorted(v.EXPECTED_INDEXES)
