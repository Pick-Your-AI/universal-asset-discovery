"""Tests for the tenant-side user_data tables. Synthetic data only.

Static tests always run and execute no SQL. The live test runs every fixture
case on PostgreSQL 16 only when UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN is set;
otherwise it is skipped, never reported as passed.
"""
import importlib.util
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("verify_user_data_tables", HERE / "verify_user_data_tables.py")
v = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(v)

SQL = v.FORWARD.read_text()
ROLLBACK = v.ROLLBACK.read_text()
CASES = v.load_cases()
KNOWN = set(v.tables_in(SQL)) | set(v.BASE_TABLES)
CONTRACT = (v.ROOT / "docs/architecture/contracts/e14-02-user_data-tables.md").read_text()


def test_static_sql_checks_pass():
    assert v.check_sql(SQL, ROLLBACK) == []


def test_every_fixture_case_has_an_explicit_expected_outcome():
    assert v.check_cases(CASES, KNOWN) == []
    assert len(CASES["cases"]) == 20


@pytest.mark.parametrize("old, new, expected", [
    ("FOREIGN KEY (device_id, tenant_id) REFERENCES user_data.devices (device_id, tenant_id)\n);\n\n-- Source-specific",
     "FOREIGN KEY (device_id) REFERENCES user_data.devices (device_id)\n);\n\n-- Source-specific",
     "does not carry tenant_id"),
    ("FOREACH t IN ARRAY ARRAY['consent_events', 'device_lifecycle_events', 'device_identifiers',\n"
     "                             'device_variables', 'software_installations'] LOOP",
     "FOREACH t IN ARRAY ARRAY['device_lifecycle_events', 'device_identifiers',\n"
     "                             'device_variables', 'software_installations'] LOOP",
     "append-only triggers on"),
    ("'consent_events'] LOOP\n        EXECUTE format('ALTER TABLE", "'device_variables'] LOOP\n        EXECUTE format('ALTER TABLE",
     "user_data.consent_events is not in the forced RLS loop"),
    ("    software_catalog_id uuid NULL,",
     "    software_catalog_id uuid NULL REFERENCES software_catalog.software_releases (release_id),",
     "no cross-schema foreign keys"),
])
def test_static_checks_catch_mutations(old, new, expected):
    assert SQL.count(old) == 1, old
    assert any(expected in p for p in v.check_sql(SQL.replace(old, new), ROLLBACK))


def test_rollback_must_drop_every_table():
    broken = ROLLBACK.replace("DROP TABLE IF EXISTS user_data.device_variables;\n", "")
    assert "rollback does not drop user_data.device_variables" in v.check_sql(SQL, broken)


def test_case_checker_catches_missing_expectations():
    import copy
    bad = copy.deepcopy(CASES)
    bad["cases"][0]["expect"] = {}
    bad["cases"][1]["sql"] = "INSERT INTO user_data.no_such_table VALUES (1);"
    del bad["cases"][9]["expect"]["then"]
    problems = v.check_cases(bad, KNOWN)
    assert any("expect needs ok" in p for p in problems)
    assert any("unknown table user_data.no_such_table" in p for p in problems)
    assert any("then query" in p for p in problems)


def test_contract_states_mapping_and_lists_every_case():
    assert "`db/user_data/tables/`" in CONTRACT and "`database/user_data/tables/`" in CONTRACT
    for case in CASES["cases"]:
        assert f"`{case['name']}`" in CONTRACT, case["name"]


def test_no_duplicate_bare_module_names_and_no_db_directory():
    assert not (v.ROOT / "db").exists()
    for name in ("verify_user_data_tables.py", "test_user_data_tables.py"):
        found = [p for p in v.ROOT.rglob(name) if ".git" not in p.parts]
        assert found == [HERE / name], found


@pytest.mark.skipif(v.base.admin_from_env() is None,
                    reason="live PostgreSQL not configured: set UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN")
def test_live_postgres_runs_every_fixture_case():
    assert v.run_live(v.base.admin_from_env(), log=lambda *_: None) == len(CASES["cases"])
