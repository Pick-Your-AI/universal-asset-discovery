"""Tests for the referential and temporal invariants. Synthetic data only.

Static tests always run and execute no SQL. The live test (stack introspection,
every negative SQL case and every concurrent race) runs on PostgreSQL 16 only
when UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN is set; otherwise it is skipped,
never reported as passed.
"""
import copy
import importlib.util
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("verify_db_invariants", HERE / "verify_db_invariants.py")
v = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(v)

SQL = v.FORWARD.read_text()
ROLLBACK = v.ROLLBACK.read_text()
REGISTRY = v.load(v.REGISTRY)
CASES = v.load(v.CASES)
CONTRACT = (v.ROOT / "docs/architecture/contracts/e14-06-constraints-invariants.md").read_text()


def test_static_sql_checks_pass():
    assert v.check_sql(SQL, ROLLBACK) == []


def test_registry_matches_every_enumeration_in_the_stack():
    enumerations = v.stack_enumerations()
    assert len(enumerations) == 18
    assert v.check_registry(REGISTRY, enumerations) == []


def test_every_case_and_race_has_an_explicit_expected_outcome():
    assert v.check_cases(CASES) == []
    assert (len(CASES["cases"]), len(CASES["races"])) == (23, 5)


@pytest.mark.parametrize("mutate, expected", [
    (lambda r: r["enumerations"]["hardware_catalog.revisions.revision_status"].update(unknown="unknown"),
     "lacks its unknown token"),
    (lambda r: r["enumerations"].pop("user_data.consent_events.decision"), "registry and DDL differ"),
    (lambda r: r["enumerations"]["user_data.tenant_members.role"].pop("reason"), "needs a reason"),
])
def test_registry_check_catches_mutations(mutate, expected):
    registry = copy.deepcopy(REGISTRY)
    mutate(registry)
    assert any(expected in p for p in v.check_registry(registry, v.stack_enumerations()))


def test_registry_check_catches_an_enumeration_that_drops_unknown():
    enumerations = v.stack_enumerations()
    enumerations["software_catalog.software_release_licenses.license_state"].remove("unknown")
    assert any("lacks its unknown token" in p for p in v.check_registry(REGISTRY, enumerations))


@pytest.mark.parametrize("old, new, expected", [
    ("    PERFORM pg_advisory_xact_lock(hashtextextended(NEW.tenant_id::text || NEW.device_id::text, 0));\n", "",
     "lifecycle order with lock"),
    ("ALTER TABLE user_data.device_associations ADD CONSTRAINT device_associations_one_primary_user",
     "ALTER TABLE user_data.device_associations ADD CONSTRAINT device_associations_any_primary_user", "one primary user"),
    ("-- Functions live in public", "CREATE SCHEMA uad_extra;\n-- Functions live in public", "must not create a schema"),
])
def test_static_checks_catch_mutations(old, new, expected):
    assert SQL.count(old) == 1, old
    assert any(expected in p for p in v.check_sql(SQL.replace(old, new), ROLLBACK))


def test_rollback_must_remove_every_function():
    broken = ROLLBACK.replace("DROP FUNCTION IF EXISTS public.uad_inv_check_lifecycle_order();\n", "")
    assert "rollback does not drop uad_inv_check_lifecycle_order" in v.check_sql(SQL, broken)


def test_contract_states_mapping_and_lists_every_case_and_race():
    assert "`db/constraints/invariants/`" in CONTRACT and "`database/constraints/invariants/`" in CONTRACT
    for item in CASES["cases"] + CASES["races"]:
        assert f"`{item['name']}`" in CONTRACT, item["name"]
    for key in REGISTRY["enumerations"]:
        assert f"`{key}`" in CONTRACT, key


def test_no_duplicate_bare_module_names_and_no_db_directory():
    assert not (v.ROOT / "db").exists()
    for name in ("verify_db_invariants.py", "test_db_invariants.py"):
        found = [p for p in v.ROOT.rglob(name) if ".git" not in p.parts]
        assert found == [HERE / name], found


@pytest.mark.skipif(v.base.admin_from_env() is None,
                    reason="live PostgreSQL not configured: set UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN")
def test_live_postgres_cases_races_and_introspection():
    assert v.run_live(v.base.admin_from_env(), log=lambda *_: None) == (len(CASES["cases"]), len(CASES["races"]))
