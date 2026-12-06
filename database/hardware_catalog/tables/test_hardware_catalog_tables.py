"""Tests for the hardware catalog tables. Synthetic data only.

Static tests always run and execute no SQL. The live test (introspection, every
fixture case, role access) runs on PostgreSQL 16 only when UAD_TEST_PG_CONTAINER
or UAD_TEST_PG_DSN is set; otherwise it is skipped, never reported as passed.
"""
import copy
import importlib.util
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("verify_hardware_catalog_tables", HERE / "verify_hardware_catalog_tables.py")
v = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(v)

SQL = v.FORWARD.read_text()
ROLLBACK = v.ROLLBACK.read_text()
MODEL = v.load_model()
CASES = v.load_cases()
CONTRACT = (v.ROOT / "docs/architecture/contracts/e14-03-hardware_catalog-tables.md").read_text()


def test_static_sql_checks_pass_against_the_239_contract():
    assert v.check_sql(SQL, ROLLBACK, MODEL) == []


def test_every_fixture_case_has_an_explicit_expected_outcome():
    assert v.check_cases(CASES) == []
    assert len(CASES["cases"]) == 23


@pytest.mark.parametrize("old, new, expected", [
    ("    title text NOT NULL CHECK (length(title) >= 1),",
     "    title text NOT NULL CHECK (length(title) >= 1),\n    serial_number text NULL,",
     "forbidden column serial_number"),
    ("    alias text NOT NULL CHECK (length(alias) >= 1),",
     "    alias text NOT NULL CHECK (length(alias) >= 1),\n    tenant_id uuid NULL,",
     "forbidden column tenant_id"),
    ("|| @.key == \"mac_address\" ", "", "evidence key check does not forbid mac_address"),
    ("WHEN 'tdp' THEN 'W' END", "WHEN 'tdp' THEN 'kW' END", "specification units differ"),
    ("'motherboard', 'network', 'other'", "'motherboard', 'other'", "category list differs"),
    ("CREATE UNIQUE INDEX revisions_one_unresolved_per_product", "CREATE INDEX revisions_any_unresolved",
     "explicit unknown revision rules"),
    ("    product_id text NOT NULL REFERENCES hardware_catalog.products (product_id),\n    revision_label",
     "    product_id text NOT NULL REFERENCES hardware_catalog.products (product_id),\n"
     "    owner_device uuid REFERENCES user_data.devices (device_id),\n    revision_label",
     "a foreign key leaves hardware_catalog"),
])
def test_static_checks_catch_mutations(old, new, expected):
    assert SQL.count(old) == 1, old
    assert any(expected in p for p in v.check_sql(SQL.replace(old, new), ROLLBACK, MODEL))


def test_model_drift_is_caught():
    drifted = copy.deepcopy(MODEL)
    drifted["forbidden_fields"].append("imei")
    drifted["spec_units"]["power_draw"] = "W"
    problems = v.check_sql(SQL, ROLLBACK, drifted)
    assert any("does not forbid imei" in p for p in problems)
    assert any("specification units differ" in p for p in problems)


def test_rollback_must_drop_the_event_trigger():
    broken = ROLLBACK.replace("DROP EVENT TRIGGER IF EXISTS hardware_catalog_no_unit_columns;\n", "")
    assert "rollback does not drop the event trigger" in v.check_sql(SQL, broken, MODEL)


def test_contract_states_mapping_and_lists_every_case():
    assert "`db/hardware_catalog/tables/`" in CONTRACT and "`database/hardware_catalog/tables/`" in CONTRACT
    for case in CASES["cases"]:
        assert f"`{case['name']}`" in CONTRACT, case["name"]


def test_no_duplicate_bare_module_names_and_no_db_directory():
    assert not (v.ROOT / "db").exists()
    for name in ("verify_hardware_catalog_tables.py", "test_hardware_catalog_tables.py"):
        found = [p for p in v.ROOT.rglob(name) if ".git" not in p.parts]
        assert found == [HERE / name], found


@pytest.mark.skipif(v.base.admin_from_env() is None,
                    reason="live PostgreSQL not configured: set UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN")
def test_live_postgres_introspection_and_every_fixture_case():
    assert v.run_live(v.base.admin_from_env(), log=lambda *_: None) == len(CASES["cases"])
