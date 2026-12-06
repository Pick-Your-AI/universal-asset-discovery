"""Tests for indexes on measured query shapes. Synthetic, deterministic data only.

Static tests always run and execute no SQL. The live test (EXPLAIN evidence and
ingest write cost before and after the indexes, at the pinned scale) runs on
PostgreSQL 16 only when UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN is set;
otherwise it is skipped, never reported as passed.
"""
import copy
import importlib.util
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("verify_db_indexing", HERE / "verify_db_indexing.py")
v = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(v)

SQL = v.FORWARD.read_text()
ROLLBACK = v.ROLLBACK.read_text()
FIXTURE = v.load()
CONTRACT = (v.ROOT / "docs/architecture/contracts/e14-07-indexing-access.md").read_text()


def test_static_checks_pass():
    assert v.check_static(SQL, ROLLBACK, FIXTURE) == []


def test_index_count_equals_justified_shapes():
    created = [name for name, _, _ in v.indexes_in(SQL)]
    justified = [s["index"] for s in FIXTURE["shapes"] if s["new"]]
    assert sorted(created) == sorted(justified)
    assert len(created) == FIXTURE["budgets"]["max_new_indexes"] == 6


def test_unjustified_index_is_flagged():
    extra = SQL + "\nCREATE INDEX observations_collector_version_idx\n    ON user_data.observations (collector_version);\n"
    assert any("unjustified indexes ['observations_collector_version_idx']" in p
               for p in v.check_static(extra, ROLLBACK, FIXTURE))


def test_shape_without_its_index_is_flagged():
    missing = SQL.replace("CREATE INDEX software_packages_release_idx\n    ON software_catalog.software_packages (release_id);\n", "")
    assert any("shapes without their index ['software_packages_release_idx']" in p
               for p in v.check_static(missing, ROLLBACK, FIXTURE))


def test_index_on_the_wrong_table_is_flagged():
    moved = SQL.replace("ON user_data.device_variables (tenant_id, device_id, name, observed_at DESC NULLS LAST)",
                        "ON user_data.software_installations (tenant_id, device_id, observed_at)")
    assert any("not in the shape's query" in p for p in v.check_static(moved, ROLLBACK, FIXTURE))


def test_budget_and_scale_are_enforced():
    tight = copy.deepcopy(FIXTURE)
    tight["budgets"]["max_new_indexes"] = 5
    assert any("exceed the budget" in p for p in v.check_static(SQL, ROLLBACK, tight))
    big = copy.deepcopy(FIXTURE)
    big["scale"]["observations_per_device"] = 100
    assert any("30,000-row ANALYZE sample" in p for p in v.check_static(SQL, ROLLBACK, big))


def test_rollback_drops_every_index():
    broken = ROLLBACK.replace("DROP INDEX IF EXISTS user_data.observations_tenant_catalog_idx;\n", "")
    assert "rollback does not drop observations_tenant_catalog_idx" in v.check_static(SQL, broken, FIXTURE)


def test_contract_states_mapping_and_lists_every_shape():
    assert "`db/indexing/access/`" in CONTRACT and "`database/indexing/access/`" in CONTRACT
    for shape in FIXTURE["shapes"]:
        assert f"`{shape['name']}`" in CONTRACT and f"`{shape['index']}`" in CONTRACT, shape["name"]


def test_no_duplicate_bare_module_names_and_no_db_directory():
    assert not (v.ROOT / "db").exists()
    for name in ("verify_db_indexing.py", "test_db_indexing.py"):
        found = [p for p in v.ROOT.rglob(name) if ".git" not in p.parts]
        assert found == [HERE / name], found


@pytest.mark.skipif(v.base.admin_from_env() is None,
                    reason="live PostgreSQL not configured: set UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN")
def test_live_explain_and_write_cost_within_budgets():
    report = v.run_live(v.base.admin_from_env(), log=lambda *_: None)
    assert report["ingest_wal_ratio"] <= FIXTURE["budgets"]["ingest_wal_ratio_max"]
    assert sorted(report["new_indexes"]) == sorted(s["index"] for s in FIXTURE["shapes"] if s["new"])
