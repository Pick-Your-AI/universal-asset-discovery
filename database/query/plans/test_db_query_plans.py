"""Tests for read-path plans of representative high-cardinality queries. Synthetic data only.

Static tests always run and execute no SQL. The live test (plans, latency and
pages before and after, as the RLS-bound tenant reader with keyset pagination)
runs on PostgreSQL 16 only when UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN is
set; otherwise it is skipped, never reported as passed.
"""
import copy
import importlib.util
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("verify_db_query_plans", HERE / "verify_db_query_plans.py")
v = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(v)

SQL = v.FORWARD.read_text()
ROLLBACK = v.ROLLBACK.read_text()
FIXTURE = v.load()
CONTRACT = (v.ROOT / "docs/architecture/contracts/e14-10-query-plans.md").read_text()


def test_static_checks_pass():
    assert v.check_static(SQL, ROLLBACK, FIXTURE) == []


def test_every_query_pages_by_keyset_on_a_total_order():
    for q in FIXTURE["queries"]:
        first, second = v.page_sql(q), v.page_sql(q, ["x"] * len(q["order"]))
        assert "OFFSET" not in first.upper() and f"LIMIT {q['page_size']}" in first
        op = ">" if q["direction"] == "asc" else "<"
        assert f"({', '.join(q['order'])}) {op} (" in second
        assert f"ORDER BY {q['order_sql']}" in first


def test_many_installs_order_matches_its_index_nulls_ordering():
    q = next(q for q in FIXTURE["queries"] if q["name"] == "many_installs")
    assert q["order_sql"] == "observed_at DESC NULLS LAST, installation_id DESC"
    assert "(tenant_id, device_id, observed_at DESC NULLS LAST, installation_id DESC)" in SQL


@pytest.mark.parametrize("mutate, expected", [
    (lambda s: s.replace("DROP INDEX user_data.software_installations_tenant_device_observed_idx;\n", ""),
     "must replace the #1020 installations index"),
    (lambda s: s + "\nCREATE INDEX software_installations_extra_idx ON user_data.software_installations (collector_version);\n",
     "serves no query"),
    (lambda s: s + "\nALTER TABLE user_data.software_installations NO FORCE ROW LEVEL SECURITY;\n", "must not touch RLS"),
])
def test_static_checks_catch_mutations(mutate, expected):
    assert any(expected in p for p in v.check_static(mutate(SQL), ROLLBACK, FIXTURE))


def test_rollback_must_restore_replaced_indexes():
    broken = ROLLBACK.replace("CREATE INDEX IF NOT EXISTS software_installations_tenant_device_observed_idx", "-- removed")
    assert any("restore the #1020 index" in p for p in v.check_static(SQL, broken, FIXTURE))


def test_fixture_rules():
    assert FIXTURE["synthetic"] is True
    bad = copy.deepcopy(FIXTURE)
    bad["queries"][1]["order_sql"] = "installation_id DESC, observed_at DESC"
    assert any("order_sql must list" in p for p in v.check_static(SQL, ROLLBACK, bad))


def test_contract_states_mapping_and_every_query():
    assert "`db/query/plans/`" in CONTRACT and "`database/query/plans/`" in CONTRACT
    for q in FIXTURE["queries"]:
        assert f"`{q['name']}`" in CONTRACT and f"`{q['index_after']}`" in CONTRACT, q["name"]


def test_no_duplicate_bare_module_names_and_no_db_directory():
    assert not (v.ROOT / "db").exists()
    for name in ("verify_db_query_plans.py", "test_db_query_plans.py"):
        found = [p for p in v.ROOT.rglob(name) if ".git" not in p.parts]
        assert found == [HERE / name], found


@pytest.mark.skipif(v.base.admin_from_env() is None,
                    reason="live PostgreSQL not configured: set UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN")
def test_live_plans_before_and_after_keep_tenant_and_pagination_semantics():
    report = v.run_live(v.base.admin_from_env(), log=lambda *_: None)
    for q in FIXTURE["queries"]:
        after = report["after"][q["name"]]
        assert q["index_after"] in after["plan"]["indexes"] and "Seq Scan" not in after["plan"]["nodes"]
        assert after["walk"] == report["before"][q["name"]]["walk"] == after["reference"]
