"""Tests for the bounded monthly partition plan. Synthetic data only.

Static tests always run and execute no SQL. The live test (rollover, late
event, pruning, policy parity, tenant access and detach dry run) runs on
PostgreSQL 16 only when UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN is set;
otherwise it is skipped, never reported as passed.
"""
import copy
import importlib.util
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("verify_db_partition_observations", HERE / "verify_db_partition_observations.py")
v = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(v)

SQL = v.FORWARD.read_text()
ROLLBACK = v.ROLLBACK.read_text()
SCENARIO = v.load()
CONTRACT = (v.ROOT / "docs/architecture/contracts/e14-09-partition-observations.md").read_text()


def test_static_checks_pass():
    assert v.check_static(SQL, ROLLBACK, SCENARIO) == []


def test_fixture_late_flags_and_partitions_follow_the_rule():
    late = {r["label"] for r in SCENARIO["rows"] if r["late"]}
    assert late == {"feb-no-time", "mar-late-event", "mar-clock-ahead"}
    boundary = {r["label"]: r["partition"] for r in SCENARIO["rows"] if r["label"] in ("jan-last-second", "feb-first-instant")}
    assert boundary == {"jan-last-second": "observation_history_m2026_01", "feb-first-instant": "observation_history_m2026_02"}


@pytest.mark.parametrize("old, new, expected", [
    (") PARTITION BY RANGE (ingested_at);", ") PARTITION BY RANGE (observed_at);", "range partitioning on ingested_at"),
    ("            EXECUTE format('ALTER TABLE user_data.%I FORCE ROW LEVEL SECURITY', part);\n", "", "partition forced RLS"),
    ("            EXECUTE format('REVOKE ALL ON user_data.%I FROM PUBLIC', part);\n", "", "partition grants revoked"),
    ("    UNION ALL\n    SELECT * FROM user_data.observation_history_monthly\n     WHERE tenant_id = p_tenant AND device_id = p_device AND late\n",
     "    UNION ALL\n    SELECT * FROM user_data.observation_history_monthly\n     WHERE tenant_id = p_tenant AND device_id = p_device\n",
     "late branch"),
    ("CREATE TRIGGER observation_history_monthly_revision", "CREATE TRIGGER observation_history_monthly_other", "revision trigger"),
])
def test_static_checks_catch_mutations(old, new, expected):
    assert SQL.count(old) == 1, old
    assert any(expected in p for p in v.check_static(SQL.replace(old, new), ROLLBACK, SCENARIO))


def test_default_partition_is_refused():
    with_default = SQL + "\nCREATE TABLE user_data.observation_history_rest PARTITION OF user_data.observation_history_monthly DEFAULT;\n"
    assert any("no DEFAULT partition" in p for p in v.check_static(with_default, ROLLBACK, SCENARIO))


def test_fixture_checks_catch_wrong_expectations():
    bad = copy.deepcopy(SCENARIO)
    bad["rows"][0]["late"] = True
    bad["rows"][1]["partition"] = "observation_history_m2026_02"
    problems = v.check_static(SQL, ROLLBACK, bad)
    assert any("late flag" in p for p in problems) and any("ingest month" in p for p in problems)


def test_rollback_drops_detached_partitions_too():
    broken = ROLLBACK.replace("observation_history_m[0-9]{4}_[0-9]{2}$", "never_matches")
    assert any("rollback lacks" in p for p in v.check_static(SQL, broken, SCENARIO))


def test_contract_states_mapping_and_findings():
    assert "`db/partition/observations/`" in CONTRACT and "`database/partition/observations/`" in CONTRACT
    for text in ("do not inherit", "no DEFAULT partition", "late", "ensure_observation_history_partitions", "detach"):
        assert text in CONTRACT, text


def test_no_duplicate_bare_module_names_and_no_db_directory():
    assert not (v.ROOT / "db").exists()
    for name in ("verify_db_partition_observations.py", "test_db_partition_observations.py"):
        found = [p for p in v.ROOT.rglob(name) if ".git" not in p.parts]
        assert found == [HERE / name], found


@pytest.mark.skipif(v.base.admin_from_env() is None,
                    reason="live PostgreSQL not configured: set UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN")
def test_live_rollover_late_event_pruning_parity_and_detach():
    report = v.run_live(v.base.admin_from_env(), log=lambda *_: None)
    for q in SCENARIO["pruning"]:
        assert report[q["name"]] == q["expect_partitions"]
    assert report["detach_dry_run"]["observation_history_m2026_01"]["detachable"] is True
