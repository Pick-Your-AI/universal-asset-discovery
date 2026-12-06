"""Tests for the time-versioned observation history. Synthetic data only.

Static tests always run and execute no SQL. The live test (bitemporal timeline
in two insertion orders, ties across two sources, as-of queries, provenance,
RLS and negative cases) runs on PostgreSQL 16 only when UAD_TEST_PG_CONTAINER
or UAD_TEST_PG_DSN is set; otherwise it is skipped, never reported as passed.
"""
import copy
import importlib.util
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("verify_db_history_records", HERE / "verify_db_history_records.py")
v = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(v)

SQL = v.FORWARD.read_text()
ROLLBACK = v.ROLLBACK.read_text()
TIMELINE = v.load()
CONTRACT = (v.ROOT / "docs/architecture/contracts/e14-08-history-records.md").read_text()


def test_static_checks_pass():
    assert v.check_static(SQL, ROLLBACK, TIMELINE) == []


def test_expected_order_follows_the_documented_key():
    assert TIMELINE["expected"]["history_order"] == v.expected_order_from_key(TIMELINE)
    # Ties across two sources: e1/e2 share observed_at (ingested_at decides);
    # e7/e8 share both (source_id decides: boinc b418... before fah cd62...).
    order = TIMELINE["expected"]["history_order"]
    assert order.index("e1") < order.index("e2") and order.index("e7") < order.index("e8")
    assert order[0] == "e4" and order[-1] == "e6"  # late arrival first by valid time; unknown time last


def test_tie_block_expectation_is_by_source_then_record():
    expected = v.tie_expected(TIMELINE)
    assert len(expected) == TIMELINE["tie_block"]["count"] == 30
    boinc = [label for label, source, _ in v.tie_rows(TIMELINE) if source == "boinc"]
    assert expected[:15] == boinc


@pytest.mark.parametrize("old, new, expected", [
    ("ORDER BY h.observed_at ASC NULLS LAST, h.ingested_at, h.source_id, h.source_record_id, h.attribute, h.revision",
     "ORDER BY h.observed_at ASC NULLS LAST, h.ingested_at", "stable order key"),
    ("CREATE TRIGGER observation_history_supersession", "CREATE TRIGGER observation_history_check", "supersession trigger"),
    ("    observed_at timestamptz NULL,", "    observed_at timestamptz NOT NULL,", "nullable without a default"),
    ("FOREIGN KEY (envelope_id, tenant_id) REFERENCES user_data.raw_envelopes (envelope_id, tenant_id)",
     "FOREIGN KEY (envelope_id) REFERENCES user_data.raw_envelopes (envelope_id)", "tenant-qualified envelope"),
])
def test_static_checks_catch_mutations(old, new, expected):
    assert SQL.count(old) == 1, old
    assert any(expected in p for p in v.check_static(SQL.replace(old, new), ROLLBACK, TIMELINE))


def test_fixture_checks_catch_bad_expectations():
    bad = copy.deepcopy(TIMELINE)
    bad["expected"]["history_order"] = ["e1", "e4", "e2", "e3", "e5", "e7", "e8", "e9", "e6"]
    assert any("differs from the order key" in p for p in v.check_static(SQL, ROLLBACK, bad))
    bad = copy.deepcopy(TIMELINE)
    bad["insertion_orders"]["shuffled"] = ["e5", "e3", "e1", "e2", "e4", "e6", "e7", "e8", "e9"]
    assert any("before the row it supersedes" in p for p in v.check_static(SQL, ROLLBACK, bad))


def test_rollback_keeps_the_1015_function():
    broken = ROLLBACK + "\nDROP FUNCTION IF EXISTS user_data.reject_history_rewrite();\n"
    assert any("must not drop the #1015 function" in p for p in v.check_static(SQL, broken, TIMELINE))


def test_contract_states_mapping_and_lists_every_negative_case():
    assert "`db/history/records/`" in CONTRACT and "`database/history/records/`" in CONTRACT
    for case in TIMELINE["negative_cases"]:
        assert f"`{case['name']}`" in CONTRACT, case["name"]


def test_no_duplicate_bare_module_names_and_no_db_directory():
    assert not (v.ROOT / "db").exists()
    for name in ("verify_db_history_records.py", "test_db_history_records.py"):
        found = [p for p in v.ROOT.rglob(name) if ".git" not in p.parts]
        assert found == [HERE / name], found


@pytest.mark.skipif(v.base.admin_from_env() is None,
                    reason="live PostgreSQL not configured: set UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN")
def test_live_bitemporal_timeline_ties_and_negative_cases():
    results = v.run_live(v.base.admin_from_env(), log=lambda *_: None)
    assert results["arrival"] == results["shuffled"]
    assert results["arrival"]["history"] == TIMELINE["expected"]["history_order"]
