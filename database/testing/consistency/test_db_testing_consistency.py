"""Tests for the transactional consistency harness (UAD-E14-WP18-T01, #1085).

Static tests always run and execute no SQL: fixture well-formedness, the four
consistency dimensions present in the harness, the stack files, the contract
mapping, unique module names and the zero-top-level-db rule. The live test
applies the full database stack on PostgreSQL 16, validates snapshot
integrity across rollback+reapply, the cross-schema boundary, append-only
history triggers, RLS isolation and the negative controls — only when
UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN is set; otherwise it is skipped,
never reported as passed.
"""
import importlib.util
from pathlib import Path
import re

import pytest

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "verify_db_testing_consistency", HERE / "verify_db_testing_consistency.py"
)
v = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(v)

FIXTURE = v.load()
CONTRACT = v.CONTRACT_PATH.read_text(encoding="utf-8")


def test_static_checks_pass():
    module_source = (HERE / "verify_db_testing_consistency.py").read_text(encoding="utf-8")
    assert v.check_static(FIXTURE, module_source, CONTRACT) == []


def test_fixture_well_formed():
    assert set(FIXTURE["tenants"]) == {"a", "b"}
    assert set(FIXTURE["devices"]) == {"a", "b"}
    for key in FIXTURE["tenants"]:
        assert v.UUID_RE.fullmatch(FIXTURE["tenants"][key])
    for key in FIXTURE["devices"]:
        assert v.UUID_RE.fullmatch(FIXTURE["devices"][key])
    for table, count in FIXTURE["seed"]["expected_counts"].items():
        assert count >= 0 and table.count(".") == 1, (table, count)
    assert FIXTURE["rls_expectations"] == {"a": "1", "b": "1", "unset": "0"}


def test_harness_covers_all_four_dimensions():
    source = (HERE / "verify_db_testing_consistency.py").read_text(encoding="utf-8")
    for function in ("snapshot_state", "verify_boundaries", "verify_append_only",
                     "verify_rls_isolation", "verify_negative_controls"):
        assert f"def {function}(" in source, function
    assert "ROLLBACK_STACK" in source and len(v.ROLLBACK_STACK) == len(v.STACK)


def test_stack_and_rollback_files_exist():
    for path in (*v.STACK, *v.ROLLBACK_STACK):
        assert path.is_file(), path


def test_contract_states_mapping_and_semantics():
    assert "`db/testing/consistency/`" in CONTRACT and "`database/testing/consistency/`" in CONTRACT
    lower = CONTRACT.lower()
    for fragment in ("snapshot integrity", "cross-schema boundary", "append-only",
                     "rls isolation", "rollback", "reapply", "orphan", "duplication"):
        assert fragment in lower, fragment


def test_no_duplicate_bare_module_names_and_no_db_directory():
    assert not (v.ROOT / "db").exists()
    for name in ("verify_db_testing_consistency.py", "test_db_testing_consistency.py"):
        found = [p for p in v.ROOT.rglob(name) if ".git" not in p.parts]
        assert found == [HERE / name], found


@pytest.mark.skipif(v.base.admin_from_env() is None,
                    reason="live PostgreSQL not configured: set UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN")
def test_live_consistency_across_snapshots_migrations_and_rls():
    report = v.run_live(v.base.admin_from_env(), log=lambda *_: None)
    assert report["snapshots_equal"] is True
    assert report["boundaries"] == {
        "fk_violations": "0",
        "catalog_unit_columns": "0",
        "enum_types": "0",
    }
    assert report["append_only"]["rewrites_refused"] == len(FIXTURE["append_only_tables"]) * 3
    assert report["append_only"]["rows_unchanged"] is True
    assert report["rls"]["reads"] == FIXTURE["rls_expectations"]
    assert report["rls"]["cross_tenant_write_refused"] is True
    assert report["negative_controls"] == {
        "race_rollback_clean": True,
        "orphan_refused": True,
        "duplicate_refused": True,
    }
    assert report["first_snapshot"]["counts"] == {
        key: str(value) for key, value in FIXTURE["seed"]["expected_counts"].items()
    }
