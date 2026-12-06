"""Tests for controlled catalog update staging (UAD-E14-WP13-T01, #1026).

Static tests always run and execute no SQL: staging/history inventory per
catalog schema, provenance and unit-data guards, append-only promotion
history, fail-closed conflict semantics in the DDL, isolation from user_data,
grants, rollback completeness, the db/ -> database/ path mapping, unique
module names and fixture well-formedness. The live test replays the synthetic
scenarios on PostgreSQL 16 only when UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN
is set; otherwise it is skipped, never reported as passed.
"""
import copy
import importlib.util
from pathlib import Path
import re

import pytest

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("verify_db_catalog_updates", HERE / "verify_db_catalog_updates.py")
v = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(v)

SQL = v.FORWARD.read_text()
ROLLBACK = v.ROLLBACK.read_text()
FIXTURE = v.load()
CONTRACT = (v.ROOT / "docs" / "architecture" / "contracts" / "e14-13-catalog-updates.md").read_text()
STATEMENTS = re.sub(r"--[^\n]*", "", SQL)


def test_static_checks_pass():
    assert v.check_static(SQL, ROLLBACK, FIXTURE) == []


def test_staging_and_history_tables_exist_per_catalog_schema():
    for schema, tables in v.TABLES.items():
        for table in tables:
            assert f"CREATE TABLE {schema}.{table} " in STATEMENTS, (schema, table)


def test_staging_is_isolated_from_user_data():
    assert "user_data" not in STATEMENTS
    assert not re.search(r"tenant_id\s+", STATEMENTS)


def test_provenance_and_unit_data_guards_are_present():
    for schema in v.TABLES:
        assert f"staged_updates_provenance_fields" in STATEMENTS
        assert "provenance->>'rights_basis' IN ('cleared', 'synthetic')" in STATEMENTS
        assert "staged_updates_no_unit_data" in STATEMENTS
        assert "serial_number" in STATEMENTS  # unit keys rejected at any depth


def test_promotion_history_is_append_only():
    for schema in v.TABLES:
        assert f"BEFORE UPDATE OR DELETE ON {schema}.applied_updates" in STATEMENTS, schema


def test_fail_closed_conflict_check_is_encoded():
    assert "catalog_update_conflict" in STATEMENTS
    assert "assertion::text <> rec.assertion::text" in STATEMENTS
    assert "update_state IN ('staged', 'approved', 'applied')" in STATEMENTS


def test_apply_requires_approval_and_verification():
    assert "update % is not approved" in STATEMENTS
    assert "update % is not verified" in STATEMENTS


def test_least_privilege_execute_grants():
    for schema in v.TABLES:
        assert f"REVOKE EXECUTE ON FUNCTION {schema}.apply_update(uuid) FROM PUBLIC;" in STATEMENTS
        assert f"REVOKE EXECUTE ON FUNCTION {schema}.approve_update(uuid) FROM PUBLIC;" in STATEMENTS


def test_rollback_drops_every_table_and_function():
    for schema, tables in v.TABLES.items():
        for table in tables:
            assert f"DROP TABLE IF EXISTS {schema}.{table} CASCADE;" in ROLLBACK
        for function in ("approve_update", "apply_update"):
            assert f"DROP FUNCTION IF EXISTS {schema}.{function}(uuid);" in ROLLBACK


def test_rollback_missing_table_is_flagged():
    broken = ROLLBACK.replace("DROP TABLE IF EXISTS hardware_catalog.staged_updates CASCADE;\n", "")
    assert any("rollback does not drop hardware_catalog.staged_updates" in p
               for p in v.check_static(SQL, broken, FIXTURE))


def test_missing_conflict_check_is_flagged():
    muted = SQL.replace("catalog_update_conflict", "catalog_update_resolved")
    assert any("fail-closed conflict check missing" in p
               for p in v.check_static(muted, ROLLBACK, FIXTURE))


def test_fixture_cases_are_well_formed():
    assert len(FIXTURE["cases"]) == 5
    for case in FIXTURE["cases"]:
        assert case["expectation"] in v.EXPECTATIONS
        assert set(v.PROVENANCE_KEYS) <= set(case["provenance"])
        assert re.fullmatch(r"[0-9a-f]{64}", case["provenance"]["evidence_checksum"].removeprefix("sha256:"))


def test_contract_states_mapping_and_semantics():
    assert "`db/catalog/updates/`" in CONTRACT and "`database/catalog/updates/`" in CONTRACT
    for name in ("staged_updates", "applied_updates", "apply_update", "approve_update"):
        assert f"`{name}`" in CONTRACT, name
    assert "conflict" in CONTRACT and "source-tagged" in CONTRACT
    assert "user_data" in CONTRACT


def test_no_duplicate_bare_module_names_and_no_db_directory():
    assert not (v.ROOT / "db").exists()
    for name in ("verify_db_catalog_updates.py", "test_db_catalog_updates.py"):
        found = [p for p in v.ROOT.rglob(name) if ".git" not in p.parts]
        assert found == [HERE / name], found


@pytest.mark.skipif(v.base.admin_from_env() is None,
                    reason="live PostgreSQL not configured: set UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN")
def test_live_scenario_replay_is_reproducible_and_isolated():
    report = v.run_live(v.base.admin_from_env(), log=lambda *_: None)
    assert report["scenario_outcomes"] == {
        "upd-01-apply-product-title": "applied",
        "upd-02-conflicting-claim": "conflict",
        "upd-03-rejected-not-approved": "rejected_not_approved",
        "upd-04-rejected-unverified": "rejected_unverified",
        "upd-05-software-product-name": "applied",
    }
    assert report["hardware_title"] == "Example CPU A"
    assert report["hardware_applied_updates"] == "1"
    assert report["conflicting_claim_state"] == "approved"  # source-tagged, never applied
    assert report["software_product_name"] == "SearchProduct Renamed"
    assert report["software_applied_updates"] == "1"
