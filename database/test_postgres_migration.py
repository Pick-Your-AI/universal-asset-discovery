"""Static checks always run. Live checks run only with UAD_TEST_PG_CONTAINER or
UAD_TEST_PG_DSN set; otherwise they are reported as skipped, never as passed."""
import importlib.util
from pathlib import Path

import pytest

_spec = importlib.util.spec_from_file_location("verify_postgres", Path(__file__).with_name("verify_postgres.py"))
verify = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(verify)

FORWARD = verify.FORWARD.read_text()
ROLLBACK = verify.ROLLBACK.read_text()


def test_static_checks_pass():
    assert verify.check_sql(FORWARD, ROLLBACK) == []


@pytest.mark.parametrize("old, new, expected", [
    ("ALTER TABLE user_data.raw_envelopes FORCE ROW LEVEL SECURITY;", "",
     "user_data.raw_envelopes lacks FORCE ROW LEVEL SECURITY"),
    ("CREATE POLICY tenant_isolation ON user_data.observations", "CREATE POLICY x ON user_data.other",
     "user_data.observations has no policy"),
    ("|| exists(@.raw_payload))'))\n);\n\nCREATE TABLE software_catalog", "))'))\n);\n\nCREATE TABLE software_catalog",
     "hardware_catalog.hardware_products CHECK hardware_products_no_unit_data does not block raw_payload"),
    ("GRANT USAGE ON SCHEMA hardware_catalog TO uad_hw_catalog_writer;",
     "GRANT USAGE ON SCHEMA hardware_catalog, user_data TO uad_hw_catalog_writer;",
     "catalog role granted user_data access"),
    ("GRANT SELECT ON user_data.devices, user_data.observations TO uad_tenant_reader;",
     "GRANT SELECT ON user_data.devices, user_data.raw_envelopes TO uad_tenant_reader;",
     "uad_tenant_reader is granted raw_envelopes"),
])
def test_static_checks_catch_mutations(old, new, expected):
    assert FORWARD.count(old) == 1, f"mutation anchor not unique: {old!r}"
    problems = verify.check_sql(FORWARD.replace(old, new), ROLLBACK)
    assert any(expected in p for p in problems), problems


def test_static_checks_catch_incomplete_rollback():
    problems = verify.check_sql(FORWARD, ROLLBACK.replace("DROP SCHEMA IF EXISTS software_catalog CASCADE;", ""))
    assert "rollback does not drop schema software_catalog" in problems


def test_check_sql_only_mode_needs_no_server(capsys):
    assert verify.main(["--check-sql-only"]) == 0
    assert "SKIP live checks" in capsys.readouterr().out


def test_live_mode_without_target_refuses(monkeypatch):
    monkeypatch.delenv("UAD_TEST_PG_CONTAINER", raising=False)
    monkeypatch.delenv("UAD_TEST_PG_DSN", raising=False)
    assert verify.main([]) == 2


@pytest.mark.skipif(verify.admin_from_env() is None,
                    reason="live PostgreSQL not configured: set UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN")
def test_live_postgres():
    verify.run_live(verify.admin_from_env())
