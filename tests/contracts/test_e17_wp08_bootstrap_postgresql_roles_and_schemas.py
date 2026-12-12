"""Contract tests for deploy/postgres/bootstrap.sql (UAD-E17-WP08-T01 #1285, #1308).

100% offline by default using synthetic fixtures and parsed pg_catalog/role-matrix
evaluation. Optional live PostgreSQL 16 verification runs only when
UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN is explicitly set.
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import re
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
MOD_PATH = ROOT / "deploy" / "postgres" / "e17_wp08_bootstrap_postgresql_roles_and_schemas.py"
_SPEC = importlib.util.spec_from_file_location(
    "e17_wp08_bootstrap_postgresql_roles_and_schemas", MOD_PATH
)
assert _SPEC is not None and _SPEC.loader is not None
v = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = v
_SPEC.loader.exec_module(v)

SQL = v.BOOTSTRAP_SQL.read_text(encoding="utf-8")
MATRIX = v.load_matrix()
DOC = (ROOT / "docs" / "release" / "bootstrap-postgresql-roles-and-schemas.md").read_text(
    encoding="utf-8"
)


def test_required_deliverables_exist_and_no_top_level_db():
    assert v.BOOTSTRAP_SQL.is_file()
    assert v.ACCESS_MATRIX.is_file()
    assert not (ROOT / "db").exists()
    assert "deploy/postgres/bootstrap.sql" in DOC


def test_static_bootstrap_checks_pass():
    assert v.check_bootstrap_sql(SQL, MATRIX) == []


def test_pinned_postgres_release_matches_compose_and_workflow():
    compose_text = (ROOT / "dev" / "compose.yaml").read_text(encoding="utf-8")
    workflow_text = (ROOT / ".github" / "workflows" / "validate.yml").read_text(encoding="utf-8")
    pinned_image = MATRIX["pinned_postgres_release"]["image"]
    assert pinned_image == "postgres:16.8-alpine"
    assert pinned_image in compose_text
    assert pinned_image in workflow_text
    assert "160000" in SQL and "170000" in SQL


def test_bootstrap_idempotency_markers_for_clean_rerun():
    fwd = v.strip_comments(SQL)
    for schema in v.SCHEMAS:
        assert f"CREATE SCHEMA IF NOT EXISTS {schema} AUTHORIZATION uad_migrator;" in fwd
        assert f"ALTER SCHEMA {schema} OWNER TO uad_migrator;" in fwd
    for table in ("user_data.tenants", "user_data.devices", "user_data.raw_envelopes",
                  "user_data.observations", "hardware_catalog.hardware_products",
                  "software_catalog.software_releases", "public.uad_migration_ledger"):
        assert f"CREATE TABLE IF NOT EXISTS {table}" in fwd
    assert "pg_policies" in fwd
    assert "IF NOT EXISTS (SELECT 1 FROM pg_roles" in fwd
    assert "REVOKE ALL ON TABLE" in fwd


def test_ledger_is_created_outside_the_migrator_role_then_handed_back():
    """PostgreSQL 15+ gives non-owners no CREATE on public, so the ledger must be
    created after RESET ROLE, owned by uad_migrator, and the role restored after."""
    lines = [ln.strip() for ln in v.strip_comments(SQL).splitlines() if ln.strip()]
    create = lines.index("CREATE TABLE IF NOT EXISTS public.uad_migration_ledger (")
    roles = [i for i, ln in enumerate(lines) if ln in ("RESET ROLE;", "SET LOCAL ROLE uad_migrator;")]
    before = [lines[i] for i in roles if i < create]
    after = [lines[i] for i in roles if i > create]
    assert before and before[-1] == "RESET ROLE;"
    owner = lines.index("ALTER TABLE public.uad_migration_ledger OWNER TO uad_migrator;")
    revoke = lines.index("REVOKE ALL ON public.uad_migration_ledger FROM PUBLIC;")
    assert create < owner < revoke
    assert after and after[0] == "SET LOCAL ROLE uad_migrator;"
    assert revoke < next(i for i in roles if i > create)


def test_separated_migration_application_and_backup_roles():
    roles = MATRIX["roles"]
    assert roles["uad_migrator"]["category"] == "migration"
    assert roles["uad_migrator"]["bypassrls"] is True
    assert roles["uad_migrator"]["can_create_in_schemas"] is True

    assert roles["uad_backup_reader"]["category"] == "backup"
    assert roles["uad_backup_reader"]["bypassrls"] is True
    assert roles["uad_backup_reader"]["can_create_in_schemas"] is False
    # Backup role has SELECT only across all 6 tables, zero writes.
    backup_grants = MATRIX["grants"]["uad_backup_reader"]
    assert set(backup_grants) == set(MATRIX["tables"])
    assert all(privs == ["SELECT"] for privs in backup_grants.values())

    app_roles = [r for r, attrs in roles.items() if attrs["category"] == "application"]
    assert len(app_roles) == 7
    for role in app_roles:
        assert roles[role]["login"] is False
        assert roles[role]["bypassrls"] is False
        assert roles[role]["superuser"] is False
        assert roles[role]["can_create_in_schemas"] is False


def test_synthetic_role_matrix_matches_expected_grants():
    sim = v.simulate_synthetic_role_matrix(SQL, MATRIX)
    assert sim["mismatches"] == []
    # 9 roles * (6 tables * 4 ops + 3 schema CREATE + 1 database CREATE_SCHEMA) = 252 cells
    assert sim["total_cells"] == 9 * (6 * 4 + 3 + 1)
    assert sim["total_cells"] == 252
    # Only uad_migrator may CREATE in schemas or CREATE SCHEMA at database level.
    schema_creators = {
        c["role"] for c in sim["cells"] if c["operation"] in {"CREATE", "CREATE_SCHEMA"} and c["allowed"]
    }
    assert schema_creators == {"uad_migrator"}
    # Only uad_migrator, uad_raw_envelope_reader, and uad_backup_reader may SELECT raw_envelopes.
    raw_readers = {
        c["role"]
        for c in sim["cells"]
        if c["target"] == "user_data.raw_envelopes" and c["operation"] == "SELECT" and c["allowed"]
    }
    assert raw_readers == {"uad_migrator", "uad_raw_envelope_reader", "uad_backup_reader"}


def test_catalog_facts_and_allowed_denied_statements_without_connection_data():
    facts = v.capture_catalog_facts(SQL, MATRIX)
    assert facts["connection_data_redacted"] is True
    pg_facts = facts["pg_catalog_facts"]
    assert [ns["nspname"] for ns in pg_facts["pg_namespace"]] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert all(ns["owner"] == "uad_migrator" and not ns["public_create"] for ns in pg_facts["pg_namespace"])
    assert pg_facts["hardware_catalog_has_serial_column"] is False
    assert "serial_number" not in pg_facts["hardware_catalog_columns"]
    assert "serial" not in pg_facts["hardware_catalog_columns"]
    assert set(pg_facts["rls_enforced_tables"]) == {
        "user_data.tenants",
        "user_data.devices",
        "user_data.raw_envelopes",
        "user_data.observations",
    }
    assert set(pg_facts["pg_default_acl"]) == {
        "uad_backup_reader",
        "uad_catalog_reader",
        "uad_tenant_reader",
        "uad_hw_catalog_writer",
        "uad_sw_catalog_writer",
    }

    probes = facts["statement_probes"]
    assert len(probes) >= 14
    for probe in probes:
        assert probe["actual"] == probe["expected"], probe


def test_connection_data_redaction_guard():
    with pytest.raises(ValueError, match="Connection data"):
        v.assert_no_connection_data({"dsn": "postgresql://user:example_pw@127.0.0.1:5432/uad"})
    with pytest.raises(ValueError, match="Connection data"):
        v.assert_no_connection_data("host=10.0.0.5 password=example-secret")
    v.assert_no_connection_data(json.dumps(v.capture_catalog_facts(SQL, MATRIX)))


@pytest.mark.parametrize(
    "old, new, expected_fragment",
    [
        (
            "IF v_ver < 160000 OR v_ver >= 170000 THEN",
            "IF v_ver < 140000 THEN",
            "pinned PostgreSQL 16",
        ),
        (
            "CREATE ROLE %I NOLOGIN NOBYPASSRLS NOSUPERUSER NOCREATEDB NOCREATEROLE",
            "CREATE ROLE %I NOLOGIN BYPASSRLS NOSUPERUSER NOCREATEDB NOCREATEROLE",
            "must not have BYPASSRLS",
        ),
        (
            "CREATE ROLE uad_backup_reader NOLOGIN BYPASSRLS NOSUPERUSER NOCREATEDB NOCREATEROLE;",
            "CREATE ROLE uad_backup_reader LOGIN BYPASSRLS SUPERUSER NOCREATEDB NOCREATEROLE;",
            "SUPERUSER",
        ),
        (
            "EXECUTE format('REVOKE CREATE ON DATABASE %I FROM PUBLIC', db_name);",
            "-- removed database create revoke",
            "revoke CREATE ON DATABASE from PUBLIC",
        ),
        (
            "CREATE SCHEMA IF NOT EXISTS user_data AUTHORIZATION uad_migrator;",
            "CREATE SCHEMA user_data AUTHORIZATION uad_migrator;",
            "must idempotently create",
        ),
        (
            "model_name text NOT NULL,",
            "model_name text NOT NULL,\n    serial_number text NULL,",
            "forbidden unit/serial columns",
        ),
        (
            "|| exists(@.raw_payload))'))\n);\n\n-- Software catalog",
            "))'))\n);\n\n-- Software catalog",
            "does not block raw_payload",
        ),
        (
            "ALTER TABLE user_data.raw_envelopes FORCE ROW LEVEL SECURITY;",
            "",
            "user_data.raw_envelopes lacks FORCE ROW LEVEL SECURITY",
        ),
        (
            "catalog_id uuid NULL,",
            "catalog_id uuid NULL REFERENCES hardware_catalog.hardware_products (product_id),",
            "cross-schema foreign key",
        ),
        (
            "GRANT SELECT ON user_data.devices, user_data.observations TO uad_tenant_reader;",
            "GRANT SELECT ON user_data.devices, user_data.observations, user_data.raw_envelopes TO uad_tenant_reader;",
            "table grants differ",
        ),
        (
            "GRANT SELECT ON ALL TABLES IN SCHEMA user_data, hardware_catalog, software_catalog TO uad_backup_reader;",
            "GRANT SELECT, INSERT ON ALL TABLES IN SCHEMA user_data, hardware_catalog, software_catalog TO uad_backup_reader;",
            "non-SELECT privileges",
        ),
        (
            "GRANT USAGE ON SCHEMA hardware_catalog TO uad_hw_catalog_writer;",
            "GRANT ALL ON SCHEMA hardware_catalog TO uad_hw_catalog_writer;",
            "must not issue GRANT ALL",
        ),
        (
            "ALTER DEFAULT PRIVILEGES FOR ROLE uad_migrator\n    IN SCHEMA software_catalog\n    GRANT SELECT, INSERT, UPDATE ON TABLES TO uad_sw_catalog_writer;",
            "",
            "default privileges differ",
        ),
    ],
)
def test_negative_mutations_fail_closed(old: str, new: str, expected_fragment: str):
    assert SQL.count(old) == 1, f"mutation anchor not unique: {old!r}"
    mutated = SQL.replace(old, new)
    problems = v.check_bootstrap_sql(mutated, MATRIX)
    assert any(expected_fragment in p for p in problems), problems


def test_role_matrix_catches_database_create_drift():
    mutated = SQL.replace(
        "EXECUTE format('REVOKE CREATE ON DATABASE %I FROM PUBLIC', db_name);",
        "-- omitted",
    )
    sim = v.simulate_synthetic_role_matrix(mutated, MATRIX)
    assert any("CREATE_SCHEMA database" in m for m in sim["mismatches"]), sim["mismatches"]


def test_statement_probes_catch_rls_and_ddl_drift():
    mutated = re.sub(
        r"ALTER TABLE user_data\.observations FORCE ROW LEVEL SECURITY;\n?",
        "",
        SQL,
    )
    probes = {p["case_id"]: p for p in v.evaluate_allowed_denied_statements(mutated, MATRIX)}
    assert probes["ingest-insert-unrelated-tenant"]["actual"] != probes["ingest-insert-unrelated-tenant"]["expected"]
    assert probes["tenant-reader-unrelated-tenant-rls"]["actual"] != probes["tenant-reader-unrelated-tenant-rls"]["expected"]


def test_cli_check_sql_only_json_and_live_guard(capsys, monkeypatch):
    assert v.main(["--check-sql-only", "--json"]) == 0
    out = capsys.readouterr().out
    assert "SKIP live checks (--check-sql-only)" in out
    v.assert_no_connection_data(out)
    json_blob = out.split("SKIP live checks", 1)[0].strip()
    parsed = json.loads(json_blob)
    assert parsed["role_matrix_summary"]["total_cells"] == 252
    assert parsed["role_matrix_summary"]["mismatches"] == []

    monkeypatch.delenv("UAD_TEST_PG_CONTAINER", raising=False)
    monkeypatch.delenv("UAD_TEST_PG_DSN", raising=False)
    assert v.main([]) == 2


@pytest.mark.skipif(
    v.admin_from_env() is None,
    reason="live PostgreSQL not configured: set UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN",
)
def test_live_postgres_bootstrap():
    facts = v.run_live(v.admin_from_env())
    assert facts["role_matrix_summary"]["mismatches"] == []
