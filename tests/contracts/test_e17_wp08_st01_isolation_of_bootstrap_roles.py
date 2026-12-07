"""Offline stdlib-only contract tests for UAD-E17-WP08-T01-ST01 (#1308).

Exercises every synthetic scenario and negative control in
``tests/fixtures/release/e17-wp08-st01/role-isolation-cases.json`` against the
parent T01 verifier module
(``deploy/postgres/e17_wp08_bootstrap_postgresql_roles_and_schemas.py``) and
``deploy/postgres/bootstrap.sql`` without live database or network access.

Verifies:
- Schema ownership (``pg_namespace``), ``pg_roles`` isolation attributes, and
  ``pg_default_acl`` default grants match expected grants.
- Cross-schema read boundaries across all 9 bootstrap roles.
- ``uad_ingest_writer`` cannot execute migration DDL or read unrelated tenant
  rows under tenant-aware RLS.
- Connection-data redaction guard rejects leaked DSNs/credentials while
  keeping redacted reports clean.
- Negative SQL mutations fail closed across static checks, the 252-cell role
  matrix, and statement probes.
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import re
import socket
import sys
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

PARENT_MOD_PATH = (
    ROOT / "deploy" / "postgres" / "e17_wp08_bootstrap_postgresql_roles_and_schemas.py"
)
FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "release" / "e17-wp08-st01" / "role-isolation-cases.json"
)
DOC_PATH = ROOT / "docs" / "release" / "bootstrap-postgresql-roles-and-schemas.md"

SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private_key_block"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "aws_access_key"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "github_token"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "slack_token"),
    (re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"), "stripe_live_key"),
    (re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"), "stripe_restricted_key"),
    (re.compile(r"AIza[0-9A-Za-z_-]{20,}"), "google_api_key"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "jwt"),
)


def _load_parent_module() -> Any:
    """Load parent T01 module via spec_from_file_location, registering sys.modules first."""
    mod_name = "uad_e17_wp08_t01_bootstrap_st01"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_MOD_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


T01 = _load_parent_module()
SQL = T01.BOOTSTRAP_SQL.read_text(encoding="utf-8")
MATRIX = T01.load_matrix()
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
DOC_TEXT = DOC_PATH.read_text(encoding="utf-8")


# --- fixture, doc-sync, and secret-hygiene checks -----------------------------


def test_st01_fixture_doc_and_hygiene_invariants() -> None:
    assert FIXTURE["schema_version"] == "1.0.0"
    assert FIXTURE["work_item_id"] == "UAD-E17-WP08-T01-ST01"
    assert FIXTURE["issue"] == 1308
    assert FIXTURE["parent_issue"] == 1285
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["pinned_postgres_release"] == MATRIX["pinned_postgres_release"]

    identities = FIXTURE["synthetic_identities"]
    assert identities["tenant_a"] == T01.SYNTHETIC_TENANT_A
    assert identities["tenant_b"] == T01.SYNTHETIC_TENANT_B
    assert identities["device_a"] == T01.SYNTHETIC_DEVICE_A
    assert identities["source_id"] == T01.SYNTHETIC_SOURCE_ID
    assert identities["envelope_id"] == T01.SYNTHETIC_ENVELOPE_ID
    assert identities["observation_id"] == T01.SYNTHETIC_OBSERVATION_ID
    assert identities["hw_product_id"] == T01.SYNTHETIC_HW_PRODUCT_ID
    assert identities["sw_release_id"] == T01.SYNTHETIC_SW_RELEASE_ID

    assert "UAD-E17-WP08-T01-ST01" in DOC_TEXT
    assert "#1308" in DOC_TEXT
    assert "role-isolation-cases.json" in DOC_TEXT
    assert "test_e17_wp08_st01_isolation_of_bootstrap_roles.py" in DOC_TEXT
    assert not (ROOT / "db").exists()

    raw_fixture = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern, label in SECRET_PATTERNS:
        assert pattern.search(raw_fixture) is None, f"unexpected {label} in fixture"
        assert pattern.search(DOC_TEXT) is None, f"unexpected {label} in release doc"
        assert pattern.search(SQL) is None, f"unexpected {label} in bootstrap.sql"


# --- pg_catalog fact capture vs expected grants -------------------------------


def test_captured_pg_catalog_facts_match_expected_ownership_and_default_grants() -> None:
    facts = T01.capture_catalog_facts(SQL, MATRIX)
    expected = FIXTURE["expected_pg_catalog_facts"]

    assert facts["connection_data_redacted"] is expected["connection_data_redacted"]
    assert facts["pinned_postgres_release"] == FIXTURE["pinned_postgres_release"]
    assert facts["role_matrix_summary"] == expected["role_matrix_summary"]

    pg = facts["pg_catalog_facts"]
    assert pg["pg_namespace"] == expected["pg_namespace"]
    assert pg["pg_default_acl"] == expected["pg_default_acl"]
    assert pg["hardware_catalog_has_serial_column"] is expected["hardware_catalog_has_serial_column"]
    assert pg["hardware_catalog_columns"] == expected["hardware_catalog_columns"]
    assert pg["software_catalog_columns"] == expected["software_catalog_columns"]
    assert pg["rls_enforced_tables"] == expected["rls_enforced_tables"]

    for role_without_default in expected["roles_without_default_acl"]:
        assert role_without_default not in pg["pg_default_acl"]

    # pg_roles preserves migration/backup vs application privilege split.
    by_role = {row["rolname"]: row for row in pg["pg_roles"]}
    assert set(by_role) == set(MATRIX["roles"])
    for role_name, role_meta in MATRIX["roles"].items():
        row = by_role[role_name]
        assert row["rolcanlogin"] is False
        assert row["rolsuper"] is False
        assert row["rolcreatedb"] is False
        assert row["rolcreaterole"] is False
        assert row["rolbypassrls"] is role_meta["bypassrls"]


# --- cross-schema read & write isolation matrix -------------------------------


@pytest.mark.parametrize(
    "scenario",
    FIXTURE["cross_schema_read_scenarios"],
    ids=[s["scenario_id"] for s in FIXTURE["cross_schema_read_scenarios"]],
)
def test_cross_schema_read_and_write_isolation_matrix(scenario: dict[str, Any]) -> None:
    sim = T01.simulate_synthetic_role_matrix(SQL, MATRIX)
    assert sim["mismatches"] == []

    role = scenario["role"]
    by_target_op = {
        (cell["target"], cell["operation"]): cell["allowed"]
        for cell in sim["cells"]
        if cell["role"] == role
    }

    assert MATRIX["roles"][role]["bypassrls"] is scenario["expected_bypassrls"]
    assert MATRIX["roles"][role]["can_create_in_schemas"] is scenario["expected_can_create_in_schemas"]

    for schema in MATRIX["schemas"]:
        assert by_target_op[(schema, "CREATE")] is scenario["expected_can_create_in_schemas"]
    assert by_target_op[("database", "CREATE_SCHEMA")] is scenario["expected_can_create_schema_db"]

    for table in scenario["allowed_select_tables"]:
        assert by_target_op[(table, "SELECT")] is True, f"{role} should SELECT {table}"
    for table in scenario["denied_select_tables"]:
        assert by_target_op[(table, "SELECT")] is False, f"{role} must NOT SELECT {table}"

    for table in scenario["allowed_insert_tables"]:
        assert by_target_op[(table, "INSERT")] is True, f"{role} should INSERT {table}"
    for table in scenario["denied_insert_tables"]:
        assert by_target_op[(table, "INSERT")] is False, f"{role} must NOT INSERT {table}"


# --- ingest DDL & unrelated-tenant isolation probes ---------------------------


@pytest.mark.parametrize(
    "expectation",
    FIXTURE["statement_probe_expectations"],
    ids=[p["case_id"] for p in FIXTURE["statement_probe_expectations"]],
)
def test_statement_probe_expectations(expectation: dict[str, Any]) -> None:
    probes = {p["case_id"]: p for p in T01.evaluate_allowed_denied_statements(SQL, MATRIX)}
    probe = probes[expectation["case_id"]]
    assert probe["role"] == expectation["role"]
    assert probe["expected"] == expectation["expected"]
    assert probe["actual"] == expectation["expected"], probe


def test_ingest_role_cannot_run_ddl_or_read_unrelated_tenant_rows() -> None:
    """Explicitly assert the #1308 acceptance criterion across grants, RLS, and DDL."""
    usage, grants = T01.parse_grants(SQL)
    assert usage["uad_ingest_writer"] == ["user_data"]
    assert grants["uad_ingest_writer"] == {
        "user_data.devices": ["INSERT"],
        "user_data.observations": ["INSERT"],
        "user_data.raw_envelopes": ["INSERT"],
    }
    assert MATRIX["roles"]["uad_ingest_writer"]["bypassrls"] is False
    assert MATRIX["roles"]["uad_ingest_writer"]["can_create_in_schemas"] is False

    probes = {p["case_id"]: p for p in T01.evaluate_allowed_denied_statements(SQL, MATRIX)}
    assert probes["ingest-migration-ddl"]["actual"] == "denied"
    assert probes["ingest-select-observations"]["actual"] == "denied"
    assert probes["ingest-insert-unrelated-tenant"]["actual"] == "denied"
    assert probes["tenant-reader-unrelated-tenant-rls"]["actual"] == "empty_0_rows"


# --- connection-data redaction negative controls ------------------------------


@pytest.mark.parametrize(
    "control",
    FIXTURE["connection_redaction_negative_controls"],
    ids=[c["case_id"] for c in FIXTURE["connection_redaction_negative_controls"]],
)
def test_connection_data_redaction_negative_controls(control: dict[str, Any]) -> None:
    payload = control["sample_payload"]
    if control["must_reject"]:
        assert T01.contains_connection_data(payload)
        with pytest.raises(ValueError, match="Connection data"):
            T01.assert_no_connection_data(payload)
    else:
        assert T01.contains_connection_data(payload) == []
        T01.assert_no_connection_data(payload)


def test_cli_offline_json_output_is_clean_and_network_free(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("UAD_TEST_PG_CONTAINER", raising=False)
    monkeypatch.delenv("UAD_TEST_PG_DSN", raising=False)

    with unittest.mock.patch.object(
        socket,
        "create_connection",
        side_effect=AssertionError("offline ST01 test must never open sockets"),
    ):
        rc = T01.main(["--check-sql-only", "--json"])

    assert rc == 0
    stdout = capsys.readouterr().out
    T01.assert_no_connection_data(stdout)
    json_part = stdout.split("SKIP live checks", 1)[0].strip()
    report = json.loads(json_part)
    assert report["connection_data_redacted"] is True
    assert report["role_matrix_summary"] == FIXTURE["expected_pg_catalog_facts"]["role_matrix_summary"]


# --- SQL mutation negative controls -------------------------------------------


@pytest.mark.parametrize(
    "control",
    FIXTURE["sql_mutation_negative_controls"],
    ids=[c["case_id"] for c in FIXTURE["sql_mutation_negative_controls"]],
)
def test_sql_mutation_negative_controls_fail_closed(control: dict[str, Any]) -> None:
    old = control["old"]
    assert SQL.count(old) == 1, f"mutation anchor not unique: {old!r}"
    mutated_sql = SQL.replace(old, control["new"], 1)

    problems = T01.check_bootstrap_sql(mutated_sql, MATRIX)
    assert any(control["expected_problem_fragment"] in p for p in problems), problems

    if control["expect_matrix_mismatch"]:
        sim = T01.simulate_synthetic_role_matrix(mutated_sql, MATRIX)
        assert any(
            control["expect_matrix_mismatch"] in m for m in sim["mismatches"]
        ), sim["mismatches"]

    if control["expect_probe_flip"]:
        probes = {
            p["case_id"]: p
            for p in T01.evaluate_allowed_denied_statements(mutated_sql, MATRIX)
        }
        probe = probes[control["expect_probe_flip"]]
        assert probe["actual"] != probe["expected"], probe
