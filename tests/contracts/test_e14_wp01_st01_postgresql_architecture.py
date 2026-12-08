"""Offline contract tests for UAD-E14-WP01-T01-ST01 (#1041).

Exercises every synthetic case, all 245 access-matrix cells, and every
negative control at ``tests/fixtures/uad/e14/architecture/storage/`` against
the parent T01 module (``database/architecture/storage/verify_storage.py``),
``storage.sql``, ``storage_rollback.sql``, ``access_matrix.json``, and
``docs/architecture/contracts/e14-01-architecture-storage.md``.

Python 3.12+ stdlib only, 100% offline, synthetic data only.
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
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e14" / "architecture" / "storage"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
STORAGE_DIR = ROOT / "database" / "architecture" / "storage"
VERIFY_STORAGE_PATH = STORAGE_DIR / "verify_storage.py"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e14-01-architecture-storage.md"


def _load_verify_storage():
    """Load parent T01 verify_storage.py with sys.modules registered before exec_module."""
    name = "verify_storage_st01_1041"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, VERIFY_STORAGE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


vs = _load_verify_storage()
SQL = vs.FORWARD.read_text(encoding="utf-8")
ROLLBACK = vs.ROLLBACK.read_text(encoding="utf-8")
MATRIX = vs.load_matrix()
CONTRACT = CONTRACT_DOC_PATH.read_text(encoding="utf-8")

CASES_DATA: dict[str, Any] = json.loads(CASES_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA: dict[str, Any] = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = CASES_DATA["cases"]
MATRIX_CELLS: list[dict[str, Any]] = CASES_DATA["matrix_cells"]
CONTROLS: list[dict[str, Any]] = CONTROLS_DATA["controls"]

ACTUAL_CELLS = vs.matrix_cells(MATRIX)
ACTUAL_CELL_MAP = {(role, target, op): allowed for role, target, op, allowed in ACTUAL_CELLS}
SQL_USAGE, SQL_GRANTS = vs.grants_from_sql(SQL)


def _strip_sql_comments(sql: str) -> str:
    return re.sub(r"--[^\n]*", "", sql)


def _find_forbidden_keys(obj: Any, forbidden: set[str]) -> list[str]:
    hits: list[str] = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            if key in forbidden:
                hits.append(key)
            hits.extend(_find_forbidden_keys(value, forbidden))
    elif isinstance(obj, list):
        for item in obj:
            hits.extend(_find_forbidden_keys(item, forbidden))
    return hits


def _table_columns_from_sql(sql: str, table: str) -> list[str]:
    clean = _strip_sql_comments(sql)
    match = re.search(rf"CREATE\s+TABLE\s+{re.escape(table)}\s*\((.*?)\n\);", clean, re.I | re.S)
    assert match is not None, f"Missing CREATE TABLE for {table}"
    cols: list[str] = []
    for raw_line in match.group(1).splitlines():
        line = raw_line.strip()
        if not line or re.match(r"^(?:CONSTRAINT|FOREIGN\s+KEY|UNIQUE|PRIMARY\s+KEY|CHECK)\b", line, re.I):
            continue
        cols.append(line.split()[0])
    return cols


def _cross_schema_fks_in_sql(sql: str) -> list[tuple[str, str]]:
    clean = _strip_sql_comments(sql)
    cross: list[tuple[str, str]] = []
    for tbl_match in re.finditer(
        r"CREATE\s+TABLE\s+([a-z_]+\.[a-z_]+)\s*\((.*?)\n\);", clean, re.I | re.S
    ):
        src_schema = tbl_match.group(1).split(".")[0]
        for ref_match in re.finditer(r"REFERENCES\s+([a-z_]+\.[a-z_]+)", tbl_match.group(2), re.I):
            dst_schema = ref_match.group(1).split(".")[0]
            if dst_schema != src_schema:
                cross.append((tbl_match.group(1), ref_match.group(1)))
    return cross


# --- 1. Fixture layout, synthetic labeling, and parent T01 baseline ----------


def test_fixture_layout_synthetic_markers_and_parent_baseline(capsys) -> None:
    assert FIXTURE_DIR.is_dir()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert README_PATH.is_file()
    assert VERIFY_STORAGE_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()

    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    for payload in (CASES_DATA, CONTROLS_DATA):
        assert payload["issue"] == 1041
        assert payload["work_item"] == "UAD-E14-WP01-T01-ST01"
        assert payload["parent_work_item"] == "UAD-E14-WP01-T01"
        assert payload["parent_issue"] == 1014
        assert payload["contract_version"] == MATRIX["version"]
        assert payload["synthetic"] is True
        assert payload["synthetic_only"] is True
        assert payload["contains_real_pii_or_serials"] is False
        assert "synthetic" in payload["description"].lower()

    assert len({c["id"] for c in CASES}) == len(CASES)
    assert len({c["cell_id"] for c in MATRIX_CELLS}) == len(MATRIX_CELLS) == 245
    assert len({c["control_id"] for c in CONTROLS}) == len(CONTROLS)
    assert all(c.get("synthetic") is True for c in CASES)
    assert all(c.get("synthetic") is True for c in MATRIX_CELLS)
    assert all(c.get("synthetic") is True for c in CONTROLS)

    with unittest.mock.patch.object(
        socket, "create_connection", side_effect=AssertionError("no live network allowed")
    ):
        assert vs.check_sql(SQL, ROLLBACK) == []
        assert vs.check_matrix(SQL, MATRIX) == []
        assert vs.main(["--check-sql-only"]) == 0
    assert "SKIP live checks" in capsys.readouterr().out
    assert vs.matrix_markdown(MATRIX) in CONTRACT


def test_matrix_summary_and_schema_role_definitions_match_parent_t01() -> None:
    summary = CASES_DATA["matrix_summary"]
    assert summary["version"] == MATRIX["version"]
    assert summary["owner"] == vs.OWNER == MATRIX["owner"]
    assert tuple(summary["schemas"]) == vs.SCHEMAS == tuple(MATRIX["schemas"])
    assert summary["tables"] == MATRIX["tables"]
    assert summary["operations"] == MATRIX["operations"]
    assert summary["usage"] == MATRIX["usage"]
    assert summary["grants"] == MATRIX["grants"]
    assert summary["total_cells"] == len(ACTUAL_CELLS) == 245
    assert summary["allowed_cells"] == sum(1 for c in ACTUAL_CELLS if c[3]) == 53
    assert summary["denied_cells"] == sum(1 for c in ACTUAL_CELLS if not c[3]) == 192

    creators = sorted({role for role, _, op, allowed in ACTUAL_CELLS if op == "CREATE" and allowed})
    assert summary["schema_creators"] == creators == ["uad_migrator"]

    raw_readers = sorted(
        {
            role
            for role, target, op, allowed in ACTUAL_CELLS
            if target == "user_data.raw_envelopes" and op == "SELECT" and allowed
        }
    )
    assert summary["raw_envelope_readers"] == raw_readers == ["uad_migrator", "uad_raw_envelope_reader"]

    roles_meta = CASES_DATA["roles"]
    assert set(roles_meta) == set(vs.ROLES)
    for role, meta in roles_meta.items():
        assert meta["login"] is False
        assert meta["bypassrls"] is (role == vs.OWNER)
        if role == vs.OWNER:
            assert meta["can_create_in_schemas"] == list(vs.SCHEMAS)
        else:
            assert meta["can_create_in_schemas"] == []

    boundaries = CASES_DATA["schema_boundaries"]
    assert tuple(boundaries) == vs.SCHEMAS
    for schema, bmeta in boundaries.items():
        assert bmeta["owner"] == vs.OWNER
        assert bmeta["public_revoked"] is True
        assert re.search(rf"REVOKE\s+ALL\s+ON\s+SCHEMA\s+{schema}\s+FROM\s+PUBLIC;", SQL, re.I)


# --- 2. Full 245-cell allowed vs denied cross-schema matrix -----------------


@pytest.mark.parametrize("cell", MATRIX_CELLS, ids=[c["cell_id"] for c in MATRIX_CELLS])
def test_access_matrix_cell_matches_parent_sql_and_json(cell: dict[str, Any]) -> None:
    role = cell["role"]
    target = cell["target"]
    op = cell["operation"]
    expected_allowed = cell["allowed"]

    assert (role, target, op) in ACTUAL_CELL_MAP, cell["cell_id"]
    assert ACTUAL_CELL_MAP[(role, target, op)] is expected_allowed, cell["cell_id"]

    if op == "CREATE":
        assert expected_allowed is (role == vs.OWNER)
    else:
        schema = target.split(".")[0]
        if role == vs.OWNER:
            assert expected_allowed is True
        else:
            has_usage = schema in SQL_USAGE.get(role, [])
            has_priv = op in SQL_GRANTS.get(role, {}).get(target, [])
            assert (has_usage and has_priv) is expected_allowed, cell["cell_id"]

    assert cell["expected_sqlstate"] == (None if expected_allowed else "42501")


# --- 3. Parametrized design-review cases ------------------------------------


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_architecture_design_review_cases(case: dict[str, Any]) -> None:
    role = case["role"]
    target = case["target"]
    op = case["operation"]
    expected = case["expected"]

    assert ACTUAL_CELL_MAP[(role, target, op)] is expected["allowed"], case["id"]

    if case["id"] == "CASE-ARCH-001-MIGRATOR-OWNS-THREE-SCHEMAS":
        for schema in expected["schemas_created"]:
            assert ACTUAL_CELL_MAP[(role, schema, "CREATE")] is True
            assert f"CREATE SCHEMA {schema} AUTHORIZATION {vs.OWNER};" in SQL
        assert re.findall(r"CREATE ROLE (\w+)[^;]*\bBYPASSRLS\b", SQL, re.I) == [expected["owner"]]

    elif case["id"] == "CASE-ARCH-002-INGEST-WRITER-INSERTS-TENANT-OBSERVATION":
        boinc = vs._boinc_fixture()
        assert case["fixture_record"] == boinc
        assert boinc["catalog_id"] is None
        assert boinc["match_confidence"] is None
        assert boinc["source_id"]
        assert boinc["source_record_id"] == "synthetic-boinc-cpu-observation"
        assert ACTUAL_CELL_MAP[(role, target, "SELECT")] is False
        assert _cross_schema_fks_in_sql(SQL) == []

    elif case["id"] == "CASE-ARCH-003-TENANT-READER-CROSS-SCHEMA-READ":
        for tbl in case["cross_schema_targets"]:
            assert ACTUAL_CELL_MAP[(role, tbl, "SELECT")] is True
        assert ACTUAL_CELL_MAP[(role, "user_data.raw_envelopes", "SELECT")] is expected["raw_envelopes_accessible"]
        assert case["tenant_context"] == CASES_DATA["synthetic_identities"]["tenants"]["tenant_alpha"]

    elif case["id"] == "CASE-ARCH-004-RAW-ENVELOPE-READER-ISOLATED-REPLAY":
        assert expected["raw_value"] == vs._boinc_fixture()["raw_value"]
        assert ACTUAL_CELL_MAP[(role, "user_data.observations", "SELECT")] is False

    elif case["id"] == "CASE-ARCH-005-HW-CATALOG-WRITER-PRODUCT-WRITE":
        for allowed_op in expected["allowed_operations"]:
            assert ACTUAL_CELL_MAP[(role, target, allowed_op)] is True
        for denied_op in expected["denied_operations"]:
            assert ACTUAL_CELL_MAP[(role, target, denied_op)] is False
        assert _find_forbidden_keys(case["payload"], set(vs.FORBIDDEN_CATALOG_KEYS)) == []

    elif case["id"] == "CASE-ARCH-006-SW-CATALOG-WRITER-RELEASE-WRITE":
        for allowed_op in expected["allowed_operations"]:
            assert ACTUAL_CELL_MAP[(role, target, allowed_op)] is True
        for denied_op in expected["denied_operations"]:
            assert ACTUAL_CELL_MAP[(role, target, denied_op)] is False
        assert _find_forbidden_keys(case["payload"], set(vs.FORBIDDEN_CATALOG_KEYS)) == []

    elif case["id"] == "CASE-ARCH-007-CATALOG-READER-SHARED-CATALOGS-ONLY":
        for tbl in case["cross_schema_targets"]:
            assert ACTUAL_CELL_MAP[(role, tbl, "SELECT")] is True
        for tbl in MATRIX["tables"]:
            if tbl.startswith("user_data."):
                assert ACTUAL_CELL_MAP[(role, tbl, "SELECT")] is expected["user_data_access"]
            for write_op in ("INSERT", "UPDATE", "DELETE"):
                assert ACTUAL_CELL_MAP[(role, tbl, write_op)] is expected["write_access"]

    elif case["id"] == "CASE-ARCH-008-PASSIVE-DISCOVERY-SEPARATION-AND-LINEAGE":
        boinc = vs._boinc_fixture()
        assert boinc["catalog_id"] is expected["catalog_id"]
        assert boinc["match_confidence"] is expected["match_confidence"]
        assert boinc["quality"]["state"] == expected["quality_state"]
        assert boinc["quality"]["reasons"] == expected["quality_reasons"]
        assert expected["passive_discovery_implies_compute_opt_in"] is False

    else:
        pytest.fail(f"Unhandled case id: {case['id']}")


# --- 4. Parametrized negative controls --------------------------------------


@pytest.mark.parametrize("control", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_architecture_negative_controls(control: dict[str, Any]) -> None:
    kind = control["kind"]

    if kind == "matrix_denial":
        roles = control["roles"] if "roles" in control else [control["role"]]
        for role in roles:
            for probe in control["probes"]:
                target = probe["target"]
                op = probe["operation"]
                assert ACTUAL_CELL_MAP[(role, target, op)] is control["expected"]["allowed"], (
                    control["control_id"],
                    role,
                    target,
                    op,
                )
                if op != "CREATE":
                    assert op not in SQL_GRANTS.get(role, {}).get(target, [])

    elif kind == "sql_mutation":
        old_snippet = control["old_snippet"]
        new_snippet = control["new_snippet"]
        target_file = control["target_file"]
        expected_sub = control["expected"]["problem_substring"]

        if target_file == "storage.sql":
            assert SQL.count(old_snippet) == 1, control["control_id"]
            mutated_fwd = SQL.replace(old_snippet, new_snippet)
            mutated_back = ROLLBACK
        elif target_file == "storage_rollback.sql":
            assert ROLLBACK.count(old_snippet) == 1, control["control_id"]
            mutated_fwd = SQL
            mutated_back = ROLLBACK.replace(old_snippet, new_snippet)
        else:
            pytest.fail(f"Unsupported target_file: {target_file!r}")

        if control["check_fn"] == "check_sql":
            problems = vs.check_sql(mutated_fwd, mutated_back)
        elif control["check_fn"] == "check_matrix":
            problems = vs.check_matrix(mutated_fwd, MATRIX)
        else:
            pytest.fail(f"Unsupported check_fn: {control['check_fn']!r}")

        assert any(expected_sub in p for p in problems), (control["control_id"], problems)

    elif kind == "catalog_unit_payload":
        forbidden = set(control["forbidden_keys"])
        assert forbidden == set(vs.FORBIDDEN_CATALOG_KEYS)
        for cat in control["catalog_targets"]:
            table = cat["table"]
            constraint = cat["constraint"]
            assert vs.CATALOG_CHECKS[table] == constraint
            cols = _table_columns_from_sql(SQL, table)
            assert not (set(cols) & forbidden), (table, cols)
            for key in forbidden:
                assert f"exists(@.{key})" in SQL
        for sample in control["samples"]:
            hits = _find_forbidden_keys(sample["payload"], forbidden)
            assert hits, (control["control_id"], sample["label"])

    elif kind == "rls_and_boundary_violation":
        clean = _strip_sql_comments(SQL)
        user_tables = re.findall(r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(user_data\.\w+)", clean, re.I)
        assert user_tables == [
            "user_data.tenants",
            "user_data.devices",
            "user_data.raw_envelopes",
            "user_data.observations",
            "user_data.tenant_members",
            "user_data.device_associations",
        ]
        for check in control["checks"]:
            name = check["name"]
            if name in {"cross_tenant_insert_rejected", "cross_tenant_select_empty", "unset_tenant_select_empty"}:
                for table in user_tables:
                    assert f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;" in clean
                    assert f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY;" in clean
                    policy_pattern = (
                        rf"CREATE POLICY tenant_isolation ON {re.escape(table)}\s+"
                        r"USING \(tenant_id = NULLIF\(current_setting\('uad\.tenant_id', true\), ''\)::uuid\)\s+"
                        r"WITH CHECK \(tenant_id = NULLIF\(current_setting\('uad\.tenant_id', true\), ''\)::uuid\);"
                    )
                    assert re.search(policy_pattern, clean, re.I), table
            elif name == "zero_cross_schema_foreign_keys":
                assert len(_cross_schema_fks_in_sql(SQL)) == check["expected"]["cross_schema_fk_count"]
            elif name == "public_schema_rights_revoked":
                for schema in check["schemas"]:
                    assert f"REVOKE ALL ON SCHEMA {schema} FROM PUBLIC;" in clean
            elif name == "confidence_requires_catalog_id":
                assert "CONSTRAINT observations_confidence_needs_catalog" in clean
                assert "CHECK (catalog_id IS NOT NULL OR match_confidence IS NULL)" in clean
                sample = check["sample"]
                assert sample["catalog_id"] is None and sample["match_confidence"] is not None
            else:
                pytest.fail(f"Unhandled boundary check: {name}")

    else:
        pytest.fail(f"Unsupported negative control kind: {kind!r}")
