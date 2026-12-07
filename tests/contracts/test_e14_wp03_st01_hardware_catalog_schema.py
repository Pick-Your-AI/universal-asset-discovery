"""Offline contract tests for UAD-E14-WP03-T01-ST01 (#1045).

Exercises every synthetic fixture case, negative control, and schema
introspection invariant at ``tests/fixtures/uad/e14/hardware_catalog/tables/``
against the parent T01 module
(``database/hardware_catalog/tables/verify_hardware_catalog_tables.py``) and DDL
(``database/hardware_catalog/tables/hardware_catalog_tables.sql``).

Python 3.12+ stdlib + pytest only, 100% offline, synthetic data only.
"""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
T01_DIR = REPO_ROOT / "database" / "hardware_catalog" / "tables"
VERIFY_MODULE_PATH = T01_DIR / "verify_hardware_catalog_tables.py"
FORWARD_SQL_PATH = T01_DIR / "hardware_catalog_tables.sql"
ROLLBACK_SQL_PATH = T01_DIR / "hardware_catalog_tables_rollback.sql"
FIXTURE_DIR = REPO_ROOT / "tests" / "fixtures" / "uad" / "e14" / "hardware_catalog" / "tables"
CASES_PATH = FIXTURE_DIR / "cases.json"
MODEL_PATH = REPO_ROOT / "schemas" / "hardware-catalog" / "universal-hardware-catalog-model" / "contract.json"
CONTRACT_DOC_PATH = REPO_ROOT / "docs" / "architecture" / "contracts" / "e14-03-hardware_catalog-tables.md"
WORK_ITEM_PATH = REPO_ROOT / "prompts" / "work-items" / "UAD-E14-WP03-T01-ST01.md"


def _load_verifier(name: str = "verify_hardware_catalog_tables_st01_1045"):
    spec = importlib.util.spec_from_file_location(name, VERIFY_MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod  # register before exec_module
    spec.loader.exec_module(mod)
    return mod


v = _load_verifier()
FORWARD_SQL = FORWARD_SQL_PATH.read_text(encoding="utf-8")
ROLLBACK_SQL = ROLLBACK_SQL_PATH.read_text(encoding="utf-8")
CASES_RAW = CASES_PATH.read_bytes()
CASES = json.loads(CASES_RAW.decode("utf-8"))
MODEL = json.loads(MODEL_PATH.read_text(encoding="utf-8"))

EXPECTED_CASE_NAMES = [
    "two-revisions-keep-conflicting-specs",
    "second-value-for-same-revision-spec",
    "unknown-revision-is-an-explicit-row",
    "second-unknown-revision-for-product",
    "unknown-revision-with-guessed-label",
    "evidenced-revision-without-label",
    "duplicate-evidenced-label",
    "missing-value-is-explicit-unknown",
    "unknown-spec-with-a-value",
    "spec-in-wrong-unit",
    "measured-spec-without-measurement-evidence",
    "evidence-not-rights-cleared",
    "cleared-evidence-without-terms",
    "evidence-with-serial-key",
    "evidence-with-nested-mac-address",
    "evidence-with-tenant-owner",
    "add-serial-column-is-refused",
    "add-mac-column-is-refused",
    "new-table-with-tenant-owner-is-refused",
    "harmless-column-is-allowed",
    "duplicate-identifier",
    "identifier-in-wrong-format",
    "identifier-on-product-and-revision",
]
CASES_BY_NAME = {c["name"]: c for c in CASES["cases"]}

EXPECTED_GROUPS = {
    "two_revisions_conflicting_specs",
    "unknown_revision",
    "units_and_values",
    "provenance",
    "no_unit_fields",
    "identifiers",
}

EXPECTED_TABLES = {
    "vendors": "uad-hw-ven:",
    "products": "uad-hw-prod:",
    "revisions": "uad-hw-rev:",
    "identifiers": "uad-hw-idf:",
    "aliases": "uad-hw-als:",
    "specifications": "uad-hw-spec:",
}

# Constraints that exist implicitly in PostgreSQL from UNIQUE(...) clauses rather than named CONSTRAINT ...
IMPLICIT_PG_UNIQUE_CONSTRAINTS = {
    "revisions_product_id_revision_label_key": ("revisions", "UNIQUE (product_id, revision_label)"),
    "identifiers_namespace_value_key": ("identifiers", "UNIQUE (namespace, value)"),
}


def _strip_comments(sql: str) -> str:
    return re.sub(r"--[^\n]*", "", sql)


def _extract_table_columns(sql: str) -> list[tuple[str, str]]:
    fwd = _strip_comments(sql)
    cols: list[tuple[str, str]] = []
    for table, body in re.findall(r"CREATE TABLE hardware_catalog\.(\w+) \((.*?)\n\);", fwd, re.S):
        for col in re.findall(r"^\s{4}(\w+) ", body, re.M):
            if col not in ("CONSTRAINT", "UNIQUE", "FOREIGN", "PRIMARY", "CHECK"):
                cols.append((table, col))
    return cols


def _contains_forbidden_json_key(obj: Any) -> list[str]:
    found: list[str] = []
    if isinstance(obj, dict):
        for key, val in obj.items():
            if key in MODEL["forbidden_fields"] or any(sub in key.lower() for sub in MODEL["forbidden_substrings"]):
                found.append(key)
            found.extend(_contains_forbidden_json_key(val))
    elif isinstance(obj, list):
        for item in obj:
            found.extend(_contains_forbidden_json_key(item))
    return found


class _OfflineCaseDb:
    """Offline fake DB adapter exercising v.run_case without a PostgreSQL server."""

    def __init__(self, case: dict[str, Any]) -> None:
        self.case = case
        self.scripts: list[str] = []

    def run(self, script: str, single_transaction: bool = False) -> str:
        self.scripts.append(script)
        expect = self.case["expect"]
        if expect.get("ok"):
            return expect.get("then", "SELECT 1")
        sqlstate = expect["sqlstate"]
        details = [f"{sqlstate}: synthetic offline constraint check"]
        if "constraint" in expect:
            details.append(f'ERROR:  violates constraint "{expect["constraint"]}"')
        if "message" in expect:
            details.append(f"ERROR:  hardware_catalog holds products, not units: {expect['message']}(s)")
        raise v.base.SqlError("\n".join(details))


class _OfflineIntrospectDb:
    """Offline fake DB adapter exercising v.introspect against parsed SQL metadata."""

    def __init__(
        self,
        column_lines: list[str],
        cross_fk_count: str = "0",
        not_owned_count: str = "0",
        trigger_state: str = "O",
    ) -> None:
        self.column_lines = column_lines
        self.cross_fk_count = cross_fk_count
        self.not_owned_count = not_owned_count
        self.trigger_state = trigger_state

    def run(self, query: str, single_transaction: bool = False) -> str:
        if "information_schema.columns" in query:
            return "\n".join(self.column_lines)
        if "pg_constraint" in query:
            return self.cross_fk_count
        if "relowner" in query:
            return self.not_owned_count
        if "pg_event_trigger" in query:
            return self.trigger_state
        raise AssertionError(f"Unexpected introspection query: {query}")


# ---------------------------------------------------------------------------
# 1. Fixture metadata, synthetic labeling, and deterministic seed coverage
# ---------------------------------------------------------------------------


def test_fixture_exists_is_labelled_synthetic_and_passes_parent_checks() -> None:
    assert FIXTURE_DIR.is_dir()
    assert CASES_PATH.is_file()
    digest_1 = hashlib.sha256(CASES_RAW).hexdigest()
    digest_2 = hashlib.sha256(CASES_PATH.read_bytes()).hexdigest()
    assert len(digest_1) == 64 and digest_1 == digest_2

    assert CASES["contract"] == "uad.e14.hardware_catalog.tables"
    assert CASES["contract_version"] == "1.0.0"
    assert CASES["synthetic"] is True
    assert "synthetic" in CASES["note"].lower()
    assert v.check_cases(CASES) == []

    names = [c["name"] for c in CASES["cases"]]
    assert names == EXPECTED_CASE_NAMES
    assert len(names) == len(set(names)) == 23
    assert {c["group"] for c in CASES["cases"]} == EXPECTED_GROUPS

    # Evidence templates in ids must be synthetic, non-empty JSON arrays with no unit keys.
    assert set(CASES["ids"]) == {"ev", "ev_measured"}
    for key, raw in CASES["ids"].items():
        items = json.loads(raw)
        assert isinstance(items, list) and len(items) == 1, key
        entry = items[0]
        assert entry["rights"] == "synthetic", key
        assert entry["source"].startswith("synthetic"), key
        assert {"kind", "source", "rights", "retrieved_at"} <= set(entry.keys())
        assert _contains_forbidden_json_key(items) == []


def test_seed_models_two_revisions_conflicting_specs_and_explicit_unknowns() -> None:
    seed_sql = "\n".join(v.substitute(stmt, CASES["ids"]) for stmt in CASES["seed"])
    assert "{" not in seed_sql or "publisher_document" in seed_sql
    # Vendor & CPU product
    assert "'uad-hw-ven:example', 'Example Manufacturer'" in seed_sql
    assert "'uad-hw-prod:example-cpu-a', 'uad-hw-ven:example', 'cpu', 'Example CPU A'" in seed_sql
    # Two evidenced revisions + one explicit unresolved revision
    assert "('uad-hw-rev:example-cpu-a-a0', 'uad-hw-prod:example-cpu-a', 'A0', 'evidenced'" in seed_sql
    assert "('uad-hw-rev:example-cpu-a-b1', 'uad-hw-prod:example-cpu-a', 'B1', 'evidenced'" in seed_sql
    assert "('uad-hw-rev:example-cpu-a-unknown', 'uad-hw-prod:example-cpu-a', NULL, 'unresolved'" in seed_sql
    # Product-level specs + explicit unknown base_frequency
    assert "('uad-hw-spec:a-cores', 'uad-hw-prod:example-cpu-a', NULL, 'cores', 8, 'count', 'published'" in seed_sql
    assert "('uad-hw-spec:a-threads', 'uad-hw-prod:example-cpu-a', NULL, 'threads', 16, 'count', 'published'" in seed_sql
    assert "('uad-hw-spec:a-base', 'uad-hw-prod:example-cpu-a', NULL, 'base_frequency', NULL, 'Hz', 'unknown'" in seed_sql
    # Conflicting specs across A0 and B1
    assert "('uad-hw-spec:a0-max', NULL, 'uad-hw-rev:example-cpu-a-a0', 'max_frequency', 3000000000, 'Hz', 'published'" in seed_sql
    assert "('uad-hw-spec:b1-max', NULL, 'uad-hw-rev:example-cpu-a-b1', 'max_frequency', 3200000000, 'Hz', 'published'" in seed_sql
    assert "('uad-hw-spec:a0-tdp', NULL, 'uad-hw-rev:example-cpu-a-a0', 'tdp', 65, 'W', 'published'" in seed_sql
    assert "('uad-hw-spec:b1-tdp', NULL, 'uad-hw-rev:example-cpu-a-b1', 'tdp', 95, 'W', 'measured'" in seed_sql
    # Governed PCI identifier
    assert "('uad-hw-idf:a-pci', 'uad-hw-prod:example-cpu-a', NULL, 'pci', 'ffff:0001'" in seed_sql


# ---------------------------------------------------------------------------
# 2. Parent T01 SQL static verification & schema introspection invariants
# ---------------------------------------------------------------------------


def test_parent_verifier_static_sql_and_cli_check_only_pass() -> None:
    assert v.check_sql(FORWARD_SQL, ROLLBACK_SQL, MODEL) == []
    assert v.main(["--check-sql-only"]) == 0
    assert v.tables_in(FORWARD_SQL) == list(EXPECTED_TABLES.keys())


def test_sql_schema_columns_prefixes_triggers_and_grants_match_contract() -> None:
    cols = _extract_table_columns(FORWARD_SQL)
    tables_seen = {t for t, _ in cols}
    assert tables_seen == set(EXPECTED_TABLES)

    for table, col in cols:
        assert not v.forbidden_column(col, MODEL), f"unexpected forbidden column {table}.{col}"

    for field in MODEL["forbidden_fields"]:
        assert v.forbidden_column(field, MODEL) is True, field
    for sample in ("serial", "serial_number", "unit_serial", "BoardSerial"):
        assert v.forbidden_column(sample, MODEL) is True, sample

    fwd = _strip_comments(FORWARD_SQL)
    for table, prefix in EXPECTED_TABLES.items():
        assert f"LIKE '{prefix}%'" in fwd, (table, prefix)

    # No foreign keys leave hardware_catalog
    fks = re.findall(r"REFERENCES\s+([a-zA-Z_][\w.]*)", fwd)
    assert fks and all(target.startswith("hardware_catalog.") for target in fks), fks

    # Event trigger and DDL tag coverage
    assert "CREATE EVENT TRIGGER hardware_catalog_no_unit_columns ON ddl_command_end" in fwd
    for tag in ("CREATE TABLE", "ALTER TABLE", "CREATE TABLE AS", "SELECT INTO", "CREATE VIEW"):
        assert f"'{tag}'" in fwd, tag
    assert "ERRCODE = 'invalid_table_definition'" in fwd
    assert "forbidden column(s)" in fwd

    # Evidence checks require non-empty array + rights cleared (with terms) or synthetic + no_unit_keys
    assert "jsonb_typeof(evidence) = 'array'" in fwd
    assert "jsonb_array_length(evidence) > 0" in fwd
    assert 'rights == "cleared" || @.rights == "synthetic"' in fwd
    assert 'rights == "cleared" && !exists(@.terms)' in fwd
    assert "hardware_catalog.no_unit_keys(evidence)" in fwd

    # Grants: writer gets SELECT, INSERT, UPDATE only; readers get SELECT only
    assert "GRANT SELECT, INSERT, UPDATE ON" in fwd
    assert "TO uad_hw_catalog_writer;" in fwd
    assert "TO uad_catalog_reader, uad_tenant_reader;" in fwd

    # Rollback drops trigger, functions, and all 6 tables
    assert "DROP EVENT TRIGGER IF EXISTS hardware_catalog_no_unit_columns;" in ROLLBACK_SQL
    assert "DROP FUNCTION IF EXISTS hardware_catalog.reject_unit_columns();" in ROLLBACK_SQL
    assert "DROP FUNCTION IF EXISTS hardware_catalog.evidence_ok(jsonb);" in ROLLBACK_SQL
    assert "DROP FUNCTION IF EXISTS hardware_catalog.no_unit_keys(jsonb);" in ROLLBACK_SQL
    for table in EXPECTED_TABLES:
        assert f"DROP TABLE IF EXISTS hardware_catalog.{table};" in ROLLBACK_SQL


def test_offline_schema_introspection_passes_and_catches_violations() -> None:
    cols = _extract_table_columns(FORWARD_SQL)
    # Include the #1014 hardware_products stub table just like live introspection does.
    column_lines = sorted(
        [f"{t}|{c}" for t, c in cols] + ["hardware_products|hardware_product_id", "hardware_products|spec"]
    )
    valid_db = _OfflineIntrospectDb(column_lines)
    assert v.introspect(valid_db, MODEL) == len(column_lines)

    bad_col_db = _OfflineIntrospectDb(column_lines + ["revisions|serial_number"])
    with pytest.raises(AssertionError, match="forbidden columns"):
        v.introspect(bad_col_db, MODEL)

    missing_table_db = _OfflineIntrospectDb([line for line in column_lines if not line.startswith("aliases|")])
    with pytest.raises(AssertionError):
        v.introspect(missing_table_db, MODEL)

    cross_fk_db = _OfflineIntrospectDb(column_lines, cross_fk_count="1")
    with pytest.raises(AssertionError, match="foreign keys cross"):
        v.introspect(cross_fk_db, MODEL)

    wrong_owner_db = _OfflineIntrospectDb(column_lines, not_owned_count="1")
    with pytest.raises(AssertionError):
        v.introspect(wrong_owner_db, MODEL)

    disabled_trigger_db = _OfflineIntrospectDb(column_lines, trigger_state="D")
    with pytest.raises(AssertionError, match="event trigger state"):
        v.introspect(disabled_trigger_db, MODEL)


# ---------------------------------------------------------------------------
# 3. Every fixture case & negative control exercised against SQL & T01 harness
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("case_name", EXPECTED_CASE_NAMES)
def test_every_fixture_case_outcome_and_sql_rule_alignment(case_name: str) -> None:
    case = CASES_BY_NAME[case_name]
    expect = case["expect"]
    sql = v.substitute(case["sql"], CASES["ids"])
    then_sql = v.substitute(case.get("then", ""), CASES["ids"])

    # No unsubstituted template placeholders remain (outside JSON arrays).
    assert "{ev}" not in sql and "{ev_measured}" not in sql
    assert "{ev}" not in then_sql and "{ev_measured}" not in then_sql

    # Run through the parent T01 harness v.run_case via offline adapter.
    db = _OfflineCaseDb(case)
    assert v.run_case(db, case, CASES["ids"]) is None
    assert len(db.scripts) == 1
    assert db.scripts[0].startswith("BEGIN;\n") and db.scripts[0].endswith("ROLLBACK;")

    if expect.get("ok") is True:
        if "then" in expect:
            assert then_sql
            assert expect["then"]
        return

    sqlstate = expect["sqlstate"]
    assert re.fullmatch(r"[0-9A-Z]{5}", sqlstate)

    if "constraint" in expect:
        constraint = expect["constraint"]
        if constraint in IMPLICIT_PG_UNIQUE_CONSTRAINTS:
            table, unique_clause = IMPLICIT_PG_UNIQUE_CONSTRAINTS[constraint]
            assert unique_clause in FORWARD_SQL, (table, constraint)
        else:
            assert constraint in FORWARD_SQL, constraint
    else:
        assert sqlstate == "42P16"
        assert expect["message"] == "forbidden column"
        # Extract the column name added by ALTER TABLE ... ADD COLUMN <col> or CREATE TABLE ... (<col> ...)
        add_match = re.search(r"ADD COLUMN (\w+)", sql)
        create_match = re.search(r"CREATE TABLE hardware_catalog\.\w+ \(([^)]+)\)", sql)
        if add_match:
            added_cols = [add_match.group(1)]
        else:
            assert create_match is not None, sql
            added_cols = [part.strip().split()[0] for part in create_match.group(1).split(",")]
        assert any(v.forbidden_column(col, MODEL) for col in added_cols), added_cols


def test_specific_case_semantics_two_revisions_unknown_and_negative_controls() -> None:
    # Two revisions with conflicting specs keep both values cleanly.
    c_two = CASES_BY_NAME["two-revisions-keep-conflicting-specs"]
    assert c_two["group"] == "two_revisions_conflicting_specs"
    assert c_two["expect"] == {
        "ok": True,
        "then": "A0:max_frequency=3000000000,A0:tdp=65,B1:max_frequency=3200000000,B1:tdp=95",
    }
    assert CASES_BY_NAME["second-value-for-same-revision-spec"]["expect"] == {
        "sqlstate": "23505",
        "constraint": "specifications_one_value_per_subject",
    }

    # Unknown revision is explicit unresolved + NULL label; guesses/duplicates rejected.
    assert CASES_BY_NAME["unknown-revision-is-an-explicit-row"]["expect"] == {
        "ok": True,
        "then": "unresolved,NULL",
    }
    assert CASES_BY_NAME["unknown-revision-with-guessed-label"]["expect"]["constraint"] == "revisions_label_matches_status"
    assert CASES_BY_NAME["evidenced-revision-without-label"]["expect"]["constraint"] == "revisions_label_matches_status"
    assert CASES_BY_NAME["second-unknown-revision-for-product"]["expect"]["constraint"] == "revisions_one_unresolved_per_product"

    # Missing spec value is explicit unknown + NULL.
    assert CASES_BY_NAME["missing-value-is-explicit-unknown"]["expect"] == {
        "ok": True,
        "then": "unknown,NULL",
    }
    assert CASES_BY_NAME["unknown-spec-with-a-value"]["expect"]["constraint"] == "specifications_unknown_is_null"
    assert CASES_BY_NAME["spec-in-wrong-unit"]["expect"]["constraint"] == "specifications_unit"
    assert CASES_BY_NAME["measured-spec-without-measurement-evidence"]["expect"]["constraint"] == "specifications_value_evidence"

    # Evidence JSON unit keys are forbidden even when nested or mixed-case.
    for ev_case in (
        "evidence-with-serial-key",
        "evidence-with-nested-mac-address",
        "evidence-with-tenant-owner",
    ):
        sql = v.substitute(CASES_BY_NAME[ev_case]["sql"], CASES["ids"])
        json_match = re.search(r"'(\[\{.*?\}\])'", sql)
        assert json_match is not None, ev_case
        parsed = json.loads(json_match.group(1))
        assert _contains_forbidden_json_key(parsed), ev_case

    # Harmless column is allowed (not in forbidden_fields or forbidden_substrings).
    harmless_sql = CASES_BY_NAME["harmless-column-is-allowed"]["sql"]
    m = re.search(r"ADD COLUMN (\w+)", harmless_sql)
    assert m is not None and not v.forbidden_column(m.group(1), MODEL)


def test_run_case_mismatch_detection_paths() -> None:
    """Exercise v.run_case negative assertion branches when DB outcome disagrees."""
    ok_case = CASES_BY_NAME["two-revisions-keep-conflicting-specs"]
    neg_constraint_case = CASES_BY_NAME["second-value-for-same-revision-spec"]
    neg_message_case = CASES_BY_NAME["add-serial-column-is-refused"]

    class _AlwaysOkDb:
        def run(self, script: str) -> str:
            return "WRONG_OUTPUT"

    class _ErrorDb:
        def __init__(self, msg: str) -> None:
            self.msg = msg

        def run(self, script: str) -> str:
            raise v.base.SqlError(self.msg)

    # Positive case fails when DB errors or returns wrong 'then' value
    assert "expected success" in v.run_case(_ErrorDb("23505: boom"), ok_case, CASES["ids"])
    assert "then: expected" in v.run_case(_AlwaysOkDb(), ok_case, CASES["ids"])

    # Negative case fails when DB unexpectedly succeeds or returns wrong SQLSTATE/constraint/message
    assert "but it succeeded" in v.run_case(_AlwaysOkDb(), neg_constraint_case, CASES["ids"])
    assert "expected SQLSTATE 23505" in v.run_case(_ErrorDb("23514: wrong"), neg_constraint_case, CASES["ids"])
    assert "expected constraint specifications_one_value_per_subject" in v.run_case(
        _ErrorDb('23505: violates constraint "other_constraint"'),
        neg_constraint_case,
        CASES["ids"],
    )
    assert "expected message 'forbidden column'" in v.run_case(
        _ErrorDb("42P16: unrelated syntax issue"),
        neg_message_case,
        CASES["ids"],
    )


# ---------------------------------------------------------------------------
# 4. Parent T01 check_cases / check_sql negative controls & doc traceability
# ---------------------------------------------------------------------------


def test_check_cases_rejects_broken_fixtures() -> None:
    missing_synthetic = copy.deepcopy(CASES)
    missing_synthetic["synthetic"] = False
    assert "fixture is not labelled synthetic" in v.check_cases(missing_synthetic)

    dup_names = copy.deepcopy(CASES)
    dup_names["cases"].append(copy.deepcopy(dup_names["cases"][0]))
    assert "duplicate case names" in v.check_cases(dup_names)

    bad_expect = copy.deepcopy(CASES)
    bad_expect["cases"][0]["expect"] = {"ok": False}
    assert any("expect needs ok: true or a SQLSTATE" in p for p in v.check_cases(bad_expect))

    mismatched_then = copy.deepcopy(CASES)
    mismatched_then["cases"][0].pop("then")
    assert any("a then query needs an expected then value" in p for p in v.check_cases(mismatched_then))

    missing_group = copy.deepcopy(CASES)
    missing_group["cases"] = [c for c in missing_group["cases"] if c["group"] != "unknown_revision"]
    assert "no case in group unknown_revision" in v.check_cases(missing_group)


@pytest.mark.parametrize(
    "old, new, expected_fragment",
    [
        ("SET LOCAL ROLE uad_migrator;", "", "DDL must run as uad_migrator"),
        ("GRANT SELECT, INSERT, UPDATE ON", "GRANT SELECT, INSERT, UPDATE, DELETE ON", "no DELETE, TRUNCATE or ALL grants"),
        ("CREATE EVENT TRIGGER hardware_catalog_no_unit_columns ON ddl_command_end",
         "CREATE EVENT TRIGGER other_trigger ON ddl_command_end",
         "the no-unit-columns event trigger is missing"),
        ("WHEN 'pci' THEN value ~", "WHEN 'pci' THEN value !~", "identifier pattern for pci differs"),
        ("CHECK (namespace IN ('pci', 'usb', 'smbios_product'))",
         "CHECK (namespace IN ('pci', 'usb'))",
         "identifier namespaces differ"),
        ("CREATE TABLE hardware_catalog.aliases", "CREATE TABLE hardware_catalog.aliases_bad", "tables"),
        ("DROP TABLE IF EXISTS hardware_catalog.aliases;\n", "", "rollback does not drop hardware_catalog.aliases"),
    ],
)
def test_check_sql_catches_additional_contract_mutations(old: str, new: str, expected_fragment: str) -> None:
    if old in FORWARD_SQL:
        assert FORWARD_SQL.count(old) == 1
        problems = v.check_sql(FORWARD_SQL.replace(old, new), ROLLBACK_SQL, MODEL)
    else:
        assert ROLLBACK_SQL.count(old) == 1
        problems = v.check_sql(FORWARD_SQL, ROLLBACK_SQL.replace(old, new), MODEL)
    assert any(expected_fragment in p for p in problems), problems


def test_work_item_and_contract_doc_traceability() -> None:
    work_item_text = WORK_ITEM_PATH.read_text(encoding="utf-8")
    assert "tests/fixtures/uad/e14/hardware_catalog/tables/" in work_item_text
    assert "synthetic" in work_item_text.lower()
    assert "two revisions and conflicting specs" in work_item_text

    contract_text = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    assert "tests/fixtures/uad/e14/hardware_catalog/tables/cases.json" in contract_text
    assert "database/hardware_catalog/tables/" in contract_text
    for case in CASES["cases"]:
        assert f"`{case['name']}`" in contract_text, case["name"]
