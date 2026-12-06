#!/usr/bin/env python3
"""Verify the hardware catalog tables (UAD-E14-WP03-T01) statically, or live on PostgreSQL 16+.

Static checks: the SQL agrees with the #239 model contract (categories, units,
identifier namespaces, forbidden fields); no column is a unit or tenant field;
no foreign key leaves hardware_catalog; no UPDATE/DELETE beyond the writer
grant; the rollback drops everything; every fixture case has an explicit
expected outcome.

Live mode (UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN, superuser, disposable
server): in a scratch database, applies the #1014 base (storage.sql), then
hardware_catalog_tables.sql, rolls it back and reapplies it, introspects the
schema, loads the synthetic seed, runs every case of
tests/fixtures/uad/e14/hardware_catalog/tables/cases.json in its own
rolled-back transaction, checks role access, and drops everything again.

Reuses the psql runner of database/architecture/storage/verify_storage.py.
Standard library only (Python 3.12+).
"""
import argparse
import importlib.util
import json
from pathlib import Path
import re
import secrets
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
FORWARD = HERE / "hardware_catalog_tables.sql"
ROLLBACK = HERE / "hardware_catalog_tables_rollback.sql"
CASES = ROOT / "tests/fixtures/uad/e14/hardware_catalog/tables/cases.json"
MODEL = ROOT / "schemas/hardware-catalog/universal-hardware-catalog-model/contract.json"

_spec = importlib.util.spec_from_file_location("verify_storage_base", ROOT / "database/architecture/storage/verify_storage.py")
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)

TABLES = ("vendors", "products", "revisions", "identifiers", "aliases", "specifications")


def _strip_comments(sql):
    return re.sub(r"--[^\n]*", "", sql)


def tables_in(sql):
    return re.findall(r"CREATE TABLE hardware_catalog\.(\w+)", _strip_comments(sql))


def forbidden_column(name, model):
    return name in model["forbidden_fields"] or any(s in name.lower() for s in model["forbidden_substrings"])


def check_sql(forward_sql, rollback_sql, model):
    """Return a list of problems (empty means pass)."""
    problems = []
    fwd = _strip_comments(forward_sql)
    if tuple(tables_in(fwd)) != TABLES:
        problems.append(f"tables {tables_in(fwd)} differ from {list(TABLES)}")
    categories = re.search(r"category IN \(([^)]*)\)", fwd)
    if not categories or re.findall(r"'(\w+)'", categories.group(1)) != model["categories"]:
        problems.append("category list differs from the #239 contract")
    units = dict(re.findall(r"WHEN '(\w+)' THEN '(\w+)'", re.search(r"specifications_unit CHECK \(unit = CASE name(.*?)END\)",
                                                                   fwd, re.S).group(1)))
    if units != model["spec_units"]:
        problems.append(f"specification units differ from the #239 contract: {units}")
    namespaces = re.search(r"namespace IN \(([^)]*)\)", fwd)
    if not namespaces or set(re.findall(r"'(\w+)'", namespaces.group(1))) != set(model["identifier_patterns"]):
        problems.append("identifier namespaces differ from the #239 contract")
    for ns, pattern in model["identifier_patterns"].items():
        sql_pattern = pattern.replace("\\|", "\\|")
        if f"WHEN '{ns}' THEN value ~ '{sql_pattern}'" not in fwd:
            problems.append(f"identifier pattern for {ns} differs from the #239 contract")
    trigger_body = fwd.split("CREATE FUNCTION hardware_catalog.reject_unit_columns()")[-1].split("CREATE EVENT TRIGGER")[0]
    for field in model["forbidden_fields"]:
        if f'@.key == "{field}"' not in fwd:
            problems.append(f"evidence key check does not forbid {field}")
        if f"'{field}'" not in trigger_body:
            problems.append(f"event trigger does not forbid column {field}")
    for sub in model["forbidden_substrings"]:
        if f'like_regex "{sub}" flag "i"' not in fwd or f"column_name ~* '{sub}'" not in fwd:
            problems.append(f"forbidden substring {sub} is not enforced")
    for table_body in re.findall(r"CREATE TABLE hardware_catalog\.\w+ \((.*?)\n\);", fwd, re.S):
        for column in re.findall(r"^\s{4}(\w+) ", table_body, re.M):
            if column not in ("CONSTRAINT", "UNIQUE", "FOREIGN", "PRIMARY", "CHECK") and forbidden_column(column, model):
                problems.append(f"forbidden column {column}")
    if re.search(r"REFERENCES (?!hardware_catalog\.)\w+\.", fwd):
        problems.append("a foreign key leaves hardware_catalog")
    if re.search(r"GRANT\s+[^;]*\b(DELETE|ALL|TRUNCATE)\b", fwd):
        problems.append("no DELETE, TRUNCATE or ALL grants")
    if "CREATE EVENT TRIGGER hardware_catalog_no_unit_columns ON ddl_command_end" not in fwd:
        problems.append("the no-unit-columns event trigger is missing")
    if "revisions_one_unresolved_per_product" not in fwd or "revisions_label_matches_status" not in fwd:
        problems.append("the explicit unknown revision rules are missing")
    if not fwd.lstrip().startswith("SET LOCAL ROLE uad_migrator;"):
        problems.append("DDL must run as uad_migrator (SET LOCAL ROLE uad_migrator first)")
    for table in TABLES:
        if f"DROP TABLE IF EXISTS hardware_catalog.{table};" not in rollback_sql:
            problems.append(f"rollback does not drop hardware_catalog.{table}")
    if "DROP EVENT TRIGGER IF EXISTS hardware_catalog_no_unit_columns;" not in rollback_sql:
        problems.append("rollback does not drop the event trigger")
    return problems


def load_cases(path=CASES):
    return json.loads(Path(path).read_text())


def load_model(path=MODEL):
    return json.loads(Path(path).read_text())


def check_cases(cases):
    problems = []
    if cases.get("synthetic") is not True:
        problems.append("fixture is not labelled synthetic")
    names = [c["name"] for c in cases["cases"]]
    if len(names) != len(set(names)):
        problems.append("duplicate case names")
    for case in cases["cases"]:
        expect = case.get("expect", {})
        if not (expect.get("ok") is True or re.fullmatch(r"[0-9A-Z]{5}", str(expect.get("sqlstate", "")))):
            problems.append(f"{case['name']}: expect needs ok: true or a SQLSTATE")
        if ("then" in case) != ("then" in expect):
            problems.append(f"{case['name']}: a then query needs an expected then value, and the reverse")
    groups = {c["group"] for c in cases["cases"]}
    for required in ("two_revisions_conflicting_specs", "unknown_revision", "no_unit_fields"):
        if required not in groups:
            problems.append(f"no case in group {required}")
    return problems


def substitute(sql, ids):
    for key, value in ids.items():
        sql = sql.replace("{" + key + "}", value)
    return sql


def run_case(db, case, ids):
    sql, then = substitute(case["sql"], ids), substitute(case.get("then", ""), ids)
    script = f"BEGIN;\n{sql}\n" + (f"{then}\n" if then else "") + "ROLLBACK;"
    expect = case["expect"]
    try:
        out = db.run(script)
    except base.SqlError as error:
        message = str(error)
        first = message.splitlines()[0]
        if expect.get("ok"):
            return f"expected success, got: {first}"
        if f"{expect['sqlstate']}:" not in message:
            return f"expected SQLSTATE {expect['sqlstate']}, got: {first}"
        if "constraint" in expect and f'"{expect["constraint"]}"' not in message:
            return f"expected constraint {expect['constraint']}, got: {first}"
        if "message" in expect and expect["message"] not in message:
            return f"expected message {expect['message']!r}, got: {first}"
        return None
    if not expect.get("ok"):
        return f"expected SQLSTATE {expect['sqlstate']}, but it succeeded"
    if then and out.splitlines()[-1] != expect["then"]:
        return f"then: expected {expect['then']!r}, got {out.splitlines()[-1]!r}"
    return None


def introspect(db, model):
    """Schema introspection: columns, foreign keys, ownership, event trigger."""
    columns = [line.split("|") for line in db.run(
        "SELECT table_name || '|' || column_name FROM information_schema.columns "
        "WHERE table_schema = 'hardware_catalog' ORDER BY 1;").splitlines()]
    bad = [f"{t}.{c}" for t, c in columns if forbidden_column(c, model)]
    assert not bad, f"forbidden columns: {bad}"
    assert {t for t, _ in columns} >= set(TABLES), sorted({t for t, _ in columns})
    leaving = db.run("SELECT count(*) FROM pg_constraint k JOIN pg_class a ON a.oid = k.conrelid "
                     "JOIN pg_namespace na ON na.oid = a.relnamespace JOIN pg_class b ON b.oid = k.confrelid "
                     "JOIN pg_namespace nb ON nb.oid = b.relnamespace WHERE k.contype = 'f' "
                     "AND (na.nspname = 'hardware_catalog') <> (nb.nspname = 'hardware_catalog');")
    assert leaving == "0", f"{leaving} foreign keys cross the hardware_catalog boundary"
    not_owned = db.run("SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
                       "WHERE n.nspname = 'hardware_catalog' AND c.relowner <> 'uad_migrator'::regrole;")
    assert not_owned == "0", not_owned
    trigger = db.run("SELECT evtenabled FROM pg_event_trigger WHERE evtname = 'hardware_catalog_no_unit_columns';")
    assert trigger == "O", f"event trigger state {trigger!r}"
    return len(columns)


def run_live(admin, log=print):
    if int(admin.run("SHOW server_version_num;")) < 160000:
        raise AssertionError("PostgreSQL 16 or later required")
    cases, model = load_cases(), load_model()
    scratch = "uad_hwc_" + secrets.token_hex(4)
    admin.run(f'CREATE DATABASE "{scratch}";')
    db = admin.on(scratch)
    count = ("SELECT count(*) FROM pg_tables WHERE schemaname = 'hardware_catalog' AND tablename = ANY(ARRAY["
             + ", ".join(f"'{t}'" for t in TABLES) + "]);")
    try:
        db.run(base.FORWARD.read_text(), single_transaction=True)
        db.run(FORWARD.read_text(), single_transaction=True)
        assert db.run(count) == "6", db.run(count)
        db.run(ROLLBACK.read_text(), single_transaction=True)
        assert db.run(count) == "0" and db.run("SELECT count(*) FROM pg_event_trigger "
                                               "WHERE evtname = 'hardware_catalog_no_unit_columns';") == "0"
        db.run(FORWARD.read_text(), single_transaction=True)
        assert db.run(count) == "6"
        log("PASS apply on the #1014 base, rollback, reapply")
        columns = introspect(db, model)
        log(f"PASS introspection: {columns} columns, none forbidden; no foreign key crosses the schema; "
            "owned by uad_migrator; event trigger enabled")
        db.run("\n".join(substitute(s, cases["ids"]) for s in cases["seed"]), single_transaction=True)
        failures = []
        for case in cases["cases"]:
            problem = run_case(db, case, cases["ids"])
            if problem:
                failures.append(f"{case['name']}: {problem}")
            else:
                log(f"PASS case {case['name']}")
        assert not failures, "fixture cases failed:\n" + "\n".join(failures)
        ev = cases["ids"]["ev"]
        db.run("SET LOCAL ROLE uad_hw_catalog_writer;\n"
               "INSERT INTO hardware_catalog.revisions VALUES ('uad-hw-rev:example-cpu-a-c0', "
               f"'uad-hw-prod:example-cpu-a', 'C0', 'evidenced', '{ev}');\n"
               "UPDATE hardware_catalog.revisions SET evidence = evidence WHERE revision_id = 'uad-hw-rev:example-cpu-a-c0';",
               single_transaction=True)
        for role, sql in (("uad_hw_catalog_writer", "DELETE FROM hardware_catalog.revisions WHERE false;"),
                          ("uad_ingest_writer", "SELECT count(*) FROM hardware_catalog.products;"),
                          ("uad_sw_catalog_writer", "INSERT INTO hardware_catalog.vendors DEFAULT VALUES;")):
            try:
                db.run(f"SET LOCAL ROLE {role};\n{sql}", single_transaction=True)
                raise AssertionError(f"{role} was allowed: {sql}")
            except base.SqlError as error:
                assert "permission denied for" in str(error), str(error)
        assert db.run("SET LOCAL ROLE uad_catalog_reader;\nSELECT count(*) FROM hardware_catalog.revisions;",
                      single_transaction=True) == "4"
        log("PASS roles: writer inserts and updates but cannot delete; ingest and software writer are denied; reader reads")
    finally:
        try:
            db.run(ROLLBACK.read_text() + "\n" + base.ROLLBACK.read_text(), single_transaction=True)
        finally:
            admin.run(f'DROP DATABASE IF EXISTS "{scratch}";')
    log(f"PASS cleanup: dropped {scratch}")
    return len(cases["cases"])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check-sql-only", action="store_true", help="static checks only; no server")
    args = parser.parse_args(argv)
    problems = check_sql(FORWARD.read_text(), ROLLBACK.read_text(), load_model()) + check_cases(load_cases())
    for problem in problems:
        print(f"FAIL static: {problem}")
    if problems:
        return 1
    print("PASS static checks")
    if args.check_sql_only:
        print("SKIP live checks (--check-sql-only)")
        return 0
    admin = base.admin_from_env()
    if admin is None:
        print("ERROR set UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN, or pass --check-sql-only", file=sys.stderr)
        return 2
    try:
        run_live(admin)
    except (AssertionError, base.SqlError) as error:
        print(f"FAIL live: {error}")
        return 1
    print("PASS live checks")
    return 0


if __name__ == "__main__":
    sys.exit(main())
