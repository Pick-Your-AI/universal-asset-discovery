#!/usr/bin/env python3
"""Verify the referential and temporal invariants (UAD-E14-WP06-T01) statically, or live on PostgreSQL 16+.

Static checks: invariants.sql defines every guard and the rollback removes it;
enumerations.json lists exactly the IN-list CHECKs found in the four table DDL
files, every observational one keeps its unknown token; every fixture case
and race has an explicit expected outcome.

Live mode (UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN, superuser, disposable
server), in a scratch database:
  1. apply the stack: #1014 storage.sql, #1015 user_data_tables.sql,
     #1016 hardware_catalog_tables.sql, #1017 software_catalog_tables.sql,
     then invariants.sql; roll the invariants back and reapply them
  2. introspect: no foreign key violates the referential rules, no ENUM type,
     every timestamp/date column has a finite CHECK, and the live IN-list
     CHECKs equal enumerations.json
  3. load the synthetic seed and run every case in its own rolled-back transaction
  4. run every race with two concurrent sessions: the first holds its insert
     open; the second must wait, then fail if the first commits, or succeed if
     it rolls back
Reuses the psql runner of database/architecture/storage/verify_storage.py.
Standard library only (Python 3.12+).
"""
import argparse
import importlib.util
import json
from pathlib import Path
import re
import secrets
import subprocess
import sys
import threading
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
FORWARD = HERE / "invariants.sql"
ROLLBACK = HERE / "invariants_rollback.sql"
REGISTRY = HERE / "enumerations.json"
CASES = ROOT / "tests/fixtures/uad/e14/constraints/invariants/cases.json"
STACK = (ROOT / "database/architecture/storage/storage.sql",
         ROOT / "database/user_data/tables/user_data_tables.sql",
         ROOT / "database/hardware_catalog/tables/hardware_catalog_tables.sql",
         ROOT / "database/software_catalog/tables/software_catalog_tables.sql")
STACK_ROLLBACK = (ROOT / "database/software_catalog/tables/software_catalog_tables_rollback.sql",
                  ROOT / "database/hardware_catalog/tables/hardware_catalog_tables_rollback.sql",
                  ROOT / "database/user_data/tables/user_data_tables_rollback.sql",
                  ROOT / "database/architecture/storage/storage_rollback.sql")
SCHEMAS = ("user_data", "hardware_catalog", "software_catalog")
HOLD_SECONDS = 2.0

_spec = importlib.util.spec_from_file_location("verify_storage_base", ROOT / "database/architecture/storage/verify_storage.py")
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)


def _strip_comments(sql):
    return re.sub(r"--[^\n]*", "", sql)


def enumerations_in(sql):
    """{schema.table.column: [values]} for every `CHECK (col IN (...))` inside a CREATE TABLE."""
    found = {}
    for schema, table, body in re.findall(r"CREATE TABLE (\w+)\.(\w+) \((.*?)\n\);", _strip_comments(sql), re.S):
        for column, values in re.findall(r"CHECK \((\w+) IN \(([^)]*)\)\)", body):
            found[f"{schema}.{table}.{column}"] = re.findall(r"'([^']*)'", values)
    return found


def stack_enumerations():
    found = {}
    for path in STACK:
        found.update(enumerations_in(path.read_text()))
    return found


def check_registry(registry, enumerations):
    problems = []
    entries = registry["enumerations"]
    if set(entries) != set(enumerations):
        problems.append(f"registry and DDL differ: only in registry {sorted(set(entries) - set(enumerations))}, "
                        f"only in DDL {sorted(set(enumerations) - set(entries))}")
    for key, entry in entries.items():
        if entry.get("kind") == "observational":
            if entry.get("unknown") not in enumerations.get(key, []):
                problems.append(f"{key}: observational enumeration lacks its unknown token {entry.get('unknown')!r}")
        elif entry.get("kind") == "closed":
            if not entry.get("reason"):
                problems.append(f"{key}: a closed enumeration needs a reason")
        else:
            problems.append(f"{key}: kind must be observational or closed")
    return problems


def check_sql(forward_sql, rollback_sql):
    problems = []
    fwd = _strip_comments(forward_sql)
    required = {
        "event trigger": "CREATE EVENT TRIGGER uad_inv_ddl ON ddl_command_end",
        "foreign key rule": "tenant-scoped target without tenant_id on both sides",
        "cross-schema rule": "'crosses ' || src_schema",
        "enum type rule": "t.typtype = 'e'",
        "finite loop": "isfinite(%I)",
        "ingested_at bounds": "NEW.ingested_at > now() + interval '5 minutes'",
        "consent order": "CREATE TRIGGER consent_events_supersedes_order",
        "lifecycle order with lock": "pg_advisory_xact_lock",
        "one primary user": "ADD CONSTRAINT device_associations_one_primary_user",
    }
    for name, text in required.items():
        if text not in fwd:
            problems.append(f"invariants.sql lacks the {name}")
    if re.search(r"CREATE SCHEMA", fwd):
        problems.append("invariants.sql must not create a schema (exactly three, #1014)")
    if re.search(r"observed_at\s*[<>]", fwd):
        problems.append("observed_at must stay unbounded (device clocks are kept as reported)")
    for name in re.findall(r"CREATE FUNCTION public\.(uad_inv_\w+)\(", fwd):
        if f"DROP FUNCTION IF EXISTS public.{name}(" not in rollback_sql:
            problems.append(f"rollback does not drop {name}")
    for text in ("DROP EVENT TRIGGER IF EXISTS uad_inv_ddl;", "DROP CONSTRAINT IF EXISTS device_associations_one_primary_user",
                 "DROP TRIGGER IF EXISTS consent_events_supersedes_order", "DROP TRIGGER IF EXISTS device_lifecycle_events_order",
                 "_ingested\\_at\\_bounds", "isfinite("):
        if text not in rollback_sql:
            problems.append(f"rollback lacks {text}")
    return problems


def load(path):
    return json.loads(Path(path).read_text())


def check_cases(cases):
    problems = []
    if cases.get("synthetic") is not True:
        problems.append("fixture is not labelled synthetic")
    names = [c["name"] for c in cases["cases"] + cases["races"]]
    if len(names) != len(set(names)):
        problems.append("duplicate names")
    for case in cases["cases"]:
        expect = case.get("expect", {})
        if not (expect.get("ok") is True or re.fullmatch(r"[0-9A-Z]{5}", str(expect.get("sqlstate", "")))):
            problems.append(f"{case['name']}: expect needs ok: true or a SQLSTATE")
        if ("then" in case) != ("then" in expect):
            problems.append(f"{case['name']}: a then query needs an expected then value, and the reverse")
    for race in cases["races"]:
        if not re.fullmatch(r"[0-9A-Z]{5}", str(race.get("expect_after_commit", {}).get("sqlstate", ""))):
            problems.append(f"{race['name']}: expect_after_commit needs a SQLSTATE")
    groups = {c["group"] for c in cases["cases"]}
    for required in ("referential", "temporal", "enumerations"):
        if required not in groups:
            problems.append(f"no case in group {required}")
    return problems


def substitute(sql, ids):
    for key, value in ids.items():
        sql = sql.replace("{" + key + "}", value)
    return sql


def _matches(message, expect):
    if f"{expect['sqlstate']}:" not in message:
        return f"expected SQLSTATE {expect['sqlstate']}, got: {message.splitlines()[0]}"
    if "constraint" in expect and f'"{expect["constraint"]}"' not in message:
        return f"expected constraint {expect['constraint']}, got: {message.splitlines()[0]}"
    if "message" in expect and expect["message"] not in message:
        return f"expected message {expect['message']!r}, got: {message.splitlines()[0]}"
    return None


def run_case(db, case, ids):
    sql, then = substitute(case["sql"], ids), substitute(case.get("then", ""), ids)
    expect = case["expect"]
    try:
        out = db.run(f"BEGIN;\n{sql}\n" + (f"{then}\n" if then else "") + "ROLLBACK;")
    except base.SqlError as error:
        return f"expected success, got: {str(error).splitlines()[0]}" if expect.get("ok") else _matches(str(error), expect)
    if not expect.get("ok"):
        return f"expected SQLSTATE {expect['sqlstate']}, but it succeeded"
    if then and out.splitlines()[-1] != expect["then"]:
        return f"then: expected {expect['then']!r}, got {out.splitlines()[-1]!r}"
    return None


def run_race(db, race, ids, first_ends):
    """First session inserts and holds; second inserts after 0.5 s. Returns None or a problem."""
    first_sql = substitute(race["sql"], ids)
    second_sql = substitute(race.get("second_sql", race["sql"]), ids)
    script = f"BEGIN;\n{first_sql}\nSELECT pg_sleep({HOLD_SECONDS});\n{first_ends};\n"
    proc = subprocess.Popen(db._command({}), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True)
    first = {}
    worker = threading.Thread(target=lambda: first.update(zip(("out", "err"), proc.communicate(script))))
    worker.start()
    time.sleep(0.5)
    started = time.monotonic()
    second_error = None
    try:
        db.run(f"BEGIN;\n{second_sql}\nROLLBACK;")
    except base.SqlError as error:
        second_error = str(error)
    waited = time.monotonic() - started
    worker.join(timeout=60)
    if proc.returncode != 0:
        return f"first session failed: {first.get('err', '').strip()[:200]}"
    if waited < HOLD_SECONDS - 0.8:
        return f"second session did not wait for the first ({waited:.2f} s)"
    if first_ends == "COMMIT":
        if second_error is None:
            return "second session succeeded after the first committed"
        return _matches(second_error, race["expect_after_commit"])
    if second_error is not None:
        return f"second session failed after the first rolled back: {second_error.splitlines()[0]}"
    return None


def live_enumerations(db):
    found = {}
    rows = db.run("SELECT n.nspname || '.' || c.relname || '|' || pg_get_constraintdef(k.oid) FROM pg_constraint k "
                  "JOIN pg_class c ON c.oid = k.conrelid JOIN pg_namespace n ON n.oid = c.relnamespace "
                  "WHERE k.contype = 'c' AND n.nspname IN ('user_data', 'hardware_catalog', 'software_catalog') "
                  "AND pg_get_constraintdef(k.oid) LIKE '%= ANY (ARRAY[%' ORDER BY 1;")
    for line in rows.splitlines():
        table, definition = line.split("|", 1)
        match = re.fullmatch(r"CHECK \(\((\w+) = ANY \(ARRAY\[(.*)\]\)\)\)", definition)
        if match:
            found[f"{table}.{match.group(1)}"] = re.findall(r"'([^']*)'::text", match.group(2))
    return found


def introspect(db, registry):
    violations = db.run("SELECT count(*) FROM public.uad_inv_foreign_key_violations();")
    enums = db.run("SELECT count(*) FROM public.uad_inv_enum_type_violations();")
    unchecked = db.run(
        "SELECT string_agg(c.table_schema || '.' || c.table_name || '.' || c.column_name, ', ') "
        "FROM information_schema.columns c JOIN pg_tables t ON t.schemaname = c.table_schema AND t.tablename = c.table_name "
        "WHERE c.table_schema IN ('user_data', 'hardware_catalog', 'software_catalog') "
        "AND c.data_type IN ('timestamp with time zone', 'timestamp without time zone', 'date') "
        "AND NOT EXISTS (SELECT 1 FROM pg_constraint k JOIN pg_class r ON r.oid = k.conrelid "
        "JOIN pg_namespace n ON n.oid = r.relnamespace WHERE n.nspname = c.table_schema AND r.relname = c.table_name "
        "AND k.contype = 'c' AND pg_get_constraintdef(k.oid) LIKE '%isfinite(' || c.column_name || ')%');")
    columns = db.run("SELECT count(*) FROM information_schema.columns c JOIN pg_tables t "
                     "ON t.schemaname = c.table_schema AND t.tablename = c.table_name "
                     "WHERE c.table_schema IN ('user_data', 'hardware_catalog', 'software_catalog') "
                     "AND c.data_type IN ('timestamp with time zone', 'timestamp without time zone', 'date');")
    assert violations == "0", f"{violations} foreign key violations"
    assert enums == "0", f"{enums} ENUM types"
    assert unchecked == "", f"time columns without a finite CHECK: {unchecked}"
    live = live_enumerations(db)
    problems = check_registry(registry, live)
    assert not problems, "\n".join(problems)
    return int(columns), len(live)


def run_live(admin, log=print):
    if int(admin.run("SHOW server_version_num;")) < 160000:
        raise AssertionError("PostgreSQL 16 or later required")
    cases, registry = load(CASES), load(REGISTRY)
    scratch = "uad_inv_" + secrets.token_hex(4)
    admin.run(f'CREATE DATABASE "{scratch}";')
    db = admin.on(scratch)
    triggers = "SELECT count(*) FROM pg_event_trigger WHERE evtname = 'uad_inv_ddl';"
    try:
        for path in STACK:
            db.run(path.read_text(), single_transaction=True)
        db.run(FORWARD.read_text(), single_transaction=True)
        assert db.run(triggers) == "1"
        db.run(ROLLBACK.read_text(), single_transaction=True)
        assert db.run(triggers) == "0"
        assert db.run("SELECT count(*) FROM pg_constraint WHERE conname LIKE '%\\_finite' "
                      "AND pg_get_constraintdef(oid) LIKE '%isfinite(%';") == "0"
        db.run(FORWARD.read_text(), single_transaction=True)
        log("PASS stack (#1014, #1015, #1016, #1017) + invariants: apply, rollback, reapply")
        columns, enumerations = introspect(db, registry)
        log(f"PASS introspection: 0 foreign key violations, 0 ENUM types, {columns} time columns all finite-checked, "
            f"{enumerations} enumerations equal the registry")
        db.run("\n".join(substitute(s, cases["ids"]) for s in cases["seed"]), single_transaction=True)
        failures = []
        for case in cases["cases"]:
            problem = run_case(db, case, cases["ids"])
            failures += [f"{case['name']}: {problem}"] if problem else []
            log(f"{'FAIL' if problem else 'PASS'} case {case['name']}")
        for race in cases["races"]:
            for ends in ("ROLLBACK", "COMMIT"):  # rollback first: it leaves no row behind
                problem = run_race(db, race, cases["ids"], ends)
                failures += [f"{race['name']} ({ends}): {problem}"] if problem else []
                log(f"{'FAIL' if problem else 'PASS'} race {race['name']} (first session {ends})")
        assert not failures, "fixture failures:\n" + "\n".join(failures)
    finally:
        try:
            db.run(ROLLBACK.read_text() + "\n" + "\n".join(p.read_text() for p in STACK_ROLLBACK), single_transaction=True)
        finally:
            admin.run(f'DROP DATABASE IF EXISTS "{scratch}";')
    log(f"PASS cleanup: dropped {scratch}")
    return len(cases["cases"]), len(cases["races"])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check-sql-only", action="store_true", help="static checks only; no server")
    args = parser.parse_args(argv)
    problems = (check_sql(FORWARD.read_text(), ROLLBACK.read_text())
                + check_registry(load(REGISTRY), stack_enumerations()) + check_cases(load(CASES)))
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
