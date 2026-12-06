#!/usr/bin/env python3
"""Verify the tenant-side user_data tables (UAD-E14-WP02-T01) statically, or live on PostgreSQL 16+.

Static checks: every new table forces tenant RLS; every foreign key carries
tenant_id; history tables have append-only triggers; no catalog foreign keys;
the rollback drops every table; every fixture case has an explicit expected
outcome and names only known tables.

Live mode (UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN, superuser, disposable
server): in a scratch database, applies the #1014 base (storage.sql), then
user_data_tables.sql, rolls it back and reapplies it, loads the synthetic seed,
runs every case of tests/fixtures/uad/e14/user_data/tables/cases.json in its
own rolled-back transaction, and drops everything again.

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
FORWARD = HERE / "user_data_tables.sql"
ROLLBACK = HERE / "user_data_tables_rollback.sql"
CASES = ROOT / "tests/fixtures/uad/e14/user_data/tables/cases.json"

_spec = importlib.util.spec_from_file_location("verify_storage_base", ROOT / "database/architecture/storage/verify_storage.py")
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)

APPEND_ONLY = ("consent_events", "device_lifecycle_events", "device_identifiers", "device_variables",
               "software_installations")
BASE_TABLES = ("tenants", "devices", "raw_envelopes", "observations")


def _strip_comments(sql):
    return re.sub(r"--[^\n]*", "", sql)


def tables_in(sql):
    return re.findall(r"CREATE TABLE user_data\.(\w+)", _strip_comments(sql))


def check_sql(forward_sql, rollback_sql):
    """Return a list of problems (empty means pass)."""
    problems = []
    fwd = _strip_comments(forward_sql)
    tables = tables_in(fwd)
    rls_list = re.search(r"FOREACH t IN ARRAY ARRAY\[([^\]]*)\] LOOP\s*EXECUTE format\('ALTER TABLE", fwd)
    rls = set(re.findall(r"'(\w+)'", rls_list.group(1))) if rls_list else set()
    trig_list = re.search(r"FOREACH t IN ARRAY ARRAY\[([^\]]*)\] LOOP\s*EXECUTE format\('CREATE TRIGGER", fwd)
    triggers = set(re.findall(r"'(\w+)'", trig_list.group(1))) if trig_list else set()
    for table in tables:
        if table not in rls:
            problems.append(f"user_data.{table} is not in the forced RLS loop")
        if f"DROP TABLE IF EXISTS user_data.{table};" not in rollback_sql:
            problems.append(f"rollback does not drop user_data.{table}")
    if "FORCE ROW LEVEL SECURITY" not in fwd or "CREATE POLICY tenant_isolation" not in fwd:
        problems.append("the RLS loop does not force RLS and create the tenant policy")
    if triggers != set(APPEND_ONLY):
        problems.append(f"append-only triggers on {sorted(triggers)}, expected {sorted(APPEND_ONLY)}")
    if "BEFORE UPDATE OR DELETE" not in fwd or "BEFORE TRUNCATE" not in fwd:
        problems.append("append-only triggers must cover UPDATE, DELETE and TRUNCATE")
    for match in re.finditer(r"(FOREIGN KEY \(([^)]*)\) )?REFERENCES (\w+)\.(\w+) \(([^)]*)\)", fwd):
        local, schema, target, cols = match.group(2), match.group(3), match.group(4), match.group(5)
        if schema != "user_data":
            problems.append(f"foreign key to {schema}.{target}: no cross-schema foreign keys")
        if "tenant_id" not in cols or (local is not None and "tenant_id" not in local):
            problems.append(f"foreign key to user_data.{target} ({cols}) does not carry tenant_id")
    if not fwd.lstrip().startswith("SET LOCAL ROLE uad_migrator;"):
        problems.append("DDL must run as uad_migrator (SET LOCAL ROLE uad_migrator first)")
    if re.search(r"GRANT\s+[^;]*\b(UPDATE|DELETE|ALL)\b", fwd):
        problems.append("no UPDATE, DELETE or ALL grants on history tables")
    return problems


def load_cases(path=CASES):
    return json.loads(Path(path).read_text())


def check_cases(cases, known_tables):
    """Every case needs an explicit expected outcome and may only name known tables."""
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
        for table in re.findall(r"user_data\.(\w+)", case["sql"] + case.get("then", "")):
            if table not in known_tables:
                problems.append(f"{case['name']}: unknown table user_data.{table}")
    groups = {c["group"] for c in cases["cases"]}
    for required in ("duplicate_uuid_namespace", "wrong_tenant_fk", "revocation_keeps_history"):
        if required not in groups:
            problems.append(f"no case in group {required}")
    return problems


def substitute(sql, ids):
    for key, value in ids.items():
        sql = sql.replace("{" + key + "}", value)
    return sql


def run_case(db, case, ids):
    """Return None if the case behaved as expected, else a description."""
    sql = substitute(case["sql"], ids)
    then = substitute(case.get("then", ""), ids)
    script = f"BEGIN;\n{sql}\n" + (f"{then}\n" if then else "") + "ROLLBACK;"
    expect = case["expect"]
    try:
        out = db.run(script)
    except base.SqlError as error:
        message = str(error)
        if expect.get("ok"):
            return f"expected success, got: {message.splitlines()[0]}"
        if f"{expect['sqlstate']}:" not in message:
            return f"expected SQLSTATE {expect['sqlstate']}, got: {message.splitlines()[0]}"
        if "constraint" in expect and f'"{expect["constraint"]}"' not in message:
            return f"expected constraint {expect['constraint']}, got: {message.splitlines()[0]}"
        if "message" in expect and expect["message"] not in message:
            return f"expected message {expect['message']!r}, got: {message.splitlines()[0]}"
        return None
    if not expect.get("ok"):
        return f"expected SQLSTATE {expect['sqlstate']}, but it succeeded"
    if then and out.splitlines()[-1] != expect["then"]:
        return f"then: expected {expect['then']!r}, got {out.splitlines()[-1]!r}"
    return None


def run_live(admin, log=print):
    if int(admin.run("SHOW server_version_num;")) < 160000:
        raise AssertionError("PostgreSQL 16 or later required")
    cases = load_cases()
    scratch = "uad_udt_" + secrets.token_hex(4)
    admin.run(f'CREATE DATABASE "{scratch}";')
    db = admin.on(scratch)
    count = ("SELECT count(*) FROM pg_tables WHERE schemaname = 'user_data' AND tablename = ANY(ARRAY["
             + ", ".join(f"'{t}'" for t in tables_in(FORWARD.read_text())) + "]);")
    try:
        db.run(base.FORWARD.read_text(), single_transaction=True)
        db.run(FORWARD.read_text(), single_transaction=True)
        assert db.run(count) == "7", db.run(count)
        db.run(ROLLBACK.read_text(), single_transaction=True)
        assert db.run(count) == "0"
        db.run(FORWARD.read_text(), single_transaction=True)
        assert db.run(count) == "7"
        log("PASS apply on the #1014 base, rollback, reapply")
        not_owned = db.run("SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
                           "WHERE n.nspname = 'user_data' AND c.relowner <> 'uad_migrator'::regrole;")
        assert not_owned == "0", not_owned
        log("PASS every user_data relation is owned by uad_migrator")
        db.run("\n".join(substitute(s, cases["ids"]) for s in cases["seed"]), single_transaction=True)
        failures = []
        for case in cases["cases"]:
            problem = run_case(db, case, cases["ids"])
            if problem:
                failures.append(f"{case['name']}: {problem}")
            else:
                log(f"PASS case {case['name']}")
        assert not failures, "fixture cases failed:\n" + "\n".join(failures)
        def visible(tenant):
            return db.run("SET LOCAL ROLE uad_tenant_reader;\n"
                          f"SELECT set_config('uad.tenant_id', '{tenant}', true) \\g /dev/null\n"
                          "SELECT count(*) FROM user_data.consent_events;", single_transaction=True)
        assert (visible(cases["ids"]["tenant_b"]), visible(cases["ids"]["tenant_a"])) == ("0", "1")
        log("PASS RLS: tenant B reads none of tenant A's consent history; tenant A reads its own")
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
    problems = check_sql(FORWARD.read_text(), ROLLBACK.read_text())
    problems += check_cases(load_cases(), set(tables_in(FORWARD.read_text())) | set(BASE_TABLES))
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
