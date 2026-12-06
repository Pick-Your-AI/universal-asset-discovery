#!/usr/bin/env python3
"""Verify the time-versioned observation history (UAD-E14-WP08-T01) statically, or live on PostgreSQL 16+.

Static checks: the DDL is append-only, tenant-qualified, finite in time, has
the supersession trigger, the stable order key and the as-of function, and the
rollback removes everything it creates; the fixture is synthetic, every
expected label exists, and the expected history order equals the documented
order key applied in Python to the fixture events.

Live mode (UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN, superuser, disposable
server), in a scratch database:
  1. apply the stack on main (#1014 storage, #1015 user_data, #1016, #1017,
     #1019 invariants), then history_records.sql; roll it back and reapply
  2. check compliance: #1019 finds no foreign key violation and the
     ingested_at bounds trigger is attached
  3. for each insertion order of the synthetic timeline, in a rolled-back
     transaction: history order, current timeline, every as-of query and the
     superseded row's provenance must equal the expected output, with the
     default plan and with index scans disabled, and both orders must give
     identical results
  4. RLS: the tenant reader sees the rows of its own tenant only
  5. every negative case fails with its expected SQLSTATE and constraint or message
Reuses the psql runner of database/architecture/storage/verify_storage.py.
Standard library only (Python 3.12+).
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import secrets
import sys
import uuid

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
FORWARD = HERE / "history_records.sql"
ROLLBACK = HERE / "history_records_rollback.sql"
TIMELINE = ROOT / "tests/fixtures/uad/e14/history/records/timeline.json"
STACK = (ROOT / "database/architecture/storage/storage.sql",
         ROOT / "database/user_data/tables/user_data_tables.sql",
         ROOT / "database/hardware_catalog/tables/hardware_catalog_tables.sql",
         ROOT / "database/software_catalog/tables/software_catalog_tables.sql",
         ROOT / "database/constraints/invariants/invariants.sql")

_spec = importlib.util.spec_from_file_location("verify_storage_base", ROOT / "database/architecture/storage/verify_storage.py")
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)


def load(path=TIMELINE):
    return json.loads(Path(path).read_text())


def md5_uuid(text):
    return str(uuid.UUID(hashlib.md5(text.encode()).hexdigest()))


def history_id(label):
    return md5_uuid("h-" + label)


def ts(clock):
    return None if clock is None else ("infinity" if clock == "infinity" else f"2026-02-01T{clock}:00Z")


def _lit(value):
    return "NULL" if value is None else "'" + str(value).replace("'", "''") + "'"


# ---------------------------------------------------------------------------
# Static
# ---------------------------------------------------------------------------
def expected_order_from_key(timeline):
    """The documented order key, applied in Python, independent of the SQL."""
    sources = timeline["sources"]

    def key(e):
        observed = ts(e["observed_at"])
        return (observed is None, observed or "", ts(e["ingested_at"]), sources[e["source"]], e["record"],
                timeline["attribute"], e["revision"])
    return [e["label"] for e in sorted(timeline["events"], key=key)]


def check_static(forward_sql, rollback_sql, timeline):
    problems = []
    fwd = re.sub(r"--[^\n]*", "", forward_sql)
    required = {
        "append-only trigger": "EXECUTE FUNCTION user_data.reject_history_rewrite()",
        "truncate guard": "BEFORE TRUNCATE ON user_data.observation_history",
        "supersession trigger": "CREATE TRIGGER observation_history_supersession",
        "revision key": "UNIQUE (tenant_id, source_id, source_record_id, attribute, revision)",
        "tenant-qualified supersedes": "FOREIGN KEY (tenant_id, supersedes_history_id) REFERENCES user_data.observation_history (tenant_id, history_id)",
        "tenant-qualified envelope": "FOREIGN KEY (envelope_id, tenant_id) REFERENCES user_data.raw_envelopes (envelope_id, tenant_id)",
        "stable order key": "ORDER BY h.observed_at ASC NULLS LAST, h.ingested_at, h.source_id, h.source_record_id, h.attribute, h.revision",
        "as-of function": "CREATE FUNCTION user_data.observation_history_as_of",
        "forced RLS": "ALTER TABLE user_data.observation_history FORCE ROW LEVEL SECURITY",
        "finite observed_at": "observed_at IS NULL OR isfinite(observed_at)",
        "finite ingested_at": "CHECK (isfinite(ingested_at))",
    }
    for name, text in required.items():
        if text not in fwd:
            problems.append(f"history_records.sql lacks the {name}")
    if re.search(r"^\s*observed_at\s+timestamptz\s+(NOT NULL|NULL\s+DEFAULT|DEFAULT)", fwd, re.M):
        problems.append("observed_at must stay nullable without a default (never invented)")
    if re.search(r"GRANT\s+[^;]*\b(UPDATE|DELETE|ALL)\b", fwd):
        problems.append("no UPDATE, DELETE or ALL grants on history")
    for text in ("DROP TABLE IF EXISTS user_data.observation_history;", "DROP VIEW IF EXISTS user_data.observation_history_ordered;",
                 "DROP FUNCTION IF EXISTS user_data.observation_history_as_of(", "DROP FUNCTION IF EXISTS user_data.check_history_supersession();"):
        if text not in rollback_sql:
            problems.append(f"rollback lacks {text}")
    if "DROP FUNCTION IF EXISTS user_data.reject_history_rewrite" in rollback_sql:
        problems.append("rollback must not drop the #1015 function reject_history_rewrite")
    if timeline.get("synthetic") is not True:
        problems.append("fixture is not labelled synthetic")
    labels = {e["label"] for e in timeline["events"]}
    exp = timeline["expected"]
    for name, rows in [("history_order", exp["history_order"]), ("current_order", exp["current_order"])] + \
                      [(f"as_of {q['known_at']}/{q['valid_at']}", q["rows"]) for q in exp["as_of"]]:
        if not set(rows) <= labels:
            problems.append(f"{name} names unknown events")
    for order in timeline["insertion_orders"].values():
        if sorted(order) != sorted(labels):
            problems.append("an insertion order does not contain every event exactly once")
        for e in timeline["events"]:
            if e["supersedes"] and order.index(e["supersedes"]) > order.index(e["label"]):
                problems.append(f"insertion order puts {e['label']} before the row it supersedes")
    if exp["history_order"] != expected_order_from_key(timeline):
        problems.append(f"expected history order {exp['history_order']} differs from the order key {expected_order_from_key(timeline)}")
    superseded = {e["supersedes"] for e in timeline["events"] if e["supersedes"]}
    if exp["current_order"] != [label for label in exp["history_order"] if label not in superseded]:
        problems.append("expected current order is not the history order without superseded rows")
    for case in timeline["negative_cases"]:
        if not re.fullmatch(r"[0-9A-Z]{5}", str(case.get("expect", {}).get("sqlstate", ""))):
            problems.append(f"{case['name']}: expect needs a SQLSTATE")
    return problems


# ---------------------------------------------------------------------------
# Live
# ---------------------------------------------------------------------------
def seed_sql(t):
    return "\n".join([
        f"INSERT INTO user_data.tenants (tenant_id) VALUES ('{t['tenant_a']}'), ('{t['tenant_b']}');",
        f"INSERT INTO user_data.devices (device_id, tenant_id) VALUES ('{t['device']}', '{t['tenant_a']}'), "
        f"('{t['device_other']}', '{t['tenant_a']}'), ('{t['device_b']}', '{t['tenant_b']}');",
    ])


def row_sql(t, row, label):
    tenant = t[row.get("tenant", "tenant_a")]
    device = t[row.get("device", "device")] if row.get("device") else t["device"]
    source = t["sources"][row["source"]]
    observed, ingested = ts(row["observed_at"]), ts(row["ingested_at"])
    envelope_label = row.get("envelope", label)
    value = "null" if row["value"] is None else json.dumps(row["value"])
    supersedes = history_id(row["supersedes"]) if row.get("supersedes") else None
    parts = []
    if "envelope" not in row:  # this row brings its own envelope
        parts.append(
            "INSERT INTO user_data.raw_envelopes (envelope_id, tenant_id, device_id, source_id, source_record_id, observed_at, "
            "ingested_at, collector_version, schema_version, raw_value, payload_sha256) VALUES ("
            f"'{md5_uuid('env-' + label)}', '{tenant}', '{device}', '{source}', {_lit(row.get('envelope_record', row['record'] + ';rev=' + str(row['revision'])))}, "
            f"{_lit(observed if observed not in (None, 'infinity') else ingested)}, {_lit(ingested)}, 'fixture-1', '1.0.0', "
            f"jsonb_build_object('logical_cpus', '{value}'::jsonb), md5('{label}a') || md5('{label}b'));")
    parts.append(
        "INSERT INTO user_data.observation_history VALUES ("
        f"'{tenant}', '{history_id(label)}', '{device}', '{t['attribute']}', '{source}', {_lit(row['record'])}, "
        f"{row['revision']}, {_lit(supersedes)}, '{md5_uuid('env-' + envelope_label)}', {_lit(observed)}, {_lit(ingested)}, "
        f"'{value}', 'fixture-1', '1.0.0');")
    return "\n".join(parts)


def load_sql(t, order):
    events = {e["label"]: e for e in t["events"]}
    return "\n".join(row_sql(t, events[label], label) for label in order)


def readout_sql(t):
    tenant, device = t["tenant_a"], t["device"]
    where = f"tenant_id = '{tenant}' AND device_id = '{device}'"
    lines = [
        f"SELECT 'history|' || string_agg(history_id::text, ',' ORDER BY position) FROM user_data.observation_history_ordered WHERE {where};",
        f"SELECT 'current|' || string_agg(history_id::text, ',' ORDER BY position) FROM user_data.observation_history_ordered WHERE {where} AND is_current;",
    ]
    for i, q in enumerate(t["expected"]["as_of"]):
        lines.append(f"SELECT 'as_of{i}|' || coalesce(string_agg(history_id::text, ',' ORDER BY ordinality), '') "
                     f"FROM user_data.observation_history_as_of('{tenant}', '{device}', '{ts(q['valid_at'])}', "
                     f"'{ts(q['known_at'])}') WITH ORDINALITY;")
    p = t["expected"]["superseded_provenance"]
    lines.append(f"SELECT 'provenance|' || value::text || ',' || to_char(ingested_at AT TIME ZONE 'UTC', 'HH24:MI') || ',' "
                 f"|| revision || ',' || envelope_id FROM user_data.observation_history WHERE history_id = '{history_id(p['label'])}';")
    return "\n".join(lines)


def tie_rows(t):
    """The tie block: (label, source, record), alternating sources."""
    block = t["tie_block"]
    return [(f"tie{i:02d}", ("boinc", "fah")[i % 2], f"tie-{i:02d}") for i in range(block["count"])]


def tie_load_sql(t):
    block = t["tie_block"]
    rows = []
    for label, source, record in reversed(tie_rows(t)):  # reverse insertion order on purpose
        rows.append(row_sql(t, {"source": source, "record": record, "revision": 1, "supersedes": None, "value": 1,
                                "observed_at": block["observed_at"], "ingested_at": block["ingested_at"],
                                "device": "device_other"}, label))
    return "\n".join(rows)


def tie_expected(t):
    return [label for label, source, record in sorted(tie_rows(t), key=lambda r: (t["sources"][r[1]], r[2]))]


def tie_readout_sql(t):
    return (f"SELECT 'ties|' || string_agg(history_id::text, ',' ORDER BY position) FROM user_data.observation_history_ordered "
            f"WHERE tenant_id = '{t['tenant_a']}' AND device_id = '{t['device_other']}';")


def labels_of(csv, t):
    by_id = {history_id(e["label"]): e["label"] for e in t["events"]}
    by_id.update({history_id(label): label for label, _, _ in tie_rows(t)})
    return [by_id[x] for x in csv.split(",") if x]


NO_INDEX_SCANS = "SET LOCAL enable_indexscan = off;\nSET LOCAL enable_bitmapscan = off;\nSET LOCAL enable_indexonlyscan = off;"


def run_order(db, t, order):
    """Read out twice: with the default plan, and with index scans disabled, so
    the order cannot come from an index or from physical row order."""
    readouts = []
    for settings in ("", NO_INDEX_SCANS):
        out = db.run("BEGIN;\n" + load_sql(t, order) + "\n" + tie_load_sql(t) + "\n" + settings + "\n"
                     + readout_sql(t) + "\n" + tie_readout_sql(t) + "\nROLLBACK;")
        result = dict(line.split("|", 1) for line in out.splitlines() if "|" in line)
        readouts.append({
            "history": labels_of(result["history"], t),
            "current": labels_of(result["current"], t),
            "as_of": [labels_of(result[f"as_of{i}"], t) for i in range(len(t["expected"]["as_of"]))],
            "provenance": result["provenance"].split(","),
            "ties": labels_of(result["ties"], t),
        })
    default, sequential = readouts
    if default != sequential:
        raise AssertionError(f"insertion order {order}: the plan changed the result: {default} != {sequential}")
    return default


def run_negative(db, t, case):
    script = "BEGIN;\n" + load_sql(t, t["insertion_orders"]["arrival"]) + "\n"
    script += case["sql"] if "sql" in case else row_sql(t, case["row"], "neg-" + case["name"])
    script += "\nROLLBACK;"
    expect = case["expect"]
    try:
        db.run(script)
    except base.SqlError as error:
        message = str(error)
        if f"{expect['sqlstate']}:" not in message:
            return f"expected SQLSTATE {expect['sqlstate']}, got: {message.splitlines()[0]}"
        if "constraint" in expect and f'"{expect["constraint"]}"' not in message:
            return f"expected constraint {expect['constraint']}, got: {message.splitlines()[0]}"
        if "message" in expect and expect["message"] not in message:
            return f"expected message {expect['message']!r}, got: {message.splitlines()[0]}"
        return None
    return f"expected SQLSTATE {expect['sqlstate']}, but it succeeded"


def run_live(admin, log=print):
    if int(admin.run("SHOW server_version_num;")) < 160000:
        raise AssertionError("PostgreSQL 16 or later required")
    t = load()
    scratch = "uad_hist_" + secrets.token_hex(4)
    admin.run(f'CREATE DATABASE "{scratch}";')
    db = admin.on(scratch)
    exists = "SELECT count(*) FROM pg_tables WHERE schemaname = 'user_data' AND tablename = 'observation_history';"
    try:
        for path in STACK:
            db.run(path.read_text(), single_transaction=True)
        db.run(FORWARD.read_text(), single_transaction=True)
        db.run(ROLLBACK.read_text(), single_transaction=True)
        assert db.run(exists) == "0"
        db.run(FORWARD.read_text(), single_transaction=True)
        assert db.run(exists) == "1"
        log("PASS stack on main (#1014, #1015, #1016, #1017, #1019) + history: apply, rollback, reapply")
        fk = db.run("SELECT count(*) FROM public.uad_inv_foreign_key_violations();")
        bounds = db.run("SELECT count(*) FROM pg_trigger WHERE tgname = 'observation_history_ingested_at_bounds';")
        assert (fk, bounds) == ("0", "1"), (fk, bounds)
        log("PASS #1019 compliance: no foreign key violation; ingested_at bounds trigger attached")
        db.run(seed_sql(t), single_transaction=True)

        exp = t["expected"]
        results = {}
        for name, order in t["insertion_orders"].items():
            got = run_order(db, t, order)
            results[name] = got
            problems = []
            if got["history"] != exp["history_order"]:
                problems.append(f"history {got['history']} != {exp['history_order']}")
            if got["current"] != exp["current_order"]:
                problems.append(f"current {got['current']} != {exp['current_order']}")
            for q, rows in zip(exp["as_of"], got["as_of"]):
                if rows != q["rows"]:
                    problems.append(f"as_of known {q['known_at']} valid {q['valid_at']}: {rows} != {q['rows']}")
            if got["ties"] != tie_expected(t):
                problems.append(f"tie block order {got['ties']} != {tie_expected(t)}")
            p = exp["superseded_provenance"]
            if got["provenance"][:3] != [p["value"], p["ingested_at"], str(p["revision"])] or \
               got["provenance"][3] != md5_uuid("env-" + p["label"]):
                problems.append(f"superseded provenance changed: {got['provenance']}")
            assert not problems, f"insertion order {name}:\n" + "\n".join(problems)
            log(f"PASS insertion order {name}: history, current timeline, {len(exp['as_of'])} as-of queries, provenance, "
                f"{t['tie_block']['count']}-row tie block (default plan and index scans off)")
        assert results["arrival"] == results["shuffled"], "the two insertion orders gave different results"
        log("PASS both insertion orders give identical ordered results")

        rls = db.run("BEGIN;\n" + load_sql(t, t["insertion_orders"]["arrival"]) + "\nSET LOCAL ROLE uad_tenant_reader;\n"
                     f"SELECT set_config('uad.tenant_id', '{t['tenant_a']}', true) \\g /dev/null\n"
                     "SELECT count(*) FROM user_data.observation_history_ordered;\n"
                     f"SELECT set_config('uad.tenant_id', '{t['tenant_b']}', true) \\g /dev/null\n"
                     "SELECT count(*) FROM user_data.observation_history_ordered;\nROLLBACK;")
        assert rls.split()[-2:] == [str(len(t["events"])), "0"], rls
        log(f"PASS RLS: tenant A reads its {len(t['events'])} history rows through the view; tenant B reads none")

        failures = []
        for case in t["negative_cases"]:
            problem = run_negative(db, t, case)
            failures += [f"{case['name']}: {problem}"] if problem else []
            log(f"{'FAIL' if problem else 'PASS'} negative {case['name']}")
        assert not failures, "negative cases failed:\n" + "\n".join(failures)
        return results
    finally:
        try:
            db.run(ROLLBACK.read_text(), single_transaction=True)
        finally:
            admin.run(f'DROP DATABASE IF EXISTS "{scratch}";')
            admin.run("DO $$ DECLARE r text; BEGIN FOR r IN SELECT rolname FROM pg_roles WHERE rolname LIKE 'uad\\_%' "
                      "LOOP EXECUTE format('DROP ROLE %I', r); END LOOP; END $$;")
            log(f"cleanup: dropped {scratch} and the uad_* roles")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check-sql-only", action="store_true", help="static checks only; no server")
    args = parser.parse_args(argv)
    problems = check_static(FORWARD.read_text(), ROLLBACK.read_text(), load())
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
