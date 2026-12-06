#!/usr/bin/env python3
"""Verify the bounded monthly partition plan (UAD-E14-WP09-T01) statically, or live on PostgreSQL 16+.

Static checks: RANGE (ingested_at) without a DEFAULT partition; the late flag
and both window branches; RLS enabled, forced and policed on the parent and in
the partition function; no grants on partitions; the revision trigger replaces
the global key; the rollback drops partitions, detached ones included.

Live mode (UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN, superuser, disposable
server), in a scratch database:
  1. apply the stack on main (#1014, #1015, #1016, #1017, #1019, #1021) and the
     partition DDL; roll back and reapply
  2. rollover: create 2026-01 .. 2026-04; every partition has RLS enabled and
     forced and the same tenant policy as the parent (policy parity)
  3. load the synthetic rows: each lands in its expected partition with the
     expected late flag; a row for a month without a partition is refused, and
     accepted after rollover
  4. pruning: EXPLAIN of the ingest-window and observed-window queries scans only
     the expected partitions in the pruned branch; the late branch uses the
     partial late index, never a sequential scan
  5. observed-time windows return every row observed in the window, the late
     event included
  6. tenant access: tenant B sees none of tenant A's rows through the parent;
     a partition cannot be read directly; a partition attached without its own
     RLS would leak (demonstrates that partitions do not inherit RLS)
  7. detach dry run with the #1081 engine (expired, held, retained, open), then
     a real detach of the detachable month: the parent no longer returns it and
     the detached table keeps forced RLS
Reuses the psql runner of database/architecture/storage/verify_storage.py.
Standard library only (Python 3.12+).
"""
import argparse
from datetime import datetime, timedelta, timezone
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
FORWARD = HERE / "partition_observations.sql"
ROLLBACK = HERE / "partition_observations_rollback.sql"
SCENARIO = ROOT / "tests/fixtures/uad/e14/partition/observations/scenario.json"
STACK = (ROOT / "database/architecture/storage/storage.sql",
         ROOT / "database/user_data/tables/user_data_tables.sql",
         ROOT / "database/hardware_catalog/tables/hardware_catalog_tables.sql",
         ROOT / "database/software_catalog/tables/software_catalog_tables.sql",
         ROOT / "database/constraints/invariants/invariants.sql",
         ROOT / "database/history/records/history_records.sql")
PARENT = "user_data.observation_history_monthly"


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


base = _load("verify_storage_base", ROOT / "database/architecture/storage/verify_storage.py")
retention = _load("retention_policy", ROOT / "database/retention/retention_policy.py")


def load(path=SCENARIO):
    return json.loads(Path(path).read_text())


def md5_uuid(text):
    return str(uuid.UUID(hashlib.md5(text.encode()).hexdigest()))


# ---------------------------------------------------------------------------
# Static
# ---------------------------------------------------------------------------
def check_static(forward_sql, rollback_sql, scenario):
    problems = []
    fwd = re.sub(r"--[^\n]*", "", forward_sql)
    required = {
        "range partitioning on ingested_at": ") PARTITION BY RANGE (ingested_at);",
        "late flag": "late boolean GENERATED ALWAYS AS (",
        "late partial index": "WHERE late;",
        "pruned branch bound": "ingested_at >= p_from - interval '1 day' AND ingested_at < p_to + interval '7 days'",
        "late branch": "AND late\n       AND observed_at >= p_from AND observed_at < p_to",
        "parent forced RLS": f"ALTER TABLE {PARENT} FORCE ROW LEVEL SECURITY;",
        "partition forced RLS": "ALTER TABLE user_data.%I FORCE ROW LEVEL SECURITY",
        "partition policy": "CREATE POLICY tenant_isolation ON user_data.%I",
        "partition grants revoked": "REVOKE ALL ON user_data.%I FROM PUBLIC",
        "partition truncate guard": "BEFORE TRUNCATE ON user_data.%I",
        "revision trigger": "CREATE TRIGGER observation_history_monthly_revision",
        "advisory lock": "pg_advisory_xact_lock",
        "bounded rollover": "outside 2020-01 .. now + 2 months",
    }
    for name, text in required.items():
        if text not in fwd:
            problems.append(f"partition_observations.sql lacks the {name}")
    if re.search(r"\bDEFAULT\s+PARTITION|PARTITION OF [^;]*\bDEFAULT\b", fwd, re.I):
        problems.append("no DEFAULT partition: a missing month must fail closed")
    if re.search(r"GRANT\s+[^;]*\b(UPDATE|DELETE|ALL)\b", fwd):
        problems.append("no UPDATE, DELETE or ALL grants on history")
    if re.search(r"GRANT\s+[^;]*observation_history_m\d", fwd):
        problems.append("partitions must not get grants")
    for text in (f"DROP TABLE IF EXISTS {PARENT};", "observation_history_m[0-9]{4}_[0-9]{2}$",
                 "DROP FUNCTION IF EXISTS user_data.ensure_observation_history_partitions",
                 "DROP FUNCTION IF EXISTS user_data.check_monthly_history_revision"):
        if text not in rollback_sql:
            problems.append(f"rollback lacks {text}")
    if scenario.get("synthetic") is not True:
        problems.append("fixture is not labelled synthetic")
    for row in scenario["rows"]:
        expected_late = row["observed_at"] is None or _late(row["observed_at"], row["ingested_at"])
        if row["late"] != expected_late:
            problems.append(f"{row['label']}: late flag in the fixture disagrees with the rule")
        month = row["ingested_at"][:7].replace("-", "_")
        if row["partition"] != f"observation_history_m{month}":
            problems.append(f"{row['label']}: expected partition disagrees with its ingest month")
    return problems


def _late(observed, ingested):
    o, i = datetime.fromisoformat(observed), datetime.fromisoformat(ingested)
    return i - o > timedelta(days=7) or o - i > timedelta(days=1)


# ---------------------------------------------------------------------------
# Live
# ---------------------------------------------------------------------------
def _lit(value):
    return "NULL" if value is None else "'" + str(value) + "'"


def setup_sql(s):
    lines = [f"INSERT INTO user_data.tenants (tenant_id) VALUES ('{s['tenant_a']}'), ('{s['tenant_b']}');",
             f"INSERT INTO user_data.devices (device_id, tenant_id) VALUES ('{s['device_a']}', '{s['tenant_a']}'), "
             f"('{s['device_b']}', '{s['tenant_b']}');"]
    for row in s["rows"] + [s["missing_partition_row"]]:
        tenant, device = s[row.get("tenant", "tenant_a")], s[row.get("device", "device_a")]
        lines.append("INSERT INTO user_data.raw_envelopes (envelope_id, tenant_id, device_id, source_id, source_record_id, "
                     "observed_at, ingested_at, collector_version, schema_version, raw_value, payload_sha256) VALUES ("
                     f"'{md5_uuid('env-' + row['label'])}', '{tenant}', '{device}', '{s['source']}', 'part-{row['label']}', "
                     f"{_lit(row['observed_at'] or row['ingested_at'])}, '{row['ingested_at']}', 'fixture-1', '1.0.0', '{{}}', "
                     f"md5('{row['label']}a') || md5('{row['label']}b'));")
    return "\n".join(lines)


def row_sql(s, row):
    tenant, device = s[row.get("tenant", "tenant_a")], s[row.get("device", "device_a")]
    return (f"INSERT INTO {PARENT} (tenant_id, history_id, device_id, attribute, source_id, source_record_id, revision, "
            "supersedes_history_id, envelope_id, observed_at, ingested_at, value, collector_version, schema_version) VALUES ("
            f"'{tenant}', '{md5_uuid('h-' + row['label'])}', '{device}', 'cpu.logical_processors', '{s['source']}', "
            f"'part-{row['label']}', 1, NULL, '{md5_uuid('env-' + row['label'])}', {_lit(row['observed_at'])}, "
            f"'{row['ingested_at']}', '8', 'fixture-1', '1.0.0');")


def labels(s, ids):
    by_id = {md5_uuid("h-" + r["label"]): r["label"] for r in s["rows"] + [s["missing_partition_row"]]}
    return [by_id[i] for i in ids if i]


def _walk(node):
    yield node
    for child in node.get("Plans", []):
        yield from _walk(child)


def _walk_all(nodes):
    for node in nodes:
        yield from _walk(node)


def explain(db, sql):
    plan = json.loads(db.run(f"SET enable_partitionwise_aggregate = off;\nEXPLAIN (FORMAT JSON) {sql};"))[0]["Plan"]
    return list(_walk(plan))


def window_sql(s, q):
    t, d = s["tenant_a"], s["device_a"]
    if q["query"] == "ingested":
        return f"SELECT history_id FROM {PARENT} WHERE tenant_id = '{t}' AND ingested_at >= '{q['from']}' AND ingested_at < '{q['to']}'"
    return (f"SELECT history_id FROM {PARENT} WHERE tenant_id = '{t}' AND device_id = '{d}' AND NOT late "
            f"AND ingested_at >= timestamptz '{q['from']}' - interval '1 day' AND ingested_at < timestamptz '{q['to']}' + interval '7 days' "
            f"AND observed_at >= '{q['from']}' AND observed_at < '{q['to']}' "
            f"UNION ALL SELECT history_id FROM {PARENT} WHERE tenant_id = '{t}' AND device_id = '{d}' AND late "
            f"AND observed_at >= '{q['from']}' AND observed_at < '{q['to']}'")


def pruning(db, s, q):
    """Return (partitions scanned by the pruned branch, problems).

    For the observed-window query the plan's top Append has two branches: the
    pruned branch (filters on "NOT late" and an ingested_at range) and the late
    branch, which must use the partial late index and no sequential scan."""
    nodes = explain(db, window_sql(s, q))
    if q["query"] == "ingested":
        return sorted({n["Relation Name"] for n in nodes if "Relation Name" in n}), []
    problems, pruned, late = [], None, None
    for branch in nodes[0]["Plans"]:
        scans = [n for n in _walk(branch) if "Relation Name" in n]
        text = json.dumps(branch)
        if "NOT late" in text:
            pruned = sorted({n["Relation Name"] for n in scans})
        else:
            late = scans
    if late is None or pruned is None:
        return pruned, [f"expected two branches, got {[n['Node Type'] for n in nodes[0].get('Plans', [])]}"]
    if any(n["Node Type"] == "Seq Scan" for n in late):
        problems.append(f"late branch uses sequential scans: {[n['Relation Name'] for n in late if n['Node Type'] == 'Seq Scan']}")
    late_children = set(db.run("SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid "
                               "WHERE i.inhparent = 'user_data.observation_history_monthly_late_idx'::regclass;").split())
    used = {n.get("Index Name") for n in _walk_all(late) if n.get("Index Name")}
    if not used or not used <= late_children:
        problems.append(f"late branch indexes {sorted(used)} are not the partial late index {sorted(late_children)}")
    return pruned, problems


def policy_parity(db):
    rows = db.run("SELECT c.relname || '|' || c.relrowsecurity || '|' || c.relforcerowsecurity || '|' || "
                  "coalesce((SELECT qual || ' ' || with_check FROM pg_policies p WHERE p.schemaname = 'user_data' "
                  "AND p.tablename = c.relname AND p.policyname = 'tenant_isolation'), 'none') FROM pg_class c "
                  "JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'user_data' AND c.relkind IN ('r', 'p') "
                  "AND (c.relname = 'observation_history_monthly' OR c.relname ~ '^observation_history_m[0-9]') ORDER BY 1;")
    table = [line.split("|") for line in rows.splitlines()]
    parent = next(r for r in table if r[0] == "observation_history_monthly")
    problems = [f"{r[0]}: rls={r[1]} force={r[2]} policy differs from parent" for r in table
                if r[1:] != parent[1:]] if parent[1:3] == ["true", "true"] else ["parent lacks forced RLS"]
    return [r[0] for r in table if r[0] != "observation_history_monthly"], problems


def detach_dry_run(db, s):
    """Classify each partition with the #1081 engine. Nothing is detached here."""
    d = s["detach_dry_run"]
    clock = retention.VirtualClock(datetime.fromisoformat(d["clock"]))
    engine = retention.RetentionEngine(clock)
    for tenant in (s["tenant_a"], s["tenant_b"]):
        engine.set_policy(retention.TenantPolicy(tenant, {c: timedelta(days=d["ttl_days"]) for c in retention.RetentionClass}))
    hold_row = next(r for r in s["rows"] if r["label"] == d["hold"])
    engine.place_hold(retention.LegalHold("hold-partition", s["tenant_a"], "record", md5_uuid("h-" + hold_row["label"]),
                                          datetime(2026, 4, 1, tzinfo=timezone.utc)))
    bounds = dict(line.split("|") for line in db.run(
        "SELECT c.relname || '|' || pg_get_expr(c.relpartbound, c.oid) FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid "
        f"WHERE i.inhparent = '{PARENT}'::regclass ORDER BY 1;").splitlines())
    result = {}
    for part, bound in sorted(bounds.items()):
        upper = datetime.fromisoformat(re.search(r"TO \('([^']+)'\)", bound).group(1).replace(" ", "T").replace("+00", "+00:00"))
        rows = db.run(f"SELECT tenant_id || ' ' || history_id || ' ' || to_char(ingested_at AT TIME ZONE 'UTC', "
                      f"'YYYY-MM-DD\"T\"HH24:MI:SS') FROM user_data.{part};").splitlines()
        decisions = [engine.decide(retention.Record(h, t, retention.RetentionClass.PROJECTED_HISTORY,
                                                    datetime.fromisoformat(at).replace(tzinfo=timezone.utc), "0" * 64),
                                   clock.now()).action for t, h, at in (line.split() for line in rows)]
        if upper > clock.now():
            verdict = (False, "partition range not closed")
        elif any(a is retention.Action.HELD for a in decisions):
            verdict = (False, "legal hold")
        elif any(a is retention.Action.RETAINED for a in decisions):
            verdict = (False, "rows within retention")
        else:
            verdict = (True, "all rows expired")
        result[part] = {"detachable": verdict[0], "reason": verdict[1], "rows": len(rows)}
    return result


def run_live(admin, log=print):
    if int(admin.run("SHOW server_version_num;")) < 160000:
        raise AssertionError("PostgreSQL 16 or later required")
    s = load()
    scratch = "uad_part_" + secrets.token_hex(4)
    admin.run(f'CREATE DATABASE "{scratch}";')
    db = admin.on(scratch)
    report = {}
    try:
        for path in STACK:
            db.run(path.read_text(), single_transaction=True)
        db.run(FORWARD.read_text(), single_transaction=True)
        db.run(ROLLBACK.read_text(), single_transaction=True)
        db.run(FORWARD.read_text(), single_transaction=True)
        log("PASS stack on main + partition DDL: apply, rollback, reapply")

        r = s["rollover"]
        created = db.run(f"SELECT user_data.ensure_observation_history_partitions('{r['from']}', '{r['through']}');").split()
        again = db.run(f"SELECT user_data.ensure_observation_history_partitions('{r['from']}', '{r['through']}');").split()
        assert created == r["expect"] and again == [], (created, again)
        try:
            db.run("SELECT user_data.ensure_observation_history_partitions('2019-12-01', '2020-01-01');")
            raise AssertionError("rollover before 2020 was allowed")
        except base.SqlError as error:
            assert "outside 2020-01" in str(error)
        partitions, parity = policy_parity(db)
        assert partitions == r["expect"] and not parity, parity
        log(f"PASS rollover: {len(created)} monthly partitions, idempotent, bounded; RLS enabled, forced and policy-identical on every partition")

        db.run(setup_sql(s), single_transaction=True)
        db.run("\n".join(row_sql(s, row) for row in s["rows"]), single_transaction=True)
        placed = dict(line.split("|", 1) for line in db.run(
            f"SELECT history_id || '|' || tableoid::regclass || ' ' || late FROM {PARENT};").splitlines())
        for row in s["rows"]:
            got = placed[md5_uuid("h-" + row["label"])]
            assert got == f"user_data.{row['partition']} {'true' if row['late'] else 'false'}", (row["label"], got)
        log(f"PASS placement: {len(s['rows'])} rows in their ingest-month partition with the expected late flag "
            "(month boundary, late event, clock ahead, no observed time)")

        m = s["missing_partition_row"]
        try:
            db.run(row_sql(s, m), single_transaction=True)
            raise AssertionError("a row without a partition was accepted")
        except base.SqlError as error:
            assert m["expect_before"]["sqlstate"] + ":" in str(error) and m["expect_before"]["message"] in str(error), str(error)
        db.run(f"SELECT user_data.ensure_observation_history_partitions('{m['ingested_at']}', '{m['ingested_at']}');")
        db.run(row_sql(s, m), single_transaction=True)
        assert db.run(f"SELECT tableoid::regclass FROM {PARENT} WHERE history_id = '{md5_uuid('h-' + m['label'])}';") == \
               f"user_data.{m['after_rollover_partition']}"
        log("PASS missing partition: refused with 'no partition of relation' (23514); accepted after rollover")

        for q in s["pruning"]:
            scanned, problems = pruning(db, s, q)
            assert not problems and scanned == q["expect_partitions"], (q["name"], scanned, problems)
            report[q["name"]] = scanned
        log(f"PASS pruning: {report}; the late branch uses only the partial late index")

        for w in s["windows"]:
            got = db.run(f"SELECT string_agg(history_id::text, ',' ORDER BY observed_at, ingested_at) FROM "
                         f"user_data.observation_history_observed_between('{s['tenant_a']}', '{s['device_a']}', "
                         f"'{w['from']}', '{w['to']}');")
            assert labels(s, got.split(",")) == w["expect"], (w, labels(s, got.split(",")))
        log("PASS observed-time windows include the late event and exclude rows without an observed time")

        reader = ("SET LOCAL ROLE uad_tenant_reader;\nSELECT set_config('uad.tenant_id', '{t}', true) \\g /dev/null\n"
                  "SELECT count(*) FROM {rel};")
        a = db.run(reader.format(t=s["tenant_a"], rel=PARENT), single_transaction=True)
        b = db.run(reader.format(t=s["tenant_b"], rel=PARENT), single_transaction=True)
        expected_a = sum(1 for row in s["rows"] if row.get("tenant", "tenant_a") == "tenant_a") + 1
        assert (a, b) == (str(expected_a), "1"), (a, b)
        try:
            db.run(reader.format(t=s["tenant_a"], rel="user_data.observation_history_m2026_02"), single_transaction=True)
            raise AssertionError("a partition was readable directly")
        except base.SqlError as error:
            assert "permission denied" in str(error)
        leak = db.run(
            "BEGIN;\nCREATE TABLE user_data.observation_history_m2026_05 PARTITION OF user_data.observation_history_monthly "
            "FOR VALUES FROM ('2026-05-01T00:00:00Z') TO ('2026-06-01T00:00:00Z');\n"
            + row_sql(s, dict(s["rows"][-1], label="b-may-probe", ingested_at="2026-05-02T00:00:00+00:00",
                              observed_at="2026-05-02T00:00:00+00:00")).replace(
                f"'{md5_uuid('env-b-may-probe')}'", f"'{md5_uuid('env-b-feb')}'")
            + "\nGRANT SELECT ON user_data.observation_history_m2026_05 TO uad_tenant_reader;\n"
            + "SET LOCAL ROLE uad_tenant_reader;\n"
            + f"SELECT set_config('uad.tenant_id', '{s['tenant_a']}', true) \\g /dev/null\n"
            + "SELECT count(*) FROM user_data.observation_history_m2026_05;\nROLLBACK;")
        assert leak.split()[-1] == "1", leak
        log(f"PASS tenant access: parent shows tenant A {a} rows, tenant B {b}; direct partition read denied; "
            "a partition without its own RLS leaks tenant B's row to tenant A (partitions do not inherit RLS)")

        dry = detach_dry_run(db, s)
        expect = s["detach_dry_run"]["expect"]
        for part, verdict in expect.items():
            assert (dry[part]["detachable"], dry[part]["reason"]) == (verdict["detachable"], verdict["reason"]), (part, dry[part])
        report["detach_dry_run"] = dry
        log("PASS detach dry run: " + ", ".join(f"{p[-7:]} {v['reason']}" for p, v in sorted(dry.items())))

        detachable = [p for p, v in dry.items() if v["detachable"]]
        db.run(f"ALTER TABLE {PARENT} DETACH PARTITION user_data.{detachable[0]};")
        remaining = db.run(f"SELECT count(*) FROM {PARENT} WHERE ingested_at < '2026-02-01';")
        forced = db.run(f"SELECT relrowsecurity::text || relforcerowsecurity::text FROM pg_class WHERE relname = '{detachable[0]}';")
        assert (remaining, forced) == ("0", "truetrue"), (remaining, forced)
        log(f"PASS detach of {detachable[0]}: the parent no longer returns its rows; the detached table keeps forced RLS")
    finally:
        try:
            db.run(ROLLBACK.read_text(), single_transaction=True)
        finally:
            admin.run(f'DROP DATABASE IF EXISTS "{scratch}";')
            admin.run("DO $$ DECLARE r text; BEGIN FOR r IN SELECT rolname FROM pg_roles WHERE rolname LIKE 'uad\\_%' "
                      "LOOP EXECUTE format('DROP ROLE %I', r); END LOOP; END $$;")
    return report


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
