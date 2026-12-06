#!/usr/bin/env python3
"""Verify read-path plans for representative high-cardinality queries (UAD-E14-WP10-T01).

Static checks: every index in query_plans.sql serves a query of queries.json,
the rollback restores the replaced #1020 index, the fixture is synthetic, and
every query has a total keyset order.

Live mode (UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN, superuser, disposable
server), in a scratch database:
  1. apply the stack on main (#1014, #1015, #1016, #1017, #1019, #1021 and the
     #1020 indexes), load the deterministic seed, VACUUM ANALYZE
  2. BEFORE: run every query as uad_tenant_reader with uad.tenant_id set, record
     EXPLAIN (ANALYZE, BUFFERS) and the median latency, check page 1 and page 2
     against a superuser reference and walk every keyset page
  3. apply query_plans.sql, VACUUM ANALYZE, and run the same checks AFTER
  4. assert: AFTER plans use the expected index with no Seq Scan, no sort of
     more rows than one page, and at most max_shared_blocks_per_page; every page is the
     same before and after; the RLS predicate is in every user_data plan; the
     other tenant gets no rows; the #1020 device_installations shape still uses
     an index; the rollback restores the #1020 index
Reuses the psql runner of database/architecture/storage/verify_storage.py.
Standard library only (Python 3.12+).
"""
import argparse
import importlib.util
import json
from pathlib import Path
import re
import secrets
import statistics
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
FORWARD = HERE / "query_plans.sql"
ROLLBACK = HERE / "query_plans_rollback.sql"
FIXTURES = ROOT / "tests/fixtures/uad/e14/query/plans"
QUERIES = FIXTURES / "queries.json"
SEED = FIXTURES / "seed.sql"
STACK = (ROOT / "database/architecture/storage/storage.sql",
         ROOT / "database/user_data/tables/user_data_tables.sql",
         ROOT / "database/hardware_catalog/tables/hardware_catalog_tables.sql",
         ROOT / "database/software_catalog/tables/software_catalog_tables.sql",
         ROOT / "database/constraints/invariants/invariants.sql",
         ROOT / "database/history/records/history_records.sql",
         ROOT / "database/indexing/access/indexes.sql")
SCHEMA_OF = {"observation_history": "user_data", "software_installations": "user_data", "identifiers": "hardware_catalog"}
SESSION = "SET max_parallel_workers_per_gather = 0;\nSET jit = off;\n"

_spec = importlib.util.spec_from_file_location("verify_storage_base", ROOT / "database/architecture/storage/verify_storage.py")
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)


def load(path=QUERIES):
    return json.loads(Path(path).read_text())


def check_static(forward_sql, rollback_sql, fixture):
    problems = []
    created = re.findall(r"^CREATE INDEX (\w+)", re.sub(r"--[^\n]*", "", forward_sql), re.M)
    served = {q["index_after"] for q in fixture["queries"]}
    for name in created:
        if name not in served:
            problems.append(f"index {name} serves no query in queries.json")
    for q in fixture["queries"]:
        if q["change"].startswith(("new", "replaces")) and q["index_after"] not in created:
            problems.append(f"{q['name']}: index {q['index_after']} is not created")
        if q["id"] not in q["order"] and q["id"] not in q["select"]:
            problems.append(f"{q['name']}: the id column must be selected")
        if q["order"][-1] != q["id"] and q["name"] != "authorized_timeline":
            problems.append(f"{q['name']}: the order key must end with the unique id column")
        if [c.split()[0] for c in q.get("order_sql", "").split(", ")] != q["order"]:
            problems.append(f"{q['name']}: order_sql must list the order columns in order")
        if "OFFSET" in json.dumps(q).upper():
            problems.append(f"{q['name']}: keyset pagination only, no OFFSET")
    if "DROP INDEX user_data.software_installations_tenant_device_observed_idx" not in forward_sql:
        problems.append("query_plans.sql must replace the #1020 installations index, not add a second one")
    if "CREATE INDEX IF NOT EXISTS software_installations_tenant_device_observed_idx" not in rollback_sql:
        problems.append("rollback must restore the #1020 index")
    if "INCLUDE" in forward_sql and "(tenant_id, device_id, attribute, observed_at, ingested_at, source_id, source_record_id, revision);" not in rollback_sql:
        problems.append("rollback must restore the #1021 index definition")
    if re.search(r"ROW LEVEL SECURITY|POLICY|GRANT|REVOKE", re.sub(r"--[^\n]*", "", forward_sql), re.I):
        problems.append("query_plans.sql must not touch RLS, policies or grants")
    if fixture.get("synthetic") is not True:
        problems.append("fixture is not labelled synthetic")
    return problems


# ---------------------------------------------------------------------------
# Live
# ---------------------------------------------------------------------------
def page_sql(q, cursor=None):
    where = q["where"]
    if cursor is not None:
        op = ">" if q["direction"] == "asc" else "<"
        where += f" AND ({', '.join(q['order'])}) {op} ({', '.join(_lit(v) for v in cursor)})"
    return (f"SELECT {', '.join(q['order'])}, {q['id']} AS row_id FROM {SCHEMA_OF[q['table']]}.{q['table']} "
            f"WHERE {where} ORDER BY {q['order_sql']} LIMIT {q['page_size']}")


def _lit(value):
    return "'" + value.replace("'", "''") + "'"


def as_reader(tenant_expr, sql):
    return (f"BEGIN;\n{SESSION}SET LOCAL ROLE uad_tenant_reader;\n"
            f"SELECT set_config('uad.tenant_id', ({tenant_expr})::text, true) \\g /dev/null\n{sql};\nROLLBACK;")


def rows(db, tenant_expr, sql):
    out = db.run(as_reader(tenant_expr, f"SELECT row_to_json(x)::text FROM ({sql}) x"))
    return [json.loads(line) for line in out.splitlines() if line.startswith("{")]


def cursor_of(q, row):
    return [str(row[c]) for c in q["order"]]


def reference_ids(db, q):
    out = db.run(f"SELECT {q['id']} FROM {SCHEMA_OF[q['table']]}.{q['table']} WHERE {q['where']} ORDER BY {q['order_sql']};")
    return out.split()


def walk(db, tenant, q, limit=500):
    ids, cursor = [], None
    for _ in range(limit):
        page = rows(db, tenant, page_sql(q, cursor))
        if not page:
            return ids
        ids += [str(r["row_id"]) for r in page]
        cursor = cursor_of(q, page[-1])
    raise AssertionError(f"{q['name']}: more than {limit} pages")


def _walk_nodes(node):
    yield node
    for child in node.get("Plans", []):
        yield from _walk_nodes(child)


def explain(db, tenant, q, runs):
    plans = []
    for _ in range(runs):
        out = db.run(as_reader(tenant, f"EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) {page_sql(q)}"))
        plans.append(json.loads(out[out.index("["):]))
    top = plans[-1][0]
    nodes = list(_walk_nodes(top["Plan"]))
    return {
        "nodes": sorted({n["Node Type"] for n in nodes}),
        "indexes": sorted({n["Index Name"] for n in nodes if "Index Name" in n}),
        "shared_blocks": top["Plan"].get("Shared Hit Blocks", 0) + top["Plan"].get("Shared Read Blocks", 0),
        # rows fed INTO each sort (its children's output), not the rows it returns
        "sorted_rows": max([sum(c.get("Actual Rows", 0) for c in n.get("Plans", [])) for n in nodes
                            if "Sort" in n["Node Type"]] + [0]),
        "rls_in_plan": "current_setting" in json.dumps(top),
        "median_ms": round(statistics.median(p[0]["Execution Time"] for p in plans), 3),
    }


def measure(db, fixture):
    tenant, result = fixture["tenant"], {}
    for q in fixture["queries"]:
        page1 = rows(db, tenant, page_sql(q))
        page2 = rows(db, tenant, page_sql(q, cursor_of(q, page1[-1]))) if page1 else []
        result[q["name"]] = {"plan": explain(db, tenant, q, fixture["budgets"]["latency_runs"]),
                             "page1": [str(r["row_id"]) for r in page1], "page2": [str(r["row_id"]) for r in page2],
                             "walk": walk(db, tenant, q), "reference": reference_ids(db, q),
                             "other_tenant_rows": len(rows(db, fixture["other_tenant"], page_sql(q)))}
    return result


def check_semantics(q, m):
    problems = []
    n = q["page_size"]
    if m["page1"] != m["reference"][:n] or m["page2"] != m["reference"][n:2 * n]:
        problems.append(f"{q['name']}: pages differ from the reference order")
    if m["walk"] != m["reference"] or len(set(m["walk"])) != len(m["walk"]):
        problems.append(f"{q['name']}: keyset walk has gaps or duplicates ({len(m['walk'])} vs {len(m['reference'])})")
    user_data = SCHEMA_OF[q["table"]] == "user_data"
    if user_data and m["other_tenant_rows"] != 0:
        problems.append(f"{q['name']}: the other tenant sees {m['other_tenant_rows']} rows")
    if user_data and not m["plan"]["rls_in_plan"]:
        problems.append(f"{q['name']}: the RLS predicate is missing from the plan")
    return problems


def run_live(admin, log=print):
    if int(admin.run("SHOW server_version_num;")) < 160000:
        raise AssertionError("PostgreSQL 16 or later required")
    fixture = load()
    budgets = fixture["budgets"]
    scratch = "uad_qp_" + secrets.token_hex(4)
    admin.run(f'CREATE DATABASE "{scratch}";')
    db = admin.on(scratch)
    report = {}
    try:
        for path in STACK:
            db.run(path.read_text(), single_transaction=True)
        db.run(SEED.read_text(), single_transaction=True)
        db.run("VACUUM ANALYZE;")  # steady state: statistics and visibility map, as autovacuum keeps them
        report["rows"] = db.run("SELECT (SELECT count(*) FROM user_data.observation_history) || ' history, ' || "
                                "(SELECT count(*) FROM user_data.software_installations) || ' installations';")
        report["before"] = measure(db, fixture)
        db.run(FORWARD.read_text(), single_transaction=True)
        db.run("VACUUM ANALYZE;")
        report["after"] = measure(db, fixture)

        problems = []
        for q in fixture["queries"]:
            b, a = report["before"][q["name"]], report["after"][q["name"]]
            problems += check_semantics(q, b) + check_semantics(q, a)
            if (a["page1"], a["page2"], a["walk"]) != (b["page1"], b["page2"], b["walk"]):
                problems.append(f"{q['name']}: results changed between before and after")
            forbidden = sorted(set(a["plan"]["nodes"]) & set(budgets["forbidden_nodes"]))
            if forbidden:
                problems.append(f"{q['name']}: AFTER plan has {forbidden}")
            if a["plan"]["sorted_rows"] > q["page_size"]:
                problems.append(f"{q['name']}: AFTER plan sorts {a['plan']['sorted_rows']} rows, more than one page")
            if q["index_after"] not in a["plan"]["indexes"]:
                problems.append(f"{q['name']}: AFTER plan uses {a['plan']['indexes']}, not {q['index_after']}")
            if a["plan"]["shared_blocks"] > budgets["max_shared_blocks_per_page"]:
                problems.append(f"{q['name']}: AFTER page reads {a['plan']['shared_blocks']} blocks")
        legacy = db.run(as_reader(fixture["tenant"], "EXPLAIN (FORMAT JSON) SELECT installation_id, observed_at FROM "
                                  "user_data.software_installations WHERE tenant_id = md5('t3')::uuid AND device_id = "
                                  "md5('d3-17')::uuid ORDER BY observed_at DESC NULLS LAST LIMIT 50"))
        legacy_plan = list(_walk_nodes(json.loads(legacy[legacy.index("["):])[0]["Plan"]))
        if any(n["Node Type"] == "Seq Scan" for n in legacy_plan) or not any("Index" in n["Node Type"] for n in legacy_plan):
            problems.append(f"#1020 device_installations shape regressed: {sorted({n['Node Type'] for n in legacy_plan})}")
        assert not problems, "query plan checks failed:\n" + "\n".join(problems)
        log(f"PASS {len(fixture['queries'])} queries: AFTER plans use their index, no Seq Scan, no sort beyond one page, within "
            f"{budgets['max_shared_blocks_per_page']} blocks; pages identical before/after; keyset walks complete; RLS kept")

        db.run(ROLLBACK.read_text(), single_transaction=True)
        names = set(db.run("SELECT indexname FROM pg_indexes WHERE tablename = 'software_installations';").split())
        timeline_def = db.run("SELECT indexdef FROM pg_indexes WHERE indexname = 'observation_history_device_order_idx';")
        assert "INCLUDE" not in timeline_def, timeline_def
        assert "software_installations_tenant_device_observed_idx" in names and \
               not names & {"software_installations_tenant_device_observed_id_idx", "software_installations_tenant_catalog_idx"}, names
        log("PASS rollback restores the #1020 and #1021 indexes and drops the new ones")
    finally:
        admin.run(f'DROP DATABASE IF EXISTS "{scratch}";')
        admin.run("DO $$ DECLARE r text; BEGIN FOR r IN SELECT rolname FROM pg_roles WHERE rolname LIKE 'uad\\_%' "
                  "LOOP EXECUTE format('DROP ROLE %I', r); END LOOP; END $$;")
    return report


def print_report(report, fixture):
    print(f"rows: {report['rows']}")
    print(f"{'query':26} {'before: nodes / blocks / sorted / ms':60} {'after: nodes / blocks / sorted / ms':60}")
    for q in fixture["queries"]:
        b, a = report["before"][q["name"]]["plan"], report["after"][q["name"]]["plan"]
        fmt = lambda p: f"{'+'.join(n for n in p['nodes'] if n != 'Limit')[:34]:34} {p['shared_blocks']:>5} {p['sorted_rows']:>5} {p['median_ms']:>8}"
        print(f"{q['name']:26} {fmt(b):60} {fmt(a):60}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check-sql-only", action="store_true", help="static checks only; no server")
    parser.add_argument("--report", type=Path, help="write the live measurements as JSON")
    args = parser.parse_args(argv)
    fixture = load()
    problems = check_static(FORWARD.read_text(), ROLLBACK.read_text(), fixture)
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
        report = run_live(admin)
    except (AssertionError, base.SqlError) as error:
        print(f"FAIL live: {error}")
        return 1
    print_report(report, fixture)
    if args.report:
        args.report.write_text(json.dumps(report, indent=2, sort_keys=True))
    print("PASS live checks")
    return 0


if __name__ == "__main__":
    sys.exit(main())
