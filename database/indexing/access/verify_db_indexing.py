#!/usr/bin/env python3
"""Verify indexes for measured query shapes (UAD-E14-WP07-T01) statically, or measure them live on PostgreSQL 16+.

Static checks: every index in indexes.sql serves exactly one named shape in
shapes.json (and every new-index shape has its index); the count stays within
the budget; the rollback drops every index; the fixture is labelled synthetic
and pins its scale and budgets.

Live mode (UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN, superuser, disposable
server), in a scratch database:
  1. apply the stack (#1014, #1015, #1016, #1017) and the deterministic seed
     at the pinned scale; ANALYZE (all tables stay under the 30,000-row
     ANALYZE sample, so statistics come from every row)
  2. BEFORE: EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) each shape; ingest a
     pinned batch in a rolled-back transaction, recording WAL bytes and time
  3. apply indexes.sql, ANALYZE, and measure AFTER the same way
  4. assert: new indexes equal the shapes' indexes; every shape's AFTER plan
     uses its index; for new indexes, estimated cost at most
     new_index_cost_ratio_max of BEFORE and shared buffers not higher; every
     new index was scanned; ingest WAL ratio at most ingest_wal_ratio_max
  5. negative control: an unjustified index is flagged, never scanned by any
     shape, and raises ingest WAL; then it is dropped
Parallel query and JIT are off for every measurement. Reuses the psql runner
of database/architecture/storage/verify_storage.py. Standard library only.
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
FORWARD = HERE / "indexes.sql"
ROLLBACK = HERE / "indexes_rollback.sql"
FIXTURE_DIR = ROOT / "tests/fixtures/uad/e14/indexing/access"
SHAPES = FIXTURE_DIR / "shapes.json"
SEED = FIXTURE_DIR / "seed.sql"
STACK = (ROOT / "database/architecture/storage/storage.sql",
         ROOT / "database/user_data/tables/user_data_tables.sql",
         ROOT / "database/hardware_catalog/tables/hardware_catalog_tables.sql",
         ROOT / "database/software_catalog/tables/software_catalog_tables.sql")
SESSION = "SET max_parallel_workers_per_gather = 0;\nSET jit = off;\n"

_spec = importlib.util.spec_from_file_location("verify_storage_base", ROOT / "database/architecture/storage/verify_storage.py")
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)


def load(path=SHAPES):
    return json.loads(Path(path).read_text())


def indexes_in(sql):
    return re.findall(r"^CREATE INDEX (\w+)\s+ON (\w+)\.(\w+)", re.sub(r"--[^\n]*", "", sql), re.M)


def check_static(forward_sql, rollback_sql, fixture):
    problems = []
    created = {name: f"{schema}.{table}" for name, schema, table in indexes_in(forward_sql)}
    justified = {s["index"]: s["name"] for s in fixture["shapes"] if s["new"]}
    if set(created) != set(justified):
        problems.append(f"unjustified indexes {sorted(set(created) - set(justified))}; "
                        f"shapes without their index {sorted(set(justified) - set(created))}")
    if len(created) > fixture["budgets"]["max_new_indexes"]:
        problems.append(f"{len(created)} new indexes exceed the budget {fixture['budgets']['max_new_indexes']}")
    for name, table in created.items():
        if f"DROP INDEX IF EXISTS {table.split('.')[0]}.{name};" not in rollback_sql:
            problems.append(f"rollback does not drop {name}")
    for shape in fixture["shapes"]:
        if shape["new"] and shape["index"] in created and created[shape["index"]] not in shape["sql"]:
            problems.append(f"{shape['name']}: index {shape['index']} is on {created[shape['index']]}, not in the shape's query")
        if "{" in substitute(shape["sql"], fixture["params"]):
            problems.append(f"{shape['name']}: unresolved parameter")
    if fixture.get("synthetic") is not True:
        problems.append("fixture is not labelled synthetic")
    for key in ("scale", "budgets", "ingest_batch", "negative_control"):
        if key not in fixture:
            problems.append(f"fixture lacks {key}")
    scale = fixture["scale"]
    if scale["tenants"] * scale["devices_per_tenant"] * scale["observations_per_device"] >= 30000:
        problems.append("pinned scale must stay under the 30,000-row ANALYZE sample")
    return problems


def substitute(sql, params):
    for key, value in params.items():
        sql = sql.replace("{" + key + "}", value)
    return sql


def _walk(node):
    yield node
    for child in node.get("Plans", []):
        yield from _walk(child)


def explain(db, sql):
    out = db.run(SESSION + f"EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) {sql};")
    plan = json.loads(out)[0]
    top = plan["Plan"]
    nodes = list(_walk(top))
    return {
        "node": top["Node Type"],
        "indexes": sorted({n["Index Name"] for n in nodes if "Index Name" in n}),
        "scans": sorted({n["Node Type"] for n in nodes if "Scan" in n["Node Type"]}),
        "total_cost": top["Total Cost"],
        "shared_blocks": top.get("Shared Hit Blocks", 0) + top.get("Shared Read Blocks", 0),
        "rows": top["Actual Rows"],
        "execution_ms": plan["Execution Time"],
    }


INGEST = """BEGIN;
SELECT pg_current_wal_insert_lsn() AS start_lsn, clock_timestamp() AS start_time \\gset
INSERT INTO user_data.devices (device_id, tenant_id)
SELECT md5('nd' || d)::uuid, md5('t1')::uuid FROM generate_series(1, {devices}) d;
INSERT INTO user_data.raw_envelopes (envelope_id, tenant_id, device_id, source_id, source_record_id, observed_at,
    ingested_at, collector_version, schema_version, raw_value, payload_sha256)
SELECT md5('ne' || d || '-' || i)::uuid, md5('t1')::uuid, md5('nd' || d)::uuid, md5('s')::uuid, 'n-' || d || '-' || i,
       timestamptz '2026-03-01T00:00:00Z' + i * interval '1 hour', timestamptz '2026-03-01T00:00:01Z' + i * interval '1 hour',
       'fixture-1', '1.0.0', jsonb_build_object('i', i), md5('np' || d || i) || md5('nq' || d || i)
  FROM generate_series(1, {devices}) d, generate_series(1, {per_device}) i;
INSERT INTO user_data.observations (observation_id, tenant_id, device_id, envelope_id, source_id, source_record_id,
    observed_at, ingested_at, collector_version, schema_version, normalized_value, catalog_id, match_confidence, quality_state)
SELECT md5('no' || d || '-' || i)::uuid, md5('t1')::uuid, md5('nd' || d)::uuid, md5('ne' || d || '-' || i)::uuid,
       md5('s')::uuid, 'n-' || d || '-' || i,
       timestamptz '2026-03-01T00:00:00Z' + i * interval '1 hour', timestamptz '2026-03-01T00:00:01Z' + i * interval '1 hour',
       'fixture-1', '1.0.0', jsonb_build_object('kind', 'cpu'),
       CASE WHEN i % 10 = 0 THEN md5('c' || (d % 25))::uuid END, CASE WHEN i % 10 = 0 THEN 0.9 END, 'observed'
  FROM generate_series(1, {devices}) d, generate_series(1, {per_device}) i;
INSERT INTO user_data.software_installations
SELECT md5('t1')::uuid, md5('nsi' || d || '-' || i)::uuid, md5('nd' || d)::uuid, md5('ne' || d || '-' || i)::uuid,
       md5('s')::uuid, 'pkg-' || (i % 15), timestamptz '2026-03-01T00:00:00Z' + i * interval '1 hour',
       timestamptz '2026-03-01T00:00:01Z' + i * interval '1 hour', 'fixture-1', '1.0.0', '{{}}', NULL, NULL
  FROM generate_series(1, {devices}) d, generate_series(1, {per_device} / 2) i;
INSERT INTO user_data.device_variables
SELECT md5('t1')::uuid, md5('ndv' || d || '-' || i)::uuid, md5('nd' || d)::uuid, 'boinc.ncpus', to_jsonb(i),
       md5('ne' || d || '-' || i)::uuid, timestamptz '2026-03-01T00:00:00Z' + i * interval '1 hour',
       timestamptz '2026-03-01T00:00:01Z' + i * interval '1 hour'
  FROM generate_series(1, {devices}) d, generate_series(1, {per_device} / 2) i;
SELECT pg_wal_lsn_diff(pg_current_wal_insert_lsn(), :'start_lsn') || ' '
       || round(extract(epoch FROM clock_timestamp() - :'start_time'::timestamptz) * 1000, 1);
ROLLBACK;"""


def ingest(db, batch):
    """Median WAL bytes and milliseconds over the pinned repetitions; nothing is kept."""
    sql = INGEST.format(devices=batch["devices"], per_device=batch["observations_per_device"])
    wal, ms = [], []
    for _ in range(batch["repetitions"]):
        w, t = db.run(SESSION + sql).split()[-2:]
        wal.append(int(w))
        ms.append(float(t))
    return {"wal_bytes": int(statistics.median(wal)), "ms": statistics.median(ms), "wal_runs": wal, "ms_runs": ms}


def index_names(db):
    return set(db.run("SELECT indexname FROM pg_indexes WHERE schemaname IN "
                      "('user_data', 'hardware_catalog', 'software_catalog');").split())


def measure(db, fixture):
    return {s["name"]: explain(db, substitute(s["sql"], fixture["params"])) for s in fixture["shapes"]}


def idx_scans(db, names):
    db.run("SELECT pg_stat_force_next_flush();")
    rows = db.run("SELECT indexrelname || ' ' || idx_scan FROM pg_stat_user_indexes WHERE indexrelname = ANY(ARRAY["
                  + ", ".join(f"'{n}'" for n in names) + "]);")
    return {line.split()[0]: int(line.split()[1]) for line in rows.splitlines()}


def run_live(admin, log=print):
    if int(admin.run("SHOW server_version_num;")) < 160000:
        raise AssertionError("PostgreSQL 16 or later required")
    fixture = load()
    budgets, scale, batch = fixture["budgets"], fixture["scale"], fixture["ingest_batch"]
    scratch = "uad_idx_" + secrets.token_hex(4)
    admin.run(f'CREATE DATABASE "{scratch}";')
    db = admin.on(scratch)
    report = {"scale": scale, "budgets": budgets, "server_version": admin.run("SHOW server_version;")}
    try:
        for path in STACK:
            db.run(path.read_text(), single_transaction=True)
        db.run(SEED.read_text(), single_transaction=True, tenants=scale["tenants"],
               devices=scale["devices_per_tenant"], per_device=scale["observations_per_device"],
               catalog=scale["catalog_items"])
        db.run("ANALYZE;")
        report["rows"] = dict(line.split() for line in db.run(
            "SELECT relname || ' ' || n_live_tup FROM pg_stat_user_tables WHERE relname IN "
            "('observations', 'raw_envelopes', 'software_installations', 'device_variables', 'identifiers', "
            "'software_packages', 'specifications') ORDER BY 1;").splitlines())
        log(f"loaded pinned scale: {report['rows']}")
        baseline = index_names(db)
        report["before"] = measure(db, fixture)
        report["ingest_before"] = ingest(db, batch)

        db.run(FORWARD.read_text(), single_transaction=True)
        db.run("ANALYZE;")
        created = index_names(db) - baseline
        report["after"] = measure(db, fixture)
        report["ingest_after"] = ingest(db, batch)
        report["new_indexes"] = sorted(created)

        problems = []
        justified = {s["index"] for s in fixture["shapes"] if s["new"]}
        if created != justified:
            problems.append(f"new indexes {sorted(created)} != justified {sorted(justified)}")
        if len(created) > budgets["max_new_indexes"]:
            problems.append(f"{len(created)} new indexes exceed the budget")
        for shape in fixture["shapes"]:
            name, b, a = shape["name"], report["before"][shape["name"]], report["after"][shape["name"]]
            if shape["index"] not in a["indexes"]:
                problems.append(f"{name}: AFTER plan does not use {shape['index']} ({a['indexes']}, {a['scans']})")
            if shape["new"]:
                if shape["index"] in b["indexes"]:
                    problems.append(f"{name}: BEFORE plan already used {shape['index']}")
                if a["total_cost"] > budgets["new_index_cost_ratio_max"] * b["total_cost"]:
                    problems.append(f"{name}: cost {a['total_cost']} > {budgets['new_index_cost_ratio_max']} x {b['total_cost']}")
                if budgets["new_index_buffers_must_not_grow"] and a["shared_blocks"] > b["shared_blocks"]:
                    problems.append(f"{name}: buffers grew {b['shared_blocks']} -> {a['shared_blocks']}")
            elif shape["index"] not in b["indexes"]:
                problems.append(f"{name}: existing index {shape['index']} not used BEFORE either")
            if a["rows"] != b["rows"]:
                problems.append(f"{name}: row count changed {b['rows']} -> {a['rows']}")
        scans = idx_scans(db, sorted(justified))
        report["new_index_scans"] = scans
        for index in justified:
            if scans.get(index, 0) == 0:
                problems.append(f"index {index} was never scanned")
        ratio = report["ingest_after"]["wal_bytes"] / report["ingest_before"]["wal_bytes"]
        report["ingest_wal_ratio"] = round(ratio, 3)
        if ratio > budgets["ingest_wal_ratio_max"]:
            problems.append(f"ingest WAL ratio {ratio:.3f} > {budgets['ingest_wal_ratio_max']}")
        assert not problems, "indexing checks failed:\n" + "\n".join(problems)
        log(f"PASS {len(fixture['shapes'])} shapes use their indexes; {len(created)} new indexes within budget; "
            f"ingest WAL ratio {ratio:.3f}")

        # Negative control: an index no shape needs.
        control = fixture["negative_control"]
        db.run(control["sql"], single_transaction=True)
        db.run("ANALYZE user_data.observations;")
        extra = index_names(db) - baseline - justified
        measure(db, fixture)
        control_scans = idx_scans(db, [control["index"]])
        control_ingest = ingest(db, batch)
        report["negative_control"] = {"flagged": sorted(extra), "scans": control_scans,
                                      "ingest_wal_bytes": control_ingest["wal_bytes"]}
        assert extra == {control["index"]}, f"negative control not flagged: {extra}"
        assert control_scans.get(control["index"]) == 0, f"unjustified index was scanned: {control_scans}"
        assert control_ingest["wal_bytes"] > report["ingest_after"]["wal_bytes"], "unjustified index added no write cost"
        db.run(f"DROP INDEX user_data.{control['index']};")
        log(f"PASS negative control: {control['index']} flagged, 0 scans, ingest WAL "
            f"{report['ingest_after']['wal_bytes']} -> {control_ingest['wal_bytes']} bytes")

        db.run(ROLLBACK.read_text(), single_transaction=True)
        assert index_names(db) == baseline, "rollback left indexes behind"
        log("PASS rollback restores the baseline index set")
    finally:
        admin.run(f'DROP DATABASE IF EXISTS "{scratch}";')
        admin.run("DO $$ DECLARE r text; BEGIN FOR r IN SELECT rolname FROM pg_roles WHERE rolname LIKE 'uad\\_%' "
                  "LOOP EXECUTE format('DROP ROLE %I', r); END LOOP; END $$;")
    return report


def print_report(report):
    print(f"server {report['server_version']}; rows {report['rows']}")
    print(f"{'shape':28} {'before node / cost / blocks / ms':48} {'after node / cost / blocks / ms':48}")
    for name in report["before"]:
        b, a = report["before"][name], report["after"][name]
        print(f"{name:28} {b['node'][:18]:18} {b['total_cost']:>9.2f} {b['shared_blocks']:>6} {b['execution_ms']:>8.3f}   "
              f"{a['node'][:18]:18} {a['total_cost']:>9.2f} {a['shared_blocks']:>6} {a['execution_ms']:>8.3f}")
    ib, ia = report["ingest_before"], report["ingest_after"]
    print(f"ingest batch WAL bytes {ib['wal_bytes']} -> {ia['wal_bytes']} (ratio {report['ingest_wal_ratio']}); "
          f"median ms {ib['ms']} -> {ia['ms']}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check-sql-only", action="store_true", help="static checks only; no server")
    parser.add_argument("--report", type=Path, help="write the live measurements as JSON to this path")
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
        report = run_live(admin)
    except (AssertionError, base.SqlError) as error:
        print(f"FAIL live: {error}")
        return 1
    print_report(report)
    if args.report:
        args.report.write_text(json.dumps(report, indent=2, sort_keys=True))
    print("PASS live checks")
    return 0


if __name__ == "__main__":
    sys.exit(main())
