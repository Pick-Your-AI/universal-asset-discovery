#!/usr/bin/env python3
"""Live disposable restore drills (UAD-E14-WP16-T01) on a disposable PostgreSQL 16+.

Needs UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN (superuser). Uses only scratch
databases: one source named uad_backup_test_* and one target per drill named
uad_restore_test_*. Steps:
  1. build the source with the stack (#1014, #1015, #1016, #1017) and the
     #1082 backup role, load synthetic rows, pg_dump it as uad_backup_reader
     (the #1082 helper) and build a manifest
  2. read the source's grants, owners and forced-RLS flags: the restore must
     reproduce exactly these role mappings
  3. drills, each into a fresh empty target:
       clean           every gate passes; tombstoned envelope deleted, held one kept
       corrupt archive fails at artifact_checksum; the target stays empty
       missing post-load migration (no event trigger) fails at prerequisites_post_load
       row changed after load fails at integrity
       grant drift after load fails at role_mappings
Standard library only (Python 3.12+).
"""
from datetime import datetime, timedelta, timezone
import importlib.util
import json
from pathlib import Path
import secrets
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PLAN = ROOT / "tests/fixtures/uad/e14/restore/procedure/plan.json"


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


rp = _load("restore_procedure", HERE / "restore_procedure.py")
bs = rp.backup
backup_live = _load("verify_db_backup_strategy", ROOT / "database/backup/strategy/verify_db_backup_strategy.py")
base = backup_live.base
SCHEMA_FILTER = "('user_data', 'hardware_catalog', 'software_catalog')"


class PostgresTarget:
    def __init__(self, db, name, post_load_sql=None):
        self.db, self.name, self.environment, self.post_load_sql = db, name, "local_test", post_load_sql

    def _lines(self, sql):
        return [line for line in self.db.run(sql).splitlines() if line]

    def roles(self):
        return set(self._lines("SELECT rolname FROM pg_roles;"))

    def extensions(self):
        return set(self._lines("SELECT extname FROM pg_extension;"))

    def post_load_objects(self):
        return {"event_trigger:" + n for n in self._lines("SELECT evtname FROM pg_event_trigger;")}

    def table_count(self):
        return int(self.db.run(f"SELECT count(*) FROM pg_tables WHERE schemaname IN {SCHEMA_FILTER};"))

    def load(self, data):
        self.db.run(data.decode(), single_transaction=True)
        if self.post_load_sql:  # the post-load migration step of the procedure
            self.db.run(self.post_load_sql, single_transaction=True)

    def tables_per_schema(self):
        return {line.split()[0]: int(line.split()[1]) for line in self._lines(
            f"SELECT schemaname || ' ' || count(*) FROM pg_tables WHERE schemaname IN {SCHEMA_FILTER} GROUP BY schemaname;")}

    def row_counts(self):
        return {name: rows for name, (rows, _) in backup_live.table_digests(self.db).items()}

    def table_digests(self):
        return {name: digest for name, (_, digest) in backup_live.table_digests(self.db).items()}

    def integrity_problems(self):
        not_valid = self._lines(f"SELECT conrelid::regclass || ' ' || conname FROM pg_constraint k JOIN pg_namespace n "
                                f"ON n.oid = k.connamespace WHERE n.nspname IN {SCHEMA_FILTER} AND NOT k.convalidated;")
        return [f"constraint not validated: {line}" for line in not_valid]

    def grants(self):
        """Role mappings: table grants to uad_* roles, owners and forced RLS flags."""
        grants = {tuple(line.split("|")) for line in self._lines(
            "SELECT grantee || '|' || table_schema || '.' || table_name || '|' || privilege_type "
            f"FROM information_schema.role_table_grants WHERE table_schema IN {SCHEMA_FILTER} AND grantee LIKE 'uad\\_%';")}
        grants |= {tuple(line.split("|")) for line in self._lines(
            "SELECT pg_get_userbyid(c.relowner) || '|' || n.nspname || '.' || c.relname || '|OWNER' "
            f"FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname IN {SCHEMA_FILTER} AND c.relkind = 'r';")}
        grants |= {("FORCE_RLS", line, "ON") for line in self._lines(
            "SELECT n.nspname || '.' || c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
            f"WHERE n.nspname IN {SCHEMA_FILTER} AND c.relforcerowsecurity;")}
        return grants

    def delete_records(self, ids):
        if ids:
            self.db.run("DELETE FROM user_data.raw_envelopes WHERE envelope_id = ANY(ARRAY["
                        + ", ".join(f"'{i}'::uuid" for i in ids) + "]);")

    def present_records(self, ids):
        if not ids:
            return set()
        return set(self._lines("SELECT envelope_id FROM user_data.raw_envelopes WHERE envelope_id = ANY(ARRAY["
                               + ", ".join(f"'{i}'::uuid" for i in ids) + "]);"))


def retention_setup(source):
    """Engine after the backup: 40-day TTL, clock 2026-03-05; the two oldest envelopes
    are tombstoned and the second of them is put on legal hold."""
    r = bs.retention
    rows = source.run("SELECT envelope_id || ' ' || to_char(ingested_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS') "
                      "|| ' ' || payload_sha256 FROM user_data.raw_envelopes ORDER BY ingested_at;").splitlines()
    snapshot = [r.Record(rid, backup_live.TENANT, r.RetentionClass.RAW_DATA,
                         datetime.fromisoformat(created).replace(tzinfo=timezone.utc), sha)
                for rid, created, sha in (line.split() for line in rows)]
    clock = r.VirtualClock(datetime(2026, 3, 5, tzinfo=timezone.utc))
    engine = r.RetentionEngine(clock)
    engine.set_policy(r.TenantPolicy(backup_live.TENANT, {c: timedelta(days=40) for c in r.RetentionClass}))
    for record in snapshot:
        engine.add(record)
    engine.sweep(dry_run=False)
    engine.place_hold(r.LegalHold("hold-restore-drill", backup_live.TENANT, "record", snapshot[1].record_id, clock.now()))
    return engine, snapshot


def run_live(admin, log=print):
    if int(admin.run("SHOW server_version_num;")) < 160000:
        raise AssertionError("PostgreSQL 16 or later required")
    plan_fixture = json.loads(PLAN.read_text())
    source_name = "uad_backup_test_src_" + secrets.token_hex(3)
    targets = []
    results = {}
    try:
        admin.run(f'CREATE DATABASE "{source_name}";')
        source = admin.on(source_name)
        for path in backup_live.STACK:
            source.run(path.read_text(), single_transaction=True)
        source.run(backup_live.SEED, single_transaction=True)
        data = backup_live.pg_dump(admin, source_name, "uad_backup_reader")
        digests = backup_live.table_digests(source)
        tables = [{"schema": n.split(".")[0], "table": n.split(".")[1], "rows": r, "sha256": d}
                  for n, (r, d) in sorted(digests.items())]
        manifest = bs.build_manifest("uad-backup-drill-" + source_name[-6:], "local_test", bs.now_iso(),
                                     admin.run("SHOW server_version;").split()[0], "logical_dump",
                                     {"snapshot_at": bs.now_iso()}, tables, data,
                                     {"encrypted": False, "reason": "disposable restore drill; never stored"})
        source_target = PostgresTarget(source, source_name)
        plan = dict(plan_fixture, expected_grants=sorted(source_target.grants()), drill_started_at=bs.now_iso())
        engine, snapshot = retention_setup(source)
        log(f"source {source_name}: {len(tables)} tables, dump {len(data)} bytes, "
            f"{len(plan['expected_grants'])} role mappings")

        def drill(label, artifact, post_load=True, hooks=None):
            name = f"uad_restore_test_{label}_{secrets.token_hex(2)}"
            admin.run(f'CREATE DATABASE "{name}";')
            targets.append(name)
            target = PostgresTarget(admin.on(name), name, plan["post_load_sql"] if post_load else None)
            report = rp.run_drill(plan, manifest, artifact, target, engine=engine, snapshot_records=snapshot, hooks=hooks)
            results[label] = report
            return report, target

        report, target = drill("clean", data)
        assert report.promotable, {g: p for g, p in report.gates.items() if p}
        removed, held = report.reconciliation.removed, report.reconciliation.held
        assert removed == (snapshot[0].record_id,) and held == (snapshot[1].record_id,), (removed, held)
        assert target.present_records(removed) == set() and target.present_records(held) == set(held)
        assert bs.validate_receipt(report.receipt, manifest) == [] and report.receipt["promotable"]
        log(f"PASS clean drill: all {len(rp.GATES)} gates pass; RTO {report.measured['rto_seconds']} s; "
            f"removed {len(removed)}, held {len(held)}, kept {len(report.reconciliation.kept)}; receipt promotable")

        corrupt = bytearray(data)
        corrupt[len(corrupt) // 3] ^= 1
        report, target = drill("corrupt", bytes(corrupt))
        assert report.failed_gate() == "artifact_checksum" and target.table_count() == 0, report.gates
        assert all(report.gates[g] == [rp.NOT_RUN] for g in rp.GATES[rp.GATES.index("artifact_checksum") + 1:])
        assert report.receipt["promotable"] is False
        log("PASS corrupt archive: stops at artifact_checksum, later gates not run, target still empty")

        report, _ = drill("nopost", data, post_load=False)
        assert report.failed_gate() == "prerequisites_post_load", report.gates
        assert report.gates["prerequisites_post_load"] == ["missing post-load migration object: event_trigger:hardware_catalog_no_unit_columns"]
        log("PASS missing migration: without the post-load event trigger the drill stops at prerequisites_post_load")

        report, _ = drill("tamper", data, hooks={"integrity": lambda t: t.db.run(
            "UPDATE user_data.raw_envelopes SET collector_version = 'tampered' WHERE source_record_id = 'backup-r3';")})
        assert report.failed_gate() == "integrity" and \
               report.gates["integrity"] == ["user_data.raw_envelopes: sha256 mismatch after restore"], report.gates
        log("PASS integrity: a row changed after the load fails the table digest check")

        report, _ = drill("drift", data, hooks={"role_mappings": lambda t: t.db.run(
            "GRANT SELECT ON user_data.raw_envelopes TO uad_tenant_reader;")})
        assert report.failed_gate() == "role_mappings" and \
               report.gates["role_mappings"] == ["unexpected grant uad_tenant_reader user_data.raw_envelopes SELECT"], report.gates
        log("PASS role mappings: an extra grant after the load fails the drill")
    finally:
        for name in [*targets, source_name]:
            admin.run(f'DROP DATABASE IF EXISTS "{name}";')
        admin.run("DO $$ DECLARE r text; BEGIN FOR r IN SELECT rolname FROM pg_roles WHERE rolname LIKE 'uad\\_%' "
                  "LOOP EXECUTE format('DROP ROLE %I', r); END LOOP; END $$;")
    return results


def main():
    admin = base.admin_from_env()
    if admin is None:
        print("SKIP: set UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN (a disposable server)")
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
