#!/usr/bin/env python3
"""Live check of the backup strategy (UAD-E14-WP15-T01) on a disposable PostgreSQL 16+.

Needs UAD_TEST_PG_CONTAINER (docker exec psql/pg_dump in that container) or
UAD_TEST_PG_DSN (host psql/pg_dump, superuser). It never touches anything but
two scratch databases named uad_backup_test_*:
  1. apply the stack (#1014 storage, #1015 user_data, #1016, #1017) and
     backup_role.sql; load synthetic rows
  2. pg_dump the three schemas as uad_backup_reader (least privilege); build a
     local_test manifest with per-table SHA-256 and validate it
  3. restore into the second scratch database; per-table digests must match;
     a one-byte change to the artifact must fail the checksum
  4. least privilege: the backup role cannot write; a tenant role cannot dump
  5. reconcile the restored raw envelopes with the #1081 retention engine
     (one tombstoned after the backup, one tombstoned but held) and build a
     secret-free receipt
Standard library only (Python 3.12+).
"""
from datetime import datetime, timedelta, timezone
import importlib.util
import os
from pathlib import Path
import secrets
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
STACK = (ROOT / "database/architecture/storage/storage.sql",
         ROOT / "database/user_data/tables/user_data_tables.sql",
         ROOT / "database/hardware_catalog/tables/hardware_catalog_tables.sql",
         ROOT / "database/software_catalog/tables/software_catalog_tables.sql",
         HERE / "backup_role.sql")


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


bs = _load("backup_strategy", HERE / "backup_strategy.py")
base = _load("verify_storage_base", ROOT / "database/architecture/storage/verify_storage.py")

TENANT = "0d1a5d43-6c4e-4f41-9a55-1f6f0e5a0001"
SEED = f"""
INSERT INTO user_data.tenants (tenant_id) VALUES ('{TENANT}');
INSERT INTO user_data.devices (device_id, tenant_id)
SELECT md5('bd' || d)::uuid, '{TENANT}' FROM generate_series(1, 3) d;
INSERT INTO user_data.raw_envelopes (envelope_id, tenant_id, device_id, source_id, source_record_id, observed_at,
    ingested_at, collector_version, schema_version, raw_value, payload_sha256)
SELECT md5('be' || i)::uuid, '{TENANT}', md5('bd' || (1 + i % 3))::uuid, md5('s')::uuid, 'backup-r' || i,
       timestamptz '2026-01-01T00:00:00Z' + i * interval '10 days', timestamptz '2026-01-01T00:00:01Z' + i * interval '10 days',
       'fixture-1', '1.0.0', jsonb_build_object('i', i), md5('bp' || i) || md5('bq' || i)
  FROM generate_series(1, 6) i;
INSERT INTO hardware_catalog.vendors VALUES ('uad-hw-ven:example', 'Example Manufacturer',
    '[{{"kind": "publisher_document", "source": "synthetic", "rights": "synthetic", "retrieved_at": "2026-01-01T00:00:00Z"}}]');
INSERT INTO software_catalog.software_products (product_id, publisher, product_name, source_id, source_record_id)
VALUES (md5('bsp')::uuid, 'Example Publisher', 'Example App', 'synthetic', 'prod-1');
"""

DIGESTS = """
SELECT n.nspname || '.' || c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE c.relkind = 'r' AND n.nspname IN ('user_data', 'hardware_catalog', 'software_catalog') ORDER BY 1;
"""


def table_digests(db):
    names = db.run(DIGESTS).split()
    out = {}
    for name in names:
        schema, table = name.split(".")
        row = db.run(f"SELECT count(*) || ' ' || encode(sha256(convert_to(coalesce(string_agg(t::text, E'\\n' ORDER BY t::text), ''), "
                     f"'UTF8')), 'hex') FROM {schema}.{table} t;")
        rows, digest = row.split()
        out[name] = (int(rows), digest)
    return out


def pg_dump(admin, database, role):
    bs.dump_target(database, "local_test")
    args = ["pg_dump", "--no-password", f"--role={role}", "--schema=user_data", "--schema=hardware_catalog",
            "--schema=software_catalog", "--format=plain"]
    if admin.container:
        cmd = ["docker", "exec", admin.container, *args, "-U", admin.user, "-d", database]
    else:
        cmd = [*args, "-d", base._dsn_for(admin.dsn, database)]
    result = subprocess.run(cmd, capture_output=True, timeout=300)
    if result.returncode != 0:
        raise base.SqlError(result.stderr.decode().strip())
    return result.stdout


def run_live(admin, log=print):
    if int(admin.run("SHOW server_version_num;")) < 160000:
        raise AssertionError("PostgreSQL 16 or later required")
    source_db = "uad_backup_test_src_" + secrets.token_hex(3)
    target_db = "uad_backup_test_dst_" + secrets.token_hex(3)
    report = {}
    try:
        admin.run(f'CREATE DATABASE "{source_db}";')
        admin.run(f'CREATE DATABASE "{target_db}";')
        src, dst = admin.on(source_db), admin.on(target_db)
        for path in STACK:
            src.run(path.read_text(), single_transaction=True)
        src.run(SEED, single_transaction=True)
        snapshot_lsn = src.run("SELECT pg_current_wal_lsn();")

        data = pg_dump(admin, source_db, "uad_backup_reader")
        digests = table_digests(src)
        tables = [{"schema": n.split(".")[0], "table": n.split(".")[1], "rows": r, "sha256": d}
                  for n, (r, d) in sorted(digests.items())]
        manifest = bs.build_manifest(
            "uad-backup-local-" + source_db[-6:], "local_test", bs.now_iso(), admin.run("SHOW server_version;").split()[0],
            "logical_dump", {"snapshot_at": bs.now_iso(), "lsn_at_start": snapshot_lsn}, tables, data,
            {"encrypted": False, "reason": "local synthetic test artifact; never stored"})
        problems = bs.validate_manifest(manifest)
        assert not problems, problems
        log(f"PASS pg_dump as uad_backup_reader: {len(data)} bytes, {len(tables)} tables, manifest valid and secret-free")

        tampered = bytearray(data)
        tampered[len(tampered) // 2] ^= 1
        artifact_problems = bs.verify_artifact(manifest, bytes(tampered))
        assert artifact_problems == ["artifact sha256 mismatch"], artifact_problems
        assert bs.verify_artifact(manifest, data) == []
        log("PASS checksum: the stored artifact verifies; a one-byte change fails with 'artifact sha256 mismatch'")

        dst.run(data.decode(), single_transaction=True)
        restored = {n: d for n, (r, d) in table_digests(dst).items()}
        table_problems = bs.verify_tables(manifest, restored)
        assert not table_problems, table_problems
        log(f"PASS restore into {target_db}: all {len(restored)} table digests match the manifest")

        try:
            src.run("SET ROLE uad_backup_reader;\nINSERT INTO user_data.tenants (tenant_id) VALUES (gen_random_uuid());")
            raise AssertionError("uad_backup_reader could write")
        except base.SqlError as error:
            assert "permission denied" in str(error), str(error)
        try:
            pg_dump(admin, source_db, "uad_tenant_reader")
            raise AssertionError("uad_tenant_reader could dump the three schemas")
        except base.SqlError as error:
            assert "permission denied" in str(error), str(error)
        log("PASS least privilege: uad_backup_reader cannot write; uad_tenant_reader cannot dump")

        r = bs.retention
        rows = dst.run("SELECT envelope_id || ' ' || to_char(ingested_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS') "
                       "|| ' ' || payload_sha256 FROM user_data.raw_envelopes ORDER BY ingested_at;").splitlines()
        snapshot = [r.Record(rid, TENANT, r.RetentionClass.RAW_DATA,
                             datetime.fromisoformat(created).replace(tzinfo=timezone.utc), sha)
                    for rid, created, sha in (line.split() for line in rows)]
        clock = r.VirtualClock(datetime(2026, 3, 5, tzinfo=timezone.utc))
        engine = r.RetentionEngine(clock)
        engine.set_policy(r.TenantPolicy(TENANT, {c: timedelta(days=40) for c in r.RetentionClass}))
        for record in snapshot:  # live state after the backup: the two oldest (01-11, 01-21) are past 40 days
            engine.add(record)
        engine.sweep(dry_run=False)
        engine.place_hold(r.LegalHold("hold-backup-test", TENANT, "record", snapshot[1].record_id, clock.now()))
        recon = bs.reconcile(engine, manifest["backup_id"], snapshot)
        assert recon.removed == (snapshot[0].record_id,) and recon.held == (snapshot[1].record_id,), recon
        receipt = bs.build_receipt(manifest, {"artifact_sha256": [], "restore_table_digests": table_problems,
                                              "least_privilege": []}, recon, bs.now_iso())
        receipt_problems = bs.validate_receipt(receipt, manifest)
        assert not receipt_problems and receipt["promotable"], receipt_problems
        log(f"PASS reconciliation before promotion: kept {len(recon.kept)}, removed {len(recon.removed)}, "
            f"held {len(recon.held)}; receipt valid and secret-free")
        report = {"manifest": manifest, "receipt": receipt}
    finally:
        for database in (source_db, target_db):
            admin.run(f'DROP DATABASE IF EXISTS "{database}";')
        admin.run("DO $$ DECLARE r text; BEGIN FOR r IN SELECT rolname FROM pg_roles WHERE rolname LIKE 'uad\\_%' "
                  "LOOP EXECUTE format('DROP ROLE %I', r); END LOOP; END $$;")
    return report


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
