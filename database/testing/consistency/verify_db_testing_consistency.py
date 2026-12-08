#!/usr/bin/env python3
"""Verify transactional integrity across snapshots, migrations and RLS
(UAD-E14-WP18-T01, #1085) — statically, or live on a disposable
PostgreSQL 16+ database.

The consistency harness applies the full database stack, seeds the synthetic
scenario, and validates four dimensions:
  1. snapshot integrity: row counts, lineage FKs and catalog tenant-data
     absence reconciled across fixture repeats (rollback + reapply + reseed
     yields an identical snapshot);
  2. cross-schema boundary: no cross-schema foreign keys, no ENUM types, no
     unit/tenant columns in the catalogs;
  3. append-only history: UPDATE/DELETE/TRUNCATE on history tables are
     refused and rows are unchanged;
  4. RLS isolation: each tenant sees only its own rows, an unset tenant sees
     none, and a writer cannot insert another tenant's rows.

Plus negative controls: orphan foreign keys (23503), duplicate source
records (23505), and a race rollback leaving no partial rows.
"""
import argparse
import hashlib
import importlib.util
import json
import re
import secrets
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
FIXTURE_PATH = HERE / "fixtures" / "consistency-cases.json"

STACK = (
    ROOT / "database/architecture/storage/storage.sql",
    ROOT / "database/user_data/tables/user_data_tables.sql",
    ROOT / "database/hardware_catalog/tables/hardware_catalog_tables.sql",
    ROOT / "database/software_catalog/tables/software_catalog_tables.sql",
    ROOT / "database/constraints/invariants/invariants.sql",
    ROOT / "database/history/records/history_records.sql",
)
ROLLBACK_STACK = (
    ROOT / "database/history/records/history_records_rollback.sql",
    ROOT / "database/constraints/invariants/invariants_rollback.sql",
    ROOT / "database/software_catalog/tables/software_catalog_tables_rollback.sql",
    ROOT / "database/hardware_catalog/tables/hardware_catalog_tables_rollback.sql",
    ROOT / "database/user_data/tables/user_data_tables_rollback.sql",
    ROOT / "database/architecture/storage/storage_rollback.sql",
)
CONTRACT_PATH = ROOT / "docs" / "architecture" / "contracts" / "e14-18-testing-consistency.md"

_spec = importlib.util.spec_from_file_location(
    "verify_storage_base", ROOT / "database/architecture/storage/verify_storage.py"
)
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

# Synthetic seed ids (deterministic, from the fixture plus fixed constants).
OBSERVATION_A = "1a2b3c4d-0000-4000-8000-000000001085"
OBSERVATION_B = "1a2b3c4d-0000-4000-8000-000000001086"
ENVELOPE_A = "2b3c4d5e-0000-4000-8000-000000001085"
ENVELOPE_B = "2b3c4d5e-0000-4000-8000-000000001086"
INSTALL_A = "3c4d5e6f-0000-4000-8000-000000001085"
INSTALL_B = "3c4d5e6f-0000-4000-8000-000000001086"
SOURCE_ID = "b418a908-a91a-4e19-aea9-6313375a8a53"
RAW = '{"p_ncpus": 8}'
RAW_SHA = hashlib.sha256(RAW.encode()).hexdigest()


def load(path=FIXTURE_PATH):
    return json.loads(Path(path).read_text())


def check_static(fixture, module_source, contract_text):
    problems = []
    for label in ("a", "b"):
        if not UUID_RE.fullmatch(str(fixture.get("tenants", {}).get(label, ""))):
            problems.append(f"tenant {label} must be a UUID")
        if not UUID_RE.fullmatch(str(fixture.get("devices", {}).get(label, ""))):
            problems.append(f"device {label} must be a UUID")
    expected = fixture.get("seed", {}).get("expected_counts", {})
    if not isinstance(expected, dict) or not expected:
        problems.append("seed.expected_counts must be a non-empty table -> count map")
    for key, value in expected.items():
        if not re.fullmatch(r"(user_data|hardware_catalog|software_catalog)\.[a-z_]+", key):
            problems.append(f"bad expected_counts key {key}")
        if not isinstance(value, int) or value < 0:
            problems.append(f"bad expected count for {key}")
    append_only = fixture.get("append_only_tables", [])
    if not append_only or any(not t.startswith("user_data.") for t in append_only):
        problems.append("append_only_tables must list user_data tables")
    forbidden = fixture.get("forbidden_catalog_columns", [])
    for column in ("tenant_id", "device_id", "serial_number", "raw_payload"):
        if column not in forbidden:
            problems.append(f"forbidden_catalog_columns missing {column}")
    rls = fixture.get("rls_expectations", {})
    if rls != {"a": "1", "b": "1", "unset": "0"}:
        problems.append("rls_expectations must be {a: 1, b: 1, unset: 0}")

    for function in ("snapshot_state", "verify_boundaries", "verify_append_only",
                     "verify_rls_isolation", "verify_negative_controls"):
        if f"def {function}(" not in module_source:
            problems.append(f"consistency harness is missing {function}")

    for fragment in ("`db/testing/consistency/`", "`database/testing/consistency/`",
                     "snapshot integrity", "cross-schema boundary", "append-only",
                     "rls isolation"):
        if fragment not in contract_text.lower():
            problems.append(f"contract is missing {fragment!r}")

    for path in (*STACK, *ROLLBACK_STACK):
        if not path.is_file():
            problems.append(f"stack file missing: {path.relative_to(ROOT)}")
    return problems


# ---------------------------------------------------------------------------
# Seed SQL (synthetic, deterministic)
# ---------------------------------------------------------------------------
def seed_sql(fixture):
    tenants, devices = fixture["tenants"], fixture["devices"]
    rows = []
    rows.append(
        f"INSERT INTO user_data.tenants (tenant_id) VALUES ('{tenants['a']}'), ('{tenants['b']}');"
    )
    rows.append(
        f"INSERT INTO user_data.devices (device_id, tenant_id) VALUES "
        f"('{devices['a']}', '{tenants['a']}'), ('{devices['b']}', '{tenants['b']}');"
    )
    for envelope, tenant, device, record, observation in (
        (ENVELOPE_A, tenants["a"], devices["a"], "consistency-a", OBSERVATION_A),
        (ENVELOPE_B, tenants["b"], devices["b"], "consistency-b", OBSERVATION_B),
    ):
        rows.append(
            f"INSERT INTO user_data.raw_envelopes (envelope_id, tenant_id, device_id, source_id, "
            f"source_record_id, observed_at, ingested_at, collector_version, schema_version, "
            f"raw_value, payload_sha256) VALUES ('{envelope}', '{tenant}', '{device}', '{SOURCE_ID}', "
            f"'{record}', '2026-02-01T10:00:00Z', '2026-02-01T10:00:02Z', "
            f"'boinc-passive-synthetic-1a', '1.0.0', '{RAW}'::jsonb, '{RAW_SHA}');"
        )
        rows.append(
            f"INSERT INTO user_data.observations (observation_id, tenant_id, device_id, envelope_id, "
            f"source_id, source_record_id, observed_at, ingested_at, collector_version, schema_version, "
            f"normalized_value) VALUES ('{observation}', '{tenant}', '{device}', '{envelope}', "
            f"'{SOURCE_ID}', '{record}', '2026-02-01T10:00:00Z', '2026-02-01T10:00:02Z', "
            f"'boinc-passive-synthetic-1a', '1.0.0', "
            f"'{{\"field_name\": \"cpu_logical_processors\", \"value\": 8}}'::jsonb);"
        )
        rows.append(
            f"INSERT INTO user_data.device_identifiers (tenant_id, device_id, namespace, identifier, "
            f"source_id, first_seen_at) VALUES ('{tenant}', '{device}', 'boinc', 'consistency-token', "
            f"'{SOURCE_ID}', '2026-02-01T10:00:00Z');"
        )
        rows.append(
            f"INSERT INTO user_data.software_installations (tenant_id, installation_id, device_id, "
            f"envelope_id, source_id, source_record_id, ingested_at, collector_version, schema_version, "
            f"normalized_value) VALUES ('{tenant}', '{INSTALL_A if record == 'consistency-a' else INSTALL_B}', "
            f"'{device}', '{envelope}', '{SOURCE_ID}', '{record}', '2026-02-01T10:00:03Z', "
            f"'boinc-passive-synthetic-1a', '1.0.0', "
            f"'{{\"name\": \"synthetic-app\"}}'::jsonb);"
        )
    rows.append(
        "INSERT INTO hardware_catalog.vendors (vendor_id, name, evidence) VALUES "
        "('uad-hw-ven:consistency', 'SyntheticVendor', "
        "'[{\"kind\": \"vendor_page\", \"source\": \"synthetic\", \"rights\": \"synthetic\", "
        "\"retrieved_at\": \"2026-01-01T00:00:00Z\"}]');"
    )
    rows.append(
        "INSERT INTO hardware_catalog.products (product_id, vendor_id, category, title, evidence) VALUES "
        "('uad-hw-prod:consistency', 'uad-hw-ven:consistency', 'cpu', 'Synthetic CPU', "
        "'[{\"kind\": \"vendor_page\", \"source\": \"synthetic\", \"rights\": \"synthetic\", "
        "\"retrieved_at\": \"2026-01-01T00:00:00Z\"}]');"
    )
    rows.append(
        "INSERT INTO software_catalog.software_products (publisher, product_name, source_id, source_record_id) "
        "VALUES ('SyntheticPub', 'SyntheticApp', 'synthetic-source', 'consistency-0001');"
    )
    return "\n".join(rows)


# ---------------------------------------------------------------------------
# The four consistency dimensions
# ---------------------------------------------------------------------------
def snapshot_state(db, fixture):
    counts = {}
    for key in fixture["seed"]["expected_counts"]:
        counts[key] = db.run(f"SELECT count(*) FROM {key};")
    fk_violations = db.run("SELECT count(*) FROM public.uad_inv_foreign_key_violations();")
    unit_columns = db.run(
        "SELECT count(*) FROM information_schema.columns "
        "WHERE table_schema IN ('hardware_catalog', 'software_catalog') "
        "AND column_name = ANY(string_to_array(:'cols', ','));",
        cols=",".join(fixture["forbidden_catalog_columns"]),
    )
    enum_types = db.run("SELECT count(*) FROM public.uad_inv_enum_type_violations();")
    return {
        "counts": counts,
        "fk_violations": fk_violations,
        "catalog_unit_columns": unit_columns,
        "enum_types": enum_types,
    }


def verify_boundaries(db, fixture):
    snapshot = snapshot_state(db, fixture)
    assert snapshot["fk_violations"] == "0", snapshot
    assert snapshot["catalog_unit_columns"] == "0", snapshot
    assert snapshot["enum_types"] == "0", snapshot
    return {
        "fk_violations": snapshot["fk_violations"],
        "catalog_unit_columns": snapshot["catalog_unit_columns"],
        "enum_types": snapshot["enum_types"],
    }


def verify_append_only(db, fixture):
    refused = 0
    for table in fixture["append_only_tables"]:
        before = db.run(f"SELECT count(*) FROM {table};")
        error = db.expect_error(f"UPDATE {table} SET tenant_id = tenant_id;", "42501")
        assert "append-only" in error, error
        db.expect_error(f"DELETE FROM {table};", "42501")
        db.expect_error(f"TRUNCATE {table};", "42501")
        after = db.run(f"SELECT count(*) FROM {table};")
        assert before == after, (table, before, after)
        refused += 3
    return {"rewrites_refused": refused, "rows_unchanged": True}


def verify_rls_isolation(db, fixture):
    tenants = fixture["tenants"]
    reads = {}
    for label in ("a", "b", "unset"):
        tenant = tenants[label] if label in tenants else ""
        reads[label] = db.run(
            "SET ROLE uad_tenant_reader;\n"
            "SELECT set_config('uad.tenant_id', :'tenant', true) \\g /dev/null\n"
            "SELECT count(*) FROM user_data.observations;",
            single_transaction=True,
            tenant=tenant,
        )
    assert reads == fixture["rls_expectations"], reads
    error = db.expect_error(
        "SET ROLE uad_ingest_writer;\n"
        "SELECT set_config('uad.tenant_id', :'a', false) \\g /dev/null\n"
        "INSERT INTO user_data.observations (observation_id, tenant_id, device_id, envelope_id, "
        "source_id, source_record_id, observed_at, ingested_at, collector_version, schema_version, "
        "normalized_value) VALUES (gen_random_uuid(), :'b', :'device_b', gen_random_uuid(), "
        ":'source', 'cross-tenant', '2026-02-01T10:00:00Z', '2026-02-01T10:00:02Z', "
        "'boinc-passive-synthetic-1a', '1.0.0', '{}'::jsonb);",
        "42501",
        a=tenants["a"], b=tenants["b"], device_b=fixture["devices"]["b"],
        source=SOURCE_ID,
    )
    assert "tenant" in error.lower() or "policy" in error.lower() or "row-level" in error.lower(), error
    return {"reads": reads, "cross_tenant_write_refused": True}


def verify_negative_controls(db, fixture):
    tenants, devices = fixture["tenants"], fixture["devices"]
    baseline = db.run("SELECT count(*) FROM user_data.observations;")
    # Race rollback: an aborted transaction leaves no partial rows.
    fresh_envelope = "2b3c4d5e-0000-4000-8000-00000000109b"
    orphan_envelope = "00000000-0000-4000-8000-00000000109c"
    db.run(
        "BEGIN;\n"
        f"INSERT INTO user_data.raw_envelopes (envelope_id, tenant_id, device_id, source_id, "
        f"source_record_id, observed_at, ingested_at, collector_version, schema_version, raw_value, "
        f"payload_sha256) VALUES ('{fresh_envelope}', '{tenants['a']}', '{devices['a']}', '{SOURCE_ID}', "
        f"'rolled-back', '2026-02-01T10:00:00Z', '2026-02-01T10:00:02Z', "
        f"'boinc-passive-synthetic-1a', '1.0.0', '{RAW}'::jsonb, '{RAW_SHA}');\n"
        f"INSERT INTO user_data.observations (observation_id, tenant_id, device_id, envelope_id, "
        f"source_id, source_record_id, observed_at, ingested_at, collector_version, schema_version, "
        f"normalized_value) VALUES (gen_random_uuid(), '{tenants['a']}', '{devices['a']}', '{fresh_envelope}', "
        f"'{SOURCE_ID}', 'rolled-back', '2026-02-01T10:00:00Z', '2026-02-01T10:00:02Z', "
        f"'boinc-passive-synthetic-1a', '1.0.0', '{{}}'::jsonb);\n"
        "ROLLBACK;"
    )
    after_rollback = db.run("SELECT count(*) FROM user_data.observations;")
    assert after_rollback == baseline, (after_rollback, baseline)

    # Orphan negative control: unknown device -> foreign key violation.
    error = db.expect_error(
        f"INSERT INTO user_data.observations (observation_id, tenant_id, device_id, envelope_id, "
        f"source_id, source_record_id, observed_at, ingested_at, collector_version, schema_version, "
        f"normalized_value) VALUES (gen_random_uuid(), '{tenants['a']}', '00000000-0000-4000-8000-000000001085', "
        f"'{orphan_envelope}', '{SOURCE_ID}', 'orphan', '2026-02-01T10:00:00Z', '2026-02-01T10:00:02Z', "
        f"'boinc-passive-synthetic-1a', '1.0.0', '{{}}'::jsonb);",
        "23503",
    )
    assert "foreign key" in error.lower() or "violates" in error.lower(), error

    # Duplication negative control: same tenant+source+record twice -> unique violation.
    error = db.expect_error(
        f"INSERT INTO user_data.raw_envelopes (envelope_id, tenant_id, device_id, source_id, "
        f"source_record_id, observed_at, ingested_at, collector_version, schema_version, raw_value, "
        f"payload_sha256) VALUES (gen_random_uuid(), '{tenants['a']}', '{devices['a']}', '{SOURCE_ID}', "
        f"'consistency-a', '2026-02-01T10:00:00Z', '2026-02-01T10:00:02Z', "
        f"'boinc-passive-synthetic-1a', '1.0.0', '{RAW}'::jsonb, '{RAW_SHA}');",
        "23505",
    )
    assert "unique" in error.lower() or "duplicate" in error.lower(), error
    return {"race_rollback_clean": True, "orphan_refused": True, "duplicate_refused": True}


def run_live(admin, log=print):
    if int(admin.run("SHOW server_version_num;")) < 160000:
        raise SystemExit("consistency checks require PostgreSQL 16+")
    scratch = "uad_consistency_" + secrets.token_hex(4)
    admin.run(f'CREATE DATABASE "{scratch}";')
    db = admin.on(scratch)
    fixture = load()
    try:
        for path in STACK:
            db.run(path.read_text(), single_transaction=True)
        db.run(seed_sql(fixture), single_transaction=True)
        first = snapshot_state(db, fixture)
        boundaries = verify_boundaries(db, fixture)
        append_only = verify_append_only(db, fixture)
        rls = verify_rls_isolation(db, fixture)
        negatives = verify_negative_controls(db, fixture)

        for path in ROLLBACK_STACK:
            db.run(path.read_text(), single_transaction=True)
        schemas = db.run(
            "SELECT count(*) FROM pg_namespace WHERE nspname IN "
            "('user_data', 'hardware_catalog', 'software_catalog');"
        )
        assert schemas == "0", schemas

        for path in STACK:
            db.run(path.read_text(), single_transaction=True)
        db.run(seed_sql(fixture), single_transaction=True)
        second = snapshot_state(db, fixture)
        assert first == second, (first, second)

        report = {
            "server_version": int(admin.run("SHOW server_version_num;")),
            "snapshots_equal": True,
            "first_snapshot": first,
            "boundaries": boundaries,
            "append_only": append_only,
            "rls": rls,
            "negative_controls": negatives,
        }
        log(f"PASS consistency: {report}")
        return report
    finally:
        try:
            for path in ROLLBACK_STACK:
                db.run(path.read_text(), single_transaction=True)
        finally:
            admin.run(f'DROP DATABASE IF EXISTS "{scratch}";')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--live", action="store_true", help="run the live PostgreSQL checks")
    args = parser.parse_args(argv)

    problems = check_static(
        load(),
        Path(__file__).read_text(encoding="utf-8"),
        CONTRACT_PATH.read_text(encoding="utf-8") if CONTRACT_PATH.is_file() else "",
    )
    if problems:
        for problem in problems:
            print(f"static: {problem}", file=sys.stderr)
        return 1
    print("static: OK (snapshot, boundary, append-only, RLS, negative controls)")
    if args.live:
        admin = base.admin_from_env()
        if admin is None:
            print("live: skipped (set UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN)", file=sys.stderr)
            return 0
        run_live(admin)
    return 0


if __name__ == "__main__":
    sys.exit(main())
