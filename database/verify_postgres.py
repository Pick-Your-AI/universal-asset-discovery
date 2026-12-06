#!/usr/bin/env python3
"""Verify migration 0001 statically, or live on a disposable PostgreSQL 16+.

Live mode needs one of:
  UAD_TEST_PG_CONTAINER  name of a running postgres container; the script
                         uses `docker exec -i <name> psql` as UAD_TEST_PG_USER
                         (default: postgres).
  UAD_TEST_PG_DSN        libpq DSN of a superuser connection; the script uses
                         the host's psql.

Live mode creates a scratch database, applies 0001, rolls it back, applies it
again, inserts the synthetic BOINC observation from
tests/fixtures/observations/dual-source.json, checks tenant isolation, the
catalog unit-data CHECK and the readback, then rolls back and drops the
scratch database. The 0001 roles are cluster-wide: use a disposable server.

--check-sql-only runs the static checks only and needs no server.
Standard library only (Python 3.12+).
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
from urllib.parse import urlsplit, urlunsplit

ROOT = Path(__file__).resolve().parents[1]
MIGRATIONS = ROOT / "database" / "migrations"
FORWARD = MIGRATIONS / "0001_three_schemas_and_rls.sql"
ROLLBACK = MIGRATIONS / "0001_rollback.sql"
FIXTURE = ROOT / "tests" / "fixtures" / "observations" / "dual-source.json"

SCHEMAS = ("user_data", "hardware_catalog", "software_catalog")
ROLES = ("uad_ingest_writer", "uad_tenant_reader", "uad_raw_envelope_reader",
         "uad_hw_catalog_writer", "uad_sw_catalog_writer", "uad_catalog_reader")
FORBIDDEN_CATALOG_KEYS = ("serial_number", "device_id", "tenant_id", "raw_payload")
CATALOG_CHECKS = {"hardware_catalog.hardware_products": "hardware_products_no_unit_data",
                  "software_catalog.software_releases": "software_releases_no_unit_data"}
CATALOG_WRITERS = {"uad_hw_catalog_writer", "uad_sw_catalog_writer", "uad_catalog_reader"}

# Synthetic tenants; they are not in the fixture because the envelope has no tenant.
TENANT_A = "0d1a5d43-6c4e-4f41-9a55-1f6f0e5a0001"
TENANT_B = "0d1a5d43-6c4e-4f41-9a55-1f6f0e5a0002"
ENVELOPE_ID = "6a0b8f3e-2c1d-4e5f-8a9b-0c1d2e3f0001"
HW_PRODUCT_ID = "7b1c9a4f-3d2e-4f60-9b0c-1d2e3f400001"


# ---------------------------------------------------------------------------
# Static checks
# ---------------------------------------------------------------------------
def _strip_comments(sql):
    return re.sub(r"--[^\n]*", "", sql)


def check_sql(forward_sql, rollback_sql):
    """Return a list of problems in the migration texts (empty means pass)."""
    problems = []
    fwd = _strip_comments(forward_sql)
    back = _strip_comments(rollback_sql)

    created = re.findall(r"CREATE\s+SCHEMA\s+(?:IF\s+NOT\s+EXISTS\s+)?(\w+)", fwd, re.I)
    if sorted(created) != sorted(SCHEMAS):
        problems.append(f"forward must create exactly {SCHEMAS}, found {created}")
    if re.search(r"\bdb/", forward_sql + rollback_sql):
        problems.append("migrations reference a db/ path; use database/")

    user_tables = re.findall(r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?user_data\.(\w+)", fwd, re.I)
    if "raw_envelopes" not in user_tables:
        problems.append("user_data.raw_envelopes is missing")
    for table in user_tables:
        for clause in ("ENABLE", "FORCE"):
            if not re.search(rf"ALTER\s+TABLE\s+user_data\.{table}\s+{clause}\s+ROW\s+LEVEL\s+SECURITY", fwd, re.I):
                problems.append(f"user_data.{table} lacks {clause} ROW LEVEL SECURITY")
        if not re.search(rf"CREATE\s+POLICY\s+\w+\s+ON\s+user_data\.{table}\b", fwd, re.I):
            problems.append(f"user_data.{table} has no policy")

    for table, constraint in CATALOG_CHECKS.items():
        body = re.search(rf"CREATE\s+TABLE\s+{re.escape(table)}\s*\((.*?)\n\);", fwd, re.I | re.S)
        if not body:
            problems.append(f"{table} is missing")
            continue
        check = re.search(rf"CONSTRAINT\s+{constraint}\s+CHECK\s*\((.*?)\)\s*\)?\s*(?:,|$)", body.group(1), re.I | re.S)
        if not check:
            problems.append(f"{table} lacks CHECK {constraint}")
            continue
        for key in FORBIDDEN_CATALOG_KEYS:
            if key not in check.group(1):
                problems.append(f"{table} CHECK {constraint} does not block {key}")

    for grant in re.findall(r"GRANT\s+[^;]*;", fwd, re.I | re.S):
        roles = set(re.findall(r"\buad_\w+", grant.split(" TO ")[-1]))
        if "user_data" in grant and roles & CATALOG_WRITERS:
            problems.append(f"catalog role granted user_data access: {' '.join(grant.split())}")
        if "raw_envelopes" in grant and "uad_tenant_reader" in roles:
            problems.append("uad_tenant_reader is granted raw_envelopes")
    if re.search(r"GRANT\s+[^;]*\bALL\b", fwd, re.I):
        problems.append("forward uses GRANT ALL")
    if re.search(r"\bBYPASSRLS\b|\bSUPERUSER\b", fwd, re.I):
        problems.append("forward grants BYPASSRLS or SUPERUSER")

    for role in ROLES:
        if f"'{role}'" not in fwd:
            problems.append(f"forward does not create role {role}")
        if f"'{role}'" not in back:
            problems.append(f"rollback does not drop role {role}")
    for schema in SCHEMAS:
        if not re.search(rf"DROP\s+SCHEMA\s+IF\s+EXISTS\s+{schema}\s+CASCADE", back, re.I):
            problems.append(f"rollback does not drop schema {schema}")
    return problems


# ---------------------------------------------------------------------------
# Live checks through psql
# ---------------------------------------------------------------------------
class SqlError(Exception):
    pass


class Psql:
    """Runs psql through docker exec or the host's psql against one database."""

    def __init__(self, container=None, dsn=None, user="postgres", database="postgres"):
        self.container, self.dsn, self.user, self.database = container, dsn, user, database

    def on(self, database):
        return Psql(self.container, self.dsn, self.user, database)

    def _command(self, variables):
        flags = ["-X", "-q", "-At", "-v", "ON_ERROR_STOP=1", "-v", "VERBOSITY=verbose"]
        for name, value in variables.items():
            flags += ["-v", f"{name}={value}"]
        if self.container:
            return ["docker", "exec", "-i", self.container, "psql", "-U", self.user, "-d", self.database, *flags]
        return ["psql", "-d", _dsn_for(self.dsn, self.database), *flags]

    def run(self, sql, single_transaction=False, **variables):
        cmd = self._command(variables)
        if single_transaction:
            cmd.append("--single-transaction")
        result = subprocess.run(cmd, input=sql, capture_output=True, text=True, timeout=120)
        if result.returncode != 0:
            raise SqlError(result.stderr.strip() or f"psql exited {result.returncode}")
        return result.stdout.strip()

    def expect_error(self, sql, sqlstate, **variables):
        try:
            self.run(sql, **variables)
        except SqlError as error:
            if sqlstate not in str(error):
                raise AssertionError(f"expected SQLSTATE {sqlstate}, got: {error}") from None
            return str(error)
        raise AssertionError(f"expected SQLSTATE {sqlstate}, but the statement succeeded")


def _dsn_for(dsn, database):
    if database is None:
        return dsn
    if dsn.startswith(("postgres://", "postgresql://")):
        parts = urlsplit(dsn)
        return urlunsplit((parts.scheme, parts.netloc, "/" + database, parts.query, parts.fragment))
    return f"{dsn} dbname={database}"  # libpq takes the last value of a repeated key


def _state(db):
    schemas = db.run("SELECT count(*) FROM pg_namespace WHERE nspname = ANY(string_to_array(:'s', ','));",
                     s=",".join(SCHEMAS))
    roles = db.run("SELECT count(*) FROM pg_roles WHERE rolname = ANY(string_to_array(:'r', ','));",
                   r=",".join(ROLES))
    return int(schemas), int(roles)


def _boinc_fixture():
    records = json.loads(FIXTURE.read_text())
    matches = [r for r in records if r["source_record_id"] == "synthetic-boinc-cpu-observation"]
    if len(matches) != 1:
        raise AssertionError("dual-source.json must hold exactly one synthetic BOINC observation")
    return matches[0]


INSERT_OBSERVATION = """
SET ROLE uad_ingest_writer;
SELECT set_config('uad.tenant_id', :'tenant', false);
INSERT INTO user_data.devices (device_id, tenant_id) VALUES (:'device_id', :'tenant');
INSERT INTO user_data.raw_envelopes (envelope_id, tenant_id, device_id, source_id, source_record_id,
    observed_at, ingested_at, collector_version, schema_version, raw_value, payload_sha256)
VALUES (:'envelope_id', :'tenant', :'device_id', :'source_id', :'source_record_id',
    :'observed_at', :'ingested_at', :'collector_version', :'schema_version', :'raw_value', :'sha');
INSERT INTO user_data.observations (observation_id, tenant_id, device_id, envelope_id, source_id,
    source_record_id, observed_at, ingested_at, collector_version, schema_version, normalized_value,
    catalog_id, match_confidence, quality_state, quality_reasons)
VALUES (:'observation_id', :'tenant', :'device_id', :'envelope_id', :'source_id', :'source_record_id',
    :'observed_at', :'ingested_at', :'collector_version', :'schema_version', :'normalized_value',
    NULLIF(:'catalog_id', '')::uuid, NULLIF(:'match_confidence', '')::numeric,
    NULLIF(:'quality_state', ''), ARRAY(SELECT jsonb_array_elements_text(:'quality_reasons'::jsonb)));
"""

READ_OBSERVATIONS = """
SET ROLE uad_tenant_reader;
SELECT set_config('uad.tenant_id', :'tenant', false) \\g /dev/null
SELECT coalesce(json_agg(json_build_object(
    'observation_id', observation_id, 'source_id', source_id, 'source_record_id', source_record_id,
    'device_id', device_id,
    'observed_at', to_char(observed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
    'ingested_at', to_char(ingested_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
    'collector_version', collector_version, 'schema_version', schema_version,
    'normalized_value', normalized_value, 'catalog_id', catalog_id,
    'match_confidence', match_confidence,
    'quality', json_build_object('state', quality_state, 'reasons', quality_reasons))), '[]')
FROM user_data.observations;
"""


def run_live(admin, log=print):
    """Run every live check against a scratch database; raise on any failure."""
    version = int(admin.run("SHOW server_version_num;"))
    if version < 160000:
        raise AssertionError(f"PostgreSQL 16 or later required, server is {version}")
    log(f"server_version_num {version}")
    if admin.run("SELECT rolsuper FROM pg_roles WHERE rolname = current_user;") != "t":
        raise AssertionError("live checks need a superuser connection")

    scratch = "uad_verify_" + secrets.token_hex(4)
    admin.run(f'CREATE DATABASE "{scratch}";')
    db = admin.on(scratch)
    try:
        forward, rollback = FORWARD.read_text(), ROLLBACK.read_text()
        db.run(forward, single_transaction=True)
        assert _state(db) == (3, len(ROLES)), f"after apply: {_state(db)}"
        db.run(rollback, single_transaction=True)
        assert _state(db) == (0, 0), f"after rollback: {_state(db)}"
        db.run(forward, single_transaction=True)
        assert _state(db) == (3, len(ROLES)), f"after reapply: {_state(db)}"
        log("PASS apply, rollback and reapply")

        record = _boinc_fixture()
        db.run("INSERT INTO user_data.tenants (tenant_id) VALUES (:'a'), (:'b');", a=TENANT_A, b=TENANT_B)
        raw = json.dumps(record["raw_value"], sort_keys=True, separators=(",", ":"))
        db.run(INSERT_OBSERVATION, tenant=TENANT_A, envelope_id=ENVELOPE_ID,
               observation_id=record["observation_id"],
               device_id=record["device_id"], source_id=record["source_id"],
               source_record_id=record["source_record_id"], observed_at=record["observed_at"],
               ingested_at=record["ingested_at"], collector_version=record["collector_version"],
               schema_version=record["schema_version"], raw_value=raw,
               sha=hashlib.sha256(raw.encode()).hexdigest(),
               normalized_value=json.dumps(record["normalized_value"]),
               catalog_id=record["catalog_id"] or "",
               match_confidence="" if record["match_confidence"] is None else record["match_confidence"],
               quality_state=record.get("quality", {}).get("state", ""),
               quality_reasons=json.dumps(record.get("quality", {}).get("reasons", [])))
        log("PASS insert synthetic BOINC observation as uad_ingest_writer")

        db.expect_error("SET ROLE uad_ingest_writer;\n"
                        "SELECT set_config('uad.tenant_id', :'b', false);\n"
                        "INSERT INTO user_data.devices (device_id, tenant_id) VALUES (gen_random_uuid(), :'a');",
                        "42501", a=TENANT_A, b=TENANT_B)
        log("PASS ingest writer cannot write a row for another tenant")

        own = json.loads(db.run(READ_OBSERVATIONS, tenant=TENANT_A))
        other = json.loads(db.run(READ_OBSERVATIONS, tenant=TENANT_B))
        unset = json.loads(db.run(READ_OBSERVATIONS, tenant=""))
        assert len(own) == 1, f"tenant A sees {len(own)} observations"
        assert other == [], f"tenant B sees tenant A rows: {other}"
        assert unset == [], f"unset tenant sees rows: {unset}"
        log("PASS RLS: uad_tenant_reader in tenant B and with no tenant sees 0 rows of tenant A")

        db.expect_error("SET ROLE uad_tenant_reader;\nSELECT count(*) FROM user_data.raw_envelopes;", "42501")
        log("PASS uad_tenant_reader is denied user_data.raw_envelopes")

        got = own[0]
        for key in ("observation_id", "source_id", "source_record_id", "device_id", "observed_at",
                    "ingested_at", "collector_version", "schema_version", "normalized_value",
                    "catalog_id", "match_confidence", "quality"):
            assert got[key] == record[key], f"readback {key}: {got[key]!r} != {record[key]!r}"
        raw_back = db.run("SET ROLE uad_raw_envelope_reader;\n"
                          "SELECT set_config('uad.tenant_id', :'a', false) \\g /dev/null\n"
                          "SELECT raw_value FROM user_data.raw_envelopes;", a=TENANT_A)
        assert json.loads(raw_back) == record["raw_value"], f"raw readback: {raw_back}"
        log("PASS readback matches the fixture (observation and raw envelope)")

        db.run("SET ROLE uad_hw_catalog_writer;\n"
               "INSERT INTO hardware_catalog.hardware_products (product_id, manufacturer, model_name, specs) "
               "VALUES (:'id', 'Example Manufacturer', 'Example CPU A', '{\"logical_processors\": 8}');",
               id=HW_PRODUCT_ID)
        for specs in ('{"serial_number": "SYNTHETIC-0001"}', '{"unit": {"serial_number": "SYNTHETIC-0002"}}'):
            error = db.expect_error("SET ROLE uad_hw_catalog_writer;\n"
                                    "INSERT INTO hardware_catalog.hardware_products "
                                    "(product_id, manufacturer, model_name, specs) "
                                    "VALUES (gen_random_uuid(), 'Example Manufacturer', 'Example CPU B', :'specs');",
                                    "23514", specs=specs)
            assert "hardware_products_no_unit_data" in error, error
        for key in FORBIDDEN_CATALOG_KEYS:
            error = db.expect_error("SET ROLE uad_sw_catalog_writer;\n"
                                    "INSERT INTO software_catalog.software_releases "
                                    "(release_id, publisher, product_name, version, metadata) "
                                    "VALUES (gen_random_uuid(), 'Example Publisher', 'Example App', '1.0', "
                                    "jsonb_build_object(:'key', 'x'));", "23514", key=key)
            assert "software_releases_no_unit_data" in error, error
        db.expect_error("SET ROLE uad_hw_catalog_writer;\nSELECT count(*) FROM user_data.observations;", "42501")
        log("PASS catalog CHECK rejects unit data; catalog writer is denied user_data")
    finally:
        try:
            db.run(ROLLBACK.read_text(), single_transaction=True)
        finally:
            admin.run(f'DROP DATABASE IF EXISTS "{scratch}";')
    log(f"PASS cleanup: rolled back and dropped {scratch}")


def admin_from_env():
    container = os.environ.get("UAD_TEST_PG_CONTAINER")
    dsn = os.environ.get("UAD_TEST_PG_DSN")
    if container:
        return Psql(container=container, user=os.environ.get("UAD_TEST_PG_USER", "postgres"))
    if dsn:
        return Psql(dsn=dsn, database=None)
    return None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check-sql-only", action="store_true", help="run static checks only; no server")
    args = parser.parse_args(argv)

    problems = check_sql(FORWARD.read_text(), ROLLBACK.read_text())
    for problem in problems:
        print(f"FAIL static: {problem}")
    if problems:
        return 1
    print("PASS static SQL checks")
    if args.check_sql_only:
        print("SKIP live checks (--check-sql-only)")
        return 0

    admin = admin_from_env()
    if admin is None:
        print("ERROR set UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN, or pass --check-sql-only", file=sys.stderr)
        return 2
    try:
        run_live(admin)
    except (AssertionError, SqlError, subprocess.SubprocessError, OSError) as error:
        print(f"FAIL live: {error}")
        return 1
    print("PASS live checks")
    return 0


if __name__ == "__main__":
    sys.exit(main())
