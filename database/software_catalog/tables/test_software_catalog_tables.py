"""Tests for database/software_catalog/tables/software_catalog_tables.sql.

Static contract checks run everywhere. The live PostgreSQL test creates a
disposable scratch database and exercises alias/ecosystem distinctness,
version-scheme identity, package collision, multi-license evidence and the
unknown-license state; it skips cleanly when neither UAD_TEST_PG_CONTAINER
nor UAD_TEST_PG_DSN is set.
"""
from __future__ import annotations

import os
import re
from pathlib import Path
import secrets
import subprocess
import sys
from urllib.parse import urlsplit, urlunsplit

import pytest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE))

import software_catalog_tables as sct  # noqa: E402

SQL = sct.load_sql()
ROLLBACK = sct.load_rollback()
MIGRATION_0001 = (ROOT / "database" / "migrations" / "0001_three_schemas_and_rls.sql").read_text(
    encoding="utf-8"
)


def test_static_contract_checks_pass():
    assert sct.static_checks(SQL, ROLLBACK) == []


def test_tables_live_in_software_catalog_schema_only():
    assert re.findall(r"CREATE TABLE ([a-z_.]+)", SQL) == [
        f"software_catalog.{table}" for table in sct.TABLES
    ]


def test_no_forbidden_unit_identity_columns():
    for column in sct.FORBIDDEN_COLUMNS:
        assert not re.search(rf"^\s{{4}}{column}\s+(?:text|uuid|date|jsonb|timestamptz)", SQL, re.M)


def test_catalog_grants_stay_read_insert_update_only():
    assert "TO uad_sw_catalog_writer;" in SQL
    assert "TO uad_catalog_reader, uad_tenant_reader;" in SQL
    assert not re.search(r"GRANT\s+[^;]*\b(DELETE|TRUNCATE|ALL)\b", SQL)


def test_path_mapping_has_zero_top_level_db_dir():
    assert not (ROOT / "db").exists()


# --- live PostgreSQL --------------------------------------------------------
LIVE = os.environ.get("UAD_TEST_PG_CONTAINER") or os.environ.get("UAD_TEST_PG_DSN")


class Psql:
    def __init__(self, database=None, transaction=True):
        self.database, self.transaction = database, transaction

    def __call__(self, sql, ok=True, **variables):
        flags = ["-X", "-q", "-At", "-v", "ON_ERROR_STOP=1", "-v", "VERBOSITY=verbose"]
        if self.transaction:
            flags.append("--single-transaction")
        for name, value in variables.items():
            flags += ["-v", f"{name}={value}"]
        container = os.environ.get("UAD_TEST_PG_CONTAINER")
        if container:
            cmd = [
                "docker", "exec", "-i", container, "psql",
                "-U", os.environ.get("UAD_TEST_PG_USER", "postgres"),
                "-d", self.database or "postgres",
            ]
        else:
            dsn = os.environ["UAD_TEST_PG_DSN"]
            if self.database and dsn.startswith(("postgres://", "postgresql://")):
                parsed = urlsplit(dsn)
                dsn = urlunsplit((parsed.scheme, parsed.netloc, "/" + self.database, parsed.query, parsed.fragment))
            elif self.database:
                dsn = f"{dsn} dbname={self.database}"
            cmd = ["psql", "-d", dsn]
        result = subprocess.run(cmd + flags, input=sql, capture_output=True, text=True, timeout=120)
        assert (result.returncode == 0) == ok, result.stderr or result.stdout
        return result.stdout.strip() if ok else result.stderr


INSERT_PRODUCT = """
INSERT INTO software_catalog.software_products (publisher, product_name, family, source_id, source_record_id)
VALUES ('SyntheticPub', 'SyntheticProduct', NULL, 'synthetic-source', 'sc-0001');"""

INSERT_ALIAS = """
INSERT INTO software_catalog.software_product_aliases (product_id, ecosystem, alias)
SELECT product_id, :'ecosystem', :'alias' FROM software_catalog.software_products LIMIT 1;"""

INSERT_EDITION = """
INSERT INTO software_catalog.software_editions (product_id, edition_name, source_id, source_record_id)
SELECT product_id, 'community', 'synthetic-source', 'sc-0002'
  FROM software_catalog.software_products LIMIT 1;"""

INSERT_RELEASE = """
INSERT INTO software_catalog.software_release_versions
    (edition_id, version, version_scheme, build, source_id, source_record_id)
SELECT edition_id, :'version', :'scheme', :'build', 'synthetic-source', :'record'
  FROM software_catalog.software_editions LIMIT 1;"""

INSERT_PACKAGE = """
INSERT INTO software_catalog.software_packages
    (release_id, package_type, name, version, canonical_purl, source_id, source_record_id)
SELECT release_id, 'generic', 'synthpkg', '1.0.0', :'purl', 'synthetic-source', :'record'
  FROM software_catalog.software_release_versions LIMIT 1;"""

INSERT_UNKNOWN_LICENSE = """
INSERT INTO software_catalog.software_release_licenses
    (release_id, license_id, license_expression, license_state, evidence_source_id, evidence_source_record_id)
SELECT release_id, NULL, NULL, 'unknown', 'synthetic-source', 'sc-0009'
  FROM software_catalog.software_release_versions LIMIT 1;"""

INSERT_DECLARED_LICENSE = """
INSERT INTO software_catalog.software_licenses (spdx_id, name) VALUES (:'spdx', :'license_name') ON CONFLICT DO NOTHING;
INSERT INTO software_catalog.software_release_licenses
    (release_id, license_id, license_expression, license_state, evidence_source_id, evidence_source_record_id)
SELECT r.release_id, l.license_id, :'spdx', 'declared', 'synthetic-source', :'record'
  FROM software_catalog.software_release_versions r, software_catalog.software_licenses l
 WHERE l.spdx_id = :'spdx' LIMIT 1;"""

TABLE_COUNT = (
    "SELECT count(*) FROM pg_tables WHERE schemaname = 'software_catalog' AND tablename = ANY(string_to_array(:'s', ','));"
)
TABLES_CSV = ",".join(sct.TABLES)


@pytest.mark.skipif(
    not LIVE, reason="live PostgreSQL not configured: set UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN"
)
def test_live_postgres():
    admin = Psql(transaction=False)
    assert int(admin("SHOW server_version_num;")) >= 160000
    scratch = "uad_sw_cat_" + secrets.token_hex(4)
    admin(f'CREATE DATABASE "{scratch}";')
    db = Psql(scratch)
    try:
        db(MIGRATION_0001)
        db(SQL)
        assert db(TABLE_COUNT, s=TABLES_CSV) == str(len(sct.TABLES))

        db(INSERT_PRODUCT)

        # Alias/ecosystem semantics stay distinct: same string, two ecosystems.
        db(INSERT_ALIAS, ecosystem="debian", alias="synth")
        db(INSERT_ALIAS, ecosystem="rpm", alias="synth")
        assert db("SELECT count(*) FROM software_catalog.software_product_aliases;") == "2"

        db(INSERT_EDITION)

        # Version scheme is part of release identity.
        db(INSERT_RELEASE, version="2026.01", scheme="calver", build=None, record="sc-0003")
        db(INSERT_RELEASE, version="2026.01", scheme="custom", build=None, record="sc-0004")
        assert db("SELECT count(*) FROM software_catalog.software_release_versions;") == "2"
        assert "23505" in db(
            INSERT_RELEASE, ok=False, version="2026.01", scheme="calver", build=None, record="sc-0005"
        )

        # Synthetic package collision on canonical PURL is blocked.
        db(INSERT_PACKAGE, purl="pkg:generic/synthpkg@1.0.0", record="sc-0006")
        assert "23505" in db(
            INSERT_PACKAGE, ok=False, purl="pkg:generic/synthpkg@1.0.0", record="sc-0007"
        )

        # Unit data never enters catalog qualifiers.
        assert "23514" in db(
            """
            INSERT INTO software_catalog.software_packages
                (release_id, package_type, name, version, qualifiers, canonical_purl, source_id, source_record_id)
            SELECT release_id, 'generic', 'leaky', '1.0.0',
                   '{"serial_number": "SYNTH-1"}'::jsonb, 'pkg:generic/leaky@1.0.0',
                   'synthetic-source', 'sc-0008'
              FROM software_catalog.software_release_versions LIMIT 1;""",
            ok=False,
        )

        # Unknown license is a valid unresolved state.
        db(INSERT_UNKNOWN_LICENSE)
        assert db(
            "SELECT count(*) FROM software_catalog.software_release_licenses WHERE license_state = 'unknown';"
        ) == "1"

        # Multi-license evidence: several declared rows per release.
        db(INSERT_DECLARED_LICENSE, spdx="MIT", license_name="MIT License", record="sc-0010")
        db(INSERT_DECLARED_LICENSE, spdx="Apache-2.0", license_name="Apache License 2.0", record="sc-0011")
        assert db(
            "SELECT count(*) FROM software_catalog.software_release_licenses WHERE license_state = 'declared';"
        ) == "2"

        db(ROLLBACK)
        assert db(TABLE_COUNT, s=TABLES_CSV) == "0"
    finally:
        try:
            db(ROLLBACK)
        finally:
            admin(f'DROP DATABASE IF EXISTS "{scratch}";')
