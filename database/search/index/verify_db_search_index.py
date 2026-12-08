#!/usr/bin/env python3
"""Verify the data-plane-scoped search indexes (UAD-E14-WP11-T01, #1024)
statically, or live on a disposable PostgreSQL 16+ database.

Static checks never run SQL: they verify the index inventory per data plane,
tenant-scoped leading columns on user_data indexes, untouched RLS, the
rollback, and the normalization golden cases against a Python mirror.
The live check applies the full database stack, confirms the golden
normalization outputs in SQL, and proves tenant isolation plus vendor and
package alias matching through the trigram indexes.
"""
import argparse
import importlib.util
import json
import re
import secrets
import unicodedata
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
FORWARD = HERE / "search_index.sql"
ROLLBACK = HERE / "search_index_rollback.sql"
FIXTURE_PATH = HERE / "fixtures" / "normalization-cases.json"

STACK = (
    ROOT / "database/architecture/storage/storage.sql",
    ROOT / "database/user_data/tables/user_data_tables.sql",
    ROOT / "database/hardware_catalog/tables/hardware_catalog_tables.sql",
    ROOT / "database/software_catalog/tables/software_catalog_tables.sql",
    ROOT / "database/indexing/access/indexes.sql",
)

_spec = importlib.util.spec_from_file_location(
    "verify_storage_base", ROOT / "database/architecture/storage/verify_storage.py"
)
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)

#: index name -> (schema, table) that the forward DDL must create.
EXPECTED_INDEXES = {
    "vendors_search_trgm": ("hardware_catalog", "vendors"),
    "products_search_trgm": ("hardware_catalog", "products"),
    "aliases_search_trgm": ("hardware_catalog", "aliases"),
    "identifiers_search_identifier_idx": ("hardware_catalog", "identifiers"),
    "software_products_search_trgm": ("software_catalog", "software_products"),
    "software_product_aliases_search_trgm": ("software_catalog", "software_product_aliases"),
    "software_packages_search_trgm": ("software_catalog", "software_packages"),
    "software_packages_search_identifier_idx": ("software_catalog", "software_packages"),
    "device_identifiers_search_trgm": ("user_data", "device_identifiers"),
    "software_installations_search_trgm": ("user_data", "software_installations"),
    "device_variables_search_identifier_idx": ("user_data", "device_variables"),
}

#: The three user_data indexes must lead with tenant_id and stay on RLS tables.
USER_DATA_INDEXES = {
    "device_identifiers_search_trgm",
    "software_installations_search_trgm",
    "device_variables_search_identifier_idx",
}

ASCII_PUNCT_OR_SPACE = re.compile(r"[\x21-\x2F\x3A-\x40\x5B-\x60\x7B-\x7E\x20]+")


def load(path=FIXTURE_PATH):
    return json.loads(Path(path).read_text())


def normalize_search_text_py(value: str) -> str:
    """Python mirror of the SQL normalization: NFKC, ASCII-only lowercasing,
    punctuation/whitespace collapsed to single spaces, trimmed."""
    normalized = unicodedata.normalize("NFKC", value)
    folded = "".join(
        chr(ord(char) + 32) if "A" <= char <= "Z" else char for char in normalized
    )
    return ASCII_PUNCT_OR_SPACE.sub(" ", folded).strip()


def indexes_in(sql):
    return re.findall(r"^CREATE INDEX (\w+)\s+ON\s+(\w+)\.(\w+)", re.sub(r"--[^\n]*", "", sql), re.M)


def check_static(forward_sql, rollback_sql, fixture):
    problems = []
    statements = re.sub(r"--[^\n]*", "", forward_sql)
    for extension in ("pg_trgm", "btree_gin"):
        if f"CREATE EXTENSION IF NOT EXISTS {extension};" not in statements:
            problems.append(f"missing CREATE EXTENSION {extension}")
    for schema in ("hardware_catalog", "software_catalog", "user_data"):
        if f"CREATE FUNCTION {schema}.normalize_search_text(input text) RETURNS text" not in statements:
            problems.append(f"missing normalization function in {schema}")

    created = indexes_in(forward_sql)
    for name, (schema, table) in EXPECTED_INDEXES.items():
        if (name, schema, table) not in created:
            problems.append(f"missing index {name} on {schema}.{table}")
    created_names = sorted(name for name, _, _ in created)
    if created_names != sorted(EXPECTED_INDEXES):
        problems.append(f"unexpected index set: {created_names}")

    for name, schema, table in created:
        if name in USER_DATA_INDEXES:
            scoped = re.search(
                rf"CREATE INDEX {name}\s+ON\s+{schema}\.{table}\s*(?:USING\s+\w+\s*)?\(\s*tenant_id",
                forward_sql,
            )
            if not scoped:
                problems.append(f"user_data index {name} must lead with tenant_id")
        else:
            if schema == "user_data" or "tenant_id" in forward_sql.split(f"CREATE INDEX {name}")[1].split(";")[0]:
                problems.append(f"catalog index {name} must not touch user_data")

    for banned in ("DISABLE ROW LEVEL SECURITY", "DROP POLICY", "FORCE ROW LEVEL SECURITY"):
        if banned in statements:
            problems.append(f"search DDL must not alter RLS ({banned})")

    for name in EXPECTED_INDEXES:
        if f"DROP INDEX IF EXISTS {EXPECTED_INDEXES[name][0]}.{name};" not in rollback_sql:
            problems.append(f"rollback does not drop {name}")
    for schema in ("hardware_catalog", "software_catalog", "user_data"):
        if f"DROP FUNCTION IF EXISTS {schema}.normalize_search_text(text);" not in rollback_sql:
            problems.append(f"rollback does not drop {schema}.normalize_search_text")

    for case in fixture["cases"]:
        actual = normalize_search_text_py(case["input"])
        if actual != case["expected"]:
            problems.append(
                f"{case['case_id']}: python mirror {actual!r} != expected {case['expected']!r}"
            )
    return problems


NORMALIZE_SQL = (
    "SELECT hardware_catalog.normalize_search_text(:'input'), "
    "software_catalog.normalize_search_text(:'input'), "
    "user_data.normalize_search_text(:'input');"
)

TENANT_INSERT = """
INSERT INTO user_data.tenants (tenant_id) VALUES (:'tenant_a'), (:'tenant_b');
INSERT INTO user_data.devices (device_id, tenant_id)
VALUES (:'device_a', :'tenant_a'), (:'device_b', :'tenant_b');
INSERT INTO user_data.device_identifiers (tenant_id, device_id, namespace, identifier, source_id, first_seen_at)
VALUES (:'tenant_a', :'device_a', 'boinc', 'Shared-Token 42', :'source_id', now()),
       (:'tenant_b', :'device_b', 'boinc', 'Shared-Token 42', :'source_id', now());
"""

TENANT_SEARCH = """
SET LOCAL ROLE uad_tenant_reader;
SELECT set_config('uad.tenant_id', :'tenant', true) \\g /dev/null
SELECT count(*) FROM user_data.device_identifiers
 WHERE user_data.normalize_search_text(identifier) LIKE '%token 42%';"""

VENDOR_INSERT = """
INSERT INTO hardware_catalog.vendors (vendor_id, name, evidence)
VALUES ('uad-hw-ven:search', 'C++ Builder', :'evidence');
SELECT count(*) FROM hardware_catalog.vendors
 WHERE hardware_catalog.normalize_search_text(name) LIKE '%c builder%';"""

PACKAGE_INSERT = """
INSERT INTO software_catalog.software_products
    (publisher, product_name, source_id, source_record_id)
VALUES ('SyntheticPub', 'SearchProduct', 'synthetic-source', 'search-0001');
INSERT INTO software_catalog.software_editions
    (product_id, edition_name, source_id, source_record_id)
SELECT product_id, 'community', 'synthetic-source', 'search-0002'
  FROM software_catalog.software_products WHERE product_name = 'SearchProduct';
INSERT INTO software_catalog.software_release_versions
    (edition_id, version, version_scheme, source_id, source_record_id)
SELECT edition_id, '1.0.0', 'semver', 'synthetic-source', 'search-0003'
  FROM software_catalog.software_editions WHERE edition_name = 'community';
INSERT INTO software_catalog.software_packages
    (release_id, package_type, name, version, canonical_purl, source_id, source_record_id)
SELECT release_id, 'generic', 'C++ Toolkit', '1.0.0', 'pkg:generic/cpp-toolkit@1.0.0',
       'synthetic-source', 'search-0004'
  FROM software_catalog.software_release_versions WHERE version = '1.0.0';
SELECT count(*) FROM software_catalog.software_packages
 WHERE software_catalog.normalize_search_text(name) LIKE '%c toolkit%';"""

EVIDENCE = (
    '[{"kind": "vendor_page", "source": "synthetic", "rights": "synthetic", '
    '"retrieved_at": "2026-01-01T00:00:00Z"}]'
)

TENANT_A = "0d1a5d43-6c4e-4f41-9a55-1f6f0e5a0001"
TENANT_B = "0d1a5d43-6c4e-4f41-9a55-1f6f0e5a0002"
DEVICE_A = "5f1c9a4f-3d2e-4f60-9b0c-1d2e3f40000a"
DEVICE_B = "5f1c9a4f-3d2e-4f60-9b0c-1d2e3f40000b"
SOURCE_ID = "b418a908-a91a-4e19-aea9-6313375a8a53"


def run_live(admin, log=print):
    if int(admin.run("SHOW server_version_num;")) < 160000:
        raise SystemExit("search indexes require PostgreSQL 16+")
    scratch = "uad_search_" + secrets.token_hex(4)
    admin.run(f'CREATE DATABASE "{scratch}";')
    db = admin.on(scratch)
    try:
        for path in STACK:
            db.run(path.read_text(), single_transaction=True)
        db.run(FORWARD.read_text(), single_transaction=True)
        db.run(ROLLBACK.read_text(), single_transaction=True)
        db.run(FORWARD.read_text(), single_transaction=True)

        extension_count = db.run(
            "SELECT count(*) FROM pg_extension WHERE extname IN ('pg_trgm', 'btree_gin');"
        )
        assert extension_count == "2", f"extensions missing: {extension_count}"

        fixture = load()
        for case in fixture["cases"]:
            row = db.run(NORMALIZE_SQL, input=case["input"])
            outputs = row.split("|")
            for output in outputs:
                assert output == case["expected"], (case["case_id"], output, case["expected"])

        db.run(
            TENANT_INSERT,
            tenant_a=TENANT_A, tenant_b=TENANT_B, device_a=DEVICE_A, device_b=DEVICE_B,
            source_id=SOURCE_ID,
        )
        count_a = db.run(TENANT_SEARCH, single_transaction=True, tenant=TENANT_A)
        count_b = db.run(TENANT_SEARCH, single_transaction=True, tenant=TENANT_B)
        count_none = db.run(TENANT_SEARCH, single_transaction=True, tenant="")
        assert (count_a, count_b, count_none) == ("1", "1", "0"), (count_a, count_b, count_none)

        vendor_match = db.run(VENDOR_INSERT, evidence=EVIDENCE)
        assert vendor_match == "1", vendor_match

        package_match = db.run(PACKAGE_INSERT)
        assert package_match == "1", package_match

        created = db.run(
            "SELECT indexname FROM pg_indexes WHERE schemaname IN "
            "('user_data', 'hardware_catalog', 'software_catalog') "
            "AND indexname LIKE '%search%';"
        ).split()
        report = {
            "server_version": int(admin.run("SHOW server_version_num;")),
            "normalization_checked": len(fixture["cases"]),
            "tenant_isolation": {"a": count_a, "b": count_b, "unset": count_none},
            "vendor_match": vendor_match,
            "package_match": package_match,
            "new_indexes": sorted(EXPECTED_INDEXES),
            "created_search_indexes": sorted(created),
        }
        log(f"PASS search indexes: {report}")
        return report
    finally:
        try:
            db.run(ROLLBACK.read_text(), single_transaction=True)
        finally:
            admin.run(f'DROP DATABASE IF EXISTS "{scratch}";')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--live", action="store_true", help="run the live PostgreSQL checks")
    args = parser.parse_args(argv)

    forward = FORWARD.read_text()
    rollback = ROLLBACK.read_text()
    problems = check_static(forward, rollback, load())
    if problems:
        for problem in problems:
            print(f"static: {problem}", file=sys.stderr)
        return 1
    print(f"static: OK ({len(EXPECTED_INDEXES)} indexes, {len(load()['cases'])} normalization cases)")
    if args.live:
        admin = base.admin_from_env()
        if admin is None:
            print("live: skipped (set UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN)", file=sys.stderr)
            return 0
        run_live(admin)
    return 0


if __name__ == "__main__":
    sys.exit(main())
