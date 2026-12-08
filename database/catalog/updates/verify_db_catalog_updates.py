#!/usr/bin/env python3
"""Verify controlled catalog update staging (UAD-E14-WP13-T01, #1026)
statically, or live on a disposable PostgreSQL 16+ database.

Static checks never run SQL: staging/history tables per catalog schema,
provenance and unit-data guards, append-only promotion history, fail-closed
conflict semantics in the DDL text, isolation from user_data, grants and the
rollback, plus fixture well-formedness. The live check applies the full
database stack and replays the synthetic scenarios: approved promotion,
conflicting claims (source-tagged, promotion refused), rejected-not-approved,
rejected-unverified and a software promotion — all in one transaction each,
with rollback and reapply proving reproducibility.
"""
import argparse
import importlib.util
import json
import re
import secrets
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
FORWARD = HERE / "catalog_updates.sql"
ROLLBACK = HERE / "catalog_updates_rollback.sql"
FIXTURE_PATH = HERE / "fixtures" / "update-cases.json"

STACK = (
    ROOT / "database/architecture/storage/storage.sql",
    ROOT / "database/user_data/tables/user_data_tables.sql",
    ROOT / "database/hardware_catalog/tables/hardware_catalog_tables.sql",
    ROOT / "database/software_catalog/tables/software_catalog_tables.sql",
)

_spec = importlib.util.spec_from_file_location(
    "verify_storage_base", ROOT / "database/architecture/storage/verify_storage.py"
)
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)

TABLES = {
    "hardware_catalog": ("staged_updates", "applied_updates"),
    "software_catalog": ("staged_updates", "applied_updates"),
}
EXPECTATIONS = {"applied", "conflict", "rejected_not_approved", "rejected_unverified"}
PROVENANCE_KEYS = ("source_id", "source_record_id", "rights_basis", "evidence_checksum")


def load(path=FIXTURE_PATH):
    return json.loads(Path(path).read_text())


def check_static(forward_sql, rollback_sql, fixture):
    problems = []
    statements = re.sub(r"--[^\n]*", "", forward_sql)
    for schema, tables in TABLES.items():
        for table in tables:
            if f"CREATE TABLE {schema}.{table} " not in statements:
                problems.append(f"missing CREATE TABLE {schema}.{table}")
            if f"DROP TABLE IF EXISTS {schema}.{table} CASCADE;" not in rollback_sql:
                problems.append(f"rollback does not drop {schema}.{table}")
    for schema in TABLES:
        for fragment in (
            "staged_updates_provenance_fields",
            "staged_updates_no_unit_data",
            "CONSTRAINT staged_updates_provenance_fields CHECK",
            "provenance->>'rights_basis' IN ('cleared', 'synthetic')",
        ):
            if fragment not in statements:
                problems.append(f"missing {fragment} for {schema}")
        for function in ("approve_update", "apply_update"):
            if f"CREATE FUNCTION {schema}.{function}(p_update_id uuid)" not in statements:
                problems.append(f"missing {schema}.{function}")
            if f"DROP FUNCTION IF EXISTS {schema}.{function}(uuid);" not in rollback_sql:
                problems.append(f"rollback does not drop {schema}.{function}")
        if f"BEFORE UPDATE OR DELETE ON {schema}.applied_updates" not in statements:
            problems.append(f"applied_updates history in {schema} is not append-only")
        if f"REVOKE EXECUTE ON FUNCTION {schema}.apply_update(uuid) FROM PUBLIC;" not in statements:
            problems.append(f"apply_update in {schema} must be revoked from PUBLIC")
    if "user_data" in statements:
        problems.append("staging DDL must not reference user_data")
    if "catalog_update_conflict" not in statements:
        problems.append("fail-closed conflict check missing")

    cases = fixture.get("cases")
    if not isinstance(cases, list) or not cases:
        problems.append("fixture must contain cases")
    else:
        for case in cases:
            for key in ("case_id", "plane", "target", "subject", "assertion", "assertion_version",
                        "provenance", "expectation"):
                if key not in case:
                    problems.append(f"{case.get('case_id', '?')}: missing {key}")
            if case.get("expectation") not in EXPECTATIONS:
                problems.append(f"{case.get('case_id', '?')}: bad expectation")
            for key in PROVENANCE_KEYS:
                if key not in case.get("provenance", {}):
                    problems.append(f"{case.get('case_id', '?')}: provenance missing {key}")
            if not re.fullmatch(r"[0-9a-f]{64}", str(case.get("provenance", {}).get("evidence_checksum", "")).removeprefix("sha256:")):
                problems.append(f"{case.get('case_id', '?')}: evidence_checksum must be sha256:<64 hex>")
    return problems


SEED = """
INSERT INTO hardware_catalog.vendors (vendor_id, name, evidence)
VALUES ('uad-hw-ven:updates', 'SyntheticVendor', :'evidence');
INSERT INTO hardware_catalog.products (product_id, vendor_id, category, title, evidence)
VALUES ('uad-hw-prod:updates-1', 'uad-hw-ven:updates', 'cpu', 'Old Title', :'evidence');
INSERT INTO software_catalog.software_products (product_id, publisher, product_name, source_id, source_record_id)
VALUES (:'sw_product', 'SyntheticPub', 'SearchProduct', 'synthetic-source', 'seed-0001');
"""

EVIDENCE = (
    '[{"kind": "vendor_page", "source": "synthetic", "rights": "synthetic", '
    '"retrieved_at": "2026-01-01T00:00:00Z"}]'
)
SW_PRODUCT = "7b1c9a4f-3d2e-4f60-9b0c-1d2e3f401026"


def stage_sql(case):
    plane = case["plane"]
    schema = "hardware_catalog" if plane == "hardware" else "software_catalog"
    if plane == "software":
        target_id = ":'sw_product'"
    else:
        target_id = f"'{case['subject']}'"
    verification = "unverified" if case["expectation"] == "rejected_unverified" else "verified"
    return (
        f"INSERT INTO {schema}.staged_updates "
        "(target, target_id, assertion, assertion_version, provenance, verification_state) "
        f"VALUES ('{case['target']}', {target_id}, '{json.dumps(case['assertion'])}'::jsonb, "
        f"'{case['assertion_version']}', '{json.dumps(case['provenance'])}'::jsonb, '{verification}');"
    ), schema


def replay_case(db, case):
    sql, schema = stage_sql(case)
    db.run(sql, sw_product=SW_PRODUCT)
    update_id = db.run(
        f"SELECT update_id FROM {schema}.staged_updates "
        f"WHERE provenance->>'source_record_id' = '{case['provenance']['source_record_id']}';"
    )
    if case["expectation"] == "rejected_not_approved":
        error = db.expect_error(
            f"SELECT {schema}.apply_update(:'id');", "23514", id=update_id
        )
        assert "not approved" in error, error
        return "rejected_not_approved"
    if case["expectation"] == "rejected_unverified":
        db.run(f"SELECT {schema}.approve_update(:'id');", id=update_id)
        error = db.expect_error(f"SELECT {schema}.apply_update(:'id');", "23514", id=update_id)
        assert "not verified" in error, error
        return "rejected_unverified"
    db.run(f"SELECT {schema}.approve_update(:'id');", id=update_id)
    if case["expectation"] == "conflict":
        error = db.expect_error(f"SELECT {schema}.apply_update(:'id');", "23505", id=update_id)
        assert "conflicting claim(s) from upd-01" in error, error
        return "conflict"
    db.run(f"SELECT {schema}.apply_update(:'id');", id=update_id)
    return "applied"


def run_live(admin, log=print):
    if int(admin.run("SHOW server_version_num;")) < 160000:
        raise SystemExit("catalog updates require PostgreSQL 16+")
    scratch = "uad_updates_" + secrets.token_hex(4)
    admin.run(f'CREATE DATABASE "{scratch}";')
    db = admin.on(scratch)
    try:
        for path in STACK:
            db.run(path.read_text(), single_transaction=True)

        def scenario():
            db.run(SEED, evidence=EVIDENCE, sw_product=SW_PRODUCT)
            db.run(FORWARD.read_text(), single_transaction=True)
            outcomes = {}
            for case in load()["cases"]:
                outcomes[case["case_id"]] = replay_case(db, case)
            return outcomes

        first = scenario()
        db.run(ROLLBACK.read_text(), single_transaction=True)
        db.run(
            "DELETE FROM hardware_catalog.products;"
            "DELETE FROM hardware_catalog.vendors;"
            "DELETE FROM software_catalog.software_products;"
        )
        second = scenario()
        assert first == second, (first, second)

        title = db.run(
            "SELECT title FROM hardware_catalog.products WHERE product_id = 'uad-hw-prod:updates-1';"
        )
        assert title == "Example CPU A", title
        applied = db.run("SELECT count(*) FROM hardware_catalog.applied_updates;")
        assert applied == "1", applied
        staged_conflict = db.run(
            "SELECT update_state FROM hardware_catalog.staged_updates "
            "WHERE provenance->>'source_record_id' = 'upd-02';"
        )
        assert staged_conflict == "approved", staged_conflict  # claim stays source-tagged
        evidence = db.run(
            "SELECT jsonb_path_exists(evidence, 'lax $[*] ? (@.kind == \"catalog_update\")') "
            "FROM hardware_catalog.products WHERE product_id = 'uad-hw-prod:updates-1';"
        )
        assert evidence == "t", evidence
        sw_name = db.run(
            "SELECT product_name FROM software_catalog.software_products WHERE product_id = :'id';",
            id=SW_PRODUCT,
        )
        assert sw_name == "SearchProduct Renamed", sw_name
        sw_applied = db.run("SELECT count(*) FROM software_catalog.applied_updates;")
        assert sw_applied == "1", sw_applied

        forbidden = db.run(
            "SELECT count(*) FROM information_schema.columns "
            "WHERE table_schema IN ('hardware_catalog', 'software_catalog') "
            "AND table_name IN ('staged_updates', 'applied_updates') "
            "AND column_name IN ('tenant_id', 'device_id', 'serial_number', 'raw_payload');"
        )
        assert forbidden == "0", forbidden
        cross_schema_fk = db.run(
            "SELECT count(*) FROM pg_constraint k JOIN pg_class a ON a.oid = k.conrelid "
            "JOIN pg_class b ON b.oid = k.confrelid WHERE k.contype = 'f' "
            "AND a.relnamespace <> b.relnamespace "
            "AND a.relname IN ('staged_updates', 'applied_updates');"
        )
        assert cross_schema_fk == "0", cross_schema_fk

        report = {
            "server_version": int(admin.run("SHOW server_version_num;")),
            "scenario_outcomes": second,
            "hardware_title": title,
            "hardware_applied_updates": applied,
            "conflicting_claim_state": staged_conflict,
            "software_product_name": sw_name,
            "software_applied_updates": sw_applied,
        }
        log(f"PASS catalog updates: {report}")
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

    problems = check_static(FORWARD.read_text(), ROLLBACK.read_text(), load())
    if problems:
        for problem in problems:
            print(f"static: {problem}", file=sys.stderr)
        return 1
    print(f"static: OK ({len(load()['cases'])} scenarios)")
    if args.live:
        admin = base.admin_from_env()
        if admin is None:
            print("live: skipped (set UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN)", file=sys.stderr)
            return 0
        run_live(admin)
    return 0


if __name__ == "__main__":
    sys.exit(main())
