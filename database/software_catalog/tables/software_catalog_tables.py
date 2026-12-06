"""Software catalog table contract (UAD-E14-WP04-T01, #1017).

Static helpers for database/software_catalog/tables/software_catalog_tables.sql:
table registry, DDL loading and offline contract checks. Python 3.12+
standard library only.

Path mapping: the work-item path ``db/software_catalog/tables/`` maps to
``database/software_catalog/tables/`` — the repo convention forbids a
top-level ``db/`` directory.
"""
from __future__ import annotations

import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
SQL_PATH = HERE / "software_catalog_tables.sql"
ROLLBACK_PATH = HERE / "software_catalog_tables_rollback.sql"

#: Tables this deliverable creates, in creation order.
TABLES = (
    "software_products",
    "software_product_aliases",
    "software_editions",
    "software_release_versions",
    "software_release_platforms",
    "software_packages",
    "software_licenses",
    "software_release_licenses",
)

VERSION_SCHEMES = ("semver", "calver", "custom", "unknown")
LICENSE_STATES = ("declared", "inferred", "unknown", "unresolved")

#: Unit/tenant identity that catalog tables must never carry as columns.
FORBIDDEN_COLUMNS = ("tenant_id", "device_id", "serial_number", "raw_payload")

#: Column-definition lines start with four spaces then the column name.
_COLUMN_DEF = re.compile(r"^\s{4}([a-z_]+)\s+(?:text|uuid|date|jsonb|timestamptz)")


def load_sql() -> str:
    return SQL_PATH.read_text(encoding="utf-8")


def load_rollback() -> str:
    return ROLLBACK_PATH.read_text(encoding="utf-8")


def static_checks(forward: str, rollback: str) -> list[str]:
    """Return a list of contract problems in the DDL texts (empty means pass)."""
    problems: list[str] = []

    for table in TABLES:
        if f"CREATE TABLE software_catalog.{table} " not in forward:
            problems.append(f"missing CREATE TABLE software_catalog.{table}")
        if f"DROP TABLE IF EXISTS software_catalog.{table} CASCADE;" not in rollback:
            problems.append(f"rollback does not drop software_catalog.{table}")

    if "CONSTRAINT software_packages_canonical_purl_unique UNIQUE (canonical_purl)" not in forward:
        problems.append("canonical_purl uniqueness missing (package collisions must fail)")
    if "PRIMARY KEY (product_id, ecosystem, alias)" not in forward:
        problems.append("alias primary key must be ecosystem-scoped")
    if "UNIQUE NULLS NOT DISTINCT (edition_id, version_scheme, version, build)" not in forward:
        problems.append("release identity must include version_scheme and build")
    for scheme in VERSION_SCHEMES:
        if f"'{scheme}'" not in forward:
            problems.append(f"version_scheme CHECK missing {scheme}")
    for state in LICENSE_STATES:
        if f"'{state}'" not in forward:
            problems.append(f"license_state CHECK missing {state}")
    if "license_id uuid NULL" not in forward or "license_expression text NULL" not in forward:
        problems.append("unknown license state must allow NULL license_id and expression")

    for column in FORBIDDEN_COLUMNS:
        for match in _COLUMN_DEF.finditer(forward):
            if match.group(1) == column:
                problems.append(f"forbidden unit-identity column {column} in catalog DDL")

    for grant in (
        "GRANT SELECT, INSERT, UPDATE ON",
        "TO uad_sw_catalog_writer;",
        "TO uad_catalog_reader, uad_tenant_reader;",
    ):
        if grant not in forward:
            problems.append(f"missing grant fragment: {grant}")

    return problems
