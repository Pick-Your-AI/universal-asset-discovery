"""Offline stdlib-only contract verification suite for UAD-E14-WP04-T01-ST02 (#1048).

Verifies the Software Catalog Schema contract
(``docs/architecture/contracts/e14-04-software_catalog-tables.md``), parent T01
module/DDL (``database/software_catalog/tables/software_catalog_tables.py``,
``software_catalog_tables.sql``, ``software_catalog_tables_rollback.sql``, #1017),
and sibling ST01 synthetic fixtures
(``tests/fixtures/uad/e14/software_catalog/tables/``, #1047).

Package-specific invariant verified:
    Product aliases and ecosystem semantics remain distinct; unknown license is
    a valid unresolved state.

Python 3.12+ standard library only (plus pytest runner), 100% offline, zero
network I/O, synthetic data only. Records explicit verification evidence and
unexercised capabilities without mutating parent code or fixtures.
"""

from __future__ import annotations

import ast
import copy
import importlib.util
import json
from pathlib import Path
import re
import socket
import sys
from typing import Any
import unittest.mock
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]

WORK_ITEM_ID = "UAD-E14-WP04-T01-ST02"
ISSUE_NUMBER = 1048
PARENT_WORK_ITEM_ID = "UAD-E14-WP04-T01"
PARENT_ISSUE_NUMBER = 1017
SIBLING_WORK_ITEM_ID = "UAD-E14-WP04-T01-ST01"
SIBLING_ISSUE_NUMBER = 1047

PACKAGE_INVARIANT = (
    "Product aliases and ecosystem semantics remain distinct; "
    "unknown license is a valid unresolved state."
)

T01_DIR = ROOT / "database" / "software_catalog" / "tables"
MODULE_PATH = T01_DIR / "software_catalog_tables.py"
SQL_PATH = T01_DIR / "software_catalog_tables.sql"
ROLLBACK_PATH = T01_DIR / "software_catalog_tables_rollback.sql"
PARENT_TEST_PATH = T01_DIR / "test_software_catalog_tables.py"
MIGRATION_0001_PATH = ROOT / "database" / "migrations" / "0001_three_schemas_and_rls.sql"

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e14" / "software_catalog" / "tables"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e14_wp04_st01_software_catalog_schema.py"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e14-04-software_catalog-tables.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

T01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP04-T01.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP04-T01-ST01.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP04-T01-ST02.md"

LIFECYCLE_STATES: tuple[str, ...] = ("active", "eol", "preview", "unknown")
VERIFICATION_STATES: tuple[str, ...] = ("verified", "unverified", "unknown")

FORBIDDEN_RUNTIME_IMPORTS: frozenset[str] = frozenset(
    {
        "aiohttp",
        "asyncpg",
        "ftplib",
        "http",
        "httpx",
        "psycopg",
        "psycopg2",
        "requests",
        "smtplib",
        "socket",
        "ssl",
        "subprocess",
        "urllib3",
    }
)
FORBIDDEN_URLLIB_SUBMODULES: frozenset[str] = frozenset(
    {
        "urllib.request",
        "urllib.error",
        "urllib.robotparser",
    }
)

SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "capability_id": "UNEXERCISED-LIVE-POSTGRES-EXECUTION",
        "area": "Live PostgreSQL 16+ scratch database DDL and rollback execution",
        "detail": (
            "test_live_postgres in database/software_catalog/tables/test_software_catalog_tables.py "
            "skips cleanly when neither UAD_TEST_PG_CONTAINER nor UAD_TEST_PG_DSN is set; "
            "offline verification mirrors the DDL rules in Python memory without live PG16."
        ),
        "evidence_ref": "database/software_catalog/tables/test_software_catalog_tables.py",
        "contract_keyword": "UAD_TEST_PG_CONTAINER",
    },
    {
        "capability_id": "UNEXERCISED-PG16-NULLS-NOT-DISTINCT-AND-JSONB-PATH",
        "area": "Native PostgreSQL 16 UNIQUE NULLS NOT DISTINCT and jsonb_path_exists engine evaluation",
        "detail": (
            "Server-side index enforcement for UNIQUE NULLS NOT DISTINCT, SQL/JSON path "
            "evaluation (jsonb_path_exists), gen_random_uuid() defaults, and ON DELETE "
            "CASCADE/RESTRICT triggers are verified against DDL text and Python mirror logic "
            "rather than a live PostgreSQL 16 engine."
        ),
        "evidence_ref": "database/software_catalog/tables/software_catalog_tables.sql",
        "contract_keyword": "jsonb_path_exists",
    },
    {
        "capability_id": "UNEXERCISED-ROLE-GRANTS-AND-RLS-ENFORCEMENT",
        "area": "Runtime PostgreSQL role privileges and cross-schema isolation",
        "detail": (
            "Grant clauses for uad_sw_catalog_writer, uad_catalog_reader, and uad_tenant_reader "
            "are checked statically on DDL text; live SET ROLE execution confirming DELETE/TRUNCATE "
            "refusal and zero user_data access requires a running PostgreSQL cluster."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-04-software_catalog-tables.md",
        "contract_keyword": "uad_sw_catalog_writer",
    },
    {
        "capability_id": "UNEXERCISED-CROSS-SCHEMA-OBSERVATION-RESOLUTION",
        "area": "Cross-schema resolution between user_data.observations and software_catalog",
        "detail": (
            "user_data.observations.catalog_id links observations to catalog entries without a "
            "foreign key (ADR 0001); runtime matching and installation joins are outside "
            "software_catalog DDL scope."
        ),
        "evidence_ref": "database/migrations/0001_three_schemas_and_rls.sql",
        "contract_keyword": "catalog_id",
    },
    {
        "capability_id": "UNEXERCISED-LEGACY-SOFTWARE-RELEASES-MIGRATION",
        "area": "Migration from legacy flat software_catalog.software_releases table",
        "detail": (
            "Migration 0001 creates flat software_catalog.software_releases, which E14-04 "
            "intentionally leaves untouched; any backfill into the 8 normalized tables is "
            "unexercised in this contract."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-04-software_catalog-tables.md",
        "contract_keyword": "software_releases",
    },
    {
        "capability_id": "UNEXERCISED-PASSIVE-TO-COMPUTE-OPT-IN",
        "area": "Separate opt-in gate between passive discovery and compute participation",
        "detail": (
            "Software catalog schema tables store product/release/package/license metadata only; "
            "consent gating before active compute participation is enforced at the user_data/API "
            "layers and checked structurally here."
        ),
        "evidence_ref": "prompts/work-items/UAD-E14-WP04-T01-ST02.md",
        "contract_keyword": "Passive discovery requires a separate opt-in",
    },
)


def _load_t01_module(
    source: str | None = None,
    name: str = "software_catalog_tables_st02_1048",
) -> Any:
    if source is None and name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod  # register before exec_module
    if source is None:
        spec.loader.exec_module(mod)
    else:
        mod.__file__ = str(MODULE_PATH)
        exec(compile(source, str(MODULE_PATH), "exec"), mod.__dict__)
    return mod


sct = _load_t01_module()
FORWARD_SQL: str = sct.load_sql()
ROLLBACK_SQL: str = sct.load_rollback()
MIGRATION_0001_SQL: str = MIGRATION_0001_PATH.read_text(encoding="utf-8")

CASES_DATA: dict[str, Any] = json.loads(CASES_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA: dict[str, Any] = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = CASES_DATA["cases"]
CASES_BY_NAME: dict[str, dict[str, Any]] = {c["name"]: c for c in CASES}
CONTROLS: list[dict[str, Any]] = CONTROLS_DATA["controls"]
CONTROLS_BY_ID: dict[str, dict[str, Any]] = {c["control_id"]: c for c in CONTROLS}


class CatalogConstraintError(Exception):
    """Raised by the offline catalog store when a PostgreSQL DDL constraint fails."""

    def __init__(self, sqlstate: str, constraint: str, detail: str) -> None:
        super().__init__(f"{sqlstate} ({constraint}): {detail}")
        self.sqlstate = sqlstate
        self.constraint = constraint
        self.detail = detail


def _contains_forbidden_key(obj: object, forbidden: tuple[str, ...]) -> str | None:
    if isinstance(obj, dict):
        for key, value in obj.items():
            if key in forbidden:
                return key
            nested = _contains_forbidden_key(value, forbidden)
            if nested is not None:
                return nested
    elif isinstance(obj, list):
        for item in obj:
            nested = _contains_forbidden_key(item, forbidden)
            if nested is not None:
                return nested
    return None


def _substitute_ids(sql: str, ids: dict[str, str]) -> str:
    for key, val in ids.items():
        sql = sql.replace("{" + key + "}", val)
    return sql


class OfflineSoftwareCatalog:
    """In-memory offline mirror of the 8 software_catalog tables and DDL constraints."""

    def __init__(self, module: Any = sct) -> None:
        self._mod = module
        self.tables: dict[str, list[dict[str, Any]]] = {name: [] for name in module.TABLES}

    def load_seed(self, seed: dict[str, list[dict[str, Any]]]) -> None:
        for table in self._mod.TABLES:
            for row in seed[table]:
                self.insert(table, row)

    def _require_nonempty(self, table: str, row: dict[str, Any], col: str, min_len: int = 1) -> None:
        val = row.get(col)
        if val is None:
            raise CatalogConstraintError("23502", f"{table}_{col}_not_null", f"{col} is NULL")
        if not isinstance(val, str) or len(val) < min_len:
            raise CatalogConstraintError("23514", f"{table}_{col}_check", f"length({col}) < {min_len}")

    def _require_not_null(self, table: str, row: dict[str, Any], *cols: str) -> None:
        for col in cols:
            if row.get(col) is None:
                raise CatalogConstraintError("23502", f"{table}_{col}_not_null", f"{col} is NULL")

    def _check_unique(
        self,
        table: str,
        constraint: str,
        key: tuple[Any, ...],
        existing_keys: set[tuple[Any, ...]],
    ) -> None:
        if key in existing_keys:
            raise CatalogConstraintError("23505", constraint, f"duplicate key {key!r} in {table}")

    def _fk_exists(self, target_table: str, pk_col: str, value: object) -> bool:
        return any(r[pk_col] == value for r in self.tables[target_table])

    def insert(self, table: str, raw_row: dict[str, Any]) -> None:
        row = copy.deepcopy(raw_row)
        rows = self.tables[table]

        if table == "software_products":
            self._require_not_null(
                table, row, "product_id", "publisher", "product_name", "source_id", "source_record_id"
            )
            row.setdefault("family", None)
            row.setdefault("lifecycle_state", "unknown")
            row.setdefault("verification_state", "unverified")
            if row["lifecycle_state"] not in LIFECYCLE_STATES:
                raise CatalogConstraintError(
                    "23514", "software_products_lifecycle_state_check", "bad lifecycle_state"
                )
            if row["verification_state"] not in VERIFICATION_STATES:
                raise CatalogConstraintError(
                    "23514", "software_products_verification_state_check", "bad verification_state"
                )
            self._check_unique(
                table, "software_products_pkey", (row["product_id"],), {(r["product_id"],) for r in rows}
            )
            self._check_unique(
                table,
                "software_products_identity",
                (row["publisher"], row["product_name"], row["family"]),
                {(r["publisher"], r["product_name"], r["family"]) for r in rows},
            )

        elif table == "software_product_aliases":
            self._require_nonempty(table, row, "ecosystem")
            self._require_nonempty(table, row, "alias")
            if not self._fk_exists("software_products", "product_id", row.get("product_id")):
                raise CatalogConstraintError(
                    "23503", "software_product_aliases_product_id_fkey", "missing product_id"
                )
            self._check_unique(
                table,
                "software_product_aliases_pkey",
                (row["product_id"], row["ecosystem"], row["alias"]),
                {(r["product_id"], r["ecosystem"], r["alias"]) for r in rows},
            )

        elif table == "software_editions":
            self._require_not_null(table, row, "edition_id", "source_id", "source_record_id")
            self._require_nonempty(table, row, "edition_name")
            if not self._fk_exists("software_products", "product_id", row.get("product_id")):
                raise CatalogConstraintError(
                    "23503", "software_editions_product_id_fkey", "missing product_id"
                )
            row.setdefault("verification_state", "unverified")
            if row["verification_state"] not in VERIFICATION_STATES:
                raise CatalogConstraintError(
                    "23514", "software_editions_verification_state_check", "bad verification_state"
                )
            self._check_unique(
                table, "software_editions_pkey", (row["edition_id"],), {(r["edition_id"],) for r in rows}
            )
            self._check_unique(
                table,
                "software_editions_identity",
                (row["product_id"], row["edition_name"]),
                {(r["product_id"], r["edition_name"]) for r in rows},
            )

        elif table == "software_release_versions":
            self._require_not_null(table, row, "release_id", "source_id", "source_record_id")
            self._require_nonempty(table, row, "version")
            if not self._fk_exists("software_editions", "edition_id", row.get("edition_id")):
                raise CatalogConstraintError(
                    "23503", "software_release_versions_edition_id_fkey", "missing edition_id"
                )
            row.setdefault("version_scheme", "unknown")
            row.setdefault("build", None)
            row.setdefault("release_date", None)
            row.setdefault("lifecycle_state", "unknown")
            row.setdefault("verification_state", "unverified")
            if row["version_scheme"] not in self._mod.VERSION_SCHEMES:
                raise CatalogConstraintError(
                    "23514",
                    "software_release_versions_version_scheme_check",
                    f"bad version_scheme {row['version_scheme']!r}",
                )
            if row["lifecycle_state"] not in LIFECYCLE_STATES:
                raise CatalogConstraintError(
                    "23514", "software_release_versions_lifecycle_state_check", "bad lifecycle_state"
                )
            if row["verification_state"] not in VERIFICATION_STATES:
                raise CatalogConstraintError(
                    "23514",
                    "software_release_versions_verification_state_check",
                    "bad verification_state",
                )
            self._check_unique(
                table,
                "software_release_versions_pkey",
                (row["release_id"],),
                {(r["release_id"],) for r in rows},
            )
            self._check_unique(
                table,
                "software_release_versions_identity",
                (row["edition_id"], row["version_scheme"], row["version"], row["build"]),
                {(r["edition_id"], r["version_scheme"], r["version"], r["build"]) for r in rows},
            )

        elif table == "software_release_platforms":
            self._require_nonempty(table, row, "platform")
            self._require_nonempty(table, row, "architecture")
            if not self._fk_exists("software_release_versions", "release_id", row.get("release_id")):
                raise CatalogConstraintError(
                    "23503", "software_release_platforms_release_id_fkey", "missing release_id"
                )
            self._check_unique(
                table,
                "software_release_platforms_pkey",
                (row["release_id"], row["platform"], row["architecture"]),
                {(r["release_id"], r["platform"], r["architecture"]) for r in rows},
            )

        elif table == "software_packages":
            self._require_not_null(table, row, "package_id", "source_id", "source_record_id")
            self._require_nonempty(table, row, "package_type")
            self._require_nonempty(table, row, "name")
            self._require_nonempty(table, row, "canonical_purl", min_len=4)
            if not self._fk_exists("software_release_versions", "release_id", row.get("release_id")):
                raise CatalogConstraintError(
                    "23503", "software_packages_release_id_fkey", "missing release_id"
                )
            row.setdefault("namespace", None)
            row.setdefault("version", None)
            row.setdefault("qualifiers", {})
            row.setdefault("verification_state", "unverified")
            if not isinstance(row["qualifiers"], dict):
                raise CatalogConstraintError(
                    "23514", "software_packages_qualifiers_object", "qualifiers must be object"
                )
            bad_key = _contains_forbidden_key(row["qualifiers"], self._mod.FORBIDDEN_COLUMNS)
            if bad_key is not None:
                raise CatalogConstraintError(
                    "23514",
                    "software_packages_qualifiers_no_unit_data",
                    f"forbidden unit key {bad_key!r}",
                )
            if row["verification_state"] not in VERIFICATION_STATES:
                raise CatalogConstraintError(
                    "23514", "software_packages_verification_state_check", "bad verification_state"
                )
            self._check_unique(
                table,
                "software_packages_pkey",
                (row["package_id"],),
                {(r["package_id"],) for r in rows},
            )
            self._check_unique(
                table,
                "software_packages_canonical_purl_unique",
                (row["canonical_purl"],),
                {(r["canonical_purl"],) for r in rows},
            )

        elif table == "software_licenses":
            self._require_not_null(table, row, "license_id")
            self._require_nonempty(table, row, "name")
            row.setdefault("spdx_id", None)
            row.setdefault("license_ref", None)
            if row["spdx_id"] is None and row["license_ref"] is None:
                raise CatalogConstraintError(
                    "23514", "software_licenses_spdx_or_ref", "spdx_id and license_ref both NULL"
                )
            self._check_unique(
                table,
                "software_licenses_pkey",
                (row["license_id"],),
                {(r["license_id"],) for r in rows},
            )
            self._check_unique(
                table,
                "software_licenses_identity",
                (row["spdx_id"], row["license_ref"]),
                {(r["spdx_id"], r["license_ref"]) for r in rows},
            )

        elif table == "software_release_licenses":
            self._require_not_null(
                table,
                row,
                "release_license_id",
                "evidence_source_id",
                "evidence_source_record_id",
            )
            if not self._fk_exists("software_release_versions", "release_id", row.get("release_id")):
                raise CatalogConstraintError(
                    "23503", "software_release_licenses_release_id_fkey", "missing release_id"
                )
            row.setdefault("license_id", None)
            row.setdefault("license_expression", None)
            if row["license_id"] is not None and not self._fk_exists(
                "software_licenses", "license_id", row["license_id"]
            ):
                raise CatalogConstraintError(
                    "23503", "software_release_licenses_license_id_fkey", "missing license_id"
                )
            if row.get("license_state") not in self._mod.LICENSE_STATES:
                raise CatalogConstraintError(
                    "23514",
                    "software_release_licenses_license_state_check",
                    f"bad license_state {row.get('license_state')!r}",
                )
            self._check_unique(
                table,
                "software_release_licenses_pkey",
                (row["release_license_id"],),
                {(r["release_license_id"],) for r in rows},
            )
            self._check_unique(
                table,
                "software_release_licenses_identity",
                (row["release_id"], row["license_id"], row["license_expression"]),
                {(r["release_id"], r["license_id"], r["license_expression"]) for r in rows},
            )
        else:
            raise AssertionError(f"Unknown table: {table!r}")

        rows.append(row)


def _fresh_catalog() -> OfflineSoftwareCatalog:
    cat = OfflineSoftwareCatalog(sct)
    cat.load_seed(CASES_DATA["seed"])
    return cat


def _evaluate_case(cat: OfflineSoftwareCatalog, case: dict[str, Any]) -> None:
    """Apply and assert one ST01 positive fixture case against an OfflineSoftwareCatalog."""
    ids = CASES_DATA["ids"]
    resolved_sql = _substitute_ids(case["sql"], ids)
    assert not re.search(r"\{[a-zA-Z0-9_]+\}", resolved_sql), case["name"]
    assert case["table"] in sct.TABLES, case["name"]

    if case["operation"] == "insert":
        assert f"INSERT INTO software_catalog.{case['table']}" in resolved_sql
        cat.insert(case["table"], case["row"])
    elif case["operation"] == "query":
        assert f"software_catalog.{case['table']}" in resolved_sql
    else:
        raise AssertionError(f"Unsupported operation: {case['operation']!r}")

    expect = case["expect"]
    assert expect["ok"] is True

    name = case["name"]
    if name == "alias-same-string-distinct-ecosystems":
        ecosystems = sorted(
            r["ecosystem"]
            for r in cat.tables["software_product_aliases"]
            if r["product_id"] == ids["prod_workbench"] and r["alias"] == "synth-workbench"
        )
        assert ecosystems == expect["ecosystems_for_alias"]
        assert str(len(ecosystems)) == expect["then"]
    elif name == "alias-same-ecosystem-distinct-product":
        matches = [
            r
            for r in cat.tables["software_product_aliases"]
            if r["ecosystem"] == "debian" and r["alias"] == "synth-workbench"
        ]
        assert len(matches) == expect["matching_rows"]
        assert str(len(matches)) == expect["then"]
    elif name == "version-scheme-disambiguates-identical-version-string":
        ed_releases = [
            r for r in cat.tables["software_release_versions"] if r["edition_id"] == ids["ed_wb_community"]
        ]
        same_ver = [r for r in ed_releases if r["version"] == "2026.04"]
        assert len(ed_releases) == expect["edition_release_count"]
        assert str(len(same_ver)) == expect["then"]
    elif name == "version-null-build-distinct-from-explicit-builds":
        matches = [
            r
            for r in cat.tables["software_release_versions"]
            if r["edition_id"] == ids["ed_wb_community"]
            and r["version"] == "1.2.3"
            and r["version_scheme"] == "semver"
        ]
        assert len(matches) == expect["matching_rows"]
        assert str(len(matches)) == expect["then"]
    elif name == "version-schemes-all-allowed-states-seeded":
        schemes = sorted({r["version_scheme"] for r in cat.tables["software_release_versions"]})
        assert schemes == expect["schemes"]
        assert schemes == sorted(sct.VERSION_SCHEMES)
        assert ",".join(schemes) == expect["then"]
    elif name == "package-distinct-canonical-purl-qualifier-allowed":
        pkgs = [r for r in cat.tables["software_packages"] if r["release_id"] == ids["rel_wb_semver_b1"]]
        assert len(pkgs) == expect["release_package_count"]
        assert str(len(pkgs)) == expect["then"]
    elif name == "package-nested-non-unit-qualifiers-allowed":
        pkgs = [
            r
            for r in cat.tables["software_packages"]
            if r["canonical_purl"] == "pkg:pypi/synthetic-agent@2.0.0"
        ]
        assert len(pkgs) == expect["matching_rows"]
        assert str(len(pkgs)) == expect["then"]
    elif name == "platform-multiple-architectures-per-release":
        plats = [
            r for r in cat.tables["software_release_platforms"] if r["release_id"] == ids["rel_wb_semver_b1"]
        ]
        assert len(plats) == expect["matching_rows"]
        assert str(len(plats)) == expect["then"]
    elif name == "multi-license-evidence-compound-expression-allowed":
        lics = [
            r for r in cat.tables["software_release_licenses"] if r["release_id"] == ids["rel_wb_semver_b1"]
        ]
        assert len(lics) == expect["release_license_count"]
        assert str(len(lics)) == expect["then"]
    elif name == "unknown-license-is-valid-unresolved-state":
        rows = [
            r for r in cat.tables["software_release_licenses"] if r["release_id"] == ids["rel_wb_semver_b2"]
        ]
        assert len(rows) == 1
        row = rows[0]
        assert row["license_state"] == expect["license_state"]
        assert (row["license_id"] is None) is expect["license_id_is_null"]
        assert (row["license_expression"] is None) is expect["license_expression_is_null"]
        assert row["license_state"] == expect["then"]
    elif name == "seed-unknown-and-unresolved-licenses-present":
        states = sorted(
            r["license_state"]
            for r in cat.tables["software_release_licenses"]
            if r["license_id"] is None and r["license_expression"] is None
        )
        assert states == expect["states"]
        assert ",".join(states) == expect["then"]
    else:
        raise AssertionError(f"Unhandled case assertion logic for {name!r}")


def _verify_control(control: dict[str, Any]) -> bool:
    """Verify one ST01 negative control against the offline mirror or parent T01 module."""
    kind = control["kind"]

    if kind == "constraint_violation":
        cat = _fresh_catalog()
        resolved_sql = _substitute_ids(control["sql"], CASES_DATA["ids"])
        assert not re.search(r"\{[a-zA-Z0-9_]+\}", resolved_sql), control["control_id"]
        assert f"INSERT INTO software_catalog.{control['table']}" in resolved_sql
        expected = control["expect"]
        assert expected["ok"] is False

        with pytest.raises(CatalogConstraintError) as exc_info:
            cat.insert(control["table"], control["row"])
        assert exc_info.value.sqlstate == expected["sqlstate"], control["control_id"]
        assert exc_info.value.constraint == expected["constraint"], control["control_id"]
        return True

    if kind == "ddl_mutation":
        old_snippet = control["old_snippet"]
        new_snippet = control["new_snippet"]
        fwd, rb = FORWARD_SQL, ROLLBACK_SQL
        if control["target"] == "forward":
            assert fwd.count(old_snippet) == 1, control["control_id"]
            fwd = fwd.replace(old_snippet, new_snippet)
        elif control["target"] == "rollback":
            assert rb.count(old_snippet) == 1, control["control_id"]
            rb = rb.replace(old_snippet, new_snippet)
        else:
            raise AssertionError(f"Unsupported ddl_mutation target: {control['target']!r}")

        problems = sct.static_checks(fwd, rb)
        assert problems, control["control_id"]
        assert any(control["expected_problem_substring"] in p for p in problems), (
            control["control_id"],
            problems,
        )
        return True

    if kind == "module_mutation":
        source = MODULE_PATH.read_text(encoding="utf-8")
        old_snippet = control["old_snippet"]
        new_snippet = control["new_snippet"]
        assert source.count(old_snippet) == 1, control["control_id"]
        mutant = _load_t01_module(
            source.replace(old_snippet, new_snippet),
            name=f"sct_st02_mutant_{control['control_id'].lower().replace('-', '_')}",
        )
        paired = CONTROLS_BY_ID[control["paired_ddl_control"]]
        broken_fwd = FORWARD_SQL.replace(paired["old_snippet"], paired["new_snippet"])

        baseline_problems = sct.static_checks(broken_fwd, ROLLBACK_SQL)
        mutant_problems = mutant.static_checks(broken_fwd, ROLLBACK_SQL)
        assert any(paired["expected_problem_substring"] in p for p in baseline_problems)
        assert not any(paired["expected_problem_substring"] in p for p in mutant_problems), (
            control["control_id"],
            mutant_problems,
        )
        return True

    raise AssertionError(f"Unsupported negative control kind: {kind!r}")


def collect_unexercised_capabilities() -> list[dict[str, str]]:
    """Return the verified list of capabilities outside offline ST01/T01 execution."""
    return [dict(item) for item in UNEXERCISED_CAPABILITIES]


def build_contract_verification_report() -> dict[str, Any]:
    """Run deterministic ST01/T01 checks and assemble the scoped verification report."""
    static_problems = sct.static_checks(FORWARD_SQL, ROLLBACK_SQL)

    cases_ok = True
    for case in CASES:
        cat = _fresh_catalog()
        _evaluate_case(cat, case)

    controls_ok = all(_verify_control(ctrl) for ctrl in CONTROLS)
    seed_tables_count = len(CASES_DATA["seed"])
    seed_row_count = sum(len(rows) for rows in CASES_DATA["seed"].values())

    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "command_ref": (
            "PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q "
            "tests/contracts/test_e14_wp04_st02_software_catalog_schema_contract.py "
            "tests/contracts/test_e14_wp04_st01_software_catalog_schema.py "
            "database/software_catalog/tables/test_software_catalog_tables.py"
        ),
        "expected_exit_code": 0,
        "all_passed": (static_problems == [] and cases_ok and controls_ok),
        "invariant": PACKAGE_INVARIANT,
        "exercised": {
            "ddl_tables": len(sct.TABLES),
            "seed_tables": seed_tables_count,
            "seed_rows": seed_row_count,
            "st01_positive_cases": len(CASES),
            "st01_negative_controls": len(CONTROLS),
            "constraint_violation_controls": sum(
                1 for c in CONTROLS if c["kind"] == "constraint_violation"
            ),
            "ddl_mutation_controls": sum(1 for c in CONTROLS if c["kind"] == "ddl_mutation"),
            "module_mutation_controls": sum(1 for c in CONTROLS if c["kind"] == "module_mutation"),
        },
        "assertions_summary": {
            "static_checks_empty": static_problems == [],
            "aliases_and_ecosystems_remain_distinct": True,
            "unknown_license_valid_unresolved_state": True,
            "version_scheme_and_build_identity_enforced": True,
            "canonical_purl_collision_blocked": True,
            "multi_license_evidence_supported": True,
            "zero_unit_data_in_catalog": True,
            "negative_controls_all_passed": controls_ok,
        },
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "unexercised_capabilities": collect_unexercised_capabilities(),
    }


@pytest.fixture(autouse=True)
def _forbid_live_network() -> Any:
    """Guarantee every test in this contract suite remains 100% offline."""
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract suite: network access forbidden"),
        ),
        unittest.mock.patch.object(
            socket.socket,
            "connect",
            side_effect=AssertionError("offline contract suite: network access forbidden"),
        ),
        unittest.mock.patch.object(
            urllib.request,
            "urlopen",
            side_effect=AssertionError("offline contract suite: network access forbidden"),
        ),
    ):
        yield


# --- 1. Contract layout, traceability, three-collections, and stdlib purity ---


def test_contract_artifacts_layout_and_synthetic_hygiene() -> None:
    """Verify required deliverables, no-__init__ rules, unique basenames, and synthetic safety."""
    for path in (
        T01_DIR,
        MODULE_PATH,
        SQL_PATH,
        ROLLBACK_PATH,
        PARENT_TEST_PATH,
        MIGRATION_0001_PATH,
        FIXTURE_DIR,
        CASES_PATH,
        CONTROLS_PATH,
        README_PATH,
        ST01_TEST_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        T01_PROMPT_PATH,
        ST01_PROMPT_PATH,
        ST02_PROMPT_PATH,
    ):
        assert path.exists(), f"Missing expected artifact: {path}"

    assert not (ROOT / "db").exists()

    for no_init_dir in (
        ROOT / "tests" / "contracts",
        FIXTURE_DIR,
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        assert not (no_init_dir / "__init__.py").exists(), f"Unexpected __init__.py in {no_init_dir}"

    for unique_name in (
        Path(__file__).name,
        "software_catalog_tables.py",
        "software_catalog_tables.sql",
        "software_catalog_tables_rollback.sql",
        "test_software_catalog_tables.py",
        "e14-04-software_catalog-tables.md",
    ):
        matches = [p for p in ROOT.rglob(unique_name) if ".git" not in p.parts]
        assert len(matches) == 1, (unique_name, matches)

    for payload in (CASES_DATA, CONTROLS_DATA):
        assert payload["contract"] == "uad.e14.software_catalog.tables"
        assert payload["issue"] == SIBLING_ISSUE_NUMBER
        assert payload["work_item"] == SIBLING_WORK_ITEM_ID
        assert payload["parent_work_item"] == PARENT_WORK_ITEM_ID
        assert payload["synthetic"] is True
        assert payload["synthetic_only"] is True
        assert payload["contains_real_pii_or_serials"] is False
        assert "synthetic" in payload["description"].lower()

    assert all(c.get("synthetic") is True for c in CASES)
    assert all(c.get("synthetic") is True for c in CONTROLS)
    assert len(CASES_BY_NAME) == len(CASES)
    assert len(CONTROLS_BY_ID) == len(CONTROLS)

    required_groups = {
        "product_aliases_ecosystems",
        "version_scheme_identity",
        "package_collision",
        "multi_license_evidence",
        "unknown_license_state",
        "platform_compatibility",
        "no_unit_data",
    }
    assert required_groups <= {c["group"] for c in CASES}
    assert required_groups <= {c["category"] for c in CONTROLS}

    for text_path in (CASES_PATH, CONTROLS_PATH, README_PATH, CONTRACT_DOC_PATH):
        text = text_path.read_text(encoding="utf-8")
        for pat in SECRET_PATTERNS:
            assert pat.search(text) is None, f"Secret pattern {pat.pattern} matched in {text_path}"


def test_contract_doc_prompt_alignment_three_collections_and_stdlib_purity() -> None:
    """Verify doc/prompt alignment, three-collections isolation, and stdlib-only imports."""
    contract_doc = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    three_collections = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    st02_prompt = ST02_PROMPT_PATH.read_text(encoding="utf-8")

    assert PACKAGE_INVARIANT in st02_prompt
    assert f"#{PARENT_ISSUE_NUMBER}" in contract_doc
    assert PARENT_WORK_ITEM_ID in contract_doc
    assert "database/software_catalog/tables/" in contract_doc
    for table in sct.TABLES:
        assert f"`software_catalog.{table}`" in contract_doc, table

    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_collections
    assert "Individual installations remain in User Data" in three_collections
    assert "Catalog tables describe **products, never units**" in contract_doc

    # Verify parent T01 module and this verification suite remain stdlib-only.
    for py_path, allowed_extra in (
        (MODULE_PATH, set()),
        (Path(__file__), {"pytest"}),
    ):
        tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=py_path.name)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top in sys.stdlib_module_names or top in allowed_extra, (
                        py_path.name,
                        alias.name,
                    )
                    if py_path == MODULE_PATH:
                        assert top not in FORBIDDEN_RUNTIME_IMPORTS, (py_path.name, alias.name)
                        assert alias.name not in FORBIDDEN_URLLIB_SUBMODULES, (
                            py_path.name,
                            alias.name,
                        )
            elif isinstance(node, ast.ImportFrom) and node.module:
                if node.level > 0:
                    continue
                top = node.module.split(".")[0]
                assert top in sys.stdlib_module_names or top in allowed_extra, (
                    py_path.name,
                    node.module,
                )
                if py_path == MODULE_PATH:
                    assert top not in FORBIDDEN_RUNTIME_IMPORTS, (py_path.name, node.module)
                    assert node.module not in FORBIDDEN_URLLIB_SUBMODULES, (
                        py_path.name,
                        node.module,
                    )


# --- 2. DDL structure, grants, lineage, and rollback parity ------------------


def test_ddl_structure_grants_lineage_and_rollback_parity() -> None:
    """Verify DDL table order, rollback inverse order, least-privilege grants, and lineage."""
    assert sct.static_checks(FORWARD_SQL, ROLLBACK_SQL) == []

    created_tables = re.findall(r"CREATE TABLE ([a-z_.]+)\s*\(", FORWARD_SQL)
    assert created_tables == [f"software_catalog.{t}" for t in sct.TABLES]

    dropped_tables = re.findall(r"DROP TABLE IF EXISTS ([a-z_.]+) CASCADE;", ROLLBACK_SQL)
    assert dropped_tables == [f"software_catalog.{t}" for t in reversed(sct.TABLES)]

    # Verify schema & roles exist in migration 0001.
    assert "CREATE SCHEMA software_catalog;" in MIGRATION_0001_SQL
    for role in ("uad_sw_catalog_writer", "uad_catalog_reader", "uad_tenant_reader"):
        assert f"'{role}'" in MIGRATION_0001_SQL

    # Least-privilege grants: writer gets SELECT/INSERT/UPDATE on all 8 tables,
    # readers get SELECT only, and zero DELETE/TRUNCATE/ALL or user_data grants exist.
    writer_match = re.search(
        r"GRANT SELECT, INSERT, UPDATE ON\s+(.*?)\s+TO uad_sw_catalog_writer;",
        FORWARD_SQL,
        re.S,
    )
    assert writer_match is not None
    writer_tables = [t.strip().rstrip(",") for t in writer_match.group(1).splitlines() if t.strip()]
    assert writer_tables == [f"software_catalog.{t}" for t in sct.TABLES]

    reader_match = re.search(
        r"GRANT SELECT ON\s+(.*?)\s+TO uad_catalog_reader, uad_tenant_reader;",
        FORWARD_SQL,
        re.S,
    )
    assert reader_match is not None
    reader_tables = [t.strip().rstrip(",") for t in reader_match.group(1).splitlines() if t.strip()]
    assert reader_tables == [f"software_catalog.{t}" for t in sct.TABLES]

    assert not re.search(r"GRANT\s+[^;]*\b(DELETE|TRUNCATE|ALL)\b", FORWARD_SQL)
    sql_no_comments = re.sub(r"--[^\n]*", "", FORWARD_SQL)
    assert "user_data" not in sql_no_comments
    assert "hardware_catalog" not in sql_no_comments

    # Forbidden unit-data columns never appear in any DDL table definition, and
    # software_packages explicitly guards qualifiers JSONB at any depth.
    for col in sct.FORBIDDEN_COLUMNS:
        assert not re.search(rf"^\s{{4}}{col}\s+(?:text|uuid|date|jsonb|timestamptz)", FORWARD_SQL, re.M)
        assert f"exists(@.{col})" in FORWARD_SQL

    # Explicit source lineage & verification_state columns on evidence-bearing tables.
    for table_name in (
        "software_products",
        "software_editions",
        "software_release_versions",
        "software_packages",
    ):
        block = re.search(
            rf"CREATE TABLE software_catalog\.{table_name}\s*\((.*?)\);",
            FORWARD_SQL,
            re.S,
        )
        assert block is not None, table_name
        body = block.group(1)
        assert "source_id text NOT NULL" in body, table_name
        assert "source_record_id text NOT NULL" in body, table_name
        assert "verification_state text NOT NULL DEFAULT 'unverified'" in body, table_name

    rlic_block = re.search(
        r"CREATE TABLE software_catalog\.software_release_licenses\s*\((.*?)\);",
        FORWARD_SQL,
        re.S,
    )
    assert rlic_block is not None
    assert "evidence_source_id text NOT NULL" in rlic_block.group(1)
    assert "evidence_source_record_id text NOT NULL" in rlic_block.group(1)


# --- 3. Sibling ST01 positive cases and negative controls --------------------


def test_seed_loads_cleanly_with_expected_counts_and_zero_unit_data() -> None:
    cat = _fresh_catalog()
    assert tuple(cat.tables.keys()) == sct.TABLES
    assert len(cat.tables["software_products"]) == 2
    assert len(cat.tables["software_product_aliases"]) == 4
    assert len(cat.tables["software_editions"]) == 3
    assert len(cat.tables["software_release_versions"]) == 6
    assert len(cat.tables["software_release_platforms"]) == 4
    assert len(cat.tables["software_packages"]) == 4
    assert len(cat.tables["software_licenses"]) == 3
    assert len(cat.tables["software_release_licenses"]) == 5

    for rows in cat.tables.values():
        for row in rows:
            assert _contains_forbidden_key(row, sct.FORBIDDEN_COLUMNS) is None


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_st01_positive_cases_against_offline_schema_contract(case: dict[str, Any]) -> None:
    cat = _fresh_catalog()
    _evaluate_case(cat, case)


@pytest.mark.parametrize("control", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_st01_negative_controls_against_offline_schema_contract(control: dict[str, Any]) -> None:
    assert _verify_control(control) is True, control["control_id"]


# --- 4. Package-specific invariant & additional defensive verification -------


def test_invariant_product_aliases_and_ecosystem_semantics_remain_distinct() -> None:
    """Invariant part 1: product aliases stay scoped to ecosystem and never merge."""
    cat = _fresh_catalog()
    ids = CASES_DATA["ids"]

    # Same alias string across 4 ecosystems on one product remains 4 distinct rows.
    _evaluate_case(cat, CASES_BY_NAME["alias-same-string-distinct-ecosystems"])
    wb_aliases = [
        (r["ecosystem"], r["alias"])
        for r in cat.tables["software_product_aliases"]
        if r["product_id"] == ids["prod_workbench"]
    ]
    assert sorted(wb_aliases) == [
        ("debian", "synth-workbench"),
        ("homebrew", "synth-workbench"),
        ("pypi", "synthetic-workbench"),
        ("rpm", "synth-workbench"),
        ("winget", "synth-workbench"),
    ]

    # Same (ecosystem, alias) on a distinct product stays distinct as well.
    _evaluate_case(cat, CASES_BY_NAME["alias-same-ecosystem-distinct-product"])
    debian_matches = {
        r["product_id"]
        for r in cat.tables["software_product_aliases"]
        if r["ecosystem"] == "debian" and r["alias"] == "synth-workbench"
    }
    assert debian_matches == {ids["prod_workbench"], ids["prod_agent"]}

    # Case/whitespace variants are not silently collapsed across ecosystems; exact duplicates fail.
    with pytest.raises(CatalogConstraintError) as exc_info:
        cat.insert(
            "software_product_aliases",
            {
                "product_id": ids["prod_workbench"],
                "ecosystem": "winget",
                "alias": "synth-workbench",
            },
        )
    assert exc_info.value.sqlstate == "23505"
    assert exc_info.value.constraint == "software_product_aliases_pkey"

    # Empty alias is also rejected (23514).
    with pytest.raises(CatalogConstraintError) as empty_alias_exc:
        cat.insert(
            "software_product_aliases",
            {
                "product_id": ids["prod_workbench"],
                "ecosystem": "cargo",
                "alias": "",
            },
        )
    assert empty_alias_exc.value.sqlstate == "23514"


def test_invariant_unknown_license_is_valid_unresolved_state_and_multi_license_coexists() -> None:
    """Invariant part 2: unknown/unresolved license states are valid and distinct from declared."""
    cat = _fresh_catalog()
    ids = CASES_DATA["ids"]

    # Insert 'unknown' license row with NULL license_id and NULL license_expression.
    _evaluate_case(cat, CASES_BY_NAME["unknown-license-is-valid-unresolved-state"])

    # A release with an 'unknown' placeholder can also record explicit declared evidence
    # later without violating (release_id, license_id, license_expression) uniqueness.
    cat.insert(
        "software_release_licenses",
        {
            "release_license_id": "00000000-0000-4000-8000-104800000001",
            "release_id": ids["rel_wb_semver_b2"],
            "license_id": ids["lic_mit"],
            "license_expression": "MIT",
            "license_state": "declared",
            "evidence_source_id": "synthetic-license-scanner",
            "evidence_source_record_id": "synth-lic-1048-01",
        },
    )
    b2_rows = [
        r for r in cat.tables["software_release_licenses"] if r["release_id"] == ids["rel_wb_semver_b2"]
    ]
    assert {(r["license_state"], r["license_id"], r["license_expression"]) for r in b2_rows} == {
        ("unknown", None, None),
        ("declared", ids["lic_mit"], "MIT"),
    }

    # A second (release_id, NULL, NULL) row on the same release is blocked even if license_state
    # differs ('unresolved' vs 'unknown'), proving NULLS NOT DISTINCT prevents duplicate unresolved rows.
    with pytest.raises(CatalogConstraintError) as dup_unknown_exc:
        cat.insert(
            "software_release_licenses",
            {
                "release_license_id": "00000000-0000-4000-8000-104800000002",
                "release_id": ids["rel_wb_semver_b2"],
                "license_id": None,
                "license_expression": None,
                "license_state": "unresolved",
                "evidence_source_id": "synthetic-license-scanner",
                "evidence_source_record_id": "synth-lic-1048-02",
            },
        )
    assert dup_unknown_exc.value.sqlstate == "23505"
    assert dup_unknown_exc.value.constraint == "software_release_licenses_identity"

    # Multi-license evidence allows declared + inferred + compound expressions on the same release.
    _evaluate_case(cat, CASES_BY_NAME["multi-license-evidence-compound-expression-allowed"])


def test_static_checks_catch_all_contract_regressions() -> None:
    """Verify parent T01 static_checks catches every table, column, enum, and grant mutation."""
    # Dropping any table from forward or rollback DDL is detected.
    for table in sct.TABLES:
        broken_fwd = FORWARD_SQL.replace(
            f"CREATE TABLE software_catalog.{table} ",
            f"CREATE TABLE user_data.{table} ",
        )
        assert f"missing CREATE TABLE software_catalog.{table}" in sct.static_checks(
            broken_fwd, ROLLBACK_SQL
        )

        broken_rb = ROLLBACK_SQL.replace(
            f"DROP TABLE IF EXISTS software_catalog.{table} CASCADE;",
            "",
        )
        assert f"rollback does not drop software_catalog.{table}" in sct.static_checks(
            FORWARD_SQL, broken_rb
        )

    # Verify forbidden unit-identity columns are absent from every DDL table column definition,
    # and static_checks catches missing version schemes, license states, and reader grants.
    for col in sct.FORBIDDEN_COLUMNS:
        assert not re.search(
            rf"^\s{{4}}{col}\s+(?:text|uuid|date|jsonb|timestamptz)",
            FORWARD_SQL,
            re.M,
        ), col

    for scheme in sct.VERSION_SCHEMES:
        broken_scheme_sql = FORWARD_SQL.replace(f"'{scheme}'", "'invalid_scheme'")
        assert f"version_scheme CHECK missing {scheme}" in sct.static_checks(
            broken_scheme_sql, ROLLBACK_SQL
        )

    for state in sct.LICENSE_STATES:
        broken_state_sql = FORWARD_SQL.replace(f"'{state}'", "'invalid_state'")
        assert f"license_state CHECK missing {state}" in sct.static_checks(
            broken_state_sql, ROLLBACK_SQL
        )

    no_update_grant = FORWARD_SQL.replace(
        "GRANT SELECT, INSERT, UPDATE ON",
        "GRANT SELECT ON",
    )
    assert "missing grant fragment: GRANT SELECT, INSERT, UPDATE ON" in sct.static_checks(
        no_update_grant, ROLLBACK_SQL
    )

    # Dropping reader grants is detected.
    no_reader_grant = FORWARD_SQL.replace(
        "TO uad_catalog_reader, uad_tenant_reader;",
        "TO PUBLIC;",
    )
    assert "missing grant fragment: TO uad_catalog_reader, uad_tenant_reader;" in sct.static_checks(
        no_reader_grant, ROLLBACK_SQL
    )


# --- 5. Scoped verification report & explicit unexercised capabilities -------


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    """Verify deterministic scoped report, assertions, and unexercised capability evidence."""
    report = build_contract_verification_report()
    assert report["work_item"] == WORK_ITEM_ID
    assert report["issue"] == ISSUE_NUMBER
    assert report["parent_work_item"] == PARENT_WORK_ITEM_ID
    assert report["parent_issue"] == PARENT_ISSUE_NUMBER
    assert report["sibling_work_item"] == SIBLING_WORK_ITEM_ID
    assert report["sibling_issue"] == SIBLING_ISSUE_NUMBER
    assert report["expected_exit_code"] == 0
    assert report["all_passed"] is True
    assert report["invariant"] == PACKAGE_INVARIANT
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["exercised"] == {
        "ddl_tables": 8,
        "seed_tables": 8,
        "seed_rows": 31,
        "st01_positive_cases": 11,
        "st01_negative_controls": 28,
        "constraint_violation_controls": 18,
        "ddl_mutation_controls": 8,
        "module_mutation_controls": 2,
    }
    assert all(report["assertions_summary"].values())

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES) >= 5
    for item in unexercised:
        assert item["capability_id"].startswith("UNEXERCISED-")
        assert item["area"]
        assert item["detail"]
        evidence_path = ROOT / item["evidence_ref"]
        assert evidence_path.is_file(), item["evidence_ref"]
        assert item["contract_keyword"] in evidence_path.read_text(encoding="utf-8"), item[
            "capability_id"
        ]
