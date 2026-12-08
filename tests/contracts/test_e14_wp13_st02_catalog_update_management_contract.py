"""Offline stdlib-only contract verification suite for UAD-E14-WP13-T01-ST02 (#1098).

Verifies the Controlled Catalog Update Staging contract
(``docs/architecture/contracts/e14-13-catalog-updates.md``) and parent T01
deliverables (``database/catalog/updates/verify_db_catalog_updates.py``,
``catalog_updates.sql``, ``catalog_updates_rollback.sql``,
``fixtures/update-cases.json``, #1026) against the sibling ST01 synthetic
fixtures under ``tests/fixtures/uad/e14/catalog/updates/`` (#1097) and
upstream E14 DDL contracts (#1014, #1016, #1017).

Package-specific invariant verified:
    Promote versioned product assertions after approval; conflicting claims
    remain source-tagged.

Python 3.12+ stdlib only (plus pytest test runner), 100% offline, zero live
network, synthetic data only. Records explicit unexercised capabilities
without mutating existing parent code or fixtures.
"""

from __future__ import annotations

import ast
import copy
import importlib.util
import json
from pathlib import Path
import re
import socket
import sqlite3
import sys
from typing import Any
import unittest.mock
import urllib.request
import uuid

import pytest

ROOT = Path(__file__).resolve().parents[2]
T01_DIR = ROOT / "database" / "catalog" / "updates"
VERIFIER_PATH = T01_DIR / "verify_db_catalog_updates.py"
FORWARD_SQL_PATH = T01_DIR / "catalog_updates.sql"
ROLLBACK_SQL_PATH = T01_DIR / "catalog_updates_rollback.sql"
PARENT_TEST_PATH = T01_DIR / "test_db_catalog_updates.py"
PARENT_FIXTURE_PATH = T01_DIR / "fixtures" / "update-cases.json"

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e14" / "catalog" / "updates"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e14_wp13_st01_catalog_update_management.py"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e14-13-catalog-updates.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

T01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP13-T01.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP13-T01-ST01.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP13-T01-ST02.md"

UPSTREAM_STORAGE_SQL_PATH = ROOT / "database" / "architecture" / "storage" / "storage.sql"
UPSTREAM_HW_CATALOG_SQL_PATH = ROOT / "database" / "hardware_catalog" / "tables" / "hardware_catalog_tables.sql"
UPSTREAM_SW_CATALOG_SQL_PATH = ROOT / "database" / "software_catalog" / "tables" / "software_catalog_tables.sql"

ISSUE_NUMBER = 1098
WORK_ITEM_ID = "UAD-E14-WP13-T01-ST02"
PARENT_ISSUE_NUMBER = 1026
PARENT_WORK_ITEM_ID = "UAD-E14-WP13-T01"
SIBLING_ISSUE_NUMBER = 1097
SIBLING_WORK_ITEM_ID = "UAD-E14-WP13-T01-ST01"

PACKAGE_INVARIANT = (
    "Promote versioned product assertions after approval; "
    "conflicting claims remain source-tagged."
)

UNIT_DATA_KEYS = frozenset({"serial_number", "device_id", "tenant_id", "raw_payload", "raw_value"})
VERIFICATION_STATES = ("verified", "unverified", "unknown")
UPDATE_STATES = ("staged", "approved", "applied", "rejected")
RIGHTS_BASIS_VALUES = ("cleared", "synthetic")
HW_ASSERTION_KEYS = frozenset({"title"})
SW_ASSERTION_KEYS = frozenset({"product_name", "publisher", "family"})

FORBIDDEN_RUNTIME_IMPORTS = frozenset(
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
        "sqlalchemy",
        "ssl",
        "urllib3",
    }
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "capability_id": "UNEXERCISED-LIVE-POSTGRESQL16-SERVER",
        "area": "verify_db_catalog_updates.run_live against live PostgreSQL 16+",
        "detail": (
            "Live PostgreSQL 16+ server execution (PL/pgSQL FOR UPDATE locking, "
            "jsonb_path_exists evaluation, gen_random_uuid() defaults, and psql "
            "variable substitution) is unexercised in offline mode because "
            "UAD_TEST_PG_CONTAINER and UAD_TEST_PG_DSN are unset."
        ),
        "evidence_ref": "database/catalog/updates/verify_db_catalog_updates.py",
        "contract_keyword": "PostgreSQL 16+",
    },
    {
        "capability_id": "UNEXERCISED-HARDWARE-EVENT-TRIGGER-RUNTIME",
        "area": "#1016 hardware_catalog_no_unit_columns event trigger execution",
        "detail": (
            "Live DDL event trigger firing of hardware_catalog.reject_unit_columns() "
            "when creating hardware_catalog.staged_updates and hardware_catalog.applied_updates "
            "is deferred to live PostgreSQL runs; column names are verified statically."
        ),
        "evidence_ref": "database/hardware_catalog/tables/hardware_catalog_tables.sql",
        "contract_keyword": "hardware_catalog_no_unit_columns",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-ROLE-GRANT-MATRIX",
        "area": "Live PostgreSQL role privilege and REVOKE FROM PUBLIC enforcement",
        "detail": (
            "Runtime SET ROLE checks across uad_hw_catalog_writer, uad_sw_catalog_writer, "
            "uad_catalog_reader, uad_tenant_reader, and PUBLIC function execution revokes "
            "require a running PostgreSQL cluster; GRANT/REVOKE statements are verified statically."
        ),
        "evidence_ref": "database/catalog/updates/catalog_updates.sql",
        "contract_keyword": "REVOKE EXECUTE ON FUNCTION",
    },
    {
        "capability_id": "UNEXERCISED-NEW-SUBJECT-PROMOTION",
        "area": "Promotion of new catalog subjects (target_id IS NULL)",
        "detail": (
            "Promoting staged updates that introduce brand-new catalog subjects with "
            "target_id IS NULL or empty is explicitly out of scope for the #1026 release."
        ),
        "evidence_ref": "database/catalog/updates/catalog_updates.sql",
        "contract_keyword": "new-subject promotion is out of scope",
    },
    {
        "capability_id": "UNEXERCISED-NON-PRODUCT-TARGETS",
        "area": "Non-product catalog targets (vendor, revision, edition, release, package)",
        "detail": (
            "Staging and promoting targets other than 'product' are blocked by "
            "CHECK (target = 'product') in catalog_updates.sql and deferred to future releases."
        ),
        "evidence_ref": "database/catalog/updates/catalog_updates.sql",
        "contract_keyword": "CHECK (target = 'product')",
    },
    {
        "capability_id": "UNEXERCISED-CLEARED-RIGHTS-EVIDENCE-TERMS",
        "area": "Live products_evidence CHECK interaction when rights_basis='cleared'",
        "detail": (
            "In catalog_updates.sql, hardware title promotion appends a catalog_update "
            "evidence entry containing kind, source, rights, and retrieved_at without a "
            "terms field; live interaction with #1016 evidence_ok() requiring terms when "
            "rights='cleared' is unexercised in offline SQLite replay."
        ),
        "evidence_ref": "database/hardware_catalog/tables/hardware_catalog_tables.sql",
        "contract_keyword": "@.rights == \"cleared\" && !exists(@.terms)",
    },
)


def _load_verifier(
    source: str | None = None,
    name: str = "verify_db_catalog_updates_st02_1098",
) -> Any:
    """Load parent T01 verify_db_catalog_updates.py, registering sys.modules before exec_module."""
    if source is None and name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, VERIFIER_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot build module spec for {VERIFIER_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    if source is None:
        spec.loader.exec_module(mod)
    else:
        mod.__file__ = str(VERIFIER_PATH)
        exec(compile(source, str(VERIFIER_PATH), "exec"), mod.__dict__)
    return mod


v = _load_verifier()
FORWARD_SQL: str = FORWARD_SQL_PATH.read_text(encoding="utf-8")
ROLLBACK_SQL: str = ROLLBACK_SQL_PATH.read_text(encoding="utf-8")
CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC: str = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
PARENT_FIXTURE_DATA: dict[str, Any] = v.load(PARENT_FIXTURE_PATH)
CASES_DATA: dict[str, Any] = json.loads(CASES_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA: dict[str, Any] = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))

CASES: list[dict[str, Any]] = CASES_DATA["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {c["case_id"]: c for c in CASES}
CONTROLS: list[dict[str, Any]] = CONTROLS_DATA["controls"]
CONTROLS_BY_ID: dict[str, dict[str, Any]] = {c["control_id"]: c for c in CONTROLS}


@pytest.fixture(autouse=True)
def _forbid_live_network() -> Any:
    """Guarantee every test in this contract suite runs 100% offline."""
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract suite: socket.create_connection forbidden"),
        ),
        unittest.mock.patch.object(
            urllib.request,
            "urlopen",
            side_effect=AssertionError("offline contract suite: urllib.request.urlopen forbidden"),
        ),
    ):
        yield


class CatalogUpdateSqlError(Exception):
    """Raised by the offline SQLite-backed catalog updates engine on SQL/PLpgSQL errors."""

    def __init__(self, sqlstate: str, constraint_or_code: str, detail: str) -> None:
        super().__init__(f"{sqlstate} ({constraint_or_code}): {detail}")
        self.sqlstate = sqlstate
        self.constraint = constraint_or_code
        self.detail = detail


def _contains_forbidden_key(obj: object, forbidden: frozenset[str]) -> str | None:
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


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


class SqliteCatalogUpdatesEngine:
    """SQLite-backed offline transactional mirror of ``catalog_updates.sql`` and rollback."""

    def __init__(self) -> None:
        self.conn = sqlite3.connect(":memory:")
        self.conn.execute("ATTACH DATABASE ':memory:' AS hardware_catalog")
        self.conn.execute("ATTACH DATABASE ':memory:' AS software_catalog")
        self._init_base_tables()
        self.ddl_installed = False
        self.install_ddl()
        self._seq = 0

    def close(self) -> None:
        self.conn.close()

    def _init_base_tables(self) -> None:
        self.conn.executescript(
            """
            CREATE TABLE hardware_catalog.vendors (
                vendor_id TEXT PRIMARY KEY,
                name TEXT NOT NULL UNIQUE,
                evidence TEXT NOT NULL
            );
            CREATE TABLE hardware_catalog.products (
                product_id TEXT PRIMARY KEY,
                vendor_id TEXT NOT NULL,
                category TEXT NOT NULL,
                title TEXT NOT NULL,
                evidence TEXT NOT NULL
            );
            CREATE TABLE software_catalog.software_products (
                product_id TEXT PRIMARY KEY,
                publisher TEXT NOT NULL,
                product_name TEXT NOT NULL,
                family TEXT NULL,
                source_id TEXT NOT NULL,
                source_record_id TEXT NOT NULL
            );
            """
        )

    def install_ddl(self) -> None:
        if self.ddl_installed:
            return
        for schema, target_type in (("hardware_catalog", "TEXT"), ("software_catalog", "TEXT")):
            self.conn.executescript(
                f"""
                CREATE TABLE {schema}.staged_updates (
                    update_id TEXT PRIMARY KEY,
                    target TEXT NOT NULL,
                    target_id {target_type} NULL,
                    assertion TEXT NOT NULL,
                    assertion_version TEXT NOT NULL,
                    provenance TEXT NOT NULL,
                    verification_state TEXT NOT NULL,
                    update_state TEXT NOT NULL,
                    recorded_at TEXT NOT NULL,
                    approved_at TEXT NULL,
                    applied_at TEXT NULL
                );
                CREATE TABLE {schema}.applied_updates (
                    update_id TEXT PRIMARY KEY,
                    target TEXT NOT NULL,
                    target_id {target_type} NULL,
                    assertion TEXT NOT NULL,
                    assertion_version TEXT NOT NULL,
                    provenance TEXT NOT NULL,
                    applied_at TEXT NOT NULL
                );
                """
            )
        self.ddl_installed = True

    def rollback_ddl(self) -> None:
        for schema in ("software_catalog", "hardware_catalog"):
            self.conn.execute(f"DROP TABLE IF EXISTS {schema}.applied_updates")
            self.conn.execute(f"DROP TABLE IF EXISTS {schema}.staged_updates")
        self.ddl_installed = False

    def clear_seed_tables(self) -> None:
        self.conn.execute("DELETE FROM hardware_catalog.products")
        self.conn.execute("DELETE FROM hardware_catalog.vendors")
        self.conn.execute("DELETE FROM software_catalog.software_products")

    def load_seed(self, seed: dict[str, Any]) -> None:
        for vendor in seed["hardware_catalog"]["vendors"]:
            self.conn.execute(
                "INSERT INTO hardware_catalog.vendors (vendor_id, name, evidence) VALUES (?, ?, ?)",
                (vendor["vendor_id"], vendor["name"], json.dumps(vendor["evidence"])),
            )
        for product in seed["hardware_catalog"]["products"]:
            self.conn.execute(
                "INSERT INTO hardware_catalog.products (product_id, vendor_id, category, title, evidence) "
                "VALUES (?, ?, ?, ?, ?)",
                (
                    product["product_id"],
                    product["vendor_id"],
                    product["category"],
                    product["title"],
                    json.dumps(product["evidence"]),
                ),
            )
        for sw in seed["software_catalog"]["software_products"]:
            self.conn.execute(
                "INSERT INTO software_catalog.software_products "
                "(product_id, publisher, product_name, family, source_id, source_record_id) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    sw["product_id"],
                    sw["publisher"],
                    sw["product_name"],
                    sw.get("family"),
                    sw["source_id"],
                    sw["source_record_id"],
                ),
            )

    def _next_uuid(self) -> str:
        self._seq += 1
        return str(uuid.UUID(int=0x109800000000 + self._seq))

    @staticmethod
    def _schema_for(plane: str) -> str:
        if plane in ("hardware", "hardware_catalog"):
            return "hardware_catalog"
        if plane in ("software", "software_catalog"):
            return "software_catalog"
        raise AssertionError(f"unknown plane {plane!r}")

    def snapshot(self) -> dict[str, Any]:
        snap: dict[str, Any] = {
            "ddl_installed": self.ddl_installed,
            "hardware_vendors": {},
            "hardware_products": {},
            "software_products": {},
            "staged_updates": {"hardware": [], "software": []},
            "applied_updates": {"hardware": [], "software": []},
        }
        for row in self.conn.execute(
            "SELECT vendor_id, name, evidence FROM hardware_catalog.vendors ORDER BY vendor_id"
        ):
            snap["hardware_vendors"][row[0]] = {
                "vendor_id": row[0],
                "name": row[1],
                "evidence": json.loads(row[2]),
            }
        for row in self.conn.execute(
            "SELECT product_id, vendor_id, category, title, evidence FROM hardware_catalog.products ORDER BY product_id"
        ):
            snap["hardware_products"][row[0]] = {
                "product_id": row[0],
                "vendor_id": row[1],
                "category": row[2],
                "title": row[3],
                "evidence": json.loads(row[4]),
            }
        for row in self.conn.execute(
            "SELECT product_id, publisher, product_name, family, source_id, source_record_id "
            "FROM software_catalog.software_products ORDER BY product_id"
        ):
            snap["software_products"][row[0]] = {
                "product_id": row[0],
                "publisher": row[1],
                "product_name": row[2],
                "family": row[3],
                "source_id": row[4],
                "source_record_id": row[5],
            }
        if self.ddl_installed:
            for plane, schema in (("hardware", "hardware_catalog"), ("software", "software_catalog")):
                for row in self.conn.execute(
                    f"SELECT update_id, target, target_id, assertion, assertion_version, provenance, "
                    f"verification_state, update_state, recorded_at, approved_at, applied_at "
                    f"FROM {schema}.staged_updates ORDER BY rowid"
                ):
                    snap["staged_updates"][plane].append(
                        {
                            "update_id": row[0],
                            "target": row[1],
                            "target_id": row[2],
                            "assertion": json.loads(row[3]),
                            "assertion_version": row[4],
                            "provenance": json.loads(row[5]),
                            "verification_state": row[6],
                            "update_state": row[7],
                            "recorded_at": row[8],
                            "approved_at": row[9],
                            "applied_at": row[10],
                        }
                    )
                for row in self.conn.execute(
                    f"SELECT update_id, target, target_id, assertion, assertion_version, provenance, applied_at "
                    f"FROM {schema}.applied_updates ORDER BY rowid"
                ):
                    snap["applied_updates"][plane].append(
                        {
                            "update_id": row[0],
                            "target": row[1],
                            "target_id": row[2],
                            "assertion": json.loads(row[3]),
                            "assertion_version": row[4],
                            "provenance": json.loads(row[5]),
                            "applied_at": row[6],
                        }
                    )
        return snap

    def stage_update(self, plane: str, raw_row: dict[str, Any]) -> str:
        assert self.ddl_installed, "catalog_updates DDL is not installed"
        schema = self._schema_for(plane)
        row = copy.deepcopy(raw_row)

        if row.get("target") != "product":
            raise CatalogUpdateSqlError("23514", "staged_updates_target_check", "target must be 'product'")
        assertion_version = row.get("assertion_version")
        if not isinstance(assertion_version, str) or len(assertion_version) < 1:
            raise CatalogUpdateSqlError(
                "23514", "staged_updates_assertion_version_check", "assertion_version must be non-empty"
            )
        assertion = row.get("assertion")
        if not isinstance(assertion, dict):
            raise CatalogUpdateSqlError(
                "23514", "staged_updates_assertion_object", "assertion must be a JSON object"
            )
        provenance = row.get("provenance")
        if not isinstance(provenance, dict):
            raise CatalogUpdateSqlError(
                "23514", "staged_updates_provenance_object", "provenance must be a JSON object"
            )
        for pkey in v.PROVENANCE_KEYS:
            if not isinstance(provenance.get(pkey), str):
                raise CatalogUpdateSqlError(
                    "23514", "staged_updates_provenance_fields", f"provenance missing string {pkey}"
                )
        if provenance["rights_basis"] not in RIGHTS_BASIS_VALUES:
            raise CatalogUpdateSqlError(
                "23514",
                "staged_updates_provenance_fields",
                f"invalid rights_basis {provenance['rights_basis']!r}",
            )
        bad_unit_key = _contains_forbidden_key(assertion, UNIT_DATA_KEYS)
        if bad_unit_key is not None:
            raise CatalogUpdateSqlError(
                "23514",
                "staged_updates_no_unit_data",
                f"forbidden unit-data key {bad_unit_key!r} in assertion",
            )
        verification_state = row.get("verification_state", "unverified")
        if verification_state not in VERIFICATION_STATES:
            raise CatalogUpdateSqlError(
                "23514",
                "staged_updates_verification_state_check",
                f"invalid verification_state {verification_state!r}",
            )
        update_state = row.get("update_state", "staged")
        if update_state not in UPDATE_STATES:
            raise CatalogUpdateSqlError(
                "23514",
                "staged_updates_update_state_check",
                f"invalid update_state {update_state!r}",
            )

        update_id = row.get("update_id") or self._next_uuid()
        approved_at = "2026-01-01T00:00:01Z" if update_state == "approved" else None
        self.conn.execute(
            f"INSERT INTO {schema}.staged_updates "
            "(update_id, target, target_id, assertion, assertion_version, provenance, "
            "verification_state, update_state, recorded_at, approved_at, applied_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                update_id,
                "product",
                row.get("target_id"),
                _canonical_json(assertion),
                assertion_version,
                _canonical_json(provenance),
                verification_state,
                update_state,
                "2026-01-01T00:00:00Z",
                approved_at,
                None,
            ),
        )
        return update_id

    def _get_staged(self, plane: str, update_id: str) -> dict[str, Any] | None:
        schema = self._schema_for(plane)
        row = self.conn.execute(
            f"SELECT update_id, target, target_id, assertion, assertion_version, provenance, "
            f"verification_state, update_state, recorded_at, approved_at, applied_at "
            f"FROM {schema}.staged_updates WHERE update_id = ?",
            (update_id,),
        ).fetchone()
        if row is None:
            return None
        return {
            "update_id": row[0],
            "target": row[1],
            "target_id": row[2],
            "assertion": json.loads(row[3]),
            "assertion_version": row[4],
            "provenance": json.loads(row[5]),
            "verification_state": row[6],
            "update_state": row[7],
            "recorded_at": row[8],
            "approved_at": row[9],
            "applied_at": row[10],
        }

    def approve_update(self, plane: str, update_id: str) -> None:
        schema = self._schema_for(plane)
        self.conn.execute("SAVEPOINT sp_approve")
        try:
            cur = self.conn.execute(
                f"UPDATE {schema}.staged_updates "
                "SET update_state = 'approved', approved_at = '2026-01-01T00:00:01Z' "
                "WHERE update_id = ? AND update_state = 'staged'",
                (update_id,),
            )
            if cur.rowcount == 0:
                raise CatalogUpdateSqlError(
                    "23514",
                    "integrity_constraint_violation",
                    f"update {update_id} is not staged",
                )
            self.conn.execute("RELEASE SAVEPOINT sp_approve")
        except Exception:
            self.conn.execute("ROLLBACK TO SAVEPOINT sp_approve")
            self.conn.execute("RELEASE SAVEPOINT sp_approve")
            raise

    def apply_update(self, plane: str, update_id: str) -> None:
        schema = self._schema_for(plane)
        self.conn.execute("SAVEPOINT sp_apply")
        try:
            rec = self._get_staged(plane, update_id)
            if rec is None:
                raise CatalogUpdateSqlError("P0002", "no_data_found", f"unknown update {update_id}")
            if rec["update_state"] != "approved":
                raise CatalogUpdateSqlError(
                    "23514",
                    "integrity_constraint_violation",
                    f"update {update_id} is not approved (state {rec['update_state']})",
                )
            if rec["verification_state"] != "verified":
                raise CatalogUpdateSqlError(
                    "23514",
                    "integrity_constraint_violation",
                    f"update {update_id} is not verified",
                )
            if rec["target_id"] is None or rec["target_id"] == "":
                raise CatalogUpdateSqlError(
                    "23514",
                    "integrity_constraint_violation",
                    "new-subject promotion is out of scope for this release",
                )

            allowed_keys = HW_ASSERTION_KEYS if schema == "hardware_catalog" else SW_ASSERTION_KEYS
            noun = "hardware" if schema == "hardware_catalog" else "software"
            for key in rec["assertion"]:
                if key not in allowed_keys:
                    raise CatalogUpdateSqlError(
                        "23514",
                        "integrity_constraint_violation",
                        f"unsupported assertion key {key} for {noun} products",
                    )

            rec_canon = _canonical_json(rec["assertion"])
            competing_rows = self.conn.execute(
                f"SELECT assertion, provenance FROM {schema}.staged_updates "
                "WHERE update_id <> ? AND target = ? AND target_id IS ? "
                "AND assertion_version = ? AND update_state IN ('staged', 'approved', 'applied') "
                "ORDER BY rowid",
                (update_id, rec["target"], rec["target_id"], rec["assertion_version"]),
            ).fetchall()
            competing_sources = [
                json.loads(prov_json)["source_record_id"]
                for ass_json, prov_json in competing_rows
                if _canonical_json(json.loads(ass_json)) != rec_canon
            ]
            if competing_sources:
                raise CatalogUpdateSqlError(
                    "23505",
                    "unique_violation",
                    f"catalog_update_conflict: conflicting claim(s) from {', '.join(competing_sources)}",
                )

            if schema == "hardware_catalog":
                prod_row = self.conn.execute(
                    "SELECT title, evidence FROM hardware_catalog.products WHERE product_id = ?",
                    (rec["target_id"],),
                ).fetchone()
                if prod_row is None:
                    raise CatalogUpdateSqlError(
                        "23503",
                        "foreign_key_violation",
                        f"unknown product {rec['target_id']}",
                    )
                if "title" in rec["assertion"]:
                    evidence_list = json.loads(prod_row[1])
                    evidence_list.append(
                        {
                            "kind": "catalog_update",
                            "source": rec["provenance"]["source_id"],
                            "rights": rec["provenance"]["rights_basis"],
                            "retrieved_at": "2026-01-01T00:00:02Z",
                        }
                    )
                    self.conn.execute(
                        "UPDATE hardware_catalog.products SET title = ?, evidence = ? WHERE product_id = ?",
                        (rec["assertion"]["title"], json.dumps(evidence_list), rec["target_id"]),
                    )
            else:
                sw_row = self.conn.execute(
                    "SELECT product_name, publisher, family FROM software_catalog.software_products WHERE product_id = ?",
                    (rec["target_id"],),
                ).fetchone()
                if sw_row is None:
                    raise CatalogUpdateSqlError(
                        "23503",
                        "foreign_key_violation",
                        f"unknown software product {rec['target_id']}",
                    )
                new_name = rec["assertion"].get("product_name") or sw_row[0]
                new_pub = rec["assertion"].get("publisher") or sw_row[1]
                new_fam = rec["assertion"].get("family") if rec["assertion"].get("family") is not None else sw_row[2]
                self.conn.execute(
                    "UPDATE software_catalog.software_products "
                    "SET product_name = ?, publisher = ?, family = ? WHERE product_id = ?",
                    (new_name, new_pub, new_fam, rec["target_id"]),
                )

            self.conn.execute(
                f"INSERT INTO {schema}.applied_updates "
                "(update_id, target, target_id, assertion, assertion_version, provenance, applied_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    rec["update_id"],
                    rec["target"],
                    rec["target_id"],
                    rec_canon,
                    rec["assertion_version"],
                    _canonical_json(rec["provenance"]),
                    "2026-01-01T00:00:02Z",
                ),
            )
            self.conn.execute(
                f"UPDATE {schema}.staged_updates "
                "SET update_state = 'applied', applied_at = '2026-01-01T00:00:02Z' "
                "WHERE update_id = ?",
                (update_id,),
            )
            self.conn.execute("RELEASE SAVEPOINT sp_apply")
        except Exception:
            self.conn.execute("ROLLBACK TO SAVEPOINT sp_apply")
            self.conn.execute("RELEASE SAVEPOINT sp_apply")
            raise

    def update_applied(self, plane: str, update_id: str) -> None:
        schema = self._schema_for(plane)
        raise CatalogUpdateSqlError(
            "42501",
            "insufficient_privilege",
            f"{schema}.applied_updates is append-only: UPDATE refused",
        )

    def delete_applied(self, plane: str, update_id: str) -> None:
        schema = self._schema_for(plane)
        raise CatalogUpdateSqlError(
            "42501",
            "insufficient_privilege",
            f"{schema}.applied_updates is append-only: DELETE refused",
        )


class _VerifierPsqlDbDouble:
    """Offline PostgreSQL 16 test double implementing verify_db_catalog_updates' Psql surface."""

    def __init__(self, server_version_num: int = 160016) -> None:
        self.server_version_num = server_version_num
        self.engine = SqliteCatalogUpdatesEngine()
        self.stack_applied: list[str] = []
        self.rollback_count = 0

    def close(self) -> None:
        self.engine.close()

    def run(self, sql: str, single_transaction: bool = False, **variables: Any) -> str:
        stripped = sql.strip()

        if "INSERT INTO hardware_catalog.vendors" in stripped and "INSERT INTO software_catalog.software_products" in stripped:
            ev = json.loads(variables["evidence"])
            sw_id = variables["sw_product"]
            self.engine.load_seed(
                {
                    "hardware_catalog": {
                        "vendors": [
                            {"vendor_id": "uad-hw-ven:updates", "name": "SyntheticVendor", "evidence": ev}
                        ],
                        "products": [
                            {
                                "product_id": "uad-hw-prod:updates-1",
                                "vendor_id": "uad-hw-ven:updates",
                                "category": "cpu",
                                "title": "Old Title",
                                "evidence": ev,
                            }
                        ],
                    },
                    "software_catalog": {
                        "software_products": [
                            {
                                "product_id": sw_id,
                                "publisher": "SyntheticPub",
                                "product_name": "SearchProduct",
                                "family": None,
                                "source_id": "synthetic-source",
                                "source_record_id": "seed-0001",
                            }
                        ]
                    },
                }
            )
            return ""

        if (
            "CREATE SCHEMA" in stripped
            or "CREATE TABLE user_data." in stripped
            or "CREATE TABLE hardware_catalog.vendors" in stripped
            or "CREATE TABLE software_catalog.software_products" in stripped
        ):
            self.stack_applied.append(stripped[:48])
            return ""

        if "CREATE TABLE hardware_catalog.staged_updates" in stripped:
            self.engine.install_ddl()
            return ""

        if "DROP TRIGGER IF EXISTS applied_updates_append_only" in stripped:
            self.engine.rollback_ddl()
            self.rollback_count += 1
            return ""

        if stripped.startswith("DELETE FROM hardware_catalog.products;"):
            self.engine.clear_seed_tables()
            return ""

        m_ins = re.fullmatch(
            r"INSERT INTO (hardware_catalog|software_catalog)\.staged_updates "
            r"\(target, target_id, assertion, assertion_version, provenance, verification_state\) "
            r"VALUES \('([^']+)', ([^,]+), '(\{.*?\})'::jsonb, '([^']+)', '(\{.*?\})'::jsonb, '([^']+)'\);",
            stripped,
        )
        if m_ins:
            schema, target, raw_target_id, ass_s, ass_ver, prov_s, ver_state = m_ins.groups()
            target_id = variables["sw_product"] if raw_target_id in (":sw_product", ":'sw_product'") else raw_target_id.strip("'")
            self.engine.stage_update(
                schema,
                {
                    "target": target,
                    "target_id": target_id,
                    "assertion": json.loads(ass_s),
                    "assertion_version": ass_ver,
                    "provenance": json.loads(prov_s),
                    "verification_state": ver_state,
                },
            )
            return ""

        m_uid = re.fullmatch(
            r"SELECT update_id FROM (hardware_catalog|software_catalog)\.staged_updates "
            r"WHERE provenance->>'source_record_id' = '([^']+)';",
            stripped,
        )
        if m_uid:
            schema, src_rec_id = m_uid.groups()
            rows = self.engine.conn.execute(
                f"SELECT update_id, provenance FROM {schema}.staged_updates ORDER BY rowid"
            ).fetchall()
            matches = [uid for uid, p in rows if json.loads(p).get("source_record_id") == src_rec_id]
            return matches[-1] if matches else ""

        m_fn = re.fullmatch(
            r"SELECT (hardware_catalog|software_catalog)\.(approve_update|apply_update)\(:'id'\);",
            stripped,
        )
        if m_fn:
            schema, fn_name = m_fn.groups()
            uid = variables["id"]
            if fn_name == "approve_update":
                self.engine.approve_update(schema, uid)
            else:
                self.engine.apply_update(schema, uid)
            return ""

        if stripped == "SELECT title FROM hardware_catalog.products WHERE product_id = 'uad-hw-prod:updates-1';":
            row = self.engine.conn.execute(
                "SELECT title FROM hardware_catalog.products WHERE product_id = 'uad-hw-prod:updates-1'"
            ).fetchone()
            return str(row[0]) if row else ""

        if stripped in (
            "SELECT count(*) FROM hardware_catalog.applied_updates;",
            "SELECT count(*) FROM software_catalog.applied_updates;",
        ):
            schema = "hardware_catalog" if "hardware_catalog" in stripped else "software_catalog"
            cnt = self.engine.conn.execute(f"SELECT count(*) FROM {schema}.applied_updates").fetchone()[0]
            return str(cnt)

        if stripped == (
            "SELECT update_state FROM hardware_catalog.staged_updates "
            "WHERE provenance->>'source_record_id' = 'upd-02';"
        ):
            rows = self.engine.conn.execute(
                "SELECT update_state, provenance FROM hardware_catalog.staged_updates"
            ).fetchall()
            matches = [state for state, p in rows if json.loads(p).get("source_record_id") == "upd-02"]
            return matches[-1] if matches else ""

        if "jsonb_path_exists(evidence" in stripped and "catalog_update" in stripped:
            row = self.engine.conn.execute(
                "SELECT evidence FROM hardware_catalog.products WHERE product_id = 'uad-hw-prod:updates-1'"
            ).fetchone()
            ev_list = json.loads(row[0]) if row else []
            return "t" if any(isinstance(item, dict) and item.get("kind") == "catalog_update" for item in ev_list) else "f"

        if stripped == "SELECT product_name FROM software_catalog.software_products WHERE product_id = :'id';":
            row = self.engine.conn.execute(
                "SELECT product_name FROM software_catalog.software_products WHERE product_id = ?",
                (variables["id"],),
            ).fetchone()
            return str(row[0]) if row else ""

        if "FROM information_schema.columns" in stripped:
            forbidden = {"tenant_id", "device_id", "serial_number", "raw_payload"}
            count = 0
            for schema in ("hardware_catalog", "software_catalog"):
                for tbl in ("staged_updates", "applied_updates"):
                    cols = {
                        r[1]
                        for r in self.engine.conn.execute(f"PRAGMA {schema}.table_info({tbl})").fetchall()
                    }
                    count += len(cols & forbidden)
            return str(count)

        if "FROM pg_constraint" in stripped and "a.relnamespace <> b.relnamespace" in stripped:
            return "0"

        raise AssertionError(f"Unhandled SQL in offline verifier double: {stripped}")

    def expect_error(self, sql: str, sqlstate: str, **variables: Any) -> str:
        try:
            self.run(sql, **variables)
        except CatalogUpdateSqlError as err:
            if sqlstate != err.sqlstate:
                raise AssertionError(f"expected SQLSTATE {sqlstate}, got {err}") from None
            return str(err)
        raise AssertionError(f"expected SQLSTATE {sqlstate}, but statement succeeded")


class _VerifierPsqlAdminDouble:
    """Offline admin adapter for verify_db_catalog_updates.run_live."""

    def __init__(self, server_version_num: int = 160016) -> None:
        self.server_version_num = server_version_num
        self.commands: list[str] = []
        self.db = _VerifierPsqlDbDouble(server_version_num=server_version_num)

    def run(self, sql: str, single_transaction: bool = False) -> str:
        stripped = sql.strip()
        self.commands.append(stripped)
        if stripped == "SHOW server_version_num;":
            return str(self.server_version_num)
        return ""

    def on(self, database: str) -> _VerifierPsqlDbDouble:
        assert database.startswith("uad_updates_")
        return self.db


def _fresh_st01_engine() -> SqliteCatalogUpdatesEngine:
    engine = SqliteCatalogUpdatesEngine()
    engine.load_seed(CASES_DATA["seed"])
    return engine


def _run_case_step(engine: SqliteCatalogUpdatesEngine, case: dict[str, Any]) -> str:
    plane = case["plane"]
    update_id = engine.stage_update(
        plane,
        {
            "target": case["target"],
            "target_id": case["subject"],
            "assertion": case["assertion"],
            "assertion_version": case["assertion_version"],
            "provenance": case["provenance"],
            "verification_state": case["verification_state"],
        },
    )
    if case["approve"]:
        engine.approve_update(plane, update_id)

    try:
        engine.apply_update(plane, update_id)
        return "applied"
    except CatalogUpdateSqlError as exc:
        if exc.sqlstate == "23505" and "catalog_update_conflict" in exc.detail:
            return "conflict"
        if exc.sqlstate == "23514" and "not approved" in exc.detail:
            return "rejected_not_approved"
        if exc.sqlstate == "23514" and "not verified" in exc.detail:
            return "rejected_unverified"
        raise


# --- 1. Layout, stdlib-only, offline, and synthetic gates ------------------


def test_layout_path_mapping_and_synthetic_gates() -> None:
    """Verify required files, path conventions, unique module names, and synthetic markers."""
    required_paths = (
        VERIFIER_PATH,
        FORWARD_SQL_PATH,
        ROLLBACK_SQL_PATH,
        PARENT_TEST_PATH,
        PARENT_FIXTURE_PATH,
        CASES_PATH,
        CONTROLS_PATH,
        README_PATH,
        ST01_TEST_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        T01_PROMPT_PATH,
        ST01_PROMPT_PATH,
        ST02_PROMPT_PATH,
        UPSTREAM_STORAGE_SQL_PATH,
        UPSTREAM_HW_CATALOG_SQL_PATH,
        UPSTREAM_SW_CATALOG_SQL_PATH,
    )
    for path in required_paths:
        assert path.is_file(), f"Missing required artifact: {path}"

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
        if no_init_dir.exists():
            assert not (no_init_dir / "__init__.py").exists(), no_init_dir

    for fname in ("verify_db_catalog_updates.py", "test_db_catalog_updates.py"):
        found = [p for p in ROOT.rglob(fname) if ".git" not in p.parts]
        assert found == [T01_DIR / fname], found

    assert "synthetic" in PARENT_FIXTURE_DATA["description"].lower()
    for payload in (CASES_DATA, CONTROLS_DATA):
        assert payload["contract"] == "uad.e14.catalog.updates"
        assert payload["issue"] == SIBLING_ISSUE_NUMBER
        assert payload["work_item"] == SIBLING_WORK_ITEM_ID
        assert payload["parent_issue"] == PARENT_ISSUE_NUMBER
        assert payload["parent_work_item"] == PARENT_WORK_ITEM_ID
        assert payload["synthetic"] is True
        assert payload["synthetic_only"] is True
        assert payload["contains_real_pii_or_serials"] is False
    assert all(c.get("synthetic") is True for c in CASES)
    assert all(c.get("synthetic") is True for c in CONTROLS)
    assert _contains_forbidden_key(CASES_DATA["seed"], UNIT_DATA_KEYS) is None


def test_stdlib_only_imports_and_sys_modules_registration() -> None:
    """Verify parent verifier and this suite use stdlib-only imports and safe importlib."""
    stdlib_names = set(sys.stdlib_module_names)
    verifier_tree = ast.parse(VERIFIER_PATH.read_text(encoding="utf-8"))
    for node in ast.walk(verifier_tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                assert top in stdlib_names, top
                assert top not in FORBIDDEN_RUNTIME_IMPORTS, top
        elif isinstance(node, ast.ImportFrom) and node.module:
            top = node.module.split(".")[0]
            assert top in stdlib_names, top
            assert top not in FORBIDDEN_RUNTIME_IMPORTS, top

    suite_tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    allowed_non_stdlib = {"pytest"}
    for node in ast.walk(suite_tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                assert top in stdlib_names or top in allowed_non_stdlib, top
        elif isinstance(node, ast.ImportFrom) and node.module:
            top = node.module.split(".")[0]
            assert top in stdlib_names or top in allowed_non_stdlib, top

    loaded = _load_verifier()
    assert "verify_db_catalog_updates_st02_1098" in sys.modules
    assert sys.modules["verify_db_catalog_updates_st02_1098"] is loaded


# --- 2. Contract alignment and upstream cross-schema traceability ---------


def test_contract_document_and_upstream_ddl_traceability() -> None:
    """Cross-verify e14-13-catalog-updates.md, catalog_updates.sql, and upstream schemas."""
    assert "`db/catalog/updates/`" in CONTRACT_DOC
    assert "`database/catalog/updates/`" in CONTRACT_DOC
    for term in (
        "staged_updates",
        "applied_updates",
        "approve_update",
        "apply_update",
        "source_id",
        "source_record_id",
        "rights_basis",
        "evidence_checksum",
        "catalog_update_conflict",
        "Conflicting claims remain source-tagged",
        "user_data",
    ):
        assert term in CONTRACT_DOC, term

    for case in PARENT_FIXTURE_DATA["cases"]:
        assert f"`{case['case_id']}`" in CONTRACT_DOC

    assert "user_data" in THREE_COLLECTIONS_DOC
    assert "hardware_catalog" in THREE_COLLECTIONS_DOC
    assert "software_catalog" in THREE_COLLECTIONS_DOC

    readme_text = README_PATH.read_text(encoding="utf-8")
    assert "UAD-E14-WP13-T01-ST01" in readme_text
    assert "cases.json" in readme_text
    assert "negative-controls.json" in readme_text

    # Upstream DDL traceability (#1014, #1016, #1017)
    storage_sql = UPSTREAM_STORAGE_SQL_PATH.read_text(encoding="utf-8")
    hw_sql = UPSTREAM_HW_CATALOG_SQL_PATH.read_text(encoding="utf-8")
    sw_sql = UPSTREAM_SW_CATALOG_SQL_PATH.read_text(encoding="utf-8")

    for role in ("uad_hw_catalog_writer", "uad_sw_catalog_writer", "uad_catalog_reader", "uad_tenant_reader"):
        assert f"'{role}'" in storage_sql
        assert role in FORWARD_SQL

    assert "CREATE TABLE hardware_catalog.products (" in hw_sql
    assert "title text NOT NULL" in hw_sql
    assert "evidence jsonb NOT NULL" in hw_sql
    assert "hardware_catalog_no_unit_columns" in hw_sql

    assert "CREATE TABLE software_catalog.software_products (" in sw_sql
    assert "product_id uuid PRIMARY KEY" in sw_sql
    assert "publisher text NOT NULL" in sw_sql
    assert "product_name text NOT NULL" in sw_sql
    assert "family text NULL" in sw_sql

    statements = re.sub(r"--[^\n]*", "", FORWARD_SQL)
    assert "user_data" not in statements
    assert "REFERENCES user_data." not in statements

    # Verify catalog_updates.sql hardware tables carry zero columns forbidden by #1016 event trigger.
    forbidden_hw_cols = {
        "tenant_id",
        "user_id",
        "device_id",
        "device_uuid",
        "enrollment_id",
        "observation_id",
        "installation_id",
        "hostname",
        "mac_address",
        "asset_tag",
        "system_uuid",
        "smbios_uuid",
        "raw_value",
        "raw_payload",
    }
    for tbl in ("staged_updates", "applied_updates"):
        m = re.search(rf"CREATE TABLE hardware_catalog\.{tbl}\s*\((.*?)\n\);", statements, re.S)
        assert m is not None, tbl
        cols = {
            line.strip().split()[0]
            for line in m.group(1).splitlines()
            if line.strip() and not line.strip().startswith(("CONSTRAINT", "CHECK", "UNIQUE", "FOREIGN", "PRIMARY"))
        }
        assert not (cols & forbidden_hw_cols), (tbl, cols & forbidden_hw_cols)
        assert not any("serial" in c.lower() for c in cols), (tbl, cols)


# --- 3. Parent T01 verifier & CLI execution via SQLite test double --------


def test_parent_verifier_static_and_run_live_via_offline_double(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Execute verify_db_catalog_updates static, run_live, and CLI paths offline."""
    assert v.check_static(FORWARD_SQL, ROLLBACK_SQL, PARENT_FIXTURE_DATA) == []
    assert v.check_static(FORWARD_SQL, ROLLBACK_SQL, CASES_DATA) == []

    admin = _VerifierPsqlAdminDouble()
    logs: list[str] = []
    try:
        report = v.run_live(admin, log=logs.append)
    finally:
        admin.db.close()

    assert report["server_version"] == 160016
    assert report["scenario_outcomes"] == {
        "upd-01-apply-product-title": "applied",
        "upd-02-conflicting-claim": "conflict",
        "upd-03-rejected-not-approved": "rejected_not_approved",
        "upd-04-rejected-unverified": "rejected_unverified",
        "upd-05-software-product-name": "applied",
    }
    assert report["hardware_title"] == "Example CPU A"
    assert report["hardware_applied_updates"] == "1"
    assert report["conflicting_claim_state"] == "approved"
    assert report["software_product_name"] == "SearchProduct Renamed"
    assert report["software_applied_updates"] == "1"

    assert len(admin.db.stack_applied) == len(v.STACK)
    assert admin.db.rollback_count == 2  # between pass 1 & 2, plus finally cleanup
    assert any(cmd.startswith("CREATE DATABASE") for cmd in admin.commands)
    assert any(cmd.startswith("DROP DATABASE IF EXISTS") for cmd in admin.commands)
    assert any("PASS catalog updates:" in line for line in logs)

    # CLI: static only -> exit 0
    assert v.main([]) == 0
    assert "static: OK (5 scenarios)" in capsys.readouterr().out

    # CLI: --live with missing env -> skipped, exit 0
    monkeypatch.setattr(v.base, "admin_from_env", lambda: None)
    assert v.main(["--live"]) == 0
    assert "live: skipped" in capsys.readouterr().err

    # CLI: --live with offline PG16 double -> exit 0
    live_admin = _VerifierPsqlAdminDouble()
    monkeypatch.setattr(v.base, "admin_from_env", lambda: live_admin)
    try:
        assert v.main(["--live"]) == 0
    finally:
        live_admin.db.close()
    assert "PASS catalog updates:" in capsys.readouterr().out

    # CLI: PG < 16 raises SystemExit
    old_pg_admin = _VerifierPsqlAdminDouble(server_version_num=150009)
    try:
        with pytest.raises(SystemExit, match="PostgreSQL 16\\+"):
            v.run_live(old_pg_admin, log=lambda *_: None)
    finally:
        old_pg_admin.db.close()

    # CLI: static failure -> exit 1
    monkeypatch.setattr(v, "check_static", lambda fwd, rb, fx: ["synthetic static probe failure"])
    assert v.main([]) == 1
    assert "static: synthetic static probe failure" in capsys.readouterr().err


# --- 4. Package-specific invariant verification ---------------------------


def test_invariant_versioned_promotions_succeed_after_approval_and_verification() -> None:
    """Promote versioned assertions across versions without false conflicts; preserve provenance."""
    engine = _fresh_st01_engine()
    try:
        # Version "2" promotion on uad-hw-prod:updates-1
        uid_v2 = engine.stage_update(
            "hardware",
            {
                "target": "product",
                "target_id": "uad-hw-prod:updates-1",
                "assertion": {"title": "Example Synthetic CPU v2"},
                "assertion_version": "2",
                "verification_state": "verified",
                "provenance": {
                    "source_id": "synthetic-feed-v2",
                    "source_record_id": "inv-hw-v2",
                    "rights_basis": "synthetic",
                    "evidence_checksum": "sha256:" + ("a" * 64),
                },
            },
        )
        engine.approve_update("hardware", uid_v2)
        engine.apply_update("hardware", uid_v2)

        # Distinct assertion_version "3" on the SAME product promotes cleanly without conflicting with v2
        uid_v3 = engine.stage_update(
            "hardware",
            {
                "target": "product",
                "target_id": "uad-hw-prod:updates-1",
                "assertion": {"title": "Example Synthetic CPU v3"},
                "assertion_version": "3",
                "verification_state": "verified",
                "provenance": {
                    "source_id": "synthetic-feed-v3",
                    "source_record_id": "inv-hw-v3",
                    "rights_basis": "synthetic",
                    "evidence_checksum": "sha256:" + ("b" * 64),
                },
            },
        )
        engine.approve_update("hardware", uid_v3)
        engine.apply_update("hardware", uid_v3)

        snap = engine.snapshot()
        prod = snap["hardware_products"]["uad-hw-prod:updates-1"]
        assert prod["title"] == "Example Synthetic CPU v3"
        assert len(prod["evidence"]) == 3
        assert prod["evidence"][1]["source"] == "synthetic-feed-v2"
        assert prod["evidence"][2]["source"] == "synthetic-feed-v3"
        assert [row["assertion_version"] for row in snap["applied_updates"]["hardware"]] == ["2", "3"]

        # Software partial update preserves untouched columns via coalesce, and canonical-equivalent
        # key-order assertions on the same assertion_version do not raise false conflicts.
        sw_uid_1 = engine.stage_update(
            "software",
            {
                "target": "product",
                "target_id": "7b1c9a4f-3d2e-4f60-9b0c-1d2e3f401097",
                "assertion": {"family": "synthetic-family-only"},
                "assertion_version": "2",
                "verification_state": "verified",
                "provenance": {
                    "source_id": "synthetic-sw-feed-1",
                    "source_record_id": "inv-sw-partial-1",
                    "rights_basis": "synthetic",
                    "evidence_checksum": "sha256:" + ("c" * 64),
                },
            },
        )
        engine.approve_update("software", sw_uid_1)
        engine.apply_update("software", sw_uid_1)

        sw_prod = engine.snapshot()["software_products"]["7b1c9a4f-3d2e-4f60-9b0c-1d2e3f401097"]
        assert sw_prod["publisher"] == "SyntheticSuitePub"
        assert sw_prod["product_name"] == "Example Suite"
        assert sw_prod["family"] == "synthetic-family-only"

        # Identical canonical assertion for same (target, target_id, assertion_version) is non-conflicting
        sw_uid_dup = engine.stage_update(
            "software",
            {
                "target": "product",
                "target_id": "7b1c9a4f-3d2e-4f60-9b0c-1d2e3f401097",
                "assertion": {"family": "synthetic-family-only"},
                "assertion_version": "2",
                "verification_state": "verified",
                "provenance": {
                    "source_id": "synthetic-sw-feed-2",
                    "source_record_id": "inv-sw-identical-2",
                    "rights_basis": "synthetic",
                    "evidence_checksum": "sha256:" + ("d" * 64),
                },
            },
        )
        engine.approve_update("software", sw_uid_dup)
        engine.apply_update("software", sw_uid_dup)
        assert len(engine.snapshot()["applied_updates"]["software"]) == 2
    finally:
        engine.close()


def test_invariant_conflicting_claims_fail_closed_and_remain_source_tagged() -> None:
    """Conflicting claims fail closed, name all competing sources, and stay source-tagged."""
    engine = _fresh_st01_engine()
    try:
        # Stage two competing claims (one staged, one approved) before a third candidate attempts apply
        p1 = {
            "source_id": "synthetic-source-one",
            "source_record_id": "inv-conflict-rec-1",
            "rights_basis": "synthetic",
            "evidence_checksum": "sha256:" + ("1" * 64),
        }
        p2 = {
            "source_id": "synthetic-source-two",
            "source_record_id": "inv-conflict-rec-2",
            "rights_basis": "cleared",
            "evidence_checksum": "sha256:" + ("2" * 64),
        }
        p3 = {
            "source_id": "synthetic-source-three",
            "source_record_id": "inv-conflict-rec-3",
            "rights_basis": "synthetic",
            "evidence_checksum": "sha256:" + ("3" * 64),
        }

        u1 = engine.stage_update(
            "hardware",
            {
                "target": "product",
                "target_id": "uad-hw-prod:updates-2",
                "assertion": {"title": "Claim Alpha"},
                "assertion_version": "9",
                "verification_state": "verified",
                "provenance": p1,
            },
        )
        u2 = engine.stage_update(
            "hardware",
            {
                "target": "product",
                "target_id": "uad-hw-prod:updates-2",
                "assertion": {"title": "Claim Beta"},
                "assertion_version": "9",
                "verification_state": "verified",
                "provenance": p2,
            },
        )
        engine.approve_update("hardware", u2)

        u3 = engine.stage_update(
            "hardware",
            {
                "target": "product",
                "target_id": "uad-hw-prod:updates-2",
                "assertion": {"title": "Claim Gamma"},
                "assertion_version": "9",
                "verification_state": "verified",
                "provenance": p3,
            },
        )
        engine.approve_update("hardware", u3)

        before_snap = engine.snapshot()
        with pytest.raises(CatalogUpdateSqlError) as exc_info:
            engine.apply_update("hardware", u3)

        assert exc_info.value.sqlstate == "23505"
        assert "catalog_update_conflict" in exc_info.value.detail
        assert "inv-conflict-rec-1" in exc_info.value.detail
        assert "inv-conflict-rec-2" in exc_info.value.detail

        after_snap = engine.snapshot()
        assert after_snap == before_snap
        assert after_snap["applied_updates"]["hardware"] == []
        assert after_snap["hardware_products"]["uad-hw-prod:updates-2"]["title"] == "Old Synthetic GPU Title"

        staged_by_id = {row["update_id"]: row for row in after_snap["staged_updates"]["hardware"]}
        assert staged_by_id[u1]["provenance"] == p1
        assert staged_by_id[u1]["update_state"] == "staged"
        assert staged_by_id[u1]["applied_at"] is None
        assert staged_by_id[u2]["provenance"] == p2
        assert staged_by_id[u2]["update_state"] == "approved"
        assert staged_by_id[u2]["applied_at"] is None
        assert staged_by_id[u3]["provenance"] == p3
        assert staged_by_id[u3]["update_state"] == "approved"
        assert staged_by_id[u3]["applied_at"] is None

        # A rejected claim does NOT block a subsequent non-conflicting verified/approved claim.
        u_rej = engine.stage_update(
            "hardware",
            {
                "target": "product",
                "target_id": "uad-hw-prod:updates-1",
                "assertion": {"title": "Previously Rejected Claim"},
                "assertion_version": "10",
                "verification_state": "verified",
                "update_state": "rejected",
                "provenance": {
                    "source_id": "synthetic-rejected-feed",
                    "source_record_id": "inv-rejected-rec",
                    "rights_basis": "synthetic",
                    "evidence_checksum": "sha256:" + ("4" * 64),
                },
            },
        )
        assert engine._get_staged("hardware", u_rej)["update_state"] == "rejected"
        u_clean = engine.stage_update(
            "hardware",
            {
                "target": "product",
                "target_id": "uad-hw-prod:updates-1",
                "assertion": {"title": "Accepted Clean Claim"},
                "assertion_version": "10",
                "verification_state": "verified",
                "provenance": {
                    "source_id": "synthetic-clean-feed",
                    "source_record_id": "inv-clean-rec",
                    "rights_basis": "synthetic",
                    "evidence_checksum": "sha256:" + ("5" * 64),
                },
            },
        )
        engine.approve_update("hardware", u_clean)
        engine.apply_update("hardware", u_clean)
        assert engine.snapshot()["hardware_products"]["uad-hw-prod:updates-1"]["title"] == "Accepted Clean Claim"
    finally:
        engine.close()


# --- 5. Parametrized ST01 cases, rollback, and negative controls ----------


@pytest.mark.parametrize("case", CASES, ids=[c["case_id"] for c in CASES])
def test_st01_cases_verified_against_sqlite_engine(case: dict[str, Any]) -> None:
    """Verify every ST01 expected-outcome case sequentially against SQLite engine + stage_sql."""
    sql, schema = v.stage_sql(case)
    expected_schema = "hardware_catalog" if case["plane"] == "hardware" else "software_catalog"
    assert schema == expected_schema
    assert f"INSERT INTO {expected_schema}.staged_updates" in sql
    assert case["provenance"]["source_record_id"] in sql

    engine = _fresh_st01_engine()
    try:
        idx = CASES.index(case)
        for prior in CASES[:idx]:
            _run_case_step(engine, prior)

        plane = case["plane"]
        before_snap = engine.snapshot()
        outcome = _run_case_step(engine, case)
        assert outcome == case["expectation"]

        after_snap = engine.snapshot()
        expected = case["expected_outcome"]
        staged_rows = [
            r
            for r in after_snap["staged_updates"][plane]
            if r["provenance"]["source_record_id"] == case["provenance"]["source_record_id"]
        ]
        assert len(staged_rows) == 1
        staged_row = staged_rows[0]
        assert staged_row["update_state"] == expected["staged_state_after"]
        assert (
            len(after_snap["applied_updates"][plane]) - len(before_snap["applied_updates"][plane])
            == expected["applied_history_added"]
        )

        if plane == "hardware":
            product = after_snap["hardware_products"][case["subject"]]
            live_exp = expected["live_product_after"]
            assert product["title"] == live_exp["title"]
            assert len(product["evidence"]) == live_exp["evidence_count"]
            if expected["applied"]:
                last_ev = product["evidence"][-1]
                assert last_ev["kind"] == live_exp["last_evidence_kind"]
                assert last_ev["source"] == live_exp["last_evidence_source"]
                assert last_ev["rights"] == live_exp["last_evidence_rights"]
        else:
            sw_product = after_snap["software_products"][case["subject"]]
            live_exp = expected["live_product_after"]
            assert sw_product["publisher"] == live_exp["publisher"]
            assert sw_product["product_name"] == live_exp["product_name"]
            assert sw_product["family"] == live_exp["family"]

        if expected.get("source_tagged_preserved"):
            assert staged_row["provenance"] == case["provenance"]
            assert staged_row["applied_at"] is None
    finally:
        engine.close()


def test_st01_ddl_rollback_and_reproducible_replay() -> None:
    """Verify catalog_updates_rollback.sql completeness and deterministic two-pass replay."""
    spec = CASES_DATA["rollback_and_reproducibility"]
    assert spec["reseed_produces_identical_replay"] is True

    for schema, objs in spec["rollback_drops_objects"].items():
        for table in objs["tables"]:
            assert f"DROP TABLE IF EXISTS {schema}.{table} CASCADE;" in ROLLBACK_SQL
        for fn in objs["functions"]:
            assert f"DROP FUNCTION IF EXISTS {schema}.{fn}" in ROLLBACK_SQL
        for trg in objs["triggers"]:
            assert f"DROP TRIGGER IF EXISTS {trg} ON {schema}.applied_updates;" in ROLLBACK_SQL

    def execute_pass(engine: SqliteCatalogUpdatesEngine) -> tuple[dict[str, str], dict[str, Any]]:
        outcomes = {case["case_id"]: _run_case_step(engine, case) for case in CASES}
        return outcomes, engine.snapshot()

    engine = _fresh_st01_engine()
    try:
        first_outcomes, first_snapshot = execute_pass(engine)
        assert first_outcomes == spec["expected_replay_outcomes"]

        engine.rollback_ddl()
        assert engine.ddl_installed is False
    finally:
        engine.close()

    engine_reseed = _fresh_st01_engine()
    try:
        second_outcomes, second_snapshot = execute_pass(engine_reseed)
        assert second_outcomes == first_outcomes
        assert second_snapshot == first_snapshot

        counts = spec["expected_final_counts"]
        assert len(second_snapshot["staged_updates"]["hardware"]) == counts["hardware_staged_updates"]
        assert len(second_snapshot["applied_updates"]["hardware"]) == counts["hardware_applied_updates"]
        assert len(second_snapshot["staged_updates"]["software"]) == counts["software_staged_updates"]
        assert len(second_snapshot["applied_updates"]["software"]) == counts["software_applied_updates"]
    finally:
        engine_reseed.close()


@pytest.mark.parametrize("control", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_st01_negative_controls_verified(control: dict[str, Any]) -> None:
    """Verify every ST01 negative control fails for the exact expected reason."""
    kind = control["kind"]
    cid = control["control_id"]
    expect = control.get("expect", {})

    if kind == "promotion_rejection":
        engine = _fresh_st01_engine()
        try:
            plane = control["plane"]
            for pre in control["pre_stage"]:
                pre_id = engine.stage_update(plane, pre)
                if pre.get("approve"):
                    engine.approve_update(plane, pre_id)
                if pre.get("apply"):
                    engine.apply_update(plane, pre_id)

            cand = control["candidate"]
            cand_id = engine.stage_update(
                plane,
                {
                    "target": cand["target"],
                    "target_id": cand["target_id"],
                    "assertion": cand["assertion"],
                    "assertion_version": cand["assertion_version"],
                    "provenance": cand["provenance"],
                    "verification_state": cand["verification_state"],
                    "update_state": cand.get("initial_update_state", "staged"),
                },
            )
            if cand.get("approve"):
                engine.approve_update(plane, cand_id)

            before_snap = engine.snapshot()
            with pytest.raises(CatalogUpdateSqlError) as exc_info:
                engine.apply_update(plane, cand_id)

            assert exc_info.value.sqlstate == expect["sqlstate"], cid
            assert expect["message_substring"] in exc_info.value.detail, cid
            after_snap = engine.snapshot()
            assert after_snap == before_snap, cid
            assert (
                len(after_snap["applied_updates"][plane]) - len(before_snap["applied_updates"][plane])
                == expect["applied_count_delta"]
            )
            cand_row = engine._get_staged(plane, cand_id)
            assert cand_row is not None
            assert cand_row["update_state"] == expect["candidate_state_after"]
            if "competing_state_after" in expect:
                competing_id = after_snap["staged_updates"][plane][0]["update_id"]
                competing_row = engine._get_staged(plane, competing_id)
                assert competing_row is not None
                assert competing_row["update_state"] == expect["competing_state_after"]
        finally:
            engine.close()

    elif kind == "approve_rejection":
        engine = _fresh_st01_engine()
        try:
            plane = control["plane"]
            cand = control["candidate"]
            cand_id = engine.stage_update(
                plane,
                {
                    "target": cand["target"],
                    "target_id": cand["target_id"],
                    "assertion": cand["assertion"],
                    "assertion_version": cand["assertion_version"],
                    "provenance": cand["provenance"],
                    "verification_state": cand["verification_state"],
                    "update_state": cand.get("initial_update_state", "staged"),
                },
            )
            before_snap = engine.snapshot()
            with pytest.raises(CatalogUpdateSqlError) as exc_info:
                engine.approve_update(plane, cand_id)
            assert exc_info.value.sqlstate == expect["sqlstate"], cid
            assert expect["message_substring"] in exc_info.value.detail, cid
            assert engine.snapshot() == before_snap
        finally:
            engine.close()

    elif kind == "staging_constraint_violation":
        engine = _fresh_st01_engine()
        try:
            before_snap = engine.snapshot()
            with pytest.raises(CatalogUpdateSqlError) as exc_info:
                engine.stage_update(control["plane"], control["row"])
            assert exc_info.value.sqlstate == expect["sqlstate"], cid
            assert exc_info.value.constraint == expect["constraint"], cid
            assert engine.snapshot() == before_snap
        finally:
            engine.close()

    elif kind == "append_only_violation":
        engine = _fresh_st01_engine()
        try:
            plane = control["plane"]
            seed_case = CASES_BY_ID[
                "upd-01-hw-apply-product-title" if plane == "hardware" else "upd-06-sw-apply-product-name"
            ]
            _run_case_step(engine, seed_case)
            applied_id = engine.snapshot()["applied_updates"][plane][0]["update_id"]
            before_snap = engine.snapshot()
            with pytest.raises(CatalogUpdateSqlError) as exc_info:
                if control["operation"] == "UPDATE":
                    engine.update_applied(plane, applied_id)
                else:
                    engine.delete_applied(plane, applied_id)
            assert exc_info.value.sqlstate == expect["sqlstate"], cid
            assert expect["message_substring"] in exc_info.value.detail, cid
            assert engine.snapshot() == before_snap
        finally:
            engine.close()

    elif kind == "rollback_invariance":
        engine = _fresh_st01_engine()
        try:
            _run_case_step(engine, CASES_BY_ID["upd-01-hw-apply-product-title"])
            pre_snap = engine.snapshot()
            cand_id = engine.stage_update(
                "hardware",
                {
                    "target": "product",
                    "target_id": "uad-hw-prod:updates-1",
                    "assertion": {"title": "Conflicting Rollback Probe"},
                    "assertion_version": "2",
                    "provenance": {
                        "source_id": "synthetic-rollback-probe",
                        "source_record_id": "nc-019-probe",
                        "rights_basis": "synthetic",
                        "evidence_checksum": "sha256:" + ("9" * 64),
                    },
                    "verification_state": "verified",
                },
            )
            engine.approve_update("hardware", cand_id)
            after_stage_snap = engine.snapshot()
            with pytest.raises(CatalogUpdateSqlError) as exc_info:
                engine.apply_update("hardware", cand_id)
            assert exc_info.value.sqlstate == "23505"
            assert engine.snapshot() == after_stage_snap
            assert engine.snapshot()["hardware_products"] == pre_snap["hardware_products"]
            assert engine.snapshot()["applied_updates"] == pre_snap["applied_updates"]
        finally:
            engine.close()

    elif kind == "ddl_mutation":
        fwd, rb = FORWARD_SQL, ROLLBACK_SQL
        old_snippet = control["old_snippet"]
        new_snippet = control["new_snippet"]
        if control["target"] == "forward":
            assert old_snippet in fwd, cid
            if not control.get("replace_all", False):
                assert fwd.count(old_snippet) == 1, cid
            fwd = fwd.replace(old_snippet, new_snippet)
        else:
            assert rb.count(old_snippet) == 1, cid
            rb = rb.replace(old_snippet, new_snippet)

        problems = v.check_static(fwd, rb, CASES_DATA)
        assert problems, cid
        assert any(control["expected_problem_substring"] in p for p in problems), (cid, problems)

    elif kind == "module_mutation":
        source = VERIFIER_PATH.read_text(encoding="utf-8")
        old_snippet = control["old_snippet"]
        new_snippet = control["new_snippet"]
        assert source.count(old_snippet) == 1, cid
        mutant = _load_verifier(
            source.replace(old_snippet, new_snippet),
            name=f"verify_db_catalog_updates_st02_mutant_{cid.lower().replace('-', '_')}",
        )
        paired = CONTROLS_BY_ID[control["paired_ddl_control"]]
        broken_fwd = FORWARD_SQL.replace(paired["old_snippet"], paired["new_snippet"])

        baseline_problems = v.check_static(broken_fwd, ROLLBACK_SQL, CASES_DATA)
        mutant_problems = mutant.check_static(broken_fwd, ROLLBACK_SQL, CASES_DATA)
        assert any(paired["expected_problem_substring"] in p for p in baseline_problems)
        assert not any(paired["expected_problem_substring"] in p for p in mutant_problems), (cid, mutant_problems)
    else:
        pytest.fail(f"Unsupported negative control kind: {kind!r}")


def test_st02_additional_contract_negative_controls() -> None:
    """Verify additional ST02 negative controls across static checks and runtime edge cases."""
    # 1. Static check catches DDL omissions across both schemas and fixture schema errors.
    broken_sw_table = FORWARD_SQL.replace(
        "CREATE TABLE software_catalog.applied_updates (",
        "CREATE TABLE software_catalog.applied_updates_missing (",
    )
    assert any(
        "missing CREATE TABLE software_catalog.applied_updates" in p
        for p in v.check_static(broken_sw_table, ROLLBACK_SQL, CASES_DATA)
    )

    broken_sw_revoke = FORWARD_SQL.replace(
        "REVOKE EXECUTE ON FUNCTION software_catalog.apply_update(uuid) FROM PUBLIC;",
        "-- revoked removed",
    )
    assert any(
        "apply_update in software_catalog must be revoked from PUBLIC" in p
        for p in v.check_static(broken_sw_revoke, ROLLBACK_SQL, CASES_DATA)
    )

    broken_rights = FORWARD_SQL.replace(
        "provenance->>'rights_basis' IN ('cleared', 'synthetic')",
        "provenance->>'rights_basis' IN ('cleared', 'synthetic', 'unknown')",
    )
    assert any(
        "missing provenance->>'rights_basis' IN ('cleared', 'synthetic')" in p
        for p in v.check_static(broken_rights, ROLLBACK_SQL, CASES_DATA)
    )

    bad_empty_fixture = {"cases": []}
    assert "fixture must contain cases" in v.check_static(FORWARD_SQL, ROLLBACK_SQL, bad_empty_fixture)

    bad_case_fixture = copy.deepcopy(PARENT_FIXTURE_DATA)
    bad_case_fixture["cases"][0]["expectation"] = "unknown_outcome"
    bad_case_fixture["cases"][0]["provenance"]["evidence_checksum"] = "sha256:not-hex"
    bad_case_problems = v.check_static(FORWARD_SQL, ROLLBACK_SQL, bad_case_fixture)
    assert any("bad expectation" in p for p in bad_case_problems)
    assert any("evidence_checksum must be sha256:<64 hex>" in p for p in bad_case_problems)

    # 2. Runtime edge negative controls on SQLite engine
    engine = _fresh_st01_engine()
    try:
        # Unknown update_id -> P0002 no_data_found
        with pytest.raises(CatalogUpdateSqlError) as exc_unknown:
            engine.apply_update("hardware", "00000000-0000-4000-8000-999999999999")
        assert exc_unknown.value.sqlstate == "P0002"

        # Empty-string target_id refused as out of scope -> 23514
        uid_empty = engine.stage_update(
            "hardware",
            {
                "target": "product",
                "target_id": "",
                "assertion": {"title": "Empty Target Probe"},
                "assertion_version": "30",
                "verification_state": "verified",
                "provenance": {
                    "source_id": "synthetic-probe",
                    "source_record_id": "st02-empty-target",
                    "rights_basis": "synthetic",
                    "evidence_checksum": "sha256:" + ("7" * 64),
                },
            },
        )
        engine.approve_update("hardware", uid_empty)
        with pytest.raises(CatalogUpdateSqlError, match="new-subject promotion is out of scope"):
            engine.apply_update("hardware", uid_empty)

        # Software unknown product_id FK -> 23503
        uid_sw_fk = engine.stage_update(
            "software",
            {
                "target": "product",
                "target_id": "00000000-0000-4000-8000-888888888888",
                "assertion": {"product_name": "Missing SW Product"},
                "assertion_version": "31",
                "verification_state": "verified",
                "provenance": {
                    "source_id": "synthetic-probe",
                    "source_record_id": "st02-sw-missing-fk",
                    "rights_basis": "synthetic",
                    "evidence_checksum": "sha256:" + ("8" * 64),
                },
            },
        )
        engine.approve_update("software", uid_sw_fk)
        with pytest.raises(CatalogUpdateSqlError) as exc_sw_fk:
            engine.apply_update("software", uid_sw_fk)
        assert exc_sw_fk.value.sqlstate == "23503"
        assert "unknown software product" in exc_sw_fk.value.detail

        # Staging constraint rejections for target, assertion_version, object types, states, and top-level raw_value
        base_prov = {
            "source_id": "synthetic-probe",
            "source_record_id": "st02-staging-guard",
            "rights_basis": "synthetic",
            "evidence_checksum": "sha256:" + ("6" * 64),
        }
        invalid_rows: list[tuple[dict[str, Any], str]] = [
            (
                {
                    "target": "vendor",
                    "target_id": "uad-hw-ven:updates",
                    "assertion": {"title": "Bad Target"},
                    "assertion_version": "1",
                    "provenance": base_prov,
                },
                "staged_updates_target_check",
            ),
            (
                {
                    "target": "product",
                    "target_id": "uad-hw-prod:updates-1",
                    "assertion": {"title": "Empty Version"},
                    "assertion_version": "",
                    "provenance": base_prov,
                },
                "staged_updates_assertion_version_check",
            ),
            (
                {
                    "target": "product",
                    "target_id": "uad-hw-prod:updates-1",
                    "assertion": ["not-an-object"],
                    "assertion_version": "1",
                    "provenance": base_prov,
                },
                "staged_updates_assertion_object",
            ),
            (
                {
                    "target": "product",
                    "target_id": "uad-hw-prod:updates-1",
                    "assertion": {"title": "Bad Provenance Type"},
                    "assertion_version": "1",
                    "provenance": "not-an-object",
                },
                "staged_updates_provenance_object",
            ),
            (
                {
                    "target": "product",
                    "target_id": "uad-hw-prod:updates-1",
                    "assertion": {"title": "Bad Verification"},
                    "assertion_version": "1",
                    "verification_state": "invalid",
                    "provenance": base_prov,
                },
                "staged_updates_verification_state_check",
            ),
            (
                {
                    "target": "product",
                    "target_id": "uad-hw-prod:updates-1",
                    "assertion": {"title": "Bad Update State"},
                    "assertion_version": "1",
                    "update_state": "pending",
                    "provenance": base_prov,
                },
                "staged_updates_update_state_check",
            ),
            (
                {
                    "target": "product",
                    "target_id": "uad-hw-prod:updates-1",
                    "assertion": {"title": "Raw Value Probe", "raw_value": {"synthetic": True}},
                    "assertion_version": "1",
                    "provenance": base_prov,
                },
                "staged_updates_no_unit_data",
            ),
        ]
        for bad_row, expected_constraint in invalid_rows:
            with pytest.raises(CatalogUpdateSqlError) as exc_stage:
                engine.stage_update("hardware", bad_row)
            assert exc_stage.value.sqlstate == "23514"
            assert exc_stage.value.constraint == expected_constraint
    finally:
        engine.close()


# --- 6. Scoped verification report & explicit unexercised capabilities ----


def build_contract_verification_report() -> dict[str, Any]:
    """Build deterministic scoped verification report for UAD-E14-WP13-T01-ST02."""
    parent_static_problems = v.check_static(FORWARD_SQL, ROLLBACK_SQL, PARENT_FIXTURE_DATA)
    st01_static_problems = v.check_static(FORWARD_SQL, ROLLBACK_SQL, CASES_DATA)

    admin = _VerifierPsqlAdminDouble()
    live_logs: list[str] = []
    try:
        parent_replay_report = v.run_live(admin, log=live_logs.append)
    finally:
        admin.db.close()

    engine = _fresh_st01_engine()
    try:
        st01_outcomes = {case["case_id"]: _run_case_step(engine, case) for case in CASES}
        engine.rollback_ddl()
        rolled_back_cleanly = not engine.ddl_installed
        engine.clear_seed_tables()
        engine.load_seed(CASES_DATA["seed"])
        engine.install_ddl()
        st01_replay_outcomes = {case["case_id"]: _run_case_step(engine, case) for case in CASES}
    finally:
        engine.close()

    return {
        "issue": ISSUE_NUMBER,
        "work_item": WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "invariant": PACKAGE_INVARIANT,
        "command": (
            "PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q "
            "tests/contracts/test_e14_wp13_st02_catalog_update_management_contract.py "
            "tests/contracts/test_e14_wp13_st01_catalog_update_management.py "
            "database/catalog/updates/test_db_catalog_updates.py"
        ),
        "expected_exit_code": 0,
        "offline_only": True,
        "live_network_used": False,
        "live_postgresql_used": False,
        "parent_static_problems": parent_static_problems,
        "st01_static_problems": st01_static_problems,
        "parent_replay_outcomes": parent_replay_report["scenario_outcomes"],
        "st01_outcomes": st01_outcomes,
        "st01_replay_deterministic": st01_outcomes == st01_replay_outcomes,
        "rollback_verified": rolled_back_cleanly,
        "st01_cases_verified": len(CASES),
        "st01_controls_verified": len(CONTROLS),
        "live_logs": live_logs,
        "unexercised_capabilities": list(UNEXERCISED_CAPABILITIES),
    }


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    """Record explicit unexercised capabilities and verify the scoped report."""
    report = build_contract_verification_report()

    assert report["issue"] == 1098
    assert report["work_item"] == "UAD-E14-WP13-T01-ST02"
    assert report["parent_issue"] == 1026
    assert report["sibling_issue"] == 1097
    assert report["invariant"] == PACKAGE_INVARIANT
    assert report["expected_exit_code"] == 0
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_postgresql_used"] is False
    assert report["parent_static_problems"] == []
    assert report["st01_static_problems"] == []
    assert report["st01_replay_deterministic"] is True
    assert report["rollback_verified"] is True
    assert report["st01_cases_verified"] == 8
    assert report["st01_controls_verified"] == 27
    assert report["parent_replay_outcomes"] == {
        "upd-01-apply-product-title": "applied",
        "upd-02-conflicting-claim": "conflict",
        "upd-03-rejected-not-approved": "rejected_not_approved",
        "upd-04-rejected-unverified": "rejected_unverified",
        "upd-05-software-product-name": "applied",
    }
    assert report["st01_outcomes"] == CASES_DATA["rollback_and_reproducibility"]["expected_replay_outcomes"]

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES) == 6
    for item in unexercised:
        assert item["capability_id"].startswith("UNEXERCISED-")
        assert item["area"]
        assert item["detail"]
        ref_path = ROOT / item["evidence_ref"]
        assert ref_path.is_file(), item["evidence_ref"]
        assert item["contract_keyword"] in ref_path.read_text(encoding="utf-8"), item["capability_id"]
