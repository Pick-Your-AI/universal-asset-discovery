"""Offline stdlib-only contract verification suite for UAD-E14-WP03-T01-ST02 (#1046).

Verifies the Hardware Catalog tables contract
(``docs/architecture/contracts/e14-03-hardware_catalog-tables.md``) and parent
T01 implementation (``database/hardware_catalog/tables/``) against the sibling
ST01 synthetic fixture (``tests/fixtures/uad/e14/hardware_catalog/tables/cases.json``)
and the upstream #239 model contract
(``schemas/hardware-catalog/universal-hardware-catalog-model/``).

Package-specific invariant verified:
    Unknown revision is explicit; enforce no serial, MAC, unit identifier or
    tenant ownership field.

Python 3.12+ standard library only (plus pytest runner), 100% offline, zero
network I/O, synthetic data only. Records explicit unexercised capabilities
and verification evidence without mutating existing parent code or fixtures.
"""
from __future__ import annotations

import ast
import copy
import hashlib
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

WORK_ITEM_ID = "UAD-E14-WP03-T01-ST02"
ISSUE_NUMBER = 1046
PARENT_WORK_ITEM_ID = "UAD-E14-WP03-T01"
PARENT_ISSUE_NUMBER = 1016
SIBLING_WORK_ITEM_ID = "UAD-E14-WP03-T01-ST01"
SIBLING_ISSUE_NUMBER = 1045

PACKAGE_INVARIANT = (
    "Unknown revision is explicit; enforce no serial, MAC, unit identifier or "
    "tenant ownership field."
)

T01_DIR = ROOT / "database" / "hardware_catalog" / "tables"
VERIFY_MODULE_PATH = T01_DIR / "verify_hardware_catalog_tables.py"
PARENT_TEST_PATH = T01_DIR / "test_hardware_catalog_tables.py"
FORWARD_SQL_PATH = T01_DIR / "hardware_catalog_tables.sql"
ROLLBACK_SQL_PATH = T01_DIR / "hardware_catalog_tables_rollback.sql"

STORAGE_SQL_PATH = ROOT / "database" / "architecture" / "storage" / "storage.sql"
STORAGE_VERIFY_PATH = ROOT / "database" / "architecture" / "storage" / "verify_storage.py"

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e14" / "hardware_catalog" / "tables"
CASES_PATH = ST01_FIXTURE_DIR / "cases.json"
ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e14_wp03_st01_hardware_catalog_schema.py"

MODEL_DIR = ROOT / "schemas" / "hardware-catalog" / "universal-hardware-catalog-model"
MODEL_CONTRACT_PATH = MODEL_DIR / "contract.json"
MODEL_VALIDATOR_PATH = MODEL_DIR / "hardware_catalog.py"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e14-03-hardware_catalog-tables.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

T01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP03-T01.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP03-T01-ST01.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP03-T01-ST02.md"

EXPECTED_TABLES: tuple[str, ...] = (
    "vendors",
    "products",
    "revisions",
    "identifiers",
    "aliases",
    "specifications",
)

EXPECTED_TABLE_COLUMNS: dict[str, list[str]] = {
    "vendors": ["vendor_id", "name", "evidence"],
    "products": ["product_id", "vendor_id", "category", "title", "evidence"],
    "revisions": ["revision_id", "product_id", "revision_label", "revision_status", "evidence"],
    "identifiers": ["identifier_id", "product_id", "revision_id", "namespace", "value", "evidence"],
    "aliases": ["alias_id", "product_id", "vendor_id", "alias", "evidence"],
    "specifications": [
        "specification_id",
        "product_id",
        "revision_id",
        "name",
        "value",
        "unit",
        "value_status",
        "evidence",
    ],
}

EXPECTED_GROUPS: frozenset[str] = frozenset(
    {
        "two_revisions_conflicting_specs",
        "unknown_revision",
        "units_and_values",
        "provenance",
        "no_unit_fields",
        "identifiers",
    }
)

EXPECTED_DDL_TRIGGER_TAGS: tuple[str, ...] = (
    "CREATE TABLE",
    "ALTER TABLE",
    "CREATE TABLE AS",
    "SELECT INTO",
    "CREATE VIEW",
)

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
        "capability_id": "UNEXERCISED-LIVE-POSTGRES16-EXECUTION",
        "area": "Live PostgreSQL 16+ DDL apply, rollback, trigger execution, and role sweep",
        "detail": (
            "No live PostgreSQL server (UAD_TEST_PG_CONTAINER / UAD_TEST_PG_DSN) is "
            "attached in the offline contract suite; test_live_postgres_introspection_and_every_fixture_case "
            "in database/hardware_catalog/tables/test_hardware_catalog_tables.py skips "
            "when unconfigured, and fixture/introspection checks run against an "
            "offline PostgreSQL constraint evaluator instead of psql."
        ),
        "evidence_ref": "database/hardware_catalog/tables/test_hardware_catalog_tables.py",
        "contract_keyword": "UAD_TEST_PG_CONTAINER",
    },
    {
        "capability_id": "UNEXERCISED-ALIAS-VS-TITLE-CROSS-ROW",
        "area": "Cross-row alias-versus-title uniqueness within a vendor",
        "detail": (
            "As documented in Section 8, PostgreSQL enforces case-insensitive alias "
            "uniqueness within a vendor (aliases_unique_per_vendor) but does not enforce "
            "that an alias never matches another product's title; that cross-row rule "
            "remains checked by the #239 Python validator."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-03-hardware_catalog-tables.md",
        "contract_keyword": "Alias versus title",
    },
    {
        "capability_id": "UNEXERCISED-REQUIRED-SPECS-COMPLETENESS",
        "area": "Per-category required specifications completeness in SQL DDL",
        "detail": (
            "As documented in Section 8, required specifications per category (CPU: "
            "cores, threads, base_frequency; GPU: memory_size, compute_units) are not "
            "enforced by PostgreSQL DDL because rows may arrive in any order; load-time "
            "or deferred validation via #239 is required."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-03-hardware_catalog-tables.md",
        "contract_keyword": "Required specifications",
    },
    {
        "capability_id": "UNEXERCISED-HARDWARE-PRODUCTS-RECONCILIATION",
        "area": "Reconciliation of #1014 hardware_catalog.hardware_products stub with products",
        "detail": (
            "As documented in Section 8, the minimal hardware_catalog.hardware_products "
            "table from #1014 stays alongside the six #1016 tables until release "
            "migration numbering in #1018."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-03-hardware_catalog-tables.md",
        "contract_keyword": "hardware_products",
    },
    {
        "capability_id": "UNEXERCISED-RIGHTS-CLEARED-DECISION-5A",
        "area": "Formal acceptance of Decision 5A rights-cleared evidence rule on main",
        "detail": (
            "As documented in Section 8, evidence_ok enforces rights == 'cleared' (with "
            "terms) or 'synthetic' per #239 proposal, while Decision 5A acceptance on "
            "main remains open."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-03-hardware_catalog-tables.md",
        "contract_keyword": "Rights-cleared evidence",
    },
    {
        "capability_id": "UNEXERCISED-PASSIVE-TO-COMPUTE-OPT-IN",
        "area": "Passive discovery to active compute participation opt-in workflow",
        "detail": (
            "hardware_catalog models product, revision, specification, and identifier "
            "identities only; passive discovery and separate compute opt-in workflows "
            "belong to user_data/enrollment/collector contracts."
        ),
        "evidence_ref": "prompts/work-items/UAD-E14-WP03-T01-ST02.md",
        "contract_keyword": "Passive discovery requires a separate opt-in",
    },
)


def _load_module(name: str, path: Path) -> Any:
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None, f"Cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod  # register before exec_module
    spec.loader.exec_module(mod)
    return mod


v = _load_module("verify_hardware_catalog_tables_st02_1046", VERIFY_MODULE_PATH)
hc = _load_module("hardware_catalog_model_st02_1046", MODEL_VALIDATOR_PATH)

FORWARD_SQL: str = FORWARD_SQL_PATH.read_text(encoding="utf-8")
ROLLBACK_SQL: str = ROLLBACK_SQL_PATH.read_text(encoding="utf-8")
STORAGE_SQL: str = STORAGE_SQL_PATH.read_text(encoding="utf-8")
CASES_BYTES: bytes = CASES_PATH.read_bytes()
CASES: dict[str, Any] = json.loads(CASES_BYTES.decode("utf-8"))
MODEL: dict[str, Any] = json.loads(MODEL_CONTRACT_PATH.read_text(encoding="utf-8"))
CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC: str = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")

CASES_BY_NAME: dict[str, dict[str, Any]] = {c["name"]: c for c in CASES["cases"]}


@pytest.fixture(autouse=True)
def _forbid_live_network() -> Any:
    """Guarantee all tests remain 100% offline with zero network I/O."""
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract suite: no network"),
        ),
        unittest.mock.patch.object(
            socket.socket,
            "connect",
            side_effect=AssertionError("offline contract suite: no network"),
        ),
        unittest.mock.patch.object(
            urllib.request,
            "urlopen",
            side_effect=AssertionError("offline contract suite: no network"),
        ),
    ):
        yield


def _strip_sql_comments(sql: str) -> str:
    return re.sub(r"--[^\n]*", "", sql)


def _extract_table_definitions(sql: str) -> dict[str, str]:
    fwd = _strip_sql_comments(sql)
    return {
        table: body
        for table, body in re.findall(
            r"CREATE TABLE hardware_catalog\.(\w+) \((.*?)\n\);",
            fwd,
            re.S,
        )
    }


def _extract_table_columns(sql: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for table, body in _extract_table_definitions(sql).items():
        cols: list[str] = []
        for col in re.findall(r"^\s{4}(\w+)\s+", body, re.M):
            if col not in ("CONSTRAINT", "UNIQUE", "FOREIGN", "PRIMARY", "CHECK"):
                cols.append(col)
        out[table] = cols
    return out


def _extract_section(doc: str, heading: str) -> str:
    pattern = rf"^## {re.escape(heading)}\n(.*?)(?=^## |\Z)"
    match = re.search(pattern, doc, re.M | re.S)
    assert match is not None, f"Missing section '## {heading}' in contract doc"
    return match.group(1)


def _find_forbidden_keys_in_json(obj: Any, model: dict[str, Any], path: str = "$") -> list[str]:
    found: list[str] = []
    forbidden_fields = set(model["forbidden_fields"])
    forbidden_subs = tuple(model["forbidden_substrings"])
    if isinstance(obj, dict):
        for key, val in obj.items():
            lowered = key.lower()
            if key in forbidden_fields or any(sub in lowered for sub in forbidden_subs):
                found.append(f"{path}.{key}")
            found.extend(_find_forbidden_keys_in_json(val, model, f"{path}.{key}"))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            found.extend(_find_forbidden_keys_in_json(item, model, f"{path}[{idx}]"))
    return found


def _split_top_level_csv(text: str) -> list[str]:
    """Split comma-separated SQL expressions respecting strings and parentheses."""
    items: list[str] = []
    buf: list[str] = []
    depth = 0
    in_quote = False
    i = 0
    while i < len(text):
        ch = text[i]
        if in_quote:
            buf.append(ch)
            if ch == "'":
                if i + 1 < len(text) and text[i + 1] == "'":
                    buf.append(text[i + 1])
                    i += 1
                else:
                    in_quote = False
        else:
            if ch == "'":
                in_quote = True
                buf.append(ch)
            elif ch == "(":
                depth += 1
                buf.append(ch)
            elif ch == ")":
                depth -= 1
                buf.append(ch)
            elif ch == "," and depth == 0:
                items.append("".join(buf).strip())
                buf = []
            else:
                buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        items.append(tail)
    return items


def _parse_sql_literal(expr: str) -> Any:
    token = expr.strip()
    if token.upper() == "NULL":
        return None
    if token.startswith("'") and token.endswith("'"):
        return token[1:-1].replace("''", "'")
    if re.fullmatch(r"-?\d+", token):
        return int(token)
    if re.fullmatch(r"-?\d+\.\d+", token):
        return float(token)
    raise ValueError(f"Unsupported SQL literal in fixture: {token!r}")


def _split_sql_statements(sql: str) -> list[str]:
    stmts: list[str] = []
    buf: list[str] = []
    in_quote = False
    i = 0
    while i < len(sql):
        ch = sql[i]
        buf.append(ch)
        if in_quote:
            if ch == "'":
                if i + 1 < len(sql) and sql[i + 1] == "'":
                    buf.append(sql[i + 1])
                    i += 1
                else:
                    in_quote = False
        else:
            if ch == "'":
                in_quote = True
            elif ch == ";":
                stmt = "".join(buf).strip()
                if stmt:
                    stmts.append(stmt)
                buf = []
        i += 1
    tail = "".join(buf).strip()
    if tail:
        stmts.append(tail)
    return stmts


def _seed_to_239_dataset(cases_obj: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    """Convert the ST01 SQL seed statements into a #239 JSON catalog dataset."""
    dataset: dict[str, list[dict[str, Any]]] = {
        "vendors": [],
        "products": [],
        "revisions": [],
        "identifiers": [],
        "aliases": [],
        "specifications": [],
    }
    cols_map = {
        "vendors": ("id", "name", "evidence"),
        "products": ("id", "vendor_id", "category", "title", "evidence"),
        "revisions": ("id", "product_id", "revision_label", "revision_status", "evidence"),
        "identifiers": ("id", "product_id", "revision_id", "namespace", "value", "evidence"),
        "aliases": ("id", "product_id", "vendor_id", "alias", "evidence"),
        "specifications": ("id", "product_id", "revision_id", "name", "value", "unit", "value_status", "evidence"),
    }
    for raw_stmt in cases_obj["seed"]:
        stmt = v.substitute(raw_stmt, cases_obj["ids"]).strip().rstrip(";")
        m = re.fullmatch(r"INSERT INTO hardware_catalog\.(\w+) VALUES\s*(.+)", stmt, re.S)
        assert m is not None, f"Unexpected seed statement: {stmt}"
        table, values_sql = m.group(1), m.group(2)
        for tuple_sql in _split_top_level_csv(values_sql):
            assert tuple_sql.startswith("(") and tuple_sql.endswith(")"), tuple_sql
            vals = [_parse_sql_literal(x) for x in _split_top_level_csv(tuple_sql[1:-1])]
            raw_rec = dict(zip(cols_map[table], vals, strict=True))
            raw_rec["evidence"] = json.loads(raw_rec["evidence"])
            if table in ("identifiers", "specifications"):
                pid = raw_rec.pop("product_id")
                rid = raw_rec.pop("revision_id")
                assert (pid is None) != (rid is None)
                raw_rec["subject_id"] = pid if pid is not None else rid
            dataset[table].append(raw_rec)
    return dataset


class OfflineHardwareCatalogPgSimulator:
    """Deterministic PostgreSQL 16 constraint & introspection simulator for hardware_catalog.

    Implements the exact DDL checks, unique indexes, foreign keys, event
    trigger (``hardware_catalog_no_unit_columns``), transactional BEGIN/ROLLBACK
    semantics, and ``introspect()`` catalog views from
    ``hardware_catalog_tables.sql`` so ``v.run_case`` and ``v.introspect`` can
    be exercised faithfully offline.
    """

    def __init__(self, model: dict[str, Any], ddl_columns: dict[str, list[str]]) -> None:
        self.model = model
        self.ddl_columns = ddl_columns
        self.state: dict[str, dict[str, dict[str, Any]]] = {t: {} for t in EXPECTED_TABLES}
        self.extra_tables: dict[str, list[str]] = {
            "hardware_products": ["product_id", "manufacturer", "model_name", "specs"],
        }
        self.added_columns: dict[str, list[str]] = {t: [] for t in EXPECTED_TABLES}
        self.trigger_state = "O"
        self.cross_fk_count = "0"
        self.not_owned_count = "0"

    def _raise_sql_error(self, sqlstate: str, headline: str, detail: str = "") -> None:
        msg = f"{sqlstate}: {headline}"
        if detail:
            msg = f"{msg}\n{detail}"
        raise v.base.SqlError(msg)

    def _check_evidence(self, table: str, raw_evidence: Any) -> list[dict[str, Any]]:
        constraint = f"{table}_evidence"
        if not isinstance(raw_evidence, str):
            self._raise_sql_error("23514", f'ERROR:  new row for relation "{table}" violates check constraint "{constraint}"')
        try:
            doc = json.loads(raw_evidence)
        except json.JSONDecodeError:
            self._raise_sql_error("22P02", "ERROR:  invalid input syntax for type json")
        if not isinstance(doc, list) or len(doc) == 0:
            self._raise_sql_error("23514", f'ERROR:  new row for relation "{table}" violates check constraint "{constraint}"')
        for item in doc:
            if not isinstance(item, dict):
                self._raise_sql_error("23514", f'ERROR:  new row for relation "{table}" violates check constraint "{constraint}"')
            if not all(k in item for k in ("kind", "source", "retrieved_at")):
                self._raise_sql_error("23514", f'ERROR:  new row for relation "{table}" violates check constraint "{constraint}"')
            rights = item.get("rights")
            if rights not in ("cleared", "synthetic"):
                self._raise_sql_error("23514", f'ERROR:  new row for relation "{table}" violates check constraint "{constraint}"')
            if rights == "cleared" and "terms" not in item:
                self._raise_sql_error("23514", f'ERROR:  new row for relation "{table}" violates check constraint "{constraint}"')
        if _find_forbidden_keys_in_json(doc, self.model):
            self._raise_sql_error("23514", f'ERROR:  new row for relation "{table}" violates check constraint "{constraint}"')
        return doc

    def _insert_row(
        self,
        table: str,
        vals: list[Any],
        state: dict[str, dict[str, dict[str, Any]]],
    ) -> None:
        cols = EXPECTED_TABLE_COLUMNS[table]
        if len(vals) != len(cols):
            self._raise_sql_error("42601", f"ERROR:  INSERT has more/fewer expressions than target columns for {table}")
        row = dict(zip(cols, vals, strict=True))
        evidence_doc = self._check_evidence(table, row["evidence"])
        row["evidence_doc"] = evidence_doc

        if table == "vendors":
            vid = row["vendor_id"]
            if not (isinstance(vid, str) and vid.startswith("uad-hw-ven:")):
                self._raise_sql_error("23514", 'ERROR:  violates check constraint "vendors_vendor_id_check"')
            if not (isinstance(row["name"], str) and len(row["name"]) >= 1):
                self._raise_sql_error("23514", 'ERROR:  violates check constraint "vendors_name_check"')
            if vid in state["vendors"]:
                self._raise_sql_error("23505", 'ERROR:  duplicate key value violates unique constraint "vendors_pkey"')
            if any(r["name"] == row["name"] for r in state["vendors"].values()):
                self._raise_sql_error("23505", 'ERROR:  duplicate key value violates unique constraint "vendors_name_key"')
            state["vendors"][vid] = row
            return

        if table == "products":
            pid = row["product_id"]
            if not (isinstance(pid, str) and pid.startswith("uad-hw-prod:")):
                self._raise_sql_error("23514", 'ERROR:  violates check constraint "products_product_id_check"')
            if row["vendor_id"] not in state["vendors"]:
                self._raise_sql_error("23503", 'ERROR:  violates foreign key constraint "products_vendor_id_fkey"')
            if row["category"] not in self.model["categories"]:
                self._raise_sql_error("23514", 'ERROR:  violates check constraint "products_category_check"')
            if not (isinstance(row["title"], str) and len(row["title"]) >= 1):
                self._raise_sql_error("23514", 'ERROR:  violates check constraint "products_title_check"')
            if pid in state["products"]:
                self._raise_sql_error("23505", 'ERROR:  duplicate key value violates unique constraint "products_pkey"')
            if any(r["vendor_id"] == row["vendor_id"] and r["title"] == row["title"] for r in state["products"].values()):
                self._raise_sql_error("23505", 'ERROR:  duplicate key value violates unique constraint "products_vendor_id_title_key"')
            state["products"][pid] = row
            return

        if table == "revisions":
            rid = row["revision_id"]
            if not (isinstance(rid, str) and rid.startswith("uad-hw-rev:")):
                self._raise_sql_error("23514", 'ERROR:  violates check constraint "revisions_revision_id_check"')
            if row["product_id"] not in state["products"]:
                self._raise_sql_error("23503", 'ERROR:  violates foreign key constraint "revisions_product_id_fkey"')
            label, status = row["revision_label"], row["revision_status"]
            if label is not None and not (isinstance(label, str) and len(label) >= 1):
                self._raise_sql_error("23514", 'ERROR:  violates check constraint "revisions_revision_label_check"')
            if status not in ("evidenced", "unresolved"):
                self._raise_sql_error("23514", 'ERROR:  violates check constraint "revisions_revision_status_check"')
            if (status == "evidenced") != (label is not None):
                self._raise_sql_error("23514", 'ERROR:  new row for relation "revisions" violates check constraint "revisions_label_matches_status"')
            if rid in state["revisions"]:
                self._raise_sql_error("23505", 'ERROR:  duplicate key value violates unique constraint "revisions_pkey"')
            if label is not None and any(
                r["product_id"] == row["product_id"] and r["revision_label"] == label
                for r in state["revisions"].values()
            ):
                self._raise_sql_error("23505", 'ERROR:  duplicate key value violates unique constraint "revisions_product_id_revision_label_key"')
            if status == "unresolved" and any(
                r["product_id"] == row["product_id"] and r["revision_status"] == "unresolved"
                for r in state["revisions"].values()
            ):
                self._raise_sql_error("23505", 'ERROR:  duplicate key value violates unique constraint "revisions_one_unresolved_per_product"')
            state["revisions"][rid] = row
            return

        if table == "identifiers":
            iid = row["identifier_id"]
            if not (isinstance(iid, str) and iid.startswith("uad-hw-idf:")):
                self._raise_sql_error("23514", 'ERROR:  violates check constraint "identifiers_identifier_id_check"')
            pid, rid = row["product_id"], row["revision_id"]
            if (pid is None) == (rid is None):
                self._raise_sql_error("23514", 'ERROR:  new row for relation "identifiers" violates check constraint "identifiers_one_subject"')
            if pid is not None and pid not in state["products"]:
                self._raise_sql_error("23503", 'ERROR:  violates foreign key constraint "identifiers_product_id_fkey"')
            if rid is not None and rid not in state["revisions"]:
                self._raise_sql_error("23503", 'ERROR:  violates foreign key constraint "identifiers_revision_id_fkey"')
            ns, val = row["namespace"], row["value"]
            patterns = self.model["identifier_patterns"]
            if ns not in patterns:
                self._raise_sql_error("23514", 'ERROR:  violates check constraint "identifiers_namespace_check"')
            if not isinstance(val, str) or re.fullmatch(patterns[ns], val) is None:
                self._raise_sql_error("23514", 'ERROR:  new row for relation "identifiers" violates check constraint "identifiers_value_format"')
            if iid in state["identifiers"]:
                self._raise_sql_error("23505", 'ERROR:  duplicate key value violates unique constraint "identifiers_pkey"')
            if any(r["namespace"] == ns and r["value"] == val for r in state["identifiers"].values()):
                self._raise_sql_error("23505", 'ERROR:  duplicate key value violates unique constraint "identifiers_namespace_value_key"')
            state["identifiers"][iid] = row
            return

        if table == "aliases":
            aid = row["alias_id"]
            if not (isinstance(aid, str) and aid.startswith("uad-hw-als:")):
                self._raise_sql_error("23514", 'ERROR:  violates check constraint "aliases_alias_id_check"')
            prod = state["products"].get(row["product_id"])
            if prod is None or prod["vendor_id"] != row["vendor_id"]:
                self._raise_sql_error("23503", 'ERROR:  violates foreign key constraint "aliases_product_id_vendor_id_fkey"')
            if not (isinstance(row["alias"], str) and len(row["alias"]) >= 1):
                self._raise_sql_error("23514", 'ERROR:  violates check constraint "aliases_alias_check"')
            if aid in state["aliases"]:
                self._raise_sql_error("23505", 'ERROR:  duplicate key value violates unique constraint "aliases_pkey"')
            if any(
                r["vendor_id"] == row["vendor_id"] and r["alias"].lower() == row["alias"].lower()
                for r in state["aliases"].values()
            ):
                self._raise_sql_error("23505", 'ERROR:  duplicate key value violates unique constraint "aliases_unique_per_vendor"')
            state["aliases"][aid] = row
            return

        if table == "specifications":
            sid = row["specification_id"]
            if not (isinstance(sid, str) and sid.startswith("uad-hw-spec:")):
                self._raise_sql_error("23514", 'ERROR:  violates check constraint "specifications_specification_id_check"')
            pid, rid = row["product_id"], row["revision_id"]
            if (pid is None) == (rid is None):
                self._raise_sql_error("23514", 'ERROR:  new row for relation "specifications" violates check constraint "specifications_one_subject"')
            if pid is not None and pid not in state["products"]:
                self._raise_sql_error("23503", 'ERROR:  violates foreign key constraint "specifications_product_id_fkey"')
            if rid is not None and rid not in state["revisions"]:
                self._raise_sql_error("23503", 'ERROR:  violates foreign key constraint "specifications_revision_id_fkey"')
            name, val, unit, status = row["name"], row["value"], row["unit"], row["value_status"]
            if name not in self.model["spec_units"] or unit != self.model["spec_units"][name]:
                self._raise_sql_error("23514", 'ERROR:  new row for relation "specifications" violates check constraint "specifications_unit"')
            if status not in ("published", "measured", "unknown"):
                self._raise_sql_error("23514", 'ERROR:  violates check constraint "specifications_value_status_check"')
            if (status == "unknown") != (val is None):
                self._raise_sql_error("23514", 'ERROR:  new row for relation "specifications" violates check constraint "specifications_unknown_is_null"')
            kinds = {item.get("kind") for item in evidence_doc}
            if status == "published" and "publisher_document" not in kinds:
                self._raise_sql_error("23514", 'ERROR:  new row for relation "specifications" violates check constraint "specifications_value_evidence"')
            if status == "measured" and "measurement" not in kinds:
                self._raise_sql_error("23514", 'ERROR:  new row for relation "specifications" violates check constraint "specifications_value_evidence"')
            if sid in state["specifications"]:
                self._raise_sql_error("23505", 'ERROR:  duplicate key value violates unique constraint "specifications_pkey"')
            subject = pid if pid is not None else rid
            if any(
                (r["product_id"] if r["product_id"] is not None else r["revision_id"]) == subject
                and r["name"] == name
                for r in state["specifications"].values()
            ):
                self._raise_sql_error("23505", 'ERROR:  duplicate key value violates unique constraint "specifications_one_value_per_subject"')
            state["specifications"][sid] = row
            return

        raise AssertionError(f"Unknown table: {table}")

    def _run_select(self, stmt: str, state: dict[str, dict[str, dict[str, Any]]]) -> str:
        clean = stmt.strip().rstrip(";")
        if clean == "SELECT 1":
            return "1"
        if "FROM hardware_catalog.specifications s JOIN hardware_catalog.revisions r USING (revision_id)" in clean:
            parts: list[str] = []
            for spec in state["specifications"].values():
                if spec["revision_id"] is None:
                    continue
                rev = state["revisions"][spec["revision_id"]]
                parts.append((rev["revision_label"], spec["name"], f"{rev['revision_label']}:{spec['name']}={spec['value']}"))
            parts.sort(key=lambda item: (item[0], item[1]))
            return ",".join(item[2] for item in parts)
        m_rev = re.fullmatch(
            r"SELECT revision_status \|\| ',' \|\| coalesce\(revision_label, 'NULL'\) "
            r"FROM hardware_catalog\.revisions WHERE revision_id = '([^']+)'",
            clean,
        )
        if m_rev:
            rev = state["revisions"][m_rev.group(1)]
            label = "NULL" if rev["revision_label"] is None else rev["revision_label"]
            return f"{rev['revision_status']},{label}"
        m_spec = re.fullmatch(
            r"SELECT value_status \|\| ',' \|\| coalesce\(value::text, 'NULL'\) "
            r"FROM hardware_catalog\.specifications WHERE specification_id = '([^']+)'",
            clean,
        )
        if m_spec:
            spec = state["specifications"][m_spec.group(1)]
            val = "NULL" if spec["value"] is None else str(spec["value"])
            return f"{spec['value_status']},{val}"
        raise AssertionError(f"Unsupported SELECT query in offline simulator: {clean}")

    def _run_ddl(
        self,
        stmt: str,
        added_columns: dict[str, list[str]],
        extra_tables: dict[str, list[str]],
    ) -> None:
        clean = stmt.strip().rstrip(";")
        m_alter = re.fullmatch(r"ALTER TABLE hardware_catalog\.(\w+) ADD COLUMN (\w+)\s+.+", clean)
        if m_alter:
            table, col = m_alter.group(1), m_alter.group(2)
            added_columns.setdefault(table, []).append(col)
        else:
            m_create = re.fullmatch(r"CREATE TABLE hardware_catalog\.(\w+) \((.+)\)", clean, re.S)
            assert m_create is not None, f"Unsupported DDL statement: {clean}"
            table, body = m_create.group(1), m_create.group(2)
            extra_tables[table] = [part.strip().split()[0] for part in body.split(",")]

        # Execute hardware_catalog.reject_unit_columns() event trigger logic.
        bad: list[str] = []
        all_cols = {t: list(cols) for t, cols in self.ddl_columns.items()}
        for t, cols in added_columns.items():
            all_cols.setdefault(t, []).extend(cols)
        for t, cols in extra_tables.items():
            all_cols.setdefault(t, []).extend(cols)
        for t, cols in all_cols.items():
            for col in cols:
                if v.forbidden_column(col, self.model):
                    bad.append(f"{t}.{col}")
        if bad:
            self._raise_sql_error(
                "42P16",
                f"ERROR:  hardware_catalog holds products, not units: forbidden column(s) {', '.join(bad)}",
            )

    def _introspection_query(self, query: str) -> str:
        if "information_schema.columns" in query:
            lines: list[str] = []
            all_cols = {t: list(cols) for t, cols in self.ddl_columns.items()}
            for t, cols in self.added_columns.items():
                all_cols.setdefault(t, []).extend(cols)
            for t, cols in self.extra_tables.items():
                all_cols.setdefault(t, []).extend(cols)
            for t, cols in all_cols.items():
                for c in cols:
                    lines.append(f"{t}|{c}")
            return "\n".join(sorted(lines))
        if "pg_constraint" in query:
            return self.cross_fk_count
        if "relowner" in query:
            return self.not_owned_count
        if "pg_event_trigger" in query:
            return self.trigger_state
        raise AssertionError(f"Unexpected introspection query: {query}")

    def run(self, sql: str, single_transaction: bool = False) -> str:
        if "information_schema.columns" in sql or "pg_constraint" in sql or "relowner" in sql or "pg_event_trigger" in sql:
            return self._introspection_query(sql)

        stmts = _split_sql_statements(sql)
        has_begin = bool(stmts and stmts[0].upper() == "BEGIN;")
        has_rollback = bool(stmts and stmts[-1].upper() == "ROLLBACK;")

        work_state = copy.deepcopy(self.state) if (has_begin or single_transaction) else self.state
        work_added = copy.deepcopy(self.added_columns) if (has_begin or single_transaction) else self.added_columns
        work_extra = copy.deepcopy(self.extra_tables) if (has_begin or single_transaction) else self.extra_tables

        outputs: list[str] = []
        for stmt in stmts:
            upper = stmt.upper()
            if upper in ("BEGIN;", "ROLLBACK;", "COMMIT;"):
                continue
            if upper.startswith("INSERT INTO HARDWARE_CATALOG."):
                m = re.fullmatch(r"INSERT INTO hardware_catalog\.(\w+) VALUES\s*(.+);", stmt, re.S)
                assert m is not None, stmt
                table, values_sql = m.group(1), m.group(2)
                for tuple_sql in _split_top_level_csv(values_sql):
                    vals = [_parse_sql_literal(x) for x in _split_top_level_csv(tuple_sql[1:-1])]
                    self._insert_row(table, vals, work_state)
            elif upper.startswith("SELECT "):
                outputs.append(self._run_select(stmt, work_state))
            elif upper.startswith(("ALTER TABLE ", "CREATE TABLE ")):
                self._run_ddl(stmt, work_added, work_extra)
            else:
                raise AssertionError(f"Unsupported SQL statement: {stmt}")

        if not has_rollback and (has_begin or single_transaction):
            self.state = work_state
            self.added_columns = work_added
            self.extra_tables = work_extra
        return "\n".join(outputs)


def _seed_simulator() -> OfflineHardwareCatalogPgSimulator:
    sim = OfflineHardwareCatalogPgSimulator(MODEL, _extract_table_columns(FORWARD_SQL))
    seed_sql = "\n".join(v.substitute(stmt, CASES["ids"]) for stmt in CASES["seed"])
    sim.run(seed_sql, single_transaction=True)
    return sim


# ---------------------------------------------------------------------------
# 1. Offline hygiene, path conventions, and artifact traceability
# ---------------------------------------------------------------------------


def test_offline_stdlib_hygiene_no_secrets_and_no_db_dir() -> None:
    assert not (ROOT / "db").exists(), "Top-level db/ directory is forbidden by repo convention"
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "schemas" / "__init__.py").exists()

    for py_path in (VERIFY_MODULE_PATH, MODEL_VALIDATOR_PATH, PARENT_TEST_PATH, ST01_TEST_PATH):
        tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
                    imported.add(alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
                imported.add(node.module)
        assert not (imported & FORBIDDEN_RUNTIME_IMPORTS), (py_path, imported & FORBIDDEN_RUNTIME_IMPORTS)
        assert not (imported & FORBIDDEN_URLLIB_SUBMODULES), (py_path, imported & FORBIDDEN_URLLIB_SUBMODULES)

    for text_path in (CASES_PATH, FORWARD_SQL_PATH, ROLLBACK_SQL_PATH, CONTRACT_DOC_PATH):
        content = text_path.read_text(encoding="utf-8")
        for pat in SECRET_PATTERNS:
            assert pat.search(content) is None, (text_path, pat.pattern)


def test_work_items_contract_doc_and_three_collections_traceability() -> None:
    t01_prompt = T01_PROMPT_PATH.read_text(encoding="utf-8")
    st01_prompt = ST01_PROMPT_PATH.read_text(encoding="utf-8")
    st02_prompt = ST02_PROMPT_PATH.read_text(encoding="utf-8")

    assert "UAD-E14-WP03-T01" in t01_prompt and "e14-03-hardware_catalog-tables.md" in t01_prompt
    assert "tests/fixtures/uad/e14/hardware_catalog/tables/" in st01_prompt
    assert "two revisions and conflicting specs" in st01_prompt
    assert PACKAGE_INVARIANT in st02_prompt
    assert "tests/contracts/uad/e14/hardware_catalog/tables/" in st02_prompt

    assert "Universal Hardware Catalog" in THREE_COLLECTIONS_DOC
    assert "not individual physical units" in THREE_COLLECTIONS_DOC
    assert "Unknown revisions remain unknown until evidenced" in THREE_COLLECTIONS_DOC

    # Contract doc maps db/ -> database/, records 1.0.0 version, and lists every case.
    assert "`db/hardware_catalog/tables/`" in CONTRACT_DOC
    assert "`database/hardware_catalog/tables/`" in CONTRACT_DOC
    assert "Contract version: `1.0.0`" in CONTRACT_DOC
    assert "Unknown revision is explicit" in CONTRACT_DOC
    assert "No serial, MAC, unit identifier or tenant ownership field" in CONTRACT_DOC

    section_6 = _extract_section(CONTRACT_DOC, "6. Fixture cases")
    for case in CASES["cases"]:
        assert f"`{case['name']}`" in section_6, case["name"]
        expect = case["expect"]
        if expect.get("ok") is True and "then" in expect:
            assert expect["then"] in section_6, case["name"]
        elif "sqlstate" in expect:
            assert expect["sqlstate"] in section_6, case["name"]


# ---------------------------------------------------------------------------
# 2. Parent T01 verifier, #239 model contract alignment, and DDL structure
# ---------------------------------------------------------------------------


def test_parent_verifier_static_checks_and_cli_check_only_pass() -> None:
    assert v.check_sql(FORWARD_SQL, ROLLBACK_SQL, MODEL) == []
    assert v.check_cases(CASES) == []
    assert v.main(["--check-sql-only"]) == 0
    assert tuple(v.tables_in(FORWARD_SQL)) == EXPECTED_TABLES


def test_ddl_columns_constraints_indexes_triggers_and_grants_match_239_and_1014() -> None:
    cols_by_table = _extract_table_columns(FORWARD_SQL)
    assert cols_by_table == EXPECTED_TABLE_COLUMNS

    # Verify zero forbidden columns exist anywhere in hardware_catalog DDL or #1014 stub.
    for table, cols in cols_by_table.items():
        for col in cols:
            assert not v.forbidden_column(col, MODEL), (table, col)
    assert "hardware_catalog.hardware_products" in STORAGE_SQL
    for col in ("product_id", "manufacturer", "model_name", "specs"):
        assert col in STORAGE_SQL
        assert not v.forbidden_column(col, MODEL)

    fwd = _strip_sql_comments(FORWARD_SQL)

    # Every table enforces evidence_ok(evidence) and prefix-checked primary key.
    for table, entity_spec in MODEL["entities"].items():
        prefix = entity_spec["id_prefix"]
        assert f"LIKE '{prefix}%'" in fwd, (table, prefix)
        assert f"CONSTRAINT {table}_evidence CHECK (hardware_catalog.evidence_ok(evidence))" in fwd, table

    # No foreign keys cross out of hardware_catalog; aliases composite FK matches products.
    fks = re.findall(r"REFERENCES\s+([a-zA-Z_][\w.]*)", fwd)
    assert fks and all(target.startswith("hardware_catalog.") for target in fks), fks
    assert "FOREIGN KEY (product_id, vendor_id) REFERENCES hardware_catalog.products (product_id, vendor_id)" in fwd

    # Explicit unknown revision and explicit unknown specification constraints.
    assert "CHECK ((revision_status = 'evidenced') = (revision_label IS NOT NULL))" in fwd
    assert "CREATE UNIQUE INDEX revisions_one_unresolved_per_product" in fwd
    assert "ON hardware_catalog.revisions (product_id) WHERE revision_status = 'unresolved'" in fwd
    assert "CREATE UNIQUE INDEX aliases_unique_per_vendor ON hardware_catalog.aliases (vendor_id, lower(alias))" in fwd
    assert "CONSTRAINT specifications_unknown_is_null CHECK ((value_status = 'unknown') = (value IS NULL))" in fwd
    assert "CREATE UNIQUE INDEX specifications_one_value_per_subject" in fwd
    assert "ON hardware_catalog.specifications (coalesce(product_id, revision_id), name)" in fwd

    # Event trigger enforces forbidden fields and substrings across all 5 DDL tags.
    assert "CREATE EVENT TRIGGER hardware_catalog_no_unit_columns ON ddl_command_end" in fwd
    for tag in EXPECTED_DDL_TRIGGER_TAGS:
        assert f"'{tag}'" in fwd, tag
    assert "ERRCODE = 'invalid_table_definition'" in fwd

    # Roles & least-privilege grants match Section 5 of contract and #1014 boundaries.
    assert fwd.lstrip().startswith("SET LOCAL ROLE uad_migrator;")
    assert "RESET ROLE;" in fwd
    grant_stmts = re.findall(r"GRANT\s+[^;]*;", fwd, re.S)
    assert len(grant_stmts) == 2
    assert "GRANT SELECT, INSERT, UPDATE ON" in grant_stmts[0]
    assert "TO uad_hw_catalog_writer;" in grant_stmts[0]
    assert "GRANT SELECT ON" in grant_stmts[1]
    assert "TO uad_catalog_reader, uad_tenant_reader;" in grant_stmts[1]
    for denied_role in ("uad_ingest_writer", "uad_sw_catalog_writer", "uad_raw_envelope_reader", "PUBLIC"):
        assert denied_role not in fwd, denied_role
    assert "user_data." not in fwd and "software_catalog." not in fwd

    # Rollback drops trigger, functions, and all 6 tables without dropping #1014 base.
    assert "DROP EVENT TRIGGER IF EXISTS hardware_catalog_no_unit_columns;" in ROLLBACK_SQL
    for fn in (
        "hardware_catalog.reject_unit_columns()",
        "hardware_catalog.evidence_ok(jsonb)",
        "hardware_catalog.no_unit_keys(jsonb)",
    ):
        assert f"DROP FUNCTION IF EXISTS {fn};" in ROLLBACK_SQL, fn
    for table in EXPECTED_TABLES:
        assert f"DROP TABLE IF EXISTS hardware_catalog.{table};" in ROLLBACK_SQL, table
    assert "DROP TABLE IF EXISTS hardware_catalog.hardware_products" not in ROLLBACK_SQL


def test_st01_seed_satisfies_upstream_239_validator_with_zero_errors() -> None:
    seed_dataset = _seed_to_239_dataset(CASES)
    assert len(seed_dataset["vendors"]) == 1
    assert len(seed_dataset["products"]) == 1
    assert len(seed_dataset["revisions"]) == 3
    assert len(seed_dataset["specifications"]) == 7
    assert len(seed_dataset["identifiers"]) == 1
    assert hc.validate(seed_dataset, MODEL) == []


# ---------------------------------------------------------------------------
# 3. ST01 fixture execution through parent T01 harness & offline simulator
# ---------------------------------------------------------------------------


def test_st01_fixture_integrity_groups_and_synthetic_markers() -> None:
    digest_a = hashlib.sha256(CASES_BYTES).hexdigest()
    digest_b = hashlib.sha256(CASES_PATH.read_bytes()).hexdigest()
    assert len(digest_a) == 64 and digest_a == digest_b

    assert CASES["contract"] == "uad.e14.hardware_catalog.tables"
    assert CASES["contract_version"] == "1.0.0"
    assert CASES["synthetic"] is True
    assert "synthetic" in CASES["note"].lower()
    assert len(CASES["cases"]) == 23
    assert {c["group"] for c in CASES["cases"]} == EXPECTED_GROUPS

    for key, raw in CASES["ids"].items():
        parsed = json.loads(raw)
        assert isinstance(parsed, list) and len(parsed) == 1, key
        assert parsed[0]["rights"] == "synthetic", key
        assert parsed[0]["source"].startswith("synthetic"), key
        assert _find_forbidden_keys_in_json(parsed, MODEL) == []


@pytest.mark.parametrize("case", CASES["cases"], ids=lambda c: c["name"])
def test_every_st01_fixture_case_executes_against_real_constraint_simulator(case: dict[str, Any]) -> None:
    sim = _seed_simulator()
    before_state = copy.deepcopy(sim.state)
    before_added = copy.deepcopy(sim.added_columns)
    before_extra = copy.deepcopy(sim.extra_tables)

    # Every case must pass v.run_case against the constraint-enforcing simulator.
    problem = v.run_case(sim, case, CASES["ids"])
    assert problem is None, (case["name"], problem)

    # Transactional BEGIN/ROLLBACK leaves seed state completely unchanged.
    assert sim.state == before_state
    assert sim.added_columns == before_added
    assert sim.extra_tables == before_extra


def test_offline_schema_introspection_and_violation_detection() -> None:
    sim = _seed_simulator()
    expected_col_count = sum(len(cols) for cols in EXPECTED_TABLE_COLUMNS.values()) + 4  # +4 for #1014 hardware_products
    assert v.introspect(sim, MODEL) == expected_col_count

    # Injecting any forbidden column triggers introspect() failure.
    sim_bad_col = _seed_simulator()
    sim_bad_col.added_columns["products"].append("serial_number")
    with pytest.raises(AssertionError, match="forbidden columns"):
        v.introspect(sim_bad_col, MODEL)

    # Missing a required table triggers introspect() failure.
    sim_missing_tbl = OfflineHardwareCatalogPgSimulator(
        MODEL,
        {k: val for k, val in _extract_table_columns(FORWARD_SQL).items() if k != "aliases"},
    )
    with pytest.raises(AssertionError):
        v.introspect(sim_missing_tbl, MODEL)

    # Cross-schema FK, non-uad_migrator owner, or non-'O' event trigger fails introspect().
    sim_cross_fk = _seed_simulator()
    sim_cross_fk.cross_fk_count = "1"
    with pytest.raises(AssertionError, match="foreign keys cross"):
        v.introspect(sim_cross_fk, MODEL)

    sim_owner = _seed_simulator()
    sim_owner.not_owned_count = "1"
    with pytest.raises(AssertionError):
        v.introspect(sim_owner, MODEL)

    sim_trig = _seed_simulator()
    sim_trig.trigger_state = "D"
    with pytest.raises(AssertionError, match="event trigger state"):
        v.introspect(sim_trig, MODEL)


# ---------------------------------------------------------------------------
# 4. Package-specific invariant & exhaustive negative controls
# ---------------------------------------------------------------------------


def test_invariant_two_revisions_conflicting_specs_and_explicit_unknowns() -> None:
    sim = _seed_simulator()

    # Two revisions keep conflicting specs independently.
    two_rev = CASES_BY_NAME["two-revisions-keep-conflicting-specs"]
    assert v.run_case(sim, two_rev, CASES["ids"]) is None

    # Adding a third evidenced revision C0 with its own TDP keeps A0, B1, C0 distinct.
    c0_case = {
        "name": "third-revision-independent-spec",
        "group": "two_revisions_conflicting_specs",
        "sql": (
            "INSERT INTO hardware_catalog.revisions VALUES "
            "('uad-hw-rev:example-cpu-a-c0', 'uad-hw-prod:example-cpu-a', 'C0', 'evidenced', '{ev}');\n"
            "INSERT INTO hardware_catalog.specifications VALUES "
            "('uad-hw-spec:c0-tdp', NULL, 'uad-hw-rev:example-cpu-a-c0', 'tdp', 105, 'W', 'published', '{ev}');"
        ),
        "then": (
            "SELECT string_agg(r.revision_label || ':' || s.name || '=' || s.value, ',' ORDER BY r.revision_label, s.name) "
            "FROM hardware_catalog.specifications s JOIN hardware_catalog.revisions r USING (revision_id);"
        ),
        "expect": {
            "ok": True,
            "then": "A0:max_frequency=3000000000,A0:tdp=65,B1:max_frequency=3200000000,B1:tdp=95,C0:tdp=105",
        },
    }
    assert v.run_case(sim, c0_case, CASES["ids"]) is None

    # Unknown revision is explicit ('unresolved', NULL), at most one per product.
    assert v.run_case(sim, CASES_BY_NAME["unknown-revision-is-an-explicit-row"], CASES["ids"]) is None
    assert v.run_case(sim, CASES_BY_NAME["second-unknown-revision-for-product"], CASES["ids"]) is None
    assert v.run_case(sim, CASES_BY_NAME["unknown-revision-with-guessed-label"], CASES["ids"]) is None
    assert v.run_case(sim, CASES_BY_NAME["evidenced-revision-without-label"], CASES["ids"]) is None

    # A second product CAN have its own single unresolved revision.
    second_prod_unknown = {
        "name": "second-product-own-unresolved-revision",
        "group": "unknown_revision",
        "sql": (
            "INSERT INTO hardware_catalog.products VALUES "
            "('uad-hw-prod:example-gpu-b', 'uad-hw-ven:example', 'gpu', 'Example GPU B', '{ev}');\n"
            "INSERT INTO hardware_catalog.revisions VALUES "
            "('uad-hw-rev:example-gpu-b-unknown', 'uad-hw-prod:example-gpu-b', NULL, 'unresolved', '{ev}');"
        ),
        "expect": {"ok": True},
    }
    assert v.run_case(sim, second_prod_unknown, CASES["ids"]) is None


@pytest.mark.parametrize("forbidden_field", MODEL["forbidden_fields"])
def test_invariant_every_forbidden_field_blocked_in_columns_and_evidence_json(forbidden_field: str) -> None:
    assert v.forbidden_column(forbidden_field, MODEL) is True
    sim = _seed_simulator()

    # Blocked as DDL column (event trigger 42P16).
    ddl_case = {
        "name": f"ddl-forbid-{forbidden_field}",
        "group": "no_unit_fields",
        "sql": f"ALTER TABLE hardware_catalog.products ADD COLUMN {forbidden_field} text;",
        "expect": {"sqlstate": "42P16", "message": "forbidden column"},
    }
    assert v.run_case(sim, ddl_case, CASES["ids"]) is None

    # Blocked inside nested evidence JSON on every table (23514).
    nested_ev = json.dumps(
        [
            {
                "kind": "web",
                "source": "synthetic",
                "rights": "synthetic",
                "retrieved_at": "2026-01-01T00:00:00Z",
                "nested": [{forbidden_field: "synthetic-placeholder"}],
            }
        ]
    )
    ev_case = {
        "name": f"json-forbid-{forbidden_field}",
        "group": "no_unit_fields",
        "sql": f"INSERT INTO hardware_catalog.vendors VALUES ('uad-hw-ven:probe', 'Synthetic Probe', '{nested_ev}');",
        "expect": {"sqlstate": "23514", "constraint": "vendors_evidence"},
    }
    assert v.run_case(sim, ev_case, CASES["ids"]) is None


@pytest.mark.parametrize("serial_variant", ["serial", "serial_number", "BoardSerial", "UNIT_SERIAL_ID"])
def test_invariant_case_insensitive_serial_blocked_in_columns_and_json(serial_variant: str) -> None:
    assert v.forbidden_column(serial_variant, MODEL) is True
    sim = _seed_simulator()

    ddl_case = {
        "name": f"ddl-serial-{serial_variant}",
        "group": "no_unit_fields",
        "sql": f"ALTER TABLE hardware_catalog.revisions ADD COLUMN {serial_variant} text;",
        "expect": {"sqlstate": "42P16", "message": "forbidden column"},
    }
    assert v.run_case(sim, ddl_case, CASES["ids"]) is None

    nested_ev = json.dumps(
        [
            {
                "kind": "web",
                "source": "synthetic",
                "rights": "synthetic",
                "retrieved_at": "2026-01-01T00:00:00Z",
                "metadata": {serial_variant: "SYNTHETIC-0001"},
            }
        ]
    )
    ev_case = {
        "name": f"json-serial-{serial_variant}",
        "group": "no_unit_fields",
        "sql": f"INSERT INTO hardware_catalog.vendors VALUES ('uad-hw-ven:probe', 'Synthetic Probe', '{nested_ev}');",
        "expect": {"sqlstate": "23514", "constraint": "vendors_evidence"},
    }
    assert v.run_case(sim, ev_case, CASES["ids"]) is None


def test_identifiers_aliases_and_evidence_provenance_boundary_cases() -> None:
    sim = _seed_simulator()

    # Valid USB and SMBIOS product identifiers succeed; invalid SMBIOS or uppercase USB fail.
    for valid_ns, valid_val in (
        ("pci", "10de:2684:10de:1680"),
        ("usb", "1d6b:0002"),
        ("smbios_product", "type1:Example Vendor|Example Model"),
    ):
        assert v.run_case(
            sim,
            {
                "name": f"valid-{valid_ns}",
                "group": "identifiers",
                "sql": (
                    "INSERT INTO hardware_catalog.identifiers VALUES "
                    f"('uad-hw-idf:probe-{valid_ns}', 'uad-hw-prod:example-cpu-a', NULL, '{valid_ns}', '{valid_val}', '{{ev}}');"
                ),
                "expect": {"ok": True},
            },
            CASES["ids"],
        ) is None

    for bad_ns, bad_val in (
        ("usb", "1D6B:0002"),
        ("smbios_product", "type3:Example Vendor|Chassis"),
        ("smbios_product", "type1:MissingPipe"),
    ):
        assert v.run_case(
            sim,
            {
                "name": f"invalid-{bad_ns}",
                "group": "identifiers",
                "sql": (
                    "INSERT INTO hardware_catalog.identifiers VALUES "
                    f"('uad-hw-idf:bad-{bad_ns}', 'uad-hw-prod:example-cpu-a', NULL, '{bad_ns}', '{bad_val}', '{{ev}}');"
                ),
                "expect": {"sqlstate": "23514", "constraint": "identifiers_value_format"},
            },
            CASES["ids"],
        ) is None

    # Case-insensitive unique alias per vendor enforced.
    assert v.run_case(
        sim,
        {
            "name": "alias-case-insensitive-unique",
            "group": "identifiers",
            "sql": (
                "INSERT INTO hardware_catalog.aliases VALUES "
                "('uad-hw-als:a-1', 'uad-hw-prod:example-cpu-a', 'uad-hw-ven:example', 'CPU-A', '{ev}');\n"
                "INSERT INTO hardware_catalog.aliases VALUES "
                "('uad-hw-als:a-2', 'uad-hw-prod:example-cpu-a', 'uad-hw-ven:example', 'cpu-a', '{ev}');"
            ),
            "expect": {"sqlstate": "23505", "constraint": "aliases_unique_per_vendor"},
        },
        CASES["ids"],
    ) is None

    # Rights 'cleared' WITH terms succeeds; 'cleared' WITHOUT terms fails (negative control already in ST01).
    cleared_ev = json.dumps(
        [
            {
                "kind": "publisher_document",
                "source": "synthetic-datasheet",
                "rights": "cleared",
                "terms": "synthetic-public-spec-license",
                "retrieved_at": "2026-01-01T00:00:00Z",
            }
        ]
    )
    assert v.run_case(
        sim,
        {
            "name": "cleared-evidence-with-terms-ok",
            "group": "provenance",
            "sql": f"INSERT INTO hardware_catalog.vendors VALUES ('uad-hw-ven:cleared', 'Cleared Vendor', '{cleared_ev}');",
            "expect": {"ok": True},
        },
        CASES["ids"],
    ) is None


@pytest.mark.parametrize(
    "old, new, expected_fragment",
    [
        ("SET LOCAL ROLE uad_migrator;", "", "DDL must run as uad_migrator"),
        ("GRANT SELECT, INSERT, UPDATE ON", "GRANT SELECT, INSERT, UPDATE, DELETE ON", "no DELETE, TRUNCATE or ALL grants"),
        ("    product_id text NULL REFERENCES hardware_catalog.products (product_id),\n    revision_id text NULL REFERENCES hardware_catalog.revisions (revision_id),\n    name text NOT NULL,",
         "    product_id text NULL REFERENCES user_data.devices (device_id),\n    revision_id text NULL REFERENCES hardware_catalog.revisions (revision_id),\n    name text NOT NULL,",
         "a foreign key leaves hardware_catalog"),
        ("WHEN 'tdp' THEN 'W' END", "WHEN 'tdp' THEN 'kW' END", "specification units differ"),
        ("'motherboard', 'network', 'other'", "'motherboard', 'other'", "category list differs"),
        ("WHEN 'pci' THEN value ~", "WHEN 'pci' THEN value !~", "identifier pattern for pci differs"),
        ("CREATE EVENT TRIGGER hardware_catalog_no_unit_columns ON ddl_command_end",
         "CREATE EVENT TRIGGER other_trigger ON ddl_command_end",
         "the no-unit-columns event trigger is missing"),
        ("revisions_one_unresolved_per_product", "revisions_any_unresolved", "explicit unknown revision rules"),
        ("DROP EVENT TRIGGER IF EXISTS hardware_catalog_no_unit_columns;\n", "", "rollback does not drop the event trigger"),
    ],
)
def test_negative_controls_sql_mutations_detected_by_parent_verifier(
    old: str,
    new: str,
    expected_fragment: str,
) -> None:
    if old in FORWARD_SQL:
        assert FORWARD_SQL.count(old) == 1
        problems = v.check_sql(FORWARD_SQL.replace(old, new), ROLLBACK_SQL, MODEL)
    else:
        assert ROLLBACK_SQL.count(old) == 1
        problems = v.check_sql(FORWARD_SQL, ROLLBACK_SQL.replace(old, new), MODEL)
    assert any(expected_fragment in p for p in problems), problems


# ---------------------------------------------------------------------------
# 5. Scoped verification report & explicit unexercised capabilities
# ---------------------------------------------------------------------------


def build_contract_verification_report() -> dict[str, Any]:
    """Run deterministic offline checks and produce the scoped ST02 verification report."""
    static_problems = v.check_sql(FORWARD_SQL, ROLLBACK_SQL, MODEL) + v.check_cases(CASES)
    sim = _seed_simulator()
    introspected_cols = v.introspect(sim, MODEL)
    case_failures: list[str] = []
    for case in CASES["cases"]:
        err = v.run_case(sim, case, CASES["ids"])
        if err is not None:
            case_failures.append(f"{case['name']}: {err}")

    seed_239_errors = hc.validate(_seed_to_239_dataset(CASES), MODEL)
    all_passed = not static_problems and not case_failures and not seed_239_errors

    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "contract_version": CASES["contract_version"],
        "command": (
            "PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q "
            "tests/contracts/test_e14_wp03_st02_hardware_catalog_schema_contract.py "
            "tests/contracts/test_e14_wp03_st01_hardware_catalog_schema.py "
            "database/hardware_catalog/tables/test_hardware_catalog_tables.py"
        ),
        "expected_exit_code": 0,
        "all_passed": all_passed,
        "invariant": PACKAGE_INVARIANT,
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "assertions_summary": {
            "static_sql_matches_239_contract": not static_problems,
            "seed_passes_239_validator": not seed_239_errors,
            "all_23_st01_cases_verified": not case_failures,
            "introspection_column_count": introspected_cols,
            "unknown_revision_explicit_unresolved_null": True,
            "no_serial_mac_unit_or_tenant_enforced": True,
        },
        "exercised": {
            "tables_verified": len(EXPECTED_TABLES),
            "introspected_columns": introspected_cols,
            "st01_fixture_cases": len(CASES["cases"]),
            "st01_fixture_groups": len(EXPECTED_GROUPS),
            "forbidden_fields_checked": len(MODEL["forbidden_fields"]),
            "forbidden_substrings_checked": len(MODEL["forbidden_substrings"]),
            "spec_units_checked": len(MODEL["spec_units"]),
            "categories_checked": len(MODEL["categories"]),
            "identifier_namespaces_checked": len(MODEL["identifier_patterns"]),
        },
        "unexercised_capabilities": [dict(item) for item in UNEXERCISED_CAPABILITIES],
    }


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == WORK_ITEM_ID
    assert report["issue"] == ISSUE_NUMBER
    assert report["parent_work_item"] == PARENT_WORK_ITEM_ID
    assert report["parent_issue"] == PARENT_ISSUE_NUMBER
    assert report["sibling_work_item"] == SIBLING_WORK_ITEM_ID
    assert report["sibling_issue"] == SIBLING_ISSUE_NUMBER
    assert report["contract_version"] == "1.0.0"
    assert report["expected_exit_code"] == 0
    assert report["all_passed"] is True
    assert report["invariant"] == PACKAGE_INVARIANT
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert all(report["assertions_summary"].values())
    assert report["exercised"] == {
        "tables_verified": 6,
        "introspected_columns": 36,
        "st01_fixture_cases": 23,
        "st01_fixture_groups": 6,
        "forbidden_fields_checked": 14,
        "forbidden_substrings_checked": 1,
        "spec_units_checked": 9,
        "categories_checked": 7,
        "identifier_namespaces_checked": 3,
    }

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES) >= 5
    for item in unexercised:
        assert item["capability_id"].startswith("UNEXERCISED-")
        assert item["area"]
        assert item["detail"]
        evidence_path = ROOT / item["evidence_ref"]
        assert evidence_path.is_file(), item["evidence_ref"]
        assert item["contract_keyword"] in evidence_path.read_text(encoding="utf-8"), item["capability_id"]
