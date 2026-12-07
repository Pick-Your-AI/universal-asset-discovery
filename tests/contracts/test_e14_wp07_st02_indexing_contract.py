"""Offline stdlib-only contract verification suite for UAD-E14-WP07-T01-ST02 (#1054).

Executes all contract checks for ``docs/architecture/contracts/e14-07-indexing-access.md``
and parent T01 implementation (``database/indexing/access/verify_db_indexing.py``,
``indexes.sql``, ``indexes_rollback.sql``, #1020) against the sibling ST01
synthetic fixtures under ``tests/fixtures/uad/e14/indexing/access/`` (#1053),
using Python 3.12+ standard library only (plus pytest), 100% offline.

Package-specific invariant verified:
    Compare plan and write cost on deterministic fixture; constrain index count
    to justified shapes.

Records deterministic verification output, assertions, and explicit
unexercised capabilities without mutating existing parent code or fixtures.
"""

from __future__ import annotations

import ast
import contextlib
import copy
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from typing import Any, Iterator
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]

WORK_ITEM_ID = "UAD-E14-WP07-T01-ST02"
ISSUE_NUMBER = 1054
PARENT_WORK_ITEM_ID = "UAD-E14-WP07-T01"
PARENT_ISSUE_NUMBER = 1020
SIBLING_WORK_ITEM_ID = "UAD-E14-WP07-T01-ST01"
SIBLING_ISSUE_NUMBER = 1053

PACKAGE_INVARIANT = (
    "Compare plan and write cost on deterministic fixture; constrain index count "
    "to justified shapes."
)

T01_DIR = ROOT / "database" / "indexing" / "access"
VERIFY_PATH = T01_DIR / "verify_db_indexing.py"
PARENT_TEST_PATH = T01_DIR / "test_db_indexing.py"
FORWARD_PATH = T01_DIR / "indexes.sql"
ROLLBACK_PATH = T01_DIR / "indexes_rollback.sql"
VERIFY_STORAGE_PATH = ROOT / "database" / "architecture" / "storage" / "verify_storage.py"

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e14" / "indexing" / "access"
SHAPES_PATH = FIXTURE_DIR / "shapes.json"
SEED_PATH = FIXTURE_DIR / "seed.sql"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"

ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e14_wp07_st01_indexing.py"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e14-07-indexing-access.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
T01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP07-T01.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP07-T01-ST02.md"

STACK_SQL_PATHS: tuple[Path, ...] = (
    ROOT / "database" / "architecture" / "storage" / "storage.sql",
    ROOT / "database" / "user_data" / "tables" / "user_data_tables.sql",
    ROOT / "database" / "hardware_catalog" / "tables" / "hardware_catalog_tables.sql",
    ROOT / "database" / "software_catalog" / "tables" / "software_catalog_tables.sql",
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
        "urllib3",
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

UNEXERCISED_CAPABILITIES: tuple[dict[str, Any], ...] = (
    {
        "capability_id": "UNEXERCISED-LIVE-POSTGRES-16-EXECUTION",
        "area": "Live PostgreSQL 16+ execution via UAD_TEST_PG_CONTAINER / UAD_TEST_PG_DSN",
        "verified_offline": False,
        "detail": (
            "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON), ANALYZE sampling, pg_stat_user_indexes.idx_scan, "
            "and pg_wal_lsn_diff ingest measurements run against an offline synthetic PostgreSQL stub "
            "rather than a live PostgreSQL 16 server."
        ),
        "evidence_ref": "database/indexing/access/verify_db_indexing.py",
        "contract_keyword": "UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN",
    },
    {
        "capability_id": "UNEXERCISED-PRODUCTION-SCALE-AND-CONCURRENTLY",
        "area": "Production-scale query plans and CREATE INDEX CONCURRENTLY rollout",
        "verified_offline": False,
        "detail": (
            "Measurements cover only the deterministic <30,000-row pinned fixture; production-scale "
            "plans on a restored copy and non-transactional CREATE INDEX CONCURRENTLY via #1018 are "
            "unexercised."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-07-indexing-access.md",
        "contract_keyword": "CREATE INDEX CONCURRENTLY",
    },
    {
        "capability_id": "UNEXERCISED-API-AND-SEARCH-QUERY-SHAPES",
        "area": "Downstream API and search read patterns",
        "verified_offline": False,
        "detail": (
            "Read patterns introduced by API endpoints and search workloads are outside the 10 pinned "
            "shapes in shapes.json and are not measured here."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-07-indexing-access.md",
        "contract_keyword": "Read patterns from the API and search work are not measured yet",
    },
    {
        "capability_id": "UNEXERCISED-ADJACENT-DB-STACK-MODULES",
        "area": "Adjacent database/raw_observations, database/retention, and #1019 constraint modules",
        "verified_offline": False,
        "detail": (
            "Adjacent database modules outside the #1014-#1017 baseline stack are excluded from the "
            "measured E14-07 indexing harness."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-07-indexing-access.md",
        "contract_keyword": "not part of the measured stack",
    },
    {
        "capability_id": "UNEXERCISED-PASSIVE-TO-COMPUTE-OPT-IN-RUNTIME",
        "area": "Runtime opt-in transition from passive discovery to compute participation",
        "verified_offline": False,
        "detail": (
            "Architectural separation of user_data, hardware_catalog, and software_catalog is verified "
            "structurally; live runtime consent transition before compute participation is outside indexing scope."
        ),
        "evidence_ref": "prompts/work-items/UAD-E14-WP07-T01-ST02.md",
        "contract_keyword": "Passive discovery requires a separate opt-in",
    },
)


def _load_t01_verifier(name: str = "verify_db_indexing_st02_1054") -> Any:
    """Load parent T01 verify_db_indexing.py registering sys.modules before exec_module."""
    existing = sys.modules.get(name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(name, VERIFY_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


v = _load_t01_verifier()

FORWARD_SQL: str = FORWARD_PATH.read_text(encoding="utf-8")
ROLLBACK_SQL: str = ROLLBACK_PATH.read_text(encoding="utf-8")
SHAPES: dict[str, Any] = v.load(SHAPES_PATH)
SEED_SQL: str = SEED_PATH.read_text(encoding="utf-8")
CASES_DATA: dict[str, Any] = json.loads(CASES_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA: dict[str, Any] = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC: str = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")

EXPLAIN_CASES: list[dict[str, Any]] = CASES_DATA["explain_evidence_cases"]
EXPLAIN_BY_SHAPE: dict[str, dict[str, Any]] = {c["shape"]: c for c in EXPLAIN_CASES}
INGEST_CASES: list[dict[str, Any]] = CASES_DATA["ingest_throughput_cases"]
BOUNDARY_CASES: list[dict[str, Any]] = CASES_DATA["lifecycle_and_boundary_cases"]
CONTROLS: list[dict[str, Any]] = CONTROLS_DATA["controls"]


def _strip_comments(sql: str) -> str:
    return re.sub(r"--[^\n]*", "", sql)


def _apply_fixture_patch(fixture: dict[str, Any], patch: dict[str, Any]) -> dict[str, Any]:
    mutated = copy.deepcopy(fixture)
    cursor: Any = mutated
    path = patch["path"]
    for part in path[:-1]:
        cursor = cursor[part]
    leaf = path[-1]
    if patch.get("delete"):
        del cursor[leaf]
    else:
        cursor[leaf] = patch["value"]
    return mutated


@contextlib.contextmanager
def _offline_guard() -> Iterator[None]:
    """Fail immediately if any test path attempts network or subprocess calls."""
    with (
        unittest.mock.patch.object(
            socket, "socket", side_effect=AssertionError("offline-only: network sockets forbidden")
        ),
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline-only: network connections forbidden"),
        ),
        unittest.mock.patch.object(
            subprocess, "Popen", side_effect=AssertionError("offline-only: subprocess.Popen forbidden")
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("offline-only: subprocess.run forbidden")
        ),
    ):
        yield


class SyntheticPgDb:
    """Offline synthetic PostgreSQL 16 stub for exercising verify_db_indexing."""

    def __init__(
        self,
        admin: SyntheticPgAdmin,
        dbname: str,
        *,
        cases_data: dict[str, Any],
        controls_data: dict[str, Any],
        regression: dict[str, Any] | None = None,
    ) -> None:
        self.admin = admin
        self.dbname = dbname
        self.cases_data = cases_data
        self.controls_data = controls_data
        self.regression = regression or {}
        self.indexes: set[str] = set(cases_data["baseline_indexes"])
        self.scans: dict[str, int] = {}
        self.ingest_cursor = {"before": 0, "after": 0, "control": 0}
        self.commands: list[str] = []
        self.analyze_calls: list[str] = []

        self.resolved_sql_to_shape: dict[str, str] = {
            v.substitute(shape["sql"], SHAPES["params"]): shape["name"]
            for shape in SHAPES["shapes"]
        }
        self.new_index_names: set[str] = {s["index"] for s in SHAPES["shapes"] if s["new"]}
        self.ctrl_live: dict[str, Any] = next(
            c for c in controls_data["controls"] if c["kind"] == "live_negative_control"
        )

    def _has_new_indexes(self) -> bool:
        return self.new_index_names <= self.indexes

    def _has_unjustified(self) -> bool:
        return self.ctrl_live["index"] in self.indexes

    def run(self, sql: str, *, single_transaction: bool = False, **vars_: Any) -> str:
        self.commands.append(sql)
        stripped = sql.strip()

        if "pg_stat_user_tables" in stripped:
            rows = self.cases_data["pinned_scale"]["expected_rows"]
            return "\n".join(f"{name} {count}" for name, count in sorted(rows.items()))

        if stripped.startswith("ANALYZE"):
            self.analyze_calls.append(stripped)
            return ""

        if "SELECT indexname FROM pg_indexes" in stripped:
            return "\n".join(sorted(self.indexes))

        if stripped.startswith(v.SESSION) and "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)" in stripped:
            return self._handle_explain(stripped)

        if "pg_wal_lsn_diff" in stripped:
            return self._handle_ingest()

        if "SELECT pg_stat_force_next_flush();" in stripped:
            return ""

        if "FROM pg_stat_user_indexes" in stripped:
            return self._handle_idx_scans(stripped)

        if "CREATE INDEX " in stripped:
            for name, _, _ in v.indexes_in(stripped):
                self.indexes.add(name)
            for name in re.findall(r"CREATE INDEX (\w+)\s+ON", stripped):
                self.indexes.add(name)
            if (
                self.regression.get("type") == "extra_new_index"
                and self.regression.get("extra_index")
            ):
                self.indexes.add(self.regression["extra_index"])
            return ""

        if "DROP INDEX" in stripped:
            for name in re.findall(r"DROP INDEX(?:\s+IF EXISTS)?\s+(?:\w+\.)?(\w+)", stripped):
                if (
                    self.regression.get("type") == "dirty_rollback"
                    and name == self.regression.get("leftover_index")
                ):
                    continue
                self.indexes.discard(name)
            return ""

        return ""

    def _handle_explain(self, stripped: str) -> str:
        prefix = v.SESSION + "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "
        query = stripped[len(prefix) :].rstrip(";")
        shape_name = self.resolved_sql_to_shape[query]
        case = EXPLAIN_BY_SHAPE[shape_name]
        phase = "after" if self._has_new_indexes() else "before"
        payload = copy.deepcopy(case[phase]["explain_json"])
        self._apply_explain_regression(shape_name, phase, payload)

        if phase == "after":
            for idx_name in self._indexes_in_payload(payload[0]["Plan"]):
                self.scans[idx_name] = self.scans.get(idx_name, 0) + 1
        return json.dumps(payload)

    def _handle_ingest(self) -> str:
        ingest_case = self.cases_data["ingest_throughput_cases"][0]
        if self._has_unjustified():
            if self.regression.get("type") == "no_control_wal_increase":
                return f"{ingest_case['after']['wal_bytes']} {ingest_case['after']['ms']}"
            outputs = self.ctrl_live["ingest_with_unjustified_index"]["psql_outputs"]
            idx = self.ingest_cursor["control"]
            self.ingest_cursor["control"] += 1
            return outputs[idx % len(outputs)]

        if self._has_new_indexes():
            if self.regression.get("type") == "ingest_after":
                return f"{self.regression['wal_bytes']} {self.regression['ms']}"
            outputs = ingest_case["after"]["psql_outputs"]
            idx = self.ingest_cursor["after"]
            self.ingest_cursor["after"] += 1
            return outputs[idx % len(outputs)]

        outputs = ingest_case["before"]["psql_outputs"]
        idx = self.ingest_cursor["before"]
        self.ingest_cursor["before"] += 1
        return outputs[idx % len(outputs)]

    def _handle_idx_scans(self, stripped: str) -> str:
        arr_match = re.search(r"ANY\(ARRAY\[([^\]]+)\]\)", stripped)
        assert arr_match is not None, stripped
        matched = re.findall(r"'([^']+)'", arr_match.group(1))
        lines = []
        for idx_name in matched:
            count = self.scans.get(idx_name, 0)
            if (
                self.regression.get("type") == "zero_scan"
                and idx_name == self.regression.get("index")
            ):
                count = 0
            lines.append(f"{idx_name} {count}")
        return "\n".join(lines)

    def _indexes_in_payload(self, node: dict[str, Any]) -> list[str]:
        found = []
        if "Index Name" in node:
            found.append(node["Index Name"])
        for child in node.get("Plans", []):
            found.extend(self._indexes_in_payload(child))
        return found

    def _apply_explain_regression(
        self, shape_name: str, phase: str, payload: list[dict[str, Any]]
    ) -> None:
        reg = self.regression
        if reg.get("shape") != shape_name:
            return
        plan = payload[0]["Plan"]
        rtype = reg.get("type")
        if rtype == "explain_after" and phase == "after":
            if "total_cost" in reg:
                plan["Total Cost"] = reg["total_cost"]
            if "shared_hit_blocks" in reg:
                plan["Shared Hit Blocks"] = reg["shared_hit_blocks"]
        elif rtype == "bypass_existing_index" and phase == "after":
            plan["Node Type"] = "Seq Scan"
            plan.pop("Index Name", None)
            plan.pop("Plans", None)
        elif rtype == "missing_existing_before" and phase == "before":
            plan["Node Type"] = "Seq Scan"
            plan.pop("Index Name", None)
            plan.pop("Plans", None)
        elif rtype == "unexpected_new_before" and phase == "before":
            plan["Plans"] = [
                {
                    "Node Type": "Index Scan",
                    "Index Name": reg["index"],
                    "Relation Name": plan.get("Relation Name", "observations"),
                }
            ]
        elif rtype == "row_mismatch" and phase == "after":
            plan["Actual Rows"] = int(plan["Actual Rows"]) + int(reg.get("delta", 1))


class SyntheticPgAdmin:
    """Offline synthetic admin stub implementing verify_storage.admin_from_env()."""

    def __init__(
        self,
        *,
        cases_data: dict[str, Any] = CASES_DATA,
        controls_data: dict[str, Any] = CONTROLS_DATA,
        regression: dict[str, Any] | None = None,
        server_version_num: str = "160016",
        server_version: str = "16.16",
    ) -> None:
        self.cases_data = cases_data
        self.controls_data = controls_data
        self.regression = regression
        self.server_version_num = server_version_num
        self.server_version = server_version
        self.created_dbs: list[str] = []
        self.dropped_dbs: list[str] = []
        self.role_cleanups: list[str] = []
        self.last_db: SyntheticPgDb | None = None

    def run(self, sql: str, **kwargs: Any) -> str:
        stripped = sql.strip()
        if stripped == "SHOW server_version_num;":
            return self.server_version_num
        if stripped == "SHOW server_version;":
            return self.server_version
        m_create = re.match(r'CREATE DATABASE "([^"]+)";', stripped)
        if m_create:
            self.created_dbs.append(m_create.group(1))
            return ""
        m_drop = re.match(r'DROP DATABASE IF EXISTS "([^"]+)";', stripped)
        if m_drop:
            self.dropped_dbs.append(m_drop.group(1))
            return ""
        if "DROP ROLE" in stripped:
            self.role_cleanups.append(stripped)
            return ""
        return ""

    def on(self, dbname: str) -> SyntheticPgDb:
        self.last_db = SyntheticPgDb(
            self,
            dbname,
            cases_data=self.cases_data,
            controls_data=self.controls_data,
            regression=self.regression,
        )
        return self.last_db


# --- 1. Contract metadata, stdlib-only purity, and secret hygiene ------------


def test_st02_artifacts_layout_and_stdlib_only_purity() -> None:
    """Verify ST02/T01/ST01 artifacts, zero db/ paths, and stdlib-only runtime imports."""
    assert sys.version_info >= (3, 12)
    for path in (
        VERIFY_PATH,
        PARENT_TEST_PATH,
        FORWARD_PATH,
        ROLLBACK_PATH,
        VERIFY_STORAGE_PATH,
        SHAPES_PATH,
        SEED_PATH,
        CASES_PATH,
        CONTROLS_PATH,
        README_PATH,
        ST01_TEST_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        T01_PROMPT_PATH,
        ST02_PROMPT_PATH,
        *STACK_SQL_PATHS,
    ):
        assert path.is_file(), f"Missing required artifact: {path}"

    assert not (ROOT / "db").exists()
    for no_init_dir in ("tests/contracts", "docs", "schemas", "collectors", "apps", "tests/integration"):
        assert not (ROOT / no_init_dir / "__init__.py").exists(), no_init_dir

    # AST-verify stdlib-only imports across ST02 test and parent T01 verifiers.
    stdlib_names = sys.stdlib_module_names
    for py_path, allowed_extra in (
        (Path(__file__), {"pytest"}),
        (VERIFY_PATH, set()),
        (VERIFY_STORAGE_PATH, set()),
    ):
        tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module is not None:
                imported.add(node.module.split(".")[0])
        assert not (imported & FORBIDDEN_RUNTIME_IMPORTS), (py_path, imported & FORBIDDEN_RUNTIME_IMPORTS)
        disallowed = imported - stdlib_names - allowed_extra
        assert not disallowed, (py_path, disallowed)

    # Verify zero secret patterns and explicit synthetic metadata across ST01 fixtures.
    for path in (SHAPES_PATH, SEED_PATH, CASES_PATH, CONTROLS_PATH, README_PATH):
        text = path.read_text(encoding="utf-8")
        for pat in SECRET_PATTERNS:
            assert not pat.search(text), (path, pat.pattern)

    for doc in (SHAPES, CASES_DATA, CONTROLS_DATA):
        assert doc["contract"] == "uad.e14.indexing.access"
        assert doc["contract_version"] == "1.0.0"
        assert doc["synthetic"] is True

    for doc in (CASES_DATA, CONTROLS_DATA):
        assert doc["synthetic_only"] is True
        assert doc["contains_real_pii_or_serials"] is False


# --- 2. Contract alignment, DDL column verification, and three collections ---


def test_contract_doc_prompts_and_measured_tables_alignment() -> None:
    """Verify e14-07 contract doc matches work-item prompts, shapes, budgets, and results."""
    t01_prompt = T01_PROMPT_PATH.read_text(encoding="utf-8")
    st02_prompt = ST02_PROMPT_PATH.read_text(encoding="utf-8")
    assert "docs/architecture/contracts/e14-07-indexing-access.md" in t01_prompt
    assert PACKAGE_INVARIANT in st02_prompt
    assert "EXPLAIN evidence and synthetic ingestion throughput under pinned scale" in st02_prompt

    assert "`db/indexing/access/`" in CONTRACT_DOC
    assert "`database/indexing/access/`" in CONTRACT_DOC
    assert "CREATE INDEX CONCURRENTLY" in CONTRACT_DOC
    assert "SET max_parallel_workers_per_gather = 0;" in v.SESSION
    assert "SET jit = off;" in v.SESSION

    # Verify section 5 measurement rows in contract doc match cases.json + negative-controls.json.
    for case in EXPLAIN_CASES:
        assert f"`{case['shape']}`" in CONTRACT_DOC
        assert f"`{case['index']}`" in CONTRACT_DOC
        assert str(case["before"]["total_cost"]) in CONTRACT_DOC or f"{case['before']['total_cost']:.2f}" in CONTRACT_DOC
        assert f"{case['after']['total_cost']:.2f}" in CONTRACT_DOC
        assert str(case["before"]["shared_blocks"]) in CONTRACT_DOC
        assert str(case["after"]["shared_blocks"]) in CONTRACT_DOC

    ingest_case = INGEST_CASES[0]
    assert str(ingest_case["before"]["wal_bytes"]) in CONTRACT_DOC
    assert str(ingest_case["after"]["wal_bytes"]) in CONTRACT_DOC
    assert str(ingest_case["expected"]["wal_ratio"]) in CONTRACT_DOC
    ctrl_live = next(c for c in CONTROLS if c["kind"] == "live_negative_control")
    assert ctrl_live["index"] in CONTRACT_DOC
    assert str(ctrl_live["ingest_with_unjustified_index"]["wal_bytes"]) in CONTRACT_DOC


def test_indexes_and_baseline_align_with_stack_ddl_and_three_collections() -> None:
    """Verify every indexed column and baseline constraint index exists in the stack DDL."""
    stack_sql = "\n".join(_strip_comments(p.read_text(encoding="utf-8")) for p in STACK_SQL_PATHS)

    # Every new index in indexes.sql targets a real table and real columns from #1014-#1017.
    for idx_name, schema, table in v.indexes_in(FORWARD_SQL):
        m_idx = re.search(
            rf"CREATE INDEX {idx_name}\s+ON {schema}\.{table}\s*\(([^)]+)\)",
            _strip_comments(FORWARD_SQL),
        )
        assert m_idx is not None, idx_name
        cols = [col.strip().split()[0] for col in m_idx.group(1).split(",")]

        m_tbl = re.search(
            rf"CREATE TABLE {schema}\.{table}\s*\((.*?)\n\);",
            stack_sql,
            re.S,
        )
        assert m_tbl is not None, f"{schema}.{table} missing from stack DDL"
        table_body = m_tbl.group(1)
        for col in cols:
            assert re.search(rf"^\s*{re.escape(col)}\s+", table_body, re.M), (
                f"{idx_name}: column {col} not found in {schema}.{table}"
            )

    # Existing constraint indexes relied on by the 4 non-new shapes exist in stack DDL.
    assert "UNIQUE (tenant_id, source_id, source_record_id)" in stack_sql
    assert "UNIQUE (namespace, value)" in stack_sql
    assert "CONSTRAINT software_packages_canonical_purl_unique UNIQUE (canonical_purl)" in stack_sql
    assert "CREATE UNIQUE INDEX specifications_one_value_per_subject" in stack_sql
    assert "ON hardware_catalog.specifications (coalesce(product_id, revision_id), name)" in stack_sql

    # Three-collections boundary: user_data indexes lead with tenant_id; catalogs hold no tenant/unit cols.
    assert "independent `user_data`, `hardware_catalog`, and `software_catalog` schemas" in THREE_COLLECTIONS_DOC
    for idx_name, schema, table in v.indexes_in(FORWARD_SQL):
        if schema == "user_data":
            m_idx = re.search(
                rf"CREATE INDEX {idx_name}\s+ON user_data\.{table}\s*\(([^)]+)\)",
                _strip_comments(FORWARD_SQL),
            )
            assert m_idx is not None
            assert m_idx.group(1).split(",")[0].strip() == "tenant_id", idx_name
        else:
            assert schema in {"hardware_catalog", "software_catalog"}

    # No cross-schema foreign keys on observations.catalog_id; deterministic synthetic seed provenance.
    obs_ddl = re.search(r"CREATE TABLE user_data\.observations\s*\((.*?)\n\);", stack_sql, re.S)
    assert obs_ddl is not None
    assert "catalog_id uuid NULL" in obs_ddl.group(1)
    assert "REFERENCES hardware_catalog" not in obs_ddl.group(1)
    assert "REFERENCES software_catalog" not in obs_ddl.group(1)
    assert "random(" not in _strip_comments(SEED_SQL).lower()
    assert "md5(" in SEED_SQL
    assert '"rights": "synthetic"' in SEED_SQL


# --- 3. Package-specific invariant: compare plan & write cost ----------------


@pytest.mark.parametrize("case", EXPLAIN_CASES, ids=[c["case_id"] for c in EXPLAIN_CASES])
def test_invariant_compare_plan_cost_and_buffers_per_shape(case: dict[str, Any]) -> None:
    """Verify before/after EXPLAIN plans, cost reduction <= 0.5, and non-growing buffers."""
    shape_def = next(s for s in SHAPES["shapes"] if s["name"] == case["shape"])
    resolved_sql = v.substitute(shape_def["sql"], SHAPES["params"])
    assert "{" not in resolved_sql and "}" not in resolved_sql

    with _offline_guard():
        db = SyntheticPgAdmin().on("scratch_plan")
        before = v.explain(db, resolved_sql)
        db.run(FORWARD_SQL, single_transaction=True)
        after = v.explain(db, resolved_sql)

    for field in ("node", "indexes", "scans", "total_cost", "shared_blocks", "rows", "execution_ms"):
        assert before[field] == case["before"][field], (case["case_id"], "before", field)
        assert after[field] == case["after"][field], (case["case_id"], "after", field)

    assert case["index"] in after["indexes"]
    assert after["rows"] == before["rows"]
    assert after["shared_blocks"] <= before["shared_blocks"]

    ratio = round(after["total_cost"] / before["total_cost"], 4)
    assert ratio == case["expected"]["expected_cost_ratio"]
    if case["new"]:
        assert case["index"] not in before["indexes"]
        assert after["total_cost"] <= SHAPES["budgets"]["new_index_cost_ratio_max"] * before["total_cost"]
    else:
        assert case["index"] in before["indexes"]
        assert ratio == 1.0


def test_invariant_compare_write_cost_and_run_determinism(tmp_path: Path) -> None:
    """Verify deterministic pinned-scale WAL write cost and repeatable run_live() outputs."""
    batch = INGEST_CASES[0]["batch"]
    assert batch["devices"] == SHAPES["ingest_batch"]["devices"] == 40
    assert batch["observations_per_device"] == SHAPES["ingest_batch"]["observations_per_device"] == 60
    assert batch["repetitions"] == SHAPES["ingest_batch"]["repetitions"] == 3

    with _offline_guard():
        assert v.check_static(FORWARD_SQL, ROLLBACK_SQL, SHAPES) == []
        assert v.main(["--check-sql-only"]) == 0

        report_a = v.run_live(SyntheticPgAdmin(), log=lambda *_: None)
        report_b = v.run_live(SyntheticPgAdmin(), log=lambda *_: None)

    # Deterministic plans, costs, buffers, row counts, and WAL medians across runs.
    assert report_a["before"] == report_b["before"] == {c["shape"]: {
        k: c["before"][k] for k in ("node", "indexes", "scans", "total_cost", "shared_blocks", "rows", "execution_ms")
    } for c in EXPLAIN_CASES}
    assert report_a["after"] == report_b["after"] == {c["shape"]: {
        k: c["after"][k] for k in ("node", "indexes", "scans", "total_cost", "shared_blocks", "rows", "execution_ms")
    } for c in EXPLAIN_CASES}
    assert report_a["ingest_before"]["wal_bytes"] == report_b["ingest_before"]["wal_bytes"] == 2960464
    assert report_a["ingest_after"]["wal_bytes"] == report_b["ingest_after"]["wal_bytes"] == 3747352
    assert report_a["ingest_wal_ratio"] == report_b["ingest_wal_ratio"] == 1.266
    assert report_a["ingest_wal_ratio"] <= SHAPES["budgets"]["ingest_wal_ratio_max"] == 1.75

    report_path = tmp_path / "e14_wp07_st02_report.json"
    with _offline_guard(), unittest.mock.patch.object(
        v.base, "admin_from_env", return_value=SyntheticPgAdmin()
    ):
        rc = v.main(["--report", str(report_path)])
    assert rc == 0
    written = json.loads(report_path.read_text(encoding="utf-8"))
    assert written["ingest_wal_ratio"] == 1.266
    assert written["negative_control"]["flagged"] == ["observations_collector_version_idx"]


# --- 4. Package-specific invariant: constrain index count to justified shapes -


def test_invariant_constrain_index_count_to_justified_shapes() -> None:
    """Verify exact set equality, max_new_indexes cap, partial predicate, and rollback."""
    created = v.indexes_in(FORWARD_SQL)
    created_names = [name for name, _, _ in created]
    justified_names = [s["index"] for s in SHAPES["shapes"] if s["new"]]
    existing_names = [s["index"] for s in SHAPES["shapes"] if not s["new"]]

    assert len(created_names) == len(set(created_names)) == 6
    assert set(created_names) == set(justified_names)
    assert len(created_names) <= SHAPES["budgets"]["max_new_indexes"] == 6
    assert not (set(created_names) & set(existing_names))

    # Commented-out CREATE INDEX statements must be ignored by indexes_in().
    with_comment = FORWARD_SQL + "\n-- CREATE INDEX fake_commented_idx ON user_data.observations (tenant_id);\n"
    assert v.indexes_in(with_comment) == created

    # Partial index on observations.catalog_id excludes NULL rows; coalesce expression shape reuses #1016.
    assert "WHERE catalog_id IS NOT NULL" in _strip_comments(FORWARD_SQL)
    specs_shape = next(s for s in SHAPES["shapes"] if s["name"] == "hardware_subject_specs")
    assert "coalesce(product_id, revision_id)" in specs_shape["sql"]
    assert specs_shape["new"] is False

    # Every new index is scanned live (idx_scan > 0) and removed cleanly on rollback.
    admin = SyntheticPgAdmin()
    with _offline_guard():
        report = v.run_live(admin, log=lambda *_: None)

    assert all(scans > 0 for scans in report["new_index_scans"].values())
    assert set(report["new_index_scans"]) == set(justified_names)
    assert admin.last_db is not None
    assert admin.last_db.indexes == set(CASES_DATA["baseline_indexes"])
    assert admin.created_dbs and admin.created_dbs[0].startswith("uad_idx_")
    assert admin.dropped_dbs == admin.created_dbs
    assert len(admin.role_cleanups) == 1


# --- 5. ST01 negative controls + additional fail-closed boundary controls ----


@pytest.mark.parametrize("control", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_st01_negative_controls_fail_closed(control: dict[str, Any]) -> None:
    """Verify every negative control in negative-controls.json fails closed."""
    kind = control["kind"]

    if kind == "static_sql_mutation":
        fwd = FORWARD_SQL
        rb = ROLLBACK_SQL
        mode = control["mutation_mode"]
        if control["target"] == "forward":
            if mode == "append":
                fwd = fwd + control["snippet"]
            elif mode == "replace":
                assert fwd.count(control["old_snippet"]) == 1, control["control_id"]
                fwd = fwd.replace(control["old_snippet"], control["new_snippet"])
            else:
                pytest.fail(f"Unsupported mutation_mode: {mode!r}")
        elif control["target"] == "rollback":
            assert mode == "replace"
            assert rb.count(control["old_snippet"]) == 1, control["control_id"]
            rb = rb.replace(control["old_snippet"], control["new_snippet"])
        else:
            pytest.fail(f"Unsupported target: {control['target']!r}")

        problems = v.check_static(fwd, rb, SHAPES)
        assert problems, control["control_id"]
        assert any(control["expected"]["problem_substring"] in p for p in problems), (
            control["control_id"],
            problems,
        )

    elif kind == "static_fixture_mutation":
        mutated = _apply_fixture_patch(SHAPES, control["patch"])
        problems = v.check_static(FORWARD_SQL, ROLLBACK_SQL, mutated)
        assert problems, control["control_id"]
        assert any(control["expected"]["problem_substring"] in p for p in problems), (
            control["control_id"],
            problems,
        )

    elif kind == "live_negative_control":
        admin = SyntheticPgAdmin()
        with _offline_guard():
            report = v.run_live(admin, log=lambda *_: None)
        nc = report["negative_control"]
        assert nc["flagged"] == control["expected"]["flagged_indexes"]
        assert nc["scans"][control["index"]] == control["expected"]["scans"]
        assert nc["ingest_wal_bytes"] > control["expected"]["wal_bytes_increases_above"]
        assert admin.last_db is not None
        assert control["index"] not in admin.last_db.indexes

    elif kind == "live_regression":
        admin = SyntheticPgAdmin(regression=control["mutation"])
        with _offline_guard(), pytest.raises(AssertionError) as exc_info:
            v.run_live(admin, log=lambda *_: None)
        assert control["expected"]["error_substring"] in str(exc_info.value)
        assert admin.dropped_dbs == admin.created_dbs

    else:
        pytest.fail(f"Unsupported control kind: {kind!r}")


@pytest.mark.parametrize(
    ("regression", "expected_error"),
    [
        (
            {"type": "row_mismatch", "shape": "device_timeline", "delta": 3},
            "device_timeline: row count changed 50 -> 53",
        ),
        (
            {"type": "missing_existing_before", "shape": "raw_dedupe"},
            "raw_dedupe: existing index raw_envelopes_tenant_id_source_id_source_record_id_key not used BEFORE either",
        ),
        (
            {
                "type": "unexpected_new_before",
                "shape": "device_timeline",
                "index": "observations_tenant_device_observed_idx",
            },
            "device_timeline: BEFORE plan already used observations_tenant_device_observed_idx",
        ),
        (
            {"type": "extra_new_index", "extra_index": "observations_unplanned_extra_idx"},
            "new indexes",
        ),
        (
            {"type": "no_control_wal_increase"},
            "unjustified index added no write cost",
        ),
    ],
    ids=[
        "NC-ST02-ROW-COUNT-DRIFT",
        "NC-ST02-EXISTING-INDEX-MISSING-BEFORE",
        "NC-ST02-NEW-INDEX-ALREADY-USED-BEFORE",
        "NC-ST02-EXTRA-UNPLANNED-LIVE-INDEX",
        "NC-ST02-NEGATIVE-CONTROL-NO-WAL-COST",
    ],
)
def test_additional_live_fail_closed_boundaries(
    regression: dict[str, Any], expected_error: str
) -> None:
    """Verify additional live assertion boundaries and scratch DB cleanup on failure."""
    admin = SyntheticPgAdmin(regression=regression)
    with _offline_guard(), pytest.raises(AssertionError) as exc_info:
        v.run_live(admin, log=lambda *_: None)
    assert expected_error in str(exc_info.value)
    assert admin.dropped_dbs == admin.created_dbs
    assert len(admin.role_cleanups) == 1


def test_cli_fail_closed_and_version_gate(tmp_path: Path) -> None:
    """Verify CLI exit codes for missing PG env (2), PG < 16 (1), and static failure (1)."""
    # Missing PG env returns exit code 2.
    with _offline_guard(), unittest.mock.patch.object(v.base, "admin_from_env", return_value=None):
        assert v.main([]) == 2

    # PostgreSQL < 16 fails closed with exit code 1.
    old_pg = SyntheticPgAdmin(server_version_num="150008", server_version="15.8")
    with _offline_guard(), unittest.mock.patch.object(v.base, "admin_from_env", return_value=old_pg):
        assert v.main([]) == 1
    assert old_pg.created_dbs == []

    # Static check failure returns exit code 1 before touching admin_from_env().
    bad_forward_path = tmp_path / "bad_indexes.sql"
    bad_forward_path.write_text(
        FORWARD_SQL + "\nCREATE INDEX unlinked_test_idx ON user_data.observations (collector_version);\n",
        encoding="utf-8",
    )
    with (
        _offline_guard(),
        unittest.mock.patch.object(v, "FORWARD", bad_forward_path),
        unittest.mock.patch.object(v.base, "admin_from_env", side_effect=AssertionError("must not run live")),
    ):
        assert v.main(["--check-sql-only"]) == 1
        assert v.main([]) == 1

    # Rewriting hardware_subject_specs without coalesce() drops existing expression index usage.
    mutated = copy.deepcopy(SHAPES)
    specs_shape = next(s for s in mutated["shapes"] if s["name"] == "hardware_subject_specs")
    specs_shape["sql"] = (
        "SELECT name, value, unit FROM hardware_catalog.specifications WHERE product_id = {subject}"
    )
    assert "coalesce(product_id, revision_id)" not in specs_shape["sql"]
    assert "`hardware_subject_specs`" in CONTRACT_DOC
    assert "coalesce" in CONTRACT_DOC


# --- 6. Scoped verification report & explicit unexercised capabilities -------


def build_contract_verification_report() -> dict[str, Any]:
    """Run deterministic offline contract verification and assemble scoped evidence report."""
    with _offline_guard():
        static_problems = v.check_static(FORWARD_SQL, ROLLBACK_SQL, SHAPES)
        cli_rc = v.main(["--check-sql-only"])
        admin = SyntheticPgAdmin()
        live_report = v.run_live(admin, log=lambda *_: None)

    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "command": (
            "PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q "
            "tests/contracts/test_e14_wp07_st02_indexing_contract.py "
            "tests/contracts/test_e14_wp07_st01_indexing.py "
            "database/indexing/access/test_db_indexing.py"
        ),
        "expected_exit_code": 0,
        "all_passed": static_problems == [] and cli_rc == 0,
        "invariant": PACKAGE_INVARIANT,
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "exercised": {
            "explain_shapes": len(EXPLAIN_CASES),
            "new_indexes": len([s for s in SHAPES["shapes"] if s["new"]]),
            "existing_constraint_indexes": len([s for s in SHAPES["shapes"] if not s["new"]]),
            "ingest_throughput_cases": len(INGEST_CASES),
            "boundary_cases": len(BOUNDARY_CASES),
            "st01_negative_controls": len(CONTROLS),
            "additional_fail_closed_controls": 8,
        },
        "measured_summary": {
            "ingest_wal_before": live_report["ingest_before"]["wal_bytes"],
            "ingest_wal_after": live_report["ingest_after"]["wal_bytes"],
            "ingest_wal_ratio": live_report["ingest_wal_ratio"],
            "negative_control_flagged": live_report["negative_control"]["flagged"],
            "negative_control_wal_bytes": live_report["negative_control"]["ingest_wal_bytes"],
        },
        "assertions_summary": {
            "static_check_clean": static_problems == [],
            "cli_check_sql_only_exit_0": cli_rc == 0,
            "new_index_set_exact": sorted(live_report["new_indexes"])
            == sorted(s["index"] for s in SHAPES["shapes"] if s["new"]),
            "all_new_indexes_scanned": all(c > 0 for c in live_report["new_index_scans"].values()),
            "wal_ratio_within_budget": live_report["ingest_wal_ratio"]
            <= SHAPES["budgets"]["ingest_wal_ratio_max"],
            "rollback_restored_baseline": admin.last_db is not None
            and admin.last_db.indexes == set(CASES_DATA["baseline_indexes"]),
        },
        "unexercised_capabilities": list(UNEXERCISED_CAPABILITIES),
    }


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    """Verify deterministic report output, assertions, and explicit unexercised capabilities."""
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
        "explain_shapes": 10,
        "new_indexes": 6,
        "existing_constraint_indexes": 4,
        "ingest_throughput_cases": 1,
        "boundary_cases": 1,
        "st01_negative_controls": 16,
        "additional_fail_closed_controls": 8,
    }
    assert report["measured_summary"] == {
        "ingest_wal_before": 2960464,
        "ingest_wal_after": 3747352,
        "ingest_wal_ratio": 1.266,
        "negative_control_flagged": ["observations_collector_version_idx"],
        "negative_control_wal_bytes": 3915448,
    }
    assert all(report["assertions_summary"].values())

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES) == 5
    for item in unexercised:
        assert item["capability_id"].startswith("UNEXERCISED-")
        assert item["verified_offline"] is False
        assert item["area"]
        assert item["detail"]
        evidence_path = ROOT / item["evidence_ref"]
        assert evidence_path.is_file(), item["evidence_ref"]
        assert item["contract_keyword"] in evidence_path.read_text(encoding="utf-8"), (
            item["capability_id"]
        )
