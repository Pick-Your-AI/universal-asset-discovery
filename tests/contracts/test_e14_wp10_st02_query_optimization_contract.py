"""Offline contract verification suite for UAD-E14-WP10-T01-ST02 (#1060).

Verifies the Query Optimization contract
(``docs/architecture/contracts/e14-10-query-plans.md``) and parent T01
implementation (``database/query/plans/verify_db_query_plans.py``,
``query_plans.sql``, ``query_plans_rollback.sql``, #1023) against the sibling
ST01 synthetic benchmark fixtures under
``tests/fixtures/uad/e14/query/plans/`` (#1059) and upstream E14 DDL contracts.

Package-specific invariant:
    Record latency and execution plans before/after; do not trade away tenant
    or pagination semantics.

Python 3.12+ stdlib only (plus pytest test runner), 100% offline, zero live
network, synthetic data only. Records explicit unexercised capabilities
without mutating existing parent code or fixtures.
"""

from __future__ import annotations

import ast
import copy
import datetime as dt
import hashlib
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

import pytest

ROOT = Path(__file__).resolve().parents[2]
T01_DIR = ROOT / "database" / "query" / "plans"
VERIFIER_PATH = T01_DIR / "verify_db_query_plans.py"
FORWARD_SQL_PATH = T01_DIR / "query_plans.sql"
ROLLBACK_SQL_PATH = T01_DIR / "query_plans_rollback.sql"
PARENT_TEST_PATH = T01_DIR / "test_db_query_plans.py"

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e14" / "query" / "plans"
QUERIES_PATH = FIXTURE_DIR / "queries.json"
SEED_PATH = FIXTURE_DIR / "seed.sql"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e14_wp10_st01_query_optimization.py"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e14-10-query-plans.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

UPSTREAM_STORAGE_SQL_PATH = ROOT / "database" / "architecture" / "storage" / "storage.sql"
UPSTREAM_USER_DATA_SQL_PATH = ROOT / "database" / "user_data" / "tables" / "user_data_tables.sql"
UPSTREAM_HW_CATALOG_SQL_PATH = ROOT / "database" / "hardware_catalog" / "tables" / "hardware_catalog_tables.sql"
UPSTREAM_HISTORY_SQL_PATH = ROOT / "database" / "history" / "records" / "history_records.sql"
UPSTREAM_INDEXES_SQL_PATH = ROOT / "database" / "indexing" / "access" / "indexes.sql"

ISSUE_NUMBER = 1060
WORK_ITEM_ID = "UAD-E14-WP10-T01-ST02"
PARENT_ISSUE_NUMBER = 1023
PARENT_WORK_ITEM_ID = "UAD-E14-WP10-T01"
SIBLING_ISSUE_NUMBER = 1059
SIBLING_WORK_ITEM_ID = "UAD-E14-WP10-T01-ST01"

PACKAGE_INVARIANT = (
    "Record latency and execution plans before/after; do not trade away tenant "
    "or pagination semantics."
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "capability_id": "UNEXERCISED-LIVE-POSTGRESQL16-PLANNER",
        "area": "verify_db_query_plans.run_live / EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)",
        "detail": (
            "Live PostgreSQL 16+ server execution (EXPLAIN ANALYZE BUFFERS, VACUUM ANALYZE, "
            "pg_indexes catalog state, and server-side uad_tenant_reader RLS enforcement) is "
            "unexercised in offline mode because UAD_TEST_PG_CONTAINER and UAD_TEST_PG_DSN are unset."
        ),
        "evidence_ref": "database/query/plans/verify_db_query_plans.py",
        "contract_keyword": "PostgreSQL 16",
    },
    {
        "capability_id": "UNEXERCISED-PRODUCTION-CONCURRENTLY-DDL",
        "area": "query_plans.sql / #1018 release migration runner",
        "detail": (
            "Non-blocking CREATE INDEX CONCURRENTLY via the #1018 release runner is deferred in "
            "Contract Sections 1 and 8; query_plans.sql uses plain CREATE INDEX inside single-transaction tests."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-10-query-plans.md",
        "contract_keyword": "CREATE INDEX CONCURRENTLY",
    },
    {
        "capability_id": "UNEXERCISED-PARTITIONED-HISTORY-READ-PATH",
        "area": "authorized_timeline against #1022 partitioned observation_history",
        "detail": (
            "Measuring authorized_timeline against the #1022 monthly partitioned observation_history "
            "tables is deferred in Contract Section 8 until partitioned history cutover."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-10-query-plans.md",
        "contract_keyword": "Partitioned history",
    },
    {
        "capability_id": "UNEXERCISED-1020-SHAPE-REGISTRY-UPDATE",
        "area": "#1020 shape registry synchronization",
        "detail": (
            "Updating #1020's shape registry from software_installations_tenant_device_observed_idx "
            "to software_installations_tenant_device_observed_id_idx is deferred in Contract Section 8 "
            "until #1018 release numbering."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-10-query-plans.md",
        "contract_keyword": "#1020's shape registry",
    },
    {
        "capability_id": "UNEXERCISED-PRODUCTION-SCALE-VOLUMES",
        "area": "Restored production-scale plan verification",
        "detail": (
            "Re-measuring execution plans and latency on a restored production-scale database beyond "
            "the 27,000 history / 15,000 installation / 2,000 identifier synthetic seed is deferred "
            "in Contract Section 8."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-10-query-plans.md",
        "contract_keyword": "production scale",
    },
    {
        "capability_id": "UNEXERCISED-NULL-OBSERVED-AT-PAGINATION",
        "area": "Rows without an observed_at timestamp",
        "detail": (
            "Keyset pagination of observation_history or software_installations rows with observed_at IS NULL "
            "(handled separately per Contract Section 5 and #1021) is outside the 4 representative queries."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-10-query-plans.md",
        "contract_keyword": "Rows without an observed time",
    },
)


def _load_verifier(
    source: str | None = None,
    name: str = "verify_db_query_plans_st02_1060",
) -> Any:
    """Load parent T01 verify_db_query_plans.py, registering sys.modules before exec_module."""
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
SEED_SQL: str = SEED_PATH.read_text(encoding="utf-8")
CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC: str = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")

QUERIES_DATA: dict[str, Any] = v.load(QUERIES_PATH)
CASES_DATA: dict[str, Any] = json.loads(CASES_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA: dict[str, Any] = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))

CASES: list[dict[str, Any]] = CASES_DATA["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {c["id"]: c for c in CASES}
CASES_BY_QUERY: dict[str, dict[str, Any]] = {
    c["query_name"]: c for c in CASES if c.get("query_name")
}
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


def _md5_uuid(tag: str) -> str:
    """Return canonical PostgreSQL md5(tag)::uuid hyphenated string."""
    digest = hashlib.md5(tag.encode("utf-8")).hexdigest()
    return f"{digest[0:8]}-{digest[8:12]}-{digest[12:16]}-{digest[16:20]}-{digest[20:32]}"


def _build_full_sqlite_seed() -> sqlite3.Connection:
    """Populate an in-memory SQLite database matching seed.sql row-for-row."""
    conn = sqlite3.connect(":memory:")
    conn.create_function("md5", 1, _md5_uuid)
    conn.execute("ATTACH DATABASE ':memory:' AS user_data")
    conn.execute("ATTACH DATABASE ':memory:' AS hardware_catalog")

    conn.executescript(
        """
        CREATE TABLE user_data.tenants (
            tenant_id TEXT PRIMARY KEY
        );
        CREATE TABLE user_data.devices (
            device_id TEXT NOT NULL,
            tenant_id TEXT NOT NULL,
            PRIMARY KEY (device_id, tenant_id)
        );
        CREATE TABLE user_data.observation_history (
            tenant_id TEXT NOT NULL,
            history_id TEXT NOT NULL,
            device_id TEXT NOT NULL,
            attribute TEXT NOT NULL,
            source_id TEXT NOT NULL,
            source_record_id TEXT NOT NULL,
            revision INTEGER NOT NULL,
            supersedes_history_id TEXT NULL,
            envelope_id TEXT NOT NULL,
            observed_at TEXT NULL,
            ingested_at TEXT NOT NULL,
            value TEXT NOT NULL,
            collector_version TEXT NOT NULL,
            schema_version TEXT NOT NULL,
            PRIMARY KEY (tenant_id, history_id)
        );
        CREATE TABLE user_data.software_installations (
            tenant_id TEXT NOT NULL,
            installation_id TEXT NOT NULL,
            device_id TEXT NOT NULL,
            envelope_id TEXT NOT NULL,
            source_id TEXT NOT NULL,
            package_name TEXT NOT NULL,
            observed_at TEXT NULL,
            ingested_at TEXT NOT NULL,
            collector_version TEXT NOT NULL,
            schema_version TEXT NOT NULL,
            raw_value TEXT NOT NULL,
            software_catalog_id TEXT NULL,
            match_confidence REAL NULL,
            PRIMARY KEY (tenant_id, installation_id)
        );
        CREATE TABLE hardware_catalog.identifiers (
            identifier_id TEXT PRIMARY KEY,
            product_id TEXT NOT NULL,
            revision_id TEXT NULL,
            namespace TEXT NOT NULL,
            value TEXT NOT NULL,
            evidence TEXT NOT NULL
        );
        """
    )

    source_id = _md5_uuid("s")
    t3 = _md5_uuid("t3")
    big = _md5_uuid("big")
    big_env = _md5_uuid("big-snapshot")

    tenants = [(_md5_uuid(f"t{t}"),) for t in range(1, 11)]
    devices = [
        (_md5_uuid(f"d{t}-{d}"), _md5_uuid(f"t{t}"))
        for t in range(1, 11)
        for d in range(1, 41)
    ]
    devices.append((big, t3))

    base_2026_01 = dt.datetime(2026, 1, 1, 0, 0, 0, tzinfo=dt.timezone.utc)
    obs_rows: list[tuple[Any, ...]] = []
    for t in range(1, 11):
        tid = _md5_uuid(f"t{t}")
        for d in range(1, 41):
            did = _md5_uuid(f"d{t}-{d}")
            for i in range(1, 61):
                obs_dt = base_2026_01 + dt.timedelta(hours=i, minutes=d)
                ing_dt = obs_dt + dt.timedelta(seconds=1)
                obs_rows.append(
                    (
                        tid,
                        _md5_uuid(f"h{t}-{d}-{i}"),
                        did,
                        "cpu.load" if i % 2 == 0 else "cpu.temp",
                        source_id,
                        f"h-{d}-{i}",
                        1,
                        None,
                        _md5_uuid(f"e{t}-{d}-{i}"),
                        obs_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                        ing_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                        str(i),
                        "fixture-1",
                        "1.0.0",
                    )
                )

    base_2026_02 = dt.datetime(2026, 2, 1, 0, 0, 0, tzinfo=dt.timezone.utc)
    for k in range(1, 3001):
        obs_dt = base_2026_02 + dt.timedelta(minutes=k)
        ing_dt = obs_dt + dt.timedelta(seconds=2)
        obs_rows.append(
            (
                t3,
                _md5_uuid(f"h-big-{k}"),
                big,
                "cpu.load",
                source_id,
                f"big-h-{k}",
                1,
                None,
                big_env,
                obs_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                ing_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                str(k % 100),
                "fixture-1",
                "1.0.0",
            )
        )

    inst_rows: list[tuple[Any, ...]] = []
    for t in range(1, 11):
        tid = _md5_uuid(f"t{t}")
        for d in range(1, 41):
            did = _md5_uuid(f"d{t}-{d}")
            for k in range(1, 31):
                obs_dt = base_2026_01 + dt.timedelta(hours=k)
                ing_dt = obs_dt + dt.timedelta(seconds=1)
                inst_rows.append(
                    (
                        tid,
                        _md5_uuid(f"si{t}-{d}-{k}"),
                        did,
                        _md5_uuid(f"e{t}-{d}-{k}"),
                        source_id,
                        f"pkg-{k}",
                        obs_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                        ing_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "fixture-1",
                        "1.0.0",
                        json.dumps({"name": f"pkg-{k}"}),
                        _md5_uuid(f"rel{k % 7}") if k % 5 == 0 else None,
                        0.9 if k % 5 == 0 else None,
                    )
                )

    for k in range(1, 3001):
        inst_rows.append(
            (
                t3,
                _md5_uuid(f"si-big-{k}"),
                big,
                big_env,
                source_id,
                f"big-pkg-{k}",
                "2026-03-01T00:00:00Z",
                "2026-03-01T00:00:05Z",
                "fixture-1",
                "1.0.0",
                json.dumps({"name": f"big-pkg-{k}"}),
                _md5_uuid(f"rel{k % 7}") if k % 3 == 0 else None,
                0.9 if k % 3 == 0 else None,
            )
        )

    ev_json = json.dumps(
        [
            {
                "kind": "publisher_document",
                "source": "synthetic",
                "rights": "synthetic",
                "retrieved_at": "2026-01-01T00:00:00Z",
            }
        ]
    )
    idf_rows = [
        (
            f"uad-hw-idf:p-{n}",
            f"uad-hw-prod:p-{n}",
            None,
            "pci",
            f"ffff:{n:04x}",
            ev_json,
        )
        for n in range(1, 2001)
    ]

    with conn:
        conn.executemany("INSERT INTO user_data.tenants VALUES (?)", tenants)
        conn.executemany("INSERT INTO user_data.devices VALUES (?, ?)", devices)
        conn.executemany(
            "INSERT INTO user_data.observation_history VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            obs_rows,
        )
        conn.executemany(
            "INSERT INTO user_data.software_installations VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            inst_rows,
        )
        conn.executemany(
            "INSERT INTO hardware_catalog.identifiers VALUES (?,?,?,?,?,?)",
            idf_rows,
        )
    return conn


@pytest.fixture(scope="module")
def seeded_sqlite_conn() -> Any:
    """Module-scoped deterministic 44,000-row SQLite seed matching seed.sql."""
    conn = _build_full_sqlite_seed()
    try:
        yield conn
    finally:
        conn.close()


def _make_pg_explain_json(plan_spec: dict[str, Any]) -> str:
    """Construct a PostgreSQL EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) payload."""
    nodes = list(plan_spec["nodes"])
    indexes = list(plan_spec.get("indexes", []))
    shared_blocks = int(plan_spec["shared_blocks"])
    sorted_rows = int(plan_spec["sorted_rows"])
    rls_in_plan = bool(plan_spec["rls_in_plan"])
    median_ms = float(plan_spec["median_ms"])

    scan_nodes = [n for n in nodes if "Scan" in n] or ["Index Only Scan"]
    sort_nodes = [n for n in nodes if "Sort" in n]

    if "Bitmap Heap Scan" in scan_nodes and "Bitmap Index Scan" in scan_nodes:
        idx_child: dict[str, Any] = {
            "Node Type": "Bitmap Index Scan",
            "Actual Rows": sorted_rows if sort_nodes else 1,
        }
        if indexes:
            idx_child["Index Name"] = indexes[0]
        heap_node: dict[str, Any] = {
            "Node Type": "Bitmap Heap Scan",
            "Actual Rows": sorted_rows if sort_nodes else 1,
            "Plans": [idx_child],
        }
        if rls_in_plan:
            heap_node["Filter"] = (
                "(tenant_id = (NULLIF(current_setting('uad.tenant_id'::text, true), ''::text))::uuid)"
            )
        leaf_children = [heap_node]
    else:
        leaf_children = []
        for idx, node_type in enumerate(scan_nodes):
            child: dict[str, Any] = {
                "Node Type": node_type,
                "Actual Rows": sorted_rows if sort_nodes else 1,
            }
            if idx == 0 and indexes and "Seq Scan" not in node_type:
                child["Index Name"] = indexes[0]
            if idx == 0 and rls_in_plan:
                child["Filter"] = (
                    "(tenant_id = (NULLIF(current_setting('uad.tenant_id'::text, true), ''::text))::uuid)"
                )
            leaf_children.append(child)

    body: dict[str, Any]
    if sort_nodes:
        body = {
            "Node Type": sort_nodes[0],
            "Plans": leaf_children,
        }
    else:
        body = leaf_children[0]

    top_plan = {
        "Node Type": "Limit",
        "Shared Hit Blocks": shared_blocks,
        "Shared Read Blocks": 0,
        "Plans": [body],
    }
    return json.dumps([{"Plan": top_plan, "Execution Time": median_ms}])


def _pg_sql_to_sqlite(sql: str) -> str:
    """Translate PostgreSQL md5('tag')::uuid literals to SQLite md5('tag') calls."""
    return re.sub(r"md5\('([^']+)'\)::uuid", r"md5('\1')", sql)


class _SqliteQueryPlanDb:
    """Offline PostgreSQL 16 test double backed by real SQLite SQL execution."""

    def __init__(
        self,
        conn: sqlite3.Connection,
        *,
        server_version_num: int = 160016,
        after_overrides: dict[str, dict[str, Any]] | None = None,
        rls_disabled_tables: set[str] | None = None,
        legacy_plan_override: dict[str, Any] | None = None,
        drop_after_walk_index: tuple[str, int] | None = None,
        duplicate_after_walk_query: str | None = None,
        corrupt_after_page1_query: str | None = None,
        skip_rollback_drop: str | None = None,
        keep_timeline_include_on_rollback: bool = False,
    ) -> None:
        self.conn = conn
        self.server_version_num = server_version_num
        self.after_overrides = after_overrides or {}
        self.rls_disabled_tables = rls_disabled_tables or set()
        self.legacy_plan_override = legacy_plan_override
        self.drop_after_walk_index = drop_after_walk_index
        self.duplicate_after_walk_query = duplicate_after_walk_query
        self.corrupt_after_page1_query = corrupt_after_page1_query
        self.skip_rollback_drop = skip_rollback_drop
        self.keep_timeline_include_on_rollback = keep_timeline_include_on_rollback

        self.phase = "before"
        self.rolled_back = False
        self.applied_stack_files: list[str] = []
        self.executed_scripts: list[str] = []
        self.software_installations_indexes: set[str] = {
            "software_installations_pkey",
            "software_installations_tenant_device_observed_idx",
        }
        self.timeline_has_include = False

    def _query_name_from_sql(self, sql: str) -> str:
        if "FROM user_data.observation_history" in sql:
            return "authorized_timeline"
        if "FROM user_data.software_installations" in sql:
            if "software_catalog_id" in sql:
                return "catalog_devices"
            return "many_installs"
        if "FROM hardware_catalog.identifiers" in sql:
            return "catalog_identifier_lookup"
        raise AssertionError(f"Unrecognized SQL target: {sql}")

    def _active_tenant(self, script: str) -> str | None:
        if "set_config('uad.tenant_id'" not in script:
            return None
        m = re.search(r"set_config\('uad\.tenant_id',\s*\(md5\('([^']+)'\)::uuid\)::text", script)
        if m:
            return m.group(1)
        return "unknown"

    def _execute_sqlite_query(self, sql: str) -> list[dict[str, Any]]:
        sqlite_sql = _pg_sql_to_sqlite(sql)
        cur = self.conn.execute(sqlite_sql)
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, row)) for row in cur.fetchall()]

    def run(self, script: str, single_transaction: bool = False) -> str:
        self.executed_scripts.append(script)
        stripped = script.strip()

        if stripped == "SHOW server_version_num;":
            return str(self.server_version_num)

        if stripped.startswith("SELECT (SELECT count(*) FROM user_data.observation_history)"):
            h_cnt = self.conn.execute("SELECT count(*) FROM user_data.observation_history").fetchone()[0]
            i_cnt = self.conn.execute("SELECT count(*) FROM user_data.software_installations").fetchone()[0]
            return f"{h_cnt} history, {i_cnt} installations"

        if stripped == "VACUUM ANALYZE;":
            return ""

        if "CREATE INDEX observation_history_device_order_idx" in stripped and "INCLUDE (history_id, value)" in stripped:
            self.phase = "after"
            self.timeline_has_include = True
            self.software_installations_indexes.add("software_installations_tenant_device_observed_id_idx")
            self.software_installations_indexes.add("software_installations_tenant_catalog_idx")
            self.software_installations_indexes.discard("software_installations_tenant_device_observed_idx")
            return ""

        if "DROP INDEX IF EXISTS user_data.software_installations_tenant_catalog_idx;" in stripped:
            self.rolled_back = True
            self.phase = "rolled_back"
            if self.skip_rollback_drop != "software_installations_tenant_catalog_idx":
                self.software_installations_indexes.discard("software_installations_tenant_catalog_idx")
            if self.skip_rollback_drop != "software_installations_tenant_device_observed_id_idx":
                self.software_installations_indexes.discard("software_installations_tenant_device_observed_id_idx")
            self.software_installations_indexes.add("software_installations_tenant_device_observed_idx")
            if not self.keep_timeline_include_on_rollback:
                self.timeline_has_include = False
            return ""

        if stripped == "SELECT indexname FROM pg_indexes WHERE tablename = 'software_installations';":
            return "\n".join(sorted(self.software_installations_indexes))

        if stripped == "SELECT indexdef FROM pg_indexes WHERE indexname = 'observation_history_device_order_idx';":
            base_def = (
                "CREATE INDEX observation_history_device_order_idx ON user_data.observation_history "
                "USING btree (tenant_id, device_id, attribute, observed_at, ingested_at, source_id, source_record_id, revision)"
            )
            return f"{base_def} INCLUDE (history_id, value)" if self.timeline_has_include else base_def

        if "md5('d3-17')::uuid" in script and "EXPLAIN (FORMAT JSON)" in script:
            if self.legacy_plan_override is not None:
                return _make_pg_explain_json(
                    {
                        "nodes": self.legacy_plan_override["nodes"],
                        "indexes": self.legacy_plan_override.get("indexes", []),
                        "shared_blocks": 10,
                        "sorted_rows": 0,
                        "rls_in_plan": True,
                        "median_ms": 0.04,
                    }
                )
            return _make_pg_explain_json(
                {
                    "nodes": ["Index Only Scan", "Limit"],
                    "indexes": ["software_installations_tenant_device_observed_id_idx"],
                    "shared_blocks": 4,
                    "sorted_rows": 0,
                    "rls_in_plan": True,
                    "median_ms": 0.03,
                }
            )

        if "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)" in script:
            m_explain = re.search(r"EXPLAIN \(ANALYZE, BUFFERS, FORMAT JSON\) (.+?);\s*ROLLBACK;", script, re.S)
            assert m_explain is not None
            inner_sql = m_explain.group(1)
            # Confirm the generated page SQL itself executes cleanly against SQLite.
            self._execute_sqlite_query(inner_sql)
            qname = self._query_name_from_sql(inner_sql)
            case = CASES_BY_QUERY[qname]
            plan_spec = copy.deepcopy(case["before"] if self.phase == "before" else case["after"])
            if self.phase == "after" and qname in self.after_overrides:
                plan_spec.update(self.after_overrides[qname])
            if case["table"] in self.rls_disabled_tables:
                plan_spec["rls_in_plan"] = False
            return _make_pg_explain_json(plan_spec)

        m_json = re.search(r"SELECT row_to_json\(x\)::text FROM \((.+?)\) x", script, re.S)
        if m_json:
            inner_sql = m_json.group(1)
            qname = self._query_name_from_sql(inner_sql)
            case = CASES_BY_QUERY[qname]
            tenant_role = self._active_tenant(script)
            assert "SET LOCAL ROLE uad_tenant_reader;" in script
            assert "SET max_parallel_workers_per_gather = 0;" in script
            assert "SET jit = off;" in script

            # Enforce RLS for user_data unless simulated disabled by a negative control.
            if (
                case["schema"] == "user_data"
                and tenant_role != "t3"
                and case["table"] not in self.rls_disabled_tables
            ):
                return ""

            rows = self._execute_sqlite_query(inner_sql)

            if (
                self.phase == "after"
                and self.corrupt_after_page1_query == qname
                and " AND (" not in inner_sql
                and rows
            ):
                rows = list(reversed(rows))

            if (
                self.phase == "after"
                and self.drop_after_walk_index is not None
                and self.drop_after_walk_index[0] == qname
                and " AND (" in inner_sql
                and rows
            ):
                rows = rows[1:]

            if (
                self.phase == "after"
                and self.duplicate_after_walk_query == qname
                and " AND (" not in inner_sql
                and rows
            ):
                rows = [rows[0], *rows[:-1]]

            return "\n".join(json.dumps(r) for r in rows)

        if stripped.startswith("SELECT ") and "ORDER BY" in stripped:
            qname = self._query_name_from_sql(stripped)
            qdef = next(q for q in QUERIES_DATA["queries"] if q["name"] == qname)
            rows = self._execute_sqlite_query(stripped.rstrip(";"))
            return "\n".join(str(r[qdef["id"]]) for r in rows)

        self.applied_stack_files.append(stripped[:60])
        return ""


class _SqliteQueryPlanAdmin:
    """Offline admin adapter for verify_db_query_plans.run_live."""

    def __init__(self, db: _SqliteQueryPlanDb) -> None:
        self.db = db
        self.commands: list[str] = []

    def run(self, script: str, single_transaction: bool = False) -> str:
        self.commands.append(script.strip())
        if script.strip() == "SHOW server_version_num;":
            return str(self.db.server_version_num)
        return ""

    def on(self, database_name: str) -> _SqliteQueryPlanDb:
        assert database_name.startswith("uad_qp_")
        return self.db


# --- 1. Layout, stdlib-only / offline / synthetic gates --------------------


def test_layout_path_mapping_and_synthetic_gates() -> None:
    """Verify required files, absence of db/__init__.py, and synthetic markers."""
    required_paths = (
        VERIFIER_PATH,
        FORWARD_SQL_PATH,
        ROLLBACK_SQL_PATH,
        PARENT_TEST_PATH,
        QUERIES_PATH,
        SEED_PATH,
        CASES_PATH,
        CONTROLS_PATH,
        README_PATH,
        ST01_TEST_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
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

    for fname in ("verify_db_query_plans.py", "test_db_query_plans.py"):
        matches = [p for p in ROOT.rglob(fname) if ".git" not in p.parts]
        assert matches == [T01_DIR / fname], matches

    assert QUERIES_DATA["contract"] == "uad.e14.query.plans"
    assert QUERIES_DATA["synthetic"] is True
    for payload in (CASES_DATA, CONTROLS_DATA):
        assert payload["contract"] == "uad.e14.query.plans"
        assert payload["issue"] == SIBLING_ISSUE_NUMBER
        assert payload["work_item"] == SIBLING_WORK_ITEM_ID
        assert payload["parent_issue"] == PARENT_ISSUE_NUMBER
        assert payload["parent_work_item"] == PARENT_WORK_ITEM_ID
        assert payload["synthetic"] is True
        assert payload["synthetic_only"] is True
        assert payload["contains_real_pii_or_serials"] is False
    assert all(c.get("synthetic") is True for c in CASES)
    assert all(c.get("synthetic") is True for c in CONTROLS)

    clean_seed = re.sub(r"--[^\n]*", "", SEED_SQL)
    assert "random()" not in clean_seed.lower()
    assert "md5(" in clean_seed
    assert '"source": "synthetic"' in SEED_SQL


def test_stdlib_only_imports_and_sys_modules_registration() -> None:
    """Verify parent verifier and this suite use stdlib-only imports and safe importlib."""
    stdlib_names = set(sys.stdlib_module_names)
    verifier_tree = ast.parse(VERIFIER_PATH.read_text(encoding="utf-8"))
    for node in ast.walk(verifier_tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name.split(".")[0] in stdlib_names, alias.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert node.module.split(".")[0] in stdlib_names, node.module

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
    assert "verify_db_query_plans_st02_1060" in sys.modules
    assert sys.modules["verify_db_query_plans_st02_1060"] is loaded


# --- 2. Contract alignment and upstream DDL/RLS/index traceability --------


def test_contract_document_matches_fixtures_budgets_and_measurements() -> None:
    """Verify docs/architecture/contracts/e14-10-query-plans.md aligns with ST01 fixtures."""
    assert "`db/query/plans/`" in CONTRACT_DOC
    assert "`database/query/plans/`" in CONTRACT_DOC
    assert "27000 history, 15000 installations" in CONTRACT_DOC
    assert "at most 40 shared blocks per page" in CONTRACT_DOC
    assert "no `Seq Scan` in an AFTER plan" in CONTRACT_DOC
    assert "no sort of more rows than one page" in CONTRACT_DOC
    assert "uad_tenant_reader" in CONTRACT_DOC
    assert "OFFSET" in CONTRACT_DOC

    for q in QUERIES_DATA["queries"]:
        qname = q["name"]
        case = CASES_BY_QUERY[qname]
        assert f"`{qname}`" in CONTRACT_DOC
        assert f"`{q['index_after']}`" in CONTRACT_DOC
        for phase in ("before", "after"):
            p = case[phase]
            assert f"{p['shared_blocks']} blocks" in CONTRACT_DOC, (qname, phase)
            assert f"sorts {p['sorted_rows']} rows" in CONTRACT_DOC, (qname, phase)
            assert f"{p['median_ms']} ms" in CONTRACT_DOC, (qname, phase)

    assert "user_data" in THREE_COLLECTIONS_DOC
    assert "hardware_catalog" in THREE_COLLECTIONS_DOC
    assert "software_catalog" in THREE_COLLECTIONS_DOC


def test_upstream_ddl_rls_and_index_replacement_traceability() -> None:
    """Cross-verify query_plans.sql and rollback against upstream E14 DDL and RLS."""
    assert v.check_static(FORWARD_SQL, ROLLBACK_SQL, QUERIES_DATA) == []

    history_sql = UPSTREAM_HISTORY_SQL_PATH.read_text(encoding="utf-8")
    indexes_sql = UPSTREAM_INDEXES_SQL_PATH.read_text(encoding="utf-8")
    hw_sql = UPSTREAM_HW_CATALOG_SQL_PATH.read_text(encoding="utf-8")
    user_sql = UPSTREAM_USER_DATA_SQL_PATH.read_text(encoding="utf-8")
    storage_sql = UPSTREAM_STORAGE_SQL_PATH.read_text(encoding="utf-8")

    # Upstream #1021 index and RLS
    assert (
        "CREATE INDEX observation_history_device_order_idx ON user_data.observation_history\n"
        "    (tenant_id, device_id, attribute, observed_at, ingested_at, source_id, source_record_id, revision);"
    ) in history_sql
    assert "ALTER TABLE user_data.observation_history ENABLE ROW LEVEL SECURITY;" in history_sql
    assert "ALTER TABLE user_data.observation_history FORCE ROW LEVEL SECURITY;" in history_sql
    assert "CREATE POLICY tenant_isolation ON user_data.observation_history" in history_sql

    # Forward SQL replaces #1021 index with INCLUDE (history_id, value); rollback restores original
    assert "DROP INDEX user_data.observation_history_device_order_idx;" in FORWARD_SQL
    assert "INCLUDE (history_id, value);" in FORWARD_SQL
    assert "DROP INDEX IF EXISTS user_data.observation_history_device_order_idx;" in ROLLBACK_SQL
    assert (
        "CREATE INDEX observation_history_device_order_idx ON user_data.observation_history\n"
        "    (tenant_id, device_id, attribute, observed_at, ingested_at, source_id, source_record_id, revision);"
    ) in ROLLBACK_SQL

    # Upstream #1020 index and software_installations RLS (via DO $$ loop over user_data tables)
    assert (
        "CREATE INDEX software_installations_tenant_device_observed_idx\n"
        "    ON user_data.software_installations (tenant_id, device_id, observed_at DESC NULLS LAST);"
    ) in indexes_sql
    assert "'software_installations'" in user_sql
    assert "ALTER TABLE user_data.%I ENABLE ROW LEVEL SECURITY" in user_sql
    assert "ALTER TABLE user_data.%I FORCE ROW LEVEL SECURITY" in user_sql
    assert "CREATE POLICY tenant_isolation ON user_data.%I" in user_sql

    # Forward SQL replaces #1020 index with tie-breaker installation_id DESC; rollback restores #1020
    assert (
        "CREATE INDEX software_installations_tenant_device_observed_id_idx\n"
        "    ON user_data.software_installations (tenant_id, device_id, observed_at DESC NULLS LAST, installation_id DESC);"
    ) in FORWARD_SQL
    assert "DROP INDEX user_data.software_installations_tenant_device_observed_idx;" in FORWARD_SQL
    assert "DROP INDEX IF EXISTS user_data.software_installations_tenant_device_observed_id_idx;" in ROLLBACK_SQL
    assert "CREATE INDEX IF NOT EXISTS software_installations_tenant_device_observed_idx" in ROLLBACK_SQL

    # Partial catalog index for catalog_devices
    assert (
        "CREATE INDEX software_installations_tenant_catalog_idx\n"
        "    ON user_data.software_installations (tenant_id, software_catalog_id, device_id, installation_id)\n"
        "    WHERE software_catalog_id IS NOT NULL;"
    ) in FORWARD_SQL
    assert "DROP INDEX IF EXISTS user_data.software_installations_tenant_catalog_idx;" in ROLLBACK_SQL

    # Shared catalog identifier unique key from #1016; no tenant/unit columns in hardware_catalog
    assert "UNIQUE (namespace, value)" in hw_sql
    assert "TO uad_catalog_reader, uad_tenant_reader;" in hw_sql
    assert "identifiers_namespace_value_key" not in FORWARD_SQL
    assert "uad_tenant_reader" in storage_sql


# --- 3. Real SQLite-backed relational seed & CLI/verifier contract checks ---


def test_sqlite_seed_totals_and_full_run_live_via_real_sql(
    seeded_sqlite_conn: sqlite3.Connection,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Execute real SQL pages & keyset walks through SQLite inside verify_db_query_plans."""
    summary = CASES_DATA["seed_summary"]["totals"]
    assert seeded_sqlite_conn.execute("SELECT count(*) FROM user_data.tenants").fetchone()[0] == summary["tenants"]
    assert seeded_sqlite_conn.execute("SELECT count(*) FROM user_data.devices").fetchone()[0] == summary["devices"]
    assert (
        seeded_sqlite_conn.execute("SELECT count(*) FROM user_data.observation_history").fetchone()[0]
        == summary["observation_history"]
    )
    assert (
        seeded_sqlite_conn.execute("SELECT count(*) FROM user_data.software_installations").fetchone()[0]
        == summary["software_installations"]
    )
    assert (
        seeded_sqlite_conn.execute("SELECT count(*) FROM hardware_catalog.identifiers").fetchone()[0]
        == summary["hardware_catalog_identifiers"]
    )

    db = _SqliteQueryPlanDb(seeded_sqlite_conn)
    admin = _SqliteQueryPlanAdmin(db)
    logs: list[str] = []
    report = v.run_live(admin, log=logs.append)

    assert report["rows"] == "27000 history, 15000 installations"
    assert db.rolled_back is True
    assert len(db.applied_stack_files) == len(v.STACK) + 1  # stack + seed
    assert any("PASS 4 queries:" in msg for msg in logs)
    assert any("PASS rollback restores" in msg for msg in logs)
    assert any(cmd.startswith("CREATE DATABASE") for cmd in admin.commands)
    assert any(cmd.startswith("DROP DATABASE IF EXISTS") for cmd in admin.commands)
    assert any("DROP ROLE" in cmd for cmd in admin.commands)

    # CLI mode: --check-sql-only -> exit 0
    assert v.main(["--check-sql-only"]) == 0
    out_static = capsys.readouterr().out
    assert "PASS static checks" in out_static
    assert "SKIP live checks (--check-sql-only)" in out_static

    # CLI mode: missing env -> exit 2
    monkeypatch.delenv("UAD_TEST_PG_CONTAINER", raising=False)
    monkeypatch.delenv("UAD_TEST_PG_DSN", raising=False)
    monkeypatch.setattr(v.base, "admin_from_env", lambda: None)
    assert v.main([]) == 2
    assert "ERROR set UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN" in capsys.readouterr().err

    # CLI mode: live --report -> exit 0 with JSON output and formatted table
    report_path = tmp_path / "st02_report.json"
    fresh_admin = _SqliteQueryPlanAdmin(_SqliteQueryPlanDb(seeded_sqlite_conn))
    monkeypatch.setattr(v.base, "admin_from_env", lambda: fresh_admin)
    assert v.main(["--report", str(report_path)]) == 0
    out_live = capsys.readouterr().out
    assert "PASS static checks" in out_live
    assert "rows: 27000 history, 15000 installations" in out_live
    assert "PASS live checks" in out_live
    for q in QUERIES_DATA["queries"]:
        assert q["name"] in out_live

    written = json.loads(report_path.read_text(encoding="utf-8"))
    assert set(written["before"]) == {q["name"] for q in QUERIES_DATA["queries"]}
    assert set(written["after"]) == {q["name"] for q in QUERIES_DATA["queries"]}


def test_cli_exit_1_on_static_or_live_failure(
    seeded_sqlite_conn: sqlite3.Connection,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify main() returns exit code 1 when static or live checks fail."""
    bad_forward = FORWARD_SQL + "\nCREATE INDEX unserved_probe_idx ON user_data.devices (device_id);\n"
    monkeypatch.setattr(v, "check_static", lambda fwd, rb, fx: ["index unserved_probe_idx serves no query in queries.json"])
    assert v.main(["--check-sql-only"]) == 1
    assert "FAIL static: index unserved_probe_idx" in capsys.readouterr().out
    assert bad_forward != FORWARD_SQL

    monkeypatch.undo()
    broken_db = _SqliteQueryPlanDb(seeded_sqlite_conn, server_version_num=150009)
    monkeypatch.setattr(v.base, "admin_from_env", lambda: _SqliteQueryPlanAdmin(broken_db))
    assert v.main([]) == 1
    assert "FAIL live: PostgreSQL 16 or later required" in capsys.readouterr().out


# --- 4. Package-specific invariant verification -----------------------------


def test_invariant_latency_and_plans_recorded_before_and_after(
    seeded_sqlite_conn: sqlite3.Connection,
) -> None:
    """Verify before/after latency, block, sorted_rows, and plan metrics."""
    db = _SqliteQueryPlanDb(seeded_sqlite_conn)
    report = v.run_live(_SqliteQueryPlanAdmin(db), log=lambda *_: None)

    for q in QUERIES_DATA["queries"]:
        qname = q["name"]
        b_plan = report["before"][qname]["plan"]
        a_plan = report["after"][qname]["plan"]

        for p in (b_plan, a_plan):
            assert set(p) == {"nodes", "indexes", "shared_blocks", "sorted_rows", "rls_in_plan", "median_ms"}
            assert isinstance(p["median_ms"], float) and p["median_ms"] > 0.0

        assert "Seq Scan" not in a_plan["nodes"]
        assert a_plan["sorted_rows"] <= q["page_size"]
        assert a_plan["shared_blocks"] <= QUERIES_DATA["budgets"]["max_shared_blocks_per_page"]
        assert q["index_after"] in a_plan["indexes"]
        if q["change"] != "none: the #1016 unique key serves it":
            assert a_plan["shared_blocks"] < b_plan["shared_blocks"]
            assert a_plan["sorted_rows"] < b_plan["sorted_rows"]
            assert a_plan["median_ms"] < b_plan["median_ms"]

    # Verify explain() takes median of N runs, counts rows fed INTO Sort (not Sort output),
    # and sums Shared Hit Blocks + Shared Read Blocks.
    class _MultiRunProbeDb:
        def __init__(self) -> None:
            self.times = [0.91, 0.12, 0.45, 0.23, 0.30]
            self.calls = 0

        def run(self, script: str, single_transaction: bool = False) -> str:
            t = self.times[self.calls]
            self.calls += 1
            payload = [
                {
                    "Plan": {
                        "Node Type": "Limit",
                        "Shared Hit Blocks": 30,
                        "Shared Read Blocks": 7,
                        "Plans": [
                            {
                                "Node Type": "Sort",
                                "Actual Rows": 50,
                                "Plans": [
                                    {
                                        "Node Type": "Index Scan",
                                        "Index Name": "observation_history_device_order_idx",
                                        "Actual Rows": 1440,
                                        "Filter": "(tenant_id = current_setting('uad.tenant_id'))",
                                    }
                                ],
                            }
                        ],
                    },
                    "Execution Time": t,
                }
            ]
            return json.dumps(payload)

    probe_plan = v.explain(_MultiRunProbeDb(), QUERIES_DATA["tenant"], QUERIES_DATA["queries"][0], runs=5)
    assert probe_plan["median_ms"] == 0.30
    assert probe_plan["sorted_rows"] == 1440
    assert probe_plan["shared_blocks"] == 37
    assert probe_plan["rls_in_plan"] is True
    assert probe_plan["nodes"] == ["Index Scan", "Limit", "Sort"]


def test_invariant_tenant_semantics_not_traded_away(
    seeded_sqlite_conn: sqlite3.Connection,
) -> None:
    """Verify RLS untouched in DDL, uad_tenant_reader wrapping, and zero cross-tenant leakage."""
    # Comments mentioning RLS/POLICY/GRANT do not fail check_static, real DDL does.
    comment_only_fwd = FORWARD_SQL + "\n-- GRANT SELECT comment should be ignored\n"
    assert v.check_static(comment_only_fwd, ROLLBACK_SQL, QUERIES_DATA) == []

    for forbidden_ddl in (
        "GRANT SELECT ON user_data.observation_history TO PUBLIC;",
        "REVOKE SELECT ON user_data.software_installations FROM uad_tenant_reader;",
        "DROP POLICY tenant_isolation ON user_data.observation_history;",
        "ALTER TABLE user_data.software_installations DISABLE ROW LEVEL SECURITY;",
    ):
        problems = v.check_static(FORWARD_SQL + "\n" + forbidden_ddl, ROLLBACK_SQL, QUERIES_DATA)
        assert any("must not touch RLS, policies or grants" in p for p in problems), forbidden_ddl

    db = _SqliteQueryPlanDb(seeded_sqlite_conn)
    report = v.run_live(_SqliteQueryPlanAdmin(db), log=lambda *_: None)

    for q in QUERIES_DATA["queries"]:
        qname = q["name"]
        for phase in ("before", "after"):
            m = report[phase][qname]
            if v.SCHEMA_OF[q["table"]] == "user_data":
                assert m["plan"]["rls_in_plan"] is True, (qname, phase)
                assert m["other_tenant_rows"] == 0, (qname, phase)
            else:
                assert m["plan"]["rls_in_plan"] is False, (qname, phase)
                assert m["other_tenant_rows"] == 1, (qname, phase)


def test_invariant_pagination_semantics_not_traded_away(
    seeded_sqlite_conn: sqlite3.Connection,
) -> None:
    """Verify keyset total order, quote escaping, page parity, and walk completeness."""
    assert v._lit("a'b") == "'a''b'"
    wrapped = v.as_reader("md5('t3')::uuid", "SELECT 1")
    assert "SET LOCAL ROLE uad_tenant_reader;" in wrapped
    assert "SET max_parallel_workers_per_gather = 0;" in wrapped
    assert "SET jit = off;" in wrapped
    assert "BEGIN;" in wrapped and "ROLLBACK;" in wrapped

    db = _SqliteQueryPlanDb(seeded_sqlite_conn)
    report = v.run_live(_SqliteQueryPlanAdmin(db), log=lambda *_: None)

    for q in QUERIES_DATA["queries"]:
        qname = q["name"]
        case = CASES_BY_QUERY[qname]
        b = report["before"][qname]
        a = report["after"][qname]

        assert b["page1"] == a["page1"] == a["reference"][: q["page_size"]]
        assert b["page2"] == a["page2"] == a["reference"][q["page_size"] : 2 * q["page_size"]]
        assert b["walk"] == a["walk"] == a["reference"]
        assert len(a["walk"]) == case["total_matching_rows"]
        assert len(set(a["walk"])) == len(a["walk"])

    # Verify walk() page limit guard prevents infinite pagination loops.
    class _InfiniteLoopDb:
        def run(self, script: str, single_transaction: bool = False) -> str:
            return json.dumps(
                {
                    "identifier_id": "uad-hw-idf:p-1",
                    "row_id": "uad-hw-idf:p-1",
                }
            )

    with pytest.raises(AssertionError, match="more than 3 pages"):
        v.walk(_InfiniteLoopDb(), QUERIES_DATA["tenant"], QUERIES_DATA["queries"][3], limit=3)


# --- 5. Parametrized ST01 cases + negative controls + ST02 controls -------


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_st01_cases_verified_with_sqlite_engine(
    seeded_sqlite_conn: sqlite3.Connection,
    case: dict[str, Any],
) -> None:
    """Verify every ST01 expected-outcome case against SQLite + verify_db_query_plans."""
    cid = case["id"]
    qname = case.get("query_name")

    if qname is not None:
        qdef = next(q for q in QUERIES_DATA["queries"] if q["name"] == qname)
        db = _SqliteQueryPlanDb(seeded_sqlite_conn)
        db.phase = "before"
        before_m = v.measure(db, QUERIES_DATA)[qname]
        db.phase = "after"
        after_m = v.measure(db, QUERIES_DATA)[qname]

        assert v.check_semantics(qdef, before_m) == [], cid
        assert v.check_semantics(qdef, after_m) == [], cid

        for phase_name, measured in (("before", before_m), ("after", after_m)):
            expected = case[phase_name]
            plan = measured["plan"]
            assert plan["nodes"] == sorted(expected["nodes"]), (cid, phase_name)
            assert plan["indexes"] == sorted(expected["indexes"]), (cid, phase_name)
            assert plan["shared_blocks"] == expected["shared_blocks"], (cid, phase_name)
            assert plan["sorted_rows"] == expected["sorted_rows"], (cid, phase_name)
            assert plan["rls_in_plan"] is expected["rls_in_plan"], (cid, phase_name)
            assert plan["median_ms"] == expected["median_ms"], (cid, phase_name)
            assert measured["other_tenant_rows"] == expected["other_tenant_rows"], (cid, phase_name)

        pages, rem = divmod(len(after_m["walk"]), qdef["page_size"])
        actual_pages = pages + (1 if rem else 0)
        actual_last = rem if rem else qdef["page_size"]
        assert actual_pages == case["expected_pages"], cid
        assert actual_last == case["last_page_rows"], cid

    elif cid == "CASE-QP-005-LEGACY-1020-DEVICE-INSTALLATIONS-PRESERVED":
        db = _SqliteQueryPlanDb(seeded_sqlite_conn)
        v.run_live(_SqliteQueryPlanAdmin(db), log=lambda *_: None)
        assert any(case["sql"] in s for s in db.executed_scripts), cid
        assert f"CREATE INDEX {case['expected']['expected_index']}" in FORWARD_SQL

    elif cid == "CASE-QP-006-ROLLBACK-RESTORES-REPLACED-INDEXES":
        db = _SqliteQueryPlanDb(seeded_sqlite_conn)
        v.run_live(_SqliteQueryPlanAdmin(db), log=lambda *_: None)
        assert db.rolled_back is True
        assert db.timeline_has_include is False
        assert "software_installations_tenant_device_observed_idx" in db.software_installations_indexes
        assert "software_installations_tenant_device_observed_id_idx" not in db.software_installations_indexes
        assert "software_installations_tenant_catalog_idx" not in db.software_installations_indexes
    else:
        pytest.fail(f"Unhandled case id: {cid}")


@pytest.mark.parametrize("control", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_st01_negative_controls_verified(
    seeded_sqlite_conn: sqlite3.Connection,
    control: dict[str, Any],
) -> None:
    """Verify every ST01 negative control fails for the exact expected reason."""
    kind = control["kind"]
    cid = control["control_id"]

    if kind == "plan_regression":
        db = _SqliteQueryPlanDb(
            seeded_sqlite_conn,
            after_overrides={control["query_name"]: control["simulated_after_plan"]},
        )
        admin = _SqliteQueryPlanAdmin(db)
        with pytest.raises(AssertionError) as exc_info:
            v.run_live(admin, log=lambda *_: None)
        assert control["expected"]["error_substring"] in str(exc_info.value), cid
        # Verify scratch DB cleanup executes even on failure.
        assert any(cmd.startswith("DROP DATABASE IF EXISTS") for cmd in admin.commands)

    elif kind == "rls_bypass":
        db = _SqliteQueryPlanDb(seeded_sqlite_conn, rls_disabled_tables={control["table"]})
        with pytest.raises(AssertionError) as exc_info:
            v.run_live(_SqliteQueryPlanAdmin(db), log=lambda *_: None)
        msg = str(exc_info.value)
        for sub in control["expected"]["error_substrings"]:
            assert sub in msg, (cid, sub, msg)

    elif kind == "legacy_regression":
        db = _SqliteQueryPlanDb(seeded_sqlite_conn, legacy_plan_override=control["simulated_legacy_plan"])
        with pytest.raises(AssertionError) as exc_info:
            v.run_live(_SqliteQueryPlanAdmin(db), log=lambda *_: None)
        assert control["expected"]["error_substring"] in str(exc_info.value), cid

    elif kind == "semantics_regression":
        db = _SqliteQueryPlanDb(
            seeded_sqlite_conn,
            drop_after_walk_index=(control["query_name"], control["drop_after_walk_index"]),
        )
        with pytest.raises(AssertionError) as exc_info:
            v.run_live(_SqliteQueryPlanAdmin(db), log=lambda *_: None)
        assert control["expected"]["error_substring"] in str(exc_info.value), cid

    elif kind == "ddl_mutation":
        fwd, rb = FORWARD_SQL, ROLLBACK_SQL
        if control["target"] == "forward":
            assert fwd.count(control["old_snippet"]) == 1, cid
            fwd = fwd.replace(control["old_snippet"], control["new_snippet"])
        else:
            assert rb.count(control["old_snippet"]) == 1, cid
            rb = rb.replace(control["old_snippet"], control["new_snippet"])
        problems = v.check_static(fwd, rb, QUERIES_DATA)
        assert any(control["expected_problem_substring"] in p for p in problems), (cid, problems)

    elif kind == "fixture_mutation":
        bad = copy.deepcopy(QUERIES_DATA)
        if control["query_name"] is None:
            bad[control["field"]] = control["value"]
        else:
            qdef = next(q for q in bad["queries"] if q["name"] == control["query_name"])
            qdef[control["field"]] = control["value"]
        problems = v.check_static(FORWARD_SQL, ROLLBACK_SQL, bad)
        assert any(control["expected_problem_substring"] in p for p in problems), (cid, problems)

    elif kind == "module_mutation":
        source = VERIFIER_PATH.read_text(encoding="utf-8")
        assert source.count(control["old_snippet"]) == 1, cid
        mutant = _load_verifier(
            source.replace(control["old_snippet"], control["new_snippet"]),
            name=f"vqp_st02_mutant_{cid.lower().replace('-', '_')}",
        )
        paired = CONTROLS_BY_ID[control["paired_ddl_control"]]
        broken_fwd = FORWARD_SQL.replace(paired["old_snippet"], paired["new_snippet"])
        assert any(
            paired["expected_problem_substring"] in p
            for p in v.check_static(broken_fwd, ROLLBACK_SQL, QUERIES_DATA)
        )
        assert not any(
            paired["expected_problem_substring"] in p
            for p in mutant.check_static(broken_fwd, ROLLBACK_SQL, QUERIES_DATA)
        )
    else:
        pytest.fail(f"Unsupported negative control kind: {kind!r}")


def test_st02_additional_contract_negative_controls(
    seeded_sqlite_conn: sqlite3.Connection,
) -> None:
    """Verify additional ST02 negative controls covering budgets, RLS, walk, and rollback."""
    # 1. RLS disabled on observation_history exposes 50 rows on authorized_timeline.
    db_obs_rls = _SqliteQueryPlanDb(seeded_sqlite_conn, rls_disabled_tables={"observation_history"})
    with pytest.raises(AssertionError) as exc_obs:
        v.run_live(_SqliteQueryPlanAdmin(db_obs_rls), log=lambda *_: None)
    assert "authorized_timeline: the other tenant sees 50 rows" in str(exc_obs.value)
    assert "authorized_timeline: the RLS predicate is missing from the plan" in str(exc_obs.value)

    # 2. Shared blocks budget breach (> 40 blocks) on AFTER plan.
    db_blocks = _SqliteQueryPlanDb(
        seeded_sqlite_conn,
        after_overrides={"many_installs": {"shared_blocks": 41}},
    )
    with pytest.raises(AssertionError, match="many_installs: AFTER page reads 41 blocks"):
        v.run_live(_SqliteQueryPlanAdmin(db_blocks), log=lambda *_: None)

    # 3. Wrong index used on AFTER plan.
    db_wrong_idx = _SqliteQueryPlanDb(
        seeded_sqlite_conn,
        after_overrides={"catalog_devices": {"indexes": ["software_installations_pkey"]}},
    )
    with pytest.raises(
        AssertionError,
        match="catalog_devices: AFTER plan uses \\['software_installations_pkey'\\], not software_installations_tenant_catalog_idx",
    ):
        v.run_live(_SqliteQueryPlanAdmin(db_wrong_idx), log=lambda *_: None)

    # 4. Before-vs-after page1 result drift.
    db_drift = _SqliteQueryPlanDb(seeded_sqlite_conn, corrupt_after_page1_query="authorized_timeline")
    with pytest.raises(AssertionError, match="authorized_timeline: results changed between before and after"):
        v.run_live(_SqliteQueryPlanAdmin(db_drift), log=lambda *_: None)

    # 5. Duplicate row in keyset walk.
    db_dup = _SqliteQueryPlanDb(seeded_sqlite_conn, duplicate_after_walk_query="many_installs")
    with pytest.raises(AssertionError, match="many_installs: keyset walk has gaps or duplicates"):
        v.run_live(_SqliteQueryPlanAdmin(db_dup), log=lambda *_: None)

    # 6. Rollback fails to drop new index or fails to strip INCLUDE from timeline index.
    db_rb_idx = _SqliteQueryPlanDb(
        seeded_sqlite_conn,
        skip_rollback_drop="software_installations_tenant_catalog_idx",
    )
    with pytest.raises(AssertionError):
        v.run_live(_SqliteQueryPlanAdmin(db_rb_idx), log=lambda *_: None)

    db_rb_inc = _SqliteQueryPlanDb(seeded_sqlite_conn, keep_timeline_include_on_rollback=True)
    with pytest.raises(AssertionError):
        v.run_live(_SqliteQueryPlanAdmin(db_rb_inc), log=lambda *_: None)


# --- 6. Scoped verification report & explicit unexercised capabilities ----


def build_contract_verification_report(conn: sqlite3.Connection) -> dict[str, Any]:
    """Build deterministic scoped verification report for UAD-E14-WP10-T01-ST02."""
    static_problems = v.check_static(FORWARD_SQL, ROLLBACK_SQL, QUERIES_DATA)
    db = _SqliteQueryPlanDb(conn)
    live_logs: list[str] = []
    live_report = v.run_live(_SqliteQueryPlanAdmin(db), log=live_logs.append)

    return {
        "issue": ISSUE_NUMBER,
        "work_item": WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "invariant": PACKAGE_INVARIANT,
        "command": "PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e14_wp10_st02_query_optimization_contract.py",
        "expected_exit_code": 0,
        "offline_only": True,
        "live_network_used": False,
        "live_postgresql_used": False,
        "static_problems": static_problems,
        "rows": live_report["rows"],
        "queries_verified": [q["name"] for q in QUERIES_DATA["queries"]],
        "cases_verified": len(CASES),
        "st01_controls_verified": len(CONTROLS),
        "rollback_verified": db.rolled_back,
        "live_logs": live_logs,
        "unexercised_capabilities": list(UNEXERCISED_CAPABILITIES),
    }


def test_scoped_verification_report_and_unexercised_capabilities(
    seeded_sqlite_conn: sqlite3.Connection,
) -> None:
    """Record explicit unexercised capabilities and verify the scoped report."""
    report = build_contract_verification_report(seeded_sqlite_conn)

    assert report["issue"] == 1060
    assert report["work_item"] == "UAD-E14-WP10-T01-ST02"
    assert report["parent_issue"] == 1023
    assert report["sibling_issue"] == 1059
    assert report["invariant"] == PACKAGE_INVARIANT
    assert report["expected_exit_code"] == 0
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_postgresql_used"] is False
    assert report["static_problems"] == []
    assert report["rows"] == "27000 history, 15000 installations"
    assert report["queries_verified"] == [
        "authorized_timeline",
        "many_installs",
        "catalog_devices",
        "catalog_identifier_lookup",
    ]
    assert report["cases_verified"] == 6
    assert report["st01_controls_verified"] == 16
    assert report["rollback_verified"] is True

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES) == 6
    for item in unexercised:
        assert item["capability_id"].startswith("UNEXERCISED-")
        assert item["area"]
        assert item["detail"]
        ref_path = ROOT / item["evidence_ref"]
        assert ref_path.is_file(), item["evidence_ref"]
        assert item["contract_keyword"] in ref_path.read_text(encoding="utf-8"), item["capability_id"]
