"""Offline contract tests for UAD-E14-WP10-T01-ST01 (#1059).

Exercises every synthetic benchmark case and negative control under
``tests/fixtures/uad/e14/query/plans/`` against the parent T01 verifier
(``database/query/plans/verify_db_query_plans.py``), forward/rollback SQL
(``query_plans.sql``, ``query_plans_rollback.sql``), deterministic seed
(``seed.sql``), and checked contract (``docs/architecture/contracts/e14-10-query-plans.md``).

Python 3.12+ stdlib + pytest only, 100% offline, synthetic data only.
"""
from __future__ import annotations

import copy
import datetime as dt
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import socket
import sys
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
T01_DIR = ROOT / "database" / "query" / "plans"
VERIFIER_PATH = T01_DIR / "verify_db_query_plans.py"
FORWARD_SQL_PATH = T01_DIR / "query_plans.sql"
ROLLBACK_SQL_PATH = T01_DIR / "query_plans_rollback.sql"

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e14" / "query" / "plans"
QUERIES_PATH = FIXTURE_DIR / "queries.json"
SEED_PATH = FIXTURE_DIR / "seed.sql"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e14-10-query-plans.md"


def _load_t01_verifier(source: str | None = None, name: str = "verify_db_query_plans_st01_1059") -> Any:
    """Load parent T01 verify_db_query_plans.py with sys.modules registered first."""
    if source is None and name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, VERIFIER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod  # register before exec_module
    if source is None:
        spec.loader.exec_module(mod)
    else:
        mod.__file__ = str(VERIFIER_PATH)
        exec(compile(source, str(VERIFIER_PATH), "exec"), mod.__dict__)
    return mod


v = _load_t01_verifier()
FORWARD_SQL: str = FORWARD_SQL_PATH.read_text(encoding="utf-8")
ROLLBACK_SQL: str = ROLLBACK_SQL_PATH.read_text(encoding="utf-8")
SEED_SQL: str = SEED_PATH.read_text(encoding="utf-8")
CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")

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


def _md5_uuid(tag: str) -> str:
    """Return PostgreSQL md5(tag)::uuid canonical hyphenated string."""
    h = hashlib.md5(tag.encode("utf-8")).hexdigest()
    return f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


def _build_synthetic_rows() -> dict[str, list[dict[str, Any]]]:
    """Build deterministic in-memory rows matching tests/fixtures/uad/e14/query/plans/seed.sql."""
    source_id = _md5_uuid("s")
    t3 = _md5_uuid("t3")
    t5 = _md5_uuid("t5")
    big = _md5_uuid("big")
    rel1 = _md5_uuid("rel1")

    # 1) authorized_timeline: 24-hour window (1,440 rows: k = 360..1799)
    base_obs = dt.datetime(2026, 2, 1, 0, 0, 0, tzinfo=dt.timezone.utc)
    base_ing = dt.datetime(2026, 2, 1, 0, 0, 2, tzinfo=dt.timezone.utc)
    timeline_rows: list[dict[str, Any]] = []
    for k in range(360, 1800):
        obs_at = (base_obs + dt.timedelta(minutes=k)).strftime("%Y-%m-%dT%H:%M:%SZ")
        ing_at = (base_ing + dt.timedelta(minutes=k)).strftime("%Y-%m-%dT%H:%M:%SZ")
        timeline_rows.append(
            {
                "tenant_id": t3,
                "device_id": big,
                "attribute": "cpu.load",
                "history_id": _md5_uuid(f"h-big-{k}"),
                "observed_at": obs_at,
                "ingested_at": ing_at,
                "source_id": source_id,
                "source_record_id": f"big-h-{k}",
                "revision": 1,
            }
        )
    timeline_rows.sort(
        key=lambda r: (
            r["observed_at"],
            r["ingested_at"],
            r["source_id"],
            r["source_record_id"],
            r["revision"],
        )
    )

    # 2) many_installs: 3,000 installations of device 'big', all tied on observed_at
    many_installs_rows: list[dict[str, Any]] = []
    for k in range(1, 3001):
        many_installs_rows.append(
            {
                "tenant_id": t3,
                "device_id": big,
                "installation_id": _md5_uuid(f"si-big-{k}"),
                "observed_at": "2026-03-01T00:00:00Z",
                "software_catalog_id": _md5_uuid(f"rel{k % 7}") if k % 3 == 0 else None,
            }
        )
    many_installs_rows.sort(
        key=lambda r: (r["observed_at"], r["installation_id"]),
        reverse=True,
    )

    # 3) catalog_devices: tenant t3 rows with software_catalog_id = md5('rel1')::uuid
    #    40 regular devices (k=15 matches k%5==0 and k%7==1) + 143 big rows = 183 rows
    catalog_devices_rows: list[dict[str, Any]] = []
    for d in range(1, 41):
        catalog_devices_rows.append(
            {
                "tenant_id": t3,
                "device_id": _md5_uuid(f"d3-{d}"),
                "installation_id": _md5_uuid(f"si3-{d}-15"),
                "software_catalog_id": rel1,
            }
        )
    for row in many_installs_rows:
        if row["software_catalog_id"] == rel1:
            catalog_devices_rows.append(
                {
                    "tenant_id": t3,
                    "device_id": row["device_id"],
                    "installation_id": row["installation_id"],
                    "software_catalog_id": rel1,
                }
            )
    catalog_devices_rows.sort(key=lambda r: (r["device_id"], r["installation_id"]))

    # 4) catalog_identifier_lookup: shared hardware_catalog.identifiers row
    identifier_rows = [
        {
            "identifier_id": "uad-hw-idf:p-1234",
            "product_id": "uad-hw-prod:p-1234",
            "namespace": "pci",
            "value": "ffff:04d2",
        }
    ]

    return {
        "t3": t3,
        "t5": t5,
        "authorized_timeline": timeline_rows,
        "many_installs": many_installs_rows,
        "catalog_devices": catalog_devices_rows,
        "catalog_identifier_lookup": identifier_rows,
    }


SYNTHETIC_DATASET = _build_synthetic_rows()


def _make_pg_explain_json(plan_spec: dict[str, Any]) -> str:
    """Build a PostgreSQL EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) document."""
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

    if sort_nodes:
        body: dict[str, Any] = {
            "Node Type": sort_nodes[0],
            "Plans": leaf_children,
        }
    else:
        body = leaf_children[0]

    top_plan: dict[str, Any] = {
        "Node Type": "Limit",
        "Shared Hit Blocks": shared_blocks,
        "Shared Read Blocks": 0,
        "Plans": [body],
    }
    return json.dumps([{"Plan": top_plan, "Execution Time": median_ms}])


class _OfflineQueryPlanDb:
    """Offline fake PostgreSQL 16 database exercising verify_db_query_plans.py."""

    def __init__(
        self,
        dataset: dict[str, Any] | None = None,
        after_overrides: dict[str, dict[str, Any]] | None = None,
        rls_disabled_tables: set[str] | None = None,
        legacy_plan_override: dict[str, Any] | None = None,
        drop_after_walk_index: tuple[str, int] | None = None,
    ) -> None:
        self.dataset = dataset or SYNTHETIC_DATASET
        self.after_overrides = after_overrides or {}
        self.rls_disabled_tables = rls_disabled_tables or set()
        self.legacy_plan_override = legacy_plan_override
        self.drop_after_walk_index = drop_after_walk_index
        self.phase = "before"
        self.rolled_back = False
        self.executed_scripts: list[str] = []

    def _query_name_from_sql(self, sql: str) -> str:
        if "FROM user_data.observation_history" in sql:
            return "authorized_timeline"
        if "FROM user_data.software_installations" in sql:
            if "software_catalog_id" in sql:
                return "catalog_devices"
            return "many_installs"
        if "FROM hardware_catalog.identifiers" in sql:
            return "catalog_identifier_lookup"
        raise AssertionError(f"Unrecognized query SQL: {sql}")

    def _active_tenant(self, script: str) -> str | None:
        if "set_config('uad.tenant_id'" not in script:
            return None
        if "md5('t5')::uuid" in script:
            return "t5"
        if "md5('t3')::uuid" in script:
            return "t3"
        return "other"

    def _filter_rows(self, qname: str, sql: str, tenant_role: str | None) -> list[dict[str, Any]]:
        rows = list(self.dataset[qname])
        case = CASES_BY_QUERY[qname]
        table = case["table"]
        if tenant_role == "t5" and case["schema"] == "user_data":
            if table not in self.rls_disabled_tables:
                return []

        qdef = next(q for q in QUERIES_DATA["queries"] if q["name"] == qname)
        order_cols = qdef["order"]
        direction = qdef["direction"]

        # Parse optional keyset predicate appended by v.page_sql:
        # AND (col1, col2, ...) > ('v1', 'v2', ...)
        tuple_sig = f"({', '.join(order_cols)})"
        op = ">" if direction == "asc" else "<"
        marker = f" AND {tuple_sig} {op} ("
        if marker in sql:
            after_marker = sql.split(marker, 1)[1]
            # Extract quoted literals inside (...) before ORDER BY
            raw_vals = after_marker.split(") ORDER BY ", 1)[0]
            cursor_vals = [
                int(v) if k == "revision" else v
                for k, v in zip(order_cols, re.findall(r"'([^']*)'", raw_vals))
            ]
            cursor_tuple = tuple(cursor_vals)

            def _row_key(r: dict[str, Any]) -> tuple[Any, ...]:
                return tuple(r[c] for c in order_cols)

            if direction == "asc":
                rows = [r for r in rows if _row_key(r) > cursor_tuple]
            else:
                rows = [r for r in rows if _row_key(r) < cursor_tuple]

        limit_m = re.search(r"\bLIMIT\s+(\d+)\b", sql)
        if limit_m:
            rows = rows[: int(limit_m.group(1))]
        return rows

    def run(self, script: str, single_transaction: bool = False) -> str:
        self.executed_scripts.append(script)
        stripped = script.strip()

        if stripped == "SHOW server_version_num;":
            return "160016"
        if stripped.startswith("SELECT (SELECT count(*) FROM user_data.observation_history)"):
            return "27000 history, 15000 installations"
        if "VACUUM ANALYZE;" == stripped:
            return ""
        if "CREATE INDEX observation_history_device_order_idx" in stripped and "INCLUDE (history_id, value)" in stripped:
            self.phase = "after"
            return ""
        if "DROP INDEX IF EXISTS user_data.software_installations_tenant_catalog_idx;" in stripped:
            self.rolled_back = True
            self.phase = "rolled_back"
            return ""
        if "SELECT indexname FROM pg_indexes WHERE tablename = 'software_installations';" == stripped:
            if self.rolled_back:
                return "software_installations_pkey\nsoftware_installations_tenant_device_observed_idx"
            return "software_installations_pkey\nsoftware_installations_tenant_device_observed_id_idx\nsoftware_installations_tenant_catalog_idx"
        if "SELECT indexdef FROM pg_indexes WHERE indexname = 'observation_history_device_order_idx';" == stripped:
            if self.rolled_back:
                return (
                    "CREATE INDEX observation_history_device_order_idx ON user_data.observation_history "
                    "USING btree (tenant_id, device_id, attribute, observed_at, ingested_at, source_id, source_record_id, revision)"
                )
            return (
                "CREATE INDEX observation_history_device_order_idx ON user_data.observation_history "
                "USING btree (tenant_id, device_id, attribute, observed_at, ingested_at, source_id, source_record_id, revision) "
                "INCLUDE (history_id, value)"
            )

        # Legacy #1020 shape check inside run_live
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

        # EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)
        if "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)" in script:
            qname = self._query_name_from_sql(script)
            case = CASES_BY_QUERY[qname]
            plan_spec = copy.deepcopy(case["before"] if self.phase == "before" else case["after"])
            if self.phase == "after" and qname in self.after_overrides:
                plan_spec.update(self.after_overrides[qname])
            if case["table"] in self.rls_disabled_tables:
                plan_spec["rls_in_plan"] = False
            return _make_pg_explain_json(plan_spec)

        # SELECT row_to_json(x)::text FROM (<page_sql>) x
        m_json = re.search(r"SELECT row_to_json\(x\)::text FROM \((.+?)\) x", script, re.S)
        if m_json:
            inner_sql = m_json.group(1)
            qname = self._query_name_from_sql(inner_sql)
            tenant_role = self._active_tenant(script)
            rows = self._filter_rows(qname, inner_sql, tenant_role)
            if (
                self.phase == "after"
                and self.drop_after_walk_index is not None
                and self.drop_after_walk_index[0] == qname
                and " AND (" in inner_sql
            ):
                # Drop the row at the requested offset on page 2 to simulate a keyset walk gap
                rows = rows[1:] if len(rows) > 1 else []
            qdef = next(q for q in QUERIES_DATA["queries"] if q["name"] == qname)
            id_col = qdef["id"]
            payload_lines = []
            for r in rows:
                item = {c: r[c] for c in qdef["order"]}
                item["row_id"] = r[id_col]
                payload_lines.append(json.dumps(item))
            return "\n".join(payload_lines)

        # Superuser reference_ids: SELECT <id> FROM ... WHERE ... ORDER BY ...;
        if stripped.startswith("SELECT ") and "ORDER BY" in stripped:
            qname = self._query_name_from_sql(stripped)
            qdef = next(q for q in QUERIES_DATA["queries"] if q["name"] == qname)
            rows = self._filter_rows(qname, stripped, tenant_role=None)
            return "\n".join(str(r[qdef["id"]]) for r in rows)

        return ""


class _OfflineQueryPlanAdmin:
    """Offline admin handle accepted by verify_db_query_plans.run_live."""

    def __init__(self, db: _OfflineQueryPlanDb) -> None:
        self.db = db
        self.commands: list[str] = []

    def run(self, script: str, single_transaction: bool = False) -> str:
        self.commands.append(script.strip())
        return self.db.run(script, single_transaction=single_transaction)

    def on(self, database_name: str) -> _OfflineQueryPlanDb:
        assert database_name.startswith("uad_qp_")
        return self.db


# --- 1. Fixture layout, synthetic labeling, and parent T01 baseline ----------


def test_fixture_layout_synthetic_markers_and_parent_baseline(capsys: pytest.CaptureFixture[str]) -> None:
    assert FIXTURE_DIR.is_dir()
    for path in (QUERIES_PATH, SEED_PATH, CASES_PATH, CONTROLS_PATH, README_PATH, CONTRACT_DOC_PATH, VERIFIER_PATH):
        assert path.is_file(), path

    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    assert QUERIES_DATA["contract"] == "uad.e14.query.plans"
    assert QUERIES_DATA["synthetic"] is True
    assert len(QUERIES_DATA["queries"]) == 4

    for payload in (CASES_DATA, CONTROLS_DATA):
        assert payload["contract"] == QUERIES_DATA["contract"]
        assert payload["contract_version"] == QUERIES_DATA["contract_version"]
        assert payload["issue"] == 1059
        assert payload["work_item"] == "UAD-E14-WP10-T01-ST01"
        assert payload["parent_work_item"] == "UAD-E14-WP10-T01"
        assert payload["parent_issue"] == 1023
        assert payload["synthetic"] is True
        assert payload["synthetic_only"] is True
        assert payload["contains_real_pii_or_serials"] is False
        assert "synthetic" in payload["description"].lower()

    assert len({c["id"] for c in CASES}) == len(CASES)
    assert len({c["control_id"] for c in CONTROLS}) == len(CONTROLS)
    assert all(c.get("synthetic") is True for c in CASES)
    assert all(c.get("synthetic") is True for c in CONTROLS)

    with unittest.mock.patch.object(
        socket, "create_connection", side_effect=AssertionError("no live network allowed")
    ):
        assert v.check_static(FORWARD_SQL, ROLLBACK_SQL, QUERIES_DATA) == []
        assert v.main(["--check-sql-only"]) == 0
    assert "SKIP live checks" in capsys.readouterr().out


def test_seed_sql_and_contract_alignment() -> None:
    clean_seed = re.sub(r"--[^\n]*", "", SEED_SQL)
    assert "random()" not in clean_seed.lower()
    assert "md5(" in SEED_SQL
    assert "generate_series(1, 3000)" in SEED_SQL
    assert "generate_series(1, 2000)" in SEED_SQL
    assert "uad-hw-ven:example" in SEED_SQL
    assert '"source": "synthetic"' in SEED_SQL

    summary = CASES_DATA["seed_summary"]
    assert summary["totals"]["observation_history"] == 27000
    assert summary["totals"]["software_installations"] == 15000
    assert summary["totals"]["hardware_catalog_identifiers"] == 2000
    assert CASES_DATA["budgets"] == QUERIES_DATA["budgets"]

    assert "`db/query/plans/`" in CONTRACT_DOC
    assert "`database/query/plans/`" in CONTRACT_DOC
    for q in QUERIES_DATA["queries"]:
        assert q["name"] in CASES_BY_QUERY
        assert f"`{q['name']}`" in CONTRACT_DOC
        assert f"`{q['index_after']}`" in CONTRACT_DOC


# --- 2. Full end-to-end offline benchmark via parent T01 run_live -----------


def test_full_offline_run_live_benchmark_and_report(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _OfflineQueryPlanDb()
    admin = _OfflineQueryPlanAdmin(db)
    logs: list[str] = []

    with unittest.mock.patch.object(
        socket, "create_connection", side_effect=AssertionError("no live network allowed")
    ):
        report = v.run_live(admin, log=logs.append)

    assert report["rows"] == "27000 history, 15000 installations"
    assert any("PASS 4 queries:" in line for line in logs)
    assert any("PASS rollback restores" in line for line in logs)
    assert db.rolled_back is True
    assert any(cmd.startswith("CREATE DATABASE") for cmd in admin.commands)
    assert any(cmd.startswith("DROP DATABASE IF EXISTS") for cmd in admin.commands)

    # Exercise v.main(["--report", ...]) offline as well
    report_path = tmp_path / "query_plans_report.json"
    fresh_admin = _OfflineQueryPlanAdmin(_OfflineQueryPlanDb())
    monkeypatch.setattr(v.base, "admin_from_env", lambda: fresh_admin)
    assert v.main(["--report", str(report_path)]) == 0
    written = json.loads(report_path.read_text(encoding="utf-8"))
    assert set(written["before"]) == {q["name"] for q in QUERIES_DATA["queries"]}
    assert set(written["after"]) == {q["name"] for q in QUERIES_DATA["queries"]}


# --- 3. Parametrized expected-outcome fixture cases -------------------------


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_query_optimization_cases(case: dict[str, Any]) -> None:
    cid = case["id"]
    qname = case.get("query_name")

    if qname is not None:
        qdef = next(q for q in QUERIES_DATA["queries"] if q["name"] == qname)
        assert qdef["table"] == case["table"], cid
        assert qdef["page_size"] == case["page_size"], cid
        assert qdef["index_after"] == case["after"]["index_after"], cid

        # Verify keyset pagination SQL shape and cursor extraction
        first_sql = v.page_sql(qdef)
        assert "OFFSET" not in first_sql.upper()
        assert f"ORDER BY {qdef['order_sql']} LIMIT {qdef['page_size']}" in first_sql

        db = _OfflineQueryPlanDb()
        db.phase = "before"
        before_m = v.measure(db, QUERIES_DATA)[qname]
        db.phase = "after"
        after_m = v.measure(db, QUERIES_DATA)[qname]

        assert v.check_semantics(qdef, before_m) == [], cid
        assert v.check_semantics(qdef, after_m) == [], cid

        # Verify exact plan nodes, indexes, shared blocks, sorted rows, RLS, and latency
        for phase_name, measured in (("before", before_m), ("after", after_m)):
            expected_phase = case[phase_name]
            plan = measured["plan"]
            assert plan["nodes"] == sorted(expected_phase["nodes"]), (cid, phase_name)
            assert plan["indexes"] == sorted(expected_phase["indexes"]), (cid, phase_name)
            assert plan["shared_blocks"] == expected_phase["shared_blocks"], (cid, phase_name)
            assert plan["sorted_rows"] == expected_phase["sorted_rows"], (cid, phase_name)
            assert plan["rls_in_plan"] is expected_phase["rls_in_plan"], (cid, phase_name)
            assert plan["median_ms"] == expected_phase["median_ms"], (cid, phase_name)
            assert measured["other_tenant_rows"] == expected_phase["other_tenant_rows"], (cid, phase_name)

        # Verify AFTER budgets and keyset pagination completeness
        assert "Seq Scan" not in after_m["plan"]["nodes"], cid
        assert after_m["plan"]["sorted_rows"] <= qdef["page_size"], cid
        assert after_m["plan"]["shared_blocks"] <= QUERIES_DATA["budgets"]["max_shared_blocks_per_page"], cid
        assert qdef["index_after"] in after_m["plan"]["indexes"], cid

        assert (after_m["page1"], after_m["page2"], after_m["walk"]) == (
            before_m["page1"],
            before_m["page2"],
            before_m["walk"],
        ), cid
        assert len(after_m["walk"]) == case["total_matching_rows"], cid
        assert len(set(after_m["walk"])) == len(after_m["walk"]), cid
        assert after_m["walk"] == after_m["reference"], cid
        assert len(after_m["page1"]) == min(qdef["page_size"], case["total_matching_rows"]), cid
        if case["expected_pages"] >= 2:
            assert len(after_m["page2"]) == min(
                qdef["page_size"], case["total_matching_rows"] - qdef["page_size"]
            ), cid
        pages, rem = divmod(len(after_m["walk"]), qdef["page_size"])
        actual_pages = pages + (1 if rem else 0)
        actual_last_rows = rem if rem else qdef["page_size"]
        assert actual_pages == case["expected_pages"], cid
        assert actual_last_rows == case["last_page_rows"], cid

    elif cid == "CASE-QP-005-LEGACY-1020-DEVICE-INSTALLATIONS-PRESERVED":
        db = _OfflineQueryPlanDb()
        admin = _OfflineQueryPlanAdmin(db)
        v.run_live(admin, log=lambda *_: None)
        assert any(case["sql"] in s for s in db.executed_scripts)
        assert f"CREATE INDEX {case['expected']['expected_index']}" in FORWARD_SQL
        assert "(tenant_id, device_id, observed_at DESC NULLS LAST, installation_id DESC)" in FORWARD_SQL

    elif cid == "CASE-QP-006-ROLLBACK-RESTORES-REPLACED-INDEXES":
        db = _OfflineQueryPlanDb()
        admin = _OfflineQueryPlanAdmin(db)
        v.run_live(admin, log=lambda *_: None)
        assert db.rolled_back is True
        for idx_name in case["expected"]["restored_indexes"]:
            assert idx_name in ROLLBACK_SQL
        for idx_name in case["expected"]["dropped_indexes"]:
            assert f"DROP INDEX IF EXISTS user_data.{idx_name}" in ROLLBACK_SQL
        assert case["expected"]["timeline_include_absent"] is True
        assert "INCLUDE" not in ROLLBACK_SQL

    else:
        pytest.fail(f"Unhandled case id: {cid}")


# --- 4. Parametrized negative controls --------------------------------------


@pytest.mark.parametrize("control", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_query_optimization_negative_controls(control: dict[str, Any]) -> None:
    kind = control["kind"]
    cid = control["control_id"]

    if kind == "plan_regression":
        qname = control["query_name"]
        if "mutated_order_sql" in control:
            bad_fixture = copy.deepcopy(QUERIES_DATA)
            qdef = next(q for q in bad_fixture["queries"] if q["name"] == qname)
            qdef["order_sql"] = control["mutated_order_sql"]
            assert qdef["order_sql"] != next(
                q["order_sql"] for q in QUERIES_DATA["queries"] if q["name"] == qname
            )
        db = _OfflineQueryPlanDb(after_overrides={qname: control["simulated_after_plan"]})
        with pytest.raises(AssertionError) as exc_info:
            v.run_live(_OfflineQueryPlanAdmin(db), log=lambda *_: None)
        assert control["expected"]["error_substring"] in str(exc_info.value), cid

    elif kind == "rls_bypass":
        db = _OfflineQueryPlanDb(rls_disabled_tables={control["table"]})
        with pytest.raises(AssertionError) as exc_info:
            v.run_live(_OfflineQueryPlanAdmin(db), log=lambda *_: None)
        msg = str(exc_info.value)
        for sub in control["expected"]["error_substrings"]:
            assert sub in msg, (cid, sub, msg)

        # Also verify check_semantics catches each query directly
        db_direct = _OfflineQueryPlanDb(rls_disabled_tables={control["table"]})
        db_direct.phase = "after"
        measured = v.measure(db_direct, QUERIES_DATA)
        for qname, expected_vals in control["affected_queries"].items():
            qdef = next(q for q in QUERIES_DATA["queries"] if q["name"] == qname)
            assert measured[qname]["other_tenant_rows"] == expected_vals["other_tenant_rows"], cid
            assert measured[qname]["plan"]["rls_in_plan"] is expected_vals["rls_in_plan"], cid
            problems = v.check_semantics(qdef, measured[qname])
            assert any("other tenant sees" in p for p in problems), (cid, qname, problems)
            assert any("RLS predicate is missing" in p for p in problems), (cid, qname, problems)

    elif kind == "legacy_regression":
        db = _OfflineQueryPlanDb(legacy_plan_override=control["simulated_legacy_plan"])
        with pytest.raises(AssertionError) as exc_info:
            v.run_live(_OfflineQueryPlanAdmin(db), log=lambda *_: None)
        assert control["expected"]["error_substring"] in str(exc_info.value), cid

    elif kind == "semantics_regression":
        db = _OfflineQueryPlanDb(drop_after_walk_index=(control["query_name"], control["drop_after_walk_index"]))
        with pytest.raises(AssertionError) as exc_info:
            v.run_live(_OfflineQueryPlanAdmin(db), log=lambda *_: None)
        assert control["expected"]["error_substring"] in str(exc_info.value), cid

    elif kind == "ddl_mutation":
        old_snippet = control["old_snippet"]
        new_snippet = control["new_snippet"]
        fwd, rb = FORWARD_SQL, ROLLBACK_SQL
        if control["target"] == "forward":
            assert fwd.count(old_snippet) == 1, cid
            fwd = fwd.replace(old_snippet, new_snippet)
        elif control["target"] == "rollback":
            assert rb.count(old_snippet) == 1, cid
            rb = rb.replace(old_snippet, new_snippet)
        else:
            pytest.fail(f"Unsupported target: {control['target']!r}")

        problems = v.check_static(fwd, rb, QUERIES_DATA)
        assert problems, cid
        assert any(control["expected_problem_substring"] in p for p in problems), (cid, problems)

    elif kind == "fixture_mutation":
        bad_fixture = copy.deepcopy(QUERIES_DATA)
        if control["query_name"] is None:
            bad_fixture[control["field"]] = control["value"]
        else:
            qdef = next(q for q in bad_fixture["queries"] if q["name"] == control["query_name"])
            qdef[control["field"]] = control["value"]
        problems = v.check_static(FORWARD_SQL, ROLLBACK_SQL, bad_fixture)
        assert problems, cid
        assert any(control["expected_problem_substring"] in p for p in problems), (cid, problems)

    elif kind == "module_mutation":
        source = VERIFIER_PATH.read_text(encoding="utf-8")
        old_snippet = control["old_snippet"]
        new_snippet = control["new_snippet"]
        assert source.count(old_snippet) == 1, cid
        mutant = _load_t01_verifier(
            source.replace(old_snippet, new_snippet),
            name=f"vqp_mutant_{cid.lower().replace('-', '_')}",
        )
        paired = CONTROLS_BY_ID[control["paired_ddl_control"]]
        broken_fwd = FORWARD_SQL.replace(paired["old_snippet"], paired["new_snippet"])

        baseline_problems = v.check_static(broken_fwd, ROLLBACK_SQL, QUERIES_DATA)
        mutant_problems = mutant.check_static(broken_fwd, ROLLBACK_SQL, QUERIES_DATA)
        assert any(paired["expected_problem_substring"] in p for p in baseline_problems), cid
        assert not any(paired["expected_problem_substring"] in p for p in mutant_problems), (
            cid,
            mutant_problems,
        )

    else:
        pytest.fail(f"Unsupported negative control kind: {kind!r}")
