"""Offline contract tests for UAD-E14-WP07-T01-ST01 (#1053).

Exercises every synthetic EXPLAIN evidence case, pinned-scale row expectation,
synthetic ingestion throughput/WAL measurement, lifecycle invariant, and
negative control under ``tests/fixtures/uad/e14/indexing/access/`` against the
parent T01 module (``database/indexing/access/verify_db_indexing.py``),
``indexes.sql``, ``indexes_rollback.sql``, and checked contract
(``docs/architecture/contracts/e14-07-indexing-access.md``).

Python 3.12+ stdlib + pytest only, 100% offline, synthetic data only.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any
from unittest import mock

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
T01_DIR = REPO_ROOT / "database" / "indexing" / "access"
VERIFY_PATH = T01_DIR / "verify_db_indexing.py"
FIXTURE_DIR = REPO_ROOT / "tests" / "fixtures" / "uad" / "e14" / "indexing" / "access"
SHAPES_PATH = FIXTURE_DIR / "shapes.json"
SEED_PATH = FIXTURE_DIR / "seed.sql"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
CONTRACT_DOC_PATH = REPO_ROOT / "docs" / "architecture" / "contracts" / "e14-07-indexing-access.md"
WORK_ITEM_PATH = REPO_ROOT / "prompts" / "work-items" / "UAD-E14-WP07-T01-ST01.md"


def _load_t01_verifier(name: str = "verify_db_indexing_st01_1053") -> Any:
    """Load parent T01 verify_db_indexing.py with sys.modules registered first."""
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, VERIFY_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


v = _load_t01_verifier()
FORWARD_SQL: str = v.FORWARD.read_text(encoding="utf-8")
ROLLBACK_SQL: str = v.ROLLBACK.read_text(encoding="utf-8")
SHAPES: dict[str, Any] = v.load(SHAPES_PATH)
SEED_SQL: str = SEED_PATH.read_text(encoding="utf-8")
CASES_DATA: dict[str, Any] = json.loads(CASES_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA: dict[str, Any] = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")

EXPLAIN_CASES: list[dict[str, Any]] = CASES_DATA["explain_evidence_cases"]
EXPLAIN_BY_SHAPE: dict[str, dict[str, Any]] = {c["shape"]: c for c in EXPLAIN_CASES}
INGEST_CASES: list[dict[str, Any]] = CASES_DATA["ingest_throughput_cases"]
BOUNDARY_CASES: list[dict[str, Any]] = CASES_DATA["lifecycle_and_boundary_cases"]
CONTROLS: list[dict[str, Any]] = CONTROLS_DATA["controls"]
CONTROLS_BY_ID: dict[str, dict[str, Any]] = {c["control_id"]: c for c in CONTROLS}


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


class FakePgDb:
    """Offline synthetic PostgreSQL 16 stub for exercising verify_db_indexing."""

    def __init__(
        self,
        admin: FakePgAdmin,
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
        self.ingest_before_idx = 0
        self.ingest_after_idx = 0
        self.ingest_ctrl_idx = 0
        self.commands: list[str] = []

        self.resolved_sql_to_shape: dict[str, str] = {}
        for shape in SHAPES["shapes"]:
            resolved = v.substitute(shape["sql"], SHAPES["params"])
            self.resolved_sql_to_shape[resolved] = shape["name"]

        self.new_index_names = {s["index"] for s in SHAPES["shapes"] if s["new"]}
        self.ctrl_live = next(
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

        if "SELECT indexname FROM pg_indexes" in stripped:
            return "\n".join(sorted(self.indexes))

        if stripped.startswith(v.SESSION) and "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)" in stripped:
            prefix = v.SESSION + "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "
            query = stripped[len(prefix) :].rstrip(";")
            shape_name = self.resolved_sql_to_shape[query]
            case = EXPLAIN_BY_SHAPE[shape_name]
            phase = "after" if self._has_new_indexes() else "before"
            payload = copy.deepcopy(case[phase]["explain_json"])

            if phase == "after":
                self._apply_explain_regression(shape_name, payload)
                for idx_name in self._indexes_in_payload(payload[0]["Plan"]):
                    self.scans[idx_name] = self.scans.get(idx_name, 0) + 1
            return json.dumps(payload)

        if "pg_wal_lsn_diff" in stripped:
            ingest_case = self.cases_data["ingest_throughput_cases"][0]
            if self._has_unjustified():
                outputs = self.ctrl_live["ingest_with_unjustified_index"]["psql_outputs"]
                out = outputs[self.ingest_ctrl_idx % len(outputs)]
                self.ingest_ctrl_idx += 1
                return out
            if self._has_new_indexes():
                if self.regression.get("type") == "ingest_after":
                    return f"{self.regression['wal_bytes']} {self.regression['ms']}"
                outputs = ingest_case["after"]["psql_outputs"]
                out = outputs[self.ingest_after_idx % len(outputs)]
                self.ingest_after_idx += 1
                return out
            outputs = ingest_case["before"]["psql_outputs"]
            out = outputs[self.ingest_before_idx % len(outputs)]
            self.ingest_before_idx += 1
            return out

        if "SELECT pg_stat_force_next_flush();" in stripped:
            return ""

        if "FROM pg_stat_user_indexes" in stripped:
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

        if "CREATE INDEX " in stripped:
            for name, _, _ in v.indexes_in(stripped):
                self.indexes.add(name)
            for name in re.findall(r"CREATE INDEX (\w+)\s+ON", stripped):
                self.indexes.add(name)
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

    def _indexes_in_payload(self, node: dict[str, Any]) -> list[str]:
        found = []
        if "Index Name" in node:
            found.append(node["Index Name"])
        for child in node.get("Plans", []):
            found.extend(self._indexes_in_payload(child))
        return found

    def _apply_explain_regression(self, shape_name: str, payload: list[dict[str, Any]]) -> None:
        reg = self.regression
        if reg.get("shape") != shape_name:
            return
        plan = payload[0]["Plan"]
        rtype = reg.get("type")
        if rtype == "explain_after":
            if "total_cost" in reg:
                plan["Total Cost"] = reg["total_cost"]
            if "shared_hit_blocks" in reg:
                plan["Shared Hit Blocks"] = reg["shared_hit_blocks"]
        elif rtype == "bypass_existing_index":
            plan["Node Type"] = "Seq Scan"
            plan.pop("Index Name", None)
            plan.pop("Plans", None)


class FakePgAdmin:
    """Offline admin stub implementing verify_storage.admin_from_env() interface."""

    def __init__(
        self,
        *,
        cases_data: dict[str, Any] = CASES_DATA,
        controls_data: dict[str, Any] = CONTROLS_DATA,
        regression: dict[str, Any] | None = None,
    ) -> None:
        self.cases_data = cases_data
        self.controls_data = controls_data
        self.regression = regression
        self.created_dbs: list[str] = []
        self.dropped_dbs: list[str] = []
        self.last_db: FakePgDb | None = None

    def run(self, sql: str, **kwargs: Any) -> str:
        stripped = sql.strip()
        if stripped == "SHOW server_version_num;":
            return "160016"
        if stripped == "SHOW server_version;":
            return "16.16"
        m_create = re.match(r'CREATE DATABASE "([^"]+)";', stripped)
        if m_create:
            self.created_dbs.append(m_create.group(1))
            return ""
        m_drop = re.match(r'DROP DATABASE IF EXISTS "([^"]+)";', stripped)
        if m_drop:
            self.dropped_dbs.append(m_drop.group(1))
            return ""
        return ""

    def on(self, dbname: str) -> FakePgDb:
        self.last_db = FakePgDb(
            self,
            dbname,
            cases_data=self.cases_data,
            controls_data=self.controls_data,
            regression=self.regression,
        )
        return self.last_db


# --- 1. Fixture layout, synthetic markers, and parent T01 baseline ----------


def test_fixture_layout_synthetic_markers_and_parent_baseline() -> None:
    assert FIXTURE_DIR.is_dir()
    for path in (SHAPES_PATH, SEED_PATH, CASES_PATH, CONTROLS_PATH, README_PATH):
        assert path.is_file(), path
    assert VERIFY_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert WORK_ITEM_PATH.is_file()

    assert not (REPO_ROOT / "db").exists()
    assert not (REPO_ROOT / "tests" / "contracts" / "__init__.py").exists()

    for doc in (SHAPES, CASES_DATA, CONTROLS_DATA):
        assert doc["contract"] == "uad.e14.indexing.access"
        assert doc["contract_version"] == "1.0.0"
        assert doc["synthetic"] is True

    for doc in (CASES_DATA, CONTROLS_DATA):
        assert doc["issue"] == 1053
        assert doc["work_item"] == "UAD-E14-WP07-T01-ST01"
        assert doc["parent_work_item"] == "UAD-E14-WP07-T01"
        assert doc["parent_issue"] == 1020
        assert doc["synthetic_only"] is True
        assert doc["contains_real_pii_or_serials"] is False

    # Parent T01 static checks and CLI --check-sql-only must pass cleanly.
    assert v.check_static(FORWARD_SQL, ROLLBACK_SQL, SHAPES) == []
    assert v.main(["--check-sql-only"]) == 0

    # Deterministic seed must contain no random() and only synthetic provenance.
    assert "random(" not in _strip_comments(SEED_SQL).lower()
    assert "md5(" in SEED_SQL
    assert '"rights": "synthetic"' in SEED_SQL
    assert "generate_series" in SEED_SQL


def test_shapes_and_contract_alignment() -> None:
    assert len(SHAPES["shapes"]) == 10
    assert len(EXPLAIN_CASES) == 10
    assert [s["name"] for s in SHAPES["shapes"]] == [c["shape"] for c in EXPLAIN_CASES]

    created = [name for name, _, _ in v.indexes_in(FORWARD_SQL)]
    justified = [s["index"] for s in SHAPES["shapes"] if s["new"]]
    assert sorted(created) == sorted(justified)
    assert len(created) == SHAPES["budgets"]["max_new_indexes"] == 6

    assert "`db/indexing/access/`" in CONTRACT_DOC
    assert "`database/indexing/access/`" in CONTRACT_DOC
    for shape in SHAPES["shapes"]:
        assert f"`{shape['name']}`" in CONTRACT_DOC
        assert f"`{shape['index']}`" in CONTRACT_DOC

    # Pinned session settings enforce deterministic non-parallel, non-JIT plans.
    assert "SET max_parallel_workers_per_gather = 0;" in v.SESSION
    assert "SET jit = off;" in v.SESSION


# --- 2. Pinned scale, seed arithmetic, and boundary invariants --------------


def test_pinned_scale_and_seed_row_counts() -> None:
    pinned = CASES_DATA["pinned_scale"]
    assert pinned["scale"] == SHAPES["scale"]
    scale = pinned["scale"]
    tenants = scale["tenants"]
    devices = scale["devices_per_tenant"]
    per_device = scale["observations_per_device"]
    catalog = scale["catalog_items"]

    # Every table stays strictly below PostgreSQL's 30,000-row ANALYZE sample.
    expected = pinned["expected_rows"]
    assert expected["observations"] == tenants * devices * per_device == 24000
    assert expected["raw_envelopes"] == tenants * devices * per_device == 24000
    assert expected["software_installations"] == tenants * devices * (per_device // 2) == 12000
    assert expected["device_variables"] == tenants * devices * (per_device // 2) == 12000
    assert expected["identifiers"] == catalog == 2000
    assert expected["specifications"] == catalog * 2 == 4000
    assert expected["software_packages"] == catalog * 3 == 6000

    for table, count in expected.items():
        assert count < pinned["analyze_sample_limit"] == 30000, table

    aux = pinned["auxiliary_expected_rows"]
    assert aux["tenants"] == tenants == 10
    assert aux["devices"] == tenants * devices == 400
    assert aux["vendors"] == 1
    assert aux["products"] == catalog == 2000
    assert aux["software_products"] == catalog == 2000
    assert aux["software_editions"] == catalog == 2000
    assert aux["software_release_versions"] == catalog == 2000


@pytest.mark.parametrize("case", BOUNDARY_CASES, ids=[c["case_id"] for c in BOUNDARY_CASES])
def test_collection_boundary_and_tenant_leading_indexes(case: dict[str, Any]) -> None:
    clean_sql = _strip_comments(FORWARD_SQL)
    created = {name: (schema, table) for name, schema, table in v.indexes_in(FORWARD_SQL)}
    assert set(created) == set(case["user_data_new_indexes"]) | set(case["catalog_new_indexes"])

    # Every user_data index must lead with tenant_id.
    for idx_name in case["user_data_new_indexes"]:
        schema, _ = created[idx_name]
        assert schema == "user_data"
        m = re.search(rf"CREATE INDEX {idx_name}\s+ON user_data\.\w+\s*\(([^)]+)\)", clean_sql)
        assert m is not None, idx_name
        leading_col = m.group(1).split(",")[0].strip()
        assert leading_col == "tenant_id", (idx_name, leading_col)

    # Catalog indexes stay in catalog schemas with zero user_data references.
    for idx_name in case["catalog_new_indexes"]:
        schema, _ = created[idx_name]
        assert schema in ("hardware_catalog", "software_catalog")

    # Partial index on observations.catalog_id excludes NULL rows.
    assert "WHERE catalog_id IS NOT NULL" in clean_sql

    # hardware_subject_specs uses coalesce(product_id, revision_id) to reuse #1016 index.
    specs_shape = next(s for s in SHAPES["shapes"] if s["name"] == "hardware_subject_specs")
    assert "coalesce(product_id, revision_id)" in specs_shape["sql"]
    assert specs_shape["new"] is False


# --- 3. Parametrized EXPLAIN evidence cases (all 10 query shapes) -----------


@pytest.mark.parametrize("case", EXPLAIN_CASES, ids=[c["case_id"] for c in EXPLAIN_CASES])
def test_explain_evidence_cases(case: dict[str, Any]) -> None:
    shape_def = next(s for s in SHAPES["shapes"] if s["name"] == case["shape"])
    assert shape_def["index"] == case["index"]
    assert shape_def["new"] is case["new"]
    assert shape_def["purpose"] == case["purpose"]

    resolved_sql = v.substitute(shape_def["sql"], SHAPES["params"])
    assert "{" not in resolved_sql and "}" not in resolved_sql
    assert case["table"] in resolved_sql

    admin = FakePgAdmin()
    db = admin.on("scratch_explain")

    # Exercise verify_db_indexing.explain() on BEFORE payload.
    before_result = v.explain(db, resolved_sql)
    for field in ("node", "indexes", "scans", "total_cost", "shared_blocks", "rows", "execution_ms"):
        assert before_result[field] == case["before"][field], (case["case_id"], "before", field)

    # Apply forward indexes and exercise verify_db_indexing.explain() on AFTER payload.
    db.run(FORWARD_SQL, single_transaction=True)
    after_result = v.explain(db, resolved_sql)
    for field in ("node", "indexes", "scans", "total_cost", "shared_blocks", "rows", "execution_ms"):
        assert after_result[field] == case["after"][field], (case["case_id"], "after", field)

    # Verify cost ratio, buffer non-growth, index usage, and contract doc alignment.
    expected = case["expected"]
    assert (case["index"] in after_result["indexes"]) is expected["uses_expected_index"]
    if case["new"]:
        assert case["index"] not in before_result["indexes"]
    else:
        assert case["index"] in before_result["indexes"]
    ratio = round(after_result["total_cost"] / before_result["total_cost"], 4)
    assert ratio == expected["expected_cost_ratio"]
    assert after_result["total_cost"] <= expected["cost_ratio_max"] * before_result["total_cost"]
    assert after_result["shared_blocks"] <= before_result["shared_blocks"]
    assert after_result["rows"] == before_result["rows"]
    assert f"`{case['shape']}`" in CONTRACT_DOC
    assert f"`{case['index']}`" in CONTRACT_DOC


# --- 4. Synthetic ingestion throughput & WAL write-cost cases ---------------


@pytest.mark.parametrize("case", INGEST_CASES, ids=[c["case_id"] for c in INGEST_CASES])
def test_ingest_throughput_and_wal_cases(case: dict[str, Any]) -> None:
    batch = case["batch"]
    for key, val in SHAPES["ingest_batch"].items():
        assert batch[key] == val

    # INGEST template formats cleanly and preserves rolled-back transaction semantics.
    formatted = v.INGEST.format(
        devices=batch["devices"],
        per_device=batch["observations_per_device"],
    )
    assert formatted.startswith("BEGIN;")
    assert formatted.rstrip().endswith("ROLLBACK;")
    assert "pg_current_wal_insert_lsn()" in formatted
    assert "pg_wal_lsn_diff" in formatted

    ins = batch["expected_inserted_per_repetition"]
    assert ins["devices"] == batch["devices"] == 40
    assert ins["raw_envelopes"] == batch["devices"] * batch["observations_per_device"] == 2400
    assert ins["observations"] == batch["devices"] * batch["observations_per_device"] == 2400
    assert ins["software_installations"] == batch["devices"] * (batch["observations_per_device"] // 2) == 1200
    assert ins["device_variables"] == batch["devices"] * (batch["observations_per_device"] // 2) == 1200

    admin = FakePgAdmin()
    db = admin.on("scratch_ingest")

    before = v.ingest(db, batch)
    assert before["wal_bytes"] == case["before"]["wal_bytes"]
    assert before["ms"] == case["before"]["ms"]
    assert before["wal_runs"] == case["before"]["wal_runs"]

    db.run(FORWARD_SQL, single_transaction=True)
    after = v.ingest(db, batch)
    assert after["wal_bytes"] == case["after"]["wal_bytes"]
    assert after["ms"] == case["after"]["ms"]
    assert after["wal_runs"] == case["after"]["wal_runs"]

    ratio = round(after["wal_bytes"] / before["wal_bytes"], 3)
    assert ratio == case["expected"]["wal_ratio"]
    assert ratio <= case["expected"]["ingest_wal_ratio_max"] == SHAPES["budgets"]["ingest_wal_ratio_max"]


# --- 5. Full offline run_live() and CLI --report verification ---------------


def test_run_live_full_lifecycle_and_cli_report(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    admin = FakePgAdmin()
    logs: list[str] = []

    report = v.run_live(admin, log=logs.append)
    assert len(admin.created_dbs) == 1
    assert admin.dropped_dbs == admin.created_dbs
    assert admin.last_db is not None
    assert admin.last_db.indexes == set(CASES_DATA["baseline_indexes"])

    assert report["scale"] == SHAPES["scale"]
    assert report["budgets"] == SHAPES["budgets"]
    assert report["server_version"] == "16.16"
    assert sorted(report["new_indexes"]) == sorted(s["index"] for s in SHAPES["shapes"] if s["new"])
    assert report["ingest_wal_ratio"] == INGEST_CASES[0]["expected"]["wal_ratio"]
    assert all(count > 0 for count in report["new_index_scans"].values())
    assert report["negative_control"]["flagged"] == ["observations_collector_version_idx"]
    assert report["negative_control"]["scans"] == {"observations_collector_version_idx": 0}
    assert report["negative_control"]["ingest_wal_bytes"] == 3915448

    assert any("PASS 10 shapes use their indexes" in line for line in logs)
    assert any("PASS negative control" in line for line in logs)
    assert any("PASS rollback restores the baseline index set" in line for line in logs)

    # Verify print_report() and main(["--report", ...]) end-to-end offline.
    v.print_report(report)
    out = capsys.readouterr().out
    assert "ingest batch WAL bytes 2960464 -> 3747352 (ratio 1.266)" in out

    report_path = tmp_path / "indexing_report.json"
    with mock.patch.object(v.base, "admin_from_env", return_value=FakePgAdmin()):
        rc = v.main(["--report", str(report_path)])
    assert rc == 0
    written = json.loads(report_path.read_text(encoding="utf-8"))
    assert written["ingest_wal_ratio"] == 1.266
    assert written["new_indexes"] == report["new_indexes"]


# --- 6. Parametrized negative controls --------------------------------------


@pytest.mark.parametrize("control", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_indexing_negative_controls(control: dict[str, Any]) -> None:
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
        expected_sub = control["expected"]["problem_substring"]
        assert any(expected_sub in p for p in problems), (control["control_id"], problems)

    elif kind == "static_fixture_mutation":
        mutated_fixture = _apply_fixture_patch(SHAPES, control["patch"])
        problems = v.check_static(FORWARD_SQL, ROLLBACK_SQL, mutated_fixture)
        assert problems, control["control_id"]
        expected_sub = control["expected"]["problem_substring"]
        assert any(expected_sub in p for p in problems), (control["control_id"], problems)

    elif kind == "live_negative_control":
        assert SHAPES["negative_control"]["index"] == control["index"]
        assert SHAPES["negative_control"]["sql"] == control["sql"]
        admin = FakePgAdmin()
        report = v.run_live(admin, log=lambda *_: None)
        nc = report["negative_control"]
        assert nc["flagged"] == control["expected"]["flagged_indexes"]
        assert nc["scans"][control["index"]] == control["expected"]["scans"]
        assert nc["ingest_wal_bytes"] > control["expected"]["wal_bytes_increases_above"]
        assert admin.last_db is not None
        assert control["index"] not in admin.last_db.indexes

    elif kind == "live_regression":
        admin = FakePgAdmin(regression=control["mutation"])
        with pytest.raises(AssertionError) as exc_info:
            v.run_live(admin, log=lambda *_: None)
        assert control["expected"]["error_substring"] in str(exc_info.value), (
            control["control_id"],
            str(exc_info.value),
        )
        # Scratch database must still be cleaned up in finally block.
        assert admin.dropped_dbs == admin.created_dbs

    else:
        pytest.fail(f"Unsupported negative control kind: {kind!r}")
