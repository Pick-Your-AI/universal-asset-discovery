"""Offline contract tests for UAD-E14-WP05-T01-ST01 (#1049).

Exercises every synthetic fixture case and negative control at
``tests/fixtures/uad/e14/migrate/releases/`` against the parent T01 module
(``database/migrate/releases/migrate.py``), ``bootstrap.sql``, the synthetic
release set (``database/migrate/releases/synthetic/``), and the checked
contract (``docs/architecture/contracts/e14-05-migrate-releases.md``).

Python 3.12+ stdlib + pytest only, 100% offline, synthetic data only.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
T01_DIR = ROOT / "database" / "migrate" / "releases"
MIGRATE_PATH = T01_DIR / "migrate.py"
BOOTSTRAP_PATH = T01_DIR / "bootstrap.sql"
SYNTHETIC_DIR = T01_DIR / "synthetic"
SEED_SQL_PATH = SYNTHETIC_DIR / "seed.sql"
READERS_JSON_PATH = SYNTHETIC_DIR / "readers.json"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e14-05-migrate-releases.md"
WORK_ITEM_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP05-T01-ST01.md"

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e14" / "migrate" / "releases"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"


def _load_migrate_module(name: str = "migrate_st01_1049") -> Any:
    """Load parent T01 migrate.py with sys.modules registered before exec_module."""
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, MIGRATE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


m = _load_migrate_module()
BOOTSTRAP_SQL = BOOTSTRAP_PATH.read_text(encoding="utf-8")
SEED_SQL = SEED_SQL_PATH.read_text(encoding="utf-8")
CONTRACT_DOC = CONTRACT_DOC_PATH.read_text(encoding="utf-8")

CASES_DATA: dict[str, Any] = json.loads(CASES_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA: dict[str, Any] = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = CASES_DATA["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {c["id"]: c for c in CASES}
CONTROLS: list[dict[str, Any]] = CONTROLS_DATA["controls"]
CONTROLS_BY_ID: dict[str, dict[str, Any]] = {c["control_id"]: c for c in CONTROLS}

RELEASES, READERS = m.load(SYNTHETIC_DIR)
RELEASES_BY_ID = {r.id: r for r in RELEASES}


def _applied_for(release_ids: list[str], releases: list[Any] | None = None) -> list[tuple[str, str]]:
    pool = {r.id: r for r in (releases if releases is not None else RELEASES)}
    return [(rid, pool[rid].checksum) for rid in release_ids]


def _copy_synthetic(tmp_path: Path, subdir: str = "releases") -> Path:
    dest = tmp_path / subdir
    shutil.copytree(SYNTHETIC_DIR, dest)
    return dest


def _write_release(root: Path, dir_name: str, manifest: dict[str, Any] | None, files: dict[str, str]) -> Path:
    rdir = root / dir_name
    rdir.mkdir(parents=True, exist_ok=True)
    if manifest is not None:
        (rdir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    for fname, content in files.items():
        (rdir / fname).write_text(content, encoding="utf-8")
    return rdir


def _assert_markers_in_order(sql: str, markers: list[str]) -> None:
    cursor = 0
    for marker in markers:
        pos = sql.index(marker, cursor)
        cursor = pos + len(marker)


def _approvals_from_spec(spec: dict[str, Any], releases_by_id: dict[str, Any]) -> list[str]:
    approvals = list(spec.get("approvals", []))
    for token_ref in spec.get("use_valid_approvals", []):
        action, rid = token_ref.split(":", 1)
        approvals.append(m.Step(releases_by_id[rid], action).token)
    return approvals


class SimulatedSqlError(RuntimeError):
    """Raised by the offline PostgreSQL migration simulator for SQL/role errors."""


class OfflineMigrationDb:
    """Offline transactional simulator for bootstrap.sql, migrate.py rendered SQL, and seed.sql.

    Models schemas, role privileges, relation ownership, forced RLS on
    user_data.device_labels, archive tables, reader probe queries, and
    public.uad_migration_ledger with full transaction rollback semantics.
    """

    def __init__(self) -> None:
        self.roles: dict[str, dict[str, Any]] = {}
        self.schemas: dict[str, dict[str, Any]] = {}
        self.relations: dict[str, dict[str, Any]] = {}
        self.ledger: list[dict[str, Any]] = []
        self._event_seq = 0
        self._tx_snapshot: dict[str, Any] | None = None

    def _begin(self) -> None:
        self._tx_snapshot = copy.deepcopy(
            {
                "roles": self.roles,
                "schemas": self.schemas,
                "relations": self.relations,
                "ledger": self.ledger,
                "event_seq": self._event_seq,
            }
        )

    def _rollback(self) -> None:
        if self._tx_snapshot is not None:
            self.roles = self._tx_snapshot["roles"]
            self.schemas = self._tx_snapshot["schemas"]
            self.relations = self._tx_snapshot["relations"]
            self.ledger = self._tx_snapshot["ledger"]
            self._event_seq = self._tx_snapshot["event_seq"]
            self._tx_snapshot = None

    def _commit(self) -> None:
        self._tx_snapshot = None

    def bootstrap(self, sql: str) -> None:
        assert "CREATE ROLE uad_migrator NOLOGIN BYPASSRLS;" in sql
        assert "CREATE ROLE uad_app_reader NOLOGIN;" in sql
        self.roles.setdefault("uad_migrator", {"nologin": True, "bypassrls": True})
        self.roles.setdefault("uad_app_reader", {"nologin": True, "bypassrls": False})
        for schema in m.SCHEMAS:
            assert f"CREATE SCHEMA IF NOT EXISTS {schema} AUTHORIZATION uad_migrator;" in sql
            self.schemas.setdefault(
                schema,
                {
                    "owner": "uad_migrator",
                    "usage_roles": set(),
                    "create_roles": {"uad_migrator"},
                },
            )
            self.schemas[schema]["usage_roles"].add("uad_app_reader")
        assert "CREATE TABLE IF NOT EXISTS public.uad_migration_ledger" in sql
        self.relations.setdefault(
            "public.uad_migration_ledger",
            {"schema": "public", "owner": "uad_migrator", "columns": [], "rows": []},
        )

    def load_seed(self, seed_sql: str) -> None:
        tbl = self.relations.get("user_data.device_labels")
        if tbl is None:
            raise SimulatedSqlError("relation user_data.device_labels does not exist")
        matches = re.findall(r"\('([^']+)',\s*'([^']+)',\s*'([^']+)'\)", seed_sql)
        assert len(matches) == 3
        for device_id, tenant_id, label in matches:
            tbl["rows"].append({"device_id": device_id, "tenant_id": tenant_id, "label": label})

    def query_reader(self, query_sql: str, role: str = "uad_app_reader") -> list[dict[str, Any]]:
        match = re.fullmatch(r"SELECT\s+(.+?)\s+FROM\s+(user_data\.[a-z0-9_]+)", query_sql.strip())
        if match is None:
            raise SimulatedSqlError(f"unsupported reader query: {query_sql}")
        cols = [c.strip() for c in match.group(1).split(",")]
        tbl_name = match.group(2)
        tbl = self.relations.get(tbl_name)
        if tbl is None:
            raise SimulatedSqlError(f"relation {tbl_name} does not exist")
        if role not in tbl.get("select_roles", set()):
            raise SimulatedSqlError(f"permission denied for table {tbl_name}")
        for col in cols:
            if col not in tbl["columns"]:
                raise SimulatedSqlError(f'column "{col}" does not exist')
        if tbl.get("force_rls") and role == "uad_app_reader":
            # Without uad.tenant_id set, forced RLS filters out tenant rows while still validating columns.
            return []
        return [{c: row.get(c) for c in cols} for row in tbl["rows"]]

    def _run_role_separation_check(self) -> None:
        for schema in m.SCHEMAS:
            if "uad_app_reader" in self.schemas[schema]["create_roles"]:
                raise SimulatedSqlError("role separation: uad_app_reader may create objects")
        for rel_name, rel in self.relations.items():
            if rel["schema"] in m.SCHEMAS and rel["owner"] != "uad_migrator":
                raise SimulatedSqlError("role separation: an object is not owned by uad_migrator")

    def execute_rendered_sql(self, sql: str, is_dry_run: bool = False) -> None:
        """Execute a single-step or dry-run SQL script with atomic rollback on error or ROLLBACK."""
        self._begin()
        current_role = "postgres"
        try:
            if is_dry_run:
                if not (sql.startswith("BEGIN;\n") and sql.endswith("ROLLBACK;\n")):
                    raise SimulatedSqlError("dry-run script must begin with BEGIN and end with ROLLBACK")
                if "COMMIT" in sql:
                    raise SimulatedSqlError("dry-run script must never COMMIT")

            lines = [line for line in sql.splitlines() if line.strip() and not line.strip().startswith("--")]
            joined = "\n".join(lines)

            if "SELECT 1/0" in joined:
                # Simulate DDL side effect before error to confirm rollback restores original columns.
                if "ADD COLUMN repair_note text" in joined and "user_data.device_labels" in self.relations:
                    self.relations["user_data.device_labels"]["columns"].append("repair_note")
                raise SimulatedSqlError("22012: division_by_zero")

            # Process segments split by SET LOCAL ROLE or role separation DO $$ blocks.
            # Handle step blocks sequentially using statement scanning.
            idx = 0
            while idx < len(lines):
                line = lines[idx].strip()

                if line in ("BEGIN;", "ROLLBACK;", "SET LOCAL lock_timeout = '5s';"):
                    idx += 1
                    continue

                if line == "SET LOCAL ROLE uad_migrator;":
                    current_role = "uad_migrator"
                    idx += 1
                    continue

                if line == "SET LOCAL ROLE uad_app_reader;":
                    current_role = "uad_app_reader"
                    idx += 1
                    continue

                if line.startswith("DO $$"):
                    block_lines = [line]
                    while not line.endswith("END $$;"):
                        idx += 1
                        line = lines[idx].strip()
                        block_lines.append(line)
                    block_text = "\n".join(block_lines)
                    if "role separation:" in block_text:
                        self._run_role_separation_check()
                    idx += 1
                    continue

                if line.startswith("SELECT count(*) AS reader_"):
                    inner = re.search(r"FROM \((.+)\) AS reader_\d+;$", line)
                    assert inner is not None, line
                    self.query_reader(inner.group(1), role=current_role)
                    idx += 1
                    continue

                if line.startswith("INSERT INTO public.uad_migration_ledger"):
                    stmt = line
                    while not stmt.endswith(";"):
                        idx += 1
                        stmt += " " + lines[idx].strip()
                    vals = re.search(
                        r"VALUES\s*\('(\d{4})',\s*'(up|down)',\s*'([0-9a-f]{64})',\s*(NULL|'[^']+')\);",
                        stmt,
                    )
                    assert vals is not None, stmt
                    self._event_seq += 1
                    approval_raw = vals.group(4)
                    self.ledger.append(
                        {
                            "event_id": self._event_seq,
                            "release_id": vals.group(1),
                            "action": vals.group(2),
                            "checksum": vals.group(3),
                            "approval": None if approval_raw == "NULL" else approval_raw.strip("'"),
                        }
                    )
                    idx += 1
                    continue

                # Accumulate multi-line SQL statement ending in ';'
                stmt_lines = [line]
                while not stmt_lines[-1].endswith(";"):
                    idx += 1
                    stmt_lines.append(lines[idx].strip())
                stmt = " ".join(stmt_lines)
                self._apply_ddl_or_dml(stmt, current_role)
                idx += 1

            if is_dry_run:
                self._rollback()
            else:
                self._commit()
        except Exception:
            self._rollback()
            raise

    def _apply_ddl_or_dml(self, stmt: str, current_role: str) -> None:
        if stmt.startswith("GRANT CREATE ON SCHEMA user_data TO uad_app_reader"):
            self.schemas["user_data"]["create_roles"].add("uad_app_reader")
            return

        if stmt.startswith("CREATE TABLE IF NOT EXISTS user_data.archive_0003_device_labels_label"):
            self.relations.setdefault(
                "user_data.archive_0003_device_labels_label",
                {
                    "schema": "user_data",
                    "owner": current_role,
                    "columns": ["device_id", "tenant_id", "label", "archived_at"],
                    "rows": [],
                },
            )
            return

        if stmt.startswith("INSERT INTO user_data.archive_0003_device_labels_label"):
            arch = self.relations["user_data.archive_0003_device_labels_label"]
            seq = len(arch["rows"])
            for row in self.relations["user_data.device_labels"]["rows"]:
                seq += 1
                arch["rows"].append(
                    {
                        "device_id": row["device_id"],
                        "tenant_id": row["tenant_id"],
                        "label": row["label"],
                        "archived_at": seq,
                    }
                )
            return

        if stmt.startswith("CREATE TABLE IF NOT EXISTS user_data.archive_0001_device_labels"):
            self.relations.setdefault(
                "user_data.archive_0001_device_labels",
                {
                    "schema": "user_data",
                    "owner": current_role,
                    "columns": ["device_id", "tenant_id", "label", "archived_at"],
                    "rows": [],
                },
            )
            return

        if stmt.startswith("INSERT INTO user_data.archive_0001_device_labels"):
            arch = self.relations["user_data.archive_0001_device_labels"]
            for row in self.relations["user_data.device_labels"]["rows"]:
                arch["rows"].append({**row, "archived_at": len(arch["rows"]) + 1})
            return

        if stmt.startswith("CREATE TABLE user_data.device_labels"):
            self.relations["user_data.device_labels"] = {
                "schema": "user_data",
                "owner": current_role,
                "columns": ["device_id", "tenant_id", "label"],
                "rows": [],
                "rls": False,
                "force_rls": False,
                "select_roles": {current_role},
            }
            return

        if stmt.startswith("CREATE TABLE user_data.synthetic_rogue"):
            self.relations["user_data.synthetic_rogue"] = {
                "schema": "user_data",
                "owner": current_role,
                "columns": ["id"],
                "rows": [],
            }
            return

        if stmt.startswith("ALTER TABLE user_data.synthetic_rogue OWNER TO "):
            new_owner = stmt.split("OWNER TO ", 1)[1].rstrip(";").strip()
            self.relations["user_data.synthetic_rogue"]["owner"] = new_owner
            return

        if stmt == "ALTER TABLE user_data.device_labels ENABLE ROW LEVEL SECURITY;":
            self.relations["user_data.device_labels"]["rls"] = True
            return

        if stmt == "ALTER TABLE user_data.device_labels FORCE ROW LEVEL SECURITY;":
            self.relations["user_data.device_labels"]["force_rls"] = True
            return

        if stmt.startswith("CREATE POLICY tenant_isolation ON user_data.device_labels"):
            self.relations["user_data.device_labels"]["policy"] = "tenant_isolation"
            return

        if stmt == "GRANT SELECT ON user_data.device_labels TO uad_app_reader;":
            self.relations["user_data.device_labels"]["select_roles"].add("uad_app_reader")
            return

        if stmt == "ALTER TABLE user_data.device_labels ADD COLUMN display_name text;":
            self.relations["user_data.device_labels"]["columns"].append("display_name")
            for row in self.relations["user_data.device_labels"]["rows"]:
                row["display_name"] = None
            return

        if stmt == "UPDATE user_data.device_labels SET display_name = label WHERE display_name IS NULL;":
            for row in self.relations["user_data.device_labels"]["rows"]:
                if row.get("display_name") is None:
                    row["display_name"] = row["label"]
            return

        if stmt == "ALTER TABLE user_data.device_labels ALTER COLUMN display_name SET NOT NULL;":
            for row in self.relations["user_data.device_labels"]["rows"]:
                if row.get("display_name") is None:
                    raise SimulatedSqlError("null value in column display_name")
            return

        if stmt == "ALTER TABLE user_data.device_labels DROP COLUMN label;":
            tbl = self.relations["user_data.device_labels"]
            tbl["columns"] = [c for c in tbl["columns"] if c != "label"]
            for row in tbl["rows"]:
                row.pop("label", None)
            return

        if stmt == "ALTER TABLE user_data.device_labels ADD COLUMN label text;":
            tbl = self.relations["user_data.device_labels"]
            tbl["columns"].append("label")
            for row in tbl["rows"]:
                row["label"] = None
            return

        if stmt.startswith("UPDATE user_data.device_labels AS d SET label = a.label"):
            arch = self.relations["user_data.archive_0003_device_labels_label"]["rows"]
            newest: dict[str, str] = {}
            for arow in sorted(arch, key=lambda r: r["archived_at"], reverse=True):
                newest.setdefault(arow["device_id"], arow["label"])
            for row in self.relations["user_data.device_labels"]["rows"]:
                if row["device_id"] in newest:
                    row["label"] = newest[row["device_id"]]
            return

        if stmt == "UPDATE user_data.device_labels SET label = display_name WHERE label IS NULL;":
            for row in self.relations["user_data.device_labels"]["rows"]:
                if row.get("label") is None:
                    row["label"] = row["display_name"]
            return

        if stmt == "ALTER TABLE user_data.device_labels ALTER COLUMN label SET NOT NULL;":
            for row in self.relations["user_data.device_labels"]["rows"]:
                if row.get("label") is None:
                    raise SimulatedSqlError("null value in column label")
            return

        if stmt == "DROP TABLE user_data.device_labels;":
            self.relations.pop("user_data.device_labels", None)
            return

        if stmt == "ALTER TABLE user_data.device_labels ADD COLUMN repair_note text;":
            tbl = self.relations["user_data.device_labels"]
            tbl["columns"].append("repair_note")
            for row in tbl["rows"]:
                row["repair_note"] = None
            return

        if stmt.startswith("UPDATE user_data.device_labels SET repair_note = '"):
            val = stmt.split("'", 2)[1]
            for row in self.relations["user_data.device_labels"]["rows"]:
                if "WHERE repair_note IS NULL" in stmt and row.get("repair_note") is None:
                    row["repair_note"] = val
                elif "WHERE repair_note IS NOT NULL" in stmt and row.get("repair_note") is not None:
                    row["repair_note"] = val
            return

        raise SimulatedSqlError(f"unexpected SQL statement in offline simulator: {stmt}")

    def ledger_events(self) -> list[tuple[str, str, str]]:
        return [(e["release_id"], e["action"], e["checksum"]) for e in self.ledger]

    def applied(self) -> list[tuple[str, str]]:
        return m.applied_from_ledger(self.ledger_events())


# --- 1. Fixture integrity, synthetic markers, and parent contract alignment ---


def test_fixture_layout_synthetic_markers_and_parent_alignment() -> None:
    assert FIXTURE_DIR.is_dir()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert README_PATH.is_file()
    assert MIGRATE_PATH.is_file()
    assert BOOTSTRAP_PATH.is_file()
    assert SYNTHETIC_DIR.is_dir()
    assert SEED_SQL_PATH.is_file()
    assert READERS_JSON_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert WORK_ITEM_PATH.is_file()

    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    for payload in (CASES_DATA, CONTROLS_DATA):
        assert payload["issue"] == 1049
        assert payload["work_item"] == "UAD-E14-WP05-T01-ST01"
        assert payload["parent_work_item"] == "UAD-E14-WP05-T01"
        assert payload["parent_issue"] == 1018
        assert payload["contract"] == "uad.e14.migrate.releases"
        assert payload["synthetic"] is True
        assert payload["synthetic_only"] is True
        assert payload["contains_real_pii_or_serials"] is False
        assert "synthetic" in payload["description"].lower()

    assert len(CASES) == len(CASES_BY_ID)
    assert len(CONTROLS) == len(CONTROLS_BY_ID)
    assert all(c.get("synthetic") is True for c in CASES)
    assert all(c.get("synthetic") is True for c in CONTROLS)

    baseline = CASES_DATA["baseline_synthetic"]
    assert tuple(baseline["schemas"]) == m.SCHEMAS
    assert baseline["roles"]["migrator"] == m.MIGRATOR
    assert baseline["roles"]["app_reader"] == m.APP_READER
    assert {int(k): v for k, v in baseline["readers"].items()} == READERS
    assert len(baseline["releases"]) == len(RELEASES) == 3

    for expected_rel, actual_rel in zip(baseline["releases"], RELEASES):
        assert expected_rel["id"] == actual_rel.id
        assert expected_rel["name"] == actual_rel.name
        assert expected_rel["phase"] == actual_rel.phase
        assert expected_rel["readers"] == sorted(actual_rel.readers)
        assert expected_rel["up_destructive"] == actual_rel.destructive("up")
        assert expected_rel["down_destructive"] == actual_rel.destructive("down")
        assert set(expected_rel["files"]) == set(actual_rel.files)
        assert expected_rel["checksum"] == actual_rel.checksum
        assert expected_rel["up_token"] == m.Step(actual_rel, "up").token
        assert expected_rel["down_token"] == m.Step(actual_rel, "down").token
        assert actual_rel.name in CONTRACT_DOC


def test_seed_snapshot_matches_fixture_rows() -> None:
    db = OfflineMigrationDb()
    db.bootstrap(BOOTSTRAP_SQL)
    steps = m.plan_upgrade(RELEASES, [], {1}, target="0001")
    for step in steps:
        db.execute_rendered_sql(m.render_step(step, READERS, RELEASES, approved=False))
    db.load_seed(SEED_SQL)
    actual_rows = db.relations["user_data.device_labels"]["rows"]
    expected_rows = [
        {k: v for k, v in row.items() if k != "synthetic"}
        for row in CASES_DATA["baseline_synthetic"]["seed_snapshot"]["rows"]
    ]
    assert actual_rows == expected_rows


# --- 2. Positive fixture cases (cases.json) -----------------------------------


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_fixture_positive_case(case: dict[str, Any], tmp_path: Path, monkeypatch, capsys) -> None:
    with unittest.mock.patch.object(
        socket, "create_connection", side_effect=AssertionError("offline tests must not touch network")
    ):
        _run_positive_case(case, tmp_path, monkeypatch, capsys)


def _run_positive_case(case: dict[str, Any], tmp_path: Path, monkeypatch, capsys) -> None:
    action = case["action"]
    expect = case["expect"]

    if action == "load":
        loaded_1, readers_1 = m.load(SYNTHETIC_DIR)
        loaded_2, readers_2 = m.load(SYNTHETIC_DIR)
        assert [r.name for r in loaded_1] == expect["release_names"]
        assert sorted(readers_1) == expect["reader_versions"]
        if expect["deterministic"]:
            assert loaded_1 == loaded_2
            assert readers_1 == readers_2
        return

    if action == "plan_upgrade":
        applied = _applied_for(case["applied_ids"])
        approvals = _approvals_from_spec(case, RELEASES_BY_ID)
        steps = m.plan_upgrade(
            RELEASES, applied, set(case["active_readers"]), target=case.get("target"), approvals=approvals
        )
        assert [{"action": s.action, "release_id": s.release.id} for s in steps] == expect["planned_steps"]
        if "readers_after_final_step" in expect:
            assert sorted(steps[-1].release.readers) == expect["readers_after_final_step"]
        if "rendered_markers_in_order" in expect:
            sql = m.render_step(steps[-1], READERS, RELEASES, approved=bool(approvals))
            _assert_markers_in_order(sql, expect["rendered_markers_in_order"])
            for forbidden in expect.get("forbidden_markers", []):
                assert forbidden not in sql
            if expect.get("records_approval_token"):
                assert f"'{steps[-1].token}'" in sql
        return

    if action == "render_dry_run":
        applied = _applied_for(case["applied_ids"])
        approvals = _approvals_from_spec(case, RELEASES_BY_ID)
        steps = m.plan_upgrade(
            RELEASES, applied, set(case["active_readers"]), target=case.get("target"), approvals=approvals
        )
        assert [{"action": s.action, "release_id": s.release.id} for s in steps] == expect["planned_steps"]
        dry_sql = m.render_dry_run(steps, READERS, RELEASES)
        assert dry_sql.startswith(expect["starts_with"])
        assert dry_sql.endswith(expect["ends_with"])
        for forbidden in expect["forbid_tokens"]:
            assert forbidden not in dry_sql
        _assert_markers_in_order(dry_sql, expect["required_markers_in_order"])
        return

    if action == "repeated_invocation":
        for sub in case["subcases"]:
            applied = _applied_for(sub["applied_ids"])
            steps = m.plan_upgrade(RELEASES, applied, set(sub["active_readers"]), target=sub.get("target"))
            assert steps == sub["expect_steps"]
        return

    if action == "plan_rollback":
        applied = _applied_for(case["applied_ids"])
        approvals = _approvals_from_spec(case, RELEASES_BY_ID)
        steps = m.plan_rollback(
            RELEASES, applied, set(case["active_readers"]), target=case["target"], approvals=approvals
        )
        assert [{"action": s.action, "release_id": s.release.id} for s in steps] == expect["planned_steps"]
        sql = m.render_step(steps[-1], READERS, RELEASES, approved=bool(approvals))
        _assert_markers_in_order(sql, expect["rendered_markers_in_order"])
        if expect.get("records_approval_token"):
            assert f"'{steps[-1].token}'" in sql
        if expect.get("approval_recorded") is None and "approval_recorded" in expect:
            assert sql.rstrip().endswith("NULL);")
        return

    if action == "forward_repair":
        repair_defs = CASES_DATA["synthetic_repair_releases"]
        # (a) Pre-apply failure leaves ledger untouched and can be fixed in place.
        root_a = _copy_synthetic(tmp_path, "repair_pre")
        pre_def = repair_defs[case["pre_apply_fixture"]]
        r4_dir = _write_release(root_a, "0004_repair_note", pre_def["manifest"], pre_def["files"])
        rels_a, _ = m.load(root_a)
        db = _setup_db_at_0003(rels_a)
        with pytest.raises(SimulatedSqlError, match="22012"):
            for step in m.plan_upgrade(rels_a, db.applied(), set(case["active_readers"])):
                db.execute_rendered_sql(m.render_step(step, READERS, rels_a, approved=False))
        assert [rid for rid, _ in db.applied()] == expect["pre_apply_failure_leaves_applied_ids"]

        (r4_dir / "up.sql").write_text(pre_def["fixed_up_sql"], encoding="utf-8")
        rels_a_fixed, _ = m.load(root_a)
        fixed_steps = m.plan_upgrade(rels_a_fixed, db.applied(), set(case["active_readers"]))
        assert [{"action": s.action, "release_id": s.release.id} for s in fixed_steps] == [
            expect["pre_apply_fixed_step"]
        ]
        for step in fixed_steps:
            db.execute_rendered_sql(m.render_step(step, READERS, rels_a_fixed, approved=False))
        assert "repair_note" in db.relations["user_data.device_labels"]["columns"]

        # (b) Post-apply repair uses a new release 0005 without mutating applied 0004.
        root_b = _copy_synthetic(tmp_path, "repair_post")
        base_def = repair_defs[case["post_apply_base_fixture"]]
        _write_release(root_b, "0004_no_down", base_def["manifest"], base_def["files"])
        rels_b, _ = m.load(root_b)
        db_b = _setup_db_at_0003(rels_b)
        for step in m.plan_upgrade(rels_b, db_b.applied(), set(case["active_readers"])):
            db_b.execute_rendered_sql(m.render_step(step, READERS, rels_b, approved=False))

        post_def = repair_defs[case["post_apply_repair_fixture"]]
        _write_release(root_b, "0005_forward_repair_backfill", post_def["manifest"], post_def["files"])
        rels_b_repaired, _ = m.load(root_b)
        repair_steps = m.plan_upgrade(rels_b_repaired, db_b.applied(), set(case["active_readers"]))
        assert [{"action": s.action, "release_id": s.release.id} for s in repair_steps] == [
            expect["post_apply_repair_step"]
        ]
        for step in repair_steps:
            db_b.execute_rendered_sql(m.render_step(step, READERS, rels_b_repaired, approved=False))
        assert all(
            row["repair_note"] == "synthetic-repaired-v2"
            for row in db_b.relations["user_data.device_labels"]["rows"]
        )
        return

    if action == "applied_from_ledger":
        events = [(e["release_id"], e["action"], RELEASES_BY_ID[e["release_id"]].checksum) for e in case["events"]]
        applied = m.applied_from_ledger(events)
        assert [rid for rid, _ in applied] == expect["applied_ids"]
        return

    if action == "verify_roles_and_bootstrap":
        db = OfflineMigrationDb()
        db.bootstrap(BOOTSTRAP_SQL)
        db.bootstrap(BOOTSTRAP_SQL)  # idempotent repeat
        assert db.roles["uad_migrator"] == {"nologin": True, "bypassrls": True}
        assert db.roles["uad_app_reader"] == {"nologin": True, "bypassrls": False}
        for schema in expect["schemas_owned_by_migrator"]:
            assert db.schemas[schema]["owner"] == "uad_migrator"
            assert "uad_app_reader" not in db.schemas[schema]["create_roles"]
            assert "uad_app_reader" in db.schemas[schema]["usage_roles"]
        assert db.relations[expect["ledger_owned_by_migrator"]]["owner"] == "uad_migrator"
        step1 = m.Step(RELEASES_BY_ID["0001"], "up")
        db.execute_rendered_sql(m.render_step(step1, READERS, RELEASES, approved=False))
        for tbl_name in expect["rls_forced_tables"]:
            assert db.relations[tbl_name]["rls"] is True
            assert db.relations[tbl_name]["force_rls"] is True
        return

    if action == "simulate_snapshot_lifecycle":
        _verify_full_snapshot_lifecycle(tmp_path)
        return

    if action == "cli_offline":
        monkeypatch.delenv("UAD_TEST_PG_CONTAINER", raising=False)
        monkeypatch.delenv("UAD_TEST_PG_DSN", raising=False)
        with unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("offline CLI must not spawn psql/docker")
        ):
            rc_check = m.main(["check", "--releases", str(SYNTHETIC_DIR)])
            out_check = capsys.readouterr().out
            assert rc_check == expect["check_exit_code"]
            assert expect["check_stdout_contains"] in out_check

            rc_plan = m.main(["plan", "--releases", str(SYNTHETIC_DIR), "--active-readers", "1"])
            err_plan = capsys.readouterr().err
            assert rc_plan == expect["plan_without_env_exit_code"]
            assert expect["plan_without_env_stderr_contains"] in err_plan
        return

    raise AssertionError(f"Unhandled case action: {action}")


def _setup_db_at_0003(releases: list[Any]) -> OfflineMigrationDb:
    db = OfflineMigrationDb()
    db.bootstrap(BOOTSTRAP_SQL)
    r3 = next(r for r in releases if r.id == "0003")
    token3 = m.Step(r3, "up").token
    for step in m.plan_upgrade(releases, db.applied(), set(), target="0001"):
        db.execute_rendered_sql(m.render_step(step, READERS, releases, approved=False))
    db.load_seed(SEED_SQL)
    for step in m.plan_upgrade(releases, db.applied(), {2}, target="0003", approvals=[token3]):
        db.execute_rendered_sql(m.render_step(step, READERS, releases, approved=step.release.destructive(step.action)))
    return db


def _verify_full_snapshot_lifecycle(tmp_path: Path) -> None:
    snapshots = CASES_DATA["snapshot_states"]
    db = OfflineMigrationDb()
    db.bootstrap(BOOTSTRAP_SQL)

    # S0_bootstrapped
    s0 = snapshots["S0_bootstrapped"]
    assert [rid for rid, _ in db.applied()] == s0["applied_ids"]
    assert "user_data.device_labels" not in db.relations

    # S1_populated_0001
    for step in m.plan_upgrade(RELEASES, db.applied(), {1}, target="0001"):
        db.execute_rendered_sql(m.render_step(step, READERS, RELEASES, approved=False))
    db.load_seed(SEED_SQL)
    s1 = snapshots["S1_populated_0001"]
    assert [rid for rid, _ in db.applied()] == s1["applied_ids"]
    assert sorted(db.relations["user_data.device_labels"]["columns"]) == s1["columns"]
    assert len(db.relations["user_data.device_labels"]["rows"]) == s1["row_count"]
    assert db.query_reader(READERS[1]) == []  # reader 1 query valid under forced RLS
    with pytest.raises(SimulatedSqlError, match="display_name"):
        db.query_reader(READERS[2])

    original_labels = {
        row["device_id"]: row["label"] for row in db.relations["user_data.device_labels"]["rows"]
    }

    # Dry run of 0002 + 0003 on S1: executes all steps and rolls back completely.
    token3 = m.Step(RELEASES_BY_ID["0003"], "up").token
    dry_steps = m.plan_upgrade(RELEASES, db.applied(), set(), approvals=[token3])
    db.execute_rendered_sql(m.render_dry_run(dry_steps, READERS, RELEASES), is_dry_run=True)
    assert [rid for rid, _ in db.applied()] == s1["applied_ids"]
    assert sorted(db.relations["user_data.device_labels"]["columns"]) == s1["columns"]
    assert len(db.ledger) == 1

    # S2_expand_0002: mixed-version reader window serves reader 1 and reader 2.
    for step in m.plan_upgrade(RELEASES, db.applied(), {1}, target="0002"):
        db.execute_rendered_sql(m.render_step(step, READERS, RELEASES, approved=False))
    s2 = snapshots["S2_expand_0002"]
    assert [rid for rid, _ in db.applied()] == s2["applied_ids"]
    assert sorted(db.relations["user_data.device_labels"]["columns"]) == s2["columns"]
    assert db.query_reader(READERS[1]) == []
    assert db.query_reader(READERS[2]) == []
    assert all(
        row["display_name"] == row["label"] for row in db.relations["user_data.device_labels"]["rows"]
    )

    # Repeated invocation at 0002 is a strict no-op.
    assert m.plan_upgrade(RELEASES, db.applied(), {1}, target="0002") == []
    assert m.plan_upgrade(RELEASES, db.applied(), {1, 2}, target="0002") == []
    assert len(db.ledger) == 2

    # S3_contract_0003: archives label then drops column; reader 1 fails, reader 2 passes.
    for step in m.plan_upgrade(RELEASES, db.applied(), {2}, target="0003", approvals=[token3]):
        db.execute_rendered_sql(m.render_step(step, READERS, RELEASES, approved=True))
    s3 = snapshots["S3_contract_0003"]
    assert [rid for rid, _ in db.applied()] == s3["applied_ids"]
    assert sorted(db.relations["user_data.device_labels"]["columns"]) == s3["columns"]
    assert len(db.relations["user_data.archive_0003_device_labels_label"]["rows"]) == 3
    assert db.ledger[-1]["approval"] == token3
    with pytest.raises(SimulatedSqlError, match="label"):
        db.query_reader(READERS[1])
    assert db.query_reader(READERS[2]) == []

    # Rollback 0003 -> S2_restored_rollback_0003: label values match seed snapshot.
    for step in m.plan_rollback(RELEASES, db.applied(), {2}, target="0002"):
        db.execute_rendered_sql(m.render_step(step, READERS, RELEASES, approved=False))
    s2_restored = snapshots["S2_restored_rollback_0003"]
    assert [rid for rid, _ in db.applied()] == s2_restored["applied_ids"]
    assert sorted(db.relations["user_data.device_labels"]["columns"]) == s2_restored["columns"]
    restored_labels = {
        row["device_id"]: row["label"] for row in db.relations["user_data.device_labels"]["rows"]
    }
    assert restored_labels == original_labels
    assert db.query_reader(READERS[1]) == []
    assert db.query_reader(READERS[2]) == []

    # Re-apply 0003 and apply additive forward-repair release 0004_no_down -> S4.
    root = _copy_synthetic(tmp_path, "lifecycle_repair")
    r4_def = CASES_DATA["synthetic_repair_releases"]["0004_no_down"]
    _write_release(root, "0004_no_down", r4_def["manifest"], r4_def["files"])
    rels4, _ = m.load(root)
    token3_copy = m.Step(rels4[2], "up").token
    for step in m.plan_upgrade(rels4, db.applied(), {2}, approvals=[token3_copy]):
        db.execute_rendered_sql(
            m.render_step(step, READERS, rels4, approved=step.release.destructive(step.action))
        )
    s4 = snapshots["S4_forward_repair_0004"]
    assert [rid for rid, _ in db.applied()] == s4["applied_ids"]
    assert sorted(db.relations["user_data.device_labels"]["columns"]) == s4["columns"]
    assert len(db.relations["user_data.device_labels"]["rows"]) == s4["row_count"]
    assert m.plan_upgrade(rels4, db.applied(), {2}) == []


# --- 3. Negative controls (negative-controls.json) -----------------------------


@pytest.mark.parametrize("control", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_fixture_negative_control(control: dict[str, Any], tmp_path: Path) -> None:
    with unittest.mock.patch.object(
        socket, "create_connection", side_effect=AssertionError("offline tests must not touch network")
    ):
        _run_negative_control(control, tmp_path)


def _run_negative_control(control: dict[str, Any], tmp_path: Path) -> None:
    kind = control["kind"]
    expect = control["expect"]
    assert expect["ok"] is False

    if kind == "load_rejection":
        root = _copy_synthetic(tmp_path, control["control_id"])
        _write_release(root, control["dir_name"], control["manifest"], control["files"])
        with pytest.raises(m.ReleaseError, match=expect["message_match"]):
            m.load(root)
        return

    if kind == "plan_rejection":
        err_cls = getattr(m, expect["error_type"])
        action = control["action"]
        scenario = control.get("scenario")

        if scenario == "modified_applied_checksum":
            applied = [(RELEASES[0].id, control["fake_checksum"])]
            with pytest.raises(err_cls, match=expect["message_match"]):
                m.plan_upgrade(RELEASES, applied, set(control["active_readers"]))
            return

        if scenario == "ledger_gap":
            applied = [(RELEASES[1].id, RELEASES[1].checksum)]
            with pytest.raises(err_cls, match=expect["message_match"]):
                m.plan_upgrade(RELEASES, applied, set(control["active_readers"]))
            return

        if scenario == "ledger_ahead_of_files":
            applied = _applied_for(["0001", "0002"])
            with pytest.raises(err_cls, match=expect["message_match"]):
                m.plan_upgrade(RELEASES[:1], applied, set(control["active_readers"]))
            return

        if scenario == "missing_down_sql":
            root = _copy_synthetic(tmp_path, control["control_id"])
            r4_def = CASES_DATA["synthetic_repair_releases"]["0004_no_down"]
            _write_release(root, "0004_no_down", r4_def["manifest"], r4_def["files"])
            rels, _ = m.load(root)
            applied = _applied_for([r.id for r in rels], rels)
            with pytest.raises(err_cls, match=expect["message_match"]):
                m.plan_rollback(rels, applied, set(control["active_readers"]), target=control["target"])
            return

        applied = _applied_for(control["applied_ids"])
        approvals = _approvals_from_spec(control, RELEASES_BY_ID)
        with pytest.raises(err_cls, match=expect["message_match"]):
            if action == "plan_upgrade":
                m.plan_upgrade(
                    RELEASES,
                    applied,
                    set(control["active_readers"]),
                    target=control.get("target"),
                    approvals=approvals,
                )
            elif action == "plan_rollback":
                m.plan_rollback(
                    RELEASES,
                    applied,
                    set(control["active_readers"]),
                    target=control["target"],
                    approvals=approvals,
                )
            else:
                raise AssertionError(f"Unknown plan_rejection action: {action}")
        return

    if kind == "ledger_replay_rejection":
        err_cls = getattr(m, expect["error_type"])
        assert control["scenario"] == "down_not_last_applied"
        events = [
            ("0001", "up", RELEASES[0].checksum),
            ("0002", "down", RELEASES[1].checksum),
        ]
        with pytest.raises(err_cls, match=expect["message_match"]):
            m.applied_from_ledger(events)
        return

    if kind == "execution_rollback":
        root = _copy_synthetic(tmp_path, control["control_id"])
        _write_release(root, control["dir_name"], control["manifest"], control["files"])
        rels, _ = m.load(root)
        db = _setup_db_at_0003(rels)
        ledger_before = list(db.ledger)
        step = m.Step(rels[3], "up")
        with pytest.raises(SimulatedSqlError, match=expect["error_contains"]):
            db.execute_rendered_sql(m.render_step(step, READERS, rels, approved=False))
        if expect.get("ledger_unchanged"):
            assert db.ledger == ledger_before
        if "app_reader_has_create" in expect:
            assert ("uad_app_reader" in db.schemas["user_data"]["create_roles"]) is expect["app_reader_has_create"]
        if "column_absent" in expect:
            assert expect["column_absent"] not in db.relations["user_data.device_labels"]["columns"]
        return

    if kind == "filesystem_invariant":
        assert (ROOT / control["forbidden_path"]).exists() is expect["forbidden_exists"]
        assert (ROOT / control["required_path"]).is_dir() is expect["required_exists"]
        return

    raise AssertionError(f"Unhandled control kind: {kind}")
