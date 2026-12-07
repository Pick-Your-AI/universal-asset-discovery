"""Offline stdlib-only contract verification suite for UAD-E14-WP16-T01-ST02 (#1104).

Verifies the E14-16 Restore Procedure Contract
(``docs/architecture/contracts/e14-16-restore-procedure.md``) and parent T01
implementation (``database/restore/procedure/restore_procedure.py``,
``database/restore/procedure/verify_db_restore_procedure.py``, #1083) against
the sibling ST01 synthetic fixtures under
``tests/fixtures/uad/e14/restore/procedure/`` (#1103) and upstream #1082/#1081
contracts.

Package-specific invariant verified:
    Verify role mappings, schema counts, consistency and agreed recovery targets
    before considering acceptance.

Python 3.12+ standard library only (plus pytest runner), 100% offline, zero
live network, synthetic data only. Records explicit unexercised capabilities
without mutating existing parent code or fixtures.
"""

from __future__ import annotations

import ast
import copy
from datetime import datetime, timedelta, timezone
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

ISSUE_NUMBER = 1104
WORK_ITEM_ID = "UAD-E14-WP16-T01-ST02"
PARENT_ISSUE_NUMBER = 1083
PARENT_WORK_ITEM_ID = "UAD-E14-WP16-T01"
SIBLING_ISSUE_NUMBER = 1103
SIBLING_WORK_ITEM_ID = "UAD-E14-WP16-T01-ST01"
CONTRACT_NAME = "uad.e14.restore.procedure"
CONTRACT_VERSION = "1.0.0"

PACKAGE_INVARIANT = (
    "Verify role mappings, schema counts, consistency and agreed recovery targets "
    "before considering acceptance."
)

T01_DIR = ROOT / "database" / "restore" / "procedure"
MODULE_PATH = T01_DIR / "restore_procedure.py"
VERIFY_PATH = T01_DIR / "verify_db_restore_procedure.py"
PARENT_TEST_PATH = T01_DIR / "test_db_restore_procedure.py"
BACKUP_MODULE_PATH = ROOT / "database" / "backup" / "strategy" / "backup_strategy.py"
RETENTION_MODULE_PATH = ROOT / "database" / "retention" / "retention_policy.py"

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e14" / "restore" / "procedure"
PLAN_PATH = FIXTURE_DIR / "plan.json"
CASES_PATH = FIXTURE_DIR / "cases.json"
EXPECTED_PATH = FIXTURE_DIR / "expected-output.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e14_wp16_st01_restore_procedures.py"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e14-16-restore-procedure.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
T01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP16-T01.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP16-T01-ST01.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP16-T01-ST02.md"

T_BACKUP = "2026-02-01T00:00:00+00:00"
T_DRILL = "2026-02-01T06:00:00+00:00"
SYNTHETIC_TENANT = "0d1a5d43-6c4e-4f41-9a55-1f6f0e5a0001"
SYNTHETIC_SOURCE_ID = "11111111-1111-4111-8111-111111111111"

FORBIDDEN_NETWORK_IMPORTS: frozenset[str] = frozenset(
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
        "capability_id": "UNEXERCISED-LIVE-POSTGRESQL16-DRILLS",
        "area": "verify_db_restore_procedure.run_live against live PostgreSQL 16+ and pg_dump",
        "detail": (
            "Live PostgreSQL 16+ server execution (real pg_dump as uad_backup_reader, "
            "psql single-transaction load, pg_event_trigger, pg_constraint.convalidated, "
            "information_schema.role_table_grants, pg_class.relforcerowsecurity, and live "
            "scratch DB creation/drop) is unexercised because UAD_TEST_PG_CONTAINER and "
            "UAD_TEST_PG_DSN are unset in offline mode; exercised via SqliteTarget and an "
            "offline run_live mirror instead."
        ),
        "evidence_ref": "database/restore/procedure/verify_db_restore_procedure.py",
        "contract_keyword": "UAD_TEST_PG_CONTAINER",
    },
    {
        "capability_id": "UNEXERCISED-AGREED-PRODUCTION-TARGETS-AND-RUNBOOK",
        "area": "Agreed production RTO/RPO numeric targets and production restore runbook",
        "detail": (
            "plan.json supplies synthetic drill targets (rto_seconds=120, rpo_seconds=86400); "
            "agreed production RTO/RPO targets and the production restore runbook remain open "
            "for the operations owner per Contract Sections 4 and 8 and ADR 0003."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-16-restore-procedure.md",
        "contract_keyword": "Agreed targets",
    },
    {
        "capability_id": "UNEXERCISED-PHYSICAL-WAL-PITR-RESTORE",
        "area": "Physical restore from base backup with WAL replay (base_backup_with_wal)",
        "detail": (
            "A physical restore from a base backup with WAL replay (#1082 design) is not "
            "exercised here because it requires a live backup job and WAL archive, which is "
            "explicitly out of scope in Contract Section 8."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-16-restore-procedure.md",
        "contract_keyword": "Physical restores",
    },
    {
        "capability_id": "UNEXERCISED-RESTORE-TRAFFIC-PROMOTION",
        "area": "Operational promotion of a drilled restore to serve live traffic",
        "detail": (
            "Promoting a drilled restore to serve live traffic is a separate, approved "
            "operation outside this drill; run_drill only determines whether a restore is "
            "promotable per Contract Section 8."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-16-restore-procedure.md",
        "contract_keyword": "Promotion",
    },
)


def _load_module(name: str, path: Path, source: str | None = None) -> Any:
    """Load a Python module from path (or patched source), registering sys.modules first."""
    if source is None and name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot build module spec for {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    if source is None:
        spec.loader.exec_module(mod)
    else:
        mod.__file__ = str(path)
        exec(compile(source, str(path), "exec"), mod.__dict__)
    return mod


rp = _load_module("restore_procedure_st02_1104", MODULE_PATH)
live = _load_module("verify_db_restore_procedure_st02_1104", VERIFY_PATH)
bs = rp.backup
retention = rp.retention

PLAN: dict[str, Any] = json.loads(PLAN_PATH.read_text(encoding="utf-8"))
CASES_DATA: dict[str, Any] = json.loads(CASES_PATH.read_text(encoding="utf-8"))
EXPECTED_DATA: dict[str, Any] = json.loads(EXPECTED_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA: dict[str, Any] = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC: str = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")

BASELINE_BY_NAME: dict[str, dict[str, Any]] = {
    entry["name"]: entry for entry in EXPECTED_DATA["baseline_scenarios"]
}
ADDITIVE_CASES: list[dict[str, Any]] = EXPECTED_DATA["additive_cases"]
CONTROLS: list[dict[str, Any]] = CONTROLS_DATA["controls"]


def collect_unexercised_capabilities() -> list[dict[str, str]]:
    """Return explicit unexercised capabilities outside offline ST02 execution."""
    return [dict(item) for item in UNEXERCISED_CAPABILITIES]


@pytest.fixture(autouse=True)
def _forbid_live_network() -> Any:
    """Guarantee every test in this contract suite executes 100% offline."""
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


class _SteppingClock:
    """Deterministic monotonic clock returning 0.0 then step_seconds."""

    def __init__(self, step_seconds: float) -> None:
        self._calls = 0
        self._step = float(step_seconds)

    def __call__(self) -> float:
        value = 0.0 if self._calls == 0 else self._step
        self._calls += 1
        return value


class _FakePostgresAdminDB:
    """Offline SQL stub exercising verify_db_restore_procedure.PostgresTarget."""

    def __init__(self, responses: dict[str, str] | None = None) -> None:
        self.executed: list[tuple[str, bool]] = []
        self.responses = responses or {}

    def run(self, sql: str, single_transaction: bool = False) -> str:
        self.executed.append((sql, single_transaction))
        for needle, reply in self.responses.items():
            if needle in sql:
                return reply
        return ""


_STACK_SQLS: frozenset[str] = frozenset(p.read_text(encoding="utf-8") for p in live.backup_live.STACK)
_SEED_SQL: str = live.backup_live.SEED


class _OfflinePostgresDB:
    """Stateful offline mirror of a PostgreSQL 16 database for run_live verification."""

    def __init__(self, admin: _OfflinePostgresAdmin, db_name: str) -> None:
        self.admin = admin
        self.db_name = db_name

    def run(self, sql: str, single_transaction: bool = False) -> str:
        self.admin.db_queries.append((self.db_name, sql, single_transaction))
        state = self.admin.databases[self.db_name]

        if sql in _STACK_SQLS:
            return ""
        if sql == _SEED_SQL:
            state["seeded"] = True
            return ""
        if "SELECT rolname FROM pg_roles" in sql:
            return "\n".join(sorted(self.admin.roles)) + "\n"
        if "SELECT extname FROM pg_extension" in sql:
            return "\n".join(sorted(state["extensions"])) + "\n"
        if "SELECT evtname FROM pg_event_trigger" in sql:
            return "\n".join(sorted(state["event_triggers"])) + "\n"
        if "SELECT count(*) FROM pg_tables" in sql:
            return f"{len(state['tables'])}\n"
        if "GROUP BY schemaname" in sql:
            counts: dict[str, int] = {}
            for full_name in state["tables"]:
                schema = full_name.split(".")[0]
                counts[schema] = counts.get(schema, 0) + 1
            return "".join(f"{s} {c}\n" for s, c in sorted(counts.items()))
        if "pg_class c JOIN pg_namespace n" in sql and "c.relkind = 'r'" in sql and "relowner" not in sql:
            return "\n".join(sorted(state["tables"])) + "\n"
        if "string_agg(t::text" in sql:
            for full_name, tbl in state["tables"].items():
                if f"FROM {full_name} t" in sql:
                    payload = "\n".join(tbl["rows"]).encode("utf-8")
                    digest = hashlib.sha256(payload).hexdigest()
                    return f"{len(tbl['rows'])} {digest}\n"
            raise AssertionError(f"Unexpected digest query: {sql}")
        if "NOT k.convalidated" in sql:
            return "\n".join(state["invalid_constraints"]) + ("\n" if state["invalid_constraints"] else "")
        if "information_schema.role_table_grants" in sql:
            return "\n".join(f"{g}|{t}|{p}" for g, t, p in sorted(state["role_grants"])) + "\n"
        if "pg_get_userbyid(c.relowner)" in sql:
            return "\n".join(f"{o}|{t}|OWNER" for o, t in sorted(state["owners"])) + "\n"
        if "c.relforcerowsecurity" in sql:
            return "\n".join(sorted(state["force_rls"])) + "\n"
        if "TO_CHAR" in sql.upper() or "to_char(ingested_at" in sql:
            return "".join(
                f"{eid} {ts} {sha}\n"
                for eid, ts, sha in state["raw_envelopes_meta"]
            )
        if "DELETE FROM user_data.raw_envelopes" in sql:
            tbl = state["tables"]["user_data.raw_envelopes"]
            keep_rows = []
            deleted_ids: set[str] = set()
            for row in tbl["rows"]:
                eid = row.split("|", 1)[0]
                if f"'{eid}'::uuid" in sql:
                    deleted_ids.add(eid)
                else:
                    keep_rows.append(row)
            tbl["rows"] = keep_rows
            state["raw_envelopes_meta"] = [
                item for item in state["raw_envelopes_meta"] if item[0] not in deleted_ids
            ]
            return ""
        if "SELECT envelope_id FROM user_data.raw_envelopes" in sql:
            tbl = state["tables"]["user_data.raw_envelopes"]
            present = [
                row.split("|", 1)[0]
                for row in tbl["rows"]
                if f"'{row.split('|', 1)[0]}'::uuid" in sql
            ]
            return "\n".join(present) + ("\n" if present else "")
        if "UPDATE user_data.raw_envelopes SET collector_version = 'tampered'" in sql:
            tbl = state["tables"]["user_data.raw_envelopes"]
            tbl["rows"] = [
                row.replace("fixture-1", "tampered") if "backup-r3" in row else row
                for row in tbl["rows"]
            ]
            return ""
        if "GRANT SELECT ON user_data.raw_envelopes TO uad_tenant_reader" in sql:
            state["role_grants"].add(("uad_tenant_reader", "user_data.raw_envelopes", "SELECT"))
            return ""
        if "CREATE EVENT TRIGGER hardware_catalog_no_unit_columns" in sql:
            state["event_triggers"].add("hardware_catalog_no_unit_columns")
            return ""
        if sql.startswith("-- SYNTHETIC-PG-DUMP"):
            dump_doc = json.loads(sql.split("\n", 1)[1])
            state["tables"] = copy.deepcopy(dump_doc["tables"])
            state["role_grants"] = {tuple(x) for x in dump_doc["role_grants"]}
            state["owners"] = {tuple(x) for x in dump_doc["owners"]}
            state["force_rls"] = set(dump_doc["force_rls"])
            state["raw_envelopes_meta"] = list(dump_doc["raw_envelopes_meta"])
            return ""
        raise AssertionError(f"Unhandled SQL in offline Postgres mirror: {sql[:120]!r}")


class _OfflinePostgresAdmin:
    """Offline admin interface compatible with verify_db_restore_procedure.run_live."""

    def __init__(self) -> None:
        self.container = None
        self.dsn = "postgresql://synthetic-admin@127.0.0.1/postgres"
        self.commands: list[str] = []
        self.db_queries: list[tuple[str, str, bool]] = []
        self.roles: set[str] = set(PLAN["required_roles"])
        self.databases: dict[str, dict[str, Any]] = {}

    def _new_db_state(self, *, populated: bool = False) -> dict[str, Any]:
        if not populated:
            return {
                "extensions": set(PLAN["required_extensions"]),
                "event_triggers": set(),
                "tables": {},
                "invalid_constraints": [],
                "role_grants": set(),
                "owners": set(),
                "force_rls": set(),
                "raw_envelopes_meta": [],
            }
        envelopes = [
            (
                f"00000000-0000-4000-8000-00000000000{i}",
                (datetime(2026, 1, 1, 0, 0, 1, tzinfo=timezone.utc) + timedelta(days=10 * i)).strftime(
                    "%Y-%m-%dT%H:%M:%S"
                ),
                hashlib.sha256(f"synthetic-payload-{i}".encode()).hexdigest(),
                f"00000000-0000-4000-8000-00000000000{i}|backup-r{i}|fixture-1",
            )
            for i in range(1, 7)
        ]
        tables = {
            "user_data.tenants": {"rows": [SYNTHETIC_TENANT]},
            "user_data.devices": {"rows": [f"dev-{i}" for i in range(1, 4)]},
            "user_data.raw_envelopes": {"rows": [row for _, _, _, row in envelopes]},
            "hardware_catalog.vendors": {"rows": ["uad-hw-ven:example"]},
            "software_catalog.software_products": {"rows": ["example-app"]},
        }
        return {
            "extensions": set(PLAN["required_extensions"]),
            "event_triggers": {"hardware_catalog_no_unit_columns"},
            "tables": tables,
            "invalid_constraints": [],
            "role_grants": {
                ("uad_tenant_reader", "user_data.devices", "SELECT"),
                ("uad_catalog_reader", "hardware_catalog.vendors", "SELECT"),
                ("uad_backup_reader", "user_data.raw_envelopes", "SELECT"),
            },
            "owners": {("uad_migrator", tbl) for tbl in tables},
            "force_rls": {"user_data.tenants", "user_data.devices", "user_data.raw_envelopes"},
            "raw_envelopes_meta": [(eid, ts, sha) for eid, ts, sha, _ in envelopes],
        }

    def run(self, sql: str, single_transaction: bool = False) -> str:
        self.commands.append(sql)
        if sql == "SHOW server_version_num;":
            return "160004"
        if sql == "SHOW server_version;":
            return "16.4 (synthetic)"
        if sql.startswith("CREATE DATABASE "):
            name = sql.split('"')[1]
            self.databases[name] = self._new_db_state(populated=name.startswith("uad_backup_test_src_"))
            return ""
        if sql.startswith("DROP DATABASE IF EXISTS "):
            name = sql.split('"')[1]
            self.databases.pop(name, None)
            return ""
        if "DROP ROLE" in sql:
            self.roles.clear()
            return ""
        raise AssertionError(f"Unhandled admin SQL: {sql!r}")

    def on(self, database: str) -> _OfflinePostgresDB:
        return _OfflinePostgresDB(self, database)

    def dump_source(self, _admin: Any, database: str, role: str) -> bytes:
        bs.dump_target(database, "local_test")
        assert role == "uad_backup_reader"
        state = self.databases[database]
        payload = {
            "tables": state["tables"],
            "role_grants": [list(x) for x in sorted(state["role_grants"])],
            "owners": [list(x) for x in sorted(state["owners"])],
            "force_rls": sorted(state["force_rls"]),
            "raw_envelopes_meta": state["raw_envelopes_meta"],
        }
        return ("-- SYNTHETIC-PG-DUMP\n" + json.dumps(payload, sort_keys=True)).encode("utf-8")


def _dummy_backup(encryption: dict[str, Any] | None = None) -> tuple[dict[str, Any], bytes]:
    db = bs.dummy_database()
    data = bs.dummy_dump(db)
    tables = [
        {
            "schema": name.split(".")[0],
            "table": name.split(".")[1],
            "rows": 5,
            "sha256": digest,
        }
        for name, digest in sorted(bs.dummy_table_digests(db).items())
    ]
    enc = (
        copy.deepcopy(encryption)
        if encryption is not None
        else {"encrypted": False, "reason": "disposable restore drill; never stored"}
    )
    if enc.get("encrypted") is True and "ciphertext_sha256" not in enc:
        enc["ciphertext_sha256"] = bs.sha256_bytes(data)
    manifest = bs.build_manifest(
        "uad-backup-dummy-st02",
        "local_test",
        T_BACKUP,
        "sqlite-dummy",
        "logical_dump",
        {"snapshot_at": T_BACKUP},
        tables,
        data,
        enc,
    )
    return manifest, data


def _engine_and_snapshot(retention_mod: Any = retention) -> tuple[Any, list[Any]]:
    r = retention_mod
    created = {
        "devices-0": "2026-01-20",
        "devices-1": "2026-01-20",
        "devices-2": "2026-02-01",
        "devices-3": "2026-03-01",
        "devices-4": "2026-03-01",
    }
    snapshot = [
        r.Record(
            rid,
            SYNTHETIC_TENANT,
            r.RetentionClass.RAW_DATA,
            datetime.fromisoformat(day).replace(tzinfo=timezone.utc),
            hashlib.sha256(rid.encode()).hexdigest(),
        )
        for rid, day in created.items()
    ]
    clock = r.VirtualClock(datetime(2026, 2, 20, tzinfo=timezone.utc))
    engine = r.RetentionEngine(clock)
    engine.set_policy(
        r.TenantPolicy(SYNTHETIC_TENANT, {c: timedelta(days=30) for c in r.RetentionClass})
    )
    for record in snapshot[:2]:
        engine.add(record)
    engine.sweep(dry_run=False)
    engine.place_hold(
        r.LegalHold("hold-drill-synthetic", SYNTHETIC_TENANT, "record", "devices-1", clock.now())
    )
    clock.advance(timedelta(days=13))
    return engine, snapshot


def _make_target(mod: Any = rp, **overrides: Any) -> Any:
    options: dict[str, Any] = {
        "name": "uad_restore_test_offline",
        "environment": "local_test",
        "roles": PLAN["required_roles"],
        "extensions": PLAN["required_extensions"],
        "post_load": PLAN["post_load_objects"],
        "grants": PLAN["expected_grants"],
    }
    options.update(overrides)
    return mod.SqliteTarget(**options)


def _baseline_kwargs(name: str, mod: Any = rp) -> dict[str, Any]:
    manifest, data = _dummy_backup()
    plan = copy.deepcopy(PLAN)
    plan["drill_started_at"] = T_DRILL
    engine, snapshot = _engine_and_snapshot(mod.retention)
    kwargs: dict[str, Any] = {
        "plan": plan,
        "manifest": manifest,
        "data": data,
        "target": _make_target(mod=mod),
        "engine": engine,
        "snapshot_records": snapshot,
    }
    if name == "corrupt-archive":
        corrupt = bytearray(data)
        corrupt[20] ^= 1
        kwargs["data"] = bytes(corrupt)
    elif name == "invalid-manifest":
        kwargs["manifest"] = dict(manifest, environment="staging")
    elif name == "plan-without-recovery-targets":
        kwargs["plan"] = dict(plan, recovery_targets={})
    elif name == "target-not-empty":
        t = _make_target(mod=mod)
        t.db.execute("CREATE TABLE leftover_synthetic (x TEXT)")
        kwargs["target"] = t
    elif name == "target-not-disposable":
        kwargs["target"] = _make_target(mod=mod, name="uad")
    elif name == "missing-migration-roles":
        kwargs["target"] = _make_target(
            mod=mod,
            roles=[role for role in PLAN["required_roles"] if role != "uad_migrator"],
        )
    elif name == "missing-migration-post-load":
        kwargs["target"] = _make_target(mod=mod, post_load=())
    elif name == "row-lost-after-load":
        kwargs["hooks"] = {
            "schema_counts": lambda t: t.db.execute(
                "DELETE FROM software_catalog__software_products WHERE rowid = 1"
            )
        }
    elif name == "row-changed-after-load":
        kwargs["hooks"] = {
            "integrity": lambda t: t.db.execute(
                "UPDATE hardware_catalog__products SET title = 'changed-synthetic' WHERE rowid = 1"
            )
        }
    elif name == "grant-drift":
        kwargs["target"] = _make_target(
            mod=mod,
            grants=[*PLAN["expected_grants"], ["uad_tenant_reader", "user_data.raw_envelopes", "SELECT"]],
        )
    elif name == "held-record-lost":
        kwargs["hooks"] = {
            "reconciliation": lambda t: t.db.execute(
                "DELETE FROM user_data__devices WHERE device_id = 'devices-1'"
            )
        }
    elif name == "recovery-time-exceeded":
        kwargs["clock"] = _SteppingClock(1000.0)
    elif name == "recovery-point-too-old":
        kwargs["plan"] = dict(plan, drill_started_at="2026-02-03T00:00:00+00:00")
    elif name != "clean-drill":
        pytest.fail(f"Unhandled baseline scenario: {name!r}")
    return kwargs


def _assert_fail_closed(report: Any, failed_gate: str, substrings: list[str]) -> None:
    assert report.failed_gate() == failed_gate, report.gates
    assert report.promotable is False
    assert report.receipt["promotable"] is False
    for sub in substrings:
        assert any(sub in msg for msg in report.gates[failed_gate]), (sub, report.gates[failed_gate])
    gate_idx = rp.GATES.index(failed_gate)
    for tail in rp.GATES[gate_idx + 1 :]:
        assert report.gates[tail] == [rp.NOT_RUN]


# --- 1. Offline, stdlib-only, path mapping, and synthetic hygiene ----------


def test_stdlib_only_imports_in_parent_and_contract_suite() -> None:
    """Verify parent T01 modules and this suite depend strictly on Python stdlib (+pytest)."""
    stdlib = sys.stdlib_module_names
    for path, allow_pytest, allow_socket_patch in (
        (MODULE_PATH, False, False),
        (VERIFY_PATH, False, False),
        (PARENT_TEST_PATH, True, False),
        (Path(__file__), True, True),
    ):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module is not None:
                imported.add(node.module)

        for mod_name in imported:
            top = mod_name.split(".")[0]
            if allow_pytest and top == "pytest":
                continue
            assert top in stdlib, f"{path.name} imports non-stdlib module {mod_name!r}"
            if not allow_socket_patch:
                assert top not in FORBIDDEN_NETWORK_IMPORTS, f"{path.name} imports {mod_name!r}"
                assert mod_name not in FORBIDDEN_URLLIB_SUBMODULES, f"{path.name} imports {mod_name!r}"


def test_no_top_level_db_directory_and_path_mapping_documented() -> None:
    """Verify db/restore/procedure/ maps cleanly to database/restore/procedure/ without db/."""
    assert not (ROOT / "db").exists()
    assert "`db/restore/procedure/`" in CONTRACT_DOC
    assert "`database/restore/procedure/`" in CONTRACT_DOC
    for filename in ("restore_procedure.py", "verify_db_restore_procedure.py", "test_db_restore_procedure.py"):
        found = [p for p in ROOT.rglob(filename) if ".git" not in p.parts]
        assert found == [T01_DIR / filename], found
    assert (ROOT / "tests" / "contracts" / "__init__.py").exists() is False


def test_st01_fixtures_and_contract_synthetic_hygiene() -> None:
    """Verify all ST01 fixtures are explicitly synthetic and contain zero secret patterns."""
    for path in (
        PLAN_PATH,
        CASES_PATH,
        EXPECTED_PATH,
        CONTROLS_PATH,
        README_PATH,
        ST01_TEST_PATH,
        CONTRACT_DOC_PATH,
        T01_PROMPT_PATH,
        ST01_PROMPT_PATH,
        ST02_PROMPT_PATH,
    ):
        assert path.is_file(), f"missing required file: {path}"

    for json_path in (PLAN_PATH, CASES_PATH, EXPECTED_PATH, CONTROLS_PATH):
        raw = json_path.read_text(encoding="utf-8")
        payload = json.loads(raw)
        assert payload["synthetic"] is True, json_path.name
        # Verify zero secret-like field names and zero cloud/PEM/connection-string secrets.
        findings = [
            f
            for f in bs.find_secrets(payload)
            if "long opaque string" not in f
        ]
        assert findings == [], (json_path.name, findings)
        for rx in SECRET_PATTERNS:
            assert rx.search(raw) is None, (json_path.name, rx.pattern)

    for payload in (EXPECTED_DATA, CONTROLS_DATA):
        assert payload["contract"] == CONTRACT_NAME
        assert payload["contract_version"] == CONTRACT_VERSION
        assert payload["issue"] == SIBLING_ISSUE_NUMBER
        assert payload["work_item"] == SIBLING_WORK_ITEM_ID
        assert payload["parent_work_item"] == PARENT_WORK_ITEM_ID
        assert payload["synthetic_only"] is True
        assert payload["contains_real_pii_or_serials"] is False


# --- 2. Contract alignment, gate ordering, and plan validation ------------


def test_contract_doc_gates_scenarios_and_acceptance_traceability() -> None:
    """Verify fixed 11-gate order, scenarios, and acceptance traceability in contract doc."""
    assert tuple(EXPECTED_DATA["gates_order"]) == rp.GATES
    assert EXPECTED_DATA["not_run_marker"] == rp.NOT_RUN
    assert len(rp.GATES) == 11

    gates_section = CONTRACT_DOC.split("## 2. Gates", 1)[1].split("## 3.", 1)[0]
    positions = [gates_section.index(f"`{gate}`") for gate in rp.GATES]
    assert positions == sorted(positions), "Gates in contract doc Section 2 are not in execution order"

    case_names = [s["name"] for s in CASES_DATA["scenarios"]]
    assert len(case_names) == len(set(case_names)) == 14
    assert set(case_names) == set(BASELINE_BY_NAME)
    for scenario in CASES_DATA["scenarios"]:
        expected = BASELINE_BY_NAME[scenario["name"]]
        assert expected["failed_gate"] == scenario["failed_gate"]
        assert expected["expect_problem_substring"] == scenario["expect"]
        assert f"`{scenario['name']}`" in CONTRACT_DOC

    for phrase in (
        "Verify role mappings before acceptance",
        "Verify schema counts before acceptance",
        "Verify consistency before acceptance",
        "Verify agreed recovery targets before acceptance",
    ):
        assert phrase in CONTRACT_DOC

    assert tuple(PLAN["expected_schemas"]) == bs.SCHEMAS == ("user_data", "hardware_catalog", "software_catalog")
    for schema_name in bs.SCHEMAS:
        assert f"`{schema_name}`" in THREE_COLLECTIONS_DOC
    assert rp.validate_plan(PLAN) == []


def test_validate_plan_positive_and_negative_controls() -> None:
    """Verify validate_plan checks all required fields, positive targets, and three schemas."""
    assert rp.validate_plan(PLAN) == []

    for key in ("required_roles", "required_extensions", "post_load_objects", "recovery_targets", "expected_schemas"):
        bad = copy.deepcopy(PLAN)
        bad.pop(key)
        assert any(f"plan lacks {key}" in p for p in rp.validate_plan(bad))

    for field in ("rto_seconds", "rpo_seconds"):
        for invalid in (0, -5, None, "120"):
            bad = copy.deepcopy(PLAN)
            bad["recovery_targets"][field] = invalid
            assert any(f"recovery_targets.{field} must be a positive number" in p for p in rp.validate_plan(bad))

    for bad_schemas in (
        ["hardware_catalog", "user_data", "software_catalog"],
        ["user_data", "hardware_catalog"],
        ["user_data", "hardware_catalog", "software_catalog", "public"],
    ):
        bad = copy.deepcopy(PLAN)
        bad["expected_schemas"] = bad_schemas
        assert any("expected_schemas must be" in p for p in rp.validate_plan(bad))


# --- 3. ST01 baseline scenarios & additive positive cases -----------------


@pytest.mark.parametrize(
    "case",
    CASES_DATA["scenarios"],
    ids=[s["name"] for s in CASES_DATA["scenarios"]],
)
def test_st01_baseline_scenarios_against_parent_t01_module(case: dict[str, Any]) -> None:
    """Execute all 14 ST01 baseline scenarios and assert exact gate and receipt parity."""
    expected = BASELINE_BY_NAME[case["name"]]
    kwargs = _baseline_kwargs(case["name"])
    report = rp.run_drill(**kwargs)
    target = kwargs["target"]

    assert report.failed_gate() == expected["failed_gate"], report.gates
    assert report.promotable is expected["promotable"]
    assert report.receipt["promotable"] is expected["promotable"]
    assert report.receipt["drill"]["failed_gate"] == expected["failed_gate"]
    assert report.receipt["drill"]["recovery_targets"] == kwargs["plan"]["recovery_targets"]
    assert [c["name"] for c in report.receipt["checks"]] == list(rp.GATES)
    assert bs.validate_receipt(report.receipt, kwargs["manifest"]) == []
    assert target.table_count() == expected["expected_table_count_after_drill"]

    if expected["failed_gate"] is None:
        assert all(report.gates[g] == [] for g in rp.GATES)
        assert target.row_counts() == expected["expected_row_counts_after_drill"]
        assert report.receipt["drill"]["measured"]["rpo_seconds"] == expected["expected_rpo_seconds"]
        assert report.receipt["restore_reconciliation"] == expected["expected_reconciliation"]
    else:
        failed_gate = expected["failed_gate"]
        gate_idx = rp.GATES.index(failed_gate)
        assert expected["expected_passed_gates"] == list(rp.GATES[:gate_idx])
        assert expected["expected_not_run_gates"] == list(rp.GATES[gate_idx + 1 :])
        for passed_gate in expected["expected_passed_gates"]:
            assert report.gates[passed_gate] == []
        assert any(expected["expect_problem_substring"] in msg for msg in report.gates[failed_gate])
        for tail_gate in expected["expected_not_run_gates"]:
            assert report.gates[tail_gate] == [rp.NOT_RUN]


@pytest.mark.parametrize(
    "case",
    ADDITIVE_CASES,
    ids=[c["name"] for c in ADDITIVE_CASES],
)
def test_st01_additive_positive_cases_against_parent_t01_module(case: dict[str, Any]) -> None:
    """Execute all 4 ST01 additive positive cases against restore_procedure.run_drill."""
    name = case["name"]
    plan = copy.deepcopy(PLAN)
    plan["drill_started_at"] = case.get("drill_started_at", T_DRILL)

    if name == "clean-drill-without-retention-engine":
        manifest, data = _dummy_backup()
        target = _make_target()
        report = rp.run_drill(plan, manifest, data, target, engine=None, snapshot_records=())
        assert report.failed_gate() is None
        assert report.promotable is True
        assert target.table_count() == case["expected_table_count_after_drill"]
        assert target.row_counts() == case["expected_row_counts_after_drill"]
        assert ("restore_reconciliation" in report.receipt) is case["has_restore_reconciliation_in_receipt"]
        assert bs.validate_receipt(report.receipt, manifest) == []

    elif name == "clean-drill-exact-rto-rpo-boundary":
        manifest, data = _dummy_backup()
        target = _make_target()
        engine, snapshot = _engine_and_snapshot()
        report = rp.run_drill(
            plan,
            manifest,
            data,
            target,
            engine=engine,
            snapshot_records=snapshot,
            clock=_SteppingClock(case["rto_step_seconds"]),
        )
        assert report.failed_gate() is None
        assert report.promotable is True
        assert report.measured == case["expected_measured"]
        assert report.receipt["drill"]["measured"] == case["expected_measured"]

    elif name == "clean-drill-encrypted-local-test-kms-ref":
        manifest, data = _dummy_backup(encryption=case["encryption"])
        target = _make_target()
        engine, snapshot = _engine_and_snapshot()
        report = rp.run_drill(plan, manifest, data, target, engine=engine, snapshot_records=snapshot)
        assert report.failed_gate() is None
        assert report.promotable is True
        assert target.table_count() == case["expected_table_count_after_drill"]
        assert bs.validate_receipt(report.receipt, manifest) == []

    elif name == "reconciliation-tombstone-hold-and-expiry-parity":
        manifest, data = _dummy_backup()
        target = _make_target()
        engine, snapshot = _engine_and_snapshot()
        report = rp.run_drill(plan, manifest, data, target, engine=engine, snapshot_records=snapshot)
        rec = report.reconciliation
        assert list(rec.removed) == case["expected_removed_ids"]
        assert list(rec.held) == case["expected_held_ids"]
        assert list(rec.kept) == case["expected_kept_ids"]
        assert sorted(target.present_records(case["expected_present_in_user_data_devices"])) == sorted(
            case["expected_present_in_user_data_devices"]
        )
        assert target.present_records(case["expected_absent_in_user_data_devices"]) == set()
        rows = target.row_counts()
        for tbl, count in case["expected_catalog_row_counts"].items():
            assert rows[tbl] == count

    else:
        pytest.fail(f"Unhandled additive scenario: {name!r}")


# --- 4. Package-specific invariant verification (4 pillars + fail-closed) -


def test_invariant_pillar1_role_mappings_verified_before_acceptance() -> None:
    """Invariant pillar 1: verify pre-load roles, post-load objects, grants, owners, and forced RLS."""
    manifest, data = _dummy_backup()
    plan = copy.deepcopy(PLAN)
    plan["drill_started_at"] = T_DRILL
    engine, snapshot = _engine_and_snapshot()

    # Positive: grants including OWNER and FORCE_RLS tuples match identically.
    rich_grants = [
        *PLAN["expected_grants"],
        ["uad_migrator", "user_data.devices", "OWNER"],
        ["FORCE_RLS", "user_data.devices", "ON"],
    ]
    rich_plan = copy.deepcopy(plan)
    rich_plan["expected_grants"] = rich_grants
    ok_report = rp.run_drill(
        rich_plan,
        manifest,
        data,
        _make_target(grants=rich_grants),
        engine=engine,
        snapshot_records=snapshot,
    )
    assert ok_report.promotable is True
    assert ok_report.gates["role_mappings"] == []

    # Negative: missing OWNER or FORCE_RLS fails role_mappings and blocks acceptance.
    missing_rls_report = rp.run_drill(
        rich_plan,
        manifest,
        data,
        _make_target(grants=PLAN["expected_grants"]),
        engine=engine,
        snapshot_records=snapshot,
    )
    _assert_fail_closed(
        missing_rls_report,
        "role_mappings",
        ["missing grant FORCE_RLS user_data.devices ON", "missing grant uad_migrator user_data.devices OWNER"],
    )

    # Negative: missing each required role blocks prerequisites_pre_load.
    for role in PLAN["required_roles"]:
        r = rp.run_drill(
            plan,
            manifest,
            data,
            _make_target(roles=[x for x in PLAN["required_roles"] if x != role]),
            engine=engine,
            snapshot_records=snapshot,
        )
        _assert_fail_closed(r, "prerequisites_pre_load", [f"missing role: {role}"])

    # Negative: missing expected_grants in plan fails role_mappings.
    no_grants_plan = copy.deepcopy(plan)
    no_grants_plan.pop("expected_grants")
    r_no_grants = rp.run_drill(
        no_grants_plan, manifest, data, _make_target(), engine=engine, snapshot_records=snapshot
    )
    _assert_fail_closed(r_no_grants, "role_mappings", ["plan has no expected_grants"])


def test_invariant_pillar2_schema_counts_verified_before_acceptance() -> None:
    """Invariant pillar 2: verify per-schema table counts and per-table row counts across 3 schemas."""
    manifest, data = _dummy_backup()
    plan = copy.deepcopy(PLAN)
    plan["drill_started_at"] = T_DRILL
    engine, snapshot = _engine_and_snapshot()

    # Missing table in software_catalog (1 -> 0) and missing row count fails schema_counts.
    r_missing_table = rp.run_drill(
        plan,
        manifest,
        data,
        _make_target(),
        engine=engine,
        snapshot_records=snapshot,
        hooks={"schema_counts": lambda t: t.db.execute("DROP TABLE software_catalog__software_products")},
    )
    _assert_fail_closed(
        r_missing_table,
        "schema_counts",
        [
            "software_catalog: 0 tables restored, manifest has 1",
            "software_catalog.software_products: None rows restored, manifest has 5",
        ],
    )

    # Extra table in user_data fails schema_counts.
    r_extra_table = rp.run_drill(
        plan,
        manifest,
        data,
        _make_target(),
        engine=engine,
        snapshot_records=snapshot,
        hooks={"schema_counts": lambda t: t.db.execute("CREATE TABLE user_data__rogue_synthetic (id TEXT)")},
    )
    _assert_fail_closed(r_extra_table, "schema_counts", ["user_data: 2 tables restored, manifest has 1"])

    # Row loss in user_data.devices fails schema_counts.
    r_row_loss = rp.run_drill(
        plan,
        manifest,
        data,
        _make_target(),
        engine=engine,
        snapshot_records=snapshot,
        hooks={"schema_counts": lambda t: t.db.execute("DELETE FROM user_data__devices WHERE device_id = 'devices-4'")},
    )
    _assert_fail_closed(r_row_loss, "schema_counts", ["user_data.devices: 4 rows restored, manifest has 5"])


def test_invariant_pillar3_consistency_integrity_and_reconciliation_before_acceptance() -> None:
    """Invariant pillar 3: verify digest integrity, constraint validity, and #1081 reconciliation."""
    manifest, data = _dummy_backup()
    plan = copy.deepcopy(PLAN)
    plan["drill_started_at"] = T_DRILL

    # Exercise consent revocation + legal hold precedence through restore_procedure.run_drill.
    r = retention
    clock = r.VirtualClock(datetime(2026, 2, 10, tzinfo=timezone.utc))
    engine = r.RetentionEngine(clock)
    engine.set_policy(
        r.TenantPolicy(SYNTHETIC_TENANT, {c: timedelta(days=90) for c in r.RetentionClass})
    )
    snapshot = [
        r.Record(
            f"devices-{i}",
            SYNTHETIC_TENANT,
            r.RetentionClass.RAW_DATA,
            datetime(2026, 2, 1, tzinfo=timezone.utc),
            hashlib.sha256(f"devices-{i}".encode()).hexdigest(),
            device_id=f"devices-{i}",
        )
        for i in range(5)
    ]
    for rec in snapshot:
        engine.add(rec)
    # Revoke consent for devices-0 and devices-1; place legal hold on devices-1.
    engine.set_consent(r.Consent(SYNTHETIC_TENANT, "devices-0", clock.now()))
    engine.set_consent(r.Consent(SYNTHETIC_TENANT, "devices-1", clock.now()))
    engine.place_hold(r.LegalHold("hold-consent-override", SYNTHETIC_TENANT, "record", "devices-1", clock.now()))
    engine.sweep(dry_run=False)

    target = _make_target()
    report = rp.run_drill(plan, manifest, data, target, engine=engine, snapshot_records=snapshot)
    assert report.promotable is True
    assert list(report.reconciliation.removed) == ["devices-0"]
    assert list(report.reconciliation.held) == ["devices-1"]
    assert list(report.reconciliation.kept) == ["devices-2", "devices-3", "devices-4"]
    assert target.present_records(["devices-0"]) == set()
    assert target.present_records(["devices-1", "devices-2", "devices-3", "devices-4"]) == {
        "devices-1",
        "devices-2",
        "devices-3",
        "devices-4",
    }
    # Catalog tables stay strictly unaltered.
    assert target.row_counts()["hardware_catalog.products"] == 5
    assert target.row_counts()["software_catalog.software_products"] == 5

    # Missing table at integrity gate fails closed.
    target_missing_digest = _make_target()
    orig_digests = target_missing_digest.table_digests
    target_missing_digest.table_digests = lambda: {
        k: v for k, v in orig_digests().items() if k != "hardware_catalog.products"
    }
    r_missing = rp.run_drill(plan, manifest, data, target_missing_digest, engine=engine, snapshot_records=snapshot)
    _assert_fail_closed(r_missing, "integrity", ["hardware_catalog.products: missing after restore"])


def test_invariant_pillar4_agreed_recovery_targets_verified_before_acceptance() -> None:
    """Invariant pillar 4: verify RTO/RPO measurement against targets and reject future points."""
    manifest, data = _dummy_backup()
    engine, snapshot = _engine_and_snapshot()

    # Exact RTO=120.0, RPO=86400.0 passes.
    plan_ok = copy.deepcopy(PLAN)
    plan_ok["drill_started_at"] = "2026-02-02T00:00:00+00:00"
    r_ok = rp.run_drill(
        plan_ok,
        manifest,
        data,
        _make_target(),
        engine=engine,
        snapshot_records=snapshot,
        clock=_SteppingClock(120.0),
    )
    assert r_ok.promotable is True
    assert r_ok.measured == {"rto_seconds": 120.0, "rpo_seconds": 86400.0}

    # Exceeding RTO by 0.001s fails recovery_targets.
    r_rto_fail = rp.run_drill(
        plan_ok,
        manifest,
        data,
        _make_target(),
        engine=engine,
        snapshot_records=snapshot,
        clock=_SteppingClock(120.001),
    )
    _assert_fail_closed(r_rto_fail, "recovery_targets", ["restore took 120.001 s, agreed RTO is 120 s"])

    # Exceeding RPO by 1s fails recovery_targets.
    plan_rpo_fail = copy.deepcopy(PLAN)
    plan_rpo_fail["drill_started_at"] = "2026-02-02T00:00:01+00:00"
    r_rpo_fail = rp.run_drill(
        plan_rpo_fail,
        manifest,
        data,
        _make_target(),
        engine=engine,
        snapshot_records=snapshot,
        clock=_SteppingClock(1.0),
    )
    _assert_fail_closed(r_rpo_fail, "recovery_targets", ["recovery point is 86401 s old, agreed RPO is 86400 s"])

    # Future recovery point fails recovery_targets.
    plan_future = copy.deepcopy(PLAN)
    plan_future["drill_started_at"] = "2026-01-31T23:59:59+00:00"
    r_future = rp.run_drill(
        plan_future,
        manifest,
        data,
        _make_target(),
        engine=engine,
        snapshot_records=snapshot,
        clock=_SteppingClock(1.0),
    )
    _assert_fail_closed(r_future, "recovery_targets", ["recovery point is in the future"])


# --- 5. All ST01 negative controls & offline PostgresTarget/run_live ------


@pytest.mark.parametrize("control", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_st01_all_negative_controls_verified(control: dict[str, Any]) -> None:
    """Execute all 32 ST01 negative controls (NC-RP-001..NC-RP-032) against parent T01."""
    kind = control["kind"]
    exp = control["expect"]
    manifest, data = _dummy_backup()
    plan = copy.deepcopy(PLAN)
    plan["drill_started_at"] = T_DRILL
    engine, snapshot = _engine_and_snapshot()

    if kind == "plan_validation":
        scenario = control["scenario"]
        if scenario == "missing_required_plan_key":
            plan.pop(control["omitted_key"])
        elif scenario in ("non_positive_rto", "negative_rpo"):
            plan["recovery_targets"] = control["recovery_targets"]
        elif scenario == "wrong_expected_schemas":
            plan["expected_schemas"] = control["expected_schemas"]
        else:
            pytest.fail(f"Unhandled plan_validation scenario: {scenario!r}")

        target = _make_target()
        report = rp.run_drill(plan, manifest, data, target, engine=engine, snapshot_records=snapshot)
        _assert_fail_closed(report, exp["failed_gate"], [exp["problem_substring"]])
        assert target.table_count() == exp["table_count"]

    elif kind == "manifest_validation":
        scenario = control["scenario"]
        if scenario == "secret_in_manifest":
            secret_key = "".join(["api", "_", "key"])
            manifest = copy.deepcopy(manifest)
            manifest["note_synthetic"] = {secret_key: "fake-example-placeholder-value"}
        elif scenario == "missing_snapshot_at":
            manifest = copy.deepcopy(manifest)
            manifest["recovery_point"] = control["recovery_point"]
        else:
            pytest.fail(f"Unhandled manifest_validation scenario: {scenario!r}")

        target = _make_target()
        report = rp.run_drill(plan, manifest, data, target, engine=engine, snapshot_records=snapshot)
        _assert_fail_closed(report, exp["failed_gate"], [exp["problem_substring"]])
        assert target.table_count() == exp["table_count"]

    elif kind == "corrupt_archive":
        scenario = control["scenario"]
        if scenario == "truncated_archive":
            corrupt = data[: -control["truncate_bytes"]]
        elif scenario == "bit_flipped_archive":
            buf = bytearray(data)
            buf[control["flip_offset"]] ^= 0xFF
            corrupt = bytes(buf)
        else:
            pytest.fail(f"Unhandled corrupt_archive scenario: {scenario!r}")

        target = _make_target()
        report = rp.run_drill(plan, manifest, corrupt, target, engine=engine, snapshot_records=snapshot)
        _assert_fail_closed(report, exp["failed_gate"], exp["problem_substrings"])
        assert target.table_count() == exp["table_count"]

    elif kind == "isolated_target":
        scenario = control["scenario"]
        if scenario == "production_environment_refused":
            target = _make_target(name=control["target_name"], environment=control["environment"])
            report = rp.run_drill(plan, manifest, data, target, engine=engine, snapshot_records=snapshot)
            _assert_fail_closed(report, exp["failed_gate"], [exp["problem_substring"]])
            assert target.table_count() == exp["table_count"]
        elif scenario == "invalid_target_names_refused":
            for bad_name in control["bad_names"]:
                target = _make_target(name=bad_name, environment=control["environment"])
                report = rp.run_drill(plan, manifest, data, target, engine=engine, snapshot_records=snapshot)
                _assert_fail_closed(report, exp["failed_gate"], [exp["problem_substring"]])
                assert target.table_count() == 0
        else:
            pytest.fail(f"Unhandled isolated_target scenario: {scenario!r}")

    elif kind == "missing_migration":
        scenario = control["scenario"]
        if scenario == "missing_pre_load_extension":
            target = _make_target(
                extensions=[e for e in PLAN["required_extensions"] if e != control["omit_extension"]]
            )
            substrings = [exp["problem_substring"]]
        elif scenario == "missing_multiple_pre_load_roles":
            omitted = set(control["omit_roles"])
            target = _make_target(roles=[r for r in PLAN["required_roles"] if r not in omitted])
            substrings = exp["problems"]
        elif scenario == "missing_post_load_event_trigger":
            target = _make_target(post_load=control["post_load_objects"])
            substrings = [exp["problem_substring"]]
        else:
            pytest.fail(f"Unhandled missing_migration scenario: {scenario!r}")

        report = rp.run_drill(plan, manifest, data, target, engine=engine, snapshot_records=snapshot)
        _assert_fail_closed(report, exp["failed_gate"], substrings)
        if "table_count" in exp:
            assert target.table_count() == exp["table_count"]

    elif kind == "load_failure":
        bad_bytes = b"\xff\xfe\x00\x01synthetic-invalid-utf8"
        manifest = copy.deepcopy(manifest)
        manifest["artifact"] = {"bytes": len(bad_bytes), "sha256": bs.sha256_bytes(bad_bytes)}
        target = _make_target()
        report = rp.run_drill(plan, manifest, bad_bytes, target, engine=engine, snapshot_records=snapshot)
        _assert_fail_closed(report, exp["failed_gate"], [exp["problem_substring"]])

    elif kind == "post_load_gate":
        scenario = control["scenario"]
        target = _make_target()
        hooks: dict[str, Any] = {}

        if scenario in ("unexpected_extra_table_in_schema", "extra_row_inserted_after_load"):
            hooks = {"schema_counts": lambda t: t.db.execute(control["sql"])}
        elif scenario == "sqlite_integrity_check_failure":
            target.integrity_problems = lambda: [control["integrity_problem"]]
        elif scenario == "unlisted_table_digest_at_integrity":
            orig_digests = target.table_digests

            def _with_extra_digest() -> dict[str, str]:
                digests = orig_digests()
                digests[control["extra_digest_table"]] = bs.sha256_bytes(b"synthetic-extra")
                return digests

            target.table_digests = _with_extra_digest
        elif scenario == "plan_missing_expected_grants":
            plan.pop("expected_grants", None)
        elif scenario == "missing_expected_grant":
            omit = tuple(control["omit_grant"])
            target = _make_target(grants=[g for g in PLAN["expected_grants"] if tuple(g) != omit])
        elif scenario == "tombstoned_record_not_deleted":
            target.delete_records = lambda _ids: None
        elif scenario == "recovery_point_in_future":
            plan["drill_started_at"] = control["drill_started_at"]
        elif scenario == "crashing_pre_load_check_fails_closed":

            def _crash() -> set[str]:
                raise RuntimeError(control["error_message"])

            setattr(target, control["crash_method"], _crash)
        else:
            pytest.fail(f"Unhandled post_load_gate scenario: {scenario!r}")

        report = rp.run_drill(plan, manifest, data, target, engine=engine, snapshot_records=snapshot, hooks=hooks)
        expected_subs = exp.get("problem_substrings") or [exp["problem_substring"]]
        _assert_fail_closed(report, exp["failed_gate"], expected_subs)

    elif kind == "receipt_validation":
        scenario = control["scenario"]
        report = rp.run_drill(plan, manifest, data, _make_target(), engine=engine, snapshot_records=snapshot)
        receipt = copy.deepcopy(report.receipt)
        if scenario == "receipt_manifest_hash_mismatch":
            other_manifest = dict(manifest, backup_id="uad-backup-other-synthetic")
            problems = bs.validate_receipt(receipt, other_manifest)
        elif scenario == "receipt_promotable_with_failed_check":
            receipt["checks"][0]["outcome"] = "fail"
            receipt["promotable"] = True
            problems = bs.validate_receipt(receipt, manifest)
        elif scenario == "receipt_empty_checks":
            receipt["checks"] = []
            problems = bs.validate_receipt(receipt, manifest)
        elif scenario == "receipt_with_secret_field":
            secret_key = "".join(["access", "_", "token"])
            receipt[secret_key] = "fake-example-token-placeholder"
            problems = bs.validate_receipt(receipt, manifest)
        else:
            pytest.fail(f"Unhandled receipt_validation scenario: {scenario!r}")

        assert any(exp["problem_substring"] in p for p in problems), problems

    elif kind == "postgres_target_adapter":
        db = _FakePostgresAdminDB({"NOT k.convalidated": control["constraint_row"] + "\n"})
        pg_target = live.PostgresTarget(db, "uad_restore_test_pg_bad_constraint")
        problems = pg_target.integrity_problems()
        assert problems == [exp["problem_substring"]]

    elif kind == "module_mutation":
        source = MODULE_PATH.read_text(encoding="utf-8")
        old_snippet = control["old_snippet"]
        new_snippet = control["new_snippet"]
        assert source.count(old_snippet) == 1, control["control_id"]
        mutant = _load_module(
            f"rp_st02_mutant_{control['control_id'].lower().replace('-', '_')}",
            MODULE_PATH,
            source=source.replace(old_snippet, new_snippet),
        )
        broken = exp["broken_invariant"]
        if broken == "fail_closed_gate_stop":
            report = mutant.run_drill(**_baseline_kwargs("corrupt-archive", mod=mutant))
            assert report.gates["isolated_target"] != [mutant.NOT_RUN]
        elif broken == "isolated_target_name_guard":
            report = mutant.run_drill(**_baseline_kwargs("target-not-disposable", mod=mutant))
            assert report.failed_gate() is None
        elif broken == "corrupt_archive_gate":
            report = mutant.run_drill(**_baseline_kwargs("corrupt-archive", mod=mutant))
            assert report.failed_gate() != "artifact_checksum"
        elif broken == "future_recovery_point_rejected":
            kwargs = _baseline_kwargs("clean-drill", mod=mutant)
            kwargs["plan"]["drill_started_at"] = "2026-01-31T23:59:00+00:00"
            report = mutant.run_drill(**kwargs)
            assert report.failed_gate() is None
        else:
            pytest.fail(f"Unhandled broken_invariant: {broken!r}")

    else:
        pytest.fail(f"Unsupported negative control kind: {kind!r}")


def test_postgres_target_and_offline_run_live_five_drills(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Exercise PostgresTarget and all 5 verify_db_restore_procedure.run_live drills offline."""
    admin = _OfflinePostgresAdmin()
    logs: list[str] = []

    with unittest.mock.patch.object(live.backup_live, "pg_dump", side_effect=admin.dump_source):
        results = live.run_live(admin, log=logs.append)

    assert set(results) == {"clean", "corrupt", "nopost", "tamper", "drift"}
    assert results["clean"].promotable is True
    assert {label: r.failed_gate() for label, r in results.items()} == {
        "clean": None,
        "corrupt": "artifact_checksum",
        "nopost": "prerequisites_post_load",
        "tamper": "integrity",
        "drift": "role_mappings",
    }
    assert any("PASS clean drill" in line for line in logs)
    assert any("PASS corrupt archive" in line for line in logs)
    assert any("PASS missing migration" in line for line in logs)
    assert any("PASS integrity" in line for line in logs)
    assert any("PASS role mappings" in line for line in logs)

    # Verify finally cleanup dropped all scratch databases and uad_% roles.
    assert admin.databases == {}
    assert admin.roles == set()
    assert any(cmd.startswith("DROP DATABASE IF EXISTS") for cmd in admin.commands)

    # Verify live.main() skips with exit code 2 when no disposable PG env is configured.
    monkeypatch.delenv("UAD_TEST_PG_CONTAINER", raising=False)
    monkeypatch.delenv("UAD_TEST_PG_DSN", raising=False)
    assert live.main() == 2
    assert "SKIP: set UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN" in capsys.readouterr().out


# --- 6. Scoped verification report & explicit unexercised capabilities ----


def build_contract_verification_report() -> dict[str, Any]:
    """Build deterministic scoped verification report for UAD-E14-WP16-T01-ST02 (#1104)."""
    clean_report = rp.run_drill(**_baseline_kwargs("clean-drill"))
    admin = _OfflinePostgresAdmin()
    live_logs: list[str] = []
    with unittest.mock.patch.object(live.backup_live, "pg_dump", side_effect=admin.dump_source):
        live_results = live.run_live(admin, log=live_logs.append)

    return {
        "issue": ISSUE_NUMBER,
        "work_item": WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "contract": CONTRACT_NAME,
        "contract_version": CONTRACT_VERSION,
        "invariant": PACKAGE_INVARIANT,
        "command": (
            "PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q "
            "tests/contracts/test_e14_wp16_st02_restore_procedures_contract.py"
        ),
        "expected_exit_code": 0,
        "offline_only": True,
        "live_network_used": False,
        "live_postgresql_used": False,
        "gates_verified": list(rp.GATES),
        "baseline_scenarios_verified": len(CASES_DATA["scenarios"]),
        "additive_cases_verified": len(ADDITIVE_CASES),
        "negative_controls_verified": len(CONTROLS),
        "clean_drill_promotable": clean_report.promotable,
        "clean_drill_measured": clean_report.measured,
        "clean_drill_reconciliation": clean_report.receipt["restore_reconciliation"],
        "live_drill_mirror_outcomes": {k: v.failed_gate() for k, v in live_results.items()},
        "live_logs": live_logs,
        "unexercised_capabilities": collect_unexercised_capabilities(),
    }


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    """Record explicit unexercised capabilities and verify the scoped report."""
    report = build_contract_verification_report()

    assert report["issue"] == 1104
    assert report["work_item"] == "UAD-E14-WP16-T01-ST02"
    assert report["parent_issue"] == 1083
    assert report["sibling_issue"] == 1103
    assert report["contract"] == "uad.e14.restore.procedure"
    assert report["contract_version"] == "1.0.0"
    assert report["invariant"] == PACKAGE_INVARIANT
    assert report["expected_exit_code"] == 0
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_postgresql_used"] is False
    assert report["gates_verified"] == list(rp.GATES)
    assert report["baseline_scenarios_verified"] == 14
    assert report["additive_cases_verified"] == 4
    assert report["negative_controls_verified"] == 32
    assert report["clean_drill_promotable"] is True
    assert report["clean_drill_measured"]["rpo_seconds"] == 21600
    assert report["clean_drill_reconciliation"] == {
        "at": "2026-03-05T00:00:00+00:00",
        "kept": 2,
        "removed": 2,
        "held": 1,
    }
    assert report["live_drill_mirror_outcomes"] == {
        "clean": None,
        "corrupt": "artifact_checksum",
        "nopost": "prerequisites_post_load",
        "tamper": "integrity",
        "drift": "role_mappings",
    }

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES) == 4
    for item in unexercised:
        assert item["capability_id"].startswith("UNEXERCISED-")
        assert item["area"]
        assert item["detail"]
        ref_path = ROOT / item["evidence_ref"]
        assert ref_path.is_file(), item["evidence_ref"]
        assert item["contract_keyword"] in ref_path.read_text(encoding="utf-8"), item["capability_id"]
