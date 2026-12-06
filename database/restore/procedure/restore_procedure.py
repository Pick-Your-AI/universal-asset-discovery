"""Disposable restore drill with fail-closed gates (UAD-E14-WP16-T01, #1083).

Contract: docs/architecture/contracts/e14-16-restore-procedure.md.
Standard library only (Python 3.12+). Builds on #1082
(database/backup/strategy/backup_strategy.py: manifest, checksum, table
digests, receipt) and #1081 (database/retention/: restore reconciliation).

A drill restores a backup artifact into an isolated, empty target and runs
gates in a fixed order. The first failing gate stops the drill: every later
gate is recorded as not run, and the receipt is never promotable. A target is
any object with the methods of the Target protocol below; SqliteTarget serves
the offline tests and PostgresTarget (verify_db_restore_procedure.py) the live
drill. Only targets named uad_restore_test_* in the local_test environment
are accepted: this module never restores into a real database.
"""
from dataclasses import dataclass, field
from datetime import datetime, timezone
import importlib.util
from pathlib import Path
import re
import sqlite3
import time

ROOT = Path(__file__).resolve().parents[3]
TARGET_NAME = re.compile(r"^uad_restore_test_[a-z0-9_]+$")
GATES = ("manifest_valid", "artifact_checksum", "isolated_target", "prerequisites_pre_load", "load",
         "prerequisites_post_load", "schema_counts", "integrity", "role_mappings", "reconciliation",
         "recovery_targets")
NOT_RUN = "not run: an earlier gate failed"


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


backup = _load("backup_strategy", "database/backup/strategy/backup_strategy.py")
retention = backup.retention


@dataclass
class DrillReport:
    gates: dict = field(default_factory=dict)   # gate -> list of problems ([] = pass)
    measured: dict = field(default_factory=dict)
    reconciliation: object = None
    receipt: dict = None

    @property
    def promotable(self):
        return all(self.gates.get(g) == [] for g in GATES)

    def failed_gate(self):
        return next((g for g in GATES if self.gates.get(g)), None)


def validate_plan(plan):
    """A restore plan states prerequisites and the agreed recovery targets."""
    problems = []
    for key in ("required_roles", "required_extensions", "post_load_objects", "recovery_targets", "expected_schemas"):
        if key not in plan:
            problems.append(f"plan lacks {key}")
    targets = plan.get("recovery_targets", {})
    for key in ("rto_seconds", "rpo_seconds"):
        if not isinstance(targets.get(key), (int, float)) or targets.get(key) <= 0:
            problems.append(f"recovery_targets.{key} must be a positive number")
    if tuple(plan.get("expected_schemas", ())) != backup.SCHEMAS:
        problems.append(f"expected_schemas must be {list(backup.SCHEMAS)}")
    return problems


def run_drill(plan, manifest, data, target, engine=None, snapshot_records=(), clock=None, hooks=None):
    """Run every gate in order; stop at the first failure. Returns a DrillReport.

    engine/snapshot_records: a #1081 RetentionEngine and the restored records to
    reconcile (optional; without them the reconciliation gate checks nothing).
    hooks: {gate_name: callable(target)} run just before that gate (used by tests
    to simulate tampering or drift after the load).
    """
    clock = clock or time.monotonic
    hooks = hooks or {}
    report = DrillReport()
    failed = False

    def gate(name, check):
        nonlocal failed
        if failed:
            report.gates[name] = [NOT_RUN]
            return
        if name in hooks:
            hooks[name](target)
        try:
            problems = check()
        except Exception as error:  # a crashing check fails closed
            problems = [f"{type(error).__name__}: {str(error).splitlines()[0][:300]}"]
        report.gates[name] = problems
        failed = failed or bool(problems)

    gate("manifest_valid", lambda: backup.validate_manifest(manifest) + validate_plan(plan))
    gate("artifact_checksum", lambda: backup.verify_artifact(manifest, data))
    gate("isolated_target", lambda: _isolated(target))
    gate("prerequisites_pre_load", lambda: _missing(plan["required_roles"], target.roles(), "role")
         + _missing(plan["required_extensions"], target.extensions(), "extension"))
    started = clock()

    def load():
        target.load(data)
        report.measured["rto_seconds"] = round(clock() - started, 3)
        return []
    gate("load", load)
    gate("prerequisites_post_load", lambda: _missing(plan["post_load_objects"], target.post_load_objects(),
                                                     "post-load migration object"))
    gate("schema_counts", lambda: _counts(manifest, target))
    gate("integrity", lambda: backup.verify_tables(manifest, target.table_digests()) + target.integrity_problems())
    gate("role_mappings", lambda: _grant_drift(plan.get("expected_grants"), target.grants()))
    gate("reconciliation", lambda: _reconcile(report, manifest, target, engine, snapshot_records))
    gate("recovery_targets", lambda: _recovery_targets(plan, manifest, report))

    checks = {name: report.gates[name] for name in GATES}
    report.receipt = backup.build_receipt(manifest, checks, report.reconciliation, backup.now_iso())
    report.receipt["drill"] = {"failed_gate": report.failed_gate(), "measured": report.measured,
                               "recovery_targets": plan.get("recovery_targets")}
    return report


def _isolated(target):
    problems = []
    if target.environment != "local_test" or not TARGET_NAME.fullmatch(target.name):
        problems.append("refused: only local_test targets named uad_restore_test_* may be restored into")
    elif target.table_count() != 0:
        problems.append(f"target {target.name} is not empty ({target.table_count()} tables in the three schemas)")
    return problems


def _missing(required, present, kind):
    return [f"missing {kind}: {name}" for name in sorted(set(required) - set(present))]


def _counts(manifest, target):
    problems = []
    expected_tables = {}
    for t in manifest["coverage"]["tables"]:
        expected_tables.setdefault(t["schema"], 0)
        expected_tables[t["schema"]] += 1
    got_tables = target.tables_per_schema()
    for schema in backup.SCHEMAS:
        if got_tables.get(schema, 0) != expected_tables.get(schema, 0):
            problems.append(f"{schema}: {got_tables.get(schema, 0)} tables restored, manifest has {expected_tables.get(schema, 0)}")
    rows = target.row_counts()
    for t in manifest["coverage"]["tables"]:
        name = f"{t['schema']}.{t['table']}"
        if rows.get(name) != t["rows"]:
            problems.append(f"{name}: {rows.get(name)} rows restored, manifest has {t['rows']}")
    return problems


def _grant_drift(expected, actual):
    if expected is None:
        return ["plan has no expected_grants to compare role mappings with"]
    expected, actual = set(map(tuple, expected)), set(map(tuple, actual))
    return ([f"missing grant {' '.join(g)}" for g in sorted(expected - actual)]
            + [f"unexpected grant {' '.join(g)}" for g in sorted(actual - expected)])


def _reconcile(report, manifest, target, engine, snapshot_records):
    if engine is None:
        return []
    result = backup.reconcile(engine, manifest["backup_id"], list(snapshot_records))
    report.reconciliation = result
    target.delete_records(result.removed)
    problems = [f"removed record still present: {rid}" for rid in sorted(target.present_records(result.removed))]
    missing_held = set(result.held) - set(target.present_records(result.held))
    problems += [f"held record missing after reconciliation: {rid}" for rid in sorted(missing_held)]
    return problems


def _recovery_targets(plan, manifest, report):
    targets = plan["recovery_targets"]
    problems = []
    rto = report.measured.get("rto_seconds")
    if rto is None or rto > targets["rto_seconds"]:
        problems.append(f"restore took {rto} s, agreed RTO is {targets['rto_seconds']} s")
    point = manifest["recovery_point"].get("snapshot_at") or manifest["created_at"]
    as_of = datetime.fromisoformat(plan.get("drill_started_at") or backup.now_iso())
    rpo = (as_of - datetime.fromisoformat(point)).total_seconds()
    report.measured["rpo_seconds"] = round(rpo, 3)
    if rpo > targets["rpo_seconds"]:
        problems.append(f"recovery point is {rpo:.0f} s old, agreed RPO is {targets['rpo_seconds']} s")
    if rpo < 0:
        problems.append("recovery point is in the future")
    return problems


# ---------------------------------------------------------------------------
# Offline target: the #1082 SQLite dummy, with simulated roles and objects
# ---------------------------------------------------------------------------
class SqliteTarget:
    """Offline stand-in. Tables are named <schema>__<table> as in the #1082 dummy."""

    def __init__(self, name="uad_restore_test_offline", environment="local_test", roles=(), extensions=(),
                 post_load=(), grants=(), key_column="device_id", key_table="user_data__devices"):
        self.name, self.environment = name, environment
        self.db = sqlite3.connect(":memory:")
        self._roles, self._extensions = set(roles), set(extensions)
        self._post_load_after, self._post_load = set(post_load), set()
        self._grants = set(map(tuple, grants))
        self.key_column, self.key_table = key_column, key_table

    def roles(self):
        return self._roles

    def extensions(self):
        return self._extensions

    def post_load_objects(self):
        return self._post_load

    def table_count(self):
        return self.db.execute("SELECT count(*) FROM sqlite_master WHERE type = 'table'").fetchone()[0]

    def load(self, data):
        self.db.executescript(data.decode())  # the iterdump script is already one transaction
        self._post_load = set(self._post_load_after)  # the drill's post-load migration step

    def tables_per_schema(self):
        counts = {}
        for (name,) in self.db.execute("SELECT name FROM sqlite_master WHERE type = 'table'"):
            counts[name.split("__")[0]] = counts.get(name.split("__")[0], 0) + 1
        return counts

    def row_counts(self):
        return {name.replace("__", "."): self.db.execute(f"SELECT count(*) FROM {name}").fetchone()[0]
                for (name,) in self.db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}

    def table_digests(self):
        return backup.dummy_table_digests(self.db)

    def integrity_problems(self):
        result = self.db.execute("PRAGMA integrity_check").fetchone()[0]
        return [] if result == "ok" else [f"sqlite integrity_check: {result}"]

    def grants(self):
        return self._grants

    def delete_records(self, ids):
        self.db.executemany(f"DELETE FROM {self.key_table} WHERE {self.key_column} = ?", [(i,) for i in ids])

    def present_records(self, ids):
        return {row[0] for row in self.db.execute(
            f"SELECT {self.key_column} FROM {self.key_table} WHERE {self.key_column} IN ({','.join('?' * len(ids))})",
            list(ids))} if ids else set()


def now():
    return datetime.now(timezone.utc)
