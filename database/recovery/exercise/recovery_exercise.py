"""Disaster recovery decision tree and exercise receipts (UAD-E14-WP17-T01, #1084).

Contract: docs/architecture/contracts/e14-17-recovery-exercise.md.
Standard library only (Python 3.12+). Builds on #1083
(database/restore/procedure/: the restore drill and its gates) and #1082
(database/backup/strategy/: manifests, receipts, secret scanner).

decide() is deterministic: the same drill report and incident facts always give
the same disposition through the same rule. It never promotes anything.
Every disposition blocks promotion; an eligible recovery still waits for an
approval by the rollback authority, who is not the operator, and the
pre-incident rollback target must be retained. There is no failover on real
systems: the lost-node simulation runs on local SQLite files only.
"""
from dataclasses import dataclass, field
from datetime import datetime
import importlib.util
import json
from pathlib import Path
import sqlite3

ROOT = Path(__file__).resolve().parents[3]


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


restore = _load("restore_procedure", "database/restore/procedure/restore_procedure.py")
backup = restore.backup

ROLLBACK_AUTHORITY = "rollback_authority"
DISPOSITIONS = ("restore_from_previous_backup", "stop_unsafe_target", "apply_migrations_and_redrill",
                "hold_until_reconciled", "escalate_rpo_breach", "escalate_rto_breach", "eligible_pending_approval")


@dataclass(frozen=True)
class Incident:
    incident_id: str
    kind: str                      # lost_node, corrupt_backup, partial_wal, schema_drift, ...
    occurred_at: str               # ISO time the primary was lost
    requested_rto_seconds: float
    requested_rpo_seconds: float
    rollback_target: str | None    # reference to the retained pre-incident state
    operator: str


@dataclass
class Decision:
    incident_id: str
    disposition: str
    rule: str
    path: list                     # [(rule, "matched" | "passed")]
    comparison: dict               # requested vs measured RPO/RTO
    promotion_blocked: bool = True
    requires_approval_from: str = ROLLBACK_AUTHORITY
    rollback: dict = field(default_factory=dict)
    approval: dict | None = None


def _failed(report, *gates):
    """Gates that ran and failed. A gate recorded as not run (after an earlier failure) is not a failure."""
    return [g for g in gates if report["gates"].get(g) and report["gates"][g] != [restore.NOT_RUN]]


def decide(incident, report, wal=None):
    """report: {"gates": {gate: problems}, "measured": {...}, "reconciled": bool}
    wal: {"complete": bool, "achieved_point": ISO time} for point-in-time recovery, or None.
    Rules run in a fixed order; the first match decides."""
    measured_rto = report["measured"].get("rto_seconds")
    achieved = (wal or {}).get("achieved_point") or report.get("recovery_point")
    measured_rpo = None
    if achieved:
        measured_rpo = (datetime.fromisoformat(incident.occurred_at) - datetime.fromisoformat(achieved)).total_seconds()
    comparison = {"requested_rto_seconds": incident.requested_rto_seconds, "measured_rto_seconds": measured_rto,
                  "requested_rpo_seconds": incident.requested_rpo_seconds, "measured_rpo_seconds": measured_rpo}
    rules = [
        ("backup_unusable", lambda: _failed(report, "manifest_valid", "artifact_checksum"), "restore_from_previous_backup"),
        ("unsafe_target", lambda: _failed(report, "isolated_target"), "stop_unsafe_target"),
        ("schema_drift", lambda: _failed(report, "prerequisites_pre_load", "prerequisites_post_load", "schema_counts",
                                         "role_mappings"), "apply_migrations_and_redrill"),
        ("integrity_failure", lambda: _failed(report, "load", "integrity"), "restore_from_previous_backup"),
        ("reconciliation_incomplete", lambda: _failed(report, "reconciliation") or not report.get("reconciled"),
         "hold_until_reconciled"),
        ("wal_gap_beyond_rpo", lambda: wal is not None and not wal["complete"] and
         (measured_rpo is None or measured_rpo > incident.requested_rpo_seconds), "escalate_rpo_breach"),
        ("rpo_breach", lambda: measured_rpo is None or measured_rpo > incident.requested_rpo_seconds, "escalate_rpo_breach"),
        ("rto_breach", lambda: measured_rto is None or measured_rto > incident.requested_rto_seconds, "escalate_rto_breach"),
    ]
    path = []
    for name, matches, disposition in rules:
        if matches():
            path.append((name, "matched"))
            return _decision(incident, disposition, name, path, comparison)
        path.append((name, "passed"))
    return _decision(incident, "eligible_pending_approval", "all_checks_passed", path, comparison)


def _decision(incident, disposition, rule, path, comparison):
    return Decision(incident.incident_id, disposition, rule, path, comparison,
                    rollback={"retain": incident.rollback_target, "authority": ROLLBACK_AUTHORITY})


def validate_decision(decision):
    problems = []
    if decision.disposition not in DISPOSITIONS:
        problems.append(f"unknown disposition {decision.disposition}")
    if not decision.rollback.get("retain"):
        problems.append("no rollback target retained: the pre-incident state must be kept until the authority decides")
    if decision.requires_approval_from != ROLLBACK_AUTHORITY:
        problems.append("approval must come from the rollback authority")
    if decision.approval is None and not decision.promotion_blocked:
        problems.append("promotion unblocked without an approval")
    return problems


def approve(decision, approver, approver_role, operator, at):
    """Record the rollback authority's approval. Refuses blocked dispositions and self-approval."""
    if decision.disposition != "eligible_pending_approval":
        raise PermissionError(f"refused: disposition {decision.disposition} blocks promotion")
    if approver_role != ROLLBACK_AUTHORITY:
        raise PermissionError("refused: only the rollback authority may approve")
    if approver == operator:
        raise PermissionError("refused: the operator cannot approve their own recovery")
    if not decision.rollback.get("retain"):
        raise PermissionError("refused: no retained rollback target")
    decision.approval = {"approver": approver, "role": approver_role, "at": at}
    decision.promotion_blocked = False
    return decision


def drill_facts(report, recovery_point):
    """Facts for decide() from a #1083 DrillReport."""
    return {"gates": dict(report.gates), "measured": dict(report.measured),
            "reconciled": report.reconciliation is not None, "recovery_point": recovery_point}


def exercise_receipt(incident, decision, drill_receipt, exercise_type, at):
    """Secret-free receipt of one exercise, bound to the drill receipt by digest."""
    receipt = {
        "receipt_version": "1.0.0", "exercise_type": exercise_type, "incident_id": incident.incident_id,
        "incident_kind": incident.kind, "recorded_at": at,
        "drill_receipt_sha256": backup.canonical_sha256(drill_receipt) if drill_receipt else None,
        "decision": {"disposition": decision.disposition, "rule": decision.rule,
                     "path": [list(step) for step in decision.path], "promotion_blocked": decision.promotion_blocked,
                     "requires_approval_from": decision.requires_approval_from, "approval": decision.approval},
        "comparison": decision.comparison, "rollback": decision.rollback,
        "no_real_failover": True,
    }
    return receipt


def validate_exercise_receipt(receipt, drill_receipt=None):
    problems = [f"secret: {f}" for f in backup.find_secrets(receipt)]
    if receipt.get("no_real_failover") is not True:
        problems.append("an exercise receipt must state no_real_failover: true")
    if drill_receipt is not None and receipt.get("drill_receipt_sha256") != backup.canonical_sha256(drill_receipt):
        problems.append("receipt is not bound to this drill receipt")
    d = receipt.get("decision", {})
    if not d.get("promotion_blocked") and not d.get("approval"):
        problems.append("promotion unblocked without an approval")
    if not receipt.get("rollback", {}).get("retain"):
        problems.append("no rollback target retained")
    for key in ("requested_rto_seconds", "measured_rto_seconds", "requested_rpo_seconds", "measured_rpo_seconds"):
        if key not in receipt.get("comparison", {}):
            problems.append(f"comparison lacks {key}")
    return problems


# ---------------------------------------------------------------------------
# Offline local lost-node simulation (SQLite files only; no real failover)
# ---------------------------------------------------------------------------
class LocalNode:
    """A local primary: the #1082 dummy schema in a SQLite file, plus WAL-like change segments."""

    def __init__(self, path):
        self.path = Path(path)
        db = backup.dummy_database()
        disk = sqlite3.connect(self.path)
        db.backup(disk)
        disk.close()
        self.segments = []

    def connect(self):
        return sqlite3.connect(self.path)

    def base_backup(self, snapshot_at):
        db = self.connect()
        data = backup.dummy_dump(db)
        tables = [{"schema": n.split(".")[0], "table": n.split(".")[1],
                   "rows": db.execute(f"SELECT count(*) FROM {n.replace('.', '__')}").fetchone()[0], "sha256": d}
                  for n, d in sorted(backup.dummy_table_digests(db).items())]
        db.close()
        manifest = backup.build_manifest(f"uad-backup-sim-{snapshot_at[:10]}", "local_test", snapshot_at, "sqlite-sim",
                                         "logical_dump", {"snapshot_at": snapshot_at}, tables, data,
                                         {"encrypted": False, "reason": "offline lost-node simulation; never stored"})
        return manifest, data

    def write(self, seq, at, statements):
        db = self.connect()
        db.executescript("BEGIN;\n" + "\n".join(statements) + "\nCOMMIT;")
        db.close()
        self.segments.append({"seq": seq, "at": at, "statements": list(statements)})

    def lose(self):
        """The node is lost: its data file is gone. Archived segments and backups remain."""
        self.path.unlink()


def replay(target, segments, start_point):
    """Replay archived segments in sequence up to the first gap. Returns WAL facts for decide()."""
    expected, achieved = 1, start_point
    applied = []
    for segment in sorted(segments, key=lambda s: s["seq"]):
        if segment["seq"] != expected:
            break
        target.db.executescript("BEGIN;\n" + "\n".join(segment["statements"]) + "\nCOMMIT;")
        achieved, expected = segment["at"], expected + 1
        applied.append(segment["seq"])
    complete = len(applied) == len(segments) and (not segments or applied[-1] == max(s["seq"] for s in segments))
    return {"complete": complete, "achieved_point": achieved, "applied": applied}


def load_json(path):
    return json.loads(Path(path).read_text())
