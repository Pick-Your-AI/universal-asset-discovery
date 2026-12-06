"""Tests for the disaster recovery decision tree and exercises. Synthetic only; no real failover.

Offline tests always run: the tabletop incidents, the rollback-authority
controls, exercise receipts, and the local lost-node simulation on SQLite files
(clean recovery, corrupt newest backup with fallback, archive gap). The live
test feeds the real #1083 restore drills into the decision tree and runs only
when UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN is set; otherwise it is skipped.
"""
from datetime import datetime, timedelta, timezone
import importlib.util
import os
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
_spec = importlib.util.spec_from_file_location("recovery_exercise", HERE / "recovery_exercise.py")
rx = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rx)
rp, bs = rx.restore, rx.backup

FIXTURES = ROOT / "tests/fixtures/uad/e14/recovery/exercise"
TABLETOP = rx.load_json(FIXTURES / "tabletop.json")
SIM = rx.load_json(FIXTURES / "lost_node.json")
PLAN = rx.load_json(ROOT / "tests/fixtures/uad/e14/restore/procedure/plan.json")
CONTRACT = (ROOT / "docs/architecture/contracts/e14-17-recovery-exercise.md").read_text()
NOW = "2026-02-01T04:00:00+00:00"


def incident(spec, **over):
    fields = {k: spec[k] for k in ("occurred_at", "requested_rto_seconds", "requested_rpo_seconds", "rollback_target", "operator")}
    fields.update(over)
    return rx.Incident(spec.get("incident_id", "sim"), spec.get("kind", "lost_node"), **fields)


def tabletop_report(spec):
    r = spec["report"]
    gates = {g: (["synthetic failure"] if g in r["failing_gates"] else []) for g in rp.GATES}
    return {"gates": gates, "measured": {"rto_seconds": r["measured_rto_seconds"]},
            "reconciled": r["reconciled"], "recovery_point": r["recovery_point"]}


# --- tabletop ---------------------------------------------------------------------
@pytest.mark.parametrize("spec", TABLETOP["incidents"], ids=[i["incident_id"] for i in TABLETOP["incidents"]])
def test_tabletop_decisions(spec):
    decision = rx.decide(incident(spec), tabletop_report(spec), spec.get("wal"))
    assert (decision.disposition, decision.rule) == (spec["expect"]["disposition"], spec["expect"]["rule"])
    assert decision.promotion_blocked is True and decision.requires_approval_from == "rollback_authority"
    assert rx.validate_decision(decision) == []
    c = decision.comparison
    assert c["requested_rto_seconds"] == spec["requested_rto_seconds"] and c["requested_rpo_seconds"] == spec["requested_rpo_seconds"]


def test_tabletop_covers_every_failure_mode_and_disposition():
    kinds = {i["kind"] for i in TABLETOP["incidents"]}
    assert {"corrupt_backup", "partial_wal", "schema_drift", "missing_reconciliation", "legal_hold_lost",
            "rto_breach", "rpo_breach", "lost_node"} <= kinds
    assert {i["expect"]["disposition"] for i in TABLETOP["incidents"]} == set(rx.DISPOSITIONS)


def test_decisions_are_deterministic():
    for spec in TABLETOP["incidents"]:
        first = rx.decide(incident(spec), tabletop_report(spec), spec.get("wal"))
        second = rx.decide(incident(spec), tabletop_report(spec), spec.get("wal"))
        assert (first.disposition, first.rule, first.path, first.comparison) == \
               (second.disposition, second.rule, second.path, second.comparison)


@pytest.mark.parametrize("hook_gate, statement, rule", [
    ("integrity", "UPDATE hardware_catalog__products SET title = 'changed' WHERE rowid = 1", "integrity_failure"),
    ("schema_counts", "DELETE FROM software_catalog__software_products WHERE rowid = 1", "schema_drift"),
])
def test_real_drill_reports_with_not_run_gates_decide_by_the_gate_that_failed(tmp_path, hook_gate, statement, rule):
    """Gates after the failing one are 'not run'; they must not count as failures (regression from the live run)."""
    manifest, data, archive, _ = build_node(tmp_path)
    plan = dict(PLAN, drill_started_at=SIM["incident"]["occurred_at"])
    target = rp.SqliteTarget(name="uad_restore_test_hook", roles=PLAN["required_roles"],
                             extensions=PLAN["required_extensions"], post_load=PLAN["post_load_objects"],
                             grants=PLAN["expected_grants"])
    engine, snapshot = engine_for(manifest)
    report = rp.run_drill(plan, manifest, data, target, engine=engine, snapshot_records=snapshot, clock=counter(),
                          hooks={hook_gate: lambda t: t.db.execute(statement)})
    assert report.gates["role_mappings"] == [rp.NOT_RUN]
    decision = rx.decide(incident(SIM["incident"]), rx.drill_facts(report, manifest["recovery_point"]["snapshot_at"]))
    assert decision.rule == rule


# --- rollback authority ---------------------------------------------------------------
def eligible():
    spec = TABLETOP["incidents"][0]
    return incident(spec), rx.decide(incident(spec), tabletop_report(spec))


def test_only_a_different_rollback_authority_can_unblock_an_eligible_recovery():
    inc, decision = eligible()
    with pytest.raises(PermissionError, match="own recovery"):
        rx.approve(decision, inc.operator, "rollback_authority", inc.operator, NOW)
    with pytest.raises(PermissionError, match="only the rollback authority"):
        rx.approve(decision, "synthetic-sre-2", "operator", inc.operator, NOW)
    assert decision.promotion_blocked
    rx.approve(decision, "synthetic-owner-1", "rollback_authority", inc.operator, NOW)
    assert decision.promotion_blocked is False and decision.approval["approver"] == "synthetic-owner-1"
    assert rx.validate_decision(decision) == []


def test_blocked_dispositions_cannot_be_approved():
    for spec in TABLETOP["incidents"]:
        decision = rx.decide(incident(spec), tabletop_report(spec), spec.get("wal"))
        if decision.disposition != "eligible_pending_approval":
            with pytest.raises(PermissionError, match="blocks promotion"):
                rx.approve(decision, "synthetic-owner-1", "rollback_authority", spec["operator"], NOW)


def test_rollback_target_must_be_retained():
    spec = TABLETOP["incidents"][0]
    decision = rx.decide(incident(spec, rollback_target=None), tabletop_report(spec))
    assert any("no rollback target retained" in p for p in rx.validate_decision(decision))
    with pytest.raises(PermissionError, match="no retained rollback target"):
        rx.approve(decision, "synthetic-owner-1", "rollback_authority", spec["operator"], NOW)


# --- receipts -----------------------------------------------------------------------------
def test_exercise_receipt_compares_targets_and_is_secret_free():
    inc, decision = eligible()
    drill_receipt = {"receipt_version": "1.0.0", "backup_id": "synthetic"}
    receipt = rx.exercise_receipt(inc, decision, drill_receipt, "tabletop", NOW)
    assert rx.validate_exercise_receipt(receipt, drill_receipt) == []
    assert receipt["comparison"] == {"requested_rto_seconds": 900, "measured_rto_seconds": 300,
                                     "requested_rpo_seconds": 3600, "measured_rpo_seconds": 1800.0}
    leaked = dict(receipt, note="postgresql://ops:" + "synthetic-not-a-password" + "@db.invalid/uad")
    assert any("connection string" in p for p in rx.validate_exercise_receipt(leaked, drill_receipt))
    forged = dict(receipt, decision=dict(receipt["decision"], promotion_blocked=False))
    assert any("without an approval" in p for p in rx.validate_exercise_receipt(forged, drill_receipt))
    assert any("not bound" in p for p in rx.validate_exercise_receipt(receipt, {"other": 1}))
    assert any("no_real_failover" in p for p in rx.validate_exercise_receipt(dict(receipt, no_real_failover=False)))


# --- offline local lost-node simulation -------------------------------------------------------
def counter():
    state = {"t": 0.0}

    def tick():
        state["t"] += 1.0
        return state["t"]
    return tick


def engine_for(manifest):
    """A #1081 engine whose restored device records are all within policy (reconciliation runs, removes nothing)."""
    r = bs.retention
    tenant = "0d1a5d43-6c4e-4f41-9a55-1f6f0e5a0001"
    clock = r.VirtualClock(datetime(2026, 2, 1, 2, tzinfo=timezone.utc))
    engine = r.RetentionEngine(clock)
    engine.set_policy(r.TenantPolicy(tenant, {c: timedelta(days=30) for c in r.RetentionClass}))
    snapshot = [r.Record(f"devices-{i}", tenant, r.RetentionClass.RAW_DATA, datetime(2026, 1, 31, tzinfo=timezone.utc),
                         bs.sha256_bytes(f"devices-{i}".encode())) for i in range(5)]
    return engine, snapshot


def build_node(tmp_path, archive_seqs=(1, 2, 3)):
    node = rx.LocalNode(tmp_path / "primary.sqlite")
    manifest, data = node.base_backup(SIM["base_backup_at"])
    for segment in SIM["segments"]:
        node.write(segment["seq"], segment["at"], segment["statements"])
    archive = [s for s in node.segments if s["seq"] in archive_seqs]
    db = node.connect()
    pre_loss = bs.dummy_table_digests(db)
    db.close()
    node.lose()
    assert not node.path.exists()
    return manifest, data, archive, pre_loss


def recover(manifest, data, archive, label):
    plan = dict(PLAN, drill_started_at=SIM["incident"]["occurred_at"])
    target = rp.SqliteTarget(name=f"uad_restore_test_{label}", roles=PLAN["required_roles"],
                             extensions=PLAN["required_extensions"], post_load=PLAN["post_load_objects"],
                             grants=PLAN["expected_grants"])
    engine, snapshot = engine_for(manifest)
    report = rp.run_drill(plan, manifest, data, target, engine=engine, snapshot_records=snapshot, clock=counter())
    wal = rx.replay(target, archive, manifest["recovery_point"]["snapshot_at"]) if report.failed_gate() in (None, "recovery_targets") else None
    facts = rx.drill_facts(report, manifest["recovery_point"]["snapshot_at"])
    decision = rx.decide(incident(SIM["incident"]), facts, wal)
    return report, target, wal, decision


def test_lost_node_clean_recovery_matches_the_lost_state(tmp_path):
    manifest, data, archive, pre_loss = build_node(tmp_path)
    report, target, wal, decision = recover(manifest, data, archive, "clean")
    expect = SIM["expect"]["clean"]
    assert wal["complete"] and wal["applied"] == [1, 2, 3]
    assert decision.disposition == expect["disposition"] and decision.comparison["measured_rpo_seconds"] == expect["measured_rpo_seconds"]
    assert bs.dummy_table_digests(target.db) == pre_loss  # recovered node equals the lost node's last state
    receipt = rx.exercise_receipt(incident(SIM["incident"]), decision, report.receipt, "lost_node_simulation", NOW)
    assert rx.validate_exercise_receipt(receipt, report.receipt) == [] and receipt["decision"]["promotion_blocked"]


def test_lost_node_corrupt_newest_backup_falls_back_to_the_previous_one(tmp_path):
    node = rx.LocalNode(tmp_path / "primary.sqlite")
    older, older_data = node.base_backup(SIM["base_backup_at"])
    for segment in SIM["segments"]:
        node.write(segment["seq"], segment["at"], segment["statements"])
    newest, newest_data = node.base_backup("2026-02-01T01:05:00+00:00")
    corrupt = bytearray(newest_data)
    corrupt[30] ^= 1
    db = node.connect()
    pre_loss = bs.dummy_table_digests(db)
    db.close()
    archive = list(node.segments)
    node.lose()
    first = recover(newest, bytes(corrupt), [], "newest")[3]
    assert (first.disposition, first.rule) == ("restore_from_previous_backup", "backup_unusable")
    _, target, wal, second = recover(older, older_data, archive, "older")
    expect = SIM["expect"]["corrupt_newest_backup"]
    assert (first.disposition, second.disposition) == (expect["first"], expect["second"])
    assert wal["complete"] and bs.dummy_table_digests(target.db) == pre_loss


def test_lost_node_archive_gap_escalates_and_keeps_promotion_blocked(tmp_path):
    manifest, data, archive, pre_loss = build_node(tmp_path, archive_seqs=(1, 3))  # segment 2 never archived
    _, target, wal, decision = recover(manifest, data, archive, "gap")
    expect = SIM["expect"]["wal_gap"]
    assert wal["complete"] is False and wal["applied"] == expect["applied"]
    assert (decision.disposition, decision.rule) == (expect["disposition"], expect["rule"])
    assert decision.comparison["measured_rpo_seconds"] == expect["measured_rpo_seconds"]
    assert bs.dummy_table_digests(target.db) != pre_loss  # the lost writes are really missing
    with pytest.raises(PermissionError):
        rx.approve(decision, "synthetic-owner-1", "rollback_authority", SIM["incident"]["operator"], NOW)


# --- contract and repository hygiene --------------------------------------------------------------
def test_contract_states_mapping_rules_and_dispositions():
    assert "`db/recovery/exercise/`" in CONTRACT and "`database/recovery/exercise/`" in CONTRACT
    for name in (*rx.DISPOSITIONS, "backup_unusable", "wal_gap_beyond_rpo", "rpo_breach", "rto_breach",
                 "schema_drift", "reconciliation_incomplete", "rollback_authority"):
        assert f"`{name}`" in CONTRACT, name
    for spec in TABLETOP["incidents"]:
        assert f"`{spec['incident_id']}`" in CONTRACT, spec["incident_id"]


def test_no_real_failover_and_unique_module_names():
    code = (HERE / "recovery_exercise.py").read_text()
    for forbidden in ("pg_promote", "pg_ctl", "promote_trigger", "ALTER SYSTEM", "failover"):
        assert forbidden not in code.replace("no real failover", "").replace("no_real_failover", "").replace(
            "There is no failover on real", ""), forbidden
    assert not (ROOT / "db").exists()
    for name in ("recovery_exercise.py", "test_db_recovery_exercise.py"):
        found = [p for p in ROOT.rglob(name) if ".git" not in p.parts]
        assert found == [HERE / name], found


@pytest.mark.skipif(not (os.environ.get("UAD_TEST_PG_CONTAINER") or os.environ.get("UAD_TEST_PG_DSN")),
                    reason="live PostgreSQL not configured: set UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN")
def test_live_restore_drills_feed_the_decision_tree():
    spec = importlib.util.spec_from_file_location("verify_db_restore_procedure",
                                                  ROOT / "database/restore/procedure/verify_db_restore_procedure.py")
    live = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(live)
    results = live.run_live(live.base.admin_from_env(), log=lambda *_: None)
    dispositions = {}
    for label, report in results.items():
        occurred = report.receipt["verified_at"]
        rpo = report.measured.get("rpo_seconds")
        point = (datetime.fromisoformat(occurred) - timedelta(seconds=rpo)).isoformat() if rpo is not None else None
        inc = rx.Incident(f"live-{label}", "lost_node", occurred, 120, 86400,
                          "snapshot://synthetic/live-source", "synthetic-operator-1")
        decision = rx.decide(inc, rx.drill_facts(report, point))
        assert rx.validate_decision(decision) == [] and decision.promotion_blocked
        dispositions[label] = decision.disposition
    assert dispositions == {"clean": "eligible_pending_approval", "corrupt": "restore_from_previous_backup",
                            "nopost": "apply_migrations_and_redrill", "tamper": "restore_from_previous_backup",
                            "drift": "apply_migrations_and_redrill"}
