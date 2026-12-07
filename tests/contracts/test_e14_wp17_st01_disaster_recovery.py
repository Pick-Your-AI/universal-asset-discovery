"""Offline contract tests for UAD-E14-WP17-T01-ST01 (#1105).

Exercises every synthetic fixture scenario and negative control at
``tests/fixtures/uad/e14/recovery/exercise/`` against the parent T01 module
(``database/recovery/exercise/recovery_exercise.py``) and checked contract
(``docs/architecture/contracts/e14-17-recovery-exercise.md``), covering:
  - Deterministic disaster-recovery decision tree across all 12 tabletop
    incidents, rule precedence, exact RPO/RTO comparisons, and NOT_RUN gates
  - Rollback-authority separation-of-duties, promotion blocks, and retained
    rollback-target invariants
  - Secret-free exercise receipts bound to #1083 drill receipts by SHA-256
    with ``no_real_failover: true``
  - Offline local SQLite lost-node simulation (clean replay, corrupt newest
    backup fallback, and archive WAL gap) plus target-isolation negative controls

Python 3.12+ stdlib + pytest only, 100% offline, synthetic data only.
"""
from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone
import importlib.util
import json
from pathlib import Path
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
T01_DIR = ROOT / "database" / "recovery" / "exercise"
MODULE_PATH = T01_DIR / "recovery_exercise.py"
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e14" / "recovery" / "exercise"
TABLETOP_PATH = FIXTURE_DIR / "tabletop.json"
LOST_NODE_PATH = FIXTURE_DIR / "lost_node.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
PLAN_PATH = ROOT / "tests" / "fixtures" / "uad" / "e14" / "restore" / "procedure" / "plan.json"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e14-17-recovery-exercise.md"
WORK_ITEM_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP17-T01-ST01.md"

NOW = "2026-02-01T04:00:00+00:00"
SYNTHETIC_TENANT_ID = "0d1a5d43-6c4e-4f41-9a55-1f6f0e5a0001"

ORDERED_RULES = (
    "backup_unusable",
    "unsafe_target",
    "schema_drift",
    "integrity_failure",
    "reconciliation_incomplete",
    "wal_gap_beyond_rpo",
    "rpo_breach",
    "rto_breach",
)


def _load_t01_module(name: str = "recovery_exercise_st01_1105") -> Any:
    """Load parent T01 module with sys.modules registered before exec_module."""
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod  # register before exec_module for dataclasses
    spec.loader.exec_module(mod)
    return mod


rx = _load_t01_module()
rp = rx.restore
bs = rx.backup

TABLETOP = json.loads(TABLETOP_PATH.read_text(encoding="utf-8"))
SIM = json.loads(LOST_NODE_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CONTROLS = CONTROLS_DATA["controls"]
CONTROLS_BY_ID = {c["control_id"]: c for c in CONTROLS}
PLAN = json.loads(PLAN_PATH.read_text(encoding="utf-8"))
CONTRACT_DOC = CONTRACT_DOC_PATH.read_text(encoding="utf-8")


def _build_incident(spec: dict[str, Any], **overrides: Any) -> Any:
    fields = {
        key: spec[key]
        for key in (
            "occurred_at",
            "requested_rto_seconds",
            "requested_rpo_seconds",
            "rollback_target",
            "operator",
        )
    }
    fields.update(overrides)
    return rx.Incident(
        incident_id=spec.get("incident_id", "sim"),
        kind=spec.get("kind", "lost_node"),
        **fields,
    )


def _build_report(report_spec: dict[str, Any]) -> dict[str, Any]:
    failing = set(report_spec.get("failing_gates", ()))
    not_run = set(report_spec.get("not_run_gates", ()))
    gates: dict[str, list[str]] = {}
    for gate in rp.GATES:
        if gate in failing:
            gates[gate] = [f"synthetic failure in {gate}"]
        elif gate in not_run:
            gates[gate] = [rp.NOT_RUN]
        else:
            gates[gate] = []
    return {
        "gates": gates,
        "measured": {"rto_seconds": report_spec.get("measured_rto_seconds")},
        "reconciled": report_spec.get("reconciled", True),
        "recovery_point": report_spec.get("recovery_point"),
    }


def _counter():
    state = {"t": 0.0}

    def tick() -> float:
        state["t"] += 1.0
        return state["t"]

    return tick


def _retention_engine_and_snapshot():
    ret = bs.retention
    clock = ret.VirtualClock(datetime(2026, 2, 1, 2, tzinfo=timezone.utc))
    engine = ret.RetentionEngine(clock)
    engine.set_policy(
        ret.TenantPolicy(SYNTHETIC_TENANT_ID, {cls: timedelta(days=30) for cls in ret.RetentionClass})
    )
    snapshot = [
        ret.Record(
            f"devices-{i}",
            SYNTHETIC_TENANT_ID,
            ret.RetentionClass.RAW_DATA,
            datetime(2026, 1, 31, tzinfo=timezone.utc),
            bs.sha256_bytes(f"devices-{i}".encode()),
        )
        for i in range(5)
    ]
    return engine, snapshot


def _build_lost_node(tmp_path: Path, archive_seqs: tuple[int, ...] = (1, 2, 3)):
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


def _recover_into_target(
    manifest: dict[str, Any],
    data: bytes,
    archive: list[dict[str, Any]],
    target: Any,
):
    plan = dict(PLAN, drill_started_at=SIM["incident"]["occurred_at"])
    engine, snapshot = _retention_engine_and_snapshot()
    report = rp.run_drill(
        plan,
        manifest,
        data,
        target,
        engine=engine,
        snapshot_records=snapshot,
        clock=_counter(),
    )
    wal = (
        rx.replay(target, archive, manifest["recovery_point"]["snapshot_at"])
        if report.failed_gate() in (None, "recovery_targets")
        else None
    )
    facts = rx.drill_facts(report, manifest["recovery_point"]["snapshot_at"])
    decision = rx.decide(_build_incident(SIM["incident"]), facts, wal)
    return report, wal, decision


def _eligible_incident_and_decision():
    spec = TABLETOP["incidents"][0]
    inc = _build_incident(spec)
    return inc, rx.decide(inc, _build_report(spec["report"]), spec.get("wal"))


def _controls_of_kind(kind: str) -> list[dict[str, Any]]:
    return [c for c in CONTROLS if c["kind"] == kind]


# ---------------------------------------------------------------------------
# Fixture structure, synthetic labeling, and contract traceability
# ---------------------------------------------------------------------------


def test_fixture_files_exist_and_carry_synthetic_labels():
    for path in (TABLETOP_PATH, LOST_NODE_PATH, CONTROLS_PATH, README_PATH, CONTRACT_DOC_PATH, WORK_ITEM_PATH):
        assert path.is_file(), f"Missing expected artifact: {path}"
    for doc in (TABLETOP, SIM, CONTROLS_DATA):
        assert doc["contract"] == "uad.e14.recovery.exercise"
        assert doc["contract_version"] == "1.0.0"
        assert doc["synthetic"] is True
    assert CONTROLS_DATA["issue"] == 1105
    assert CONTROLS_DATA["work_item"] == "UAD-E14-WP17-T01-ST01"
    assert CONTROLS_DATA["synthetic_only"] is True
    assert CONTROLS_DATA["contains_real_pii_or_serials"] is False
    ids = [c["control_id"] for c in CONTROLS]
    assert len(ids) == len(set(ids)) == 30
    for ctrl in CONTROLS:
        assert ctrl["synthetic"] is True
        assert ctrl["expect"], f"Control {ctrl['control_id']} must define explicit expected outcome"


def test_contract_traceability_and_no_real_failover_guardrails():
    assert "`db/recovery/exercise/`" in CONTRACT_DOC
    assert "`database/recovery/exercise/`" in CONTRACT_DOC
    assert "`no_real_failover: true`" in CONTRACT_DOC
    for token in (*rx.DISPOSITIONS, *ORDERED_RULES, "all_checks_passed", "rollback_authority"):
        assert f"`{token}`" in CONTRACT_DOC, f"Contract doc missing token {token}"
    for spec in TABLETOP["incidents"]:
        assert f"`{spec['incident_id']}`" in CONTRACT_DOC, spec["incident_id"]

    code = MODULE_PATH.read_text(encoding="utf-8")
    sanitized = (
        code.replace("no real failover", "")
        .replace("no_real_failover", "")
        .replace("There is no failover on real", "")
    )
    for forbidden in ("pg_promote", "pg_ctl", "promote_trigger", "ALTER SYSTEM", "failover"):
        assert forbidden not in sanitized, f"Forbidden failover token found: {forbidden}"

    assert not (ROOT / "db").exists(), "Top-level db/ directory must not exist"
    self_matches = [p for p in ROOT.rglob(Path(__file__).name) if ".git" not in p.parts]
    assert self_matches == [Path(__file__).resolve()], self_matches


# ---------------------------------------------------------------------------
# Tabletop incidents (positive scenarios + disposition coverage)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("spec", TABLETOP["incidents"], ids=[i["incident_id"] for i in TABLETOP["incidents"]])
def test_tabletop_incident_decisions_and_receipts(spec: dict[str, Any]):
    inc = _build_incident(spec)
    report = _build_report(spec["report"])
    wal = spec.get("wal")

    decision = rx.decide(inc, report, wal)
    again = rx.decide(inc, report, wal)
    assert (decision.disposition, decision.rule, decision.path, decision.comparison) == (
        again.disposition,
        again.rule,
        again.path,
        again.comparison,
    )

    assert decision.disposition == spec["expect"]["disposition"]
    assert decision.rule == spec["expect"]["rule"]
    assert decision.promotion_blocked is True
    assert decision.requires_approval_from == rx.ROLLBACK_AUTHORITY
    assert decision.approval is None
    assert decision.rollback == {"retain": spec["rollback_target"], "authority": rx.ROLLBACK_AUTHORITY}
    assert rx.validate_decision(decision) == []

    # Verify rule evaluation path respects fixed order and stops at the matched rule
    if decision.rule == "all_checks_passed":
        assert decision.path == [(r, "passed") for r in ORDERED_RULES]
    else:
        idx = ORDERED_RULES.index(decision.rule)
        expected_path = [(r, "passed") for r in ORDERED_RULES[:idx]] + [(decision.rule, "matched")]
        assert decision.path == expected_path

    # Verify requested vs measured RPO/RTO comparison
    achieved = (wal or {}).get("achieved_point") or spec["report"]["recovery_point"]
    expected_rpo = (
        datetime.fromisoformat(spec["occurred_at"]) - datetime.fromisoformat(achieved)
    ).total_seconds()
    assert decision.comparison == {
        "requested_rto_seconds": spec["requested_rto_seconds"],
        "measured_rto_seconds": spec["report"]["measured_rto_seconds"],
        "requested_rpo_seconds": spec["requested_rpo_seconds"],
        "measured_rpo_seconds": expected_rpo,
    }

    # Verify exercise receipt bound to a synthetic #1083 drill receipt
    drill_receipt = {"receipt_version": "1.0.0", "backup_id": f"synthetic-{spec['incident_id']}"}
    receipt = rx.exercise_receipt(inc, decision, drill_receipt, "tabletop", NOW)
    assert receipt["no_real_failover"] is True
    assert receipt["exercise_type"] == "tabletop"
    assert receipt["incident_id"] == spec["incident_id"]
    assert receipt["incident_kind"] == spec["kind"]
    assert receipt["decision"]["promotion_blocked"] is True
    assert rx.validate_exercise_receipt(receipt, drill_receipt) == []


def test_tabletop_covers_all_dispositions_and_exact_rpo_rto_boundaries():
    assert {i["expect"]["disposition"] for i in TABLETOP["incidents"]} == set(rx.DISPOSITIONS)

    # Exact equality (measured == requested) must pass and remain eligible_pending_approval
    base = copy.deepcopy(TABLETOP["incidents"][0])
    base["report"]["measured_rto_seconds"] = base["requested_rto_seconds"]
    base["report"]["recovery_point"] = (
        datetime.fromisoformat(base["occurred_at"]) - timedelta(seconds=base["requested_rpo_seconds"])
    ).isoformat()
    exact_decision = rx.decide(_build_incident(base), _build_report(base["report"]))
    assert (exact_decision.disposition, exact_decision.rule) == ("eligible_pending_approval", "all_checks_passed")

    # +1 second over requested RTO breaches
    over_rto = copy.deepcopy(base)
    over_rto["report"]["measured_rto_seconds"] = over_rto["requested_rto_seconds"] + 1
    rto_decision = rx.decide(_build_incident(over_rto), _build_report(over_rto["report"]))
    assert (rto_decision.disposition, rto_decision.rule) == ("escalate_rto_breach", "rto_breach")

    # +1 second over requested RPO breaches
    over_rpo = copy.deepcopy(base)
    over_rpo["report"]["recovery_point"] = (
        datetime.fromisoformat(over_rpo["occurred_at"])
        - timedelta(seconds=over_rpo["requested_rpo_seconds"] + 1)
    ).isoformat()
    rpo_decision = rx.decide(_build_incident(over_rpo), _build_report(over_rpo["report"]))
    assert (rpo_decision.disposition, rpo_decision.rule) == ("escalate_rpo_breach", "rpo_breach")


# ---------------------------------------------------------------------------
# Offline local lost-node simulation (SQLite files only; no real failover)
# ---------------------------------------------------------------------------


def test_lost_node_clean_simulation_and_rollback_authority_approval(tmp_path: Path):
    manifest, data, archive, pre_loss = _build_lost_node(tmp_path)
    target = rp.SqliteTarget(
        name="uad_restore_test_st01_clean",
        roles=PLAN["required_roles"],
        extensions=PLAN["required_extensions"],
        post_load=PLAN["post_load_objects"],
        grants=PLAN["expected_grants"],
    )
    report, wal, decision = _recover_into_target(manifest, data, archive, target)
    expect = SIM["expect"]["clean"]

    assert report.promotable is True
    assert wal == {"complete": True, "achieved_point": SIM["segments"][-1]["at"], "applied": [1, 2, 3]}
    assert decision.disposition == expect["disposition"]
    assert decision.rule == "all_checks_passed"
    assert decision.comparison["measured_rpo_seconds"] == expect["measured_rpo_seconds"]
    assert decision.comparison["requested_rpo_seconds"] == SIM["incident"]["requested_rpo_seconds"]
    assert decision.comparison["requested_rto_seconds"] == SIM["incident"]["requested_rto_seconds"]
    assert decision.promotion_blocked is True

    # Three-collection separation preserved and digests equal lost primary
    restored_digests = bs.dummy_table_digests(target.db)
    assert set(restored_digests) == {
        "user_data.devices",
        "hardware_catalog.products",
        "software_catalog.software_products",
    }
    assert restored_digests == pre_loss

    # Pre-approval receipt is valid and blocked
    inc = _build_incident(SIM["incident"])
    pre_receipt = rx.exercise_receipt(inc, decision, report.receipt, "lost_node_simulation", NOW)
    assert rx.validate_exercise_receipt(pre_receipt, report.receipt) == []
    assert pre_receipt["decision"]["promotion_blocked"] is True
    assert pre_receipt["no_real_failover"] is True

    # Distinct rollback_authority approves and unblocks promotion while preserving rollback target
    approved = rx.approve(
        decision,
        approver="synthetic-rollback-owner-1",
        approver_role=rx.ROLLBACK_AUTHORITY,
        operator=inc.operator,
        at=NOW,
    )
    assert approved.promotion_blocked is False
    assert approved.approval == {
        "approver": "synthetic-rollback-owner-1",
        "role": rx.ROLLBACK_AUTHORITY,
        "at": NOW,
    }
    assert approved.rollback["retain"] == SIM["incident"]["rollback_target"]
    assert rx.validate_decision(approved) == []

    post_receipt = rx.exercise_receipt(inc, approved, report.receipt, "lost_node_simulation", NOW)
    assert rx.validate_exercise_receipt(post_receipt, report.receipt) == []
    assert post_receipt["decision"]["promotion_blocked"] is False


def test_lost_node_corrupt_newest_backup_fallback_simulation(tmp_path: Path):
    node = rx.LocalNode(tmp_path / "primary.sqlite")
    older_manifest, older_data = node.base_backup(SIM["base_backup_at"])
    for segment in SIM["segments"]:
        node.write(segment["seq"], segment["at"], segment["statements"])
    newest_manifest, newest_data = node.base_backup("2026-02-01T01:05:00+00:00")
    corrupt_bytes = bytearray(newest_data)
    corrupt_bytes[30] ^= 1

    db = node.connect()
    pre_loss = bs.dummy_table_digests(db)
    db.close()
    archive = list(node.segments)
    node.lose()

    newest_target = rp.SqliteTarget(
        name="uad_restore_test_st01_newest",
        roles=PLAN["required_roles"],
        extensions=PLAN["required_extensions"],
        post_load=PLAN["post_load_objects"],
        grants=PLAN["expected_grants"],
    )
    first_report, first_wal, first_decision = _recover_into_target(
        newest_manifest, bytes(corrupt_bytes), archive, newest_target
    )
    assert first_report.failed_gate() == "artifact_checksum"
    assert first_report.gates["load"] == [rp.NOT_RUN]
    assert first_wal is None
    assert (first_decision.disposition, first_decision.rule) == ("restore_from_previous_backup", "backup_unusable")

    older_target = rp.SqliteTarget(
        name="uad_restore_test_st01_older",
        roles=PLAN["required_roles"],
        extensions=PLAN["required_extensions"],
        post_load=PLAN["post_load_objects"],
        grants=PLAN["expected_grants"],
    )
    second_report, second_wal, second_decision = _recover_into_target(
        older_manifest, older_data, archive, older_target
    )
    expect = SIM["expect"]["corrupt_newest_backup"]
    assert (first_decision.disposition, second_decision.disposition) == (expect["first"], expect["second"])
    assert second_report.promotable is True
    assert second_wal["complete"] is True
    assert bs.dummy_table_digests(older_target.db) == pre_loss


def test_lost_node_wal_gap_simulation(tmp_path: Path):
    manifest, data, archive, pre_loss = _build_lost_node(tmp_path, archive_seqs=(1, 3))
    target = rp.SqliteTarget(
        name="uad_restore_test_st01_gap",
        roles=PLAN["required_roles"],
        extensions=PLAN["required_extensions"],
        post_load=PLAN["post_load_objects"],
        grants=PLAN["expected_grants"],
    )
    report, wal, decision = _recover_into_target(manifest, data, archive, target)
    expect = SIM["expect"]["wal_gap"]

    assert wal["complete"] is False
    assert wal["applied"] == expect["applied"]
    assert decision.disposition == expect["disposition"]
    assert decision.rule == expect["rule"]
    assert decision.comparison["measured_rpo_seconds"] == expect["measured_rpo_seconds"]
    assert decision.promotion_blocked is True
    assert bs.dummy_table_digests(target.db) != pre_loss

    receipt = rx.exercise_receipt(_build_incident(SIM["incident"]), decision, report.receipt, "lost_node_simulation", NOW)
    assert rx.validate_exercise_receipt(receipt, report.receipt) == []

    with pytest.raises(PermissionError, match="blocks promotion"):
        rx.approve(
            decision,
            approver="synthetic-rollback-owner-1",
            approver_role=rx.ROLLBACK_AUTHORITY,
            operator=SIM["incident"]["operator"],
            at=NOW,
        )


# ---------------------------------------------------------------------------
# Negative controls (negative-controls.json)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "ctrl",
    _controls_of_kind("decision_tree"),
    ids=[c["control_id"] for c in _controls_of_kind("decision_tree")],
)
def test_negative_control_decision_tree(ctrl: dict[str, Any]):
    inc = _build_incident(ctrl["incident"])
    report = _build_report(ctrl["report"])
    decision = rx.decide(inc, report, ctrl.get("wal"))
    expect = ctrl["expect"]

    assert decision.disposition == expect["disposition"]
    assert decision.rule == expect["rule"]
    assert decision.promotion_blocked is expect["promotion_blocked"]
    assert decision.requires_approval_from == expect["requires_approval_from"]
    if "path" in expect:
        assert [list(step) for step in decision.path] == expect["path"]
    if "measured_rpo_seconds" in expect:
        assert decision.comparison["measured_rpo_seconds"] is expect["measured_rpo_seconds"]
    if "measured_rto_seconds" in expect:
        assert decision.comparison["measured_rto_seconds"] is expect["measured_rto_seconds"]


@pytest.mark.parametrize(
    "ctrl",
    _controls_of_kind("approval_and_validation"),
    ids=[c["control_id"] for c in _controls_of_kind("approval_and_validation")],
)
def test_negative_control_approval_and_validation(ctrl: dict[str, Any]):
    scenario = ctrl["scenario"]
    expect = ctrl["expect"]

    if scenario in ("self_approval", "wrong_role"):
        inc, decision = _eligible_incident_and_decision()
        with pytest.raises(PermissionError, match=expect["message_substring"]):
            rx.approve(decision, ctrl["approver"], ctrl["approver_role"], ctrl["operator"], NOW)
        assert decision.promotion_blocked is expect["promotion_blocked"]
        assert decision.approval is None
    elif scenario == "missing_rollback_target":
        spec = TABLETOP["incidents"][0]
        inc = _build_incident(spec, rollback_target=ctrl["rollback_target"])
        decision = rx.decide(inc, _build_report(spec["report"]))
        problems = rx.validate_decision(decision)
        assert any(expect["validation_substring"] in p for p in problems)
        with pytest.raises(PermissionError, match=expect["message_substring"]):
            rx.approve(decision, ctrl["approver"], ctrl["approver_role"], ctrl["operator"], NOW)
        assert decision.promotion_blocked is expect["promotion_blocked"]
    elif scenario == "blocked_dispositions":
        blocked_dispositions_seen: set[str] = set()
        for spec in TABLETOP["incidents"]:
            decision = rx.decide(_build_incident(spec), _build_report(spec["report"]), spec.get("wal"))
            if decision.disposition == "eligible_pending_approval":
                continue
            blocked_dispositions_seen.add(decision.disposition)
            with pytest.raises(PermissionError, match=expect["message_substring"]):
                rx.approve(decision, ctrl["approver"], ctrl["approver_role"], ctrl["operator"], NOW)
            assert decision.promotion_blocked is expect["promotion_blocked"]
        assert blocked_dispositions_seen == set(rx.DISPOSITIONS) - {"eligible_pending_approval"}
    elif scenario == "forged_decision_fields":
        for mutation in ctrl["mutations"]:
            _, decision = _eligible_incident_and_decision()
            setattr(decision, mutation["field"], mutation["value"])
            problems = rx.validate_decision(decision)
            assert any(mutation["expect_substring"] in p for p in problems), (mutation, problems)
    else:
        raise AssertionError(f"Unhandled approval_and_validation scenario: {scenario}")


@pytest.mark.parametrize(
    "ctrl",
    _controls_of_kind("receipt_validation"),
    ids=[c["control_id"] for c in _controls_of_kind("receipt_validation")],
)
def test_negative_control_receipt_validation(ctrl: dict[str, Any]):
    inc, decision = _eligible_incident_and_decision()
    drill_receipt = {"receipt_version": "1.0.0", "backup_id": "synthetic-nc-receipt"}
    base_receipt = rx.exercise_receipt(inc, decision, drill_receipt, "tabletop", NOW)
    assert rx.validate_exercise_receipt(base_receipt, drill_receipt) == []

    scenario = ctrl["scenario"]
    expect = ctrl["expect"]

    if scenario == "invalid_no_real_failover":
        for bad_value in ctrl["bad_values"]:
            forged = copy.deepcopy(base_receipt)
            if bad_value == "__OMIT__":
                forged.pop("no_real_failover", None)
            else:
                forged["no_real_failover"] = bad_value
            problems = rx.validate_exercise_receipt(forged, drill_receipt)
            assert any(expect["message_substring"] in p for p in problems), (bad_value, problems)
    elif scenario == "forged_unblocked_promotion":
        forged = copy.deepcopy(base_receipt)
        forged["decision"]["promotion_blocked"] = False
        problems = rx.validate_exercise_receipt(forged, drill_receipt)
        assert any(expect["message_substring"] in p for p in problems)
    elif scenario == "drill_receipt_mismatch":
        other_drill = {"receipt_version": "1.0.0", "backup_id": "synthetic-different"}
        problems = rx.validate_exercise_receipt(base_receipt, other_drill)
        assert any(expect["message_substring"] in p for p in problems)
    elif scenario == "missing_rollback_retain":
        for bad_retain in (None, ""):
            forged = copy.deepcopy(base_receipt)
            forged["rollback"]["retain"] = bad_retain
            problems = rx.validate_exercise_receipt(forged, drill_receipt)
            assert any(expect["message_substring"] in p for p in problems)
    elif scenario == "missing_comparison_keys":
        for missing_key in ctrl["required_keys"]:
            forged = copy.deepcopy(base_receipt)
            forged["comparison"].pop(missing_key)
            problems = rx.validate_exercise_receipt(forged, drill_receipt)
            assert any(f"{expect['message_prefix']}{missing_key}" in p for p in problems)
    elif scenario == "secret_field_name":
        leaked = copy.deepcopy(base_receipt)
        leaked[ctrl["synthetic_field_name"]] = ctrl["synthetic_field_value"]
        problems = rx.validate_exercise_receipt(leaked, drill_receipt)
        assert any(expect["message_substring"] in p for p in problems)
    elif scenario == "secret_connection_string":
        leaked = copy.deepcopy(base_receipt)
        leaked["note"] = "postgresql://ops:" + "synthetic-not-a-password" + "@db.invalid/uad"
        problems = rx.validate_exercise_receipt(leaked, drill_receipt)
        assert any(expect["message_substring"] in p for p in problems)
    elif scenario == "secret_opaque_string":
        leaked = copy.deepcopy(base_receipt)
        leaked[ctrl["synthetic_field_name"]] = ctrl["synthetic_opaque_value"]
        problems = rx.validate_exercise_receipt(leaked, drill_receipt)
        assert any(expect["message_substring"] in p for p in problems)
    else:
        raise AssertionError(f"Unhandled receipt_validation scenario: {scenario}")


@pytest.mark.parametrize(
    "ctrl",
    _controls_of_kind("simulation_control"),
    ids=[c["control_id"] for c in _controls_of_kind("simulation_control")],
)
def test_negative_control_simulation_and_isolation(tmp_path: Path, ctrl: dict[str, Any]):
    scenario = ctrl["scenario"]
    expect = ctrl["expect"]

    if scenario in ("unsafe_target_name", "unsafe_target_environment", "unsafe_non_empty_target"):
        manifest, data, archive, _ = _build_lost_node(tmp_path)
        target = rp.SqliteTarget(
            name=ctrl["target_name"],
            environment=ctrl["target_environment"],
            roles=PLAN["required_roles"],
            extensions=PLAN["required_extensions"],
            post_load=PLAN["post_load_objects"],
            grants=PLAN["expected_grants"],
        )
        if scenario == "unsafe_non_empty_target":
            target.db.execute("CREATE TABLE user_data__preexisting (id TEXT)")
        report, wal, decision = _recover_into_target(manifest, data, archive, target)
        assert report.failed_gate() == expect["failed_gate"]
        assert wal is None
        assert decision.disposition == expect["disposition"]
        assert decision.rule == expect["rule"]
        assert decision.promotion_blocked is expect["promotion_blocked"]
    elif scenario == "missing_first_segment":
        manifest, data, archive, pre_loss = _build_lost_node(
            tmp_path, archive_seqs=tuple(ctrl["archive_seqs"])
        )
        target = rp.SqliteTarget(
            name="uad_restore_test_st01_no_first",
            roles=PLAN["required_roles"],
            extensions=PLAN["required_extensions"],
            post_load=PLAN["post_load_objects"],
            grants=PLAN["expected_grants"],
        )
        report, wal, decision = _recover_into_target(manifest, data, archive, target)
        assert wal["complete"] is expect["wal_complete"]
        assert wal["applied"] == expect["applied"]
        assert decision.disposition == expect["disposition"]
        assert decision.rule == expect["rule"]
        assert decision.comparison["measured_rpo_seconds"] == expect["measured_rpo_seconds"]
        assert decision.promotion_blocked is expect["promotion_blocked"]
        assert bs.dummy_table_digests(target.db) != pre_loss
        with pytest.raises(PermissionError, match="blocks promotion"):
            rx.approve(
                decision,
                approver="synthetic-rollback-owner-1",
                approver_role=rx.ROLLBACK_AUTHORITY,
                operator=SIM["incident"]["operator"],
                at=NOW,
            )
    elif scenario == "invalid_manifest_retention_class":
        manifest, data, archive, _ = _build_lost_node(tmp_path)
        bad_manifest = copy.deepcopy(manifest)
        bad_manifest["retention_class"] = "raw_data"
        target = rp.SqliteTarget(
            name="uad_restore_test_st01_bad_manifest",
            roles=PLAN["required_roles"],
            extensions=PLAN["required_extensions"],
            post_load=PLAN["post_load_objects"],
            grants=PLAN["expected_grants"],
        )
        report, wal, decision = _recover_into_target(bad_manifest, data, archive, target)
        assert report.failed_gate() == expect["failed_gate"]
        assert report.gates["artifact_checksum"] == [rp.NOT_RUN]
        assert wal is None
        assert decision.disposition == expect["disposition"]
        assert decision.rule == expect["rule"]
        assert decision.promotion_blocked is expect["promotion_blocked"]
    elif scenario == "missing_post_load_objects":
        manifest, data, archive, _ = _build_lost_node(tmp_path)
        target = rp.SqliteTarget(
            name="uad_restore_test_st01_nopost",
            roles=PLAN["required_roles"],
            extensions=PLAN["required_extensions"],
            post_load=(),
            grants=PLAN["expected_grants"],
        )
        report, wal, decision = _recover_into_target(manifest, data, archive, target)
        assert report.failed_gate() == expect["failed_gate"]
        assert report.gates["schema_counts"] == [rp.NOT_RUN]
        assert wal is None
        assert decision.disposition == expect["disposition"]
        assert decision.rule == expect["rule"]
        assert decision.promotion_blocked is expect["promotion_blocked"]
    else:
        raise AssertionError(f"Unhandled simulation_control scenario: {scenario}")
