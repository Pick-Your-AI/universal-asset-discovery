"""Offline stdlib-only contract verification suite for UAD-E14-WP17-T01-ST02 (#1106).

Verifies the Disaster Recovery Exercise contract
(``docs/architecture/contracts/e14-17-recovery-exercise.md``) and parent T01
implementation (``database/recovery/exercise/recovery_exercise.py``, #1084)
against the sibling ST01 synthetic fixtures under
``tests/fixtures/uad/e14/recovery/exercise/`` (#1105).

Package-specific invariant verified:
    Compare requested vs measured RPO/RTO for synthetic incidents and preserve
    rollback authority.

Python 3.12+ standard library only (plus pytest runner), 100% offline, zero
live network, synthetic data only. Records explicit unexercised capabilities
without mutating existing parent code or fixtures.
"""

from __future__ import annotations

import ast
import copy
from datetime import datetime, timedelta, timezone
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from typing import Any
import unittest.mock
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]

WORK_ITEM_ID = "UAD-E14-WP17-T01-ST02"
ISSUE_NUMBER = 1106
PARENT_WORK_ITEM_ID = "UAD-E14-WP17-T01"
PARENT_ISSUE_NUMBER = 1084
SIBLING_WORK_ITEM_ID = "UAD-E14-WP17-T01-ST01"
SIBLING_ISSUE_NUMBER = 1105

PACKAGE_INVARIANT = (
    "Compare requested vs measured RPO/RTO for synthetic incidents and "
    "preserve rollback authority."
)

T01_DIR = ROOT / "database" / "recovery" / "exercise"
MODULE_PATH = T01_DIR / "recovery_exercise.py"
PARENT_TEST_PATH = T01_DIR / "test_db_recovery_exercise.py"

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e14" / "recovery" / "exercise"
TABLETOP_PATH = FIXTURE_DIR / "tabletop.json"
LOST_NODE_PATH = FIXTURE_DIR / "lost_node.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
PLAN_PATH = ROOT / "tests" / "fixtures" / "uad" / "e14" / "restore" / "procedure" / "plan.json"
ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e14_wp17_st01_disaster_recovery.py"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e14-17-recovery-exercise.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
T01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP17-T01.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP17-T01-ST01.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP17-T01-ST02.md"

NOW = "2026-02-01T04:00:00+00:00"
SYNTHETIC_TENANT_ID = "0d1a5d43-6c4e-4f41-9a55-1f6f0e5a0001"

ORDERED_RULES: tuple[str, ...] = (
    "backup_unusable",
    "unsafe_target",
    "schema_drift",
    "integrity_failure",
    "reconciliation_incomplete",
    "wal_gap_beyond_rpo",
    "rpo_breach",
    "rto_breach",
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
        "socket",
        "sqlalchemy",
        "ssl",
        "urllib",
        "urllib3",
    }
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "capability_id": "UNEXERCISED-LIVE-POSTGRESQL-16-DRILLS",
        "area": "test_live_restore_drills_feed_the_decision_tree / #1083 live drills",
        "reason": (
            "Contract verification runs 100% offline with zero network or subprocess I/O "
            "using synthetic tabletop facts and local SQLite simulations; live PostgreSQL "
            "restore drills require UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN."
        ),
        "evidence_ref": "database/recovery/exercise/test_db_recovery_exercise.py",
        "contract_keyword": "uad_test_pg_container",
    },
    {
        "capability_id": "UNEXERCISED-PRODUCTION-AGREED-SLA-AND-AUTHORITY",
        "area": "Agreed production RTO/RPO targets and rollback_authority principal assignment",
        "reason": (
            "Contract Section 8 defers production RTO/RPO SLA levels and production "
            "rollback_authority role assignment to the operations owner (ADR 0003)."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-17-recovery-exercise.md",
        "contract_keyword": "agreed values",
    },
    {
        "capability_id": "UNEXERCISED-REAL-WAL-ARCHIVING-AND-PITR",
        "area": "PostgreSQL continuous WAL archiving and point-in-time replay",
        "reason": (
            "Contract Section 8 notes real PostgreSQL WAL archiving and PITR replay "
            "require a backup job (#1082); offline tests exercise deterministic SQLite "
            "change-segment replay instead."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-17-recovery-exercise.md",
        "contract_keyword": "real wal",
    },
    {
        "capability_id": "UNEXERCISED-REAL-SYSTEM-FAILOVER-AND-RUNBOOKS",
        "area": "Real-system promotion/failover and disposition execution runbooks",
        "reason": (
            "Contract Sections 1 and 8 explicitly exclude real-system failover and "
            "operational disposition runbooks; every receipt asserts no_real_failover: true."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-17-recovery-exercise.md",
        "contract_keyword": "failover of real systems",
    },
    {
        "capability_id": "UNEXERCISED-NESTED-CONTRACT-DIRECTORY-LAYOUT",
        "area": "Nested tests/contracts/uad/e14/recovery/exercise/ path layout",
        "reason": (
            "Delivered at globally unique basename "
            "tests/contracts/test_e14_wp17_st02_disaster_recovery_contract.py with zero "
            "__init__.py files added under tests/contracts/."
        ),
        "evidence_ref": "prompts/work-items/UAD-E14-WP17-T01-ST02.md",
        "contract_keyword": "tests/contracts/uad/e14/recovery/exercise/",
    },
)


def _load_t01_module(name: str = "recovery_exercise_st02_1106") -> Any:
    """Load parent T01 module with sys.modules registered before exec_module."""
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


rx = _load_t01_module()
rp = rx.restore
bs = rx.backup

TABLETOP: dict[str, Any] = json.loads(TABLETOP_PATH.read_text(encoding="utf-8"))
SIM: dict[str, Any] = json.loads(LOST_NODE_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA: dict[str, Any] = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CONTROLS: list[dict[str, Any]] = CONTROLS_DATA["controls"]
CONTROLS_BY_ID: dict[str, dict[str, Any]] = {c["control_id"]: c for c in CONTROLS}
PLAN: dict[str, Any] = json.loads(PLAN_PATH.read_text(encoding="utf-8"))
CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC: str = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
ST02_PROMPT_DOC: str = ST02_PROMPT_PATH.read_text(encoding="utf-8")


@pytest.fixture(autouse=True)
def _forbid_live_network_and_subprocesses() -> Any:
    """Guarantee every contract test remains 100% offline with zero subprocesses."""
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
        unittest.mock.patch.object(
            subprocess,
            "run",
            side_effect=AssertionError("offline contract suite: subprocess.run forbidden"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "Popen",
            side_effect=AssertionError("offline contract suite: subprocess.Popen forbidden"),
        ),
    ):
        yield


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
            bs.sha256_bytes(f"devices-{i}".encode("utf-8")),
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


def _top_level_imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    mods: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                mods.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            mods.add(node.module.split(".")[0])
    return mods


def build_contract_verification_report() -> dict[str, Any]:
    """Build deterministic scoped verification report for UAD-E14-WP17-T01-ST02 (#1106)."""
    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_fixture_issue": SIBLING_ISSUE_NUMBER,
        "contract": "uad.e14.recovery.exercise",
        "contract_version": "1.0.0",
        "invariant": PACKAGE_INVARIANT,
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "no_real_failover": True,
        "exercised": {
            "tabletop_incidents": len(TABLETOP["incidents"]),
            "dispositions": len(rx.DISPOSITIONS),
            "ordered_rules": len(ORDERED_RULES),
            "lost_node_simulation_scenarios": 3,
            "st01_negative_controls": len(CONTROLS),
        },
        "unexercised_capabilities": [dict(item) for item in UNEXERCISED_CAPABILITIES],
    }


# ---------------------------------------------------------------------------
# 1. Hygiene, offline stdlib-only compliance, and contract traceability
# ---------------------------------------------------------------------------


def test_required_artifacts_exist_and_repo_hygiene_holds() -> None:
    required_paths = (
        MODULE_PATH,
        PARENT_TEST_PATH,
        TABLETOP_PATH,
        LOST_NODE_PATH,
        CONTROLS_PATH,
        README_PATH,
        PLAN_PATH,
        ST01_TEST_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        T01_PROMPT_PATH,
        ST01_PROMPT_PATH,
        ST02_PROMPT_PATH,
    )
    for path in required_paths:
        assert path.is_file(), f"Missing required artifact: {path}"

    assert not (ROOT / "db").exists(), "Top-level db/ directory must not exist"
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "docs" / "__init__.py").exists()

    for tracked_file in (Path(__file__).resolve(), MODULE_PATH, PARENT_TEST_PATH):
        matches = [p for p in ROOT.rglob(tracked_file.name) if ".git" not in p.parts]
        assert matches == [tracked_file], f"Duplicate basename found: {matches}"


def test_stdlib_only_imports_and_no_real_failover_tokens() -> None:
    module_imports = _top_level_imports(MODULE_PATH)
    assert module_imports <= set(sys.stdlib_module_names), (
        f"Non-stdlib import in {MODULE_PATH.name}: {module_imports - set(sys.stdlib_module_names)}"
    )
    assert not (module_imports & FORBIDDEN_RUNTIME_IMPORTS), module_imports & FORBIDDEN_RUNTIME_IMPORTS

    test_imports = _top_level_imports(Path(__file__).resolve())
    allowed_test_imports = set(sys.stdlib_module_names) | {"pytest"}
    assert test_imports <= allowed_test_imports, (
        f"Non-stdlib import in contract test: {test_imports - allowed_test_imports}"
    )

    code = MODULE_PATH.read_text(encoding="utf-8")
    sanitized = (
        code.replace("no real failover", "")
        .replace("no_real_failover", "")
        .replace("There is no failover on real", "")
    )
    for forbidden in ("pg_promote", "pg_ctl", "promote_trigger", "ALTER SYSTEM", "failover"):
        assert forbidden not in sanitized, f"Forbidden failover token in {MODULE_PATH.name}: {forbidden}"


def test_fixtures_are_synthetic_secret_free_and_contract_traceable() -> None:
    for doc in (TABLETOP, SIM):
        assert bs.find_secrets(doc) == []
    for doc in (TABLETOP, SIM, CONTROLS_DATA):
        assert doc["contract"] == "uad.e14.recovery.exercise"
        assert doc["contract_version"] == "1.0.0"
        assert doc["synthetic"] is True

    assert CONTROLS_DATA["issue"] == SIBLING_ISSUE_NUMBER
    assert CONTROLS_DATA["work_item"] == SIBLING_WORK_ITEM_ID
    assert CONTROLS_DATA["parent_work_item"] == PARENT_WORK_ITEM_ID
    assert CONTROLS_DATA["synthetic_only"] is True
    assert CONTROLS_DATA["contains_real_pii_or_serials"] is False

    ids = [c["control_id"] for c in CONTROLS]
    assert len(ids) == len(set(ids)) == 30
    for ctrl in CONTROLS:
        assert ctrl["synthetic"] is True
        assert ctrl["expect"], f"Missing explicit expect on {ctrl['control_id']}"

    assert "`db/recovery/exercise/`" in CONTRACT_DOC
    assert "`database/recovery/exercise/`" in CONTRACT_DOC
    assert "`no_real_failover: true`" in CONTRACT_DOC
    for token in (*rx.DISPOSITIONS, *ORDERED_RULES, "all_checks_passed", "rollback_authority"):
        assert f"`{token}`" in CONTRACT_DOC, f"Contract doc missing `{token}`"
    for spec in TABLETOP["incidents"]:
        assert f"`{spec['incident_id']}`" in CONTRACT_DOC, spec["incident_id"]

    # Three-collections schema isolation check in contract & dummy database
    for schema in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema in THREE_COLLECTIONS_DOC
    dummy = bs.dummy_database()
    try:
        assert set(bs.dummy_table_digests(dummy)) == {
            "user_data.devices",
            "hardware_catalog.products",
            "software_catalog.software_products",
        }
    finally:
        dummy.close()


# ---------------------------------------------------------------------------
# 2. Decision tree, requested vs measured RPO/RTO comparison, and precedence
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("spec", TABLETOP["incidents"], ids=[i["incident_id"] for i in TABLETOP["incidents"]])
def test_tabletop_incidents_compare_rpo_rto_and_preserve_rollback(spec: dict[str, Any]) -> None:
    inc = _build_incident(spec)
    report = _build_report(spec["report"])
    wal = spec.get("wal")

    first = rx.decide(inc, report, wal)
    second = rx.decide(inc, report, wal)
    assert (first.disposition, first.rule, first.path, first.comparison) == (
        second.disposition,
        second.rule,
        second.path,
        second.comparison,
    )

    assert first.disposition == spec["expect"]["disposition"]
    assert first.rule == spec["expect"]["rule"]
    assert first.promotion_blocked is True
    assert first.requires_approval_from == rx.ROLLBACK_AUTHORITY
    assert first.approval is None
    assert first.rollback == {"retain": spec["rollback_target"], "authority": rx.ROLLBACK_AUTHORITY}
    assert rx.validate_decision(first) == []

    if first.rule == "all_checks_passed":
        assert first.path == [(rule, "passed") for rule in ORDERED_RULES]
    else:
        idx = ORDERED_RULES.index(first.rule)
        assert first.path == [(r, "passed") for r in ORDERED_RULES[:idx]] + [(first.rule, "matched")]

    achieved = (wal or {}).get("achieved_point") or spec["report"]["recovery_point"]
    expected_rpo = (
        datetime.fromisoformat(spec["occurred_at"]) - datetime.fromisoformat(achieved)
    ).total_seconds()
    assert first.comparison == {
        "requested_rto_seconds": spec["requested_rto_seconds"],
        "measured_rto_seconds": spec["report"]["measured_rto_seconds"],
        "requested_rpo_seconds": spec["requested_rpo_seconds"],
        "measured_rpo_seconds": expected_rpo,
    }

    drill_receipt = {"receipt_version": "1.0.0", "backup_id": f"synthetic-{spec['incident_id']}"}
    receipt = rx.exercise_receipt(inc, first, drill_receipt, "tabletop", NOW)
    assert receipt["no_real_failover"] is True
    assert receipt["exercise_type"] == "tabletop"
    assert receipt["incident_id"] == spec["incident_id"]
    assert receipt["incident_kind"] == spec["kind"]
    assert receipt["comparison"] == first.comparison
    assert receipt["rollback"] == first.rollback
    assert rx.validate_exercise_receipt(receipt, drill_receipt) == []


def test_tabletop_coverage_and_exact_rpo_rto_boundaries() -> None:
    assert {i["expect"]["disposition"] for i in TABLETOP["incidents"]} == set(rx.DISPOSITIONS)

    base = copy.deepcopy(TABLETOP["incidents"][0])
    base["report"]["measured_rto_seconds"] = base["requested_rto_seconds"]
    base["report"]["recovery_point"] = (
        datetime.fromisoformat(base["occurred_at"]) - timedelta(seconds=base["requested_rpo_seconds"])
    ).isoformat()
    exact = rx.decide(_build_incident(base), _build_report(base["report"]))
    assert (exact.disposition, exact.rule) == ("eligible_pending_approval", "all_checks_passed")
    assert exact.comparison["measured_rto_seconds"] == exact.comparison["requested_rto_seconds"]
    assert exact.comparison["measured_rpo_seconds"] == exact.comparison["requested_rpo_seconds"]

    # Fractional overshoot on RTO breaches rto_breach
    over_rto = copy.deepcopy(base)
    over_rto["report"]["measured_rto_seconds"] = over_rto["requested_rto_seconds"] + 0.001
    rto_dec = rx.decide(_build_incident(over_rto), _build_report(over_rto["report"]))
    assert (rto_dec.disposition, rto_dec.rule) == ("escalate_rto_breach", "rto_breach")

    # +1 second overshoot on RPO breaches rpo_breach
    over_rpo = copy.deepcopy(base)
    over_rpo["report"]["recovery_point"] = (
        datetime.fromisoformat(over_rpo["occurred_at"])
        - timedelta(seconds=over_rpo["requested_rpo_seconds"] + 1)
    ).isoformat()
    rpo_dec = rx.decide(_build_incident(over_rpo), _build_report(over_rpo["report"]))
    assert (rpo_dec.disposition, rpo_dec.rule) == ("escalate_rpo_breach", "rpo_breach")

    # WAL achieved_point overrides stale backup recovery_point (within requested RPO)
    wal_override = copy.deepcopy(base)
    wal_override["report"]["recovery_point"] = "2026-01-31T00:00:00+00:00"
    wal_dec = rx.decide(
        _build_incident(wal_override),
        _build_report(wal_override["report"]),
        {"complete": False, "achieved_point": "2026-02-01T02:45:00+00:00"},
    )
    assert (wal_dec.disposition, wal_dec.rule) == ("eligible_pending_approval", "all_checks_passed")
    assert wal_dec.comparison["measured_rpo_seconds"] == 900.0


def test_pairwise_rule_precedence_and_not_run_gate_isolation(tmp_path: Path) -> None:
    # Pairwise precedence across all 8 ordered rules: earlier rule always wins
    rule_triggers: list[tuple[str, dict[str, Any], dict[str, Any] | None]] = [
        ("backup_unusable", {"failing_gates": ["artifact_checksum"], "measured_rto_seconds": 300, "recovery_point": "2026-02-01T02:30:00+00:00", "reconciled": True}, None),
        ("unsafe_target", {"failing_gates": ["isolated_target"], "measured_rto_seconds": 300, "recovery_point": "2026-02-01T02:30:00+00:00", "reconciled": True}, None),
        ("schema_drift", {"failing_gates": ["schema_counts"], "measured_rto_seconds": 300, "recovery_point": "2026-02-01T02:30:00+00:00", "reconciled": True}, None),
        ("integrity_failure", {"failing_gates": ["integrity"], "measured_rto_seconds": 300, "recovery_point": "2026-02-01T02:30:00+00:00", "reconciled": True}, None),
        ("reconciliation_incomplete", {"failing_gates": [], "measured_rto_seconds": 300, "recovery_point": "2026-02-01T02:30:00+00:00", "reconciled": False}, None),
        ("wal_gap_beyond_rpo", {"failing_gates": [], "measured_rto_seconds": 300, "recovery_point": "2026-02-01T02:30:00+00:00", "reconciled": True}, {"complete": False, "achieved_point": "2026-02-01T00:00:00+00:00"}),
        ("rpo_breach", {"failing_gates": [], "measured_rto_seconds": 300, "recovery_point": "2026-01-31T00:00:00+00:00", "reconciled": True}, None),
        ("rto_breach", {"failing_gates": [], "measured_rto_seconds": 5000, "recovery_point": "2026-02-01T02:30:00+00:00", "reconciled": True}, None),
    ]
    assert tuple(r[0] for r in rule_triggers) == ORDERED_RULES

    inc = _build_incident(TABLETOP["incidents"][0])
    for i, (early_rule, early_rep, early_wal) in enumerate(rule_triggers):
        for j in range(i + 1, len(rule_triggers)):
            _, late_rep, late_wal = rule_triggers[j]
            merged_rep = {
                "failing_gates": list(set(early_rep["failing_gates"]) | set(late_rep["failing_gates"])),
                "measured_rto_seconds": max(early_rep["measured_rto_seconds"], late_rep["measured_rto_seconds"]),
                "recovery_point": min(early_rep["recovery_point"], late_rep["recovery_point"]),
                "reconciled": early_rep["reconciled"] and late_rep["reconciled"],
            }
            merged_wal = early_wal or late_wal
            dec = rx.decide(inc, _build_report(merged_rep), merged_wal)
            assert dec.rule == early_rule, f"{early_rule} should win over {rule_triggers[j][0]}"

    # Real #1083 drill with NOT_RUN trailing gates must still decide by the failing gate
    manifest, data, _, _ = _build_lost_node(tmp_path)
    plan = dict(PLAN, drill_started_at=SIM["incident"]["occurred_at"])
    for hook_gate, stmt, expected_rule in (
        ("integrity", "UPDATE hardware_catalog__products SET title = 'tampered' WHERE rowid = 1", "integrity_failure"),
        ("schema_counts", "DELETE FROM software_catalog__software_products WHERE rowid = 1", "schema_drift"),
    ):
        target = rp.SqliteTarget(
            name=f"uad_restore_test_notrun_{hook_gate}",
            roles=PLAN["required_roles"],
            extensions=PLAN["required_extensions"],
            post_load=PLAN["post_load_objects"],
            grants=PLAN["expected_grants"],
        )
        engine, snapshot = _retention_engine_and_snapshot()
        report = rp.run_drill(
            plan,
            manifest,
            data,
            target,
            engine=engine,
            snapshot_records=snapshot,
            clock=_counter(),
            hooks={hook_gate: lambda t, sql=stmt: t.db.execute(sql)},
        )
        assert report.gates["role_mappings"] == [rp.NOT_RUN]
        dec = rx.decide(
            _build_incident(SIM["incident"]),
            rx.drill_facts(report, manifest["recovery_point"]["snapshot_at"]),
        )
        assert dec.rule == expected_rule


# ---------------------------------------------------------------------------
# 3. Rollback authority, promotion blocks, and receipt verification
# ---------------------------------------------------------------------------


def test_rollback_authority_separation_of_duties_and_approval_lifecycle() -> None:
    inc, decision = _eligible_incident_and_decision()
    assert decision.promotion_blocked is True
    assert decision.approval is None
    assert decision.rollback == {
        "retain": TABLETOP["incidents"][0]["rollback_target"],
        "authority": rx.ROLLBACK_AUTHORITY,
    }

    # Operator self-approval refused
    with pytest.raises(PermissionError, match="own recovery"):
        rx.approve(decision, inc.operator, rx.ROLLBACK_AUTHORITY, inc.operator, NOW)
    assert decision.promotion_blocked is True

    # Non-authority role refused
    with pytest.raises(PermissionError, match="only the rollback authority"):
        rx.approve(decision, "synthetic-sre-2", "operator", inc.operator, NOW)
    assert decision.promotion_blocked is True

    # Distinct rollback_authority succeeds and preserves rollback.retain
    approved = rx.approve(decision, "synthetic-owner-1", rx.ROLLBACK_AUTHORITY, inc.operator, NOW)
    assert approved.promotion_blocked is False
    assert approved.approval == {
        "approver": "synthetic-owner-1",
        "role": rx.ROLLBACK_AUTHORITY,
        "at": NOW,
    }
    assert approved.rollback["retain"] == TABLETOP["incidents"][0]["rollback_target"]
    assert rx.validate_decision(approved) == []

    # Post-approval receipt remains valid and bound
    drill_receipt = {"receipt_version": "1.0.0", "backup_id": "synthetic-approved-drill"}
    receipt = rx.exercise_receipt(inc, approved, drill_receipt, "tabletop", NOW)
    assert receipt["decision"]["promotion_blocked"] is False
    assert receipt["decision"]["approval"] == approved.approval
    assert rx.validate_exercise_receipt(receipt, drill_receipt) == []


def test_exercise_receipt_without_drill_receipt_and_binding_tamper() -> None:
    inc, decision = _eligible_incident_and_decision()
    unbound = rx.exercise_receipt(inc, decision, None, "tabletop", NOW)
    assert unbound["drill_receipt_sha256"] is None
    assert rx.validate_exercise_receipt(unbound, None) == []
    assert any("not bound" in p for p in rx.validate_exercise_receipt(unbound, {"backup_id": "synthetic"}))


# ---------------------------------------------------------------------------
# 4. Offline local lost-node simulation (SQLite files only; no real failover)
# ---------------------------------------------------------------------------


def test_lost_node_clean_recovery_preserves_collections_and_digests(tmp_path: Path) -> None:
    manifest, data, archive, pre_loss = _build_lost_node(tmp_path)
    target = rp.SqliteTarget(
        name="uad_restore_test_st02_clean",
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
    assert decision.comparison == {
        "requested_rto_seconds": SIM["incident"]["requested_rto_seconds"],
        "measured_rto_seconds": report.measured["rto_seconds"],
        "requested_rpo_seconds": SIM["incident"]["requested_rpo_seconds"],
        "measured_rpo_seconds": expect["measured_rpo_seconds"],
    }
    assert decision.promotion_blocked is True

    restored_digests = bs.dummy_table_digests(target.db)
    assert set(restored_digests) == {
        "user_data.devices",
        "hardware_catalog.products",
        "software_catalog.software_products",
    }
    assert restored_digests == pre_loss

    inc = _build_incident(SIM["incident"])
    receipt = rx.exercise_receipt(inc, decision, report.receipt, "lost_node_simulation", NOW)
    assert rx.validate_exercise_receipt(receipt, report.receipt) == []
    assert receipt["no_real_failover"] is True

    rx.approve(decision, "synthetic-rollback-owner-1", rx.ROLLBACK_AUTHORITY, inc.operator, NOW)
    assert decision.promotion_blocked is False
    approved_receipt = rx.exercise_receipt(inc, decision, report.receipt, "lost_node_simulation", NOW)
    assert rx.validate_exercise_receipt(approved_receipt, report.receipt) == []


def test_lost_node_corrupt_newest_backup_fallback_and_wal_gap(tmp_path: Path) -> None:
    # Corrupt newest backup -> restore_from_previous_backup -> fallback to older backup succeeds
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
        name="uad_restore_test_st02_newest",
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
    with pytest.raises(PermissionError, match="blocks promotion"):
        rx.approve(first_decision, "synthetic-owner-1", rx.ROLLBACK_AUTHORITY, SIM["incident"]["operator"], NOW)

    older_target = rp.SqliteTarget(
        name="uad_restore_test_st02_older",
        roles=PLAN["required_roles"],
        extensions=PLAN["required_extensions"],
        post_load=PLAN["post_load_objects"],
        grants=PLAN["expected_grants"],
    )
    second_report, second_wal, second_decision = _recover_into_target(
        older_manifest, older_data, archive, older_target
    )
    expect_corrupt = SIM["expect"]["corrupt_newest_backup"]
    assert (first_decision.disposition, second_decision.disposition) == (
        expect_corrupt["first"],
        expect_corrupt["second"],
    )
    assert second_report.promotable is True
    assert second_wal["complete"] is True
    assert bs.dummy_table_digests(older_target.db) == pre_loss

    # Archive WAL gap (segment 2 missing) -> escalates wal_gap_beyond_rpo and refuses approval
    gap_dir = tmp_path / "gap_sim"
    gap_dir.mkdir()
    gap_manifest, gap_data, gap_archive, gap_pre_loss = _build_lost_node(gap_dir, archive_seqs=(1, 3))
    gap_target = rp.SqliteTarget(
        name="uad_restore_test_st02_gap",
        roles=PLAN["required_roles"],
        extensions=PLAN["required_extensions"],
        post_load=PLAN["post_load_objects"],
        grants=PLAN["expected_grants"],
    )
    gap_report, gap_wal, gap_decision = _recover_into_target(gap_manifest, gap_data, gap_archive, gap_target)
    expect_gap = SIM["expect"]["wal_gap"]
    assert gap_wal["complete"] is False
    assert gap_wal["applied"] == expect_gap["applied"]
    assert (gap_decision.disposition, gap_decision.rule) == (expect_gap["disposition"], expect_gap["rule"])
    assert gap_decision.comparison["measured_rpo_seconds"] == expect_gap["measured_rpo_seconds"]
    assert bs.dummy_table_digests(gap_target.db) != gap_pre_loss
    gap_receipt = rx.exercise_receipt(
        _build_incident(SIM["incident"]), gap_decision, gap_report.receipt, "lost_node_simulation", NOW
    )
    assert rx.validate_exercise_receipt(gap_receipt, gap_report.receipt) == []
    with pytest.raises(PermissionError, match="blocks promotion"):
        rx.approve(gap_decision, "synthetic-owner-1", rx.ROLLBACK_AUTHORITY, SIM["incident"]["operator"], NOW)


def test_replay_orders_out_of_order_segments_and_handles_empty_archive(tmp_path: Path) -> None:
    manifest, data, archive, pre_loss = _build_lost_node(tmp_path, archive_seqs=(1, 2, 3))
    shuffled_archive = [archive[2], archive[0], archive[1]]

    target = rp.SqliteTarget(
        name="uad_restore_test_st02_shuffled",
        roles=PLAN["required_roles"],
        extensions=PLAN["required_extensions"],
        post_load=PLAN["post_load_objects"],
        grants=PLAN["expected_grants"],
    )
    report, wal, decision = _recover_into_target(manifest, data, shuffled_archive, target)
    assert report.promotable is True
    assert wal == {"complete": True, "achieved_point": SIM["segments"][-1]["at"], "applied": [1, 2, 3]}
    assert decision.disposition == "eligible_pending_approval"
    assert bs.dummy_table_digests(target.db) == pre_loss

    # Empty archive preserves base backup recovery point
    empty_target = rp.SqliteTarget(
        name="uad_restore_test_st02_empty_wal",
        roles=PLAN["required_roles"],
        extensions=PLAN["required_extensions"],
        post_load=PLAN["post_load_objects"],
        grants=PLAN["expected_grants"],
    )
    _, empty_wal, empty_decision = _recover_into_target(manifest, data, [], empty_target)
    assert empty_wal == {
        "complete": True,
        "achieved_point": manifest["recovery_point"]["snapshot_at"],
        "applied": [],
    }
    assert (empty_decision.disposition, empty_decision.rule) == ("escalate_rpo_breach", "rpo_breach")
    assert empty_decision.comparison["measured_rpo_seconds"] == 4200.0


# ---------------------------------------------------------------------------
# 5. All 30 ST01 negative controls (negative-controls.json)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "ctrl",
    _controls_of_kind("decision_tree"),
    ids=[c["control_id"] for c in _controls_of_kind("decision_tree")],
)
def test_st01_negative_controls_decision_tree(ctrl: dict[str, Any]) -> None:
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
def test_st01_negative_controls_approval_and_validation(ctrl: dict[str, Any]) -> None:
    scenario = ctrl["scenario"]
    expect = ctrl["expect"]

    if scenario in ("self_approval", "wrong_role"):
        _, decision = _eligible_incident_and_decision()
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
        blocked_seen: set[str] = set()
        for spec in TABLETOP["incidents"]:
            decision = rx.decide(_build_incident(spec), _build_report(spec["report"]), spec.get("wal"))
            if decision.disposition == "eligible_pending_approval":
                continue
            blocked_seen.add(decision.disposition)
            with pytest.raises(PermissionError, match=expect["message_substring"]):
                rx.approve(decision, ctrl["approver"], ctrl["approver_role"], ctrl["operator"], NOW)
            assert decision.promotion_blocked is expect["promotion_blocked"]
        assert blocked_seen == set(rx.DISPOSITIONS) - {"eligible_pending_approval"}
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
def test_st01_negative_controls_receipt_validation(ctrl: dict[str, Any]) -> None:
    inc, decision = _eligible_incident_and_decision()
    drill_receipt = {"receipt_version": "1.0.0", "backup_id": "synthetic-st02-receipt"}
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
        other_drill = {"receipt_version": "1.0.0", "backup_id": "synthetic-other-drill"}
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
def test_st01_negative_controls_simulation_and_isolation(tmp_path: Path, ctrl: dict[str, Any]) -> None:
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
            name="uad_restore_test_st02_no_first",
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
            name="uad_restore_test_st02_bad_manifest",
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
            name="uad_restore_test_st02_nopost",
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


# ---------------------------------------------------------------------------
# 6. Scoped verification report & explicit unexercised capabilities
# ---------------------------------------------------------------------------


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == WORK_ITEM_ID
    assert report["issue"] == ISSUE_NUMBER
    assert report["parent_work_item"] == PARENT_WORK_ITEM_ID
    assert report["parent_issue"] == PARENT_ISSUE_NUMBER
    assert report["sibling_work_item"] == SIBLING_WORK_ITEM_ID
    assert report["sibling_fixture_issue"] == SIBLING_ISSUE_NUMBER
    assert report["contract"] == "uad.e14.recovery.exercise"
    assert report["contract_version"] == "1.0.0"
    assert report["invariant"] == PACKAGE_INVARIANT
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["no_real_failover"] is True
    assert report["exercised"] == {
        "tabletop_incidents": 12,
        "dispositions": 7,
        "ordered_rules": 8,
        "lost_node_simulation_scenarios": 3,
        "st01_negative_controls": 30,
    }

    combined_docs = (
        CONTRACT_DOC + "\n" + ST02_PROMPT_DOC + "\n" + PARENT_TEST_PATH.read_text(encoding="utf-8")
    ).lower()
    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == 5
    for item in unexercised:
        assert item["capability_id"].startswith("UNEXERCISED-")
        assert item["area"]
        assert item["reason"]
        assert (ROOT / item["evidence_ref"]).is_file()
        assert item["contract_keyword"] in combined_docs, item["capability_id"]
