"""Tests for the disposable restore drill. Synthetic data only; never a real database.

Offline tests always run every scenario of
tests/fixtures/uad/e14/restore/procedure/cases.json on the #1082 SQLite dummy
backup: corrupt archive, missing migration (pre- and post-load), integrity,
role mappings, reconciliation with tombstones and a legal hold, and recovery
targets. The live drills (real pg_dump and restore into scratch databases) run
only when UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN is set; otherwise skipped.
"""
from datetime import datetime, timedelta, timezone
import importlib.util
import json
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


rp = _load("restore_procedure", HERE / "restore_procedure.py")
live = _load("verify_db_restore_procedure", HERE / "verify_db_restore_procedure.py")
bs = rp.backup
FIXTURES = ROOT / "tests/fixtures/uad/e14/restore/procedure"
PLAN = json.loads((FIXTURES / "plan.json").read_text())
CASES = json.loads((FIXTURES / "cases.json").read_text())
CONTRACT = (ROOT / "docs/architecture/contracts/e14-16-restore-procedure.md").read_text()
T_BACKUP = "2026-02-01T00:00:00+00:00"
T_DRILL = "2026-02-01T06:00:00+00:00"
POST_LOAD = PLAN["post_load_objects"]


def dummy_backup():
    db = bs.dummy_database()
    data = bs.dummy_dump(db)
    tables = [{"schema": n.split(".")[0], "table": n.split(".")[1], "rows": 5, "sha256": d}
              for n, d in sorted(bs.dummy_table_digests(db).items())]
    manifest = bs.build_manifest("uad-backup-dummy", "local_test", T_BACKUP, "sqlite-dummy", "logical_dump",
                                 {"snapshot_at": T_BACKUP}, tables, data,
                                 {"encrypted": False, "reason": "disposable restore drill; never stored"})
    return manifest, data


def engine_and_snapshot():
    r = bs.retention
    tenant = "0d1a5d43-6c4e-4f41-9a55-1f6f0e5a0001"
    created = {"devices-0": "2026-01-20", "devices-1": "2026-01-20", "devices-2": "2026-02-01",
               "devices-3": "2026-03-01", "devices-4": "2026-03-01"}
    snapshot = [r.Record(rid, tenant, r.RetentionClass.RAW_DATA,
                         datetime.fromisoformat(day).replace(tzinfo=timezone.utc), bs.sha256_bytes(rid.encode()))
                for rid, day in created.items()]
    clock = r.VirtualClock(datetime(2026, 2, 20, tzinfo=timezone.utc))
    engine = r.RetentionEngine(clock)
    engine.set_policy(r.TenantPolicy(tenant, {c: timedelta(days=30) for c in r.RetentionClass}))
    for record in snapshot[:2]:  # live state after the backup
        engine.add(record)
    engine.sweep(dry_run=False)
    engine.place_hold(r.LegalHold("hold-drill", tenant, "record", "devices-1", clock.now()))
    clock.advance(timedelta(days=13))  # restore drill on 2026-03-05
    return engine, snapshot


def target(**changes):
    options = dict(roles=PLAN["required_roles"], extensions=PLAN["required_extensions"], post_load=POST_LOAD,
                   grants=PLAN["expected_grants"])
    options.update(changes)
    return rp.SqliteTarget(**options)


class SlowClock:
    """Each call is 1000 s after the previous one: the load appears to take 1000 s."""
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        self.t += 1000.0
        return self.t


def scenario(name):
    """Return run_drill keyword arguments for a fixture scenario."""
    manifest, data = dummy_backup()
    plan = dict(PLAN, drill_started_at=T_DRILL)
    engine, snapshot = engine_and_snapshot()
    kwargs = dict(plan=plan, manifest=manifest, data=data, target=target(), engine=engine, snapshot_records=snapshot)
    if name == "corrupt-archive":
        corrupt = bytearray(data)
        corrupt[20] ^= 1
        kwargs["data"] = bytes(corrupt)
    elif name == "invalid-manifest":
        kwargs["manifest"] = dict(manifest, environment="staging")
    elif name == "plan-without-recovery-targets":
        kwargs["plan"] = dict(plan, recovery_targets={})
    elif name == "target-not-empty":
        t = target()
        t.db.execute("CREATE TABLE leftover (x)")
        kwargs["target"] = t
    elif name == "target-not-disposable":
        kwargs["target"] = target(name="uad")
    elif name == "missing-migration-roles":
        kwargs["target"] = target(roles=[r for r in PLAN["required_roles"] if r != "uad_migrator"])
    elif name == "missing-migration-post-load":
        kwargs["target"] = target(post_load=())
    elif name == "row-lost-after-load":
        kwargs["hooks"] = {"schema_counts": lambda t: t.db.execute("DELETE FROM software_catalog__software_products WHERE rowid = 1")}
    elif name == "row-changed-after-load":
        kwargs["hooks"] = {"integrity": lambda t: t.db.execute("UPDATE hardware_catalog__products SET title = 'changed' WHERE rowid = 1")}
    elif name == "grant-drift":
        kwargs["target"] = target(grants=[*PLAN["expected_grants"], ["uad_tenant_reader", "user_data.raw_envelopes", "SELECT"]])
    elif name == "held-record-lost":
        kwargs["hooks"] = {"reconciliation": lambda t: t.db.execute("DELETE FROM user_data__devices WHERE device_id = 'devices-1'")}
    elif name == "recovery-time-exceeded":
        kwargs["clock"] = SlowClock()
    elif name == "recovery-point-too-old":
        kwargs["plan"] = dict(plan, drill_started_at="2026-02-03T00:00:00+00:00")
    return kwargs


IMPLEMENTED = {"clean-drill", "corrupt-archive", "invalid-manifest", "plan-without-recovery-targets", "target-not-empty",
               "target-not-disposable", "missing-migration-roles", "missing-migration-post-load", "row-lost-after-load",
               "row-changed-after-load", "grant-drift", "held-record-lost", "recovery-time-exceeded",
               "recovery-point-too-old"}


def test_every_fixture_scenario_is_implemented_and_labelled():
    assert CASES["synthetic"] is True and PLAN["synthetic"] is True
    assert {s["name"] for s in CASES["scenarios"]} == IMPLEMENTED
    assert rp.validate_plan(PLAN) == []


@pytest.mark.parametrize("case", CASES["scenarios"], ids=[s["name"] for s in CASES["scenarios"]])
def test_drill_scenarios_fail_closed_at_the_expected_gate(case):
    report = rp.run_drill(**scenario(case["name"]))
    assert report.failed_gate() == case["failed_gate"], report.gates
    if case["failed_gate"] is None:
        assert report.promotable and report.receipt["promotable"]
    else:
        assert any(case["expect"] in p for p in report.gates[case["failed_gate"]]), report.gates[case["failed_gate"]]
        later = rp.GATES[rp.GATES.index(case["failed_gate"]) + 1:]
        assert all(report.gates[g] == [rp.NOT_RUN] for g in later)
        assert not report.promotable and report.receipt["promotable"] is False
        assert report.receipt["drill"]["failed_gate"] == case["failed_gate"]


def test_corrupt_archive_never_reaches_the_target():
    kwargs = scenario("corrupt-archive")
    rp.run_drill(**kwargs)
    assert kwargs["target"].table_count() == 0


def test_reconciliation_deletes_tombstoned_records_and_keeps_held_ones():
    kwargs = scenario("clean-drill")
    report = rp.run_drill(**kwargs)
    expect = CASES["reconciliation"]["expect"]
    rec = report.reconciliation
    assert (list(rec.removed), list(rec.held), list(rec.kept)) == (expect["removed"], expect["held"], expect["kept"])
    t = kwargs["target"]
    assert t.present_records(rec.removed) == set() and t.present_records(rec.held) == set(rec.held)
    assert report.receipt["restore_reconciliation"] == {"at": "2026-03-05T00:00:00+00:00", "kept": 2, "removed": 2, "held": 1}


def test_receipt_is_secret_free_bound_and_reports_measurements():
    kwargs = scenario("clean-drill")
    report = rp.run_drill(**kwargs)
    assert bs.validate_receipt(report.receipt, kwargs["manifest"]) == []
    assert report.receipt["drill"]["measured"]["rpo_seconds"] == 6 * 3600
    assert report.receipt["drill"]["recovery_targets"] == PLAN["recovery_targets"]
    assert [c["name"] for c in report.receipt["checks"]] == list(rp.GATES)


def test_a_crashing_check_fails_closed():
    kwargs = scenario("clean-drill")
    def boom(t):
        raise RuntimeError("synthetic crash")
    t = kwargs["target"]
    t.table_digests = lambda: boom(t)
    report = rp.run_drill(**kwargs)
    assert report.failed_gate() == "integrity" and "RuntimeError: synthetic crash" in report.gates["integrity"][0]


def test_contract_states_mapping_and_every_gate():
    assert "`db/restore/procedure/`" in CONTRACT and "`database/restore/procedure/`" in CONTRACT
    for gate in rp.GATES:
        assert f"`{gate}`" in CONTRACT, gate
    for case in CASES["scenarios"]:
        assert f"`{case['name']}`" in CONTRACT, case["name"]


def test_no_duplicate_bare_module_names_and_no_db_directory():
    assert not (ROOT / "db").exists()
    for name in ("restore_procedure.py", "verify_db_restore_procedure.py", "test_db_restore_procedure.py"):
        found = [p for p in ROOT.rglob(name) if ".git" not in p.parts]
        assert found == [HERE / name], found


@pytest.mark.skipif(live.base.admin_from_env() is None,
                    reason="live PostgreSQL not configured: set UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN")
def test_live_restore_drills():
    results = live.run_live(live.base.admin_from_env(), log=lambda *_: None)
    assert results["clean"].promotable
    assert {label: r.failed_gate() for label, r in results.items()} == {
        "clean": None, "corrupt": "artifact_checksum", "nopost": "prerequisites_post_load",
        "tamper": "integrity", "drift": "role_mappings"}
