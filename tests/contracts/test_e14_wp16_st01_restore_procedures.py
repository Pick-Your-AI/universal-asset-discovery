"""Offline contract tests for UAD-E14-WP16-T01-ST01 (#1103).

Exercises every synthetic fixture case, expected output, and negative control at
``tests/fixtures/uad/e14/restore/procedure/`` (``plan.json``, ``cases.json``,
``expected-output.json``, ``negative-controls.json``, ``README.md``) against the
parent T01 module (``database/restore/procedure/restore_procedure.py``), live
adapter (``database/restore/procedure/verify_db_restore_procedure.py``), and
checked contract (``docs/architecture/contracts/e14-16-restore-procedure.md``).

Python 3.12+ stdlib + pytest only, 100% offline, synthetic data only.
"""
from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
T01_DIR = ROOT / "database" / "restore" / "procedure"
MODULE_PATH = T01_DIR / "restore_procedure.py"
VERIFY_PATH = T01_DIR / "verify_db_restore_procedure.py"
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e14" / "restore" / "procedure"
PLAN_PATH = FIXTURE_DIR / "plan.json"
CASES_PATH = FIXTURE_DIR / "cases.json"
EXPECTED_PATH = FIXTURE_DIR / "expected-output.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e14-16-restore-procedure.md"
WORK_ITEM_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP16-T01-ST01.md"

T_BACKUP = "2026-02-01T00:00:00+00:00"
T_DRILL = "2026-02-01T06:00:00+00:00"
SYNTHETIC_TENANT = "0d1a5d43-6c4e-4f41-9a55-1f6f0e5a0001"


def _load_module(name: str, path: Path, source: str | None = None) -> Any:
    """Load a Python module from path (or patched source), registering sys.modules first."""
    if source is None and name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    if source is None:
        spec.loader.exec_module(mod)
    else:
        mod.__file__ = str(path)
        exec(compile(source, str(path), "exec"), mod.__dict__)
    return mod


rp = _load_module("restore_procedure_st01_1103", MODULE_PATH)
live = _load_module("verify_db_restore_procedure_st01_1103", VERIFY_PATH)
bs = rp.backup

PLAN: dict[str, Any] = json.loads(PLAN_PATH.read_text(encoding="utf-8"))
CASES_DATA: dict[str, Any] = json.loads(CASES_PATH.read_text(encoding="utf-8"))
EXPECTED_DATA: dict[str, Any] = json.loads(EXPECTED_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA: dict[str, Any] = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")

BASELINE_BY_NAME: dict[str, dict[str, Any]] = {
    entry["name"]: entry for entry in EXPECTED_DATA["baseline_scenarios"]
}
ADDITIVE_CASES: list[dict[str, Any]] = EXPECTED_DATA["additive_cases"]
CONTROLS: list[dict[str, Any]] = CONTROLS_DATA["controls"]


class _SteppingClock:
    """Deterministic monotonic clock returning successive deltas from an initial value."""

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
    enc = copy.deepcopy(encryption) if encryption is not None else {
        "encrypted": False,
        "reason": "disposable restore drill; never stored",
    }
    if enc.get("encrypted") is True and "ciphertext_sha256" not in enc:
        enc["ciphertext_sha256"] = bs.sha256_bytes(data)
    manifest = bs.build_manifest(
        "uad-backup-dummy-st01",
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


def _engine_and_snapshot(retention_mod=bs.retention) -> tuple[Any, list[Any]]:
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
    engine.set_policy(r.TenantPolicy(SYNTHETIC_TENANT, {c: timedelta(days=30) for c in r.RetentionClass}))
    for record in snapshot[:2]:
        engine.add(record)
    engine.sweep(dry_run=False)
    engine.place_hold(r.LegalHold("hold-drill-synthetic", SYNTHETIC_TENANT, "record", "devices-1", clock.now()))
    clock.advance(timedelta(days=13))
    return engine, snapshot


def _make_target(mod=rp, **overrides: Any) -> Any:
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


def _baseline_kwargs(name: str, mod=rp) -> dict[str, Any]:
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
            roles=[r for r in PLAN["required_roles"] if r != "uad_migrator"],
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


# --- fixture bundle & contract alignment -----------------------------------


def test_fixture_bundle_metadata_and_contract_alignment() -> None:
    for required_path in (
        PLAN_PATH,
        CASES_PATH,
        EXPECTED_PATH,
        CONTROLS_PATH,
        README_PATH,
        CONTRACT_DOC_PATH,
        WORK_ITEM_PATH,
    ):
        assert required_path.is_file(), f"missing required file: {required_path}"

    assert PLAN["synthetic"] is True
    assert CASES_DATA["synthetic"] is True
    for payload in (EXPECTED_DATA, CONTROLS_DATA):
        assert payload["contract"] == "uad.e14.restore.procedure"
        assert payload["contract_version"] == "1.0.0"
        assert payload["issue"] == 1103
        assert payload["work_item"] == "UAD-E14-WP16-T01-ST01"
        assert payload["parent_work_item"] == "UAD-E14-WP16-T01"
        assert payload["synthetic"] is True
        assert payload["synthetic_only"] is True
        assert payload["contains_real_pii_or_serials"] is False

    readme = README_PATH.read_text(encoding="utf-8")
    assert "UAD-E14-WP16-T01-ST01" in readme
    assert "#1103" in readme
    assert "expected-output.json" in readme
    assert "negative-controls.json" in readme

    assert tuple(EXPECTED_DATA["gates_order"]) == rp.GATES
    assert EXPECTED_DATA["not_run_marker"] == rp.NOT_RUN
    assert rp.validate_plan(PLAN) == []
    assert tuple(PLAN["expected_schemas"]) == bs.SCHEMAS

    # Every cases.json scenario must have an explicit expected-output entry and doc reference.
    case_names = [s["name"] for s in CASES_DATA["scenarios"]]
    assert len(case_names) == len(set(case_names))
    assert set(case_names) == set(BASELINE_BY_NAME)
    for scenario in CASES_DATA["scenarios"]:
        expected = BASELINE_BY_NAME[scenario["name"]]
        assert expected["failed_gate"] == scenario["failed_gate"]
        assert expected["expect_problem_substring"] == scenario["expect"]
        assert f"`{scenario['name']}`" in CONTRACT_DOC

    for gate in rp.GATES:
        assert f"`{gate}`" in CONTRACT_DOC


# --- baseline fixture scenarios (cases.json + expected-output.json) --------


@pytest.mark.parametrize(
    "case",
    CASES_DATA["scenarios"],
    ids=[s["name"] for s in CASES_DATA["scenarios"]],
)
def test_baseline_restore_scenarios_match_expected_outputs(case: dict[str, Any]) -> None:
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
        assert expected["expected_not_run_gates"] == list(rp.GATES[gate_idx + 1:])
        for passed_gate in expected["expected_passed_gates"]:
            assert report.gates[passed_gate] == [], (case["name"], passed_gate, report.gates)
        assert any(
            expected["expect_problem_substring"] in msg for msg in report.gates[failed_gate]
        ), report.gates[failed_gate]
        for tail_gate in expected["expected_not_run_gates"]:
            assert report.gates[tail_gate] == [rp.NOT_RUN]


# --- additive positive scenarios (expected-output.json) --------------------


@pytest.mark.parametrize(
    "case",
    ADDITIVE_CASES,
    ids=[c["name"] for c in ADDITIVE_CASES],
)
def test_additive_restore_scenarios_match_expected_outputs(case: dict[str, Any]) -> None:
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


# --- PostgresTarget offline adapter contracts ------------------------------


def test_postgres_target_adapter_offline_contracts() -> None:
    responses = {
        "SELECT rolname FROM pg_roles": "uad_migrator\nuad_backup_reader\n",
        "SELECT extname FROM pg_extension": "plpgsql\n",
        "SELECT evtname FROM pg_event_trigger": "hardware_catalog_no_unit_columns\n",
        "SELECT count(*) FROM pg_tables": "0\n",
        "GROUP BY schemaname": "user_data 1\nhardware_catalog 1\nsoftware_catalog 1\n",
        "pg_constraint k": "",
        "role_table_grants": "uad_tenant_reader|user_data.devices|SELECT\n",
        "pg_get_userbyid": "uad_migrator|user_data.devices|OWNER\n",
        "relforcerowsecurity": "user_data.devices\n",
        "SELECT envelope_id FROM user_data.raw_envelopes": "00000000-0000-4000-8000-000000000001\n",
    }
    db = _FakePostgresAdminDB(responses)
    pg_target = live.PostgresTarget(db, "uad_restore_test_pg_offline", post_load_sql=PLAN["post_load_sql"])

    assert pg_target.environment == "local_test"
    assert pg_target.roles() == {"uad_migrator", "uad_backup_reader"}
    assert pg_target.extensions() == {"plpgsql"}
    assert pg_target.post_load_objects() == {"event_trigger:hardware_catalog_no_unit_columns"}
    assert pg_target.table_count() == 0
    assert pg_target.tables_per_schema() == {
        "user_data": 1,
        "hardware_catalog": 1,
        "software_catalog": 1,
    }
    assert pg_target.integrity_problems() == []
    assert pg_target.grants() == {
        ("uad_tenant_reader", "user_data.devices", "SELECT"),
        ("uad_migrator", "user_data.devices", "OWNER"),
        ("FORCE_RLS", "user_data.devices", "ON"),
    }

    pg_target.load(b"BEGIN; SELECT 1; COMMIT;")
    assert db.executed[-2] == ("BEGIN; SELECT 1; COMMIT;", True)
    assert db.executed[-1] == (PLAN["post_load_sql"], True)

    # Without post_load_sql, load runs only the dump transaction.
    db_no_post = _FakePostgresAdminDB()
    pg_no_post = live.PostgresTarget(db_no_post, "uad_restore_test_pg_nopost", post_load_sql=None)
    pg_no_post.load(b"SELECT 1;")
    assert db_no_post.executed == [("SELECT 1;", True)]

    # Empty id list avoids issuing ANY(ARRAY[]) queries; non-empty formats UUID casts.
    assert pg_target.present_records([]) == set()
    pg_target.delete_records([])
    present = pg_target.present_records(["00000000-0000-4000-8000-000000000001"])
    assert present == {"00000000-0000-4000-8000-000000000001"}
    pg_target.delete_records(["00000000-0000-4000-8000-000000000002"])
    assert "'00000000-0000-4000-8000-000000000002'::uuid" in db.executed[-1][0]


# --- negative controls -----------------------------------------------------


def _assert_fail_closed(report: Any, failed_gate: str, substrings: list[str]) -> None:
    assert report.failed_gate() == failed_gate, report.gates
    assert report.promotable is False
    assert report.receipt["promotable"] is False
    for sub in substrings:
        assert any(sub in msg for msg in report.gates[failed_gate]), (sub, report.gates[failed_gate])
    gate_idx = rp.GATES.index(failed_gate)
    for tail in rp.GATES[gate_idx + 1:]:
        assert report.gates[tail] == [rp.NOT_RUN]


@pytest.mark.parametrize("control", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_restore_procedure_negative_controls(control: dict[str, Any]) -> None:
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
            # Built at runtime so no secret-shaped field name or credential is stored in fixtures.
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
            corrupt = data[:-control["truncate_bytes"]]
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
            f"rp_mutant_{control['control_id'].lower().replace('-', '_')}",
            MODULE_PATH,
            source=source.replace(old_snippet, new_snippet),
        )
        broken = exp["broken_invariant"]
        if broken == "fail_closed_gate_stop":
            report = mutant.run_drill(**_baseline_kwargs("corrupt-archive", mod=mutant))
            # Invariant broken: later gates executed after corrupt archive instead of NOT_RUN.
            assert report.gates["isolated_target"] != [mutant.NOT_RUN]
        elif broken == "isolated_target_name_guard":
            report = mutant.run_drill(**_baseline_kwargs("target-not-disposable", mod=mutant))
            # Invariant broken: non-disposable target 'uad' was NOT refused.
            assert report.failed_gate() is None
        elif broken == "corrupt_archive_gate":
            report = mutant.run_drill(**_baseline_kwargs("corrupt-archive", mod=mutant))
            # Invariant broken: corrupt archive bypassed artifact_checksum.
            assert report.failed_gate() != "artifact_checksum"
        elif broken == "future_recovery_point_rejected":
            kwargs = _baseline_kwargs("clean-drill", mod=mutant)
            kwargs["plan"]["drill_started_at"] = "2026-01-31T23:59:00+00:00"
            report = mutant.run_drill(**kwargs)
            # Invariant broken: future recovery point passed recovery_targets.
            assert report.failed_gate() is None
        else:
            pytest.fail(f"Unhandled broken_invariant: {broken!r}")

    else:
        pytest.fail(f"Unsupported negative control kind: {kind!r}")
