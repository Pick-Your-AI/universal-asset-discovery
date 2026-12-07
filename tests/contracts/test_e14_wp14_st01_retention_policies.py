"""Offline contract tests for UAD-E14-WP14-T01-ST01 (#1099).

Exercises every synthetic case and negative control at
``tests/fixtures/uad/e14/retention/policy/`` against the parent T01 module
(``database/retention/retention_policy.py``) and DDL
(``database/retention/retention_schema.sql`` /
``database/retention/retention_schema_rollback.sql``), covering:
  - Virtual-clock dry-run sweeps and commit parity
  - Synthetic legal hold precedence (record, device, tenant) and lifecycle
  - Independent tenant expiry schedules and consent-grace separation
  - Payload-free deterministic UUIDv5 lineage tombstones and audit counts
  - Restore reconciliation (kept, removed, held) and fail-closed validation

Python 3.12+ stdlib only, 100% offline, synthetic data only.
"""
from __future__ import annotations

from dataclasses import fields
from datetime import datetime, timedelta, timezone
import importlib.util
import json
from pathlib import Path
import re
import sys
import uuid

import pytest

ROOT = Path(__file__).resolve().parents[2]
T01_DIR = ROOT / "database" / "retention"
MODULE_PATH = T01_DIR / "retention_policy.py"
SQL_PATH = T01_DIR / "retention_schema.sql"
ROLLBACK_PATH = T01_DIR / "retention_schema_rollback.sql"
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e14" / "retention" / "policy"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e14-14-retention-policy.md"

DAY = timedelta(days=1)
FORBIDDEN_PAYLOAD_FIELDS = frozenset({"payload", "raw_value", "normalized_value"})


def _load_t01_module(source: str | None = None, name: str = "retention_policy_st01_1099"):
    spec = importlib.util.spec_from_file_location(name, MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod  # register before exec_module for Python 3.12+ dataclasses
    if source is None:
        spec.loader.exec_module(mod)
    else:
        mod.__file__ = str(MODULE_PATH)
        exec(compile(source, str(MODULE_PATH), "exec"), mod.__dict__)
    return mod


rp = _load_t01_module()
FORWARD_SQL = SQL_PATH.read_text(encoding="utf-8")
ROLLBACK_SQL = ROLLBACK_PATH.read_text(encoding="utf-8")
CASES_DATA = json.loads(CASES_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CASES = CASES_DATA["cases"]
CONTROLS = CONTROLS_DATA["controls"]
T0 = datetime.fromisoformat(CASES_DATA["t0"])


def _ts(raw: str | None) -> datetime | None:
    if raw is None:
        return None
    return datetime.fromisoformat(raw)


def _build_policy(mod, spec: dict):
    ttl = {mod.RetentionClass(k): v * DAY for k, v in spec["ttl_days"].items()}
    return mod.TenantPolicy(
        tenant_id=spec["tenant_id"],
        ttl=ttl,
        consent_grace=spec.get("consent_grace_days", 0) * DAY,
    )


def _build_record(mod, spec: dict):
    return mod.Record(
        record_id=spec["record_id"],
        tenant_id=spec["tenant_id"],
        record_class=mod.RetentionClass(spec["record_class"]),
        created_at=_ts(spec["created_at"]),
        payload_sha256=spec["payload_sha256"],
        device_id=spec.get("device_id"),
        source_id=spec.get("source_id"),
        source_record_id=spec.get("source_record_id"),
    )


def _build_consent(mod, spec: dict):
    return mod.Consent(
        tenant_id=spec["tenant_id"],
        device_id=spec.get("device_id"),
        revoked_at=_ts(spec.get("revoked_at")),
    )


def _build_hold(mod, spec: dict):
    return mod.LegalHold(
        hold_id=spec["hold_id"],
        tenant_id=spec["tenant_id"],
        scope=spec["scope"],
        target_id=spec.get("target_id"),
        placed_at=_ts(spec["placed_at"]),
        released_at=_ts(spec.get("released_at")),
    )


def _actions_map(report) -> dict[str, str]:
    return {d.record_id: d.action.value for d in report.decisions}


def _details_map(report) -> dict[str, str]:
    return {d.record_id: d.detail for d in report.decisions}


def _expected_counts(entries: list[dict], key_field: str = "action") -> dict[tuple[str, str, str], int]:
    return {(e["tenant_id"], e["record_class"], e[key_field]): e["count"] for e in entries}


def _check_retention_ddl_contracts(forward_sql: str, rollback_sql: str, mod=rp) -> list[str]:
    problems: list[str] = []
    tables = re.findall(r"CREATE TABLE user_data\.(\w+)", forward_sql)
    expected_tables = [
        "retention_policies",
        "consents",
        "legal_holds",
        "retention_tombstones",
        "retention_audit_counts",
    ]
    if tables != expected_tables:
        problems.append(f"unexpected tables: {tables!r} != {expected_tables!r}")
    for table in expected_tables:
        if f"ALTER TABLE user_data.{table} ENABLE ROW LEVEL SECURITY;" not in forward_sql:
            problems.append(f"missing ENABLE ROW LEVEL SECURITY for user_data.{table}")
        if f"ALTER TABLE user_data.{table} FORCE ROW LEVEL SECURITY;" not in forward_sql:
            problems.append(f"missing FORCE ROW LEVEL SECURITY for user_data.{table}")
        if f"CREATE POLICY tenant_isolation ON user_data.{table}" not in forward_sql:
            problems.append(f"missing tenant_isolation policy for user_data.{table}")
        if f"DROP TABLE IF EXISTS user_data.{table};" not in rollback_sql:
            problems.append(f"missing DROP TABLE IF EXISTS user_data.{table}; in rollback")

    if re.search(r"\b(payload|raw_value|normalized_value)\s+(jsonb|bytea|text)", forward_sql):
        problems.append("forbidden payload column detected in retention schema")
    if re.search(r"\b(GRANT ALL|UPDATE|DELETE)\b", forward_sql):
        problems.append("forbidden grant/DML privilege detected in retention schema")

    classes_sql = "'" + "', '".join(c.value for c in mod.RetentionClass) + "'"
    if forward_sql.count(f"record_class IN ({classes_sql})") != 2:
        problems.append("record_class CHECK clauses do not match RetentionClass")
    tombstoned_sql = "'" + "', '".join(c.value for c in (
        mod.RetentionClass.RAW_DATA,
        mod.RetentionClass.PROJECTED_HISTORY,
        mod.RetentionClass.PLATFORM_BACKUPS,
    )) + "'"
    if f"record_class IN ({tombstoned_sql})" not in forward_sql:
        problems.append("retention_tombstones record_class CHECK mismatch")
    actions_sql = "'" + "', '".join(a.value for a in mod.Action) + "'"
    if f"action IN ({actions_sql})" not in forward_sql:
        problems.append("retention_audit_counts action CHECK mismatch")
    return problems


class SqlConstraintError(Exception):
    def __init__(self, sqlstate: str, constraint: str) -> None:
        super().__init__(f"{sqlstate}: {constraint}")
        self.sqlstate = sqlstate
        self.constraint = constraint


def _validate_sql_insert_against_schema(table: str, sql: str) -> None:
    if table == "legal_holds":
        m = re.search(
            r"VALUES\s*\('[^']*',\s*'[^']*',\s*'([^']*)',\s*(NULL|'[^']*')",
            sql,
        )
        assert m is not None
        scope, target = m.group(1), m.group(2)
        if (scope == "tenant") != (target == "NULL"):
            raise SqlConstraintError("23514", "legal_holds_target_matches_scope")
    elif table == "retention_tombstones":
        m = re.search(
            r"VALUES\s*\('[^']*',\s*'[^']*',\s*'([^']*)',\s*'[^']*',\s*'([^']*)',\s*'([^']*)'",
            sql,
        )
        assert m is not None
        record_class, sha, reason = m.group(1), m.group(2), m.group(3)
        if record_class not in ("raw_data", "projected_history", "platform_backups"):
            raise SqlConstraintError("23514", "retention_tombstones_record_class_check")
        if not re.fullmatch(r"[0-9a-f]{64}", sha):
            raise SqlConstraintError("23514", "retention_tombstones_payload_sha256_check")
        if reason not in ("expired_ttl", "expired_consent"):
            raise SqlConstraintError("23514", "retention_tombstones_reason_check")
    else:
        raise AssertionError(f"Unexpected table in sql_constraint_check: {table!r}")


# --- fixture & contract metadata -------------------------------------------


def test_fixture_bundle_metadata_and_contract_alignment() -> None:
    assert README_PATH.is_file()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()

    readme_text = README_PATH.read_text(encoding="utf-8")
    assert "UAD-E14-WP14-T01-ST01" in readme_text
    assert "#1099" in readme_text

    for payload in (CASES_DATA, CONTROLS_DATA):
        assert payload["contract"] == "uad.e14.retention.policy"
        assert payload["issue"] == 1099
        assert payload["work_item"] == "UAD-E14-WP14-T01-ST01"
        assert payload["synthetic"] is True
        assert payload["synthetic_only"] is True
        assert payload["contains_real_pii_or_serials"] is False

    assert str(rp.TOMBSTONE_NAMESPACE) == CASES_DATA["tombstone_namespace"]
    assert {c["category"] for c in CASES} >= {
        "virtual_clock_dry_run",
        "legal_hold",
        "tenant_expiry",
        "lineage_tombstone",
    }
    assert _check_retention_ddl_contracts(FORWARD_SQL, ROLLBACK_SQL) == []


# --- positive fixture cases ------------------------------------------------


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_retention_policy_fixture_cases(case: dict) -> None:
    clock = rp.VirtualClock(T0)
    eng = rp.RetentionEngine(clock)
    for pol in case.get("policies", []):
        eng.set_policy(_build_policy(rp, pol))

    name = case["name"]

    if name == "virtual-clock-dry-run-and-commit-parity":
        for rec in case["records"]:
            eng.add(_build_record(rp, rec))
        previous_dry = None
        for step in case["steps"]:
            clock.advance(step["advance_days"] * DAY)
            report = eng.sweep(dry_run=step["dry_run"])
            exp = step["expect"]
            assert report.at == _ts(exp["at"])
            assert report.dry_run is step["dry_run"]
            assert _actions_map(report) == exp["actions"]
            assert [t.record_id for t in report.tombstones] == exp["tombstone_record_ids"]
            assert sorted(eng.records) == sorted(exp["remaining_record_ids"])
            assert len(eng.tombstones) == exp["committed_tombstone_count"]
            assert len(eng.audit_counts) == exp["committed_audit_runs"]
            if step.get("matches_previous_dry_run"):
                assert previous_dry is not None
                assert report.decisions == previous_dry.decisions
                assert report.tombstones == previous_dry.tombstones
                assert report.counts == previous_dry.counts
            if "counts" in exp:
                assert report.counts == _expected_counts(exp["counts"])
                assert eng.audit_counts[-1] == report.counts
            if step["dry_run"]:
                previous_dry = report

    elif name == "per-class-ttl-exact-boundaries":
        records_by_id = {r["record_id"]: _build_record(rp, r) for r in case["records"]}
        for rec in records_by_id.values():
            eng.add(rec)
        exp = case["expect_boundary_checks"]
        for rid in exp["positive_ttl_record_ids"]:
            rec = records_by_id[rid]
            ttl = eng.policies[rec.tenant_id].ttl[rec.record_class]
            assert eng.decide(rec, rec.created_at + ttl - timedelta(seconds=1)).action is rp.Action.RETAINED
            assert eng.decide(rec, rec.created_at + ttl).action is rp.Action.EXPIRED_TTL
        zero_rec = records_by_id[exp["zero_ttl_record_id"]]
        assert eng.decide(zero_rec, zero_rec.created_at).action.value == exp["zero_ttl_action_at_creation"]

    elif name == "legal-hold-precedence-record-device-tenant-scopes":
        for rec in case["records"]:
            eng.add(_build_record(rp, rec))
        for con in case["consents"]:
            eng.set_consent(_build_consent(rp, con))
        for hold in case["holds"]:
            eng.place_hold(_build_hold(rp, hold))
        clock.advance(case["advance_days"] * DAY)
        report = eng.sweep(dry_run=False)
        exp = case["expect"]
        assert _actions_map(report) == exp["actions"]
        details = _details_map(report)
        for rid, expected_detail in exp["details"].items():
            assert details[rid] == expected_detail
        assert [t.record_id for t in eng.tombstones] == exp["tombstone_record_ids"]
        assert sorted(eng.records) == sorted(exp["remaining_record_ids"])

    elif name == "legal-hold-lifecycle-release-allows-expiry":
        rec = _build_record(rp, case["records"][0])
        eng.add(rec)
        for con in case["consents"]:
            eng.set_consent(_build_consent(rp, con))
        hold = _build_hold(rp, case["hold"])
        eng.place_hold(hold)
        exp = case["expect"]

        # Before placed_at (at T0): hold does not apply, record is still retained.
        assert eng.decide(rec, T0).action.value == exp["before_placed_action"]

        # Advance 400 days while hold is active: hold wins over both TTL and consent.
        clock.advance(400 * DAY)
        active_report = eng.sweep(dry_run=False)
        assert _actions_map(active_report) == {rec.record_id: exp["active_at_day_400_action"]}
        assert eng.tombstones == []

        # Release hold at day 400, then advance 1 day -> next sweep expires the record.
        eng.release_hold(hold.hold_id)
        clock.advance(DAY)
        released_report = eng.sweep(dry_run=False)
        assert _actions_map(released_report) == {rec.record_id: exp["after_release_action"]}
        assert eng.records == {}
        assert [t.tombstone_id for t in eng.tombstones] == [exp["tombstone_id"]]

    elif name == "tenant-expiry-independent-policies":
        for rec in case["records"]:
            eng.add(_build_record(rp, rec))
        clock.advance(case["advance_days"] * DAY)
        report = eng.sweep(dry_run=False)
        exp = case["expect"]
        assert _actions_map(report) == exp["actions"]
        assert [t.tombstone_id for t in eng.tombstones] == exp["tombstone_ids"]
        assert report.counts == _expected_counts(exp["counts"])

    elif name == "consent-revocation-grace-and-class-scoping":
        for rec in case["records"]:
            eng.add(_build_record(rp, rec))
        for con in case["consents"]:
            eng.set_consent(_build_consent(rp, con))
        exp = case["expect"]
        # Consent revoked at T0 + 1d, grace = 2d -> expires at T0 + 3d.
        clock.advance(3 * DAY - timedelta(seconds=1))
        assert _actions_map(eng.sweep(dry_run=True)) == exp["before_grace_end_actions"]
        clock.advance(timedelta(seconds=1))
        assert _actions_map(eng.sweep(dry_run=True)) == exp["at_grace_end_actions"]

    elif name == "lineage-tombstone-provenance-and-audit-counts":
        for rec in case["records"]:
            eng.add(_build_record(rp, rec))
        clock.advance(case["advance_days"] * DAY)
        report = eng.sweep(dry_run=False)
        exp = case["expect"]
        tomb_field_names = {f.name for f in fields(rp.Tombstone)}
        assert tomb_field_names.isdisjoint(set(exp["forbidden_tombstone_fields"]))
        assert len(report.tombstones) == len(exp["tombstones"])

        actual_by_rid = {t.record_id: t for t in report.tombstones}
        for exp_t in exp["tombstones"]:
            actual = actual_by_rid[exp_t["record_id"]]
            assert actual.tombstone_id == exp_t["tombstone_id"]
            assert actual.tenant_id == exp_t["tenant_id"]
            assert actual.record_class.value == exp_t["record_class"]
            assert actual.device_id == exp_t["device_id"]
            assert actual.source_id == exp_t["source_id"]
            assert actual.source_record_id == exp_t["source_record_id"]
            assert actual.payload_sha256 == exp_t["payload_sha256"]
            assert actual.reason.value == exp_t["reason"]
            assert actual.effective_at == _ts(exp["effective_at"])
            # UUIDv5 determinism check
            expected_v5 = str(
                uuid.uuid5(rp.TOMBSTONE_NAMESPACE, f"{exp_t['tenant_id']}:{exp_t['record_id']}")
            )
            assert actual.tombstone_id == expected_v5
        assert report.counts == _expected_counts(exp["counts"])
        assert eng.audit_counts == [report.counts]

    elif name == "restore-reconciliation-tombstones-expiry-and-holds":
        live = [_build_record(rp, r) for r in case["live_records"]]
        snap_only = [_build_record(rp, r) for r in case["snapshot_only_records"]]
        for rec in live:
            eng.add(rec)
        clock.advance(case["sweep_at_days"] * DAY)
        eng.sweep(dry_run=False)
        for h in case["post_sweep_holds"]:
            eng.place_hold(
                rp.LegalHold(
                    hold_id=h["hold_id"],
                    tenant_id=h["tenant_id"],
                    scope=h["scope"],
                    target_id=h["target_id"],
                    placed_at=clock.now(),
                )
            )
        clock.advance(case["restore_advance_days"] * DAY)
        restore = eng.reconcile_restore(case["backup_id"], live + snap_only)
        exp = case["expect"]
        assert restore.backup_id == case["backup_id"]
        assert restore.kept == tuple(sorted(exp["kept"]))
        assert restore.removed == tuple(sorted(exp["removed"]))
        assert restore.held == tuple(sorted(exp["held"]))
        assert restore.counts == _expected_counts(exp["counts"], key_field="bucket")

    else:
        pytest.fail(f"Unhandled case: {name!r}")


# --- negative controls -----------------------------------------------------


def _sample_record(mod=rp, tenant: str | None = None, record_id: str | None = None, created_at=T0):
    return mod.Record(
        record_id=record_id or CASES_DATA["ids"]["rec_01"],
        tenant_id=tenant or CASES_DATA["ids"]["tenant_alpha"],
        record_class=mod.RetentionClass.RAW_DATA,
        created_at=created_at,
        payload_sha256="d46218dd23f831e41a1fc49b947bdacbc1699e02745d6bbdccd0cb3a067ea813",
        device_id=CASES_DATA["ids"]["device_alpha_1"],
        source_id=CASES_DATA["ids"]["source_synthetic"],
        source_record_id="synthetic-retention-1",
    )


def _complete_policy(mod=rp, tenant: str | None = None):
    return mod.TenantPolicy(
        tenant_id=tenant or CASES_DATA["ids"]["tenant_alpha"],
        ttl={
            mod.RetentionClass.RAW_DATA: 30 * DAY,
            mod.RetentionClass.PROJECTED_HISTORY: 90 * DAY,
            mod.RetentionClass.AUDIT_LOGS: 365 * DAY,
            mod.RetentionClass.PLATFORM_BACKUPS: 35 * DAY,
        },
        consent_grace=2 * DAY,
    )


@pytest.mark.parametrize("control", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_retention_policy_negative_controls(control: dict) -> None:
    kind = control["kind"]
    exp = control.get("expect", {})

    if kind == "engine_validation":
        scenario = control["scenario"]

        if scenario == "missing_policy_sweep":
            clock = rp.VirtualClock(T0)
            eng = rp.RetentionEngine(clock)
            eng.set_policy(_complete_policy())
            eng.add(_sample_record(tenant=CASES_DATA["ids"]["tenant_alpha"], record_id=CASES_DATA["ids"]["rec_01"]))
            eng.add(_sample_record(tenant=control["tenant_id"], record_id=CASES_DATA["ids"]["rec_02"]))
            clock.advance(400 * DAY)
            with pytest.raises(rp.PolicyError, match=exp["message_substring"]):
                eng.sweep(dry_run=False)
            assert len(eng.records) == 2
            assert eng.tombstones == []
            assert eng.audit_counts == []

        elif scenario == "missing_policy_restore":
            clock = rp.VirtualClock(T0)
            eng = rp.RetentionEngine(clock)
            eng.set_policy(_complete_policy())
            with pytest.raises(rp.PolicyError, match=exp["message_substring"]):
                eng.reconcile_restore(
                    "backup-synthetic-nc",
                    [_sample_record(tenant=control["tenant_id"], record_id=CASES_DATA["ids"]["rec_01"])],
                )

        elif scenario == "incomplete_policy":
            omit = rp.RetentionClass(control["omitted_class"])
            ttl = {c: 30 * DAY for c in rp.RetentionClass if c is not omit}
            with pytest.raises(rp.PolicyError, match=exp["message_substring"]):
                rp.TenantPolicy(control["tenant_id"], ttl)

        elif scenario == "empty_tenant_id":
            ttl = {c: 30 * DAY for c in rp.RetentionClass}
            with pytest.raises(rp.PolicyError, match=exp["message_substring"]):
                rp.TenantPolicy(control["tenant_id"], ttl)

        elif scenario == "negative_ttl":
            ttl = {c: 30 * DAY for c in rp.RetentionClass}
            ttl[rp.RetentionClass(control["bad_class"])] = control["ttl_days"] * DAY
            with pytest.raises(rp.PolicyError, match=exp["message_substring"]):
                rp.TenantPolicy(control["tenant_id"], ttl)

        elif scenario == "non_timedelta_ttl":
            ttl = {c: 30 * DAY for c in rp.RetentionClass}
            ttl[rp.RetentionClass(control["bad_class"])] = control["ttl_value"]
            with pytest.raises(rp.PolicyError, match=exp["message_substring"]):
                rp.TenantPolicy(control["tenant_id"], ttl)

        elif scenario == "negative_consent_grace":
            ttl = {c: 30 * DAY for c in rp.RetentionClass}
            with pytest.raises(rp.PolicyError, match=exp["message_substring"]):
                rp.TenantPolicy(
                    control["tenant_id"],
                    ttl,
                    consent_grace=control["consent_grace_days"] * DAY,
                )

        elif scenario == "naive_clock_start":
            naive = datetime.fromisoformat(control["naive_timestamp"])
            assert naive.tzinfo is None
            with pytest.raises(rp.PolicyError, match=exp["message_substring"]):
                rp.VirtualClock(naive)

        elif scenario == "clock_backwards":
            clock = rp.VirtualClock(T0)
            with pytest.raises(ValueError, match=exp["message_substring"]):
                clock.advance(control["delta_days"] * DAY)

        elif scenario == "naive_record_created_at":
            naive = datetime.fromisoformat(control["naive_timestamp"])
            clock = rp.VirtualClock(T0)
            eng = rp.RetentionEngine(clock)
            eng.set_policy(_complete_policy())
            eng.add(_sample_record(created_at=naive))
            with pytest.raises(rp.PolicyError, match=exp["message_substring"]):
                eng.sweep(dry_run=True)

        elif scenario == "invalid_legal_hold":
            h = control["hold"]
            with pytest.raises(rp.PolicyError, match=exp["message_substring"]):
                rp.LegalHold(h["hold_id"], h["tenant_id"], h["scope"], h["target_id"], T0)

        elif scenario == "duplicate_record":
            clock = rp.VirtualClock(T0)
            eng = rp.RetentionEngine(clock)
            eng.add(_sample_record(record_id=control["record_id"]))
            with pytest.raises(ValueError, match=exp["message_substring"]):
                eng.add(_sample_record(record_id=control["record_id"]))

        elif scenario == "cross_tenant_hold":
            clock = rp.VirtualClock(T0)
            eng = rp.RetentionEngine(clock)
            eng.set_policy(_complete_policy(tenant=control["record_tenant"]))
            eng.set_policy(_complete_policy(tenant=control["hold_tenant"]))
            rec = _sample_record(tenant=control["record_tenant"])
            eng.add(rec)
            eng.place_hold(rp.LegalHold("hold-synthetic-other-tenant", control["hold_tenant"], "tenant", None, T0))
            clock.advance(control["advance_days"] * DAY)
            assert _actions_map(eng.sweep(dry_run=True)) == {rec.record_id: exp["action"]}

        elif scenario == "catalog_class_rejected":
            for bad_cls in control["rejected_classes"]:
                with pytest.raises(ValueError):
                    rp.RetentionClass(bad_cls)

        elif scenario == "future_tombstone_restore":
            clock = rp.VirtualClock(T0)
            eng = rp.RetentionEngine(clock)
            eng.set_policy(_complete_policy())
            fresh = _sample_record(record_id=CASES_DATA["ids"]["rec_05"], created_at=T0)
            future_tomb = rp._tombstone(fresh, rp.Action.EXPIRED_TTL, T0 + 10 * DAY)
            eng.tombstones.append(future_tomb)
            clock.advance(5 * DAY)
            restore = eng.reconcile_restore("backup-synthetic-future-tomb", [fresh])
            assert exp["bucket"] == "kept"
            assert restore.kept == (fresh.record_id,)
            assert restore.removed == ()

        else:
            pytest.fail(f"Unhandled engine_validation scenario: {scenario!r}")

    elif kind == "sql_constraint_check":
        assert control["required_pattern"] in FORWARD_SQL, control["control_id"]
        with pytest.raises(SqlConstraintError) as exc_info:
            _validate_sql_insert_against_schema(control["table"], control["sql"])
        assert exc_info.value.sqlstate == exp["sqlstate"]
        assert exc_info.value.constraint == exp["constraint"]

    elif kind == "ddl_mutation":
        old_snippet = control["old_snippet"]
        new_snippet = control["new_snippet"]
        fwd, rb = FORWARD_SQL, ROLLBACK_SQL
        if control["target"] == "forward":
            assert fwd.count(old_snippet) == 1, control["control_id"]
            fwd = fwd.replace(old_snippet, new_snippet)
        elif control["target"] == "rollback":
            assert rb.count(old_snippet) == 1, control["control_id"]
            rb = rb.replace(old_snippet, new_snippet)
        else:
            pytest.fail(f"Unsupported ddl_mutation target: {control['target']!r}")
        problems = _check_retention_ddl_contracts(fwd, rb)
        assert problems, control["control_id"]
        assert any(control["expected_problem_substring"] in p for p in problems), (
            control["control_id"],
            problems,
        )

    elif kind == "module_mutation":
        source = MODULE_PATH.read_text(encoding="utf-8")
        old_snippet = control["old_snippet"]
        new_snippet = control["new_snippet"]
        assert source.count(old_snippet) == 1, control["control_id"]
        mutant = _load_t01_module(
            source.replace(old_snippet, new_snippet),
            name=f"rp_mutant_{control['control_id'].lower().replace('-', '_')}",
        )
        broken = exp["broken_invariant"]

        if broken == "legal_hold_precedence":
            clock = mutant.VirtualClock(T0)
            eng = mutant.RetentionEngine(clock)
            eng.set_policy(_complete_policy(mod=mutant))
            rec = _sample_record(mod=mutant)
            eng.add(rec)
            eng.place_hold(mutant.LegalHold("hold-synthetic-mut", rec.tenant_id, "record", rec.record_id, T0))
            eng.set_consent(mutant.Consent(rec.tenant_id, None, revoked_at=T0 + DAY))
            clock.advance(10 * DAY)
            assert eng.sweep(dry_run=True).decisions[0].action is not mutant.Action.HELD

        elif broken == "audit_logs_no_tombstone":
            clock = mutant.VirtualClock(T0)
            eng = mutant.RetentionEngine(clock)
            eng.set_policy(_complete_policy(mod=mutant))
            audit = mutant.Record(
                record_id=CASES_DATA["ids"]["rec_03"],
                tenant_id=CASES_DATA["ids"]["tenant_alpha"],
                record_class=mutant.RetentionClass.AUDIT_LOGS,
                created_at=T0,
                payload_sha256="1ade0e75640457fda1f69db3ed451215aab2bd39f80fd27d903e251602a8ec4f",
                device_id=None,
                source_id=CASES_DATA["ids"]["source_synthetic"],
                source_record_id="synthetic-retention-3",
            )
            eng.add(audit)
            clock.advance(400 * DAY)
            report = eng.sweep(dry_run=False)
            assert len(report.tombstones) > 0  # invariant broken: audit_logs leaked a tombstone

        elif broken == "fail_closed_missing_policy":
            clock = mutant.VirtualClock(T0)
            eng = mutant.RetentionEngine(clock)
            eng.add(_sample_record(mod=mutant, tenant=CASES_DATA["ids"]["tenant_unconfigured"]))
            clock.advance(400 * DAY)
            report = eng.sweep(dry_run=True)  # invariant broken: failed open instead of PolicyError
            assert report.decisions[0].action is mutant.Action.RETAINED

        else:
            pytest.fail(f"Unsupported broken_invariant: {broken!r}")

    else:
        pytest.fail(f"Unsupported negative control kind: {kind!r}")
