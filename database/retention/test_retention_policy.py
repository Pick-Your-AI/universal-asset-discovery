"""Tests for the retention engine and SQL snippet. Synthetic data only.

The live SQL test runs only when UAD_TEST_PG_CONTAINER names a disposable
PostgreSQL 16 container; otherwise it is skipped, never reported as passed.
"""
from dataclasses import fields
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import os
from pathlib import Path
import re
import secrets
import subprocess
from urllib.parse import urlsplit, urlunsplit

import pytest

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("retention_policy", HERE / "retention_policy.py")
rp = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rp)

C = rp.RetentionClass
A = rp.Action
DAY = timedelta(days=1)
T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)
TENANT_A = "00000000-0000-4000-8000-00000000000a"
TENANT_B = "00000000-0000-4000-8000-00000000000b"
DEVICE_1 = "00000000-0000-4000-8000-000000000d01"
DEVICE_2 = "00000000-0000-4000-8000-000000000d02"
SOURCE = "b418a908-a91a-4e19-aea9-6313375a8a53"  # synthetic BOINC source in tests/fixtures


def policy(tenant, raw=30, projected=90, audit=365, backups=35, grace=0):
    return rp.TenantPolicy(tenant, {C.RAW_DATA: raw * DAY, C.PROJECTED_HISTORY: projected * DAY,
                                    C.AUDIT_LOGS: audit * DAY, C.PLATFORM_BACKUPS: backups * DAY},
                           consent_grace=grace * DAY)


def record(n, cls, tenant=TENANT_A, device=DEVICE_1, created=T0):
    rid = f"00000000-0000-4000-9000-{n:012d}"
    return rp.Record(rid, tenant, cls, created, hashlib.sha256(f"synthetic-{n}".encode()).hexdigest(),
                     device, SOURCE, f"synthetic-record-{n}")


def engine(*records, policies=(TENANT_A,)):
    clock = rp.VirtualClock(T0)
    eng = rp.RetentionEngine(clock)
    for tenant in policies:
        eng.set_policy(policy(tenant))
    for r in records:
        eng.add(r)
    return clock, eng


def actions(report):
    return {d.record_id: d.action for d in report.decisions}


# --- required: virtual-clock dry run --------------------------------------
def test_virtual_clock_dry_run_changes_nothing_and_matches_commit():
    recs = [record(1, C.RAW_DATA), record(2, C.PROJECTED_HISTORY), record(3, C.AUDIT_LOGS),
            record(4, C.PLATFORM_BACKUPS)]
    clock, eng = engine(*recs)
    clock.advance(40 * DAY)  # past raw (30) and backups (35), within projected (90) and audit (365)
    dry = eng.sweep(dry_run=True)
    assert len(eng.records) == 4 and eng.tombstones == [] and eng.audit_counts == []
    assert actions(dry) == {recs[0].record_id: A.EXPIRED_TTL, recs[1].record_id: A.RETAINED,
                            recs[2].record_id: A.RETAINED, recs[3].record_id: A.EXPIRED_TTL}
    committed = eng.sweep(dry_run=False)
    assert committed.decisions == dry.decisions and committed.tombstones == dry.tombstones
    assert set(eng.records) == {recs[1].record_id, recs[2].record_id}


def test_each_class_expires_on_its_own_ttl_boundary():
    recs = {cls: record(i, cls) for i, cls in enumerate(C, 1)}
    clock, eng = engine(*recs.values())
    ttl = policy(TENANT_A).ttl
    for cls, rec in recs.items():
        assert eng.decide(rec, T0 + ttl[cls] - timedelta(seconds=1)).action is A.RETAINED
        assert eng.decide(rec, T0 + ttl[cls]).action is A.EXPIRED_TTL


def test_virtual_clock_cannot_go_backwards_and_naive_times_fail():
    clock = rp.VirtualClock(T0)
    with pytest.raises(ValueError):
        clock.advance(-DAY)
    with pytest.raises(rp.PolicyError):
        rp.VirtualClock(datetime(2026, 1, 1))


# --- required: synthetic legal hold ---------------------------------------
def test_legal_hold_wins_over_ttl_and_consent_and_covers_only_its_scope():
    held_raw = record(1, C.RAW_DATA, device=DEVICE_1)
    other_raw = record(2, C.RAW_DATA, device=DEVICE_2)
    clock, eng = engine(held_raw, other_raw)
    eng.place_hold(rp.LegalHold("hold-synthetic-1", TENANT_A, "device", DEVICE_1, T0))
    eng.set_consent(rp.Consent(TENANT_A, None, revoked_at=T0 + DAY))
    clock.advance(400 * DAY)
    report = eng.sweep(dry_run=False)
    assert actions(report) == {held_raw.record_id: A.HELD, other_raw.record_id: A.EXPIRED_CONSENT}
    assert set(eng.records) == {held_raw.record_id}
    assert [t.record_id for t in eng.tombstones] == [other_raw.record_id]

    eng.release_hold("hold-synthetic-1")
    clock.advance(DAY)
    assert actions(eng.sweep(dry_run=False)) == {held_raw.record_id: A.EXPIRED_CONSENT}
    assert eng.records == {}


def test_hold_of_another_tenant_does_not_protect():
    rec = record(1, C.RAW_DATA, tenant=TENANT_A)
    clock, eng = engine(rec, policies=(TENANT_A, TENANT_B))
    eng.place_hold(rp.LegalHold("hold-b", TENANT_B, "tenant", None, T0))
    clock.advance(31 * DAY)
    assert actions(eng.sweep()) == {rec.record_id: A.EXPIRED_TTL}


def test_hold_scope_validation():
    with pytest.raises(rp.PolicyError):
        rp.LegalHold("h", TENANT_A, "tenant", DEVICE_1, T0)
    with pytest.raises(rp.PolicyError):
        rp.LegalHold("h", TENANT_A, "record", None, T0)
    with pytest.raises(rp.PolicyError):
        rp.LegalHold("h", TENANT_A, "subject", "x", T0)


# --- required: tenant expiry ----------------------------------------------
def test_tenant_policies_expire_independently():
    a = record(1, C.RAW_DATA, tenant=TENANT_A)
    b = record(2, C.RAW_DATA, tenant=TENANT_B)
    clock = rp.VirtualClock(T0)
    eng = rp.RetentionEngine(clock)
    eng.set_policy(policy(TENANT_A, raw=7))
    eng.set_policy(policy(TENANT_B, raw=60))
    eng.add(a)
    eng.add(b)
    clock.advance(10 * DAY)
    report = eng.sweep(dry_run=False)
    assert actions(report) == {a.record_id: A.EXPIRED_TTL, b.record_id: A.RETAINED}
    assert report.counts == {(TENANT_A, "raw_data", "expired_ttl"): 1, (TENANT_B, "raw_data", "retained"): 1}


def test_missing_or_incomplete_policy_fails_closed():
    clock, eng = engine(record(1, C.RAW_DATA, tenant=TENANT_B))  # policy only for tenant A
    clock.advance(1000 * DAY)
    with pytest.raises(rp.PolicyError):
        eng.sweep(dry_run=False)
    assert len(eng.records) == 1 and eng.tombstones == []
    with pytest.raises(rp.PolicyError):
        rp.TenantPolicy(TENANT_A, {C.RAW_DATA: DAY})
    with pytest.raises(rp.PolicyError):
        policy(TENANT_A, raw=-1)


def test_consent_revocation_expires_raw_and_projected_only_after_grace():
    recs = [record(i, cls) for i, cls in enumerate(C, 1)]
    clock = rp.VirtualClock(T0)
    eng = rp.RetentionEngine(clock)
    eng.set_policy(policy(TENANT_A, grace=2))
    for r in recs:
        eng.add(r)
    eng.set_consent(rp.Consent(TENANT_A, DEVICE_1, revoked_at=T0 + DAY))
    clock.advance(2 * DAY)
    assert set(actions(eng.sweep()).values()) == {A.RETAINED}
    clock.advance(DAY)  # revoked_at + grace reached
    assert actions(eng.sweep()) == {recs[0].record_id: A.EXPIRED_CONSENT, recs[1].record_id: A.EXPIRED_CONSENT,
                                    recs[2].record_id: A.RETAINED, recs[3].record_id: A.RETAINED}


# --- required: lineage tombstone ------------------------------------------
def test_lineage_tombstone_keeps_provenance_without_payload():
    raw, audit = record(1, C.RAW_DATA), record(2, C.AUDIT_LOGS)
    clock, eng = engine(raw, audit)
    clock.advance(400 * DAY)
    report = eng.sweep(dry_run=False)
    assert [t.record_id for t in report.tombstones] == [raw.record_id]  # audit expiry keeps counts only
    tomb = report.tombstones[0]
    assert (tomb.tenant_id, tomb.device_id, tomb.source_id, tomb.source_record_id, tomb.payload_sha256) == \
           (raw.tenant_id, raw.device_id, raw.source_id, raw.source_record_id, raw.payload_sha256)
    assert tomb.reason is A.EXPIRED_TTL and tomb.effective_at == T0 + 400 * DAY
    assert {f.name for f in fields(rp.Tombstone)}.isdisjoint({"payload", "raw_value", "normalized_value"})
    assert eng.audit_counts == [{(TENANT_A, "raw_data", "expired_ttl"): 1,
                                 (TENANT_A, "audit_logs", "expired_ttl"): 1}]
    # Deterministic id: the same record always maps to the same tombstone.
    assert tomb.tombstone_id == rp._tombstone(raw, A.EXPIRED_TTL, T0).tombstone_id


def test_restore_removes_tombstoned_and_newly_expired_records_unless_held():
    deleted = record(1, C.RAW_DATA, device=DEVICE_2)               # tombstoned after the backup
    held = record(2, C.RAW_DATA, device=DEVICE_1)                   # tombstoned, then put on hold
    expired_since = record(3, C.PROJECTED_HISTORY, created=T0 - 85 * DAY)  # only in the backup; no tombstone
    fresh = record(4, C.PROJECTED_HISTORY, created=T0 + 10 * DAY)
    clock, eng = engine(deleted, held)
    snapshot = [deleted, held, expired_since, fresh]
    clock.advance(31 * DAY)
    eng.sweep(dry_run=False)
    assert {t.record_id for t in eng.tombstones} == {deleted.record_id, held.record_id}
    eng.place_hold(rp.LegalHold("hold-synthetic-2", TENANT_A, "record", held.record_id, clock.now()))
    clock.advance(DAY)
    report = eng.reconcile_restore("backup-synthetic-1", snapshot)
    assert report.kept == (fresh.record_id,)
    assert report.removed == tuple(sorted([deleted.record_id, expired_since.record_id]))
    assert report.held == (held.record_id,)


def test_restore_fails_closed_for_tenant_without_policy():
    clock, eng = engine()
    with pytest.raises(rp.PolicyError):
        eng.reconcile_restore("backup-synthetic-2", [record(1, C.RAW_DATA, tenant=TENANT_B)])


# --- SQL snippet -----------------------------------------------------------
SQL = (HERE / "retention_schema.sql").read_text()
ROLLBACK = (HERE / "retention_schema_rollback.sql").read_text()
TABLES = re.findall(r"CREATE TABLE user_data\.(\w+)", SQL)


def test_sql_tables_force_rls_and_have_no_payload_columns():
    assert TABLES == ["retention_policies", "consents", "legal_holds", "retention_tombstones",
                      "retention_audit_counts"]
    for table in TABLES:
        assert f"ALTER TABLE user_data.{table} FORCE ROW LEVEL SECURITY;" in SQL, table
        assert f"CREATE POLICY tenant_isolation ON user_data.{table}" in SQL, table
        assert f"DROP TABLE IF EXISTS user_data.{table};" in ROLLBACK, table
    assert not re.search(r"\b(payload|raw_value|normalized_value)\s+(jsonb|bytea|text)", SQL)
    assert "GRANT ALL" not in SQL and "UPDATE" not in SQL and "DELETE" not in SQL


def test_sql_enumerations_match_engine():
    classes = "'" + "', '".join(c.value for c in C) + "'"
    assert SQL.count(f"record_class IN ({classes})") == 2
    assert "reason IN ('expired_ttl', 'expired_consent')" in SQL
    assert {c.value for c in rp.TOMBSTONED} == {"raw_data", "projected_history", "platform_backups"}
    actions_sql = "'" + "', '".join(a.value for a in A) + "'"
    assert f"action IN ({actions_sql})" in SQL


def _dsn_for(dsn, database):
    if not database:
        return dsn
    if dsn.startswith(("postgres://", "postgresql://")):
        parts = urlsplit(dsn)
        return urlunsplit((parts.scheme, parts.netloc, f"/{database}", parts.query, parts.fragment))
    return f"{dsn} dbname={database}"


@pytest.mark.skipif(not (os.environ.get("UAD_TEST_PG_CONTAINER") or os.environ.get("UAD_TEST_PG_DSN")),
                    reason="live PostgreSQL not configured: set UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN")
def test_sql_applies_rolls_back_and_reapplies_on_postgres():
    container = os.environ.get("UAD_TEST_PG_CONTAINER")
    dsn = os.environ.get("UAD_TEST_PG_DSN")
    scratch = None

    def run_psql(sql, database=None, transaction=True, expect_ok=True):
        flags = ["-X", "-q", "-At", "-v", "ON_ERROR_STOP=1", "-v", "VERBOSITY=verbose"]
        if transaction:
            flags.append("--single-transaction")
        if container:
            cmd = ["docker", "exec", "-i", container, "psql",
                   "-U", os.environ.get("UAD_TEST_PG_USER", "postgres")]
            if database:
                cmd += ["-d", database]
            cmd += flags
        else:
            cmd = ["psql", "-d", _dsn_for(dsn, database), *flags]
        result = subprocess.run(cmd, input=sql, capture_output=True, text=True, timeout=120)
        assert (result.returncode == 0) == expect_ok, result.stderr
        return result.stdout.strip() if expect_ok else result.stderr

    def psql(sql, expect_ok=True):
        return run_psql(sql, database=scratch, transaction=True, expect_ok=expect_ok)

    if dsn and not container:
        scratch = "uad_retention_" + secrets.token_hex(4)
        run_psql(f'CREATE DATABASE "{scratch}";', transaction=False)
    try:
        count = ("SELECT count(*) FROM pg_tables WHERE schemaname = 'user_data' "
                 "AND tablename IN ('" + "', '".join(TABLES) + "');")
        psql(SQL)
        assert psql(count) == "5"
        psql(ROLLBACK)
        assert psql(count) == "0"
        psql(SQL)
        try:
            error = psql("INSERT INTO user_data.legal_holds VALUES (gen_random_uuid(), "
                         f"'{TENANT_A}', 'tenant', gen_random_uuid(), 'synthetic', now(), NULL);", expect_ok=False)
            assert "23514" in error and "legal_holds_target_matches_scope" in error
            seen = psql(f"SELECT set_config('uad.tenant_id', '{TENANT_A}', true) \\g /dev/null\n"
                        f"INSERT INTO user_data.retention_policies (tenant_id, record_class, ttl) "
                        f"VALUES ('{TENANT_A}', 'raw_data', interval '30 days');\n"
                        f"SET LOCAL ROLE uad_retention_worker;\n"
                        f"SELECT set_config('uad.tenant_id', '{TENANT_B}', true) \\g /dev/null\n"
                        f"SELECT count(*) FROM user_data.retention_policies;\n"
                        f"SELECT set_config('uad.tenant_id', '{TENANT_A}', true) \\g /dev/null\n"
                        f"SELECT count(*) FROM user_data.retention_policies;")
            assert seen.split() == ["0", "1"]  # tenant B sees none of tenant A's policy; tenant A sees its own
        finally:
            psql(ROLLBACK)
    finally:
        if scratch:
            run_psql(f'DROP DATABASE IF EXISTS "{scratch}";', transaction=False)
