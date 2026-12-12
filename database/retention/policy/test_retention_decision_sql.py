"""Live PostgreSQL 16 parity test for user_data.retention_decide(). Synthetic data only.

Applies database/migrations/consolidated/0000..0012 and
database/retention/policy/retention_decision.sql to a scratch database, seeds
synthetic policies, consents and legal holds, and checks that the SQL decision
equals RetentionEngine.decide() for every record at every virtual-clock step.

Skips when UAD_TEST_PG_DSN and UAD_TEST_PG_CONTAINER are unset; it is never
reported as passed without a database.
Contract: docs/architecture/contracts/e14-14-retention-policy.md (#1065).
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import os
from pathlib import Path
import secrets
import sys

import pytest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
CONSOLIDATED_DIR = ROOT / "database" / "migrations" / "consolidated"
FORWARD = (HERE / "retention_decision.sql").read_text(encoding="utf-8")
ROLLBACK = (HERE / "retention_decision_rollback.sql").read_text(encoding="utf-8")


def _load(name: str, path: Path):
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


rp = _load("retention_policy_e14_wp14_sql", ROOT / "database" / "retention" / "retention_policy.py")
C = rp.RetentionClass
DAY = timedelta(days=1)
T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)

# Synthetic identifiers only.
TENANT_A = "00000000-0000-4000-8000-1065000000aa"
TENANT_B = "00000000-0000-4000-8000-1065000000bb"
TENANT_NO_POLICY = "00000000-0000-4000-8000-1065000000cc"
DEVICE_A1 = "00000000-0000-4000-8000-106500000a01"
DEVICE_A2 = "00000000-0000-4000-8000-106500000a02"
DEVICE_A3 = "00000000-0000-4000-8000-106500000a03"
DEVICE_B1 = "00000000-0000-4000-8000-106500000b01"
HOLD_RECORD = "00000000-0000-4000-8000-1065000000d1"
HOLD_DEVICE = "00000000-0000-4000-8000-1065000000d2"
HOLD_TENANT_B = "00000000-0000-4000-8000-1065000000d3"
CONSENT_A1 = "00000000-0000-4000-8000-1065000000e1"
CONSENT_A3_OLD = "00000000-0000-4000-8000-1065000000e2"
CONSENT_A3_NEW = "00000000-0000-4000-8000-1065000000e3"
CONSENT_B_TENANT = "00000000-0000-4000-8000-1065000000e4"

POLICIES = {
    TENANT_A: ({C.RAW_DATA: 30, C.PROJECTED_HISTORY: 90, C.AUDIT_LOGS: 365, C.PLATFORM_BACKUPS: 35}, 7),
    TENANT_B: ({C.RAW_DATA: 10, C.PROJECTED_HISTORY: 20, C.AUDIT_LOGS: 30, C.PLATFORM_BACKUPS: 0}, 0),
}
# Clock steps include exact TTL, consent-grace and hold boundaries.
STEPS = (0, 9, 10, 19, 20, 26, 27, 29, 30, 34, 35, 39, 40, 59, 60, 89, 90, 120, 200, 364, 365, 400)


def _records():
    out, n = [], 0
    layout = (
        (TENANT_A, (DEVICE_A1, DEVICE_A2, DEVICE_A3, None), (0, 5)),
        (TENANT_B, (DEVICE_B1, None), (0, 15)),
    )
    for tenant, devices, offsets in layout:
        for device in devices:
            for cls in C:
                for offset in offsets:
                    n += 1
                    rid = f"00000000-0000-4000-9000-1065{n:08d}"
                    digest = hashlib.sha256(f"synthetic-1065-{n}".encode()).hexdigest()
                    out.append(rp.Record(rid, tenant, cls, T0 + offset * DAY, digest, device,
                                         None, f"synthetic-1065-{n}"))
    return out


RECORDS = _records()
HELD_RECORD_ID = RECORDS[0].record_id  # TENANT_A, DEVICE_A1, raw_data, created T0


def _engine():
    clock = rp.VirtualClock(T0)
    eng = rp.RetentionEngine(clock)
    for tenant, (ttl_days, grace) in POLICIES.items():
        eng.set_policy(rp.TenantPolicy(tenant, {c: d * DAY for c, d in ttl_days.items()},
                                       consent_grace=grace * DAY))
    for record in RECORDS:
        eng.add(record)
    # Device consent revoked on day 20 (grace 7 -> expires from day 27).
    eng.set_consent(rp.Consent(TENANT_A, DEVICE_A1, T0 + 20 * DAY))
    # DEVICE_A3: revoked on day 5, then granted again on day 6 -> the latest consent is active.
    eng.set_consent(rp.Consent(TENANT_A, DEVICE_A3, None))
    # Tenant-wide consent of TENANT_B revoked on day 39 (grace 0).
    eng.set_consent(rp.Consent(TENANT_B, None, T0 + 39 * DAY))
    eng.place_hold(rp.LegalHold(HOLD_RECORD, TENANT_A, "record", HELD_RECORD_ID, T0 + 10 * DAY))
    eng.place_hold(rp.LegalHold(HOLD_DEVICE, TENANT_A, "device", DEVICE_A2, T0 + 10 * DAY,
                                T0 + 60 * DAY))
    eng.place_hold(rp.LegalHold(HOLD_TENANT_B, TENANT_B, "tenant", None, T0 + 120 * DAY))
    return eng


def _ts(dt: datetime) -> str:
    return f"'{dt.isoformat()}'::timestamptz"


def _uuid_or_null(value: str | None) -> str:
    return "NULL" if value is None else f"'{value}'::uuid"


SEED = f"""
SET LOCAL ROLE uad_migrator;
INSERT INTO user_data.retention_policies (tenant_id, record_class, ttl, consent_grace) VALUES
{",".join(
    f"('{tenant}', '{cls.value}', interval '{days} days', interval '{grace} days')"
    for tenant, (ttl_days, grace) in POLICIES.items() for cls, days in ttl_days.items()
)},
-- Incomplete policy: the engine and SQL must both fail closed for this tenant.
('{TENANT_NO_POLICY}', 'raw_data', interval '1 day', interval '0');
INSERT INTO user_data.consents (consent_id, tenant_id, device_id, purpose, granted_at, revoked_at) VALUES
('{CONSENT_A1}', '{TENANT_A}', '{DEVICE_A1}', 'synthetic-inventory', {_ts(T0)}, {_ts(T0 + 20 * DAY)}),
('{CONSENT_A3_OLD}', '{TENANT_A}', '{DEVICE_A3}', 'synthetic-inventory', {_ts(T0)}, {_ts(T0 + 5 * DAY)}),
('{CONSENT_A3_NEW}', '{TENANT_A}', '{DEVICE_A3}', 'synthetic-inventory', {_ts(T0 + 6 * DAY)}, NULL),
('{CONSENT_B_TENANT}', '{TENANT_B}', NULL, 'synthetic-inventory', {_ts(T0)}, {_ts(T0 + 39 * DAY)});
INSERT INTO user_data.legal_holds (hold_id, tenant_id, scope, target_id, reason, placed_at, released_at) VALUES
('{HOLD_RECORD}', '{TENANT_A}', 'record', '{HELD_RECORD_ID}', 'synthetic hold', {_ts(T0 + 10 * DAY)}, NULL),
('{HOLD_DEVICE}', '{TENANT_A}', 'device', '{DEVICE_A2}', 'synthetic hold', {_ts(T0 + 10 * DAY)}, {_ts(T0 + 60 * DAY)}),
('{HOLD_TENANT_B}', '{TENANT_B}', 'tenant', NULL, 'synthetic hold', {_ts(T0 + 120 * DAY)}, NULL);
"""


def _decide_sql(tenant: str, records, at: datetime) -> str:
    rows = ",\n".join(
        f"('{r.record_id}'::uuid, '{r.record_class.value}', {_uuid_or_null(r.device_id)}, {_ts(r.created_at)})"
        for r in records
    )
    return f"""
SET LOCAL ROLE uad_retention_worker;
SELECT set_config('uad.tenant_id', '{tenant}', true);
SELECT v.record_id || '|' || user_data.retention_decide('{tenant}'::uuid, v.cls, v.record_id, v.device_id,
                                                        v.created_at, {_ts(at)})
  FROM (VALUES {rows}) AS v(record_id, cls, device_id, created_at)
 ORDER BY v.record_id;
"""


@pytest.mark.skipif(
    not (os.environ.get("UAD_TEST_PG_DSN") or os.environ.get("UAD_TEST_PG_CONTAINER")),
    reason="live PostgreSQL 16 not configured: set UAD_TEST_PG_DSN or UAD_TEST_PG_CONTAINER",
)
def test_retention_decide_matches_engine_on_postgres_16() -> None:
    v = _load("verify_consolidated_e14_wp14_retention", CONSOLIDATED_DIR / "verify_consolidated.py")
    root = v.PsqlRunner(container=os.environ.get("UAD_TEST_PG_CONTAINER"),
                        dsn=os.environ.get("UAD_TEST_PG_DSN"),
                        user=os.environ.get("UAD_TEST_PG_USER", "postgres"))
    scratch = "uad_retention_decide_" + secrets.token_hex(4)
    root.run(f"CREATE DATABASE {scratch};")
    try:
        db = root.on(scratch)
        for name in v.EXPECTED_FILES:
            db.run((CONSOLIDATED_DIR / name).read_text(encoding="utf-8"), single_transaction=True)
        db.run(FORWARD, single_transaction=True)
        db.run(SEED, single_transaction=True)

        eng = _engine()
        by_tenant = {t: [r for r in RECORDS if r.tenant_id == t] for t in POLICIES}
        seen = set()
        for step in STEPS:
            at = T0 + step * DAY
            for tenant, records in by_tenant.items():
                expected = {r.record_id: eng.decide(r, at).action.value for r in records}
                lines = db.run(_decide_sql(tenant, records, at), single_transaction=True).splitlines()
                got = dict(line.split("|", 1) for line in lines if "|" in line)
                assert got == expected, f"day {step}, tenant {tenant}"
                seen.update(expected.values())
        # The grid must exercise every action, or parity proves little.
        assert seen == {a.value for a in rp.Action}

        # Fail closed: an incomplete policy, and another tenant's RLS context, both raise.
        rec = RECORDS[0]
        for context, tenant in ((TENANT_NO_POLICY, TENANT_NO_POLICY), (TENANT_B, TENANT_A)):
            with pytest.raises(v.SqlError, match="no complete retention policy"):
                db.run(f"""
SET LOCAL ROLE uad_retention_worker;
SELECT set_config('uad.tenant_id', '{context}', true);
SELECT user_data.retention_decide('{tenant}'::uuid, 'raw_data', '{rec.record_id}'::uuid, NULL,
                                  {_ts(T0)}, {_ts(T0 + 400 * DAY)});
""", single_transaction=True)
        with pytest.raises(rp.PolicyError):
            rp.RetentionEngine(rp.VirtualClock(T0)).decide(rec, T0)

        # Least privilege: only uad_retention_worker may execute; the function is read-only.
        assert db.run(
            "SELECT has_function_privilege('uad_tenant_reader', "
            "'user_data.retention_decide(uuid,text,uuid,uuid,timestamptz,timestamptz)', 'EXECUTE');"
        ) == "f"
        assert db.run(
            "SELECT provolatile::text || prosecdef::text FROM pg_proc "
            "WHERE oid = 'user_data.retention_decide(uuid,text,uuid,uuid,timestamptz,timestamptz)'::regprocedure;"
        ) == "sfalse"

        # Rollback removes the function, and the forward snippet applies again.
        exists = "SELECT count(*) FROM pg_proc WHERE proname = 'retention_decide';"
        db.run(ROLLBACK, single_transaction=True)
        assert db.run(exists) == "0"
        db.run(FORWARD, single_transaction=True)
        assert db.run(exists) == "1"
    finally:
        root.run(f"DROP DATABASE IF EXISTS {scratch} WITH (FORCE);")
