"""UAD-E20-WP10: migration rehearsal on disposable PostgreSQL 16. Synthetic data only.

The offline harness in tests/contracts/e20_wp10_and_verify_migration_and_reconciliation_runbook.py
models the rehearsal on sqlite3. This module runs the same three fixture
families (interruption, replay, malformed rows) on a real, disposable
PostgreSQL 16 database that holds the repository migration 0001
(database/migrations/0001_three_schemas_and_rls.sql).

It checks that:
- device UUIDs, observed_at, ingested_at and raw lineage stay stable;
- an interrupted batch leaves zero partial rows and a clean retry succeeds;
- a replay adds zero duplicate rows, and a replay that changes lineage is refused;
- malformed rows go to a quarantine table, never to observations or a catalog;
- row counts reconcile per schema (user_data, hardware_catalog, software_catalog).

The test creates and drops its own scratch database. It runs only when
UAD_TEST_PG_DSN is set and psycopg is installed; otherwise it is skipped,
never reported as passed. The quarantine table is rehearsal scaffolding in
the scratch database only, not a migration.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import uuid
from datetime import datetime
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
FORWARD = ROOT / "database" / "migrations" / "0001_three_schemas_and_rls.sql"
DSN = os.environ.get("UAD_TEST_PG_DSN")

try:
    import psycopg
    from psycopg import sql
except ImportError:  # pragma: no cover - depends on the CI image
    psycopg = None

pytestmark = pytest.mark.skipif(
    not DSN or psycopg is None,
    reason="live PostgreSQL not configured: set UAD_TEST_PG_DSN and install psycopg",
)

TENANT_A = "a0000000-0000-4000-8000-00000000000a"
TENANT_B = "b0000000-0000-4000-8000-00000000000b"
DEVICE_A = "d0000000-0000-4000-8000-0000000000a1"
DEVICE_B = "d0000000-0000-4000-8000-0000000000b1"
SOURCE_BOINC = "50000000-0000-4000-8000-000000000001"
SOURCE_FAH = "50000000-0000-4000-8000-000000000002"

QUARANTINE_DDL = """
CREATE TABLE user_data.e20_wp10_quarantined_rows (
    quarantine_id bigserial PRIMARY KEY,
    batch_id text NOT NULL,
    quarantine_reason text NOT NULL,
    raw_payload jsonb NOT NULL,
    payload_sha256 char(64) NOT NULL CHECK (payload_sha256 ~ '^[0-9a-f]{64}$')
);
"""

ROLES_0001 = (
    "uad_ingest_writer",
    "uad_tenant_reader",
    "uad_raw_envelope_reader",
    "uad_hw_catalog_writer",
    "uad_sw_catalog_writer",
    "uad_catalog_reader",
)

SCHEMA_TABLES = {
    "user_data": ("tenants", "devices", "raw_envelopes", "observations", "e20_wp10_quarantined_rows"),
    "hardware_catalog": ("hardware_products",),
    "software_catalog": ("software_releases",),
}


class InjectedInterruption(RuntimeError):
    """Raised on purpose in the middle of a batch."""


class LineageMutationRejected(RuntimeError):
    """A replay tried to change device_id, timestamps or payload."""


def _row(record_id: str, *, tenant: str = TENANT_A, device: str = DEVICE_A,
         source: str = SOURCE_BOINC, observed: str = "2026-01-01T00:00:00+00:00",
         ingested: str = "2026-01-01T00:00:05+00:00", schema_version: str = "1.0.0",
         raw: dict | None = None) -> dict:
    return {
        "tenant_id": tenant,
        "device_id": device,
        "source_id": source,
        "source_record_id": record_id,
        "observed_at": observed,
        "ingested_at": ingested,
        "collector_version": "fixture-1",
        "schema_version": schema_version,
        "raw_value": raw if raw is not None else {"label": "Example CPU A", "logical_cpus": 8},
    }


VALID_BATCH = [
    _row("synthetic-boinc-cpu-001"),
    _row("synthetic-fah-gpu-001", source=SOURCE_FAH, raw={"label": "Example GPU B"}),
    _row("synthetic-boinc-cpu-002", tenant=TENANT_B, device=DEVICE_B),
]

MALFORMED_BATCH = [
    _row("synthetic-bad-uuid", device="not-a-uuid"),
    _row("synthetic-bad-time", observed="yesterday"),
    _row("", source=SOURCE_FAH),
    _row("synthetic-bad-schema", schema_version="9.9.9"),
]


def _payload_sha(row: dict) -> str:
    return hashlib.sha256(json.dumps(row, sort_keys=True).encode()).hexdigest()


def _quarantine_reason(row: dict) -> str | None:
    for key in ("tenant_id", "device_id", "source_id"):
        try:
            uuid.UUID(str(row.get(key)))
        except ValueError:
            return f"invalid_uuid:{key}"
    for key in ("observed_at", "ingested_at"):
        try:
            if datetime.fromisoformat(str(row.get(key))).tzinfo is None:
                return f"naive_timestamp:{key}"
        except ValueError:
            return f"invalid_timestamp:{key}"
    if not row.get("source_record_id"):
        return "missing_lineage:source_record_id"
    if row.get("schema_version") != "1.0.0":
        return "unsupported_schema_version"
    return None


def _count(cur, schema: str, table: str) -> int:
    cur.execute(sql.SQL("SELECT count(*) FROM {}.{}").format(sql.Identifier(schema), sql.Identifier(table)))
    return int(cur.fetchone()[0])


def _counts(conn) -> dict[str, dict[str, int]]:
    with conn.cursor() as cur:
        return {s: {t: _count(cur, s, t) for t in tables} for s, tables in SCHEMA_TABLES.items()}


def _ingest(conn, batch: list[dict], batch_id: str, *, fail_after: int | None = None) -> dict[str, int]:
    """Ingest one batch in one transaction. Return mutation counters."""
    summary = {"inserted": 0, "deduplicated_skips": 0, "quarantined": 0}
    with conn.transaction(), conn.cursor() as cur:
        for index, row in enumerate(batch):
            if fail_after is not None and index == fail_after:
                raise InjectedInterruption(f"injected failure in {batch_id} at row {index}")
            sha = _payload_sha(row)
            reason = _quarantine_reason(row)
            if reason is not None:
                cur.execute(
                    "INSERT INTO user_data.e20_wp10_quarantined_rows "
                    "(batch_id, quarantine_reason, raw_payload, payload_sha256) VALUES (%s, %s, %s, %s)",
                    (batch_id, reason, json.dumps(row), sha),
                )
                summary["quarantined"] += 1
                continue
            cur.execute("INSERT INTO user_data.tenants (tenant_id) VALUES (%s) ON CONFLICT DO NOTHING",
                        (row["tenant_id"],))
            cur.execute(
                "INSERT INTO user_data.devices (device_id, tenant_id) VALUES (%s, %s) ON CONFLICT DO NOTHING",
                (row["device_id"], row["tenant_id"]),
            )
            cur.execute(
                "SELECT device_id::text, observed_at, ingested_at, payload_sha256 FROM user_data.raw_envelopes "
                "WHERE tenant_id = %s AND source_id = %s AND source_record_id = %s",
                (row["tenant_id"], row["source_id"], row["source_record_id"]),
            )
            existing = cur.fetchone()
            if existing is not None:
                same = (
                    existing[0] == row["device_id"]
                    and existing[1] == datetime.fromisoformat(row["observed_at"])
                    and existing[2] == datetime.fromisoformat(row["ingested_at"])
                    and existing[3] == sha
                )
                if not same:
                    raise LineageMutationRejected(row["source_record_id"])
                summary["deduplicated_skips"] += 1
                continue
            envelope_id = str(uuid.uuid4())
            cur.execute(
                "INSERT INTO user_data.raw_envelopes (envelope_id, tenant_id, device_id, source_id, "
                "source_record_id, observed_at, ingested_at, collector_version, schema_version, raw_value, "
                "payload_sha256) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                (envelope_id, row["tenant_id"], row["device_id"], row["source_id"], row["source_record_id"],
                 row["observed_at"], row["ingested_at"], row["collector_version"], row["schema_version"],
                 json.dumps(row["raw_value"]), sha),
            )
            cur.execute(
                "INSERT INTO user_data.observations (observation_id, tenant_id, device_id, envelope_id, source_id, "
                "source_record_id, observed_at, ingested_at, collector_version, schema_version, normalized_value, "
                "quality_state) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 'partial')",
                (str(uuid.uuid4()), row["tenant_id"], row["device_id"], envelope_id, row["source_id"],
                 row["source_record_id"], row["observed_at"], row["ingested_at"], row["collector_version"],
                 row["schema_version"], json.dumps(row["raw_value"])),
            )
            summary["inserted"] += 1
    return summary


def _identities(conn) -> list[tuple]:
    with conn.cursor() as cur:
        cur.execute(
            "SELECT o.tenant_id::text, o.device_id::text, o.source_id::text, o.source_record_id, "
            "o.observed_at, o.ingested_at, e.payload_sha256 FROM user_data.observations o "
            "JOIN user_data.raw_envelopes e USING (envelope_id) ORDER BY o.source_record_id"
        )
        return cur.fetchall()


@pytest.fixture()
def scratch():
    name = "uad_e20_wp10_" + secrets.token_hex(4)
    with psycopg.connect(DSN, autocommit=True) as admin:
        assert int(admin.execute("SHOW server_version_num").fetchone()[0]) >= 160000
        existing_roles = {r[0] for r in admin.execute(
            "SELECT rolname FROM pg_roles WHERE rolname = ANY(%s)", (list(ROLES_0001),)).fetchall()}
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    target = psycopg.conninfo.make_conninfo(DSN, dbname=name)
    try:
        with psycopg.connect(target, autocommit=True) as conn:
            with conn.transaction():
                conn.execute(FORWARD.read_text())
                conn.execute(QUARANTINE_DDL)
            yield conn
    finally:
        with psycopg.connect(DSN, autocommit=True) as admin:
            admin.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name)))
            # Leave the cluster as found: drop only the 0001 roles this test created.
            for role in sorted(set(ROLES_0001) - existing_roles):
                admin.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(role)))


def test_interrupted_batch_rolls_back_and_clean_retry_succeeds(scratch):
    before = _counts(scratch)
    with pytest.raises(InjectedInterruption):
        _ingest(scratch, VALID_BATCH, "batch-interrupt", fail_after=2)
    assert _counts(scratch) == before, "an interrupted batch must leave zero partial rows"

    summary = _ingest(scratch, VALID_BATCH, "batch-retry")
    assert summary == {"inserted": 3, "deduplicated_skips": 0, "quarantined": 0}
    after = _counts(scratch)
    assert after["user_data"]["observations"] == before["user_data"]["observations"] + 3
    assert after["user_data"]["raw_envelopes"] == before["user_data"]["raw_envelopes"] + 3


def test_replay_adds_no_duplicates_and_keeps_identities_stable(scratch):
    _ingest(scratch, VALID_BATCH, "batch-first")
    first_counts, first_ids = _counts(scratch), _identities(scratch)

    replay = _ingest(scratch, VALID_BATCH, "batch-replay")
    assert replay == {"inserted": 0, "deduplicated_skips": 3, "quarantined": 0}
    assert _counts(scratch) == first_counts
    assert _identities(scratch) == first_ids
    assert {row[1] for row in first_ids} == {DEVICE_A, DEVICE_B}


def test_replay_that_changes_lineage_is_refused_without_mutation(scratch):
    _ingest(scratch, VALID_BATCH, "batch-first")
    counts, ids = _counts(scratch), _identities(scratch)
    mutated = [dict(VALID_BATCH[0], observed_at="2026-02-01T00:00:00+00:00")]
    with pytest.raises(LineageMutationRejected):
        _ingest(scratch, mutated, "batch-mutation")
    moved = [dict(VALID_BATCH[0], device_id=DEVICE_B)]
    with pytest.raises(LineageMutationRejected):
        _ingest(scratch, moved, "batch-device-move")
    assert _counts(scratch) == counts
    assert _identities(scratch) == ids


def test_malformed_rows_are_quarantined_and_counts_reconcile_per_schema(scratch):
    before = _counts(scratch)
    summary = _ingest(scratch, VALID_BATCH + MALFORMED_BATCH, "batch-mixed")
    assert summary == {"inserted": 3, "deduplicated_skips": 0, "quarantined": 4}
    after = _counts(scratch)

    assert after["user_data"]["observations"] == before["user_data"]["observations"] + summary["inserted"]
    assert after["user_data"]["e20_wp10_quarantined_rows"] == (
        before["user_data"]["e20_wp10_quarantined_rows"] + summary["quarantined"]
    )
    assert after["hardware_catalog"] == before["hardware_catalog"]
    assert after["software_catalog"] == before["software_catalog"]

    with scratch.cursor() as cur:
        cur.execute("SELECT quarantine_reason FROM user_data.e20_wp10_quarantined_rows ORDER BY quarantine_id")
        reasons = [r[0] for r in cur.fetchall()]
    assert reasons == [
        "invalid_uuid:device_id",
        "invalid_timestamp:observed_at",
        "missing_lineage:source_record_id",
        "unsupported_schema_version",
    ]
    assert {row[3] for row in _identities(scratch)} == {r["source_record_id"] for r in VALID_BATCH}


def test_catalog_schemas_refuse_unit_data(scratch):
    for table, columns, values in (
        ("hardware_catalog.hardware_products", "(product_id, manufacturer, model_name, specs)",
         (str(uuid.uuid4()), "Example Vendor", "Example Board", json.dumps({"serial_number": "SYNTHETIC-1"}))),
        ("software_catalog.software_releases", "(release_id, publisher, product_name, version, metadata)",
         (str(uuid.uuid4()), "Example Publisher", "Example App", "1.0.0",
          json.dumps({"nested": {"device_id": DEVICE_A}}))),
    ):
        placeholders = ", ".join(["%s"] * len(values))
        with pytest.raises(psycopg.errors.CheckViolation):
            with scratch.transaction():
                scratch.execute(f"INSERT INTO {table} {columns} VALUES ({placeholders})", values)
    counts = _counts(scratch)
    assert counts["hardware_catalog"]["hardware_products"] == 0
    assert counts["software_catalog"]["software_releases"] == 0
