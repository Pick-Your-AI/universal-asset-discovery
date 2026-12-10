"""Offline contract & unit tests for H_UNRESOLVED_RAW_EXPORT and H_UNRESOLVED_QUEUE."""
from __future__ import annotations

import dataclasses
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
from typing import Any, Iterator, Sequence
import uuid

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "packages") not in sys.path:
    sys.path.insert(0, str(ROOT / "packages"))

from services.api.auth.identity.models import (  # noqa: E402
    CollectorServicePrincipal,
    InteractiveUserPrincipal,
)
from services.ingest.queue.durable.durable_queue import KIND, Lease, Rejected  # noqa: E402
from services.runtime import raw_export as raw_export_module  # noqa: E402
from services.runtime.queue_relay import (  # noqa: E402
    HOP_ID as QUEUE_HOP_ID,
    OutboxQueueRelay,
    QueueRelayError,
    validate_outbox_message,
)
from services.runtime.raw_export import (  # noqa: E402
    HARD_ROW_CAP,
    HOP_ID as EXPORT_HOP_ID,
    RAW_ENVELOPE_READER_ROLE,
    RAW_OBSERVATION_READER_ROLE,
    SCOPE_ASSOCIATED_DEVICES,
    SCOPED_WINDOW_CLAUSE,
    TARGET_RAW_ENVELOPES,
    TARGET_RAW_OBSERVATIONS,
    AsyncRawExportService,
    RawExportError,
    RawExportJob,
    RawExportRequest,
    RawExportWorker,
    assert_no_synchronous_raw_read,
)

TENANT_A = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
TENANT_B = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
DEVICE_A = "11111111-1111-4111-8111-111111111111"
DEVICE_B = "22222222-2222-4222-8222-222222222222"
SOURCE_A = "33333333-3333-4333-8333-333333333333"
ENV_A1 = "44444444-4444-4444-8444-444444444441"
ENV_A2 = "44444444-4444-4444-8444-444444444442"
ENV_B1 = "55555555-5555-4555-8555-555555555551"
# The opaque IdP subject is not a member UUID; ``SUBJECT_MEMBER_MAP`` is the
# subject -> ``user_data.tenant_members.member_id`` binding the export resolves.
SUBJECT_A = "synthetic-subject-alpha-01"
SUBJECT_B = "synthetic-subject-beta-01"
SUBJECT_UNBOUND = "synthetic-subject-gamma-01"
MEMBER_A = "11111111-1111-4111-8111-1111111111a1"
MEMBER_B = "22222222-2222-4222-8222-2222222222b2"
MEMBER_UNBOUND = "33333333-3333-4333-8333-3333333333c3"
SUBJECT_MEMBER_MAP = {SUBJECT_A: MEMBER_A, SUBJECT_B: MEMBER_B, SUBJECT_UNBOUND: MEMBER_UNBOUND}
REQ_ID = "ffffffff-ffff-4fff-8fff-ffffffffffff"
FIXED_NOW = datetime(2026, 6, 15, 12, 0, 0, tzinfo=timezone.utc)
CURSOR_SECRET = b"synthetic-test-cursor-secret-32b"


def _user(
    *,
    tenant_id: str = TENANT_A,
    subject_id: str = SUBJECT_A,
    scopes: frozenset[str] = frozenset({"tenant:read", "privacy:export"}),
) -> InteractiveUserPrincipal:
    return InteractiveUserPrincipal(
        principal_id=f"user:{subject_id}",
        subject_id=subject_id,
        tenant_id=tenant_id,
        session_id="sess-synthetic-01",
        auth_method="oidc",
        scopes=scopes,
        issuer="https://auth.uad.invalid",
        audience="uad-api",
        issued_at=FIXED_NOW - timedelta(minutes=5),
        expires_at=FIXED_NOW + timedelta(hours=1),
    )


def _collector(tenant_id: str = TENANT_A) -> CollectorServicePrincipal:
    return CollectorServicePrincipal(
        principal_id="collector:synthetic-01",
        collector_id="col-01",
        device_id=DEVICE_A,
        tenant_id=tenant_id,
        credential_id="cred-synthetic-01",
        collector_type="boinc",
        scopes=frozenset({"ingest:write", "privacy:export"}),
        issuer="https://auth.uad.invalid",
        audience="uad-api",
        issued_at=FIXED_NOW - timedelta(minutes=5),
        expires_at=FIXED_NOW + timedelta(hours=1),
    )


class FakePgCursor:
    """In-memory DB-API cursor double enforcing SET LOCAL ROLE and uad.tenant_id RLS."""

    def __init__(self, conn: "FakePgConnection") -> None:
        self._conn = conn
        self._rows: list[tuple[Any, ...]] = []

    def __enter__(self) -> "FakePgCursor":
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        return False

    def execute(self, sql: str, params: tuple[Any, ...] | None = None) -> None:
        normalized = " ".join(sql.split())
        if normalized.startswith("SET LOCAL ROLE "):
            role = normalized.split()[-1]
            self._conn.active_role = role
            self._conn.role_history.append(role)
            return
        if "set_config('uad.tenant_id'" in normalized:
            assert params is not None
            self._conn.active_tenant = str(params[0])
            self._conn.tenant_history.append(self._conn.active_tenant)
            return
        if "FROM user_data.device_associations AS a" in normalized:
            if self._conn.active_role not in {RAW_ENVELOPE_READER_ROLE, RAW_OBSERVATION_READER_ROLE}:
                raise PermissionError(f"role {self._conn.active_role} denied SELECT on device_associations")
            param_tid, param_member = params[0], params[1]
            self._rows = sorted(
                {
                    (r["device_id"], r["effective_from"])
                    for r in self._conn.db.device_associations
                    if r["tenant_id"] == self._conn.active_tenant == param_tid
                    and r["member_id"] == param_member
                    and r["role"] == "primary_user"
                    and r["effective_from"] <= FIXED_NOW
                    and (r["effective_to"] is None or r["effective_to"] > FIXED_NOW)
                }
            )
            return
        if "FROM user_data.raw_envelopes" in normalized:
            if self._conn.active_role != RAW_ENVELOPE_READER_ROLE:
                raise PermissionError(f"role {self._conn.active_role} denied SELECT on raw_envelopes")
            self._rows = self._filter_rows(self._conn.db.raw_envelopes, normalized, params or ())
            return
        if "FROM user_data.raw_observations" in normalized:
            if self._conn.active_role != RAW_OBSERVATION_READER_ROLE:
                raise PermissionError(f"role {self._conn.active_role} denied SELECT on raw_observations")
            self._rows = self._filter_rows(self._conn.db.raw_observations, normalized, params or ())
            return
        raise AssertionError(f"Unexpected SQL executed: {normalized}")

    def _filter_rows(
        self,
        table: list[dict[str, Any]],
        sql: str,
        params: tuple[Any, ...],
    ) -> list[tuple[Any, ...]]:
        if not self._conn.active_tenant:
            return []
        # Enforce simulated RLS tenant_id == current_setting('uad.tenant_id')
        rows = [r for r in table if r["tenant_id"] == self._conn.active_tenant]
        idx = 0
        # First param is always tenant_id
        param_tid = params[idx]
        idx += 1
        rows = [r for r in rows if r["tenant_id"] == param_tid]
        if "device_id = %s::uuid" in sql:
            param_did = params[idx]
            idx += 1
            rows = [r for r in rows if r["device_id"] == param_did]
        if SCOPED_WINDOW_CLAUSE in sql:
            since_by_device = dict(zip(params[idx], params[idx + 1]))
            idx += 2
            rows = [
                r
                for r in rows
                if r["device_id"] in since_by_device and r["ingested_at"] >= since_by_device[r["device_id"]]
            ]
        if "(ingested_at, envelope_id) > (%s::timestamptz, %s::uuid)" in sql:
            c_ing, c_eid = params[idx], params[idx + 1]
            idx += 2
            rows = [r for r in rows if (r["ingested_at"].isoformat(), r["envelope_id"]) > (str(c_ing).replace("Z", "+00:00"), c_eid)]
        limit = int(params[idx])
        rows.sort(key=lambda r: (r["ingested_at"], r["envelope_id"]))
        rows = rows[:limit]
        if "FROM user_data.raw_envelopes" in sql:
            return [
                (
                    r["envelope_id"],
                    r["tenant_id"],
                    r["device_id"],
                    r["source_id"],
                    r["source_record_id"],
                    r["observed_at"],
                    r["ingested_at"],
                    r["collector_version"],
                    r["schema_version"],
                    r["raw_value"],
                    r["payload_sha256"],
                )
                for r in rows
            ]
        return [
            (
                r["envelope_id"],
                r["tenant_id"],
                r["device_id"],
                r["source_id"],
                r["source_record_id"],
                r["observed_at"],
                r["ingested_at"],
                r["collector_version"],
                r["schema_version"],
                r["content_type"],
                r["payload_size"],
                r["payload_sha256"],
                r["cipher_suite"],
                r["key_id"],
                r["nonce"],
                r["storage_backend"],
                r["ciphertext"],
                r["object_uri"],
                r["sealed_at"],
                r["redacted_at"],
                r["redaction_reason"],
            )
            for r in rows
        ]

    def fetchall(self) -> list[tuple[Any, ...]]:
        return list(self._rows)


class FakePgConnection:
    def __init__(self, db: "FakePgTxManager") -> None:
        self.db = db
        self.active_role: str | None = None
        self.active_tenant: str | None = None
        self.role_history: list[str] = []
        self.tenant_history: list[str] = []

    @contextmanager
    def transaction(self) -> Iterator[None]:
        try:
            yield
        finally:
            self.active_role = None
            self.active_tenant = None

    def cursor(self) -> FakePgCursor:
        return FakePgCursor(self)


class FakePgTxManager:
    def __init__(self) -> None:
        self.raw_envelopes: list[dict[str, Any]] = [
            {
                "envelope_id": ENV_A1,
                "tenant_id": TENANT_A,
                "device_id": DEVICE_A,
                "source_id": SOURCE_A,
                "source_record_id": "rec-a-1",
                "observed_at": FIXED_NOW - timedelta(minutes=10),
                "ingested_at": FIXED_NOW - timedelta(minutes=9),
                "collector_version": "1.0.0",
                "schema_version": "1.0.0",
                "raw_value": {"cpu_model": "Example CPU A1", "secret_marker": "synthetic-a1"},
                "payload_sha256": "a" * 64,
            },
            {
                "envelope_id": ENV_A2,
                "tenant_id": TENANT_A,
                "device_id": DEVICE_A,
                "source_id": SOURCE_A,
                "source_record_id": "rec-a-2",
                "observed_at": FIXED_NOW - timedelta(minutes=5),
                "ingested_at": FIXED_NOW - timedelta(minutes=4),
                "collector_version": "1.0.0",
                "schema_version": "1.0.0",
                "raw_value": {"cpu_model": "Example CPU A2"},
                "payload_sha256": "b" * 64,
            },
            {
                "envelope_id": ENV_B1,
                "tenant_id": TENANT_B,
                "device_id": DEVICE_B,
                "source_id": SOURCE_A,
                "source_record_id": "rec-b-1",
                "observed_at": FIXED_NOW - timedelta(minutes=3),
                "ingested_at": FIXED_NOW - timedelta(minutes=2),
                "collector_version": "1.0.0",
                "schema_version": "1.0.0",
                "raw_value": {"cpu_model": "Example CPU B1"},
                "payload_sha256": "c" * 64,
            },
        ]
        self.raw_observations: list[dict[str, Any]] = [
            {
                "envelope_id": ENV_A1,
                "tenant_id": TENANT_A,
                "device_id": DEVICE_A,
                "source_id": SOURCE_A,
                "source_record_id": "rec-a-1",
                "observed_at": FIXED_NOW - timedelta(minutes=10),
                "ingested_at": FIXED_NOW - timedelta(minutes=9),
                "collector_version": "1.0.0",
                "schema_version": "1.0.0",
                "content_type": "application/json",
                "payload_size": 42,
                "payload_sha256": "a" * 64,
                "cipher_suite": "aes-256-gcm",
                "key_id": "kms://local-test/key-1",
                "nonce": b"\x01" * 12,
                "storage_backend": "postgres_inline",
                "ciphertext": b"synthetic-cipher-bytes",
                "object_uri": None,
                "sealed_at": FIXED_NOW - timedelta(minutes=9),
                "redacted_at": None,
                "redaction_reason": None,
            }
        ]
        # Subject A owns DEVICE_A; subject B (same tenant) owns DEVICE_B and is
        # also a shared user of DEVICE_A, which grants no raw rows.
        self.device_associations: list[dict[str, Any]] = [
            {
                "tenant_id": TENANT_A,
                "member_id": MEMBER_A,
                "device_id": DEVICE_A,
                "role": "primary_user",
                "effective_from": FIXED_NOW - timedelta(days=1),
                "effective_to": None,
            },
            {
                "tenant_id": TENANT_A,
                "member_id": MEMBER_B,
                "device_id": DEVICE_B,
                "role": "primary_user",
                "effective_from": FIXED_NOW - timedelta(days=1),
                "effective_to": None,
            },
            {
                "tenant_id": TENANT_A,
                "member_id": MEMBER_B,
                "device_id": DEVICE_A,
                "role": "shared_user",
                "effective_from": FIXED_NOW - timedelta(days=1),
                "effective_to": None,
            },
        ]
        self.connections: list[FakePgConnection] = []

    @contextmanager
    def _acquire_connection(self) -> Iterator[FakePgConnection]:
        conn = FakePgConnection(self)
        self.connections.append(conn)
        yield conn


class FakeDurableQueue:
    """In-memory PgDurableQueue double exercising fairness, idempotency, backoff, and dead letters."""

    def __init__(self, *, max_attempts: int = 3, backoff_base: float = 1.0, backoff_cap: float = 16.0) -> None:
        self.max_attempts = max_attempts
        self.backoff_base = backoff_base
        self.backoff_cap = backoff_cap
        self.now_ts = FIXED_NOW.timestamp()
        self.outbox: list[dict[str, Any]] = []
        self.dead_letters: list[dict[str, Any]] = []
        self.processed: set[tuple[str, str, str]] = set()
        self.served_seq: dict[str, int] = {}
        self._seq = 0
        self._next_msg_id = 1
        self.backoff_delays: list[float] = []

    def add_message(
        self,
        *,
        tenant_id: str,
        device_id: str,
        envelope_id: str,
        source_namespace: str = "boinc",
        kind: str = KIND,
        extra: dict[str, Any] | None = None,
    ) -> int:
        msg_id = self._next_msg_id
        self._next_msg_id += 1
        self.outbox.append(
            {
                "message_id": msg_id,
                "tenant_id": tenant_id,
                "device_id": device_id,
                "envelope_id": envelope_id,
                "source_namespace": source_namespace,
                "kind": kind,
                "state": "ready",
                "attempts": 0,
                "visible_at": self.now_ts,
                "lease_token": None,
                "lease_expires_at": None,
                "last_error": None,
                "extra": dict(extra or {}),
            }
        )
        return msg_id

    def lease_fair(self, worker_id: str, tenant_ids: Sequence[str]) -> Any:
        del worker_id
        ordered = sorted(dict.fromkeys(tenant_ids), key=lambda t: self.served_seq.get(t, -1))
        for tid in ordered:
            for row in self.outbox:
                if row["tenant_id"] != tid:
                    continue
                if row["state"] == "ready" and row["visible_at"] <= self.now_ts:
                    row["state"] = "leased"
                    row["attempts"] += 1
                    row["lease_token"] = uuid.uuid4().hex
                    row["lease_expires_at"] = self.now_ts + 30.0
                    self._seq += 1
                    self.served_seq[tid] = self._seq
                    if row["extra"] or row["kind"] != KIND:
                        payload: dict[str, Any] = {
                            "message_id": row["message_id"],
                            "token": row["lease_token"],
                            "envelope_id": row["envelope_id"],
                            "tenant_id": row["tenant_id"],
                            "device_id": row["device_id"],
                            "source_namespace": row["source_namespace"],
                            "kind": row["kind"],
                            "attempts": row["attempts"],
                            "expires_at": row["lease_expires_at"],
                        }
                        payload.update(row["extra"])
                        return payload
                    return Lease(
                        message_id=row["message_id"],
                        token=row["lease_token"],
                        envelope_id=row["envelope_id"],
                        tenant_id=row["tenant_id"],
                        device_id=row["device_id"],
                        source_namespace=row["source_namespace"],
                        attempts=row["attempts"],
                        expires_at=row["lease_expires_at"],
                    )
        return None

    def apply_once(self, consumer: str, lease: Lease, effect) -> bool:
        key = (lease.tenant_id, consumer, lease.envelope_id)
        if key in self.processed:
            return False
        effect(self)
        self.processed.add(key)
        return True

    def ack(self, lease: Lease) -> bool:
        for row in self.outbox:
            if (
                row["message_id"] == lease.message_id
                and row["state"] == "leased"
                and row["lease_token"] == lease.token
            ):
                row["state"] = "done"
                row["lease_token"] = None
                row["lease_expires_at"] = None
                return True
        return False

    def nack(self, lease: Any, error: str) -> bool:
        msg_id = lease["message_id"] if isinstance(lease, dict) else lease.message_id
        token = lease["token"] if isinstance(lease, dict) else lease.token
        for idx, row in enumerate(self.outbox):
            if row["message_id"] == msg_id and row["state"] == "leased" and row["lease_token"] == token:
                row["last_error"] = error
                if row["attempts"] >= self.max_attempts:
                    self.dead_letters.append(
                        {
                            "message_id": row["message_id"],
                            "tenant_id": row["tenant_id"],
                            "envelope_id": row["envelope_id"],
                            "kind": row["kind"],
                            "device_id": row["device_id"],
                            "source_namespace": row["source_namespace"],
                            "attempts": row["attempts"],
                            "last_error": error,
                        }
                    )
                    self.outbox.pop(idx)
                else:
                    delay = min(self.backoff_cap, self.backoff_base * (2 ** max(0, row["attempts"] - 1)))
                    self.backoff_delays.append(delay)
                    row["state"] = "ready"
                    row["visible_at"] = self.now_ts + delay
                    row["lease_token"] = None
                    row["lease_expires_at"] = None
                return True
        return False

    def quarantine(self, lease: Any, error: str) -> bool:
        msg_id = lease["message_id"] if isinstance(lease, dict) else lease.message_id
        token = lease["token"] if isinstance(lease, dict) else lease.token
        for idx, row in enumerate(self.outbox):
            if row["message_id"] == msg_id and row["state"] == "leased" and row["lease_token"] == token:
                row["last_error"] = error
                self.dead_letters.append(
                    {
                        "message_id": row["message_id"],
                        "tenant_id": row["tenant_id"],
                        "envelope_id": row["envelope_id"],
                        "kind": row["kind"],
                        "device_id": row["device_id"],
                        "source_namespace": row["source_namespace"],
                        "attempts": row["attempts"],
                        "last_error": error,
                    }
                )
                self.outbox.pop(idx)
                return True
        return False

    def requeue_dead(self, message_id: int, *, tenant_id: str) -> None:
        for idx, row in enumerate(self.dead_letters):
            if row["message_id"] == message_id and row["tenant_id"] == tenant_id:
                if row["kind"] != KIND:
                    raise Rejected("non-observation dead letter refused")
                self.dead_letters.pop(idx)
                self.outbox.append(
                    {
                        **row,
                        "state": "ready",
                        "attempts": 0,
                        "visible_at": self.now_ts,
                        "lease_token": None,
                        "lease_expires_at": None,
                        "last_error": None,
                        "extra": {},
                    }
                )
                return
        raise KeyError(message_id)


# ---------------------------------------------------------------------------
# H_UNRESOLVED_RAW_EXPORT tests
# ---------------------------------------------------------------------------


def _submit_and_run(
    svc: AsyncRawExportService,
    principal: Any,
    request: RawExportRequest,
    *,
    query_params: dict[str, Any] | None = None,
):
    """Async-only flow: submit the job, then let the export worker execute it."""
    job = svc.submit_export_job(principal, request, query_params=query_params)
    return RawExportWorker(svc).run_job(job)


def test_raw_export_dual_auth_and_role_scoped_isolation() -> None:
    tx = FakePgTxManager()
    audit_sink: list[dict[str, Any]] = []
    svc = AsyncRawExportService(
        tx,
        cursor_secret=CURSOR_SECRET,
        clock=lambda: FIXED_NOW,
        audit_sink=audit_sink,
        subject_member_map=SUBJECT_MEMBER_MAP,
    )

    res = _submit_and_run(svc,
        _user(tenant_id=TENANT_A, subject_id=SUBJECT_A),
        RawExportRequest(tenant_id=TENANT_A, subject_id=SUBJECT_A, limit=1, request_id=REQ_ID),
    )
    assert res.receipt.hop_id == EXPORT_HOP_ID
    assert res.receipt.row_count == 1
    assert res.receipt.hard_row_cap == HARD_ROW_CAP
    assert res.receipt.receipt_digest.startswith("sha256:")
    assert len(res.receipt.manifest_sha256) == 64
    assert res.receipt.next_cursor is not None
    assert res.items[0]["envelope_id"] == ENV_A1
    assert res.items[0]["tenant_id"] == TENANT_A
    assert res.items[0]["observed_at"] == "2026-06-15T11:50:00Z"
    assert res.items[0]["ingested_at"] == "2026-06-15T11:51:00Z"
    assert tx.connections[-1].role_history == [RAW_ENVELOPE_READER_ROLE]
    assert tx.connections[-1].tenant_history == [TENANT_A]

    # Page 2 via signed opaque cursor bound to (tenant_a, subject_a)
    res2 = _submit_and_run(svc,
        _user(tenant_id=TENANT_A, subject_id=SUBJECT_A),
        RawExportRequest(limit=10, cursor=res.receipt.next_cursor, request_id=REQ_ID),
    )
    assert res2.receipt.row_count == 1
    assert res2.items[0]["envelope_id"] == ENV_A2
    assert res2.receipt.next_cursor is None

    # Deterministic receipt digest on identical replay
    res_repeat = _submit_and_run(svc,
        _user(tenant_id=TENANT_A, subject_id=SUBJECT_A),
        RawExportRequest(tenant_id=TENANT_A, subject_id=SUBJECT_A, limit=1, request_id=REQ_ID),
    )
    assert res_repeat.receipt.receipt_digest == res.receipt.receipt_digest
    assert res_repeat.receipt.manifest_sha256 == res.receipt.manifest_sha256

    # Audit records never leak raw payloads or raw subject/tenant IDs
    serialized_audit = json.dumps(audit_sink)
    assert "Example CPU A1" not in serialized_audit
    assert "synthetic-a1" not in serialized_audit
    assert TENANT_A not in serialized_audit
    assert SUBJECT_A not in serialized_audit
    assert svc.metrics.validate() == []


def test_raw_export_observations_uses_uad_raw_reader() -> None:
    tx = FakePgTxManager()
    svc = AsyncRawExportService(
        tx, cursor_secret=CURSOR_SECRET, clock=lambda: FIXED_NOW, subject_member_map=SUBJECT_MEMBER_MAP
    )
    res = _submit_and_run(svc,
        _user(tenant_id=TENANT_A, subject_id=SUBJECT_A),
        RawExportRequest(target=TARGET_RAW_OBSERVATIONS, limit=10, request_id=REQ_ID),
    )
    assert res.receipt.row_count == 1
    assert res.items[0]["envelope_id"] == ENV_A1
    assert tx.connections[-1].role_history == [RAW_OBSERVATION_READER_ROLE]
    assert tx.connections[-1].tenant_history == [TENANT_A]


def test_raw_export_dual_auth_denials_and_non_leaking_problems() -> None:
    tx = FakePgTxManager()
    svc = AsyncRawExportService(
        tx, cursor_secret=CURSOR_SECRET, clock=lambda: FIXED_NOW, subject_member_map=SUBJECT_MEMBER_MAP
    )

    # Unauthenticated -> 401
    with pytest.raises(RawExportError) as exc_unauth:
        _submit_and_run(svc, None, RawExportRequest(request_id=REQ_ID))
    assert exc_unauth.value.error_code == "UAD_AUTH_UNAUTHENTICATED"
    assert exc_unauth.value.http_status == 401

    # Collector credential refused -> 403 UAD_AUTH_FORBIDDEN
    with pytest.raises(RawExportError) as exc_col:
        _submit_and_run(svc, _collector(), RawExportRequest(request_id=REQ_ID))
    assert exc_col.value.error_code == "UAD_AUTH_FORBIDDEN"
    assert exc_col.value.http_status == 403

    # Missing privacy:export scope -> 403 UAD_AUTH_FORBIDDEN
    with pytest.raises(RawExportError) as exc_scope:
        _submit_and_run(svc,
            _user(scopes=frozenset({"tenant:read"})),
            RawExportRequest(request_id=REQ_ID),
        )
    assert exc_scope.value.error_code == "UAD_AUTH_FORBIDDEN"

    # Missing subject_id -> 403 UAD_AUTH_FORBIDDEN
    with pytest.raises(RawExportError) as exc_subj:
        _submit_and_run(svc,
            _user(subject_id=""),
            RawExportRequest(request_id=REQ_ID),
        )
    assert exc_subj.value.error_code == "UAD_AUTH_FORBIDDEN"

    # Subject mismatch -> 403 UAD_AUTH_FORBIDDEN
    with pytest.raises(RawExportError) as exc_subj_mismatch:
        _submit_and_run(svc,
            _user(subject_id=SUBJECT_A),
            RawExportRequest(subject_id=SUBJECT_B, request_id=REQ_ID),
        )
    assert exc_subj_mismatch.value.error_code == "UAD_AUTH_FORBIDDEN"

    # Non-leaking RFC 9457 problem document omits internal audit_reason
    problem = exc_subj_mismatch.value.to_problem(REQ_ID)
    assert problem["status"] == 403
    assert problem["code"] == "UAD_AUTH_FORBIDDEN"
    assert problem["details"] == {}
    assert exc_subj_mismatch.value.audit_reason not in json.dumps(problem)


def test_raw_export_refuses_synchronous_include_raw() -> None:
    tx = FakePgTxManager()
    svc = AsyncRawExportService(
        tx, cursor_secret=CURSOR_SECRET, clock=lambda: FIXED_NOW, subject_member_map=SUBJECT_MEMBER_MAP
    )

    with pytest.raises(RawExportError) as exc_sync:
        assert_no_synchronous_raw_read(query_params={"include_raw": "true"})
    assert exc_sync.value.error_code == "UAD_AUTH_FORBIDDEN"
    assert exc_sync.value.http_status == 403

    with pytest.raises(RawExportError) as exc_req:
        _submit_and_run(svc,
            _user(),
            RawExportRequest(include_raw=True, request_id=REQ_ID),
        )
    assert exc_req.value.error_code == "UAD_AUTH_FORBIDDEN"

    with pytest.raises(RawExportError) as exc_sync_flag:
        _submit_and_run(svc,
            _user(),
            RawExportRequest(synchronous=True, request_id=REQ_ID),
        )
    assert exc_sync_flag.value.error_code == "UAD_AUTH_FORBIDDEN"
    assert tx.connections == []


def test_raw_export_hard_row_cap_boundary() -> None:
    tx = FakePgTxManager()
    svc = AsyncRawExportService(
        tx, cursor_secret=CURSOR_SECRET, clock=lambda: FIXED_NOW, subject_member_map=SUBJECT_MEMBER_MAP
    )

    # Exact cap (10000) allowed
    ok = _submit_and_run(svc, _user(), RawExportRequest(limit=HARD_ROW_CAP, request_id=REQ_ID))
    assert ok.receipt.hard_row_cap == 10000

    # Over cap (10001) refused
    with pytest.raises(RawExportError) as exc_over:
        _submit_and_run(svc, _user(), RawExportRequest(limit=HARD_ROW_CAP + 1, request_id=REQ_ID))
    assert exc_over.value.error_code == "UAD_REQ_INVALID_FORMAT"
    assert exc_over.value.http_status == 400

    # Zero, negative, and bool limits refused
    for bad_limit in (0, -1, True):
        with pytest.raises(RawExportError) as exc_bad:
            _submit_and_run(svc, _user(), RawExportRequest(limit=bad_limit, request_id=REQ_ID))
        assert exc_bad.value.error_code == "UAD_REQ_INVALID_FORMAT"


def test_raw_export_cross_tenant_and_cross_subject_cursor_refusal() -> None:
    tx = FakePgTxManager()
    svc = AsyncRawExportService(
        tx, cursor_secret=CURSOR_SECRET, clock=lambda: FIXED_NOW, subject_member_map=SUBJECT_MEMBER_MAP
    )

    with pytest.raises(RawExportError) as exc_tenant:
        _submit_and_run(svc,
            _user(tenant_id=TENANT_B, subject_id=SUBJECT_B),
            RawExportRequest(tenant_id=TENANT_A, request_id=REQ_ID),
        )
    assert exc_tenant.value.error_code == "UAD_AUTH_TENANT_MISMATCH"
    assert exc_tenant.value.http_status == 403

    page1 = _submit_and_run(svc,
        _user(tenant_id=TENANT_A, subject_id=SUBJECT_A),
        RawExportRequest(limit=1, request_id=REQ_ID),
    )
    assert page1.receipt.next_cursor is not None

    # Tenant B cannot replay Tenant A's cursor
    with pytest.raises(RawExportError) as exc_cursor_tenant:
        _submit_and_run(svc,
            _user(tenant_id=TENANT_B, subject_id=SUBJECT_B),
            RawExportRequest(cursor=page1.receipt.next_cursor, request_id=REQ_ID),
        )
    assert exc_cursor_tenant.value.error_code == "UAD_REQ_INVALID_CURSOR"

    # Different subject in same tenant cannot replay subject A's cursor, and the
    # second subject in the same tenant sees none of subject A's rows.
    with pytest.raises(RawExportError) as exc_cursor_subject:
        _submit_and_run(svc,
            _user(tenant_id=TENANT_A, subject_id=SUBJECT_B),
            RawExportRequest(cursor=page1.receipt.next_cursor, request_id=REQ_ID),
        )
    assert exc_cursor_subject.value.error_code == "UAD_REQ_INVALID_CURSOR"
    subject_b_rows = _submit_and_run(svc,
        _user(tenant_id=TENANT_A, subject_id=SUBJECT_B),
        RawExportRequest(limit=10, request_id=REQ_ID),
    )
    assert subject_b_rows.receipt.row_count == 0
    assert subject_b_rows.items == ()

    # Page 2+ cursor cannot swap device_id filters
    tx.raw_envelopes.append(
        {
            "envelope_id": "22222222-2222-4222-8222-222222222209",
            "tenant_id": TENANT_A,
            "device_id": DEVICE_B,
            "source_id": SOURCE_A,
            "source_record_id": "rec-a-dev-b",
            "observed_at": FIXED_NOW - timedelta(minutes=2),
            "ingested_at": FIXED_NOW - timedelta(minutes=1),
            "collector_version": "1.0.0",
            "schema_version": "1.0.0",
            "raw_value": {"cpu_model": "Example CPU B-dev"},
            "payload_sha256": "d" * 64,
        }
    )
    tx.raw_envelopes.append(
        {
            "envelope_id": "22222222-2222-4222-8222-222222222210",
            "tenant_id": TENANT_A,
            "device_id": DEVICE_B,
            "source_id": SOURCE_A,
            "source_record_id": "rec-a-dev-b-2",
            "observed_at": FIXED_NOW - timedelta(minutes=1),
            "ingested_at": FIXED_NOW,
            "collector_version": "1.0.0",
            "schema_version": "1.0.0",
            "raw_value": {"cpu_model": "Example CPU B-dev-2"},
            "payload_sha256": "e" * 64,
        }
    )
    # Subject A is associated with DEVICE_A only, so a DEVICE_B export is refused
    # rather than silently widened (cross-subject scoping, #2458).
    with pytest.raises(RawExportError) as exc_dev_subject:
        _submit_and_run(svc,
            _user(tenant_id=TENANT_A, subject_id=SUBJECT_A),
            RawExportRequest(device_id=DEVICE_B, limit=1, request_id=REQ_ID),
        )
    assert exc_dev_subject.value.error_code == "UAD_AUTH_FORBIDDEN"
    assert exc_dev_subject.value.http_status == 403

    dev_page1 = _submit_and_run(svc,
        _user(tenant_id=TENANT_A, subject_id=SUBJECT_B),
        RawExportRequest(device_id=DEVICE_B, limit=1, request_id=REQ_ID),
    )
    assert dev_page1.receipt.next_cursor is not None
    with pytest.raises(RawExportError) as exc_cursor_dev:
        _submit_and_run(svc,
            _user(tenant_id=TENANT_A, subject_id=SUBJECT_A),
            RawExportRequest(device_id=DEVICE_A, limit=1, cursor=dev_page1.receipt.next_cursor, request_id=REQ_ID),
        )
    assert exc_cursor_dev.value.error_code == "UAD_REQ_INVALID_CURSOR"

    # Tampered cursor always maps to canonical UAD_REQ_INVALID_CURSOR (HTTP 400)
    with pytest.raises(RawExportError) as exc_tampered:
        _submit_and_run(svc,
            _user(tenant_id=TENANT_A, subject_id=SUBJECT_A),
            RawExportRequest(cursor=dev_page1.receipt.next_cursor[:-4] + "0000", request_id=REQ_ID),
        )
    assert exc_tampered.value.error_code == "UAD_REQ_INVALID_CURSOR"
    assert exc_tampered.value.http_status == 400


def test_raw_export_is_scoped_to_the_subject_device_associations() -> None:
    """Subject A cannot export subject B's raw rows in the same tenant (#2458)."""
    tx = FakePgTxManager()
    audit_sink: list[dict[str, Any]] = []
    svc = AsyncRawExportService(
        tx,
        cursor_secret=CURSOR_SECRET,
        clock=lambda: FIXED_NOW,
        audit_sink=audit_sink,
        subject_member_map=SUBJECT_MEMBER_MAP,
    )
    tx.raw_envelopes.append(
        {
            "envelope_id": "22222222-2222-4222-8222-2222222222b1",
            "tenant_id": TENANT_A,
            "device_id": DEVICE_B,
            "source_id": SOURCE_A,
            "source_record_id": "rec-a-subject-b",
            "observed_at": FIXED_NOW - timedelta(minutes=2),
            "ingested_at": FIXED_NOW - timedelta(minutes=1),
            "collector_version": "1.0.0",
            "schema_version": "1.0.0",
            "raw_value": {"cpu_model": "Example CPU of subject B"},
            "payload_sha256": "f" * 64,
        }
    )

    subject_a = _submit_and_run(svc,
        _user(tenant_id=TENANT_A, subject_id=SUBJECT_A),
        RawExportRequest(limit=10, request_id=REQ_ID),
    )
    assert {row["device_id"] for row in subject_a.items} == {DEVICE_A}
    assert "rec-a-subject-b" not in {row["source_record_id"] for row in subject_a.items}
    assert subject_a.receipt.applied_scope == SCOPE_ASSOCIATED_DEVICES
    assert subject_a.receipt.scoped_device_ids == (DEVICE_A,)
    assert subject_a.receipt.to_dict()["scoped_device_ids"] == [DEVICE_A]
    assert subject_a.audit_record["metadata"]["applied_scope"] == SCOPE_ASSOCIATED_DEVICES
    assert subject_a.audit_record["metadata"]["scoped_device_count"] == 1

    # Observations take the same scope, under uad_raw_reader.
    tx.raw_observations.append(
        {
            **{k: v for k, v in tx.raw_observations[0].items()},
            "envelope_id": "22222222-2222-4222-8222-2222222222b2",
            "device_id": DEVICE_B,
            "source_record_id": "rec-a-subject-b-obs",
            "ingested_at": FIXED_NOW - timedelta(minutes=1),
        }
    )
    subject_a_obs = _submit_and_run(svc,
        _user(tenant_id=TENANT_A, subject_id=SUBJECT_A),
        RawExportRequest(target=TARGET_RAW_OBSERVATIONS, limit=10, request_id=REQ_ID),
    )
    assert {row["device_id"] for row in subject_a_obs.items} == {DEVICE_A}
    assert subject_a_obs.receipt.scoped_device_ids == (DEVICE_A,)

    # The tenant's other subject still exports only its own device.
    subject_b = _submit_and_run(svc,
        _user(tenant_id=TENANT_A, subject_id=SUBJECT_B),
        RawExportRequest(limit=10, request_id=REQ_ID),
    )
    assert {row["device_id"] for row in subject_b.items} == {DEVICE_B}
    assert subject_b.receipt.scoped_device_ids == (DEVICE_B,)
    # Subject B's shared_user association on DEVICE_A grants none of A's rows,
    # and asking for DEVICE_A directly is rejected.
    assert "rec-a-1" not in {row["source_record_id"] for row in subject_b.items}
    with pytest.raises(RawExportError) as exc_shared:
        _submit_and_run(svc,
            _user(tenant_id=TENANT_A, subject_id=SUBJECT_B),
            RawExportRequest(device_id=DEVICE_A, limit=10, request_id=REQ_ID),
        )
    assert exc_shared.value.error_code == "UAD_AUTH_FORBIDDEN"

    # Rows ingested before subject A became DEVICE_A's primary user belong to an
    # earlier user of the device and stay out, whatever the device clock says.
    # A current-owner row with a wrong device clock stays in.
    tx.raw_envelopes.append(
        {
            **tx.raw_envelopes[0],
            "envelope_id": "22222222-2222-4222-8222-2222222222c1",
            "source_record_id": "rec-a-previous-owner",
            "observed_at": FIXED_NOW - timedelta(minutes=3),
            "ingested_at": FIXED_NOW - timedelta(days=2),
        }
    )
    tx.raw_envelopes.append(
        {
            **tx.raw_envelopes[0],
            "envelope_id": "22222222-2222-4222-8222-2222222222c2",
            "source_record_id": "rec-a-skewed-clock",
            "observed_at": FIXED_NOW - timedelta(days=400),
            "ingested_at": FIXED_NOW - timedelta(minutes=2),
        }
    )
    windowed = _submit_and_run(svc,
        _user(tenant_id=TENANT_A, subject_id=SUBJECT_A),
        RawExportRequest(limit=10, request_id=REQ_ID),
    )
    assert "rec-a-previous-owner" not in {row["source_record_id"] for row in windowed.items}
    assert "rec-a-1" in {row["source_record_id"] for row in windowed.items}
    assert "rec-a-skewed-clock" in {row["source_record_id"] for row in windowed.items}

    # The receipt digest covers the reported scope and device set.
    body = {k: v for k, v in subject_a.receipt.to_dict().items() if k != "receipt_digest"}
    assert subject_a.receipt.receipt_digest == "sha256:" + raw_export_module._canonical_sha256(body)
    widened = {**body, "scoped_device_ids": [DEVICE_A, DEVICE_B]}
    assert subject_a.receipt.receipt_digest != "sha256:" + raw_export_module._canonical_sha256(widened)


def test_raw_export_maps_a_uuid_subject_like_the_membership_store() -> None:
    """With no map entry, a UUID subject is its own member id (PgMembershipStore rule)."""
    tx = FakePgTxManager()
    svc = AsyncRawExportService(tx, cursor_secret=CURSOR_SECRET, clock=lambda: FIXED_NOW)
    result = _submit_and_run(svc,
        _user(tenant_id=TENANT_A, subject_id=MEMBER_A),
        RawExportRequest(limit=10, request_id=REQ_ID),
    )
    assert result.receipt.scoped_device_ids == (DEVICE_A,)


def test_raw_export_fails_closed_without_a_subject_device_mapping() -> None:
    tx = FakePgTxManager()
    audit_sink: list[dict[str, Any]] = []
    svc = AsyncRawExportService(
        tx,
        cursor_secret=CURSOR_SECRET,
        clock=lambda: FIXED_NOW,
        audit_sink=audit_sink,
        subject_member_map=SUBJECT_MEMBER_MAP,
    )

    # No association row: never fall back to a tenant-wide scan.
    with pytest.raises(RawExportError) as exc_unassociated:
        _submit_and_run(svc, _user(tenant_id=TENANT_A, subject_id=SUBJECT_UNBOUND), RawExportRequest(request_id=REQ_ID))
    assert exc_unassociated.value.error_code == "UAD_AUTH_FORBIDDEN"
    assert exc_unassociated.value.audit_reason == "no_subject_device_association"
    # The association lookup ran under the raw-reader role; no envelope or
    # observation table was ever queried.
    assert tx.connections[-1].role_history == [RAW_ENVELOPE_READER_ROLE]

    # An association that has ended grants nothing.
    tx.device_associations[0]["effective_to"] = FIXED_NOW - timedelta(minutes=1)
    with pytest.raises(RawExportError) as exc_expired:
        _submit_and_run(svc, _user(), RawExportRequest(request_id=REQ_ID))
    assert exc_expired.value.audit_reason == "no_subject_device_association"

    # A subject with no subject -> member binding fails closed before any read.
    tx.device_associations[0]["effective_to"] = None
    unmapped_svc = AsyncRawExportService(
        tx, cursor_secret=CURSOR_SECRET, clock=lambda: FIXED_NOW, subject_member_map={}
    )
    connections_before = len(tx.connections)
    with pytest.raises(RawExportError) as exc_unmapped:
        _submit_and_run(unmapped_svc, _user(), RawExportRequest(request_id=REQ_ID))
    assert exc_unmapped.value.audit_reason == "subject_not_bound_to_member"
    assert len(tx.connections) == connections_before

    # A binding that is not a member UUID is treated as unmapped, never read.
    bad_map_svc = AsyncRawExportService(
        tx,
        cursor_secret=CURSOR_SECRET,
        clock=lambda: FIXED_NOW,
        subject_member_map={SUBJECT_A: "user-a"},
    )
    with pytest.raises(RawExportError) as exc_bad_map:
        _submit_and_run(bad_map_svc, _user(), RawExportRequest(request_id=REQ_ID))
    assert exc_bad_map.value.audit_reason == "subject_not_bound_to_member"
    assert len(tx.connections) == connections_before


def test_raw_export_consent_and_freeze_gates() -> None:
    tx = FakePgTxManager()
    svc_frozen = AsyncRawExportService(
        tx,
        cursor_secret=CURSOR_SECRET,
        clock=lambda: FIXED_NOW,
        export_frozen_check=lambda tid: tid == TENANT_A,
        subject_member_map=SUBJECT_MEMBER_MAP,
    )
    with pytest.raises(RawExportError) as exc_frozen:
        _submit_and_run(svc_frozen, _user(), RawExportRequest(request_id=REQ_ID))
    assert exc_frozen.value.error_code == "UAD_AUTH_FORBIDDEN"

    svc_consent = AsyncRawExportService(
        tx,
        cursor_secret=CURSOR_SECRET,
        clock=lambda: FIXED_NOW,
        consent_check=lambda _tid, _sid: False,
        subject_member_map=SUBJECT_MEMBER_MAP,
    )
    with pytest.raises(RawExportError) as exc_consent:
        _submit_and_run(svc_consent, _user(), RawExportRequest(request_id=REQ_ID))
    assert exc_consent.value.error_code == "UAD_AUTH_FORBIDDEN"


def test_raw_export_is_async_only_contract() -> None:
    """No service (HTTP-facing) path may return raw rows synchronously (e13-08)."""
    tx = FakePgTxManager()
    svc = AsyncRawExportService(
        tx, cursor_secret=CURSOR_SECRET, clock=lambda: FIXED_NOW, subject_member_map=SUBJECT_MEMBER_MAP
    )

    # The synchronous convenience helper is gone from the public surface.
    assert not hasattr(svc, "export_raw")

    # Submitting a job is the only public export entry point; it returns no rows.
    job = svc.submit_export_job(_user(), RawExportRequest(limit=1, request_id=REQ_ID))
    assert isinstance(job, RawExportJob)
    assert job.status == "queued"
    assert not hasattr(job, "items")
    assert not hasattr(job, "receipt")
    assert tx.connections == []

    # The service has no method that reads raw rows. It exposes no query method
    # and no worker handle, so submitting is all an HTTP-facing caller can do.
    public_calls = [
        name for name in dir(svc) if not name.startswith("_") and callable(getattr(svc, name))
    ]
    assert "run_job" not in public_calls
    assert "run_worker_job" not in public_calls
    assert "execute_export_job" not in public_calls
    assert not hasattr(svc, "_query_rows")
    assert not hasattr(svc, "_query_raw_envelopes")
    assert not hasattr(svc, "_query_raw_observations")
    for name in public_calls:
        assert not isinstance(getattr(svc, name), RawExportWorker), f"service exposes worker via {name}"
    assert tx.connections == []

    # Raw rows come only from a separately constructed worker.
    worker = RawExportWorker(svc)
    result = worker.run_job(job)
    assert result.items[0]["envelope_id"] == ENV_A1
    assert result.receipt.row_count == 1


# ---------------------------------------------------------------------------
# H_UNRESOLVED_QUEUE tests
# ---------------------------------------------------------------------------


def test_queue_relay_id_only_and_idempotent_replay_skip() -> None:
    q = FakeDurableQueue()
    q.add_message(tenant_id=TENANT_A, device_id=DEVICE_A, envelope_id=ENV_A1, source_namespace="boinc")

    processed_calls: list[str] = []

    def processor(msg, _conn) -> None:
        processed_calls.append(msg.envelope_id)

    relay = OutboxQueueRelay(q, processor, clock=lambda: FIXED_NOW)
    assert relay.hop_id == QUEUE_HOP_ID

    first = relay.process_one([TENANT_A])
    assert first is not None
    assert first["status"] == "acked"
    assert first["applied"] is True
    assert first["idempotent_skip"] is False
    assert processed_calls == [ENV_A1]

    # Re-deliver same envelope_id (simulating crash after apply_once before ack) -> skipped by user_data.processed
    q.add_message(tenant_id=TENANT_A, device_id=DEVICE_A, envelope_id=ENV_A1, source_namespace="boinc")
    second = relay.process_one([TENANT_A])
    assert second is not None
    assert second["status"] == "acked"
    assert second["applied"] is False
    assert second["idempotent_skip"] is True
    assert processed_calls == [ENV_A1]
    assert relay.metrics.count(outcome="processed") == 1
    assert relay.metrics.count(outcome="idempotent_skip") == 1
    assert relay.metrics.validate() == []


def test_queue_relay_refuses_non_observation_and_payload_bearing_messages() -> None:
    q = FakeDurableQueue()
    q.add_message(
        tenant_id=TENANT_A,
        device_id=DEVICE_A,
        envelope_id=ENV_A1,
        kind="compute_workload",
    )
    q.add_message(
        tenant_id=TENANT_A,
        device_id=DEVICE_A,
        envelope_id=ENV_A2,
        kind=KIND,
        extra={"raw_value": {"forbidden": True}},
    )

    calls = 0

    def processor(_msg, _conn) -> None:
        nonlocal calls
        calls += 1

    relay = OutboxQueueRelay(q, processor, clock=lambda: FIXED_NOW)
    res1 = relay.process_one([TENANT_A])
    assert res1 is not None and res1["status"] == "rejected"
    assert res1["error_class"] == "non_observation_kind"
    assert res1["processor_invoked"] is False

    # Advance clock past backoff so message 2 is leased cleanly or drain
    q.now_ts += 100.0
    # Message 2 is next ready message
    res2 = relay.process_one([TENANT_A])
    assert res2 is not None and res2["status"] == "rejected"
    assert res2["error_class"] == "payload_bearing_message"
    assert res2["processor_invoked"] is False
    assert calls == 0

    with pytest.raises(QueueRelayError):
        validate_outbox_message(
            {
                "message_id": 1,
                "token": "tok",
                "envelope_id": ENV_A1,
                "tenant_id": TENANT_A,
                "device_id": DEVICE_A,
                "source_namespace": "boinc",
                "kind": "execute",
                "attempts": 1,
                "expires_at": 1000.0,
            }
        )


def test_queue_relay_bounded_retry_backoff_and_dead_letter_quarantine() -> None:
    q = FakeDurableQueue(max_attempts=3, backoff_base=2.0, backoff_cap=10.0)
    msg_id = q.add_message(
        tenant_id=TENANT_A,
        device_id=DEVICE_A,
        envelope_id=ENV_A1,
        source_namespace="fah",
    )

    def failing_processor(_msg, _conn) -> None:
        raise RuntimeError(f"failed on tenant {TENANT_A} ip 192.0.2.10 token=synthetic-tok-123456")

    relay = OutboxQueueRelay(q, failing_processor, clock=lambda: FIXED_NOW)

    r1 = relay.process_one([TENANT_A])
    assert r1 is not None and r1["status"] == "retried" and r1["dead_lettered"] is False
    assert relay.process_one([TENANT_A]) is None  # hidden by backoff!

    q.now_ts += 2.0
    r2 = relay.process_one([TENANT_A])
    assert r2 is not None and r2["status"] == "retried" and r2["dead_lettered"] is False

    q.now_ts += 4.0
    r3 = relay.process_one([TENANT_A])
    assert r3 is not None and r3["status"] == "dead_lettered" and r3["dead_lettered"] is True

    assert q.backoff_delays == [2.0, 4.0]
    assert len(q.dead_letters) == 1
    assert q.dead_letters[0]["message_id"] == msg_id
    # Scrubbed error must not retain raw UUID, IP, or secret token
    assert TENANT_A not in q.dead_letters[0]["last_error"]
    assert "192.0.2.10" not in q.dead_letters[0]["last_error"]
    assert "synthetic-tok-123456" not in q.dead_letters[0]["last_error"]
    assert relay.metrics.count(outcome="retried") == 2
    assert relay.metrics.count(outcome="dead_lettered") == 1

    # Invalid/poison messages must be immediately dead-lettered (attempt 1) even with max_attempts=5
    q_poison = FakeDurableQueue(max_attempts=5, backoff_base=2.0, backoff_cap=10.0)
    q_poison.add_message(
        tenant_id=TENANT_A,
        device_id=DEVICE_A,
        envelope_id=ENV_A1,
        kind="compute_workload",
    )
    q_poison.add_message(
        tenant_id=TENANT_A,
        device_id=DEVICE_A,
        envelope_id=ENV_A2,
        source_namespace="boinc",
    )
    projected_good: list[str] = []
    relay_poison = OutboxQueueRelay(q_poison, lambda msg, _c: projected_good.append(msg.envelope_id), clock=lambda: FIXED_NOW)
    outcomes = relay_poison.drain([TENANT_A], max_messages=10)
    assert len(outcomes) == 2
    assert outcomes[0]["status"] == "rejected"
    assert outcomes[1]["status"] == "acked"
    assert projected_good == [ENV_A2]
    assert len(q_poison.dead_letters) == 1
    assert q_poison.dead_letters[0]["attempts"] == 1
    assert q_poison.outbox[0]["state"] == "done"

    # Requeue dead letter
    relay.requeue_dead(msg_id, tenant_id=TENANT_A)
    assert len(q.dead_letters) == 0
    assert relay.metrics.count(outcome="requeued") == 1

    # Unknown dead-letter id records metric and raises KeyError
    with pytest.raises(KeyError):
        relay.requeue_dead(99999999, tenant_id=TENANT_A)
    assert relay.metrics.count("uad_queue_relay_errors_total", stage="requeue", outcome="rejected", error_class="not_found") == 1


def test_queue_relay_fair_leasing_and_low_cardinality_telemetry() -> None:
    q = FakeDurableQueue()
    q.add_message(tenant_id=TENANT_A, device_id=DEVICE_A, envelope_id=ENV_A1, source_namespace="boinc")
    q.add_message(tenant_id=TENANT_A, device_id=DEVICE_A, envelope_id=ENV_A2, source_namespace="boinc")
    q.add_message(tenant_id=TENANT_B, device_id=DEVICE_B, envelope_id=ENV_B1, source_namespace="osquery")

    order: list[str] = []

    def processor(msg, _conn) -> None:
        order.append(msg.tenant_id)

    relay = OutboxQueueRelay(q, processor, clock=lambda: FIXED_NOW)
    outcomes = relay.drain([TENANT_A, TENANT_B], max_messages=10)
    assert len(outcomes) == 3
    # Least-recently-served tenant alternates A -> B -> A
    assert order == [TENANT_A, TENANT_B, TENANT_A]

    snap = relay.metrics.snapshot()
    serialized = json.dumps(snap)
    assert "tenant_id" not in serialized
    assert "device_id" not in serialized
    assert TENANT_A not in serialized
    assert DEVICE_A not in serialized
    assert ENV_A1 not in serialized
    assert relay.metrics.validate() == []
