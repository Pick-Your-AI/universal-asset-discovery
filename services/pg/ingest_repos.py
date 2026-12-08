"""PostgreSQL (psycopg v3) repositories for the UAD ingestion pipeline."""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import json
import re
from typing import Any, Callable, Iterable, Iterator, Mapping, Sequence
import uuid

from services.api.auth.identity.models import IdentityRecord, PrincipalType
from services.api.auth.identity.resolver import IdentityLookupError, IdentityStore
from services.api.isolation.tenant.tenant_scope import ScopeError
from services.ingest.queue.durable.durable_queue import KIND, Lease, LeaseLost, Rejected

from .connection import (
    PgRole,
    PgTxManager,
    ensure_utc_datetime,
    rows_as_dicts,
    validate_tenant_id,
    validate_uuid,
)

OBSERVATION_ID_NAMESPACE = uuid.UUID("0b5e7c2a-8d1f-4e63-9a47-e12020000854")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def stable_observation_id(idempotency_key: str) -> str:
    """Deterministic server observation/envelope UUID from tenant-qualified idempotency key."""
    return str(uuid.uuid5(OBSERVATION_ID_NAMESPACE, idempotency_key))


def _normalize_sha256(digest: str) -> str:
    if not isinstance(digest, str):
        raise ValueError("digest must be a string")
    value = digest.removeprefix("sha256:")
    if not SHA256_RE.fullmatch(value):
        raise ValueError("digest must be 64-char lowercase hex SHA-256")
    return value


def _tenant_from_idempotency_key(key: str) -> str | None:
    if not isinstance(key, str) or not key.startswith("uad-idem-v1/"):
        return None
    parts = key.split("/")
    if len(parts) != 3:
        return None
    try:
        return validate_tenant_id(parts[1])
    except ScopeError:
        return None


def _json_param(value: Any) -> str:
    if isinstance(value, str):
        return value
    return json.dumps(value, sort_keys=True)


def _utc_now(clock: Callable[[], datetime | float | int] | None) -> datetime:
    if clock is None:
        return datetime.now(timezone.utc)
    return ensure_utc_datetime(clock())


class PgObservationSink:
    """PostgreSQL sink duck-typed to ObservationsEndpoint (stored_digests, persist, count)."""

    def __init__(self, tx_manager: PgTxManager, *, tenant_id: str | None = None) -> None:
        self.tx_manager = tx_manager
        self.tenant_id = validate_tenant_id(tenant_id) if tenant_id is not None else None

    def _resolve_tenant_for_keys(self, keys: Iterable[str]) -> str:
        if self.tenant_id is not None:
            return self.tenant_id
        tenants = {_tenant_from_idempotency_key(k) for k in keys}
        if len(tenants) != 1 or None in tenants:
            raise ScopeError("tenant_scope_missing", "observation_sink_requires_single_tenant")
        return next(iter(tenants))  # type: ignore[return-value]

    def stored_digests(self, keys: Iterable[str]) -> dict[str, str]:
        """Return {idempotency_key: content_digest} for previously received envelopes."""
        key_list = list(keys)
        if not key_list:
            return {}
        tenant_id = self._resolve_tenant_for_keys(key_list)
        eid_to_key = {stable_observation_id(key): key for key in key_list}
        eids = list(eid_to_key)
        with self.tx_manager.transaction(PgRole.UAD_INGEST_WRITER, tenant_id=tenant_id) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT envelope_id::text, raw_sha256
                      FROM user_data.raw_receipts
                     WHERE tenant_id = %s::uuid
                       AND envelope_id = ANY(%s::uuid[])
                    """,
                    (tenant_id, eids),
                )
                return {
                    eid_to_key[str(eid)]: str(sha)
                    for eid, sha in cur.fetchall()
                    if str(eid) in eid_to_key
                }

    def persist(self, rows: Sequence[tuple[Any, ...]]) -> list[int]:
        """Atomically persist devices, raw_envelopes, raw_receipts, and outbox rows in FK order."""
        if not rows:
            return []

        parsed: list[dict[str, Any]] = []
        tenants: set[str] = set()
        for row in rows:
            (
                envelope_id,
                row_tenant_id,
                device_id,
                source_namespace,
                _idempotency_key,
                content_digest,
                _collector_observation_id,
                _batch_id,
                envelope_json,
                received_at,
            ) = row
            tid = validate_tenant_id(row_tenant_id)
            if self.tenant_id is not None and tid != self.tenant_id:
                raise ScopeError("tenant_override_rejected", "sink_row_tenant_mismatch")
            tenants.add(tid)
            if len(tenants) > 1:
                raise ScopeError("tenant_override_rejected", "mixed_tenant_sink_batch")

            envelope = json.loads(envelope_json) if isinstance(envelope_json, str) else dict(envelope_json)
            ingested_at = envelope.get("ingested_at") or received_at
            observed_at = envelope.get("observed_at") or ingested_at
            raw_payload = envelope["raw_value"] if envelope.get("raw_value") is not None else envelope
            parsed.append(
                {
                    "envelope_id": validate_uuid(envelope_id, field_name="envelope_id"),
                    "tenant_id": tid,
                    "device_id": validate_uuid(device_id, field_name="device_id"),
                    "source_namespace": str(source_namespace),
                    "source_id": validate_uuid(envelope["source_id"], field_name="source_id"),
                    "source_record_id": str(envelope["source_record_id"]),
                    "observed_at": observed_at,
                    "ingested_at": ingested_at,
                    "collector_version": str(envelope.get("collector_version") or "unknown"),
                    "schema_version": str(envelope.get("schema_version") or "1.0.0"),
                    "raw_value_json": json.dumps(raw_payload, sort_keys=True),
                    "sha256": _normalize_sha256(str(content_digest)),
                    "received_at": received_at,
                }
            )

        tenant_id = next(iter(tenants))
        message_ids: list[int] = []
        with self.tx_manager.transaction(PgRole.UAD_INGEST_WRITER, tenant_id=tenant_id) as conn:
            with conn.cursor() as cur:
                for item in parsed:
                    cur.execute(
                        """
                        INSERT INTO user_data.devices (device_id, tenant_id)
                        VALUES (%s::uuid, %s::uuid)
                        ON CONFLICT DO NOTHING
                        """,
                        (item["device_id"], item["tenant_id"]),
                    )
                    cur.execute(
                        """
                        INSERT INTO user_data.raw_envelopes (
                            envelope_id, tenant_id, device_id, source_id, source_record_id,
                            observed_at, ingested_at, collector_version, schema_version,
                            raw_value, payload_sha256
                        )
                        VALUES (
                            %s::uuid, %s::uuid, %s::uuid, %s::uuid, %s,
                            %s::timestamptz, %s::timestamptz, %s, %s,
                            %s::jsonb, %s
                        )
                        ON CONFLICT DO NOTHING
                        """,
                        (
                            item["envelope_id"],
                            item["tenant_id"],
                            item["device_id"],
                            item["source_id"],
                            item["source_record_id"],
                            item["observed_at"],
                            item["ingested_at"],
                            item["collector_version"],
                            item["schema_version"],
                            item["raw_value_json"],
                            item["sha256"],
                        ),
                    )
                    cur.execute(
                        """
                        INSERT INTO user_data.raw_receipts (
                            tenant_id, envelope_id, device_id, source_namespace, raw_sha256, received_at
                        )
                        VALUES (%s::uuid, %s::uuid, %s::uuid, %s, %s, %s::timestamptz)
                        """,
                        (
                            item["tenant_id"],
                            item["envelope_id"],
                            item["device_id"],
                            item["source_namespace"],
                            item["sha256"],
                            item["received_at"],
                        ),
                    )
                    cur.execute(
                        """
                        INSERT INTO user_data.outbox (
                            tenant_id, envelope_id, kind, device_id, source_namespace,
                            state, visible_at, enqueued_at
                        )
                        VALUES (%s::uuid, %s::uuid, 'observation', %s::uuid, %s, 'ready', %s::timestamptz, %s::timestamptz)
                        RETURNING message_id
                        """,
                        (
                            item["tenant_id"],
                            item["envelope_id"],
                            item["device_id"],
                            item["source_namespace"],
                            item["received_at"],
                            item["received_at"],
                        ),
                    )
                    row_id = cur.fetchone()
                    if row_id is not None:
                        message_ids.append(int(row_id[0]))
        return message_ids

    def count(self, *, tenant_id: str | None = None) -> int:
        """Count accepted receipts in the active tenant scope."""
        tid = validate_tenant_id(tenant_id if tenant_id is not None else self.tenant_id)
        with self.tx_manager.transaction(PgRole.UAD_INGEST_WRITER, tenant_id=tid) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT count(*) FROM user_data.raw_receipts WHERE tenant_id = %s::uuid",
                    (tid,),
                )
                return int(cur.fetchone()[0])


class PgDurableQueue:
    """PostgreSQL transactional outbox, leases, dead letters, and per-tenant fairness."""

    def __init__(
        self,
        tx_manager: PgTxManager,
        clock: Callable[[], datetime | float | int] | None = None,
        *,
        lease_seconds: float = 30.0,
        max_attempts: int = 5,
        max_inflight_per_tenant: int = 1,
        backoff_base: float = 1.0,
        backoff_cap: float = 300.0,
    ) -> None:
        self.tx_manager = tx_manager
        self.clock = clock
        self.lease_seconds = lease_seconds
        self.max_attempts = max_attempts
        self.max_inflight = max_inflight_per_tenant
        self.backoff_base = backoff_base
        self.backoff_cap = backoff_cap
        self._served_seq: dict[str, int] = {}
        self._seq_counter = 0

    def _now(self) -> datetime:
        return _utc_now(self.clock)

    def enqueue(
        self,
        envelope_id: str,
        tenant_id: str,
        device_id: str,
        source_namespace: str,
        raw_sha256: str,
        kind: str = KIND,
    ) -> int:
        """Write raw_receipts and outbox rows atomically; idempotent on identical receipt."""
        if kind != KIND:
            raise Rejected(f"kind {kind!r} refused: the ingest queue carries observations only")
        for label, value in (
            ("envelope_id", envelope_id),
            ("tenant_id", tenant_id),
            ("device_id", device_id),
        ):
            try:
                validate_uuid(value, field_name=label)
            except ValueError as exc:
                raise Rejected(f"{label} is not a lowercase UUID") from exc
        if not isinstance(raw_sha256, str) or not SHA256_RE.fullmatch(raw_sha256):
            raise Rejected("raw_sha256 is not lowercase hex SHA-256")
        if not source_namespace:
            raise Rejected("source_namespace is required")

        now = self._now()
        with self.tx_manager.transaction(PgRole.UAD_INGEST_WRITER, tenant_id=tenant_id) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT device_id::text, source_namespace, raw_sha256
                      FROM user_data.raw_receipts
                     WHERE tenant_id = %s::uuid AND envelope_id = %s::uuid
                    """,
                    (tenant_id, envelope_id),
                )
                existing = cur.fetchone()
                if existing is not None:
                    if tuple(existing) != (device_id, source_namespace, raw_sha256):
                        raise Rejected(f"envelope {envelope_id} already received with different content")
                    cur.execute(
                        """
                        SELECT message_id
                          FROM user_data.outbox
                         WHERE tenant_id = %s::uuid AND envelope_id = %s::uuid
                        """,
                        (tenant_id, envelope_id),
                    )
                    return int(cur.fetchone()[0])

                cur.execute(
                    """
                    INSERT INTO user_data.devices (device_id, tenant_id)
                    VALUES (%s::uuid, %s::uuid)
                    ON CONFLICT DO NOTHING
                    """,
                    (device_id, tenant_id),
                )
                cur.execute(
                    """
                    INSERT INTO user_data.raw_receipts (
                        tenant_id, envelope_id, device_id, source_namespace, raw_sha256, received_at
                    )
                    VALUES (%s::uuid, %s::uuid, %s::uuid, %s, %s, %s)
                    """,
                    (tenant_id, envelope_id, device_id, source_namespace, raw_sha256, now),
                )
                cur.execute(
                    """
                    INSERT INTO user_data.outbox (
                        tenant_id, envelope_id, kind, device_id, source_namespace,
                        state, visible_at, enqueued_at
                    )
                    VALUES (%s::uuid, %s::uuid, %s, %s::uuid, %s, 'ready', %s, %s)
                    RETURNING message_id
                    """,
                    (tenant_id, envelope_id, kind, device_id, source_namespace, now, now),
                )
                return int(cur.fetchone()[0])

    def _dead(
        self,
        cur: Any,
        *,
        tenant_id: str,
        message_id: int,
        error: str,
        now: datetime,
        keep_error: bool = False,
    ) -> None:
        if keep_error:
            cur.execute(
                "SELECT last_error FROM user_data.outbox WHERE tenant_id = %s::uuid AND message_id = %s",
                (tenant_id, message_id),
            )
            row = cur.fetchone()
            last = row[0] if row else None
            error = f"{error}; last error: {last}" if last else error
        cur.execute(
            """
            INSERT INTO user_data.dead_letters (
                message_id, tenant_id, envelope_id, kind, device_id,
                source_namespace, attempts, last_error, dead_at
            )
            SELECT message_id, tenant_id, envelope_id, kind, device_id,
                   source_namespace, attempts, %s, %s
              FROM user_data.outbox
             WHERE tenant_id = %s::uuid AND message_id = %s
            """,
            (error[:2000], now, tenant_id, message_id),
        )
        cur.execute(
            "DELETE FROM user_data.outbox WHERE tenant_id = %s::uuid AND message_id = %s",
            (tenant_id, message_id),
        )

    def lease(self, worker_id: str, *, tenant_id: str) -> Lease | None:
        """Lease the next deliverable message for one tenant, respecting max_inflight."""
        tid = validate_tenant_id(tenant_id)
        while True:
            now = self._now()
            with self.tx_manager.transaction(PgRole.UAD_INGEST_WRITER, tenant_id=tid) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT o.message_id, o.kind, o.attempts
                          FROM user_data.outbox AS o
                         WHERE o.tenant_id = %s::uuid
                           AND ((o.state = 'ready' AND o.visible_at <= %s)
                                OR (o.state = 'leased' AND o.lease_expires_at <= %s))
                           AND (SELECT count(*) FROM user_data.outbox AS l
                                 WHERE l.tenant_id = o.tenant_id
                                   AND l.state = 'leased'
                                   AND l.lease_expires_at > %s) < %s
                         ORDER BY o.message_id
                         LIMIT 1
                         FOR UPDATE SKIP LOCKED
                        """,
                        (tid, now, now, now, self.max_inflight),
                    )
                    row = cur.fetchone()
                    if row is None:
                        return None
                    message_id, kind, attempts = int(row[0]), str(row[1]), int(row[2])
                    if kind != KIND:
                        self._dead(
                            cur,
                            tenant_id=tid,
                            message_id=message_id,
                            error=f"fail closed: kind {kind!r} is not {KIND!r}",
                            now=now,
                        )
                        continue
                    if attempts >= self.max_attempts:
                        self._dead(
                            cur,
                            tenant_id=tid,
                            message_id=message_id,
                            error=f"lease expired after {attempts} deliveries",
                            now=now,
                            keep_error=True,
                        )
                        continue

                    token = uuid.uuid4().hex
                    expires = now + timedelta(seconds=self.lease_seconds)
                    cur.execute(
                        """
                        UPDATE user_data.outbox
                           SET state = 'leased',
                               attempts = attempts + 1,
                               lease_owner = %s,
                               lease_token = %s,
                               lease_expires_at = %s
                         WHERE tenant_id = %s::uuid AND message_id = %s
                        RETURNING envelope_id::text, tenant_id::text, device_id::text,
                                  source_namespace, attempts
                        """,
                        (worker_id, token, expires, tid, message_id),
                    )
                    updated = cur.fetchone()
                    self._seq_counter += 1
                    self._served_seq[tid] = self._seq_counter
                    cur.execute(
                        """
                        INSERT INTO user_data.tenant_service (tenant_id, served_seq)
                        VALUES (%s::uuid, %s)
                        ON CONFLICT (tenant_id) DO UPDATE
                           SET served_seq = GREATEST(user_data.tenant_service.served_seq + 1, EXCLUDED.served_seq)
                        """,
                        (tid, self._seq_counter),
                    )
                    return Lease(
                        message_id=message_id,
                        token=token,
                        envelope_id=str(updated[0]),
                        tenant_id=str(updated[1]),
                        device_id=str(updated[2]),
                        source_namespace=str(updated[3]),
                        attempts=int(updated[4]),
                        expires_at=expires.timestamp(),
                    )

    def lease_fair(self, worker_id: str, tenant_ids: Sequence[str]) -> Lease | None:
        """Fairness helper across an explicit tenant list (uad_ingest_writer is NOBYPASSRLS)."""
        if not tenant_ids:
            return None
        validated = [validate_tenant_id(t) for t in dict.fromkeys(tenant_ids)]
        ordered = sorted(validated, key=lambda t: self._served_seq.get(t, -1))
        for tid in ordered:
            leased = self.lease(worker_id, tenant_id=tid)
            if leased is not None:
                return leased
        return None

    def renew(self, lease: Lease) -> Lease:
        """Extend a live lease. Raises LeaseLost if expired or superseded."""
        tid = validate_tenant_id(lease.tenant_id)
        now = self._now()
        expires = now + timedelta(seconds=self.lease_seconds)
        with self.tx_manager.transaction(PgRole.UAD_INGEST_WRITER, tenant_id=tid) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE user_data.outbox
                       SET lease_expires_at = %s
                     WHERE tenant_id = %s::uuid
                       AND message_id = %s
                       AND state = 'leased'
                       AND lease_token = %s
                       AND lease_expires_at > %s
                    RETURNING lease_expires_at
                    """,
                    (expires, tid, lease.message_id, lease.token, now),
                )
                if cur.fetchone() is None:
                    raise LeaseLost(
                        f"message {lease.message_id}: lease {lease.token[:8]} is no longer held"
                    )
        return Lease(**{**lease.__dict__, "expires_at": expires.timestamp()})

    def ack(self, lease: Lease) -> bool:
        """Mark leased message done. Returns False for a lost or expired lease."""
        tid = validate_tenant_id(lease.tenant_id)
        now = self._now()
        with self.tx_manager.transaction(PgRole.UAD_INGEST_WRITER, tenant_id=tid) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE user_data.outbox
                       SET state = 'done',
                           lease_token = NULL,
                           lease_owner = NULL,
                           lease_expires_at = NULL
                     WHERE tenant_id = %s::uuid
                       AND message_id = %s
                       AND state = 'leased'
                       AND lease_token = %s
                       AND lease_expires_at > %s
                    """,
                    (tid, lease.message_id, lease.token, now),
                )
                return cur.rowcount == 1

    def nack(self, lease: Lease, error: str) -> bool:
        """Record delivery failure with exponential backoff or dead-lettering."""
        tid = validate_tenant_id(lease.tenant_id)
        now = self._now()
        err_text = str(error)[:2000]
        with self.tx_manager.transaction(PgRole.UAD_INGEST_WRITER, tenant_id=tid) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT attempts
                      FROM user_data.outbox
                     WHERE tenant_id = %s::uuid
                       AND message_id = %s
                       AND state = 'leased'
                       AND lease_token = %s
                       AND lease_expires_at > %s
                     FOR UPDATE
                    """,
                    (tid, lease.message_id, lease.token, now),
                )
                row = cur.fetchone()
                if row is None:
                    return False
                attempts = int(row[0])
                cur.execute(
                    "UPDATE user_data.outbox SET last_error = %s WHERE tenant_id = %s::uuid AND message_id = %s",
                    (err_text, tid, lease.message_id),
                )
                if attempts >= self.max_attempts:
                    self._dead(cur, tenant_id=tid, message_id=lease.message_id, error=err_text, now=now)
                else:
                    delay = min(self.backoff_cap, self.backoff_base * (2 ** max(0, attempts - 1)))
                    visible_at = now + timedelta(seconds=delay)
                    cur.execute(
                        """
                        UPDATE user_data.outbox
                           SET state = 'ready',
                               visible_at = %s,
                               lease_token = NULL,
                               lease_owner = NULL,
                               lease_expires_at = NULL
                         WHERE tenant_id = %s::uuid AND message_id = %s
                        """,
                        (visible_at, tid, lease.message_id),
                    )
                return True

    def quarantine(self, lease: Lease | Mapping[str, Any], error: str) -> bool:
        """Immediately dead-letter a permanently invalid leased message regardless of attempt count."""
        tid_raw = lease["tenant_id"] if isinstance(lease, Mapping) else lease.tenant_id
        msg_id = int(lease["message_id"] if isinstance(lease, Mapping) else lease.message_id)
        token = str(lease["token"] if isinstance(lease, Mapping) else lease.token)
        tid = validate_tenant_id(str(tid_raw))
        now = self._now()
        err_text = str(error)[:2000]
        with self.tx_manager.transaction(PgRole.UAD_INGEST_WRITER, tenant_id=tid) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT 1
                      FROM user_data.outbox
                     WHERE tenant_id = %s::uuid
                       AND message_id = %s
                       AND state = 'leased'
                       AND lease_token = %s
                       AND lease_expires_at > %s
                     FOR UPDATE
                    """,
                    (tid, msg_id, token, now),
                )
                if cur.fetchone() is None:
                    return False
                self._dead(cur, tenant_id=tid, message_id=msg_id, error=err_text, now=now)
                return True

    def requeue_dead(self, message_id: int, *, tenant_id: str) -> None:
        """Move a dead letter back to ready with fresh attempts=0."""
        tid = validate_tenant_id(tenant_id)
        now = self._now()
        with self.tx_manager.transaction(PgRole.UAD_INGEST_WRITER, tenant_id=tid) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT envelope_id::text, kind, device_id::text, source_namespace
                      FROM user_data.dead_letters
                     WHERE tenant_id = %s::uuid AND message_id = %s
                     FOR UPDATE
                    """,
                    (tid, message_id),
                )
                row = cur.fetchone()
                if row is None:
                    raise KeyError(message_id)
                envelope_id, kind, device_id, source_namespace = row
                if kind != KIND:
                    raise Rejected(f"dead letter {message_id} has kind {kind!r}; it cannot be requeued")
                cur.execute(
                    """
                    INSERT INTO user_data.outbox (
                        message_id, tenant_id, envelope_id, kind, device_id,
                        source_namespace, state, attempts, visible_at, enqueued_at
                    )
                    VALUES (%s, %s::uuid, %s::uuid, %s, %s::uuid, %s, 'ready', 0, %s, %s)
                    """,
                    (message_id, tid, envelope_id, KIND, device_id, source_namespace, now, now),
                )
                cur.execute(
                    "DELETE FROM user_data.dead_letters WHERE tenant_id = %s::uuid AND message_id = %s",
                    (tid, message_id),
                )

    def apply_once(self, consumer: str, lease: Lease, effect: Callable[[Any], Any]) -> bool:
        """Run effect(conn) and record (tenant_id, consumer, envelope_id) in one transaction."""
        tid = validate_tenant_id(lease.tenant_id)
        now = self._now()
        with self.tx_manager.transaction(PgRole.UAD_INGEST_WRITER, tenant_id=tid) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO user_data.processed (tenant_id, consumer, envelope_id, processed_at)
                    VALUES (%s::uuid, %s, %s::uuid, %s)
                    ON CONFLICT (tenant_id, consumer, envelope_id) DO NOTHING
                    """,
                    (tid, consumer, lease.envelope_id, now),
                )
                if cur.rowcount == 0:
                    return False
            effect(conn)
            return True

    def counts(self, *, tenant_id: str) -> dict[str, int]:
        """Return queue state counts for a single tenant."""
        tid = validate_tenant_id(tenant_id)
        out = {"ready": 0, "leased": 0, "done": 0, "dead": 0, "receipts": 0}
        with self.tx_manager.transaction(PgRole.UAD_INGEST_WRITER, tenant_id=tid) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT state, count(*) FROM user_data.outbox WHERE tenant_id = %s::uuid GROUP BY state",
                    (tid,),
                )
                for state, cnt in cur.fetchall():
                    out[str(state)] = int(cnt)
                cur.execute(
                    "SELECT count(*) FROM user_data.dead_letters WHERE tenant_id = %s::uuid",
                    (tid,),
                )
                out["dead"] = int(cur.fetchone()[0])
                cur.execute(
                    "SELECT count(*) FROM user_data.raw_receipts WHERE tenant_id = %s::uuid",
                    (tid,),
                )
                out["receipts"] = int(cur.fetchone()[0])
        return out


class PgProjectionWriter:
    """PostgreSQL writer for normalized observations, history, device attributes, and replay state."""

    def __init__(self, tx_manager: PgTxManager) -> None:
        self.tx_manager = tx_manager

    @contextmanager
    def _writer_conn(self, tenant_id: str, conn: Any | None) -> Iterator[Any]:
        tid = validate_tenant_id(tenant_id)
        if conn is not None:
            yield conn
            return
        with self.tx_manager.transaction(PgRole.UAD_INGEST_WRITER, tenant_id=tid) as tx_conn:
            yield tx_conn

    @staticmethod
    def _assert_record_tenant(tenant_id: str, record: Mapping[str, Any]) -> str:
        tid = validate_tenant_id(tenant_id)
        if "tenant_id" in record and record["tenant_id"] is not None:
            rec_tid = validate_tenant_id(record["tenant_id"])
            if rec_tid != tid:
                raise ScopeError("tenant_override_rejected", "projection_record_tenant_mismatch")
        return tid

    def write_observation(
        self,
        tenant_id: str,
        record: Mapping[str, Any],
        *,
        conn: Any | None = None,
    ) -> None:
        """Insert a normalized observation row into user_data.observations."""
        tid = self._assert_record_tenant(tenant_id, record)
        with self._writer_conn(tid, conn) as active_conn:
            with active_conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO user_data.observations (
                        observation_id, tenant_id, device_id, envelope_id,
                        source_id, source_record_id, observed_at, ingested_at,
                        collector_version, schema_version, normalized_value,
                        catalog_id, match_confidence, quality_state, quality_reasons,
                        catalog_subject_id, catalog_kind
                    )
                    VALUES (
                        %s::uuid, %s::uuid, %s::uuid, %s::uuid,
                        %s::uuid, %s, %s::timestamptz, %s::timestamptz,
                        %s, %s, %s::jsonb,
                        %s::uuid, %s, %s, %s::text[],
                        %s, %s
                    )
                    ON CONFLICT DO NOTHING
                    """,
                    (
                        validate_uuid(record["observation_id"], field_name="observation_id"),
                        tid,
                        validate_uuid(record["device_id"], field_name="device_id"),
                        validate_uuid(record["envelope_id"], field_name="envelope_id"),
                        validate_uuid(record["source_id"], field_name="source_id"),
                        str(record["source_record_id"]),
                        record["observed_at"],
                        record["ingested_at"],
                        str(record["collector_version"]),
                        str(record.get("schema_version", "1.0.0")),
                        _json_param(record["normalized_value"]),
                        record.get("catalog_id"),
                        record.get("match_confidence"),
                        record.get("quality_state"),
                        list(record.get("quality_reasons") or ()),
                        record.get("catalog_subject_id"),
                        record.get("catalog_kind"),
                    ),
                )

    def write_observation_history(
        self,
        tenant_id: str,
        record: Mapping[str, Any],
        *,
        conn: Any | None = None,
    ) -> None:
        """Insert an append-only history revision into user_data.observation_history."""
        tid = self._assert_record_tenant(tenant_id, record)
        with self._writer_conn(tid, conn) as active_conn:
            with active_conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO user_data.observation_history (
                        tenant_id, history_id, device_id, attribute, source_id,
                        source_record_id, revision, supersedes_history_id, envelope_id,
                        observed_at, ingested_at, value, collector_version, schema_version
                    )
                    VALUES (
                        %s::uuid, %s::uuid, %s::uuid, %s, %s::uuid,
                        %s, %s, %s::uuid, %s::uuid,
                        %s::timestamptz, %s::timestamptz, %s::jsonb, %s, %s
                    )
                    ON CONFLICT DO NOTHING
                    """,
                    (
                        tid,
                        validate_uuid(record["history_id"], field_name="history_id"),
                        validate_uuid(record["device_id"], field_name="device_id"),
                        str(record["attribute"]),
                        validate_uuid(record["source_id"], field_name="source_id"),
                        str(record["source_record_id"]),
                        int(record["revision"]),
                        record.get("supersedes_history_id"),
                        validate_uuid(record["envelope_id"], field_name="envelope_id"),
                        record.get("observed_at"),
                        record["ingested_at"],
                        _json_param(record["value"]),
                        str(record["collector_version"]),
                        str(record.get("schema_version", "1.0.0")),
                    ),
                )

    def write_observation_history_monthly(
        self,
        tenant_id: str,
        record: Mapping[str, Any],
        *,
        conn: Any | None = None,
    ) -> None:
        """Insert an append-only row into partitioned user_data.observation_history_monthly."""
        tid = self._assert_record_tenant(tenant_id, record)
        with self._writer_conn(tid, conn) as active_conn:
            with active_conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO user_data.observation_history_monthly (
                        tenant_id, history_id, device_id, attribute, source_id,
                        source_record_id, revision, supersedes_history_id, envelope_id,
                        observed_at, ingested_at, value, collector_version, schema_version
                    )
                    VALUES (
                        %s::uuid, %s::uuid, %s::uuid, %s, %s::uuid,
                        %s, %s, %s::uuid, %s::uuid,
                        %s::timestamptz, %s::timestamptz, %s::jsonb, %s, %s
                    )
                    ON CONFLICT DO NOTHING
                    """,
                    (
                        tid,
                        validate_uuid(record["history_id"], field_name="history_id"),
                        validate_uuid(record["device_id"], field_name="device_id"),
                        str(record["attribute"]),
                        validate_uuid(record["source_id"], field_name="source_id"),
                        str(record["source_record_id"]),
                        int(record["revision"]),
                        record.get("supersedes_history_id"),
                        validate_uuid(record["envelope_id"], field_name="envelope_id"),
                        record.get("observed_at"),
                        record["ingested_at"],
                        _json_param(record["value"]),
                        str(record["collector_version"]),
                        str(record.get("schema_version", "1.0.0")),
                    ),
                )

    def write_device_identifier(
        self,
        tenant_id: str,
        record: Mapping[str, Any],
        *,
        conn: Any | None = None,
    ) -> None:
        """Insert an observed device identifier into user_data.device_identifiers."""
        tid = self._assert_record_tenant(tenant_id, record)
        with self._writer_conn(tid, conn) as active_conn:
            with active_conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO user_data.device_identifiers (
                        tenant_id, device_id, namespace, identifier, source_id, first_seen_at
                    )
                    VALUES (%s::uuid, %s::uuid, %s, %s, %s::uuid, %s::timestamptz)
                    ON CONFLICT DO NOTHING
                    """,
                    (
                        tid,
                        validate_uuid(record["device_id"], field_name="device_id"),
                        str(record["namespace"]),
                        str(record["identifier"]),
                        validate_uuid(record["source_id"], field_name="source_id"),
                        record["first_seen_at"],
                    ),
                )

    def write_device_variable(
        self,
        tenant_id: str,
        record: Mapping[str, Any],
        *,
        conn: Any | None = None,
    ) -> None:
        """Insert a device variable event into user_data.device_variables."""
        tid = self._assert_record_tenant(tenant_id, record)
        with self._writer_conn(tid, conn) as active_conn:
            with active_conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO user_data.device_variables (
                        tenant_id, variable_event_id, device_id, name, value,
                        envelope_id, observed_at, ingested_at
                    )
                    VALUES (%s::uuid, %s::uuid, %s::uuid, %s, %s::jsonb, %s::uuid, %s::timestamptz, %s::timestamptz)
                    ON CONFLICT DO NOTHING
                    """,
                    (
                        tid,
                        validate_uuid(record["variable_event_id"], field_name="variable_event_id"),
                        validate_uuid(record["device_id"], field_name="device_id"),
                        str(record["name"]),
                        _json_param(record["value"]),
                        validate_uuid(record["envelope_id"], field_name="envelope_id"),
                        record.get("observed_at"),
                        record["ingested_at"],
                    ),
                )

    def write_software_installation(
        self,
        tenant_id: str,
        record: Mapping[str, Any],
        *,
        conn: Any | None = None,
    ) -> None:
        """Insert a software installation row into user_data.software_installations."""
        tid = self._assert_record_tenant(tenant_id, record)
        with self._writer_conn(tid, conn) as active_conn:
            with active_conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO user_data.software_installations (
                        tenant_id, installation_id, device_id, envelope_id,
                        source_id, source_record_id, observed_at, ingested_at,
                        collector_version, schema_version, normalized_value,
                        software_catalog_id, match_confidence
                    )
                    VALUES (
                        %s::uuid, %s::uuid, %s::uuid, %s::uuid,
                        %s::uuid, %s, %s::timestamptz, %s::timestamptz,
                        %s, %s, %s::jsonb,
                        %s::uuid, %s
                    )
                    ON CONFLICT DO NOTHING
                    """,
                    (
                        tid,
                        validate_uuid(record["installation_id"], field_name="installation_id"),
                        validate_uuid(record["device_id"], field_name="device_id"),
                        validate_uuid(record["envelope_id"], field_name="envelope_id"),
                        validate_uuid(record["source_id"], field_name="source_id"),
                        str(record["source_record_id"]),
                        record.get("observed_at"),
                        record["ingested_at"],
                        str(record["collector_version"]),
                        str(record.get("schema_version", "1.0.0")),
                        _json_param(record["normalized_value"]),
                        record.get("software_catalog_id"),
                        record.get("match_confidence"),
                    ),
                )

    def write_projection_rows(
        self,
        tenant_id: str,
        projection_version: str,
        rows: Sequence[Mapping[str, Any]],
        *,
        conn: Any | None = None,
    ) -> int:
        """Insert versioned replay projection rows into user_data.projection_rows."""
        tid = validate_tenant_id(tenant_id)
        if not rows:
            return 0
        written = 0
        with self._writer_conn(tid, conn) as active_conn:
            with active_conn.cursor() as cur:
                for row in rows:
                    row_key = str(row["key"])
                    cur.execute(
                        """
                        INSERT INTO user_data.projection_rows (
                            tenant_id, projection_version, row_key, row_json
                        )
                        VALUES (%s::uuid, %s, %s, %s::jsonb)
                        ON CONFLICT (tenant_id, projection_version, row_key) DO NOTHING
                        """,
                        (tid, projection_version, row_key, _json_param(row)),
                    )
                    written += cur.rowcount if cur.rowcount is not None and cur.rowcount >= 0 else 1
        return written

    def upsert_replay_checkpoint(
        self,
        tenant_id: str,
        *,
        projection_version: str,
        spec_json: Any,
        input_fingerprint: str,
        next_row: int,
        status: str,
        conn: Any | None = None,
    ) -> None:
        """Create or update a replay checkpoint in user_data.replay_checkpoints."""
        tid = validate_tenant_id(tenant_id)
        with self._writer_conn(tid, conn) as active_conn:
            with active_conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO user_data.replay_checkpoints (
                        tenant_id, projection_version, spec_json, input_fingerprint,
                        next_row, status, updated_at
                    )
                    VALUES (%s::uuid, %s, %s::jsonb, %s, %s, %s, now())
                    ON CONFLICT (tenant_id, projection_version) DO UPDATE
                       SET next_row = EXCLUDED.next_row,
                           status = EXCLUDED.status,
                           updated_at = now()
                    """,
                    (tid, projection_version, _json_param(spec_json), input_fingerprint, int(next_row), status),
                )

    def get_replay_checkpoint(
        self,
        tenant_id: str,
        projection_version: str,
        *,
        conn: Any | None = None,
    ) -> dict[str, Any] | None:
        """Fetch a replay checkpoint for the given tenant and projection_version."""
        tid = validate_tenant_id(tenant_id)
        with self._writer_conn(tid, conn) as active_conn:
            with active_conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT tenant_id::text, projection_version, spec_json,
                           input_fingerprint, next_row, status, updated_at
                      FROM user_data.replay_checkpoints
                     WHERE tenant_id = %s::uuid AND projection_version = %s
                    """,
                    (tid, projection_version),
                )
                rows = rows_as_dicts(cur)
                return rows[0] if rows else None


class PgCollectorCredentialStore:
    """IdentityStore backed by user_data.collector_credentials joined with user_data.enrollments."""

    def __init__(
        self,
        tx_manager: PgTxManager,
        *,
        tenant_id: str | None = None,
        clock: Callable[[], datetime | float | int] | None = None,
    ) -> None:
        self.tx_manager = tx_manager
        self.tenant_id = validate_tenant_id(tenant_id) if tenant_id is not None else None
        self.clock = clock

    def lookup(
        self,
        credential_id: str,
        *,
        tenant_id: str | None = None,
        now: datetime | None = None,
    ) -> IdentityRecord | None:
        """Look up collector credential and enrollment; fail closed on DB or scope errors."""
        if not isinstance(credential_id, str) or not credential_id:
            return None
        try:
            tid = validate_tenant_id(tenant_id if tenant_id is not None else self.tenant_id)
            current_time = ensure_utc_datetime(now) if now is not None else _utc_now(self.clock)
            with self.tx_manager.transaction(PgRole.UAD_INGEST_WRITER, tenant_id=tid) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT c.credential_id,
                               c.tenant_id::text AS tenant_id,
                               COALESCE(e.redeemed_device_id, e.device_id)::text AS device_id,
                               c.scopes,
                               c.not_before,
                               c.expires_at,
                               c.retire_at,
                               c.revoked_at,
                               e.status AS enrollment_status,
                               e.collector_type
                          FROM user_data.collector_credentials AS c
                          JOIN user_data.enrollments AS e
                            ON e.tenant_id = c.tenant_id
                           AND e.enrollment_id = c.enrollment_id
                         WHERE c.tenant_id = %s::uuid
                           AND c.credential_id = %s
                        """,
                        (tid, credential_id),
                    )
                    rows = rows_as_dicts(cur)
        except Exception as exc:
            raise IdentityLookupError("collector credential lookup failed") from exc

        if not rows:
            return None
        row = rows[0]
        not_before = ensure_utc_datetime(row["not_before"])
        expires_at = ensure_utc_datetime(row["expires_at"])
        retire_at = ensure_utc_datetime(row["retire_at"]) if row.get("retire_at") is not None else None
        revoked_at = ensure_utc_datetime(row["revoked_at"]) if row.get("revoked_at") is not None else None

        active = (
            row.get("enrollment_status") == "redeemed"
            and (revoked_at is None or revoked_at > current_time)
            and not_before <= current_time < expires_at
            and (retire_at is None or current_time < retire_at)
        )
        return IdentityRecord(
            credential_id=str(row["credential_id"]),
            principal_type=PrincipalType.COLLECTOR_SERVICE,
            tenant_id=str(row["tenant_id"]),
            revoked=not active,
            device_id=str(row["device_id"]),
        )


_IDENTITY_STORE_CHECK: type[IdentityStore] = PgCollectorCredentialStore
