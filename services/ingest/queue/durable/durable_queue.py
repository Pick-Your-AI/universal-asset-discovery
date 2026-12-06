"""Durable queue adapter: transactional outbox, leases, dead letters, tenant fairness.

Contract: docs/architecture/contracts/e12-12-queue-durable.md (UAD-E12-WP12-T01).
Depends on the pipeline contract of UAD-E12-WP01-T01 (#853): this adapter is
the persist_raw + queue_publish boundary there, made durable.

Standard library only (Python 3.12+). The reference store is SQLite (sqlite3):
real transactions on a real file, so crash tests can kill a process mid-write.
The production store is PostgreSQL user_data with the same tables; the
contract maps each operation.

Guarantees:
- enqueue writes the raw receipt and its outbox row in one transaction
- a lease is a token with an expiry; only the current token may renew or ack
- an expired lease makes the message deliverable again (at-least-once)
- apply_once records (consumer, envelope_id) in the same transaction as the
  consumer's effect, so repeated delivery applies the effect once
- after max_attempts deliveries a message moves to dead_letters, keeping its
  tenant, device, namespace and last error; requeue_dead puts it back
- leasing serves the least recently served tenant first and never gives one
  tenant more than max_inflight_per_tenant live leases
- only kind "observation" is accepted; a stored row of any other kind is
  dead-lettered at lease time, never delivered (fail closed)
"""
from dataclasses import dataclass
import re
import sqlite3
import uuid

KIND = "observation"
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_SHA256 = re.compile(r"[0-9a-f]{64}")

SCHEMA = """
CREATE TABLE IF NOT EXISTS raw_receipts (
    envelope_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    source_namespace TEXT NOT NULL,
    raw_sha256 TEXT NOT NULL CHECK (length(raw_sha256) = 64),
    received_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS outbox (
    message_id INTEGER PRIMARY KEY AUTOINCREMENT,
    envelope_id TEXT NOT NULL UNIQUE REFERENCES raw_receipts (envelope_id),
    kind TEXT NOT NULL CHECK (kind = 'observation'),
    tenant_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    source_namespace TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('ready', 'leased', 'done')),
    attempts INTEGER NOT NULL DEFAULT 0,
    visible_at REAL NOT NULL,
    lease_owner TEXT,
    lease_token TEXT,
    lease_expires_at REAL,
    last_error TEXT,
    enqueued_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS outbox_ready ON outbox (state, visible_at);
CREATE TABLE IF NOT EXISTS dead_letters (
    message_id INTEGER PRIMARY KEY,
    envelope_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    source_namespace TEXT NOT NULL,
    attempts INTEGER NOT NULL,
    last_error TEXT NOT NULL,
    dead_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS tenant_service (
    tenant_id TEXT PRIMARY KEY,
    served_seq INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS processed (
    consumer TEXT NOT NULL,
    envelope_id TEXT NOT NULL,
    processed_at REAL NOT NULL,
    PRIMARY KEY (consumer, envelope_id)
);
"""


class Rejected(ValueError):
    """Enqueue refused before anything was written."""


class LeaseLost(RuntimeError):
    """The lease expired or another worker holds the message now."""


@dataclass(frozen=True)
class Lease:
    message_id: int
    token: str
    envelope_id: str
    tenant_id: str
    device_id: str
    source_namespace: str
    attempts: int
    expires_at: float


class DurableQueue:
    def __init__(self, path, clock, lease_seconds=30.0, max_attempts=5,
                 max_inflight_per_tenant=1, backoff_base=1.0, backoff_cap=300.0):
        self.db = sqlite3.connect(path, isolation_level=None, timeout=10)
        self.db.execute("PRAGMA journal_mode = WAL")
        self.db.execute("PRAGMA synchronous = FULL")
        self.db.execute("PRAGMA foreign_keys = ON")
        self.db.executescript(SCHEMA)
        self.clock = clock
        self.lease_seconds = lease_seconds
        self.max_attempts = max_attempts
        self.max_inflight = max_inflight_per_tenant
        self.backoff_base, self.backoff_cap = backoff_base, backoff_cap

    def close(self):
        self.db.close()

    def _tx(self):
        return _Transaction(self.db)

    # -- transactional enqueue -------------------------------------------------
    def enqueue(self, envelope_id, tenant_id, device_id, source_namespace, raw_sha256, kind=KIND):
        """Write the raw receipt and its outbox row in one transaction.

        Returns the message id. Repeating the same receipt returns the same id.
        """
        if kind != KIND:
            raise Rejected(f"kind {kind!r} refused: the ingest queue carries observations only")
        for name, value in (("envelope_id", envelope_id), ("tenant_id", tenant_id), ("device_id", device_id)):
            if not isinstance(value, str) or not _UUID.fullmatch(value):
                raise Rejected(f"{name} is not a lowercase UUID")
        if not isinstance(raw_sha256, str) or not _SHA256.fullmatch(raw_sha256):
            raise Rejected("raw_sha256 is not lowercase hex SHA-256")
        if not source_namespace:
            raise Rejected("source_namespace is required")
        now = self.clock()
        with self._tx() as db:
            row = db.execute("SELECT tenant_id, device_id, source_namespace, raw_sha256 FROM raw_receipts "
                             "WHERE envelope_id = ?", (envelope_id,)).fetchone()
            if row is not None:
                if row != (tenant_id, device_id, source_namespace, raw_sha256):
                    raise Rejected(f"envelope {envelope_id} already received with different content")
                return db.execute("SELECT message_id FROM outbox WHERE envelope_id = ?", (envelope_id,)).fetchone()[0]
            db.execute("INSERT INTO raw_receipts VALUES (?, ?, ?, ?, ?, ?)",
                       (envelope_id, tenant_id, device_id, source_namespace, raw_sha256, now))
            cur = db.execute("INSERT INTO outbox (envelope_id, kind, tenant_id, device_id, source_namespace, "
                             "state, visible_at, enqueued_at) VALUES (?, ?, ?, ?, ?, 'ready', ?, ?)",
                             (envelope_id, kind, tenant_id, device_id, source_namespace, now, now))
            return cur.lastrowid

    # -- leasing with tenant fairness --------------------------------------------
    def lease(self, worker_id):
        """Lease the next deliverable message, or return None.

        Deliverable: ready and visible, or leased with an expired lease.
        Order: tenant served least recently first, then oldest message.
        A tenant at max_inflight_per_tenant live leases is skipped.
        """
        while True:
            now = self.clock()
            with self._tx() as db:
                row = db.execute(
                    """
                    SELECT o.message_id, o.kind, o.attempts FROM outbox AS o
                    LEFT JOIN tenant_service AS t ON t.tenant_id = o.tenant_id
                    WHERE ((o.state = 'ready' AND o.visible_at <= :now)
                           OR (o.state = 'leased' AND o.lease_expires_at <= :now))
                      AND (SELECT count(*) FROM outbox AS l WHERE l.tenant_id = o.tenant_id
                           AND l.state = 'leased' AND l.lease_expires_at > :now) < :cap
                    ORDER BY coalesce(t.served_seq, -1), o.message_id
                    LIMIT 1
                    """, {"now": now, "cap": self.max_inflight}).fetchone()
                if row is None:
                    return None
                message_id, kind, attempts = row
                if kind != KIND:
                    self._dead(db, message_id, f"fail closed: kind {kind!r} is not {KIND!r}", now)
                    continue
                if attempts >= self.max_attempts:
                    self._dead(db, message_id, f"lease expired after {attempts} deliveries", now,
                               keep_error=True)
                    continue
                token = uuid.uuid4().hex
                expires = now + self.lease_seconds
                db.execute("UPDATE outbox SET state = 'leased', attempts = attempts + 1, lease_owner = ?, "
                           "lease_token = ?, lease_expires_at = ? WHERE message_id = ?",
                           (worker_id, token, expires, message_id))
                db.execute("INSERT INTO tenant_service (tenant_id, served_seq) "
                           "SELECT tenant_id, (SELECT coalesce(max(served_seq), 0) + 1 FROM tenant_service) "
                           "FROM outbox WHERE message_id = ? "
                           "ON CONFLICT (tenant_id) DO UPDATE SET served_seq = excluded.served_seq",
                           (message_id,))
                r = db.execute("SELECT envelope_id, tenant_id, device_id, source_namespace, attempts "
                               "FROM outbox WHERE message_id = ?", (message_id,)).fetchone()
                return Lease(message_id, token, *r, expires)

    def _current(self, db, lease):
        row = db.execute("SELECT state, lease_token, lease_expires_at FROM outbox WHERE message_id = ?",
                         (lease.message_id,)).fetchone()
        return row is not None and row[0] == "leased" and row[1] == lease.token and row[2] > self.clock()

    def renew(self, lease):
        """Extend a live lease. Raises LeaseLost if it expired or was taken."""
        with self._tx() as db:
            if not self._current(db, lease):
                raise LeaseLost(f"message {lease.message_id}: lease {lease.token[:8]} is no longer held")
            expires = self.clock() + self.lease_seconds
            db.execute("UPDATE outbox SET lease_expires_at = ? WHERE message_id = ?", (expires, lease.message_id))
        return Lease(**{**lease.__dict__, "expires_at": expires})

    def ack(self, lease):
        """Mark done. Returns False (and changes nothing) for a lost lease."""
        with self._tx() as db:
            if not self._current(db, lease):
                return False
            db.execute("UPDATE outbox SET state = 'done', lease_token = NULL, lease_owner = NULL, "
                       "lease_expires_at = NULL WHERE message_id = ?", (lease.message_id,))
            return True

    def nack(self, lease, error):
        """Record a failure. Backs off exponentially; dead-letters after max_attempts."""
        now = self.clock()
        with self._tx() as db:
            if not self._current(db, lease):
                return False
            attempts = db.execute("SELECT attempts FROM outbox WHERE message_id = ?",
                                  (lease.message_id,)).fetchone()[0]
            db.execute("UPDATE outbox SET last_error = ? WHERE message_id = ?", (str(error)[:2000], lease.message_id))
            if attempts >= self.max_attempts:
                self._dead(db, lease.message_id, str(error)[:2000], now)
            else:
                delay = min(self.backoff_cap, self.backoff_base * 2 ** (attempts - 1))
                db.execute("UPDATE outbox SET state = 'ready', visible_at = ?, lease_token = NULL, "
                           "lease_owner = NULL, lease_expires_at = NULL WHERE message_id = ?",
                           (now + delay, lease.message_id))
            return True

    def _dead(self, db, message_id, error, now, keep_error=False):
        if keep_error:
            last = db.execute("SELECT last_error FROM outbox WHERE message_id = ?", (message_id,)).fetchone()[0]
            error = f"{error}; last error: {last}" if last else error
        db.execute("INSERT INTO dead_letters SELECT message_id, envelope_id, kind, tenant_id, device_id, "
                   "source_namespace, attempts, ?, ? FROM outbox WHERE message_id = ?", (error, now, message_id))
        db.execute("DELETE FROM outbox WHERE message_id = ?", (message_id,))

    def requeue_dead(self, message_id):
        """Operator action: move a dead letter back to ready with a fresh attempt count."""
        now = self.clock()
        with self._tx() as db:
            row = db.execute("SELECT envelope_id, kind, tenant_id, device_id, source_namespace FROM dead_letters "
                             "WHERE message_id = ?", (message_id,)).fetchone()
            if row is None:
                raise KeyError(message_id)
            if row[1] != KIND:
                raise Rejected(f"dead letter {message_id} has kind {row[1]!r}; it cannot be requeued")
            db.execute("INSERT INTO outbox (message_id, envelope_id, kind, tenant_id, device_id, source_namespace, "
                       "state, visible_at, enqueued_at) VALUES (?, ?, ?, ?, ?, ?, 'ready', ?, ?)",
                       (message_id, *row, now, now))
            db.execute("DELETE FROM dead_letters WHERE message_id = ?", (message_id,))

    # -- consumer side: apply each envelope once -----------------------------------
    def apply_once(self, consumer, lease, effect):
        """Run effect(db) and record (consumer, envelope_id) in one transaction.

        Returns True if the effect ran, False if this envelope was already applied.
        The effect must write only through the given connection.
        """
        with self._tx() as db:
            cur = db.execute("INSERT OR IGNORE INTO processed VALUES (?, ?, ?)",
                             (consumer, lease.envelope_id, self.clock()))
            if cur.rowcount == 0:
                return False
            effect(db)
            return True

    # -- inspection --------------------------------------------------------------------
    def counts(self):
        rows = self.db.execute("SELECT state, count(*) FROM outbox GROUP BY state").fetchall()
        out = {"ready": 0, "leased": 0, "done": 0, **dict(rows)}
        out["dead"] = self.db.execute("SELECT count(*) FROM dead_letters").fetchone()[0]
        out["receipts"] = self.db.execute("SELECT count(*) FROM raw_receipts").fetchone()[0]
        return out


class _Transaction:
    """BEGIN IMMEDIATE ... COMMIT, or ROLLBACK on any exception."""

    def __init__(self, db):
        self.db = db

    def __enter__(self):
        self.db.execute("BEGIN IMMEDIATE")
        return self.db

    def __exit__(self, exc_type, exc, tb):
        self.db.execute("ROLLBACK" if exc_type else "COMMIT")
        return False
