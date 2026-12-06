"""Ingest idempotency and content-digest binding (UAD-E12-WP07-T01, #859).

Binds every delivery to its authenticated tenant/source namespace and to the
SHA-256 digest of the canonical payload:

- the idempotency key is the tenant-scoped key from ``uad_deduplication`` —
  it is always recomputed from the authenticated namespace and is never
  accepted from the client;
- payload identity is the canonical JSON digest (byte digest for binary
  payloads), so semantically equal payloads never produce false conflicts;
- same namespace + key + digest → idempotent replay returning the SAME
  receipt;
- same key + different digest → conflict: every variant is preserved with
  its own stable receipt and the first receipt is never overwritten;
- cross-tenant deliveries with identical source records never collide
  because the tenant is part of the key.

The reference store is thread-safe (exactly one durable record under
concurrent retry) and its append-only event log rebuilds the exact same
state after a crash.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path
import sys
import threading
from typing import Any

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT / "packages") not in sys.path:
    sys.path.insert(0, str(ROOT / "packages"))

from uad_deduplication.deduplication import content_digest, scoped_key  # noqa: E402
from uad_provenance.source_provenance import canonical, sha256  # noqa: E402

PROTOCOL_VERSION = "1.0.0"

ACCEPTED = "accepted"
DUPLICATE = "duplicate"
CONFLICT = "conflict"


class IdempotencyError(Exception):
    """Base class for idempotency contract violations."""


@dataclass(frozen=True)
class AuthenticatedNamespace:
    """Tenant/source identity proven by the authentication boundary.

    The idempotency layer accepts only this authenticated namespace — it
    never trusts client-supplied identifiers.
    """

    tenant_id: str
    source_id: str

    def __post_init__(self) -> None:
        if not isinstance(self.tenant_id, str) or not self.tenant_id.strip():
            raise IdempotencyError("tenant_id must be non-empty")
        if not isinstance(self.source_id, str) or not self.source_id.strip():
            raise IdempotencyError("source_id must be non-empty")


def receipt_id_for(idempotency_key: str, payload_digest: str) -> str:
    """Stable receipt id: same key + digest always yields the same receipt."""
    body = f"{idempotency_key}\x1f{payload_digest}".encode("utf-8")
    return "uad-receipt-v1/" + hashlib.sha256(body).hexdigest()


def canonical_payload_digest(payload: dict | bytes | bytearray) -> str:
    """SHA-256 digest of the canonical payload form.

    JSON objects are canonicalized (sorted keys, compact separators) before
    digesting, so reordered or respaced payloads share one identity. Binary
    payloads are digested byte-for-byte.
    """
    if isinstance(payload, dict):
        return sha256(canonical(payload))
    if isinstance(payload, (bytes, bytearray)):
        return content_digest(bytes(payload))
    raise IdempotencyError("payload must be a JSON object or bytes")


@dataclass(frozen=True)
class IdempotencyBinding:
    """One delivery bound to its namespace and canonical digest."""

    tenant_id: str
    source_id: str
    source_record_id: str
    idempotency_key: str
    payload_digest: str
    receipt_id: str


def bind(namespace: AuthenticatedNamespace, source_record_id: str, payload: dict | bytes) -> IdempotencyBinding:
    """Bind a delivery to the authenticated namespace and payload digest."""
    if not isinstance(source_record_id, str) or not source_record_id.strip():
        raise IdempotencyError("source_record_id must be non-empty")
    scoped = scoped_key(namespace.tenant_id, namespace.source_id, source_record_id)
    digest = canonical_payload_digest(payload)
    return IdempotencyBinding(
        tenant_id=namespace.tenant_id,
        source_id=namespace.source_id,
        source_record_id=source_record_id,
        idempotency_key=scoped,
        payload_digest=digest,
        receipt_id=receipt_id_for(scoped, digest),
    )


@dataclass(frozen=True)
class Receipt:
    receipt_id: str
    outcome: str  # accepted | duplicate | conflict
    idempotency_key: str
    payload_digest: str
    variants: tuple[str, ...]


@dataclass(frozen=True)
class StoreEvent:
    sequence: int
    idempotency_key: str
    payload_digest: str
    outcome: str


class IngestIdempotencyStore:
    """Thread-safe reference store; append-only events enable crash replay."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._records: dict[str, dict] = {}
        self._events: list[StoreEvent] = []

    def deliver(self, binding: IdempotencyBinding) -> Receipt:
        with self._lock:
            record = self._records.get(binding.idempotency_key)
            if record is None:
                record = {
                    "status": "single",
                    "variants": [binding.payload_digest],
                    "first_receipt": binding.receipt_id,
                    "deliveries": 0,
                }
                self._records[binding.idempotency_key] = record
                outcome = ACCEPTED
            elif binding.payload_digest in record["variants"]:
                outcome = DUPLICATE
            else:
                record["variants"].append(binding.payload_digest)
                record["status"] = "conflicted"
                outcome = CONFLICT
            record["deliveries"] += 1
            self._events.append(
                StoreEvent(
                    sequence=len(self._events) + 1,
                    idempotency_key=binding.idempotency_key,
                    payload_digest=binding.payload_digest,
                    outcome=outcome,
                )
            )
            return Receipt(
                receipt_id=binding.receipt_id,
                outcome=outcome,
                idempotency_key=binding.idempotency_key,
                payload_digest=binding.payload_digest,
                variants=tuple(record["variants"]),
            )

    def record(self, idempotency_key: str) -> dict:
        record = self._records[idempotency_key]
        return {
            "idempotency_key": idempotency_key,
            "status": record["status"],
            "variants": list(record["variants"]),
            "first_receipt": record["first_receipt"],
            "deliveries": record["deliveries"],
        }

    def keys(self) -> list[str]:
        return list(self._records)

    def events(self) -> tuple[StoreEvent, ...]:
        return tuple(self._events)

    @classmethod
    def replay(cls, events: list[StoreEvent] | tuple[StoreEvent, ...]) -> "IngestIdempotencyStore":
        """Rebuild the exact store state from an append-only event log."""
        store = cls()
        for event in events:
            record = store._records.get(event.idempotency_key)
            if record is None:
                record = {
                    "status": "single",
                    "variants": [event.payload_digest],
                    "first_receipt": receipt_id_for(event.idempotency_key, event.payload_digest),
                    "deliveries": 0,
                }
                store._records[event.idempotency_key] = record
            elif event.payload_digest not in record["variants"]:
                record["variants"].append(event.payload_digest)
                record["status"] = "conflicted"
            record["deliveries"] += 1
        return store
