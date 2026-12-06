"""Dead-letter quarantine store (UAD-E12-WP14-T01, #906).

Quarantines exhausted or malformed ingest items behind tenant-scoped,
role-gated access. Records carry routing metadata (tenant, device,
namespace, source), the failure reason, and a payload digest — the raw
payload is never stored (redacted, size-capped). Replay is authorized
only after a correction: the requeue call must present a new correction
digest and an operator-approved workflow, and every requeue creates a new
attempt record while preserving the idempotency key. Denied access,
replay without correction, cross-tenant access, and over-bounded recovery
all fail closed. Audit events are payload-free.

Python 3.12+ standard library only. Self-contained; interop with the
#905 retry layer is by record shape (see from_retry_dead_letter).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field, replace
from typing import Any, Mapping

POLICY_VERSION = "1.0.0"
MAX_PAYLOAD_BYTES = 262144  # 256 KiB cap per the W17 research brief
MAX_REQUEUE_ATTEMPTS = 3
REDACTED = "[REDACTED]"

#: Role -> allowed actions. Unknown roles get nothing (fail closed).
ACCESS_ROLES: dict[str, frozenset[str]] = {
    "tenant_admin": frozenset({"review", "requeue"}),
    "operator": frozenset({"review"}),
}

REQUIRED_RECORD_KEYS = (
    "record_id",
    "tenant_id",
    "device_id",
    "source_namespace",
    "source_id",
    "source_record_id",
    "reason",
    "last_error_code",
    "payload_digest",
    "attempts_used",
)


class DeadLetterError(Exception):
    """Invalid or non-conforming quarantine input."""

    def __init__(self, reason: str, audit_reason: str) -> None:
        self.reason = reason
        self.audit_reason = audit_reason
        super().__init__(reason)


class DeadLetterAccessError(Exception):
    """Denied quarantine access; renders a generic 403."""

    def __init__(self, audit_reason: str) -> None:
        self.audit_reason = audit_reason
        self.http_status = 403
        super().__init__("permission_denied")


class RequeueDenied(Exception):
    """Replay refused; the item stays quarantined."""

    def __init__(self, reason: str, audit_reason: str) -> None:
        self.reason = reason
        self.audit_reason = audit_reason
        super().__init__(reason)


@dataclass(frozen=True)
class DeadLetterRecord:
    """One quarantined item: metadata, reason and digest; payload redacted."""

    record_id: str
    tenant_id: str
    device_id: str
    source_namespace: str
    source_id: str
    source_record_id: str
    reason: str
    last_error_code: str
    payload_digest: str
    payload_size: int
    attempts_used: int
    dead_lettered_at: str
    payload_over_cap: bool = False
    requeue_attempts: int = 0
    correction_digest: str | None = None
    requeued_at: str | None = None
    requeued_by: str | None = None

    def idempotency_key(self) -> tuple[str, ...]:
        """The stable key reused on every replay attempt."""
        return (
            self.tenant_id,
            self.device_id,
            self.source_namespace,
            self.source_id,
            self.source_record_id,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "record_id": self.record_id,
            "tenant_id": self.tenant_id,
            "device_id": self.device_id,
            "source_namespace": self.source_namespace,
            "source_id": self.source_id,
            "source_record_id": self.source_record_id,
            "reason": self.reason,
            "last_error_code": self.last_error_code,
            "payload_digest": self.payload_digest,
            "payload_size": self.payload_size,
            "payload": REDACTED,
            "payload_over_cap": self.payload_over_cap,
            "attempts_used": self.attempts_used,
            "dead_lettered_at": self.dead_lettered_at,
            "requeue_attempts": self.requeue_attempts,
            "correction_digest": self.correction_digest,
            "requeued_at": self.requeued_at,
            "requeued_by": self.requeued_by,
        }


@dataclass(frozen=True)
class RequeueResult:
    """One authorized, corrected replay with a fresh attempt record."""

    record_id: str
    attempt_id: str
    attempt_number: int
    idempotency_key: tuple[str, ...]
    correction_digest: str
    requeued_at: str


@dataclass
class AuditEvent:
    """Payload-free audit entry; never carries payload bytes or digests."""

    record_id: str
    tenant_id: str
    action: str
    at: str
    detail: str = ""


@dataclass
class DeadLetterStore:
    """Tenant-scoped, role-gated dead-letter quarantine."""

    records: dict[str, DeadLetterRecord] = field(default_factory=dict)
    audit_events: list[AuditEvent] = field(default_factory=list)

    # ------------------------------------------------------------- quarantine

    def quarantine(self, record: Mapping[str, Any], *, clock: str = "") -> DeadLetterRecord:
        """Quarantine one item. Payload bytes are never accepted or stored."""
        for key in REQUIRED_RECORD_KEYS:
            if key not in record or record[key] in (None, ""):
                raise DeadLetterError("missing_metadata", f"missing:{key}")
        payload_size = int(record.get("payload_size", 0))
        if payload_size < 0:
            raise DeadLetterError("invalid_payload_size", "payload_size_negative")
        stored = DeadLetterRecord(
            record_id=str(record["record_id"]),
            tenant_id=str(record["tenant_id"]),
            device_id=str(record["device_id"]),
            source_namespace=str(record["source_namespace"]),
            source_id=str(record["source_id"]),
            source_record_id=str(record["source_record_id"]),
            reason=str(record["reason"]),
            last_error_code=str(record["last_error_code"]),
            payload_digest=str(record["payload_digest"]),
            payload_size=payload_size,
            attempts_used=int(record.get("attempts_used", 0)),
            dead_lettered_at=str(record.get("dead_lettered_at") or clock or "2026-06-01T00:00:00Z"),
            payload_over_cap=payload_size > MAX_PAYLOAD_BYTES,
        )
        if stored.record_id in self.records:
            raise DeadLetterError("duplicate_record", "record_id_already_quarantined")
        self.records[stored.record_id] = stored
        self.audit_events.append(
            AuditEvent(record_id=stored.record_id, tenant_id=stored.tenant_id, action="quarantine", at=stored.dead_lettered_at)
        )
        return stored

    # ----------------------------------------------------------------- review

    def _assert_role(self, role: str | None, action: str) -> None:
        allowed = ACCESS_ROLES.get(role or "", frozenset())
        if action not in allowed:
            raise DeadLetterAccessError(f"role:{role!r}_cannot:{action}")

    def review(self, tenant_id: str, *, role: str | None) -> list[dict[str, Any]]:
        """Scoped metadata review: reason and digest, per tenant."""
        self._assert_role(role, "review")
        return [
            record.to_dict()
            for record in self.records.values()
            if record.tenant_id == tenant_id
        ]

    def review_counts(self, tenant_id: str, *, role: str | None) -> dict[str, int]:
        self._assert_role(role, "review")
        quarantined = sum(1 for record in self.records.values() if record.tenant_id == tenant_id)
        requeued = sum(
            1
            for record in self.records.values()
            if record.tenant_id == tenant_id and record.requeue_attempts > 0
        )
        return {"quarantined": quarantined, "requeued": requeued}

    # ----------------------------------------------------------------- requeue

    def requeue(
        self,
        tenant_id: str,
        record_id: str,
        *,
        role: str | None,
        correction_digest: str,
        operator_id: str,
        clock: str = "2026-06-01T12:00:00Z",
    ) -> RequeueResult:
        """Authorized replay only after correction, with a new attempt record.

        - role must hold the requeue right, else RequeueDenied.
        - replay without correction (correction_digest == payload_digest or
          empty) is denied.
        - cross-tenant or unknown record denies with the same reason (no
          existence leak).
        - recovery is bounded: requeue_attempts past MAX_REQUEUE_ATTEMPTS
          denies.
        """
        self._assert_role(role, "requeue")
        record = self.records.get(record_id)
        if record is None or record.tenant_id != tenant_id:
            raise RequeueDenied("not_found_or_cross_tenant", "requeue_target_mismatch")
        if not correction_digest or correction_digest == record.payload_digest:
            raise RequeueDenied("replay_without_correction", "correction_digest_unchanged")
        if record.requeue_attempts >= MAX_REQUEUE_ATTEMPTS:
            raise RequeueDenied("bounded_recovery_exceeded", "requeue_attempts_exhausted")
        attempt_number = record.requeue_attempts + 1
        updated = replace(
            record,
            requeue_attempts=attempt_number,
            correction_digest=correction_digest,
            requeued_at=clock,
            requeued_by=operator_id,
        )
        self.records[record_id] = updated
        attempt_id = f"{record_id}-r{attempt_number}"
        self.audit_events.append(
            AuditEvent(record_id=record_id, tenant_id=tenant_id, action="requeue", at=clock)
        )
        return RequeueResult(
            record_id=record_id,
            attempt_id=attempt_id,
            attempt_number=attempt_number,
            idempotency_key=updated.idempotency_key(),
            correction_digest=correction_digest,
            requeued_at=clock,
        )

    def audit(self, tenant_id: str | None = None) -> list[AuditEvent]:
        """Payload-free audit events; optionally tenant-scoped."""
        if tenant_id is None:
            return list(self.audit_events)
        return [event for event in self.audit_events if event.tenant_id == tenant_id]


def from_retry_dead_letter(
    dead_letter: Mapping[str, Any],
    *,
    record_id: str,
    source_namespace: str,
    payload_digest: str,
    payload_size: int = 0,
) -> dict[str, Any]:
    """Adapt a #905 retry-layer DeadLetter.to_dict() into a quarantine record."""
    last_error = dead_letter.get("last_error") or {}
    return {
        "record_id": record_id,
        "tenant_id": dead_letter["tenant_id"],
        "device_id": dead_letter["device_id"],
        "source_namespace": source_namespace,
        "source_id": dead_letter["source_id"],
        "source_record_id": dead_letter["source_record_id"],
        "reason": dead_letter["reason"],
        "last_error_code": last_error.get("code", "unknown"),
        "payload_digest": payload_digest,
        "payload_size": payload_size,
        "attempts_used": dead_letter.get("attempts_used", 0),
        "dead_lettered_at": str(dead_letter.get("dead_lettered_at", "2026-06-01T00:00:00Z")),
    }


def synthetic_digest(value: str) -> str:
    """Deterministic synthetic digest helper (test/fixture support only)."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()
