"""Append-only, tamper-evident user_data audit logging (#525).

Standard library only (Python 3.12+). Audit records cover sensitive actions
(access, export, correction, deletion, association) with an immutable digest
chain: each event's digest binds its predecessor, so any later edit breaks
``verify()``. Records are append-only (no update/delete), tenant-scoped reads
are enforced, and secret/credential/raw-PII detail keys are redacted before
they are persisted or returned.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

CONTRACT_VERSION = "1.0.0"
GENESIS_DIGEST = "sha256:" + "0" * 64

VALID_ACTIONS = frozenset({"access", "export", "correction", "deletion", "association"})

#: Keys never persisted in event detail (secrets, credentials, raw PII).
FORBIDDEN_DETAIL_KEYS = frozenset(
    {"secret", "credential", "token", "password", "passwd", "api_key", "raw_value", "raw_payload", "serial_number"}
)
FORBIDDEN_DETAIL_SUBSTRINGS = ("secret", "credential", "token", "password", "passwd", "serial")


def _digest(payload: bytes) -> str:
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def redact_detail(detail: dict | None) -> dict:
    """Recursively redact secret/credential/raw-PII keys from event detail."""
    if not isinstance(detail, dict):
        return {}
    result: dict[str, Any] = {}
    for key, value in detail.items():
        lowered = str(key).lower()
        if key in FORBIDDEN_DETAIL_KEYS or any(tok in lowered for tok in FORBIDDEN_DETAIL_SUBSTRINGS):
            result[key] = {"redacted": True}
        elif isinstance(value, dict):
            result[key] = redact_detail(value)
        elif isinstance(value, list):
            result[key] = [
                redact_detail(item) if isinstance(item, dict) else item for item in value
            ]
        else:
            result[key] = value
    return result


@dataclass(frozen=True)
class AuditEvent:
    """One immutable, digest-chained audit record."""

    event_id: str
    tenant_id: str
    actor: str
    action: str
    reason: str
    target_reference: str
    event_time: str
    correlation_id: str
    prev_digest: str
    digest: str
    detail: dict[str, Any]


class AuditLog:
    """Append-only audit log with a tamper-evident digest chain."""

    def __init__(self) -> None:
        self._events: list[AuditEvent] = []
        self._last_digest = GENESIS_DIGEST
        self._counter = 0

    def append(
        self,
        *,
        tenant_id: str,
        actor: str,
        action: str,
        reason: str,
        target_reference: str,
        event_time: str,
        correlation_id: str,
        detail: dict | None = None,
    ) -> AuditEvent:
        if action not in VALID_ACTIONS:
            raise ValueError(f"unknown action {action!r}")
        self._counter += 1
        event_id = f"audit-{self._counter}"
        sanitized = redact_detail(detail)

        body = {
            "event_id": event_id,
            "tenant_id": tenant_id,
            "actor": actor,
            "action": action,
            "reason": reason,
            "target_reference": target_reference,
            "event_time": event_time,
            "correlation_id": correlation_id,
            "prev_digest": self._last_digest,
            "detail": sanitized,
        }
        digest = _digest(_canonical(body))
        event = AuditEvent(
            event_id=event_id,
            tenant_id=tenant_id,
            actor=actor,
            action=action,
            reason=reason,
            target_reference=target_reference,
            event_time=event_time,
            correlation_id=correlation_id,
            prev_digest=self._last_digest,
            digest=digest,
            detail=sanitized,
        )
        self._events.append(event)
        self._last_digest = digest
        return event

    def verify(self) -> bool:
        """Recompute the digest chain; any tampering returns False."""
        expected = GENESIS_DIGEST
        for event in self._events:
            body = {
                "event_id": event.event_id,
                "tenant_id": event.tenant_id,
                "actor": event.actor,
                "action": event.action,
                "reason": event.reason,
                "target_reference": event.target_reference,
                "event_time": event.event_time,
                "correlation_id": event.correlation_id,
                "prev_digest": event.prev_digest,
                "detail": event.detail,
            }
            if event.prev_digest != expected or event.digest != _digest(_canonical(body)):
                return False
            expected = event.digest
        return True

    def query(self, tenant_id: str, *, action: str | None = None, correlation_id: str | None = None) -> tuple[AuditEvent, ...]:
        """Tenant-scoped read; cross-tenant records are indistinguishable from missing."""
        return tuple(
            event
            for event in self._events
            if event.tenant_id == tenant_id
            and (action is None or event.action == action)
            and (correlation_id is None or event.correlation_id == correlation_id)
        )

    def events(self) -> tuple[AuditEvent, ...]:
        return tuple(self._events)
