"""Folding@home explicit workload opt-in contract (#428).

Models the explicit, separately authenticated/consented opt-in boundary
required before any compute/fold participation. Workload consent defaults OFF,
is distinct from ordinary passive-discovery consent, and can be requested,
owner-confirmed, revoked, or expired. Revocation stops compute authorization
while preserving the full consent audit trail. This phase performs no
control-plane call — it only produces the policy decision for handoff.
Standard library only (Python 3.12+).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

CONTRACT_VERSION = (1, 0, 0)
CONTRACT_VERSION_STR = "1.0.0"


class ConsentState(str, Enum):
    OFF = "off"  # default: no opt-in, compute denied
    PENDING = "pending"  # requested, awaiting owner confirmation
    ACTIVE = "active"  # owner-confirmed, compute authorized
    REVOKED = "revoked"  # withdrawn
    EXPIRED = "expired"  # stale (past expiry)


class WorkloadPolicy(str, Enum):
    ALLOW_COMPUTE = "ALLOW_COMPUTE"
    DENY_COMPUTE = "DENY_COMPUTE"


class ConsentError(Exception):
    """Raised on an invalid consent transition."""


@dataclass(frozen=True)
class ConsentEvent:
    """One immutable entry in the consent audit trail."""

    workload_id: str
    owner: str
    state: ConsentState
    reason: str = ""
    granted_at: str | None = None
    expires_at: str | None = None


@dataclass
class WorkloadConsent:
    """Consent event lifecycle for a single workload. Defaults OFF."""

    events: list[ConsentEvent] = field(default_factory=list)
    control_plane_calls: int = 0  # never incremented in this phase

    def _latest(self, workload_id: str) -> ConsentEvent | None:
        for event in reversed(self.events):
            if event.workload_id == workload_id:
                return event
        return None

    def state_of(self, workload_id: str) -> ConsentState:
        event = self._latest(workload_id)
        return event.state if event is not None else ConsentState.OFF

    def request(self, workload_id: str, owner: str, *, expires_at: str | None = None) -> ConsentEvent:
        """Record a visible opt-in request. Compute remains denied until confirmed."""
        event = ConsentEvent(
            workload_id=workload_id,
            owner=owner,
            state=ConsentState.PENDING,
            reason="requested",
            expires_at=expires_at,
        )
        self.events.append(event)
        return event

    def confirm(self, workload_id: str, owner: str, *, granted_at: str | None = None) -> ConsentEvent:
        """Owner confirmation activates the opt-in. Requires a pending request by the same owner."""
        pending = self._latest(workload_id)
        if pending is None or pending.state is not ConsentState.PENDING:
            raise ConsentError("cannot confirm without a pending request")
        if pending.owner != owner:
            raise ConsentError("owner confirmation mismatch")
        event = ConsentEvent(
            workload_id=workload_id,
            owner=owner,
            state=ConsentState.ACTIVE,
            reason="owner-confirmed",
            granted_at=granted_at,
            expires_at=pending.expires_at,
        )
        self.events.append(event)
        return event

    def revoke(self, workload_id: str, *, reason: str = "withdrawn") -> ConsentEvent:
        """Revoke consent; compute authorization stops, the audit trail is preserved."""
        latest = self._latest(workload_id)
        event = ConsentEvent(
            workload_id=workload_id,
            owner=latest.owner if latest is not None else "",
            state=ConsentState.REVOKED,
            reason=reason,
        )
        self.events.append(event)
        return event

    def mark_expired(self, workload_id: str) -> ConsentEvent:
        """Mark a stale consent as expired."""
        latest = self._latest(workload_id)
        event = ConsentEvent(
            workload_id=workload_id,
            owner=latest.owner if latest is not None else "",
            state=ConsentState.EXPIRED,
            reason="stale/expired",
        )
        self.events.append(event)
        return event

    def compute_authorized(self, workload_id: str) -> bool:
        """Compute is authorized only when the latest consent state is ACTIVE."""
        return self.state_of(workload_id) is ConsentState.ACTIVE

    def policy(self, workload_id: str) -> WorkloadPolicy:
        """Produce the policy decision for control-plane handoff."""
        return (
            WorkloadPolicy.ALLOW_COMPUTE
            if self.compute_authorized(workload_id)
            else WorkloadPolicy.DENY_COMPUTE
        )

    def audit_trail(self) -> tuple[ConsentEvent, ...]:
        """Return the full consent event history (never truncated by revocation)."""
        return tuple(self.events)
