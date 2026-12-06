"""Membership and audit models for the organization membership API (E13-05).

Stdlib only (Python 3.12+). A membership is a relationship between one member
and one tenant (optionally through an organization); it is not a unit record.
Role changes are recorded as immutable audit events.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

ROLES = ("owner", "admin", "member")
ROLE_RANK = {"owner": 3, "admin": 2, "member": 1}
MEMBERSHIP_STATUSES = ("active", "revoked", "expired")


@dataclass(frozen=True)
class MembershipRecord:
    """One member's relationship to one tenant."""

    tenant_id: str
    member_id: str
    organization_id: str | None
    role: str
    status: str
    display_name: str
    version: int
    effective_from: str
    effective_to: str | None
    updated_at: str


@dataclass(frozen=True)
class AuditEvent:
    """Append-only record of one role change."""

    event_id: str
    request_id: str
    tenant_id: str
    actor_member_id: str
    actor_role: str
    target_member_id: str
    before_role: str
    after_role: str
    reason: str
    occurred_at: str


@dataclass(frozen=True)
class MembershipResponse:
    """One API response: status, headers and a JSON document."""

    http_status: int
    headers: dict[str, str]
    document: dict[str, Any]
