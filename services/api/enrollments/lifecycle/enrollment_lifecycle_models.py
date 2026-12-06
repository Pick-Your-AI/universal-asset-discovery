"""Enrollment lifecycle models (E13-07).

Stdlib only (Python 3.12+). An enrollment record stores only the digest of its
single-use token; the token value is never persisted, logged or re-served.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

ENROLLMENT_STATUSES = ("issued", "redeemed", "expired", "revoked")
COLLECTOR_TYPES = frozenset(
    {"osquery", "fleet", "boinc", "foldingathome", "apple_mdm", "android"}
)


@dataclass(frozen=True)
class EnrollmentRecord:
    """One server-side enrollment evidence row (token digest only)."""

    enrollment_id: str
    tenant_id: str
    device_id: str
    collector_type: str
    token_digest: str
    issued_by: str
    issued_at: str
    expires_at: str
    redeemed_at: str | None
    redeemed_device_id: str | None
    revoked_at: str | None
    revoke_reason: str | None
    version: int


@dataclass(frozen=True)
class EnrollmentAuditEvent:
    """Append-only audit record for one lifecycle transition."""

    event_id: str
    request_id: str
    tenant_id: str
    actor: str
    action: str
    enrollment_id: str
    from_status: str
    to_status: str
    at: str
    detail: str | None


@dataclass(frozen=True)
class EnrollmentResponse:
    """One API response: status, headers and a JSON document."""

    http_status: int
    headers: dict[str, str]
    document: dict[str, Any]
