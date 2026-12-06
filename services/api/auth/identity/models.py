"""Typed API principal models and bounded key-rollover records."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Union

from .errors import ERROR_CATALOG, build_error_envelope


class PrincipalType(str, Enum):
    """Distinguished API credential categories."""

    INTERACTIVE_USER = "interactive_user"
    COLLECTOR_SERVICE = "collector_service"


@dataclass(frozen=True)
class InteractiveUserPrincipal:
    """Authenticated human/UI session bound to an authorized tenant."""

    principal_id: str
    subject_id: str
    tenant_id: str
    session_id: str
    auth_method: str
    scopes: frozenset[str]
    issuer: str
    audience: str
    issued_at: datetime
    expires_at: datetime
    principal_type: PrincipalType = PrincipalType.INTERACTIVE_USER


@dataclass(frozen=True)
class CollectorServicePrincipal:
    """Revocable, device-scoped passive discovery collector credential."""

    principal_id: str
    collector_id: str
    device_id: str
    tenant_id: str
    credential_id: str
    collector_type: str
    scopes: frozenset[str]
    issuer: str
    audience: str
    issued_at: datetime
    expires_at: datetime
    principal_type: PrincipalType = PrincipalType.COLLECTOR_SERVICE


ApiPrincipal = Union[InteractiveUserPrincipal, CollectorServicePrincipal]


@dataclass(frozen=True)
class SigningKeyRecord:
    """Signing key supporting bounded key rollover windows."""

    kid: str
    secret: bytes
    not_before: datetime
    expires_at: datetime
    rollover_grace_seconds: int = 0

    def is_valid_at(self, now: datetime, max_rollover_grace_seconds: int) -> bool:
        """Return True iff key is active or within bounded rollover grace window."""
        if self.rollover_grace_seconds < 0:
            return False
        effective_grace = min(self.rollover_grace_seconds, max_rollover_grace_seconds)
        window_end = self.expires_at + timedelta(seconds=effective_grace)
        return self.not_before <= now <= window_end


@dataclass(frozen=True)
class IdentityRecord:
    """Stored revocation and binding record for sessions or collector credentials."""

    credential_id: str
    principal_type: PrincipalType
    tenant_id: str
    revoked: bool = False
    subject_id: str | None = None
    device_id: str | None = None


class IdentityResolutionError(Exception):
    """Non-leaking authentication or authorization denial with internal audit reason."""

    def __init__(self, error_code: str, audit_reason: str) -> None:
        spec = ERROR_CATALOG[error_code]
        super().__init__(spec.default_message)
        self.error_code = error_code
        self.http_status = spec.http_status
        self.safe_message = spec.default_message
        self.audit_reason = audit_reason

    def to_error_envelope(self, request_id: str) -> dict:
        """Produce an E13-01 error envelope without exposing internal audit_reason."""
        return build_error_envelope(
            request_id=request_id,
            code=self.error_code,
            message=self.safe_message,
            details={},
        )


def ensure_utc(dt: datetime) -> datetime:
    """Normalize datetime to timezone-aware UTC."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)
