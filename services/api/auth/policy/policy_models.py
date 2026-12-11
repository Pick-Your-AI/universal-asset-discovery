"""Typed policy models for centralized deny-by-default authorization (E13-03).

Unique module names: this package deliberately does not reuse the module
names of the E13-02 identity package (models/resolver/errors) or the E13-01
contracts package (api_errors/boundaries). It consumes both of them and adds
the centralized policy layer on top.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Protocol

# NOTE: E13-01 contract helpers are imported lazily inside PolicyDenied so
# this package imports cleanly even when the repo root is not yet on
# sys.path (pytest imports the package chain before the test file runs its
# own sys.path setup).
OBJECT_TYPES = frozenset({"device", "observation", "installation", "consent"})
ACTIONS = frozenset({"read", "write", "delete"})


class PolicyRole(str, Enum):
    """Roles derived from a verified principal plus authoritative store state."""

    MEMBER = "member"
    ADMIN = "admin"
    ENROLLED_COLLECTOR = "enrolled_collector"


@dataclass(frozen=True)
class ObjectRecord:
    """A user_data-plane object owned by exactly one tenant."""

    object_id: str
    object_type: str
    tenant_id: str
    owner_subject_id: str | None = None
    device_id: str | None = None


@dataclass(frozen=True)
class MembershipRecord:
    """Interactive user membership: the authoritative role source.

    The membership record wins over token scopes. A revoked or expired
    record denies every action even when the session token is still valid
    (stale membership fails closed).
    """

    subject_id: str
    tenant_id: str
    role: str  # "member" | "admin"
    revoked: bool = False
    expires_at: datetime | None = None
    effective_from: datetime | None = None

    def is_active_at(self, now: datetime) -> bool:
        if self.revoked:
            return False
        if self.effective_from is not None and now < self.effective_from:
            return False
        if self.expires_at is not None and now >= self.expires_at:
            return False
        return True


@dataclass(frozen=True)
class EnrollmentRecord:
    """Collector enrollment binding a credential to (tenant_id, device_id).

    Only an active, matching enrollment makes a collector an enrolled
    collector; revoked/expired enrollments deny even with a valid token.
    """

    credential_id: str
    collector_id: str
    tenant_id: str
    device_id: str
    enrolled: bool = True
    expires_at: datetime | None = None

    def is_active_at(self, now: datetime) -> bool:
        if not self.enrolled:
            return False
        if self.expires_at is not None and now >= self.expires_at:
            return False
        return True


class ObjectStore(Protocol):
    """Object lookup; backend failures raise instead of returning None."""

    def fetch(self, object_id: str) -> ObjectRecord | None: ...


class MembershipStore(Protocol):
    """Membership lookup; backend failures raise instead of returning None.

    ``tenant_id`` is the principal's tenant; a store that keeps memberships
    in several tenants returns the one for that tenant.
    """

    def lookup(self, subject_id: str, *, tenant_id: str | None = None) -> MembershipRecord | None: ...


class EnrollmentStore(Protocol):
    """Enrollment lookup; backend failures raise instead of returning None."""

    def lookup(self, credential_id: str) -> EnrollmentRecord | None: ...


class PolicyStoreError(RuntimeError):
    """Raised when a policy backing store fails; callers fail closed."""


class StubObjectStore:
    """Deterministic offline object store for contract testing."""

    def __init__(self, objects: dict[str, ObjectRecord] | None = None, *, fail: bool = False) -> None:
        self._objects = dict(objects or {})
        self.fail = fail

    def register(self, record: ObjectRecord) -> None:
        self._objects[record.object_id] = record

    def fetch(self, object_id: str) -> ObjectRecord | None:
        if self.fail:
            raise PolicyStoreError("Simulated object store failure")
        return self._objects.get(object_id)


class StubMembershipStore:
    """Deterministic offline membership store for contract testing."""

    def __init__(self, records: dict[str, MembershipRecord] | None = None, *, fail: bool = False) -> None:
        self._records = dict(records or {})
        self.fail = fail

    def register(self, record: MembershipRecord) -> None:
        self._records[record.subject_id] = record

    def lookup(self, subject_id: str, *, tenant_id: str | None = None) -> MembershipRecord | None:
        if self.fail:
            raise PolicyStoreError("Simulated membership store failure")
        return self._records.get(subject_id)


class StubEnrollmentStore:
    """Deterministic offline enrollment store for contract testing."""

    def __init__(self, records: dict[str, EnrollmentRecord] | None = None, *, fail: bool = False) -> None:
        self._records = dict(records or {})
        self.fail = fail

    def register(self, record: EnrollmentRecord) -> None:
        self._records[record.credential_id] = record

    def lookup(self, credential_id: str) -> EnrollmentRecord | None:
        if self.fail:
            raise PolicyStoreError("Simulated enrollment store failure")
        return self._records.get(credential_id)


class PolicyDenied(Exception):
    """Non-leaking authorization denial with an internal audit reason.

    The audit reason never leaves the process: `to_problem` renders the
    canonical E13-01 problem document with empty details.
    """

    def __init__(self, code: str, audit_reason: str) -> None:
        from services.api.architecture.contracts.api_errors import ERROR_CATALOG

        spec = ERROR_CATALOG[code]
        super().__init__(spec.default_message)
        self.code = code
        self.http_status = spec.http_status
        self.audit_reason = audit_reason

    def to_problem(self, request_id: str) -> dict[str, Any]:
        from services.api.architecture.contracts.api_errors import build_problem_document

        return build_problem_document(request_id=request_id, code=self.code)


def ensure_utc(dt: datetime) -> datetime:
    """Normalize datetime to timezone-aware UTC."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)
