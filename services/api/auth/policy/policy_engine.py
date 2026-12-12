"""Centralized deny-by-default authorization engine (E13-03).

The engine is the single decision point for endpoint and object
authorization. It consumes verified E13-02 principals, the E13-01 route
matrix, and three policy stores (objects, memberships, enrollments).
Nothing is allowed unless an explicit rule allows it, and every denial
renders as a non-leaking E13-01 problem document.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Mapping

if TYPE_CHECKING:  # pragma: no cover - annotation resolution only
    from services.api.auth.identity import ApiPrincipal

# NOTE: E13-01/E13-02 helpers are imported lazily inside the engine methods
# (see _identity_principals / _boundaries) so this package imports cleanly
# even when the repo root is not yet on sys.path: pytest imports the package
# chain before the test file runs its own sys.path setup.
from .policy_models import (
    ACTIONS,
    EnrollmentStore,
    MembershipStore,
    ObjectRecord,
    ObjectStore,
    PolicyDenied,
    PolicyRole,
    ensure_utc,
)


def _identity_principals():
    """Lazily import the E13-02 principal classes (import-friendly chain)."""
    from services.api.auth.identity import (  # noqa: PLC0415
        CollectorServicePrincipal,
        InteractiveUserPrincipal,
    )

    return CollectorServicePrincipal, InteractiveUserPrincipal


def _boundaries():
    """Lazily import the E13-01 route matrix helpers."""
    from services.api.architecture.contracts.boundaries import (  # noqa: PLC0415
        PrincipalKind,
        authorize,
    )

    return PrincipalKind, authorize


_ROLE_ACTIONS: dict[PolicyRole, frozenset[str]] = {
    PolicyRole.MEMBER: frozenset({"read", "write"}),
    PolicyRole.ADMIN: frozenset({"read", "write", "delete"}),
    PolicyRole.ENROLLED_COLLECTOR: frozenset({"read", "write"}),
}


class AuthorizationPolicyEngine:
    """Applies role, tenant, device, scope and freshness rules uniformly."""

    def __init__(
        self,
        *,
        object_store: ObjectStore,
        membership_store: MembershipStore,
        enrollment_store: EnrollmentStore,
        now: datetime | None = None,
    ) -> None:
        self.object_store = object_store
        self.membership_store = membership_store
        self.enrollment_store = enrollment_store
        self._now = ensure_utc(now or datetime.now(timezone.utc))

    # ------------------------------------------------------------ roles

    def derive_role(self, principal: "ApiPrincipal") -> PolicyRole:
        """Derive the role from the verified principal plus store state.

        Store state is authoritative: a demoted membership (role=member
        while the token still carries tenant:admin) derives MEMBER, and a
        revoked or expired membership/enrollment denies before any role is
        derived (stale membership fails closed).
        """
        CollectorServicePrincipal, _ = _identity_principals()

        if isinstance(principal, CollectorServicePrincipal):
            enrollment = self._enrollment_for(principal)
            if enrollment is None:
                raise PolicyDenied("UAD_AUTH_FORBIDDEN", "enrollment_not_found")
            if not enrollment.is_active_at(self._now):
                raise PolicyDenied("UAD_AUTH_FORBIDDEN", "enrollment_stale")
            if (
                enrollment.tenant_id != principal.tenant_id
                or enrollment.device_id != principal.device_id
            ):
                raise PolicyDenied("UAD_AUTH_FORBIDDEN", "enrollment_binding_mismatch")
            return PolicyRole.ENROLLED_COLLECTOR

        membership = self._membership_for(principal)
        if membership is None:
            raise PolicyDenied("UAD_AUTH_FORBIDDEN", "membership_not_found")
        if not membership.is_active_at(self._now):
            raise PolicyDenied("UAD_AUTH_FORBIDDEN", "stale_membership")
        if membership.tenant_id != principal.tenant_id:
            raise PolicyDenied("UAD_AUTH_FORBIDDEN", "membership_tenant_mismatch")
        if membership.role == "admin" and "tenant:admin" in principal.scopes:
            return PolicyRole.ADMIN
        return PolicyRole.MEMBER

    def _membership_for(self, principal: "ApiPrincipal"):
        try:
            return self.membership_store.lookup(  # type: ignore[attr-defined]
                principal.subject_id, tenant_id=principal.tenant_id
            )
        except Exception as exc:  # fail closed on any store failure
            raise PolicyDenied("UAD_DEPENDENCY_UNAVAILABLE", "membership_lookup_failed") from exc

    def _enrollment_for(self, principal: "ApiPrincipal"):
        try:
            return self.enrollment_store.lookup(principal.credential_id)  # type: ignore[attr-defined]
        except Exception as exc:  # fail closed on any store failure
            raise PolicyDenied("UAD_DEPENDENCY_UNAVAILABLE", "enrollment_lookup_failed") from exc

    # --------------------------------------------------------- endpoints

    def authorize_endpoint(
        self,
        *,
        principal: "ApiPrincipal",
        method: str,
        path: str,
        context_tenant_id: str | None = None,
        device_id: str | None = None,
        target_device_id: str | None = None,
    ) -> None:
        """Deny-by-default endpoint authorization.

        Freshness (membership/enrollment) is checked at decision time, then
        the E13-01 route matrix enforces kind, scope, tenant and device
        boundaries. Unknown routes deny (404), known-but-unlisted methods
        deny (403): only an explicit matrix entry allows.
        """
        self.derive_role(principal)  # freshness + role; raises PolicyDenied
        PrincipalKind, authorize = _boundaries()
        CollectorServicePrincipal, _ = _identity_principals()

        principal_kind = PrincipalKind(principal.principal_type.value)
        principal_device_id = (
            principal.device_id if isinstance(principal, CollectorServicePrincipal) else None
        )
        decision = authorize(
            principal_kind=principal_kind,
            scopes=principal.scopes,
            method=method,
            path=path,
            principal_tenant_id=principal.tenant_id,
            context_tenant_id=context_tenant_id,
            device_id=device_id if device_id is not None else principal_device_id,
            target_device_id=target_device_id,
        )
        if decision.allowed:
            return
        raise PolicyDenied(decision.code or "UAD_AUTH_FORBIDDEN", decision.reason)

    # ------------------------------------------------------------ objects

    def authorize_object(
        self,
        *,
        principal: "ApiPrincipal",
        object_id: str,
        action: str,
        request_hints: Mapping[str, Any] | None = None,
    ) -> ObjectRecord:
        """Tenant-scoped object authorization with zero existence leakage.

        Ownership is derived only from the verified principal and the
        object record; `request_hints` (e.g. a claimed tenant_id or owner)
        are untrusted and ignored. A missing object and a foreign-tenant
        object render the SAME 404 problem document, so callers cannot
        probe cross-tenant existence.
        """
        del request_hints  # untrusted hints never influence the decision
        role = self.derive_role(principal)

        try:
            record = self.object_store.fetch(object_id)
        except Exception as exc:  # fail closed on any store failure
            raise PolicyDenied("UAD_DEPENDENCY_UNAVAILABLE", "object_lookup_failed") from exc

        if record is None:
            raise PolicyDenied("UAD_RESOURCE_NOT_FOUND", "object_not_found")
        if record.tenant_id != principal.tenant_id:
            # Same envelope as a missing object: no cross-tenant existence leak.
            raise PolicyDenied("UAD_RESOURCE_NOT_FOUND", "cross_tenant_object")

        if action not in ACTIONS:
            raise PolicyDenied("UAD_AUTH_FORBIDDEN", "unknown_action")
        if action not in _ROLE_ACTIONS[role]:
            raise PolicyDenied("UAD_AUTH_FORBIDDEN", "role_action_not_allowed")

        if role == PolicyRole.ENROLLED_COLLECTOR:
            if record.device_id != getattr(principal, "device_id", None):
                raise PolicyDenied("UAD_AUTH_FORBIDDEN", "device_binding_mismatch")
        elif role == PolicyRole.MEMBER:
            if record.owner_subject_id != getattr(principal, "subject_id", None):
                raise PolicyDenied("UAD_AUTH_FORBIDDEN", "object_owner_mismatch")
        # ADMIN may read/write/delete any object inside its own tenant.
        return record
