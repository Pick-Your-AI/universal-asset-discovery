"""Trusted tenant scope primitives (E13-20 isolation contract).

A TenantScope carries the tenant boundary proven by the E13-02 identity
resolution and E13-03 policy layers. It can ONLY be created from a
verified API principal; client-supplied tenant values are never a source
of scope - they are only ever compared against a bound scope and rejected
on mismatch. Missing scope fails closed everywhere.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any

TENANT_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

SCOPE_SOURCE = "verified_principal"

#: Canonical E13-01 error codes mapped by isolation failure class.
ERROR_CODE_MAP = {
    "tenant_scope_missing": "UAD_INTERNAL",
    "invalid_tenant_scope": "UAD_INTERNAL",
    "tenant_override_rejected": "UAD_AUTH_TENANT_MISMATCH",
    "pooled_context_leak": "UAD_INTERNAL",
    "export_bound_exceeded": "UAD_REQ_INVALID_FORMAT",
}


class ScopeError(Exception):
    """Non-leaking tenant isolation denial with an internal audit reason."""

    def __init__(self, reason: str, audit_reason: str) -> None:
        self.reason = reason
        self.code = ERROR_CODE_MAP[reason]
        self.audit_reason = audit_reason
        super().__init__(reason)

    def to_problem(self, request_id: str) -> dict[str, Any]:
        from services.api.architecture.contracts.api_errors import (  # noqa: PLC0415
            build_problem_document,
        )

        return build_problem_document(request_id=request_id, code=self.code)


@dataclass(frozen=True)
class TenantScope:
    """Immutable, provenance-checked tenant boundary from a verified principal."""

    tenant_id: str
    source: str = SCOPE_SOURCE

    @classmethod
    def from_principal(cls, principal: Any) -> "TenantScope":
        """The ONLY trusted factory: the tenant comes from the verified
        principal, never from request headers, paths, or query parameters."""
        tenant_id = getattr(principal, "tenant_id", None)
        if not isinstance(tenant_id, str) or not TENANT_UUID_RE.fullmatch(tenant_id):
            raise ScopeError("invalid_tenant_scope", "principal_tenant_missing_or_malformed")
        return cls(tenant_id=tenant_id, source=SCOPE_SOURCE)


def assert_client_tenant_matches(scope: TenantScope, client_value: Any) -> None:
    """Reject any client-supplied tenant value that disagrees with the scope.

    A client value equal to the scope is tolerated but never trusted: the
    enforced tenant always comes from `scope` itself.
    """
    if client_value is None:
        return
    if not isinstance(client_value, str) or not TENANT_UUID_RE.fullmatch(client_value):
        raise ScopeError("tenant_override_rejected", "client_tenant_malformed")
    if client_value != scope.tenant_id:
        raise ScopeError("tenant_override_rejected", "client_tenant_mismatch")
