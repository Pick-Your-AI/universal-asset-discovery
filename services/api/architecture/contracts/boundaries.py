"""Plane classification and strict read/write authorization boundaries.

Two planes are independently authorized:

- **private user/device plane** (``user_data``):
  ``/api/v1/tenants/{tenant_id}/{devices,observations,installations,consents,exports,deletions}``
  requires tenant context in the path and in the request context;
- **shared catalog plane** (``hardware_catalog``, ``software_catalog``):
  ``/api/v1/{hardware,software}/catalog`` is tenant-agnostic and must never
  receive tenant context.

Methods are allowlisted per route. Interactive user principals and collector
service principals are separated: collectors cannot reach consent, export or
deletion routes, and interactive users cannot post collector observations.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum

from .api_errors import ContractValidationError
from .request_context import Plane

READ_METHODS = frozenset({"GET"})
WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
ALL_METHODS = READ_METHODS | WRITE_METHODS

TENANT_PREFIX = "/api/v1/tenants/{tenant_id}"


class PrincipalKind(str, Enum):
    """API credential categories; values match E13-02 principal_type."""

    INTERACTIVE_USER = "interactive_user"
    COLLECTOR_SERVICE = "collector_service"


_INTERACTIVE = frozenset({PrincipalKind.INTERACTIVE_USER})
_COLLECTOR = frozenset({PrincipalKind.COLLECTOR_SERVICE})
_BOTH = frozenset({PrincipalKind.INTERACTIVE_USER, PrincipalKind.COLLECTOR_SERVICE})


@dataclass(frozen=True)
class RouteAccess:
    """Authorization requirements for one method on one route."""

    scope: str
    principals: frozenset[PrincipalKind]
    action: str
    device_bound: bool = False


@dataclass(frozen=True)
class RouteRule:
    """A versioned route template with its plane and method matrix."""

    template: str
    plane: Plane
    methods: Mapping[str, RouteAccess]


ROUTE_RULES: tuple[RouteRule, ...] = (
    RouteRule(
        template=f"{TENANT_PREFIX}/devices",
        plane=Plane.PRIVATE_USER_DEVICE,
        methods={
            "GET": RouteAccess("tenant:read", _BOTH, "read"),
            "POST": RouteAccess("tenant:write", _INTERACTIVE, "write"),
        },
    ),
    RouteRule(
        template=f"{TENANT_PREFIX}/observations",
        plane=Plane.PRIVATE_USER_DEVICE,
        methods={
            "GET": RouteAccess("tenant:read", _INTERACTIVE, "read"),
            "POST": RouteAccess("ingest:write", _COLLECTOR, "write", device_bound=True),
        },
    ),
    RouteRule(
        template=f"{TENANT_PREFIX}/installations",
        plane=Plane.PRIVATE_USER_DEVICE,
        methods={
            "GET": RouteAccess("tenant:read", _INTERACTIVE, "read"),
            "POST": RouteAccess("ingest:write", _COLLECTOR, "write", device_bound=True),
        },
    ),
    RouteRule(
        template=f"{TENANT_PREFIX}/consents",
        plane=Plane.PRIVATE_USER_DEVICE,
        methods={
            "GET": RouteAccess("consent:read", _INTERACTIVE, "read"),
            "POST": RouteAccess("consent:write", _INTERACTIVE, "write"),
        },
    ),
    RouteRule(
        template=f"{TENANT_PREFIX}/exports",
        plane=Plane.PRIVATE_USER_DEVICE,
        methods={
            "GET": RouteAccess("privacy:export", _INTERACTIVE, "read"),
            "POST": RouteAccess("privacy:export", _INTERACTIVE, "write"),
        },
    ),
    RouteRule(
        template=f"{TENANT_PREFIX}/deletions",
        plane=Plane.PRIVATE_USER_DEVICE,
        methods={
            "GET": RouteAccess("privacy:export", _INTERACTIVE, "read"),
            "POST": RouteAccess("privacy:delete", _INTERACTIVE, "write"),
        },
    ),
    RouteRule(
        template="/api/v1/hardware/catalog",
        plane=Plane.SHARED_CATALOG,
        methods={"GET": RouteAccess("catalog:read", _BOTH, "read")},
    ),
    RouteRule(
        template="/api/v1/software/catalog",
        plane=Plane.SHARED_CATALOG,
        methods={"GET": RouteAccess("catalog:read", _BOTH, "read")},
    ),
)


@dataclass(frozen=True)
class RouteMatch:
    """The matched rule, its method access (None if the method is not allowed) and params."""

    rule: RouteRule
    access: RouteAccess | None
    params: Mapping[str, str]


@dataclass(frozen=True)
class AccessDecision:
    """Allow/deny outcome with a canonical error code for every denial."""

    allowed: bool
    code: str | None
    reason: str


def _normalize_path(path: str) -> str:
    if not isinstance(path, str) or not path.startswith("/"):
        raise ContractValidationError(
            "UAD_REQ_INVALID_FORMAT", "path must be an absolute path."
        )
    if "://" in path or "#" in path or any(char.isspace() for char in path):
        raise ContractValidationError("UAD_REQ_INVALID_FORMAT", "path is malformed.")
    path = path.split("?", 1)[0]
    if any(segment in {".", ".."} for segment in path.split("/")):
        raise ContractValidationError(
            "UAD_REQ_INVALID_FORMAT", "path traversal is not allowed."
        )
    return path.rstrip("/") or "/"


def _match_template(template: str, path: str) -> dict[str, str] | None:
    template_parts = template.strip("/").split("/")
    path_parts = path.strip("/").split("/")
    if len(template_parts) != len(path_parts):
        return None
    params: dict[str, str] = {}
    for expected, actual in zip(template_parts, path_parts):
        if expected.startswith("{") and expected.endswith("}"):
            if not actual:
                return None
            params[expected[1:-1]] = actual
        elif expected != actual:
            return None
    return params


def match_route(method: str, path: str) -> RouteMatch | None:
    """Match a method and path against the versioned route table."""
    if not isinstance(method, str) or method.upper() not in ALL_METHODS:
        raise ContractValidationError(
            "UAD_REQ_INVALID_FORMAT", "method is not supported."
        )
    normalized = _normalize_path(path)
    for rule in ROUTE_RULES:
        params = _match_template(rule.template, normalized)
        if params is not None:
            return RouteMatch(
                rule=rule, access=rule.methods.get(method.upper()), params=params
            )
    return None


def plane_for(path: str) -> Plane | None:
    """Classify a path onto a plane regardless of method."""
    normalized = _normalize_path(path)
    for rule in ROUTE_RULES:
        if _match_template(rule.template, normalized) is not None:
            return rule.plane
    return None


def authorize(
    *,
    principal_kind: PrincipalKind,
    scopes: frozenset[str] | set[str],
    method: str,
    path: str,
    principal_tenant_id: str | None,
    context_tenant_id: str | None,
    device_id: str | None = None,
    target_device_id: str | None = None,
) -> AccessDecision:
    """Apply the plane, principal, scope, tenant and device boundaries."""
    if not isinstance(principal_kind, PrincipalKind):
        raise ContractValidationError(
            "UAD_REQ_INVALID_FORMAT", "principal_kind is invalid."
        )
    if not isinstance(scopes, (set, frozenset)) or not all(
        isinstance(scope, str) for scope in scopes
    ):
        raise ContractValidationError(
            "UAD_REQ_INVALID_FORMAT", "scopes must be a set of strings."
        )
    try:
        match = match_route(method, path)
    except ContractValidationError as exc:
        return AccessDecision(False, exc.code, "invalid_path")
    if match is None:
        return AccessDecision(False, "UAD_RESOURCE_NOT_FOUND", "unknown_route")
    if match.access is None:
        return AccessDecision(False, "UAD_AUTH_FORBIDDEN", "method_not_allowed")
    access = match.access
    if principal_kind not in access.principals:
        return AccessDecision(False, "UAD_AUTH_FORBIDDEN", "principal_type_not_allowed")
    if access.scope not in scopes:
        return AccessDecision(False, "UAD_AUTH_FORBIDDEN", "missing_required_scope")

    if match.rule.plane is Plane.PRIVATE_USER_DEVICE:
        tenant_id = match.params["tenant_id"]
        if context_tenant_id != tenant_id or principal_tenant_id != tenant_id:
            return AccessDecision(False, "UAD_AUTH_TENANT_MISMATCH", "tenant_mismatch")
    elif context_tenant_id is not None:
        return AccessDecision(
            False, "UAD_AUTH_TENANT_MISMATCH", "tenant_context_on_shared_plane"
        )

    if access.device_bound and (not device_id or device_id != target_device_id):
        return AccessDecision(False, "UAD_AUTH_FORBIDDEN", "device_id_mismatch")
    return AccessDecision(True, None, "authorized")


def render_route_table() -> str:
    """Render the versioned route/authorization matrix as Markdown."""
    lines = [
        "| route | plane | method | action | principal types | scope | device bound |",
        "|---|---|---|---|---|---|---|",
    ]
    for rule in ROUTE_RULES:
        for method, access in rule.methods.items():
            principals = ", ".join(sorted(kind.value for kind in access.principals))
            lines.append(
                f"| `{rule.template}` | {rule.plane.value} | {method} | {access.action} | "
                f"{principals} | `{access.scope}` | {str(access.device_bound).lower()} |"
            )
    return "\n".join(lines)
