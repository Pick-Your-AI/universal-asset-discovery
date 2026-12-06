"""Tenant-aware dashboard shell state: boundaries, tenant switches and cache isolation.

Stdlib only (Python 3.12+). The shell binds one active tenant to the
authenticated session, keeps private cache buckets strictly single-tenant and
purges them on a tenant switch, while the tenant-agnostic shared catalog cache
survives. Every boundary exposes a fail-closed status, a safe message from the
canonical error catalog, a live-region announcement and a focus target.

No tenant, device or unit identifier is accepted into URL state, and no private
value can enter the shared catalog cache.
"""

from __future__ import annotations

from dataclasses import dataclass

from services.api.architecture.contracts import (
    ContractValidationError,
    ERROR_CATALOG,
    Plane,
    validate_tenant_id,
)

import dashboard_a11y as a11y
from dashboard_routes import (
    QueryState,
    RouteSpec,
    authorize_route,
    match_route,
    parse_query_state,
    route_tenant_context,
)
from dashboard_security import ShellSecurityError, assert_no_private_keys

SLOW_THRESHOLD_MS = 1500

STATUS_LOADING = "loading"
STATUS_SLOW = "slow"
STATUS_READY = "ready"
STATUS_EMPTY = "empty"
STATUS_DENIED = "denied"
STATUS_ERROR = "error"
STATUSES = frozenset(
    {
        STATUS_LOADING,
        STATUS_SLOW,
        STATUS_READY,
        STATUS_EMPTY,
        STATUS_DENIED,
        STATUS_ERROR,
    }
)
DENIED_HTTP_STATUSES = frozenset({401, 402, 403})

DEFAULT_STATUS_CODE = {
    400: "UAD_REQ_INVALID_FORMAT",
    401: "UAD_AUTH_UNAUTHENTICATED",
    403: "UAD_AUTH_FORBIDDEN",
    404: "UAD_RESOURCE_NOT_FOUND",
    429: "UAD_RATE_LIMITED",
    500: "UAD_INTERNAL",
    503: "UAD_DEPENDENCY_UNAVAILABLE",
}
STATUS_FALLBACK_MESSAGE = {
    402: "This feature is not available for this edition.",
    422: "The request could not be processed.",
}
GENERIC_MESSAGE = "The request could not be completed."


@dataclass(frozen=True)
class ShellError:
    """A safe, catalog-backed error shown by the shell."""

    code: str | None
    http_status: int | None
    message: str
    retryable: bool


@dataclass(frozen=True)
class BoundaryState:
    """The observable error/loading boundary of the shell."""

    status: str
    error: ShellError | None
    announcement: dict[str, str]
    aria_busy: bool
    focus: str


def error_for(http_status: int | None, code: str | None) -> ShellError:
    """Resolve a canonical safe error, rejecting ambiguous code/status pairs."""
    if code is not None:
        spec = ERROR_CATALOG.get(code)
        if spec is None:
            raise ShellSecurityError("unknown_error_code", f"{code!r} is not canonical")
        if http_status is not None and spec.http_status != http_status:
            raise ShellSecurityError(
                "ambiguous_error_mapping",
                f"{code} requires {spec.http_status}, got {http_status}",
            )
        return ShellError(code, spec.http_status, spec.default_message, spec.retryable)
    default = DEFAULT_STATUS_CODE.get(http_status)
    if default is not None:
        spec = ERROR_CATALOG[default]
        return ShellError(
            default, spec.http_status, spec.default_message, spec.retryable
        )
    message = STATUS_FALLBACK_MESSAGE.get(http_status, GENERIC_MESSAGE)
    return ShellError(None, http_status, message, False)


def _tenant(value: str | None) -> str:
    try:
        return validate_tenant_id(value)
    except ContractValidationError as exc:
        raise ShellSecurityError("tenant_context_invalid", exc.message) from exc


class ShellSession:
    """One authenticated dashboard session bound to exactly one active tenant."""

    def __init__(
        self,
        *,
        tenant_id: str,
        authorized_tenants: frozenset[str] | set[str],
        scopes: frozenset[str] | set[str],
    ) -> None:
        self.tenant_id = _tenant(tenant_id)
        self.authorized_tenants = frozenset(authorized_tenants)
        if self.tenant_id not in self.authorized_tenants:
            raise ShellSecurityError(
                "tenant_not_authorized", "the active tenant is not authorized"
            )
        self.scopes = frozenset(scopes)
        self.route: RouteSpec | None = None
        self.query_state = QueryState()
        self.status = STATUS_READY
        self.error: ShellError | None = None
        self.view_items: tuple = ()
        self.elapsed_ms = 0
        self.aria_busy = False
        self._started_ms = 0
        self._private_cache: dict[str, dict[str, object]] = {}
        self._shared_cache: dict[str, object] = {}

    def boundary(self) -> BoundaryState:
        announcement = a11y.announce(
            self.status, self.error.code if self.error else None
        )
        return BoundaryState(
            status=self.status,
            error=self.error,
            announcement=announcement,
            aria_busy=self.aria_busy,
            focus=announcement["focus"],
        )

    def _settle(self, status: str, error: ShellError | None = None) -> BoundaryState:
        if status not in STATUSES:
            raise ValueError(f"unknown shell status {status!r}")
        self.status = status
        self.error = error
        self.aria_busy = status in {STATUS_LOADING, STATUS_SLOW}
        return self.boundary()

    def navigate(self, path: str, *, query: str = "", now_ms: int = 0) -> BoundaryState:
        """Match, authorize and start loading a route under the active tenant."""
        match = match_route(path)
        if match is None:
            self.route = None
            return self._settle("error", error_for(404, None))
        route = match.route
        route_tenant_context(
            route, None if route.plane is Plane.SHARED_CATALOG else self.tenant_id
        )
        self.route = route
        self.query_state = parse_query_state(query)
        self.view_items = ()
        decision = authorize_route(route, self.scopes)
        if not decision.allowed:
            return self._settle("denied", error_for(403, decision.code))
        self.elapsed_ms = 0
        self._started_ms = now_ms
        return self._settle(STATUS_LOADING)

    def tick(self, now_ms: int) -> BoundaryState:
        """Advance the loading boundary to slow after the threshold."""
        if self.status == STATUS_LOADING:
            self.elapsed_ms = max(0, now_ms - self._started_ms)
            if self.elapsed_ms >= SLOW_THRESHOLD_MS:
                return self._settle(STATUS_SLOW)
        return self.boundary()

    def settle(
        self, *, items: tuple = (), http_status: int = 200, code: str | None = None
    ) -> BoundaryState:
        """Complete the current navigation with a result or a fail-closed error."""
        if http_status == 200:
            self.view_items = tuple(items)
            return self._settle(STATUS_READY if self.view_items else STATUS_EMPTY)
        error = error_for(http_status, code)
        status = "denied" if http_status in DENIED_HTTP_STATUSES else "error"
        return self._settle(status, error)

    def swap_tenant(self, new_tenant_id: str, *, now_ms: int = 0) -> BoundaryState:
        """Switch tenants, purging every private bucket and the active view."""
        new_tenant = _tenant(new_tenant_id)
        self._private_cache.clear()
        self.tenant_id = new_tenant
        self.query_state = self.query_state.with_changes(cursor=None)
        if new_tenant not in self.authorized_tenants:
            self.view_items = ()
            return self._settle("denied", error_for(403, "UAD_AUTH_FORBIDDEN"))
        if self.route is None:
            return self._settle(STATUS_READY)
        if self.route.plane is Plane.SHARED_CATALOG:
            return self._settle(STATUS_READY if self.view_items else STATUS_EMPTY)
        self.view_items = ()
        self.elapsed_ms = 0
        self._started_ms = now_ms
        return self._settle(STATUS_LOADING)

    def cache_put(self, *, tenant_id: str, key: str, value: object) -> None:
        """Store private data only in the active tenant's bucket."""
        if tenant_id != self.tenant_id:
            raise ShellSecurityError(
                "cross_tenant_cache_write",
                "private cache writes must target the active tenant",
            )
        assert_no_private_keys(value, f"private cache[{tenant_id}][{key}]")
        self._private_cache.setdefault(tenant_id, {})[key] = value

    def cache_get(self, *, tenant_id: str, key: str) -> object | None:
        """Read private data only from the active tenant's bucket."""
        if tenant_id != self.tenant_id:
            raise ShellSecurityError(
                "cross_tenant_cache_read",
                "private cache reads must target the active tenant",
            )
        return self._private_cache.get(tenant_id, {}).get(key)

    def cache_put_shared(self, *, key: str, value: object) -> None:
        """Store tenant-agnostic catalog data in the shared bucket."""
        assert_no_private_keys(value, f"shared cache[{key}]")
        self._shared_cache[key] = value

    def cache_get_shared(self, key: str) -> object | None:
        return self._shared_cache.get(key)

    @property
    def private_cache_tenants(self) -> tuple[str, ...]:
        return tuple(sorted(self._private_cache))

    @property
    def shared_cache_keys(self) -> tuple[str, ...]:
        return tuple(sorted(self._shared_cache))


def render_boundary_table() -> str:
    """Render the HTTP-to-boundary mapping as Markdown."""
    lines = [
        "| HTTP | canonical code | shell status | retryable |",
        "|---|---|---|---|",
    ]
    for status in sorted(set(DEFAULT_STATUS_CODE) | set(STATUS_FALLBACK_MESSAGE)):
        error = error_for(status, None)
        shell_status = "denied" if status in DENIED_HTTP_STATUSES else "error"
        lines.append(
            f"| {status} | {error.code or 'none'} | {shell_status} | {str(error.retryable).lower()} |"
        )
    return "\n".join(lines)
