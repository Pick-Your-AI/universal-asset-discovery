"""Tenant-aware dashboard routes and URL-safe query state.

Stdlib only (Python 3.12+). Private inventory routes are authorized under the
active tenant bound to the authenticated shell session; tenant and device
identifiers never appear in the URL. Shared catalog routes are tenant-agnostic
and reject tenant context.

Query state is a non-private projection: sort/filter/text/page-size only. The
tenant-bound pagination cursor stays in shell memory and is reset whenever a
filter changes.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
import re
from urllib.parse import parse_qsl, quote, urlencode

from services.api.architecture.contracts import (
    ContractValidationError,
    Plane,
    validate_tenant_id,
)

from dashboard_security import ShellSecurityError, private_value_kind

MAX_QUERY_VALUE_LENGTH = 200
ALLOWED_QUERY_KEYS = frozenset({"sort", "order", "filter", "q", "page_size"})
URL_OMITTED_FIELDS = frozenset({"cursor"})
SORT_KEYS = frozenset(
    {"name", "vendor", "model", "platform", "os_version", "last_seen"}
)
FILTER_FIELDS = frozenset({"platform", "vendor", "model", "software", "status"})
ORDER_VALUES = frozenset({"asc", "desc"})
MIN_PAGE_SIZE = 1
MAX_PAGE_SIZE = 200

_FILTER = re.compile(
    r"^(?P<field>[a-z][a-z0-9_]{0,31}):(?P<value>[A-Za-z0-9_.-]{1,64})$"
)
_PRIVATE_TOKEN = re.compile(
    r"(?i)(serial|tenant|device|udid|enrollment|email|token|secret)\s*[:=]"
)


@dataclass(frozen=True)
class RouteSpec:
    """One dashboard route and its plane boundary."""

    name: str
    template: str
    plane: Plane
    required_scope: str
    title: str

    @property
    def badge(self) -> str:
        """The user-visible plane label."""
        if self.plane is Plane.PRIVATE_USER_DEVICE:
            return "Private Tenant Inventory"
        return "Shared Public Catalog"


ROUTE_SPECS: tuple[RouteSpec, ...] = (
    RouteSpec(
        "inventory-overview",
        "/inventory",
        Plane.PRIVATE_USER_DEVICE,
        "tenant:read",
        "Inventory overview",
    ),
    RouteSpec(
        "inventory-devices",
        "/inventory/devices",
        Plane.PRIVATE_USER_DEVICE,
        "tenant:read",
        "Devices",
    ),
    RouteSpec(
        "inventory-software",
        "/inventory/software",
        Plane.PRIVATE_USER_DEVICE,
        "tenant:read",
        "Installed software",
    ),
    RouteSpec(
        "inventory-observations",
        "/inventory/observations",
        Plane.PRIVATE_USER_DEVICE,
        "tenant:read",
        "Observations",
    ),
    RouteSpec(
        "privacy-consents",
        "/privacy/consents",
        Plane.PRIVATE_USER_DEVICE,
        "consent:read",
        "Consents",
    ),
    RouteSpec(
        "privacy-exports",
        "/privacy/exports",
        Plane.PRIVATE_USER_DEVICE,
        "privacy:export",
        "Exports",
    ),
    RouteSpec(
        "privacy-deletions",
        "/privacy/deletions",
        Plane.PRIVATE_USER_DEVICE,
        "privacy:export",
        "Deletions",
    ),
    RouteSpec(
        "catalog-hardware",
        "/catalog/hardware",
        Plane.SHARED_CATALOG,
        "catalog:read",
        "Hardware catalog",
    ),
    RouteSpec(
        "catalog-software",
        "/catalog/software",
        Plane.SHARED_CATALOG,
        "catalog:read",
        "Software catalog",
    ),
)


@dataclass(frozen=True)
class RouteMatch:
    route: RouteSpec
    path: str


@dataclass(frozen=True)
class RouteDecision:
    allowed: bool
    code: str | None
    reason: str


def _normalize_path(path: str) -> str:
    if (
        not isinstance(path, str)
        or not path.startswith("/")
        or "://" in path
        or "#" in path
        or any(char.isspace() for char in path)
    ):
        raise ShellSecurityError(
            "invalid_path", "path must be an absolute path without whitespace"
        )
    path = path.split("?", 1)[0]
    if any(segment in {".", ".."} for segment in path.split("/")):
        raise ShellSecurityError("invalid_path", "path traversal is not allowed")
    return path.rstrip("/") or "/"


def match_route(path: str) -> RouteMatch | None:
    """Match an exact dashboard path, normalizing a trailing slash and query."""
    normalized = _normalize_path(path)
    for route in ROUTE_SPECS:
        if route.template == normalized:
            return RouteMatch(route=route, path=normalized)
    return None


def route_tenant_context(route: RouteSpec, tenant_id: str | None) -> str | None:
    """Return the route's tenant context or raise on a plane violation."""
    if route.plane is Plane.PRIVATE_USER_DEVICE:
        if tenant_id is None:
            raise ShellSecurityError(
                "tenant_context_required",
                "private inventory routes require tenant context",
            )
        try:
            validate_tenant_id(tenant_id)
        except ContractValidationError as exc:
            raise ShellSecurityError("tenant_context_invalid", exc.message) from exc
        return tenant_id
    if tenant_id is not None:
        raise ShellSecurityError(
            "tenant_context_on_shared_catalog",
            "shared catalog routes must not carry tenant context",
        )
    return None


def authorize_route(
    route: RouteSpec, scopes: frozenset[str] | set[str]
) -> RouteDecision:
    """Authorize a route against the scopes granted to the session."""
    if route.required_scope not in scopes:
        return RouteDecision(False, "UAD_AUTH_FORBIDDEN", "missing_required_scope")
    return RouteDecision(True, None, "authorized")


@dataclass(frozen=True)
class QueryState:
    """Non-private URL state plus the in-memory, tenant-bound cursor."""

    sort: str | None = None
    order: str | None = None
    filter: str | None = None
    q: str | None = None
    page_size: int | None = None
    cursor: str | None = None

    def to_query(self) -> str:
        """Canonical URL query with the cursor deliberately omitted."""
        pairs = []
        for key in sorted(ALLOWED_QUERY_KEYS):
            value = getattr(self, key)
            if value is not None:
                pairs.append((key, str(value)))
        return urlencode(pairs, quote_via=quote)

    def with_changes(self, **changes: object) -> "QueryState":
        """Apply changes, resetting the cursor when a filter-affecting value changes."""
        unknown = set(changes) - set(ALLOWED_QUERY_KEYS) - set(URL_OMITTED_FIELDS)
        if unknown:
            raise ValueError(f"unknown query fields: {sorted(unknown)}")
        updated = replace(self, **changes)
        if any(
            key != "cursor" and getattr(updated, key) != getattr(self, key)
            for key in changes
        ):
            updated = replace(updated, cursor=None)
        return updated


def _value(key: str, value: str) -> str:
    if not value:
        raise ShellSecurityError("empty_query_value", f"{key} must not be empty")
    if len(value) > MAX_QUERY_VALUE_LENGTH:
        raise ShellSecurityError(
            "query_value_too_long", f"{key} exceeds {MAX_QUERY_VALUE_LENGTH}"
        )
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
        raise ShellSecurityError(
            "query_value_control_char", f"{key} contains a control character"
        )
    kind = private_value_kind(value)
    if kind is not None:
        raise ShellSecurityError(
            "private_query_value", f"{key} looks like a private {kind}"
        )
    if key in {"q", "filter"} and _PRIVATE_TOKEN.search(value):
        raise ShellSecurityError(
            "private_query_value", f"{key} names a private identifier"
        )
    return value


def parse_query_state(query: str | None) -> QueryState:
    """Parse and validate URL query state; private or unknown keys are rejected."""
    if query is None:
        return QueryState()
    if not isinstance(query, str):
        raise ShellSecurityError("invalid_query_state", "query must be a string")
    text = query[1:] if query.startswith("?") else query
    values: dict[str, str] = {}
    for key, value in parse_qsl(text, keep_blank_values=True, strict_parsing=False):
        if key in values:
            raise ShellSecurityError("duplicate_query_key", f"{key} appears twice")
        if key not in ALLOWED_QUERY_KEYS:
            raise ShellSecurityError(
                "forbidden_query_key", f"{key!r} is not allowed in URL state"
            )
        values[key] = _value(key, value)

    if "sort" in values and values["sort"] not in SORT_KEYS:
        raise ShellSecurityError("invalid_sort", "sort key is not allowlisted")
    if "order" in values and values["order"] not in ORDER_VALUES:
        raise ShellSecurityError("invalid_order", "order must be asc or desc")
    if "filter" in values:
        match = _FILTER.fullmatch(values["filter"])
        if match is None or match.group("field") not in FILTER_FIELDS:
            raise ShellSecurityError(
                "invalid_filter", "filter is not an allowlisted field:value"
            )
        if private_value_kind(match.group("value")) is not None:
            raise ShellSecurityError(
                "private_query_value", "filter value looks private"
            )
    if "page_size" in values:
        if not values["page_size"].isdigit():
            raise ShellSecurityError(
                "invalid_page_size", "page_size must be an integer"
            )
        page_size = int(values["page_size"])
        if not MIN_PAGE_SIZE <= page_size <= MAX_PAGE_SIZE:
            raise ShellSecurityError("invalid_page_size", "page_size is out of bounds")
    return QueryState(
        sort=values.get("sort"),
        order=values.get("order"),
        filter=values.get("filter"),
        q=values.get("q"),
        page_size=int(values["page_size"]) if "page_size" in values else None,
    )


def render_route_table() -> str:
    """Render the dashboard route table as Markdown."""
    lines = ["| route | plane | required scope | tenant context |", "|---|---|---|---|"]
    for route in ROUTE_SPECS:
        if route.plane is Plane.PRIVATE_USER_DEVICE:
            tenant = "required (session-bound, never in URL)"
        else:
            tenant = "forbidden"
        lines.append(
            f"| `{route.template}` | {route.plane.value} | `{route.required_scope}` | {tenant} |"
        )
    return "\n".join(lines)
