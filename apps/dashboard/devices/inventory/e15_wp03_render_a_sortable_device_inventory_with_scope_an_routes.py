"""URL-safe routing and query state for the tenant-scoped device inventory.

Stdlib only (Python 3.12+). The device inventory lives on the private user/device
plane (``user_data``):

- the active tenant is bound to the authenticated shell session and never enters
  the URL path, query or fragment;
- devices are referenced by opaque, server-issued selection handles
  (``dev_`` + 32 lowercase hex chars), never by device UUID, serial, MAC or
  email;
- URL query state is restricted to non-private view state: ``sort``, ``order``,
  ``filter``, ``q`` and ``page_size``;
- pagination ``cursor`` and active ``selected_key`` stay in tenant-scoped shell
  memory, never in the URL, and any change to sort/filter/search/page_size
  resets the cursor to page 1 while preserving selection intent.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
import re
from urllib.parse import parse_qsl, quote, urlencode

from services.api.architecture.contracts import Plane

from apps.dashboard.architecture.shell import dashboard_security as shell_security

INVENTORY_PATH = "/inventory/devices"
DEVICE_DETAIL_PREFIX = "/devices/"
REQUIRED_SCOPE = "tenant:read"
SELECTION_KEY_PATTERN = re.compile(r"^dev_[0-9a-f]{32}$")

ALLOWED_QUERY_KEYS = frozenset({"sort", "order", "filter", "q", "page_size"})
URL_OMITTED_FIELDS = frozenset({"cursor", "selected_key"})
DEFAULT_SORT = "display_name"
DEFAULT_ORDER = "asc"
DEFAULT_PAGE_SIZE = 25
MIN_PAGE_SIZE = 1
MAX_PAGE_SIZE = 200
MAX_QUERY_VALUE_LENGTH = 200
MAX_FILTERS = 8

SORT_ALIASES = {
    "name": "display_name",
    "display_name": "display_name",
    "platform": "platform",
    "os_version": "os_version",
    "model": "model",
    "vendor": "vendor",
    "management": "management_status",
    "management_status": "management_status",
    "status": "observation_status",
    "observation_status": "observation_status",
    "provenance": "provenance_status",
    "provenance_status": "provenance_status",
    "last_seen": "last_seen_at",
    "last_seen_at": "last_seen_at",
}

CANONICAL_SORT_FIELDS = (
    "display_name",
    "platform",
    "os_version",
    "model",
    "vendor",
    "management_status",
    "observation_status",
    "provenance_status",
    "last_seen_at",
)

SORT_LABELS = {
    "display_name": "Display name",
    "platform": "Platform",
    "os_version": "OS version",
    "model": "Model",
    "vendor": "Vendor",
    "management_status": "Management scope",
    "observation_status": "Device status",
    "provenance_status": "Provenance",
    "last_seen_at": "Last seen",
}

FILTER_FIELDS = frozenset(
    {
        "platform",
        "vendor",
        "model",
        "status",
        "management",
        "source",
        "provenance",
    }
)
ORDER_VALUES = frozenset({"asc", "desc"})

_FILTER_PREDICATE = re.compile(
    r"^(?P<field>[a-z][a-z0-9_]{0,31}):(?P<value>[A-Za-z0-9_.-]{1,64})$"
)
_PRIVATE_TOKEN = re.compile(
    r"(?i)(serial|tenant|device|udid|enrollment|email|token|secret|mac)\s*[:=]"
)


class DeviceInventoryContractError(ValueError):
    """Raised when a route, query or payload violates the inventory contract."""

    def __init__(self, code_or_message: str, message: str | None = None) -> None:
        if message is None:
            super().__init__(code_or_message)
            self.code = "contract_error"
            self.message = code_or_message
        else:
            super().__init__(f"{code_or_message}: {message}")
            self.code = code_or_message
            self.message = message


class DeviceInventorySecurityError(DeviceInventoryContractError):
    """Raised when a URL, cursor, cache or record crosses a privacy/tenant boundary."""


@dataclass(frozen=True)
class FilterClause:
    """One allowlisted field:value filter predicate."""

    field: str
    value: str

    def to_token(self) -> str:
        return f"{self.field}:{self.value}"


@dataclass(frozen=True)
class InventoryQueryState:
    """URL-safe query state plus in-memory cursor and opaque selection handle."""

    sort: str = DEFAULT_SORT
    order: str = DEFAULT_ORDER
    filters: tuple[FilterClause, ...] = ()
    q: str | None = None
    page_size: int = DEFAULT_PAGE_SIZE
    cursor: str | None = None
    selected_key: str | None = None

    @property
    def filters_active(self) -> bool:
        return bool(self.filters or self.q)

    @property
    def filter_string(self) -> str | None:
        if not self.filters:
            return None
        return ",".join(clause.to_token() for clause in self.filters)

    def to_query(self) -> str:
        """Canonical URL query string; cursor and selected_key are deliberately omitted."""
        pairs: list[tuple[str, str]] = []
        if self.filter_string is not None:
            pairs.append(("filter", self.filter_string))
        pairs.append(("order", self.order))
        pairs.append(("page_size", str(self.page_size)))
        if self.q is not None:
            pairs.append(("q", self.q))
        pairs.append(("sort", self.sort))
        return urlencode(sorted(pairs), quote_via=quote)

    def to_public_dict(self) -> dict[str, object]:
        """Return URL-safe view state without private identifiers or raw cursor tokens."""
        return {
            "sort": self.sort,
            "order": self.order,
            "filter": self.filter_string,
            "filters": [
                {"field": clause.field, "value": clause.value}
                for clause in self.filters
            ],
            "q": self.q,
            "page_size": self.page_size,
            "filters_active": self.filters_active,
            "cursor_in_url": False,
            "has_cursor": self.cursor is not None,
        }

    def with_changes(self, **changes: object) -> "InventoryQueryState":
        """Update query state; reset cursor on any sort/order/filter/q/page_size change."""
        allowed = {"sort", "order", "filters", "filter", "q", "page_size", "cursor", "selected_key"}
        unknown = set(changes) - allowed
        if unknown:
            raise DeviceInventoryContractError(
                "unknown_query_field", f"unknown query fields: {sorted(unknown)}"
            )
        normalized = dict(changes)
        if "sort" in normalized:
            normalized["sort"] = normalize_sort_field(normalized["sort"])
        if "order" in normalized:
            normalized["order"] = normalize_order(normalized["order"])
        if "filter" in normalized:
            raw_filter = normalized.pop("filter")
            if raw_filter is None or raw_filter == "":
                normalized["filters"] = ()
            elif isinstance(raw_filter, str):
                normalized["filters"] = parse_filter_string(raw_filter)
            else:
                raise DeviceInventoryContractError(
                    "invalid_filter", "filter must be a string or null"
                )
        if "filters" in normalized:
            normalized["filters"] = normalize_filters(normalized["filters"])
        if "q" in normalized:
            normalized["q"] = normalize_search_query(normalized["q"])
        if "page_size" in normalized:
            normalized["page_size"] = normalize_page_size(normalized["page_size"])
        if "selected_key" in normalized and normalized["selected_key"] is not None:
            normalized["selected_key"] = validate_selection_key(
                normalized["selected_key"]
            )

        updated = replace(self, **normalized)
        query_affecting = {"sort", "order", "filters", "q", "page_size"}
        if any(getattr(updated, field) != getattr(self, field) for field in query_affecting):
            updated = replace(updated, cursor=None)
        return updated

    def clear_filters(self) -> "InventoryQueryState":
        """Clear active search and filters, resetting cursor while keeping selection."""
        return self.with_changes(filters=(), q=None)


def normalize_sort_field(value: object) -> str:
    if not isinstance(value, str) or value not in SORT_ALIASES:
        raise DeviceInventorySecurityError(
            "invalid_sort", f"sort field {value!r} is not allowlisted"
        )
    return SORT_ALIASES[value]


def normalize_order(value: object) -> str:
    if not isinstance(value, str) or value not in ORDER_VALUES:
        raise DeviceInventorySecurityError(
            "invalid_order", "order must be 'asc' or 'desc'"
        )
    return value


def normalize_page_size(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise DeviceInventorySecurityError(
            "invalid_page_size", "page_size must be an integer"
        )
    if not MIN_PAGE_SIZE <= value <= MAX_PAGE_SIZE:
        raise DeviceInventorySecurityError(
            "invalid_page_size",
            f"page_size must be between {MIN_PAGE_SIZE} and {MAX_PAGE_SIZE}",
        )
    return value


def _assert_safe_text(key: str, value: str) -> str:
    if len(value) > MAX_QUERY_VALUE_LENGTH:
        raise DeviceInventorySecurityError(
            "query_value_too_long", f"{key} exceeds {MAX_QUERY_VALUE_LENGTH} chars"
        )
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
        raise DeviceInventorySecurityError(
            "query_value_control_char", f"{key} contains a control character"
        )
    kind = shell_security.private_value_kind(value)
    if kind is not None:
        raise DeviceInventorySecurityError(
            "private_query_value", f"{key} looks like a private {kind}"
        )
    if _PRIVATE_TOKEN.search(value):
        raise DeviceInventorySecurityError(
            "private_query_value", f"{key} names a private identifier"
        )
    return value


def normalize_search_query(value: object) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise DeviceInventoryContractError("invalid_search", "q must be a string or null")
    stripped = value.strip()
    if not stripped:
        return None
    return _assert_safe_text("q", stripped)


def parse_filter_string(raw: str) -> tuple[FilterClause, ...]:
    if not isinstance(raw, str) or not raw.strip():
        raise DeviceInventorySecurityError("invalid_filter", "filter must not be empty")
    _assert_safe_text("filter", raw)
    parts = [part.strip() for part in raw.split(",")]
    if any(not part for part in parts):
        raise DeviceInventorySecurityError(
            "invalid_filter", "filter contains an empty predicate"
        )
    if len(parts) > MAX_FILTERS:
        raise DeviceInventorySecurityError(
            "invalid_filter", f"filter exceeds {MAX_FILTERS} predicates"
        )
    clauses: list[FilterClause] = []
    seen_fields: set[str] = set()
    for part in parts:
        match = _FILTER_PREDICATE.fullmatch(part)
        if match is None:
            raise DeviceInventorySecurityError(
                "invalid_filter", "filter must use allowlisted field:value syntax"
            )
        field = match.group("field")
        value = match.group("value")
        if field not in FILTER_FIELDS:
            raise DeviceInventorySecurityError(
                "invalid_filter", f"filter field {field!r} is not allowlisted"
            )
        if shell_security.private_value_kind(value) is not None:
            raise DeviceInventorySecurityError(
                "private_query_value", "filter value looks private"
            )
        if field in seen_fields:
            raise DeviceInventorySecurityError(
                "duplicate_filter_field", f"duplicate filter field {field!r}"
            )
        seen_fields.add(field)
        clauses.append(FilterClause(field=field, value=value.lower()))
    return tuple(sorted(clauses, key=lambda c: (c.field, c.value)))


def normalize_filters(filters: object) -> tuple[FilterClause, ...]:
    if filters is None:
        return ()
    if not isinstance(filters, (list, tuple)):
        raise DeviceInventoryContractError("invalid_filter", "filters must be a sequence")
    clauses: list[FilterClause] = []
    seen_fields: set[str] = set()
    for item in filters:
        if isinstance(item, FilterClause):
            clause = FilterClause(item.field, item.value.lower())
        elif isinstance(item, tuple) and len(item) == 2:
            clause = FilterClause(str(item[0]), str(item[1]).lower())
        else:
            raise DeviceInventoryContractError(
                "invalid_filter", "each filter must be a FilterClause or (field, value)"
            )
        if clause.field not in FILTER_FIELDS:
            raise DeviceInventorySecurityError(
                "invalid_filter", f"filter field {clause.field!r} is not allowlisted"
            )
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", clause.value):
            raise DeviceInventorySecurityError(
                "invalid_filter", f"filter value {clause.value!r} is malformed"
            )
        if shell_security.private_value_kind(clause.value) is not None:
            raise DeviceInventorySecurityError(
                "private_query_value", "filter value looks private"
            )
        if clause.field in seen_fields:
            raise DeviceInventorySecurityError(
                "duplicate_filter_field", f"duplicate filter field {clause.field!r}"
            )
        seen_fields.add(clause.field)
        clauses.append(clause)
    return tuple(sorted(clauses, key=lambda c: (c.field, c.value)))


def validate_selection_key(value: object) -> str:
    """Validate an opaque device selection handle (``dev_`` + 32 hex chars)."""
    if not isinstance(value, str):
        raise DeviceInventoryContractError(
            "invalid_selection_key", "selection_key must be a string"
        )
    if shell_security.private_value_kind(value) is not None:
        raise DeviceInventorySecurityError(
            "private_value_in_url",
            "selection_key looks like a private identifier (UUID/MAC/email)",
        )
    if not SELECTION_KEY_PATTERN.fullmatch(value):
        raise DeviceInventoryContractError(
            "invalid_selection_key",
            "selection_key must be an opaque dev_ handle",
        )
    return value


def validate_inventory_path(path: str) -> str:
    """Validate that a navigation path targets ``/inventory/devices`` without private segments."""
    if (
        not isinstance(path, str)
        or not path.startswith("/")
        or "://" in path
        or "#" in path
        or any(char.isspace() for char in path)
    ):
        raise DeviceInventorySecurityError(
            "invalid_path", "path must be an absolute path without whitespace"
        )
    base, _, _ = path.partition("?")
    segments = [segment for segment in base.split("/") if segment]
    if any(segment in {".", ".."} for segment in base.split("/")):
        raise DeviceInventorySecurityError(
            "invalid_path", "path traversal is not allowed"
        )
    for segment in segments:
        if shell_security.private_value_kind(segment) is not None:
            raise DeviceInventorySecurityError(
                "private_value_in_url",
                "tenant, device and serial identifiers are forbidden in the URL",
            )
        if segment.startswith("tenant") or segment in {"tenants"}:
            raise DeviceInventorySecurityError(
                "private_value_in_url",
                "tenant path routing is forbidden; tenant is session-bound",
            )
    normalized = "/" + "/".join(segments) if segments else "/"
    if normalized != INVENTORY_PATH:
        raise DeviceInventoryContractError(
            "unknown_route", f"expected {INVENTORY_PATH}, got {normalized}"
        )
    return normalized


def parse_query_state(query: str | None) -> InventoryQueryState:
    """Parse and validate URL query state for ``/inventory/devices``."""
    if query is None or query == "":
        return InventoryQueryState()
    if not isinstance(query, str):
        raise DeviceInventoryContractError("invalid_query_state", "query must be a string")
    text = query[1:] if query.startswith("?") else query
    if not text:
        return InventoryQueryState()

    values: dict[str, str] = {}
    for key, value in parse_qsl(text, keep_blank_values=True, strict_parsing=False):
        if key in values:
            raise DeviceInventorySecurityError(
                "duplicate_query_key", f"{key} appears twice"
            )
        if key in URL_OMITTED_FIELDS:
            raise DeviceInventorySecurityError(
                "forbidden_query_key",
                f"{key!r} must stay in tenant-scoped memory and never appear in the URL",
            )
        if (
            key not in ALLOWED_QUERY_KEYS
            or shell_security.normalize_key(key) in shell_security.FORBIDDEN_PRIVATE_KEYS
        ):
            raise DeviceInventorySecurityError(
                "forbidden_query_key", f"{key!r} is not allowed in URL state"
            )
        if not value:
            raise DeviceInventorySecurityError(
                "empty_query_value", f"{key} must not be empty"
            )
        values[key] = _assert_safe_text(key, value)

    sort = normalize_sort_field(values["sort"]) if "sort" in values else DEFAULT_SORT
    order = normalize_order(values["order"]) if "order" in values else DEFAULT_ORDER
    filters = (
        parse_filter_string(values["filter"]) if "filter" in values else ()
    )
    q = normalize_search_query(values["q"]) if "q" in values else None
    if "page_size" in values:
        if not values["page_size"].isdigit():
            raise DeviceInventorySecurityError(
                "invalid_page_size", "page_size must be an integer"
            )
        page_size = normalize_page_size(int(values["page_size"]))
    else:
        page_size = DEFAULT_PAGE_SIZE

    return InventoryQueryState(
        sort=sort,
        order=order,
        filters=filters,
        q=q,
        page_size=page_size,
    )


def parse_inventory_url(url: str) -> tuple[str, InventoryQueryState]:
    """Parse ``/inventory/devices[?query]`` into a validated path and query state."""
    path = validate_inventory_path(url)
    _, _, query = url.partition("?")
    return path, parse_query_state(query)


def render_route_table() -> str:
    """Render the device inventory route and plane rules as Markdown."""
    lines = [
        "| route | plane | required scope | tenant context | URL query keys |",
        "|---|---|---|---|---|",
        (
            f"| `{INVENTORY_PATH}` | {Plane.PRIVATE_USER_DEVICE.value} | "
            f"`{REQUIRED_SCOPE}` | required (session-bound, never in URL) | "
            "`sort`, `order`, `filter`, `q`, `page_size` |"
        ),
        (
            f"| `{DEVICE_DETAIL_PREFIX}{{selection_key}}` | {Plane.PRIVATE_USER_DEVICE.value} | "
            f"`{REQUIRED_SCOPE}` | required (session-bound, never in URL) | none (`dev_` opaque handle) |"
        ),
    ]
    return "\n".join(lines)


def render_sort_filter_table() -> str:
    """Render the allowlisted sort columns and filter fields as Markdown."""
    lines = [
        "| sort field | label | null / unknown rule | filterable |",
        "|---|---|---|---|",
    ]
    filter_map = {
        "display_name": "via `q` search",
        "platform": "`platform:<value>`",
        "os_version": "via `q` search",
        "model": "`model:<value>`",
        "vendor": "`vendor:<value>`",
        "management_status": "`management:managed\\|unmanaged\\|unknown`",
        "observation_status": "`status:online\\|offline\\|unobserved\\|unknown`",
        "provenance_status": "`provenance:verified\\|unverified\\|conflicting\\|partial\\|unknown`",
        "last_seen_at": "via freshness / sort",
    }
    for field in CANONICAL_SORT_FIELDS:
        lines.append(
            f"| `{field}` | {SORT_LABELS[field]} | always sorts last; never guessed | {filter_map[field]} |"
        )
    return "\n".join(lines)
