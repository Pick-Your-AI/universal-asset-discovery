"""Deterministic sort controls with stable cursor resets (E15-15, UAD-E15-WP15-T01, #1148).

Stdlib only (Python 3.12+). Flat module (no ``__init__.py``) inside
``apps/dashboard/query/sorting/`` so full-repo pytest runs never collide.

Provides deterministic, API-aligned sorting, stable keyset cursor resets,
accessible column-header semantics, and monotonic request fencing across
both dashboard planes:

- **private user/device plane** (``user_data``): ``inventory_devices``,
  ``inventory_observations``, and ``inventory_installations`` require an
  active session tenant, active membership, and ``tenant:read`` scope before
  sort controls, headers, or rows render;
- **shared catalog plane** (``hardware_catalog``, ``software_catalog``):
  ``catalog_hardware`` and ``catalog_software`` reject tenant context and
  unit-specific fields fail closed;
- **API-aligned tie-breaking & nulls**: non-null values sort in ``asc`` or
  ``desc`` order with deterministic secondary tie-breaking on ``id`` ascending
  (matching E13 ``query_pagination``), while missing/null values always sort
  last (``NULLS LAST``) in both directions with ties broken on ``id`` ascending;
- **stable cursor resets**: keyset cursors (HMAC-SHA256 signed via
  ``services.api.architecture.contracts.pagination``) stay in shell memory
  (``cursor_in_url: false``) and reset to page 1 whenever the active sort
  column or direction changes, while idempotent sort re-applications preserve
  the active cursor;
- **slow consecutive sort requests**: monotonic ``request_seq`` and
  ``tenant_epoch`` fences cancel superseded in-flight sort requests, transition
  ``loading`` -> ``slow`` at ``SLOW_THRESHOLD_MS = 1500``, and discard late
  responses from superseded sorts or prior tenants without overwriting the grid;
- **WCAG 2.2 AA**: ``role="grid"`` / ``role="columnheader"``, ``aria_sort``
  (``ascending``, ``descending``, ``none``), non-color-only direction labels
  and icon tokens, accessible header labels, polite ``status-region``
  announcements naming column and direction, assertive ``alert-region``
  announcements for denials/errors, 44 px targets, and passive-only
  capabilities.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sys
from typing import Any
from urllib.parse import parse_qsl, quote, urlencode

ROOT = Path(__file__).resolve().parents[4]
_PACKAGES_DIR = ROOT / "packages"
for _path in (str(ROOT), str(_PACKAGES_DIR)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from services.api.architecture.contracts import (  # noqa: E402
    ContractValidationError,
    ERROR_CATALOG,
    Plane,
    pagination,
    validate_tenant_id,
)
from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y  # noqa: E402
from apps.dashboard.architecture.shell import dashboard_security as shell_security  # noqa: E402

CONTRACT_VERSION = "1.0.0"
PAGE_TITLE = "Resource query sorting"
PAGE_HEADING_ID = "resource-sorting-heading"
GRID_ID = "resource-sort-grid"
MAIN_LANDMARK = "main-content"
REQUIRED_PRIVATE_SCOPE = "tenant:read"
REQUIRED_CATALOG_SCOPE = "catalog:read"
SLOW_THRESHOLD_MS = 1500
DEFAULT_CURSOR_TTL_SECONDS = pagination.DEFAULT_CURSOR_TTL_SECONDS
DEFAULT_PAGE_SIZE = 25
MIN_PAGE_SIZE = 1
MAX_PAGE_SIZE = 200
MAX_QUERY_STRING_LENGTH = 1024
MAX_VALUE_LENGTH = 200
MAX_HISTORY_ENTRIES = 50
CURSOR_RESOURCE_PREFIX = "dashboard_sort"

ORDER_VALUES = frozenset({"asc", "desc"})
MEMBERSHIP_STATUSES = frozenset({"active", "revoked", "expired", "missing"})
DENIED_HTTP_STATUSES = frozenset({401, 402, 403})
ALLOWED_URL_KEYS = frozenset({"sort", "order", "filter", "q", "page_size"})
URL_OMITTED_FIELDS = frozenset({"cursor", "tenant_id"})

STATUS_IDLE = "idle"
STATUS_LOADING = "loading"
STATUS_SLOW = "slow"
STATUS_READY = "ready"
STATUS_EMPTY = "empty"
STATUS_DENIED = "denied"
STATUS_ERROR = "error"
BUSY_STATUSES = frozenset({STATUS_LOADING, STATUS_SLOW})

KEYBOARD = (
    "Tab",
    "Shift+Tab",
    "ArrowLeft",
    "ArrowRight",
    "Home",
    "End",
    "Enter",
    "Space",
    "Escape",
)

FORBIDDEN_ACTION_KEYS = frozenset(
    {
        "action",
        "actions_enabled",
        "command",
        "compute_dispatch",
        "execute",
        "install",
        "lock",
        "mdm_command",
        "mutate",
        "remove",
        "run_collector",
        "trigger_scan",
        "uninstall",
        "wipe",
    }
)

_EXPLICIT_INSTANT_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d{1,6})?)?(Z|[+-]\d{2}:\d{2})$"
)
_OPAQUE_HANDLE_RE = re.compile(
    r"\b(?:dev|tnt|unit|usr|enr|inst|obs)_[0-9a-f]{8,}\b", re.IGNORECASE
)
_PRIVATE_VALUE_PREFIX_RE = re.compile(
    r"(?i)(?:serial|tenant|device|unit|udid|enrollment|email|token|secret|credential|mac|hostname|ip|raw_payload|raw_value)\s*[:=]"
)
_PRIVATE_KEY_TOKENS = (
    "tenant",
    "device",
    "unit",
    "serial",
    "udid",
    "hostname",
    "enrollment",
    "email",
    "token",
    "secret",
    "credential",
    "cursor",
    "rawpayload",
    "rawvalue",
    "rawexcerpt",
    "mac",
    "ipaddr",
    "username",
    "account",
    "password",
    "apikey",
    "authorization",
)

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
GENERIC_ERROR_MESSAGE = "The request could not be completed."

DENIAL_MESSAGES = {
    "membership_revoked": "Access to this tenant resource was revoked.",
    "membership_expired": "Access to this tenant resource has expired.",
    "membership_missing": "Resource sorting is unavailable for this session.",
    "tenant_mismatch": "Resource sorting is unavailable for this session.",
    "missing_scope": "You do not have permission to sort this resource.",
    "tenant_context_on_shared_catalog": "Shared catalog routes must not carry tenant context.",
}

DIRECTION_INDICATORS = {
    "asc": ("ascending", "asc_arrow"),
    "desc": ("descending", "desc_arrow"),
    "none": ("unsorted", "neutral"),
}


class QuerySortingContractError(ValueError):
    """Base error for E15-15 query sorting contract violations."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


class QuerySortingValidationError(QuerySortingContractError):
    """Raised when URL sort state, sort columns, or payloads fail validation."""


class QuerySortingSecurityError(QuerySortingContractError):
    """Raised when a URL, cursor, output document, or tenant boundary fails closed."""


@dataclass(frozen=True)
class SortColumnSpec:
    """Allowlisted column specification for one sortable dashboard resource."""

    field: str
    label: str
    value_type: str  # "text" | "enum" | "utc" | "number"
    default_order: str = "asc"
    sortable: bool = True
    nulls_rule: str = "always_last"
    tie_breaker: str = "id"


@dataclass(frozen=True)
class ResourceSortSpec:
    """Metadata, plane isolation, and allowlisted sort columns for one resource."""

    resource: str
    route: str
    plane: Plane
    collection: str
    required_scope: str
    title: str
    default_sort: str
    default_order: str
    columns: tuple[SortColumnSpec, ...]

    def column_map(self) -> dict[str, SortColumnSpec]:
        return {col.field: col for col in self.columns}

    def sortable_fields(self) -> tuple[str, ...]:
        return tuple(col.field for col in self.columns if col.sortable)


RESOURCE_SORT_SPECS: dict[str, ResourceSortSpec] = {
    "inventory_devices": ResourceSortSpec(
        resource="inventory_devices",
        route="/inventory/devices",
        plane=Plane.PRIVATE_USER_DEVICE,
        collection="user_data",
        required_scope=REQUIRED_PRIVATE_SCOPE,
        title="Devices",
        default_sort="display_name",
        default_order="asc",
        columns=(
            SortColumnSpec("display_name", "Display name", "text", "asc"),
            SortColumnSpec("platform", "Platform", "enum", "asc"),
            SortColumnSpec("vendor", "Vendor", "text", "asc"),
            SortColumnSpec("model", "Model", "text", "asc"),
            SortColumnSpec("management_status", "Management scope", "enum", "asc"),
            SortColumnSpec("observation_status", "Device status", "enum", "asc"),
            SortColumnSpec("provenance_status", "Provenance", "enum", "asc"),
            SortColumnSpec("observed_at", "Observed at", "utc", "desc"),
            SortColumnSpec("ingested_at", "Ingested at", "utc", "desc"),
            SortColumnSpec("last_seen_at", "Last seen", "utc", "desc"),
        ),
    ),
    "inventory_observations": ResourceSortSpec(
        resource="inventory_observations",
        route="/inventory/observations",
        plane=Plane.PRIVATE_USER_DEVICE,
        collection="user_data",
        required_scope=REQUIRED_PRIVATE_SCOPE,
        title="Observations",
        default_sort="observed_at",
        default_order="desc",
        columns=(
            SortColumnSpec("observed_at", "Observed at", "utc", "desc"),
            SortColumnSpec("ingested_at", "Ingested at", "utc", "desc"),
            SortColumnSpec("display_name", "Observation", "text", "asc"),
            SortColumnSpec("category", "Category", "enum", "asc"),
            SortColumnSpec("status", "Status", "enum", "asc"),
            SortColumnSpec("source", "Source", "text", "asc"),
            SortColumnSpec("provenance_status", "Provenance", "enum", "asc"),
        ),
    ),
    "inventory_installations": ResourceSortSpec(
        resource="inventory_installations",
        route="/inventory/software",
        plane=Plane.PRIVATE_USER_DEVICE,
        collection="user_data",
        required_scope=REQUIRED_PRIVATE_SCOPE,
        title="Installed software",
        default_sort="display_name",
        default_order="asc",
        columns=(
            SortColumnSpec("display_name", "Software", "text", "asc"),
            SortColumnSpec("profile_kind", "Profile", "enum", "asc"),
            SortColumnSpec("state", "State", "enum", "asc"),
            SortColumnSpec("platform", "Platform", "enum", "asc"),
            SortColumnSpec("source", "Source", "text", "asc"),
            SortColumnSpec("observed_at", "Observed at", "utc", "desc"),
        ),
    ),
    "catalog_hardware": ResourceSortSpec(
        resource="catalog_hardware",
        route="/catalog/hardware",
        plane=Plane.SHARED_CATALOG,
        collection="hardware_catalog",
        required_scope=REQUIRED_CATALOG_SCOPE,
        title="Hardware catalog",
        default_sort="display_name",
        default_order="asc",
        columns=(
            SortColumnSpec("display_name", "Product", "text", "asc"),
            SortColumnSpec("category", "Category", "enum", "asc"),
            SortColumnSpec("vendor", "Vendor", "text", "asc"),
            SortColumnSpec("revision_status", "Revision status", "enum", "asc"),
            SortColumnSpec("confidence", "Confidence", "enum", "asc"),
            SortColumnSpec("released_at", "Released at", "utc", "desc"),
        ),
    ),
    "catalog_software": ResourceSortSpec(
        resource="catalog_software",
        route="/catalog/software",
        plane=Plane.SHARED_CATALOG,
        collection="software_catalog",
        required_scope=REQUIRED_CATALOG_SCOPE,
        title="Software catalog",
        default_sort="display_name",
        default_order="asc",
        columns=(
            SortColumnSpec("display_name", "Software", "text", "asc"),
            SortColumnSpec("platform", "Platform", "enum", "asc"),
            SortColumnSpec("package_type", "Package type", "enum", "asc"),
            SortColumnSpec("license_status", "License status", "enum", "asc"),
            SortColumnSpec("confidence", "Confidence", "enum", "asc"),
            SortColumnSpec("released_at", "Released at", "utc", "desc"),
        ),
    ),
}

ROUTE_TO_RESOURCE: dict[str, str] = {
    spec.route: spec.resource for spec in RESOURCE_SORT_SPECS.values()
}


def get_resource_spec(resource: str) -> ResourceSortSpec:
    spec = RESOURCE_SORT_SPECS.get(resource)
    if spec is None:
        raise QuerySortingValidationError(
            "unknown_resource", f"unsupported sortable resource {resource!r}"
        )
    return spec


def _assert_nonprivate_text(text: str, where: str) -> None:
    if shell_security.private_value_kind(text) is not None:
        raise QuerySortingSecurityError(
            "private_value_in_url", f"{where} contains a private-looking value"
        )
    if _OPAQUE_HANDLE_RE.search(text) or _PRIVATE_VALUE_PREFIX_RE.search(text):
        raise QuerySortingSecurityError(
            "private_value_in_url", f"{where} contains a private identifier token"
        )


def _assert_safe_key(raw_key: str) -> str:
    if not isinstance(raw_key, str) or not raw_key:
        raise QuerySortingValidationError("invalid_query_key", "query key must be non-empty")
    norm = shell_security.normalize_key(raw_key)
    if norm in shell_security.FORBIDDEN_PRIVATE_KEYS or any(
        tok in norm for tok in _PRIVATE_KEY_TOKENS
    ):
        raise QuerySortingSecurityError(
            "private_key_forbidden", "private or cursor query keys are forbidden in URLs"
        )
    return raw_key


def _assert_safe_value(key: str, raw_val: Any) -> str:
    if raw_val is None:
        raise QuerySortingValidationError("empty_query_value", f"{key} must not be empty")
    text = str(raw_val)
    if not text.strip():
        raise QuerySortingValidationError("empty_query_value", f"{key} must not be empty")
    if len(text) > MAX_VALUE_LENGTH:
        raise QuerySortingValidationError(
            "query_value_too_long", f"{key} exceeds {MAX_VALUE_LENGTH} characters"
        )
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text):
        raise QuerySortingSecurityError(
            "control_character", f"{key} contains control characters"
        )
    _assert_nonprivate_text(text, key)
    return text


def _parse_utc_micros(raw: str) -> int:
    if not isinstance(raw, str) or not _EXPLICIT_INSTANT_RE.fullmatch(raw):
        raise QuerySortingValidationError(
            "invalid_timestamp", "UTC timestamp must use explicit Z or offset"
        )
    normalized = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
    try:
        dt = datetime.fromisoformat(normalized).astimezone(timezone.utc)
    except ValueError as exc:
        raise QuerySortingValidationError(
            "invalid_timestamp", "timestamp could not be parsed"
        ) from exc
    return int(round(dt.timestamp() * 1_000_000))


def normalize_utc_timestamp(raw: str) -> str:
    """Normalize an explicit-offset ISO-8601 instant to canonical UTC ``Z``."""
    if not isinstance(raw, str) or not _EXPLICIT_INSTANT_RE.fullmatch(raw):
        raise QuerySortingValidationError(
            "invalid_timestamp", "UTC timestamp must use explicit Z or offset"
        )
    normalized = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
    dt = datetime.fromisoformat(normalized).astimezone(timezone.utc)
    if dt.microsecond:
        return dt.strftime("%Y-%m-%dT%H:%M:%S.%f").rstrip("0").rstrip(".") + "Z"
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True)
class ValidatedSortState:
    """URL-safe, resource-scoped deterministic sort & non-private view state."""

    resource: str
    sort: str
    order: str
    filter_query: str = ""
    q: str | None = None
    page_size: int = DEFAULT_PAGE_SIZE

    def __post_init__(self) -> None:
        spec = get_resource_spec(self.resource)
        col = spec.column_map().get(self.sort)
        if col is None or not col.sortable:
            raise QuerySortingValidationError(
                "unknown_sort_field", f"sort field {self.sort!r} is not allowlisted"
            )
        if self.order not in ORDER_VALUES:
            raise QuerySortingValidationError(
                "invalid_sort_order", "order must be asc or desc"
            )
        if not isinstance(self.page_size, int) or isinstance(self.page_size, bool):
            raise QuerySortingValidationError(
                "invalid_page_size", "page_size must be an integer"
            )
        if not MIN_PAGE_SIZE <= self.page_size <= MAX_PAGE_SIZE:
            raise QuerySortingValidationError(
                "invalid_page_size", "page_size is out of bounds"
            )
        if self.q is not None:
            _assert_safe_value("q", self.q)
        if self.filter_query:
            _assert_safe_value("filter", self.filter_query)

    @property
    def is_default(self) -> bool:
        spec = get_resource_spec(self.resource)
        return self.sort == spec.default_sort and self.order == spec.default_order

    def to_query(self) -> str:
        """Canonical URL query string; cursor and tenant identifiers are omitted."""
        pairs: list[tuple[str, str]] = [
            ("sort", self.sort),
            ("order", self.order),
        ]
        if self.filter_query:
            pairs.append(("filter", self.filter_query))
        if self.q is not None:
            pairs.append(("q", self.q))
        if self.page_size != DEFAULT_PAGE_SIZE:
            pairs.append(("page_size", str(self.page_size)))
        return urlencode(pairs, quote_via=quote)

    def to_url(self) -> str:
        spec = get_resource_spec(self.resource)
        query = self.to_query()
        return f"{spec.route}?{query}" if query else spec.route

    def with_sort(self, sort: str, order: str | None = None) -> "ValidatedSortState":
        spec = get_resource_spec(self.resource)
        col = spec.column_map().get(sort)
        if col is None or not col.sortable:
            raise QuerySortingValidationError(
                "unknown_sort_field", f"sort field {sort!r} is not allowlisted"
            )
        resolved_order = order if order is not None else col.default_order
        return replace(self, sort=sort, order=resolved_order)

    def toggle_column(self, field: str) -> "ValidatedSortState":
        spec = get_resource_spec(self.resource)
        col = spec.column_map().get(field)
        if col is None or not col.sortable:
            raise QuerySortingValidationError(
                "unknown_sort_field", f"sort field {field!r} is not allowlisted"
            )
        if self.sort == field:
            next_order = "desc" if self.order == "asc" else "asc"
            return replace(self, order=next_order)
        return replace(self, sort=field, order=col.default_order)

    def reset_to_default(self) -> "ValidatedSortState":
        spec = get_resource_spec(self.resource)
        return replace(self, sort=spec.default_sort, order=spec.default_order)

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "resource": self.resource,
            "sort": self.sort,
            "order": self.order,
            "filter": self.filter_query or None,
            "q": self.q,
            "page_size": self.page_size,
            "query": self.to_query(),
            "url": self.to_url(),
            "cursor_in_url": False,
        }


def resolve_resource_from_url(url: str) -> tuple[str, str]:
    """Resolve a dashboard URL path to ``(resource, raw_query)`` fail-closed."""
    if (
        not isinstance(url, str)
        or not url.startswith("/")
        or "://" in url
        or "#" in url
        or any(ch in "\r\n\t" for ch in url)
    ):
        raise QuerySortingValidationError(
            "invalid_url", "URL must be a relative path without fragment or control whitespace"
        )
    base, _, query = url.partition("?")
    if any(seg in {".", ".."} for seg in base.split("/")):
        raise QuerySortingSecurityError("path_traversal", "path traversal is forbidden")
    _assert_nonprivate_text(base, "path")
    normalized_base = base.rstrip("/") or "/"
    resource = ROUTE_TO_RESOURCE.get(normalized_base)
    if resource is None:
        raise QuerySortingValidationError("unknown_route", "unsupported resource route")
    return resource, query


def _extract_raw_pairs(
    query_or_params: str | Mapping[str, Any] | None,
) -> list[tuple[str, Any]]:
    if query_or_params is None:
        return []
    if isinstance(query_or_params, str):
        text = query_or_params[1:] if query_or_params.startswith("?") else query_or_params
        if len(text) > MAX_QUERY_STRING_LENGTH:
            raise QuerySortingValidationError(
                "query_too_long", f"query string exceeds {MAX_QUERY_STRING_LENGTH} bytes"
            )
        if not text:
            return []
        return parse_qsl(text, keep_blank_values=True, strict_parsing=False)
    if isinstance(query_or_params, Mapping):
        return [(str(k), v) for k, v in query_or_params.items()]
    raise QuerySortingValidationError(
        "invalid_query_input", "query parameters must be a query string or mapping"
    )


def parse_sort_state(
    resource: str,
    query_or_params: str | Mapping[str, Any] | None,
) -> ValidatedSortState:
    """Validate URL-safe sort parameters for ``resource``, defaulting cleanly."""
    spec = get_resource_spec(resource)
    pairs = _extract_raw_pairs(query_or_params)
    seen: dict[str, Any] = {}
    for raw_key, raw_val in pairs:
        key = _assert_safe_key(raw_key)
        if key in seen:
            raise QuerySortingValidationError(
                "duplicate_query_key", f"duplicate parameter {key!r}"
            )
        if key not in ALLOWED_URL_KEYS:
            raise QuerySortingValidationError(
                "unknown_query_key", f"unsupported URL parameter {key!r}"
            )
        seen[key] = raw_val

    sort_field = spec.default_sort
    if "sort" in seen:
        candidate = _assert_safe_value("sort", seen["sort"])
        col = spec.column_map().get(candidate)
        if col is None or not col.sortable:
            raise QuerySortingValidationError(
                "unknown_sort_field", f"sort field {candidate!r} is not allowlisted"
            )
        sort_field = candidate

    col_spec = spec.column_map()[sort_field]
    order = col_spec.default_order
    if "order" in seen:
        order_val = _assert_safe_value("order", seen["order"]).lower()
        if order_val not in ORDER_VALUES:
            raise QuerySortingValidationError(
                "invalid_sort_order", "order must be asc or desc"
            )
        order = order_val

    filter_query = ""
    if "filter" in seen:
        filter_query = _assert_safe_value("filter", seen["filter"])

    q_val: str | None = None
    if "q" in seen:
        q_val = _assert_safe_value("q", seen["q"]).strip()

    page_size = DEFAULT_PAGE_SIZE
    if "page_size" in seen:
        raw_ps = seen["page_size"]
        if isinstance(raw_ps, bool):
            raise QuerySortingValidationError(
                "invalid_page_size", "page_size must be an integer"
            )
        if isinstance(raw_ps, int):
            page_size = raw_ps
        else:
            ps_str = _assert_safe_value("page_size", raw_ps)
            if not ps_str.isdigit():
                raise QuerySortingValidationError(
                    "invalid_page_size", "page_size must be an integer"
                )
            page_size = int(ps_str)

    return ValidatedSortState(
        resource=resource,
        sort=sort_field,
        order=order,
        filter_query=filter_query,
        q=q_val,
        page_size=page_size,
    )


def parse_sort_url(url: str) -> ValidatedSortState:
    """Parse a full resource route + query URL into ``ValidatedSortState``."""
    resource, raw_query = resolve_resource_from_url(url)
    return parse_sort_state(resource, raw_query)


# ---------------------------------------------------------------------------
# Access control & three-collections plane isolation
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AccessDecision:
    allowed: bool
    code: str | None
    message: str
    aria: dict[str, Any]


def _aria(status: str, message: str) -> dict[str, Any]:
    _assert_nonprivate_text(message, "announcement")
    base = shell_a11y.announce(status)
    return {
        "role": base["role"],
        "aria_live": base["aria_live"],
        "aria_atomic": True,
        "message": message,
        "focus": base["focus"],
    }


def evaluate_resource_access(
    resource: str,
    *,
    current_tenant_id: str | None = None,
    membership: Mapping[str, Any] | None = None,
    scopes: frozenset[str] | set[str] | None = None,
) -> AccessDecision:
    """Fail-closed plane, tenant, membership, and scope authorization."""
    spec = get_resource_spec(resource)

    def deny(code: str) -> AccessDecision:
        msg = DENIAL_MESSAGES[code]
        return AccessDecision(False, code, msg, _aria(STATUS_DENIED, msg))

    if spec.plane is Plane.SHARED_CATALOG:
        if current_tenant_id is not None or membership is not None:
            raise QuerySortingSecurityError(
                "tenant_context_on_shared_catalog",
                DENIAL_MESSAGES["tenant_context_on_shared_catalog"],
            )
        if scopes is not None and spec.required_scope not in scopes:
            return deny("missing_scope")
        msg = f"{spec.title} sort controls ready."
        return AccessDecision(True, None, msg, _aria(STATUS_READY, msg))

    try:
        active_tenant = validate_tenant_id(current_tenant_id)
    except ContractValidationError as exc:
        raise QuerySortingSecurityError("tenant_context_invalid", exc.message) from exc

    if scopes is not None and spec.required_scope not in scopes:
        return deny("missing_scope")
    if not isinstance(membership, Mapping):
        return deny("membership_missing")
    status = membership.get("status", "missing")
    if status not in MEMBERSHIP_STATUSES:
        raise QuerySortingValidationError(
            "invalid_membership", f"unsupported membership status {status!r}"
        )
    if status in {"revoked", "expired", "missing"}:
        return deny(f"membership_{status}")
    if membership.get("tenant_id") != active_tenant:
        return deny("tenant_mismatch")

    msg = f"{spec.title} sort controls ready."
    return AccessDecision(True, None, msg, _aria(STATUS_READY, msg))


# ---------------------------------------------------------------------------
# API-aligned deterministic sorting & keyset cursor pagination
# ---------------------------------------------------------------------------


def _record_id(record: Mapping[str, Any], index: int) -> str:
    raw = record.get("id")
    if raw is None:
        raw = record.get("item_key")
    if not isinstance(raw, str) or not raw.strip():
        raise QuerySortingValidationError(
            "missing_record_id", f"records[{index}] must carry a non-empty string id"
        )
    return raw


def _project_record(resource: str, record: Mapping[str, Any], index: int) -> dict[str, Any]:
    spec = get_resource_spec(resource)
    rec_id = _record_id(record, index)
    projected: dict[str, Any] = {
        "id": rec_id,
        "resource": resource,
        "plane": spec.plane.value,
        "collection": spec.collection,
    }
    if "item_key" in record:
        projected["item_key"] = str(record["item_key"])
    for col in spec.columns:
        val = record.get(col.field)
        if col.value_type == "utc" and isinstance(val, str):
            val = normalize_utc_timestamp(val)
        projected[col.field] = val
    for meta_key in ("source", "provenance_status", "unverified_fields", "compute_opt_in"):
        if meta_key in record and meta_key not in projected:
            val = record[meta_key]
            projected[meta_key] = list(val) if isinstance(val, list) else val
    return projected


def _sort_key_components(
    row: Mapping[str, Any],
    col: SortColumnSpec,
) -> tuple[bool, Any]:
    raw = row.get(col.field)
    if raw is None:
        return (True, None)
    if isinstance(raw, str) and not raw.strip():
        return (True, None)
    if col.value_type == "utc":
        if isinstance(raw, (int, float)) and not isinstance(raw, bool):
            return (False, int(raw))
        return (False, _parse_utc_micros(str(raw)))
    if col.value_type == "number":
        if isinstance(raw, bool) or not isinstance(raw, (int, float)):
            raise QuerySortingValidationError(
                "invalid_sort_value", f"{col.field} must be numeric"
            )
        return (False, float(raw))
    return (False, str(raw).lower())


def sort_records(
    resource: str,
    records: Sequence[Mapping[str, Any]],
    sort_state: ValidatedSortState,
    *,
    active_tenant_id: str | None = None,
) -> list[dict[str, Any]]:
    """Deterministically sort synthetic records with NULLS LAST and ID tie-breaks.

    - Non-null rows are ordered by normalized field value in ``sort_state.order``
      (``asc`` or ``desc``), with equal keys ordered deterministically by
      ``id`` ascending (matching E13 ``query_pagination``).
    - Missing/null values always sort last (``NULLS LAST``) in both ``asc``
      and ``desc``, with equal-null ties also broken by ``id`` ascending.
    """
    spec = get_resource_spec(resource)
    if sort_state.resource != resource:
        raise QuerySortingValidationError(
            "resource_mismatch", "sort state does not match target resource"
        )
    col = spec.column_map()[sort_state.sort]

    projected: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for index, record in enumerate(records):
        if not isinstance(record, Mapping):
            raise QuerySortingValidationError(
                "invalid_record", f"records[{index}] must be an object"
            )
        if spec.plane is Plane.PRIVATE_USER_DEVICE:
            if record.get("tenant_id") != active_tenant_id:
                raise QuerySortingSecurityError(
                    "cross_tenant_record",
                    "record belongs to another tenant and cannot be sorted or rendered",
                )
        else:
            for forbidden in ("tenant_id", "device_id", "serial_number", "unit_serial"):
                if forbidden in record and record[forbidden] is not None:
                    raise QuerySortingSecurityError(
                        "unit_record_in_shared_catalog",
                        "shared catalog records must not carry unit or tenant fields",
                    )
        row = _project_record(resource, record, index)
        if row["id"] in seen_ids:
            raise QuerySortingValidationError(
                "duplicate_record_id", f"duplicate record id {row['id']!r}"
            )
        seen_ids.add(row["id"])
        projected.append(row)

    present: list[dict[str, Any]] = []
    missing: list[dict[str, Any]] = []
    for row in projected:
        is_missing, _ = _sort_key_components(row, col)
        if is_missing:
            missing.append(row)
        else:
            present.append(row)

    present.sort(key=lambda r: r["id"])
    present.sort(
        key=lambda r: _sort_key_components(r, col)[1],
        reverse=(sort_state.order == "desc"),
    )
    missing.sort(key=lambda r: r["id"])
    return present + missing


def cursor_resource_binding(sort_state: ValidatedSortState) -> str:
    """Canonical resource binding embedded inside the signed keyset cursor."""
    return (
        f"{CURSOR_RESOURCE_PREFIX}:{sort_state.resource}:"
        f"sort={sort_state.sort}:"
        f"order={sort_state.order}:"
        f"filter={sort_state.filter_query}:"
        f"q={sort_state.q or ''}:"
        f"page_size={sort_state.page_size}"
    )


def _row_comes_after(
    row: Mapping[str, Any],
    last_key: list[Any],
    col: SortColumnSpec,
    order: str,
) -> bool:
    last_missing, last_val, last_id = last_key
    is_missing, val = _sort_key_components(row, col)
    rec_id = row["id"]
    if is_missing != last_missing:
        return bool(is_missing and not last_missing)
    if is_missing:
        return rec_id > last_id
    if val != last_val:
        return val < last_val if order == "desc" else val > last_val
    return rec_id > last_id


def _classify_cursor_error(exc: ContractValidationError) -> tuple[str, bool, str]:
    text = exc.message.lower()
    if "expired" in text:
        return (
            "stale_cursor",
            True,
            "The page cursor expired; reset to the first page to continue.",
        )
    if "tenant" in text:
        return (
            "cross_tenant_cursor",
            False,
            "The page cursor does not belong to the active tenant.",
        )
    if "resource" in text:
        return (
            "sort_mismatch_cursor",
            True,
            "The page cursor no longer matches the active sort or filters.",
        )
    return (
        "invalid_cursor",
        True,
        "The page cursor is invalid; reset to the first page to continue.",
    )


def paginate_sorted_records(
    resource: str,
    records: Sequence[Mapping[str, Any]],
    sort_state: ValidatedSortState,
    *,
    active_tenant_id: str | None = None,
    cursor: str | None = None,
    cursor_secret: bytes,
    now: int,
    cursor_ttl_seconds: int = DEFAULT_CURSOR_TTL_SECONDS,
) -> dict[str, Any]:
    """Sort and keyset-paginate records, bound to ``(sort, order, filters, tenant)``."""
    spec = get_resource_spec(resource)
    col = spec.column_map()[sort_state.sort]
    ordered = sort_records(
        resource, records, sort_state, active_tenant_id=active_tenant_id
    )
    binding = cursor_resource_binding(sort_state)
    cursor_tenant = (
        active_tenant_id if spec.plane is Plane.PRIVATE_USER_DEVICE else None
    )

    if cursor is not None:
        position = pagination.decode_cursor(
            cursor,
            cursor_secret,
            resource=binding,
            tenant_id=cursor_tenant,
            now=now,
            ttl_seconds=cursor_ttl_seconds,
        )
        try:
            last_key = json.loads(position.last_key)
        except json.JSONDecodeError as exc:
            raise ContractValidationError(
                "UAD_REQ_INVALID_CURSOR", "Invalid cursor: malformed last_key."
            ) from exc
        if not isinstance(last_key, list) or len(last_key) != 3:
            raise ContractValidationError(
                "UAD_REQ_INVALID_CURSOR", "Invalid cursor: malformed last_key."
            )
        ordered = [
            row
            for row in ordered
            if _row_comes_after(row, last_key, col, sort_state.order)
        ]

    page_items = ordered[: sort_state.page_size]
    next_cursor: str | None = None
    if len(ordered) > sort_state.page_size and page_items:
        last = page_items[-1]
        is_missing, val = _sort_key_components(last, col)
        last_key_str = json.dumps(
            [is_missing, val, last["id"]], separators=(",", ":"), ensure_ascii=True
        )
        next_cursor = pagination.encode_cursor(
            pagination.CursorPosition(
                resource=binding,
                tenant_id=cursor_tenant,
                last_key=last_key_str,
                direction="next",
                issued_at=now,
            ),
            cursor_secret,
        )

    return {
        "items": page_items,
        "next_cursor": next_cursor,
        "total_matching": len(records),
        "has_more": next_cursor is not None,
    }


# ---------------------------------------------------------------------------
# WCAG 2.2 AA accessible headers & announcements
# ---------------------------------------------------------------------------


def build_sort_headers(
    resource: str,
    sort_state: ValidatedSortState,
) -> list[dict[str, Any]]:
    """Build accessible column headers with ``aria_sort`` and non-color-only cues."""
    spec = get_resource_spec(resource)
    headers: list[dict[str, Any]] = []
    for col in spec.columns:
        is_active = col.field == sort_state.sort
        aria_sort = (
            ("ascending" if sort_state.order == "asc" else "descending")
            if is_active
            else "none"
        )
        if is_active:
            dir_label, indicator = DIRECTION_INDICATORS[sort_state.order]
            next_order = "desc" if sort_state.order == "asc" else "asc"
            next_label = "descending" if next_order == "desc" else "ascending"
            button_label = (
                f"Sort by {col.label}, currently {dir_label}. "
                f"Activate to sort {next_label}."
            )
        else:
            dir_label, indicator = DIRECTION_INDICATORS["none"]
            next_order = col.default_order
            next_label = "descending" if next_order == "desc" else "ascending"
            button_label = (
                f"Sort by {col.label}, not sorted. "
                f"Activate to sort {next_label}."
            )
        headers.append(
            {
                "field": col.field,
                "label": col.label,
                "role": "columnheader",
                "sortable": col.sortable,
                "active": is_active,
                "aria_sort": aria_sort,
                "direction": sort_state.order if is_active else None,
                "direction_label": dir_label,
                "indicator": indicator,
                "next_order": next_order,
                "button_aria_label": button_label,
                "nulls_rule": col.nulls_rule,
                "tie_breaker": col.tie_breaker,
                "target_size_px": shell_a11y.TARGET_SIZE_PX,
                "non_color_only": True,
            }
        )
    return headers


def sort_announcement(
    resource: str,
    sort_state: ValidatedSortState,
    *,
    status: str = STATUS_READY,
    item_count: int | None = None,
) -> dict[str, Any]:
    """Build polite live-region announcement naming active sort column and direction."""
    spec = get_resource_spec(resource)
    col = spec.column_map()[sort_state.sort]
    dir_word = "ascending" if sort_state.order == "asc" else "descending"
    if status == STATUS_LOADING:
        msg = f"Sorting {spec.title} by {col.label}, {dir_word}."
        return _aria(STATUS_LOADING, msg)
    if status == STATUS_SLOW:
        msg = f"Still loading {spec.title} sorted by {col.label}, {dir_word}."
        return _aria(STATUS_SLOW, msg)
    if status == STATUS_EMPTY:
        msg = f"Sorted {spec.title} by {col.label}, {dir_word}. No matching records."
        return _aria(STATUS_EMPTY, msg)
    if item_count is None:
        msg = f"Sorted {spec.title} by {col.label}, {dir_word}."
    else:
        noun = "record" if item_count == 1 else "records"
        msg = f"Sorted {spec.title} by {col.label}, {dir_word}. {item_count} {noun}."
    return _aria(STATUS_READY, msg)


# ---------------------------------------------------------------------------
# Output & error safety
# ---------------------------------------------------------------------------


def _assert_output_safe(document: Any) -> None:
    leaked = shell_security.find_private_keys(document)
    if leaked:
        raise QuerySortingSecurityError(
            "private_key_in_output", f"rendered output leaks private keys {leaked}"
        )

    def walk_keys(node: Any) -> set[str]:
        found: set[str] = set()
        if isinstance(node, Mapping):
            for key, item in node.items():
                found.add(str(key))
                found.update(walk_keys(item))
        elif isinstance(node, (list, tuple)):
            for item in node:
                found.update(walk_keys(item))
        return found

    forbidden = walk_keys(document) & FORBIDDEN_ACTION_KEYS
    if forbidden:
        raise QuerySortingSecurityError(
            "forbidden_action_key",
            f"passive sorting view must not emit action keys {sorted(forbidden)}",
        )


def _safe_error(
    *,
    http_status: int | None = None,
    code: str | None = None,
    reason: str | None = None,
    recoverable: bool = False,
) -> dict[str, Any]:
    if code is not None:
        spec = ERROR_CATALOG.get(code)
        if spec is None:
            raise QuerySortingSecurityError(
                "unknown_error_code", f"{code!r} is not in ERROR_CATALOG"
            )
        if http_status is not None and spec.http_status != http_status:
            raise QuerySortingSecurityError(
                "ambiguous_error_mapping",
                f"{code} requires {spec.http_status}, got {http_status}",
            )
        return {
            "code": code,
            "http_status": spec.http_status,
            "message": spec.default_message,
            "retryable": spec.retryable,
            "recoverable": recoverable,
            "reason": reason,
        }
    default_code = DEFAULT_STATUS_CODE.get(http_status)
    if default_code is not None:
        spec = ERROR_CATALOG[default_code]
        return {
            "code": default_code,
            "http_status": spec.http_status,
            "message": spec.default_message,
            "retryable": spec.retryable,
            "recoverable": recoverable,
            "reason": reason,
        }
    msg = STATUS_FALLBACK_MESSAGE.get(http_status, GENERIC_ERROR_MESSAGE)
    return {
        "code": None,
        "http_status": http_status,
        "message": msg,
        "retryable": False,
        "recoverable": recoverable,
        "reason": reason,
    }


def build_sort_grid_view(
    *,
    resource: str,
    query_or_params: str | Mapping[str, Any] | None = None,
    records: Sequence[Mapping[str, Any]] = (),
    current_tenant_id: str | None = None,
    membership: Mapping[str, Any] | None = None,
    scopes: frozenset[str] | set[str] | None = None,
    cursor: str | None = None,
    cursor_secret: bytes = b"synthetic-e15-15-sorting-cursor-key-example",
    now: int = 0,
    cursor_ttl_seconds: int = DEFAULT_CURSOR_TTL_SECONDS,
    loading: bool = False,
    elapsed_ms: int = 0,
    http_status: int = 200,
    error_code: str | None = None,
) -> dict[str, Any]:
    """Render a complete, WCAG 2.2 AA and privacy-checked sortable grid document."""
    spec = get_resource_spec(resource)
    sort_state = parse_sort_state(resource, query_or_params)
    decision = evaluate_resource_access(
        resource,
        current_tenant_id=current_tenant_id,
        membership=membership,
        scopes=scopes,
    )

    base: dict[str, Any] = {
        "contract_version": CONTRACT_VERSION,
        "resource": resource,
        "route": {
            "path": spec.route,
            "query": sort_state.to_query(),
            "url": sort_state.to_url(),
            "plane": spec.plane.value,
            "collection": spec.collection,
            "url_safe": True,
        },
        "access": {
            "status": "authorized" if decision.allowed else "denied",
            "code": decision.code,
            "message": decision.message,
            "aria": decision.aria,
        },
        "page": {
            "title": PAGE_TITLE,
            "heading": {"level": 1, "id": PAGE_HEADING_ID, "text": PAGE_TITLE},
            "main_landmark": MAIN_LANDMARK,
            "grid_id": GRID_ID,
        },
        "capabilities": {
            "read_only": True,
            "passive_only": True,
            "compute_opt_in_required": True,
            "actions": [],
        },
        "live_regions": [dict(r) for r in shell_a11y.LIVE_REGIONS],
        "wcag": {
            "landmarks": [dict(lm) for lm in shell_a11y.LANDMARKS],
            "skip_link": dict(shell_a11y.SKIP_LINK),
            "keyboard": list(KEYBOARD),
            "target_size_px": shell_a11y.TARGET_SIZE_PX,
            "breakpoints_px": dict(shell_a11y.BREAKPOINTS_PX),
            "table_semantics": {
                "role": "grid",
                "columnheader_role": "columnheader",
                "sortable_aria_sort": True,
                "non_color_only": True,
            },
        },
    }

    if not decision.allowed:
        base["state"] = STATUS_DENIED
        base["aria_busy"] = False
        base["announcement"] = decision.aria
        base["headers"] = []
        base["items"] = []
        base["pagination"] = {
            "cursor_present": False,
            "next_cursor": None,
            "cursor_in_url": False,
            "page_size": sort_state.page_size,
            "has_more": False,
        }
        base["error"] = _safe_error(http_status=403, code="UAD_AUTH_FORBIDDEN", reason=decision.code)
        _assert_output_safe(base)
        return base

    headers = build_sort_headers(resource, sort_state)
    if loading:
        state = STATUS_SLOW if elapsed_ms >= SLOW_THRESHOLD_MS else STATUS_LOADING
        base["state"] = state
        base["aria_busy"] = True
        base["announcement"] = sort_announcement(resource, sort_state, status=state)
        base["headers"] = headers
        base["items"] = []
        base["pagination"] = {
            "cursor_present": cursor is not None,
            "next_cursor": None,
            "cursor_in_url": False,
            "page_size": sort_state.page_size,
            "has_more": False,
        }
        base["error"] = None
        _assert_output_safe(base)
        return base

    if http_status != 200 or error_code is not None:
        state = STATUS_DENIED if http_status in DENIED_HTTP_STATUSES else STATUS_ERROR
        err = _safe_error(http_status=http_status, code=error_code)
        base["state"] = state
        base["aria_busy"] = False
        base["announcement"] = _aria(state, err["message"])
        base["headers"] = headers
        base["items"] = []
        base["pagination"] = {
            "cursor_present": False,
            "next_cursor": None,
            "cursor_in_url": False,
            "page_size": sort_state.page_size,
            "has_more": False,
        }
        base["error"] = err
        _assert_output_safe(base)
        return base

    try:
        page = paginate_sorted_records(
            resource,
            records,
            sort_state,
            active_tenant_id=(
                current_tenant_id if spec.plane is Plane.PRIVATE_USER_DEVICE else None
            ),
            cursor=cursor,
            cursor_secret=cursor_secret,
            now=now,
            cursor_ttl_seconds=cursor_ttl_seconds,
        )
    except ContractValidationError as exc:
        reason_code, recoverable, msg = _classify_cursor_error(exc)
        base["state"] = STATUS_ERROR
        base["aria_busy"] = False
        base["announcement"] = _aria(STATUS_ERROR, msg)
        base["headers"] = headers
        base["items"] = []
        base["pagination"] = {
            "cursor_present": True,
            "next_cursor": None,
            "cursor_in_url": False,
            "page_size": sort_state.page_size,
            "has_more": False,
        }
        base["error"] = _safe_error(
            http_status=400,
            code="UAD_REQ_INVALID_CURSOR",
            reason=reason_code,
            recoverable=recoverable,
        )
        _assert_output_safe(base)
        return base

    items = page["items"]
    state = STATUS_READY if items else STATUS_EMPTY
    base["state"] = state
    base["aria_busy"] = False
    base["announcement"] = sort_announcement(
        resource, sort_state, status=state, item_count=len(items)
    )
    base["headers"] = headers
    base["items"] = items
    base["pagination"] = {
        "cursor_present": cursor is not None,
        "next_cursor": page["next_cursor"],
        "cursor_in_url": False,
        "page_size": sort_state.page_size,
        "has_more": page["has_more"],
        "total_matching": page["total_matching"],
    }
    base["error"] = None
    _assert_output_safe(base)
    return base


# ---------------------------------------------------------------------------
# Stateful controller: stable cursor resets & slow consecutive sort requests
# ---------------------------------------------------------------------------


@dataclass
class InFlightSortRequest:
    """Tracks one dispatched asynchronous sort or page request."""

    request_seq: int
    tenant_epoch: int
    tenant_id: str | None
    resource: str
    sort: str
    order: str
    cursor: str | None
    started_at_ms: int
    cancelled: bool = False
    cancel_reason: str | None = None
    completed: bool = False


@dataclass(frozen=True)
class SortHistoryEntry:
    """URL-safe browser history entry (never carries cursors or tenant IDs)."""

    resource: str
    url: str
    sort: str
    order: str
    tenant_epoch: int


class SortGridController:
    """Stateful dashboard sort controller with stable cursor resets and request fencing."""

    def __init__(
        self,
        *,
        resource: str = "inventory_devices",
        tenant_id: str | None = None,
        membership: Mapping[str, Any] | None = None,
        scopes: frozenset[str] | set[str] | None = None,
        initial_query: str | Mapping[str, Any] | None = None,
        slow_threshold_ms: int = SLOW_THRESHOLD_MS,
    ) -> None:
        spec = get_resource_spec(resource)
        self.resource = resource
        self.tenant_id = tenant_id
        self.membership = dict(membership) if membership is not None else None
        self.scopes = frozenset(scopes) if scopes is not None else None
        self.slow_threshold_ms = slow_threshold_ms

        self.sort_state = parse_sort_state(resource, initial_query)
        self.cursor: str | None = None
        self.next_cursor: str | None = None
        self.cursor_reset_count: int = 0
        self.last_cursor_reset: bool = False

        self.tenant_epoch: int = 1
        self.request_seq: int = 0
        self.status: str = STATUS_IDLE
        self.items: tuple[dict[str, Any], ...] = ()
        self.error: dict[str, Any] | None = None
        self.in_flight: dict[int, InFlightSortRequest] = {}
        self.dispatched_requests: list[dict[str, Any]] = []
        self.discarded_responses: list[dict[str, Any]] = []
        self._private_cache: dict[str, dict[str, Any]] = {}

        self._history: list[SortHistoryEntry] = [
            SortHistoryEntry(
                resource=self.resource,
                url=self.sort_state.to_url(),
                sort=self.sort_state.sort,
                order=self.sort_state.order,
                tenant_epoch=self.tenant_epoch,
            )
        ]
        self._history_index: int = 0

        self.last_access = self._authorize(
            self.resource,
            tenant_id=tenant_id if spec.plane is Plane.PRIVATE_USER_DEVICE else None,
            membership=self.membership if spec.plane is Plane.PRIVATE_USER_DEVICE else None,
        )
        if not self.last_access.allowed:
            self.status = STATUS_DENIED
            self.error = _safe_error(
                http_status=403,
                code="UAD_AUTH_FORBIDDEN",
                reason=self.last_access.code,
            )

    def _authorize(
        self,
        resource: str,
        *,
        tenant_id: str | None = None,
        membership: Mapping[str, Any] | None = None,
    ) -> AccessDecision:
        spec = get_resource_spec(resource)
        if spec.plane is Plane.SHARED_CATALOG:
            return evaluate_resource_access(
                resource,
                current_tenant_id=None,
                membership=None,
                scopes=self.scopes,
            )
        return evaluate_resource_access(
            resource,
            current_tenant_id=self.tenant_id if tenant_id is None else tenant_id,
            membership=self.membership if membership is None else membership,
            scopes=self.scopes,
        )

    def _cancel_in_flight(self, reason: str) -> None:
        for req in self.in_flight.values():
            if not req.completed and not req.cancelled:
                req.cancelled = True
                req.cancel_reason = reason

    def _push_history(self, state: ValidatedSortState) -> None:
        entry = SortHistoryEntry(
            resource=state.resource,
            url=state.to_url(),
            sort=state.sort,
            order=state.order,
            tenant_epoch=self.tenant_epoch,
        )
        cur = self._history[self._history_index]
        if cur == entry:
            return
        del self._history[self._history_index + 1 :]
        self._history.append(entry)
        if len(self._history) > MAX_HISTORY_ENTRIES:
            self._history = self._history[-MAX_HISTORY_ENTRIES:]
        self._history_index = len(self._history) - 1

    def _dispatch_request(self, *, now_ms: int) -> dict[str, Any] | None:
        spec = get_resource_spec(self.resource)
        self.last_access = self._authorize(self.resource)
        self.request_seq += 1
        self._cancel_in_flight("superseded_by_newer_sort")

        if not self.last_access.allowed:
            self.cursor = None
            self.next_cursor = None
            self.items = ()
            self.status = STATUS_DENIED
            self.error = _safe_error(
                http_status=403,
                code="UAD_AUTH_FORBIDDEN",
                reason=self.last_access.code,
            )
            return None

        req = InFlightSortRequest(
            request_seq=self.request_seq,
            tenant_epoch=self.tenant_epoch,
            tenant_id=self.tenant_id if spec.plane is Plane.PRIVATE_USER_DEVICE else None,
            resource=self.resource,
            sort=self.sort_state.sort,
            order=self.sort_state.order,
            cursor=self.cursor,
            started_at_ms=now_ms,
        )
        self.in_flight[req.request_seq] = req
        dispatched = {
            "request_seq": req.request_seq,
            "tenant_epoch": req.tenant_epoch,
            "tenant_id": req.tenant_id,
            "resource": req.resource,
            "sort": req.sort,
            "order": req.order,
            "cursor": req.cursor,
            "started_at_ms": now_ms,
        }
        self.dispatched_requests.append(dispatched)
        self.status = STATUS_LOADING
        self.error = None
        return dispatched

    def set_cursor(self, cursor: str | None) -> None:
        """Store active pagination cursor in shell memory (never in URL)."""
        self.cursor = cursor

    def apply_sort(
        self,
        sort: str,
        order: str | None = None,
        *,
        now_ms: int = 0,
        preserve_on_noop: bool = True,
    ) -> dict[str, Any]:
        """Apply an allowlisted sort column/direction, resetting cursor on any change."""
        new_state = self.sort_state.with_sort(sort, order)
        changed = (new_state.sort, new_state.order) != (
            self.sort_state.sort,
            self.sort_state.order,
        )
        if not changed and preserve_on_noop:
            self.last_cursor_reset = False
            return self.document()

        self.sort_state = new_state
        if self.cursor is not None or self.next_cursor is not None or changed:
            self.cursor = None
            self.next_cursor = None
            self.cursor_reset_count += 1
            self.last_cursor_reset = True
        self._push_history(new_state)
        self._dispatch_request(now_ms=now_ms)
        return self.document()

    def toggle_column(self, field: str, *, now_ms: int = 0) -> dict[str, Any]:
        """Activate a column header or toggle its direction, resetting cursor."""
        new_state = self.sort_state.toggle_column(field)
        return self.apply_sort(
            new_state.sort,
            new_state.order,
            now_ms=now_ms,
            preserve_on_noop=False,
        )

    def reset_sort(self, *, now_ms: int = 0) -> dict[str, Any]:
        """Reset sort field and direction to resource defaults, clearing cursor."""
        default_state = self.sort_state.reset_to_default()
        return self.apply_sort(
            default_state.sort,
            default_state.order,
            now_ms=now_ms,
            preserve_on_noop=True,
        )

    def request_page(self, cursor: str, *, now_ms: int = 0) -> dict[str, Any]:
        """Dispatch a paginated sort request using an active in-memory cursor."""
        if not isinstance(cursor, str) or not cursor:
            raise QuerySortingValidationError("invalid_cursor", "cursor must be non-empty")
        self.cursor = cursor
        self.last_cursor_reset = False
        self._dispatch_request(now_ms=now_ms)
        return self.document()

    def tick(self, now_ms: int) -> dict[str, Any]:
        """Transition active loading sort requests to slow after ``slow_threshold_ms``."""
        if self.status == STATUS_LOADING:
            active = self.in_flight.get(self.request_seq)
            if active is not None and not active.cancelled and not active.completed:
                if now_ms - active.started_at_ms >= self.slow_threshold_ms:
                    self.status = STATUS_SLOW
        return self.document()

    def receive_response(
        self,
        response: Mapping[str, Any],
        *,
        now_ms: int = 0,
    ) -> dict[str, Any]:
        """Apply an asynchronous sort response only if epoch, tenant, seq, and sort match."""
        resp_seq = response.get("request_seq")
        resp_epoch = response.get("tenant_epoch")
        resp_tenant = response.get("tenant_id")
        resp_resource = response.get("resource")
        resp_sort = response.get("sort")
        resp_order = response.get("order")

        def discard(disposition: str, reason: str) -> dict[str, Any]:
            self.discarded_responses.append(
                {
                    "request_seq": resp_seq,
                    "tenant_epoch": resp_epoch,
                    "resource": resp_resource,
                    "sort": resp_sort,
                    "order": resp_order,
                    "disposition": disposition,
                    "reason": reason,
                    "received_at_ms": now_ms,
                }
            )
            return self.document()

        spec = get_resource_spec(self.resource)
        if resp_epoch != self.tenant_epoch:
            return discard("discarded_prior_tenant", "tenant_epoch_mismatch")
        if spec.plane is Plane.PRIVATE_USER_DEVICE and resp_tenant != self.tenant_id:
            return discard("discarded_prior_tenant", "tenant_id_mismatch")

        req = self.in_flight.get(resp_seq) if isinstance(resp_seq, int) else None
        if (
            req is None
            or req.cancelled
            or resp_seq != self.request_seq
            or resp_resource != self.resource
            or resp_sort != self.sort_state.sort
            or resp_order != self.sort_state.order
        ):
            return discard("discarded_stale_sort_response", "superseded_or_cancelled")

        req.completed = True
        self.last_access = self._authorize(self.resource)
        if not self.last_access.allowed:
            self.items = ()
            self.cursor = None
            self.next_cursor = None
            self.status = STATUS_DENIED
            self.error = _safe_error(
                http_status=403,
                code="UAD_AUTH_FORBIDDEN",
                reason=self.last_access.code,
            )
            return self.document()

        http_status = int(response.get("http_status", 200))
        code = response.get("code")
        if http_status != 200:
            self.items = ()
            self.next_cursor = None
            self.status = (
                STATUS_DENIED if http_status in DENIED_HTTP_STATUSES else STATUS_ERROR
            )
            self.error = _safe_error(
                http_status=http_status,
                code=code,
                reason=response.get("reason"),
            )
            return self.document()

        raw_items = response.get("items", [])
        if not isinstance(raw_items, list):
            self.items = ()
            self.next_cursor = None
            self.status = STATUS_ERROR
            self.error = _safe_error(
                http_status=500, code="UAD_INTERNAL", reason="malformed_items"
            )
            return self.document()

        # Verify tenant & plane integrity on incoming items before accepting.
        ordered_items = sort_records(
            self.resource,
            raw_items,
            self.sort_state,
            active_tenant_id=(
                self.tenant_id if spec.plane is Plane.PRIVATE_USER_DEVICE else None
            ),
        )
        self.items = tuple(ordered_items)
        next_cur = response.get("next_cursor")
        self.next_cursor = str(next_cur) if isinstance(next_cur, str) and next_cur else None
        self.status = STATUS_READY if self.items else STATUS_EMPTY
        self.error = None
        return self.document()

    def swap_tenant(
        self,
        new_tenant_id: str,
        *,
        membership: Mapping[str, Any] | None = None,
        scopes: frozenset[str] | set[str] | None = None,
        now_ms: int = 0,
    ) -> dict[str, Any]:
        """Switch session tenant: bump epoch, purge cache/cursor/items, cancel in-flight."""
        validated = validate_tenant_id(new_tenant_id)
        self.tenant_epoch += 1
        self.request_seq += 1
        self._cancel_in_flight("tenant_switched")
        self._private_cache.clear()
        self.cursor = None
        self.next_cursor = None
        self.last_cursor_reset = True
        self.cursor_reset_count += 1
        self.items = ()
        self.tenant_id = validated
        if membership is not None:
            self.membership = dict(membership)
        if scopes is not None:
            self.scopes = frozenset(scopes)
        self.last_access = self._authorize(self.resource)
        if not self.last_access.allowed:
            self.status = STATUS_DENIED
            self.error = _safe_error(
                http_status=403,
                code="UAD_AUTH_FORBIDDEN",
                reason=self.last_access.code,
            )
        else:
            self.status = STATUS_IDLE
            self.error = None
        return self.document()

    def navigate_back(self) -> dict[str, Any]:
        """Restore prior URL-safe sort state and reset cursor."""
        if self._history_index <= 0:
            raise QuerySortingValidationError(
                "no_previous_history", "cannot navigate back"
            )
        self._history_index -= 1
        entry = self._history[self._history_index]
        self.resource = entry.resource
        self.sort_state = parse_sort_url(entry.url)
        self.cursor = None
        self.next_cursor = None
        self.last_cursor_reset = True
        self.cursor_reset_count += 1
        self._cancel_in_flight("history_back")
        self.request_seq += 1
        self.last_access = self._authorize(self.resource)
        if not self.last_access.allowed or entry.tenant_epoch != self.tenant_epoch:
            self.items = ()
            if not self.last_access.allowed:
                self.status = STATUS_DENIED
                self.error = _safe_error(
                    http_status=403,
                    code="UAD_AUTH_FORBIDDEN",
                    reason=self.last_access.code,
                )
            else:
                self.status = STATUS_IDLE
                self.error = None
        else:
            self.status = STATUS_IDLE
            self.error = None
        return self.document()

    def document(self) -> dict[str, Any]:
        """Return the current URL-safe, accessibility-complete grid view state."""
        spec = get_resource_spec(self.resource)
        headers = build_sort_headers(self.resource, self.sort_state) if self.last_access.allowed else []
        if self.status == STATUS_DENIED:
            announcement = self.last_access.aria if not self.last_access.allowed else _aria(
                STATUS_DENIED, self.error["message"] if self.error else "Access denied."
            )
        elif self.status == STATUS_ERROR and self.error is not None:
            announcement = _aria(STATUS_ERROR, self.error["message"])
        elif self.status in {STATUS_LOADING, STATUS_SLOW, STATUS_EMPTY, STATUS_READY}:
            announcement = sort_announcement(
                self.resource,
                self.sort_state,
                status=self.status,
                item_count=len(self.items) if self.status in {STATUS_READY, STATUS_EMPTY} else None,
            )
        else:
            announcement = sort_announcement(self.resource, self.sort_state, status=STATUS_READY)

        doc = {
            "contract_version": CONTRACT_VERSION,
            "resource": self.resource,
            "route": {
                "path": spec.route,
                "query": self.sort_state.to_query(),
                "url": self.sort_state.to_url(),
                "plane": spec.plane.value,
                "collection": spec.collection,
                "url_safe": True,
            },
            "state": self.status,
            "aria_busy": self.status in BUSY_STATUSES,
            "request_seq": self.request_seq,
            "tenant_epoch": self.tenant_epoch,
            "access": {
                "status": "authorized" if self.last_access.allowed else "denied",
                "code": self.last_access.code,
                "message": self.last_access.message,
                "aria": self.last_access.aria,
            },
            "capabilities": {
                "read_only": True,
                "passive_only": True,
                "compute_opt_in_required": True,
                "actions": [],
            },
            "headers": headers,
            "items": [dict(item) for item in self.items],
            "pagination": {
                "cursor_present": self.cursor is not None,
                "next_cursor": self.next_cursor,
                "cursor_in_url": False,
                "cursor_reset": self.last_cursor_reset,
                "cursor_reset_count": self.cursor_reset_count,
                "page_size": self.sort_state.page_size,
                "has_more": self.next_cursor is not None,
            },
            "announcement": announcement,
            "error": dict(self.error) if self.error is not None else None,
            "discarded_count": len(self.discarded_responses),
        }
        _assert_output_safe(doc)
        return doc


# ---------------------------------------------------------------------------
# Markdown table generators & fixture loader (for doc sync & offline tests)
# ---------------------------------------------------------------------------


def load_fixture(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("synthetic") is not True:
        raise QuerySortingValidationError(
            "non_synthetic_fixture", "fixture must carry synthetic=true"
        )
    return data


def render_resource_table() -> str:
    lines = [
        "| resource | route | plane | collection | required scope | default sort |",
        "|---|---|---|---|---|---|",
    ]
    for spec in RESOURCE_SORT_SPECS.values():
        lines.append(
            f"| `{spec.resource}` | `{spec.route}` | {spec.plane.value} | "
            f"`{spec.collection}` | `{spec.required_scope}` | "
            f"`{spec.default_sort}:{spec.default_order}` |"
        )
    return "\n".join(lines)


def render_sort_table() -> str:
    lines = [
        "| resource | column | type | default order | nulls | tie breaker |",
        "|---|---|---|---|---|---|",
    ]
    for spec in RESOURCE_SORT_SPECS.values():
        for col in spec.columns:
            lines.append(
                f"| `{spec.resource}` | `{col.field}` | `{col.value_type}` | "
                f"`{col.default_order}` | `{col.nulls_rule}` | `{col.tie_breaker}` |"
            )
    return "\n".join(lines)


def render_boundary_table() -> str:
    rows = [
        ("loading", "loading=True, elapsed_ms=400", "loading", "polite", "True"),
        ("slow", "loading=True, elapsed_ms=1500", "slow", "polite", "True"),
        ("ready", "http_status=200, item_count=1", "ready", "polite", "False"),
        ("empty", "http_status=200, item_count=0", "empty", "polite", "False"),
        ("denied-403", "membership=revoked / missing scope", "denied", "assertive", "False"),
        ("error-cursor", "http_status=400, code=UAD_REQ_INVALID_CURSOR", "error", "assertive", "False"),
        ("error-503", "http_status=503, code=UAD_DEPENDENCY_UNAVAILABLE", "error", "assertive", "False"),
    ]
    lines = [
        "| state | input | boundary | politeness | aria_busy |",
        "|---|---|---|---|---|",
    ]
    for state, inp, boundary, politeness, busy in rows:
        lines.append(f"| `{state}` | {inp} | {boundary} | {politeness} | {busy} |")
    return "\n".join(lines)
