"""URL-safe routing and public query state for hardware catalog browsing.

Stdlib only (Python 3.12+). The browse surface is on the shared catalog plane:
tenant context is rejected by the E15-01 shell rule, and tenant, device and
serial values are never accepted in the path or query.

Products and revisions are addressed by opaque, stable handles derived from
their catalog IDs (``prd_``/``rev_`` + 16 hex characters), so the URL carries no
raw identifier and no slash-bearing catalog ID. Query state is limited to the
public catalog taxonomy (``category``); pagination cursors stay in shell memory.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
import re
from urllib.parse import parse_qsl, quote, urlencode

from services.api.architecture.contracts import Plane

from apps.dashboard.architecture.shell import dashboard_security as shell_security

BASE_PATH = "/catalog/hardware"
PRODUCT_PREFIX = BASE_PATH + "/products/"
REVISION_PREFIX = BASE_PATH + "/revisions/"
PRODUCT_HANDLE_PATTERN = re.compile(r"^prd_[0-9a-f]{16}$")
REVISION_HANDLE_PATTERN = re.compile(r"^rev_[0-9a-f]{16}$")
ALLOWED_QUERY_KEYS = frozenset({"category"})
CATEGORY_VALUES = frozenset(
    {"cpu", "gpu", "memory", "storage", "motherboard", "network", "other"}
)
MAX_QUERY_VALUE_LENGTH = 200


class HardwareBrowseContractError(ValueError):
    """Raised when a browse route or query violates the contract."""


@dataclass(frozen=True)
class BrowseRouteSpec:
    """One browse route on the shared catalog plane."""

    name: str
    template: str
    plane: Plane
    title: str


ROUTE_SPECS: tuple[BrowseRouteSpec, ...] = (
    BrowseRouteSpec(
        "hardware-index", BASE_PATH, Plane.SHARED_CATALOG, "Hardware catalog"
    ),
    BrowseRouteSpec(
        "product-detail",
        PRODUCT_PREFIX + "{product_handle}",
        Plane.SHARED_CATALOG,
        "Hardware product",
    ),
    BrowseRouteSpec(
        "revision-detail",
        REVISION_PREFIX + "{revision_handle}",
        Plane.SHARED_CATALOG,
        "Hardware revision",
    ),
)


@dataclass(frozen=True)
class BrowseMatch:
    """A matched browse route with its opaque handle."""

    route: BrowseRouteSpec
    handle: str | None
    path: str


def _handle(prefix: str, value: str) -> str:
    if not isinstance(value, str) or not value:
        raise HardwareBrowseContractError("handle input must be a non-empty string")
    return prefix + hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


def product_handle(product_id: str) -> str:
    """Stable opaque handle for a catalog product ID."""
    return _handle("prd_", product_id)


def revision_handle(revision_id: str) -> str:
    """Stable opaque handle for a catalog revision ID."""
    return _handle("rev_", revision_id)


def _normalize_path(path: str) -> str:
    if (
        not isinstance(path, str)
        or not path.startswith("/")
        or "://" in path
        or "#" in path
        or any(char.isspace() for char in path)
    ):
        raise HardwareBrowseContractError("path must be absolute without whitespace")
    path = path.split("?", 1)[0]
    if any(segment in {".", ".."} for segment in path.split("/")):
        raise HardwareBrowseContractError("path traversal is not allowed")
    return path.rstrip("/") or "/"


def _handle_from(segment: str, pattern: re.Pattern[str], label: str) -> str:
    if shell_security.private_value_kind(segment) is not None:
        raise shell_security.ShellSecurityError(
            "private_value_in_url", f"{label} handle looks like a private identifier"
        )
    if not pattern.fullmatch(segment):
        raise HardwareBrowseContractError(
            f"{label} handle is not an opaque catalog handle"
        )
    return segment


def match_browse_route(path: str) -> BrowseMatch | None:
    """Match an index, product or revision browse path."""
    normalized = _normalize_path(path)
    if normalized == BASE_PATH:
        return BrowseMatch(ROUTE_SPECS[0], None, normalized)
    if normalized.startswith(PRODUCT_PREFIX):
        remainder = normalized[len(PRODUCT_PREFIX) :]
        if "/" in remainder:
            raise HardwareBrowseContractError("product route takes exactly one handle")
        handle = _handle_from(remainder, PRODUCT_HANDLE_PATTERN, "product")
        return BrowseMatch(ROUTE_SPECS[1], handle, normalized)
    if normalized.startswith(REVISION_PREFIX):
        remainder = normalized[len(REVISION_PREFIX) :]
        if "/" in remainder:
            raise HardwareBrowseContractError("revision route takes exactly one handle")
        handle = _handle_from(remainder, REVISION_HANDLE_PATTERN, "revision")
        return BrowseMatch(ROUTE_SPECS[2], handle, normalized)
    return None


def assert_shared_plane(route: BrowseRouteSpec, tenant_id: str | None) -> None:
    """Apply the E15-01 tenant rule to a shared catalog browse route."""
    if route.plane is not Plane.SHARED_CATALOG:
        raise HardwareBrowseContractError("browse routes are shared catalog only")
    if tenant_id is not None:
        raise shell_security.ShellSecurityError(
            "tenant_context_on_shared_catalog",
            "shared catalog routes must not carry tenant context",
        )


def parse_browse_query(query: str | None) -> dict[str, str]:
    """Parse the public browse query state; private or unknown keys are rejected."""
    if query is None:
        return {}
    if not isinstance(query, str):
        raise HardwareBrowseContractError("query must be a string")
    text = query[1:] if query.startswith("?") else query
    values: dict[str, str] = {}
    for key, value in parse_qsl(text, keep_blank_values=True, strict_parsing=False):
        if key in values:
            raise HardwareBrowseContractError(f"duplicate query parameter {key!r}")
        normalized = shell_security.normalize_key(key)
        if normalized in shell_security.FORBIDDEN_PRIVATE_KEYS or any(
            token in normalized
            for token in ("tenant", "device", "serial", "udid", "hostname")
        ):
            raise shell_security.ShellSecurityError(
                "private_value_in_url", f"{key!r} is not allowed in URL state"
            )
        if key not in ALLOWED_QUERY_KEYS:
            raise HardwareBrowseContractError(f"unknown query parameter {key!r}")
        if not value or len(value) > MAX_QUERY_VALUE_LENGTH:
            raise HardwareBrowseContractError(
                f"{key} must be 1..{MAX_QUERY_VALUE_LENGTH} characters"
            )
        if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
            raise HardwareBrowseContractError(f"{key} contains a control character")
        if shell_security.private_value_kind(value) is not None:
            raise shell_security.ShellSecurityError(
                "private_value_in_url", f"{key} looks like a private identifier"
            )
        values[key] = value
    if "category" in values and values["category"] not in CATEGORY_VALUES:
        raise HardwareBrowseContractError("category is not in the catalog taxonomy")
    return values


def build_browse_query(category: str | None = None) -> str:
    """Canonical public query string; the cursor is deliberately absent."""
    if category is None:
        return ""
    if category not in CATEGORY_VALUES:
        raise HardwareBrowseContractError("category is not in the catalog taxonomy")
    return urlencode({"category": category}, quote_via=quote)


def render_route_table() -> str:
    """Render the browse route table as Markdown."""
    lines = [
        "| route | path | plane | tenant context | query state |",
        "|---|---|---|---|---|",
    ]
    for route in ROUTE_SPECS:
        query = (
            "`category` (public taxonomy)" if route.name == "hardware-index" else "none"
        )
        lines.append(
            f"| `{route.name}` | `{route.template}` | {route.plane.value} | forbidden | {query} |"
        )
    return "\n".join(lines)
