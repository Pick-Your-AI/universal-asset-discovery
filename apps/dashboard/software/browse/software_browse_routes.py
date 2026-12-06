"""URL-safe routing and public query state for software catalog browsing.

Stdlib only (Python 3.12+). The browse surface is on the shared catalog plane:
tenant context is rejected, and tenant, device, unit and serial values are never
accepted in the path or query.

Products, releases and packages are addressed by opaque, stable handles
(``swp_``/``swr_``/``pkg_`` + 16 hex characters). Query state is public
taxonomy only: ``platform`` and ``package_type``. Pagination cursors stay in
shell memory.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
import re
from urllib.parse import parse_qsl, quote, urlencode

from services.api.architecture.contracts import Plane

from apps.dashboard.architecture.shell import dashboard_security as shell_security

BASE_PATH = "/catalog/software"
PRODUCT_PREFIX = BASE_PATH + "/products/"
RELEASE_PREFIX = BASE_PATH + "/releases/"
PACKAGE_PREFIX = BASE_PATH + "/packages/"
PRODUCT_HANDLE_PATTERN = re.compile(r"^swp_[0-9a-f]{16}$")
RELEASE_HANDLE_PATTERN = re.compile(r"^swr_[0-9a-f]{16}$")
PACKAGE_HANDLE_PATTERN = re.compile(r"^pkg_[0-9a-f]{16}$")
ALLOWED_QUERY_KEYS = frozenset({"platform", "package_type"})
QUERY_KEYS_BY_ROUTE = {
    "software-index": frozenset(),
    "product-detail": frozenset(),
    "release-detail": ALLOWED_QUERY_KEYS,
    "package-detail": frozenset(),
}
PLATFORM_VALUES = frozenset({"any", "linux", "macos", "windows"})
PACKAGE_TYPES = frozenset({"deb", "rpm", "pypi", "npm", "nuget", "generic"})
MAX_QUERY_VALUE_LENGTH = 200


class SoftwareBrowseContractError(ValueError):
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
        "software-index", BASE_PATH, Plane.SHARED_CATALOG, "Software catalog"
    ),
    BrowseRouteSpec(
        "product-detail",
        PRODUCT_PREFIX + "{product_handle}",
        Plane.SHARED_CATALOG,
        "Software product",
    ),
    BrowseRouteSpec(
        "release-detail",
        RELEASE_PREFIX + "{release_handle}",
        Plane.SHARED_CATALOG,
        "Software release",
    ),
    BrowseRouteSpec(
        "package-detail",
        PACKAGE_PREFIX + "{package_handle}",
        Plane.SHARED_CATALOG,
        "Software package",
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
        raise SoftwareBrowseContractError("handle input must be a non-empty string")
    return prefix + hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


def product_handle(product_id: str) -> str:
    """Stable opaque handle for a software product ID."""
    return _handle("swp_", product_id)


def release_handle(release_id: str) -> str:
    """Stable opaque handle for a software release ID."""
    return _handle("swr_", release_id)


def package_handle(purl: str) -> str:
    """Stable opaque handle for a canonical PURL."""
    return _handle("pkg_", purl)


def _normalize_path(path: str) -> str:
    if (
        not isinstance(path, str)
        or not path.startswith("/")
        or "://" in path
        or "#" in path
        or any(char.isspace() for char in path)
    ):
        raise SoftwareBrowseContractError("path must be absolute without whitespace")
    path = path.split("?", 1)[0]
    if any(segment in {".", ".."} for segment in path.split("/")):
        raise SoftwareBrowseContractError("path traversal is not allowed")
    return path.rstrip("/") or "/"


def _handle_from(segment: str, pattern: re.Pattern[str], label: str) -> str:
    if shell_security.private_value_kind(segment) is not None:
        raise shell_security.ShellSecurityError(
            "private_value_in_url", f"{label} handle looks like a private identifier"
        )
    if not pattern.fullmatch(segment):
        raise SoftwareBrowseContractError(
            f"{label} handle is not an opaque catalog handle"
        )
    return segment


def match_browse_route(path: str) -> BrowseMatch | None:
    """Match an index, product, release or package browse path."""
    normalized = _normalize_path(path)
    if normalized == BASE_PATH:
        return BrowseMatch(ROUTE_SPECS[0], None, normalized)
    for prefix, pattern, label, route in (
        (PRODUCT_PREFIX, PRODUCT_HANDLE_PATTERN, "product", ROUTE_SPECS[1]),
        (RELEASE_PREFIX, RELEASE_HANDLE_PATTERN, "release", ROUTE_SPECS[2]),
        (PACKAGE_PREFIX, PACKAGE_HANDLE_PATTERN, "package", ROUTE_SPECS[3]),
    ):
        if normalized.startswith(prefix):
            remainder = normalized[len(prefix) :]
            if "/" in remainder:
                raise SoftwareBrowseContractError(
                    f"{label} route takes exactly one handle"
                )
            handle = _handle_from(remainder, pattern, label)
            return BrowseMatch(route, handle, normalized)
    return None


def assert_shared_plane(route: BrowseRouteSpec, tenant_id: str | None) -> None:
    """Apply the E15-01 tenant rule to a shared catalog browse route."""
    if route.plane is not Plane.SHARED_CATALOG:
        raise SoftwareBrowseContractError("browse routes are shared catalog only")
    if tenant_id is not None:
        raise shell_security.ShellSecurityError(
            "tenant_context_on_shared_catalog",
            "shared catalog routes must not carry tenant context",
        )


def parse_browse_query(
    query: str | None, *, route_name: str = "release-detail"
) -> dict[str, str]:
    """Parse public query state for one route; private or unknown keys are rejected."""
    if route_name not in QUERY_KEYS_BY_ROUTE:
        raise SoftwareBrowseContractError(f"unknown route {route_name!r}")
    allowed = QUERY_KEYS_BY_ROUTE[route_name]
    if query is None:
        return {}
    if not isinstance(query, str):
        raise SoftwareBrowseContractError("query must be a string")
    text = query[1:] if query.startswith("?") else query
    values: dict[str, str] = {}
    for key, value in parse_qsl(text, keep_blank_values=True, strict_parsing=False):
        if key in values:
            raise SoftwareBrowseContractError(f"duplicate query parameter {key!r}")
        normalized = shell_security.normalize_key(key)
        if normalized in shell_security.FORBIDDEN_PRIVATE_KEYS or any(
            token in normalized
            for token in ("tenant", "device", "serial", "udid", "hostname", "install")
        ):
            raise shell_security.ShellSecurityError(
                "private_value_in_url", f"{key!r} is not allowed in URL state"
            )
        if key not in allowed:
            raise SoftwareBrowseContractError(
                f"query parameter {key!r} is not allowed on this route"
            )
        if not value or len(value) > MAX_QUERY_VALUE_LENGTH:
            raise SoftwareBrowseContractError(
                f"{key} must be 1..{MAX_QUERY_VALUE_LENGTH} characters"
            )
        if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
            raise SoftwareBrowseContractError(f"{key} contains a control character")
        if shell_security.private_value_kind(value) is not None:
            raise shell_security.ShellSecurityError(
                "private_value_in_url", f"{key} looks like a private identifier"
            )
        values[key] = value
    if "platform" in values and values["platform"] not in PLATFORM_VALUES:
        raise SoftwareBrowseContractError("platform is not a supported platform value")
    if "package_type" in values and values["package_type"] not in PACKAGE_TYPES:
        raise SoftwareBrowseContractError("package_type is not a supported PURL type")
    return values


def build_browse_query(
    platform: str | None = None, package_type: str | None = None
) -> str:
    """Canonical public query string; the cursor is deliberately absent."""
    pairs = []
    if package_type is not None:
        if package_type not in PACKAGE_TYPES:
            raise SoftwareBrowseContractError(
                "package_type is not a supported PURL type"
            )
        pairs.append(("package_type", package_type))
    if platform is not None:
        if platform not in PLATFORM_VALUES:
            raise SoftwareBrowseContractError(
                "platform is not a supported platform value"
            )
        pairs.append(("platform", platform))
    return urlencode(pairs, quote_via=quote)


def render_route_table() -> str:
    """Render the browse route table as Markdown."""
    lines = [
        "| route | path | plane | tenant context | query state |",
        "|---|---|---|---|---|",
    ]
    for route in ROUTE_SPECS:
        allowed = QUERY_KEYS_BY_ROUTE[route.name]
        query = ", ".join(f"`{key}`" for key in sorted(allowed)) if allowed else "none"
        lines.append(
            f"| `{route.name}` | `{route.template}` | {route.plane.value} | forbidden | {query} |"
        )
    return "\n".join(lines)
