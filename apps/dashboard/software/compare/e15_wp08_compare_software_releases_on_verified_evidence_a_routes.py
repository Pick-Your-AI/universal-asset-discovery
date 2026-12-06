"""URL-safe routing and public query state for software release comparison.

Stdlib only (Python 3.12+). The compare surface lives on the shared catalog
plane: tenant context is rejected, and tenant, device, unit and serial values
are never accepted in the path or query.

Software releases are addressed exclusively by opaque, stable handles
(``swr_`` + 16 hex characters of SHA-256 over the catalog release ID). Query
state is public taxonomy and handle selection only: ``left``, ``right``,
``platform`` and ``package_type``. Pagination cursors stay in shell memory.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
import re
from urllib.parse import parse_qsl, quote, urlencode

from services.api.architecture.contracts import Plane

from apps.dashboard.architecture.shell import dashboard_security as shell_security

BASE_PATH = "/catalog/software/compare"
PAIR_PREFIX = BASE_PATH + "/"
RELEASE_HANDLE_PATTERN = re.compile(r"^swr_[0-9a-f]{16}$")
PLATFORM_VALUES = frozenset({"any", "linux", "macos", "windows"})
PACKAGE_TYPES = frozenset({"deb", "rpm", "pypi", "npm", "nuget", "generic"})
COMPARE_QUERY_KEYS = frozenset({"left", "right", "platform", "package_type"})
PAIR_QUERY_KEYS = frozenset({"platform", "package_type"})
QUERY_KEYS_BY_ROUTE = {
    "software-compare": COMPARE_QUERY_KEYS,
    "software-compare-pair": PAIR_QUERY_KEYS,
}
MAX_QUERY_VALUE_LENGTH = 200


class SoftwareCompareContractError(ValueError):
    """Raised when a compare route or query violates the contract."""


@dataclass(frozen=True)
class CompareRouteSpec:
    """One software comparison route on the shared catalog plane."""

    name: str
    template: str
    plane: Plane
    title: str


ROUTE_SPECS: tuple[CompareRouteSpec, ...] = (
    CompareRouteSpec(
        "software-compare",
        BASE_PATH,
        Plane.SHARED_CATALOG,
        "Compare software releases",
    ),
    CompareRouteSpec(
        "software-compare-pair",
        PAIR_PREFIX + "{left_handle}/{right_handle}",
        Plane.SHARED_CATALOG,
        "Compare software releases",
    ),
)


@dataclass(frozen=True)
class CompareRouteMatch:
    """A matched compare route with optional opaque release handles."""

    route: CompareRouteSpec
    left_handle: str | None
    right_handle: str | None
    path: str


def release_handle(release_id: str) -> str:
    """Stable opaque handle for a software release ID."""
    if not isinstance(release_id, str) or not release_id:
        raise SoftwareCompareContractError("handle input must be a non-empty string")
    return "swr_" + hashlib.sha256(release_id.encode("utf-8")).hexdigest()[:16]


def _normalize_path(path: str) -> str:
    if (
        not isinstance(path, str)
        or not path.startswith("/")
        or "://" in path
        or "#" in path
        or any(char.isspace() for char in path)
    ):
        raise SoftwareCompareContractError("path must be absolute without whitespace")
    path = path.split("?", 1)[0]
    if any(segment in {".", ".."} for segment in path.split("/")):
        raise SoftwareCompareContractError("path traversal is not allowed")
    return path.rstrip("/") or "/"


def _validate_release_handle(segment: str, side: str) -> str:
    if shell_security.private_value_kind(segment) is not None:
        raise shell_security.ShellSecurityError(
            "private_value_in_url", f"{side} handle looks like a private identifier"
        )
    if not RELEASE_HANDLE_PATTERN.fullmatch(segment):
        raise SoftwareCompareContractError(
            f"{side} handle is not an opaque software release handle"
        )
    return segment


def match_compare_route(path: str) -> CompareRouteMatch | None:
    """Match the software compare index or pair route."""
    normalized = _normalize_path(path)
    if normalized == BASE_PATH:
        return CompareRouteMatch(ROUTE_SPECS[0], None, None, normalized)
    if normalized.startswith(PAIR_PREFIX):
        remainder = normalized[len(PAIR_PREFIX) :]
        segments = remainder.split("/")
        if len(segments) != 2 or not all(segments):
            raise SoftwareCompareContractError(
                "compare pair route takes exactly two release handles"
            )
        left_handle = _validate_release_handle(segments[0], "left")
        right_handle = _validate_release_handle(segments[1], "right")
        if left_handle == right_handle:
            raise SoftwareCompareContractError(
                "left and right handles must refer to distinct releases"
            )
        return CompareRouteMatch(
            ROUTE_SPECS[1], left_handle, right_handle, normalized
        )
    return None


def assert_shared_plane(route: CompareRouteSpec, tenant_id: str | None) -> None:
    """Apply the E15-01 tenant rule to a shared catalog compare route."""
    if route.plane is not Plane.SHARED_CATALOG:
        raise SoftwareCompareContractError("compare routes are shared catalog only")
    if tenant_id is not None:
        raise shell_security.ShellSecurityError(
            "tenant_context_on_shared_catalog",
            "shared catalog routes must not carry tenant context",
        )


def parse_compare_query(
    query: str | None, *, route_name: str = "software-compare"
) -> dict[str, str]:
    """Parse public query state for one compare route; private/unknown keys fail."""
    if route_name not in QUERY_KEYS_BY_ROUTE:
        raise SoftwareCompareContractError(f"unknown route {route_name!r}")
    allowed = QUERY_KEYS_BY_ROUTE[route_name]
    if query is None:
        return {}
    if not isinstance(query, str):
        raise SoftwareCompareContractError("query must be a string")
    text = query[1:] if query.startswith("?") else query
    values: dict[str, str] = {}
    for key, value in parse_qsl(text, keep_blank_values=True, strict_parsing=False):
        if key in values:
            raise SoftwareCompareContractError(f"duplicate query parameter {key!r}")
        normalized = shell_security.normalize_key(key)
        if normalized in shell_security.FORBIDDEN_PRIVATE_KEYS or any(
            token in normalized
            for token in ("tenant", "device", "serial", "udid", "hostname", "install")
        ):
            raise shell_security.ShellSecurityError(
                "private_value_in_url", f"{key!r} is not allowed in URL state"
            )
        if key not in allowed:
            raise SoftwareCompareContractError(
                f"query parameter {key!r} is not allowed on this route"
            )
        if not value or len(value) > MAX_QUERY_VALUE_LENGTH:
            raise SoftwareCompareContractError(
                f"{key} must be 1..{MAX_QUERY_VALUE_LENGTH} characters"
            )
        if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
            raise SoftwareCompareContractError(f"{key} contains a control character")
        if shell_security.private_value_kind(value) is not None:
            raise shell_security.ShellSecurityError(
                "private_value_in_url", f"{key} looks like a private identifier"
            )
        values[key] = value
    if ("left" in values) != ("right" in values):
        raise SoftwareCompareContractError(
            "left and right query parameters must be supplied together"
        )
    if "left" in values:
        left_handle = _validate_release_handle(values["left"], "left")
        right_handle = _validate_release_handle(values["right"], "right")
        if left_handle == right_handle:
            raise SoftwareCompareContractError(
                "left and right handles must refer to distinct releases"
            )
    if "platform" in values and values["platform"] not in PLATFORM_VALUES:
        raise SoftwareCompareContractError("platform is not a supported platform value")
    if "package_type" in values and values["package_type"] not in PACKAGE_TYPES:
        raise SoftwareCompareContractError("package_type is not a supported PURL type")
    return values


def build_compare_query(
    *,
    left: str | None = None,
    right: str | None = None,
    platform: str | None = None,
    package_type: str | None = None,
) -> str:
    """Canonical public query string; pagination cursors are deliberately absent."""
    if (left is None) != (right is None):
        raise SoftwareCompareContractError(
            "left and right query parameters must be supplied together"
        )
    pairs: list[tuple[str, str]] = []
    if left is not None and right is not None:
        _validate_release_handle(left, "left")
        _validate_release_handle(right, "right")
        if left == right:
            raise SoftwareCompareContractError(
                "left and right handles must refer to distinct releases"
            )
        pairs.append(("left", left))
    if package_type is not None:
        if package_type not in PACKAGE_TYPES:
            raise SoftwareCompareContractError(
                "package_type is not a supported PURL type"
            )
        pairs.append(("package_type", package_type))
    if platform is not None:
        if platform not in PLATFORM_VALUES:
            raise SoftwareCompareContractError(
                "platform is not a supported platform value"
            )
        pairs.append(("platform", platform))
    if right is not None:
        pairs.append(("right", right))
    return urlencode(pairs, quote_via=quote)


def render_route_table() -> str:
    """Render the compare route table as Markdown."""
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
