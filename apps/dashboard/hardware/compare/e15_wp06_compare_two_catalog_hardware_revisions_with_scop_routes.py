"""URL-safe routing and public query state for hardware revision comparison.

Stdlib only (Python 3.12+). The compare surface is on the shared catalog plane:
tenant context is rejected by the E15-01 shell rule, and tenant, device,
serial, MAC and email values are never accepted in the path or query.

Revisions are addressed by opaque, stable handles derived from their catalog
IDs (``rev_`` + 16 hex characters), matching the E15-05 hardware browse handle
scheme so raw catalog IDs never appear in URLs. Query state allows ``left``,
``right`` (two distinct revision handles) and an optional ``view`` filter.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import re
from urllib.parse import parse_qsl, quote, urlencode

from services.api.architecture.contracts import Plane

from apps.dashboard.architecture.shell import dashboard_security as shell_security

BASE_PATH = "/catalog/hardware"
COMPARE_PATH = BASE_PATH + "/compare"
REVISION_HANDLE_PATTERN = re.compile(r"^rev_[0-9a-f]{16}$")
ALLOWED_QUERY_KEYS = frozenset({"left", "right", "view"})
VIEW_VALUES = frozenset({"all", "differences", "disputed"})
MAX_QUERY_VALUE_LENGTH = 200


class HardwareCompareContractError(ValueError):
    """Raised when a comparison route or query violates the contract."""


@dataclass(frozen=True)
class CompareRouteSpec:
    """One comparison route on the shared catalog plane."""

    name: str
    template: str
    plane: Plane
    title: str


ROUTE_SPECS: tuple[CompareRouteSpec, ...] = (
    CompareRouteSpec(
        "hardware-compare",
        COMPARE_PATH,
        Plane.SHARED_CATALOG,
        "Compare hardware revisions",
    ),
)


@dataclass(frozen=True)
class CompareRouteMatch:
    """A matched comparison route."""

    route: CompareRouteSpec
    path: str


def revision_handle(revision_id: str) -> str:
    """Stable opaque handle for a catalog revision ID (matches E15-05)."""
    if not isinstance(revision_id, str) or not revision_id:
        raise HardwareCompareContractError("handle input must be a non-empty string")
    return "rev_" + hashlib.sha256(revision_id.encode("utf-8")).hexdigest()[:16]


def _normalize_path(path: str) -> str:
    if (
        not isinstance(path, str)
        or not path.startswith("/")
        or "://" in path
        or "#" in path
        or any(char.isspace() for char in path)
    ):
        raise HardwareCompareContractError("path must be absolute without whitespace")
    path = path.split("?", 1)[0]
    if any(segment in {".", ".."} for segment in path.split("/")):
        raise HardwareCompareContractError("path traversal is not allowed")
    return path.rstrip("/") or "/"


def _validate_handle(value: str, label: str) -> str:
    if shell_security.private_value_kind(value) is not None:
        raise shell_security.ShellSecurityError(
            "private_value_in_url", f"{label} looks like a private identifier"
        )
    if not REVISION_HANDLE_PATTERN.fullmatch(value):
        raise HardwareCompareContractError(
            f"{label} must be an opaque rev_ hardware revision handle"
        )
    return value


def match_compare_route(path: str) -> CompareRouteMatch | None:
    """Match the hardware revision comparison path."""
    normalized = _normalize_path(path)
    if normalized == COMPARE_PATH:
        return CompareRouteMatch(ROUTE_SPECS[0], normalized)
    if normalized.startswith(COMPARE_PATH + "/"):
        remainder = normalized[len(COMPARE_PATH) + 1 :]
        for segment in remainder.split("/"):
            if shell_security.private_value_kind(segment) is not None:
                raise shell_security.ShellSecurityError(
                    "private_value_in_url",
                    "comparison path segment looks like a private identifier",
                )
        raise HardwareCompareContractError(
            "comparison route does not accept path segments; pass handles in query state"
        )
    return None


def assert_shared_plane(route: CompareRouteSpec, tenant_id: str | None) -> None:
    """Apply the E15-01 tenant rule to the shared catalog compare route."""
    if route.plane is not Plane.SHARED_CATALOG:
        raise HardwareCompareContractError("compare routes are shared catalog only")
    if tenant_id is not None:
        raise shell_security.ShellSecurityError(
            "tenant_context_on_shared_catalog",
            "shared catalog routes must not carry tenant context",
        )


def parse_compare_query(query: str | None) -> dict[str, str]:
    """Parse comparison query state; private, unknown, incomplete or self-compare queries fail closed."""
    if query is None:
        return {}
    if not isinstance(query, str):
        raise HardwareCompareContractError("query must be a string")
    text = query[1:] if query.startswith("?") else query
    values: dict[str, str] = {}
    for key, value in parse_qsl(text, keep_blank_values=True, strict_parsing=False):
        if key in values:
            raise HardwareCompareContractError(f"duplicate query parameter {key!r}")
        normalized = shell_security.normalize_key(key)
        if normalized in shell_security.FORBIDDEN_PRIVATE_KEYS or any(
            token in normalized
            for token in ("tenant", "device", "serial", "udid", "hostname")
        ):
            raise shell_security.ShellSecurityError(
                "private_value_in_url", f"{key!r} is not allowed in URL state"
            )
        if key not in ALLOWED_QUERY_KEYS:
            raise HardwareCompareContractError(f"unknown query parameter {key!r}")
        if not value or len(value) > MAX_QUERY_VALUE_LENGTH:
            raise HardwareCompareContractError(
                f"{key} must be 1..{MAX_QUERY_VALUE_LENGTH} characters"
            )
        if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
            raise HardwareCompareContractError(f"{key} contains a control character")
        if key in {"left", "right"}:
            values[key] = _validate_handle(value, key)
        else:
            if shell_security.private_value_kind(value) is not None:
                raise shell_security.ShellSecurityError(
                    "private_value_in_url", f"{key} looks like a private identifier"
                )
            if value not in VIEW_VALUES:
                raise HardwareCompareContractError(
                    f"view must be one of {sorted(VIEW_VALUES)}"
                )
            values[key] = value
    if ("left" in values) != ("right" in values):
        raise HardwareCompareContractError(
            "left and right revision handles must be supplied together"
        )
    if "left" in values and values["left"] == values["right"]:
        raise HardwareCompareContractError(
            "left and right revision handles must refer to two distinct revisions"
        )
    if "view" in values and "left" not in values:
        raise HardwareCompareContractError(
            "view filter requires left and right revision handles"
        )
    return values


def build_compare_query(
    left: str | None = None,
    right: str | None = None,
    view: str | None = None,
) -> str:
    """Build canonical query state for comparing two revision handles."""
    if left is None and right is None:
        if view is not None:
            raise HardwareCompareContractError(
                "view filter requires left and right revision handles"
            )
        return ""
    if left is None or right is None:
        raise HardwareCompareContractError(
            "left and right revision handles must be supplied together"
        )
    _validate_handle(left, "left")
    _validate_handle(right, "right")
    if left == right:
        raise HardwareCompareContractError(
            "left and right revision handles must refer to two distinct revisions"
        )
    params: list[tuple[str, str]] = [("left", left), ("right", right)]
    if view is not None:
        if view not in VIEW_VALUES:
            raise HardwareCompareContractError(
                f"view must be one of {sorted(VIEW_VALUES)}"
            )
        params.append(("view", view))
    return urlencode(params, quote_via=quote)


def render_route_table() -> str:
    """Render the comparison route table as Markdown."""
    lines = [
        "| route | path | plane | tenant context | query state |",
        "|---|---|---|---|---|",
    ]
    for route in ROUTE_SPECS:
        lines.append(
            f"| `{route.name}` | `{route.template}` | {route.plane.value} | forbidden | `left`, `right`, optional `view` |"
        )
    return "\n".join(lines)
