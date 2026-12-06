"""Tenant-scoped access and URL-safe selection for device observed installations.

Stdlib only (Python 3.12+). The selected device is addressed by an opaque,
server-issued handle (``dev_`` + 32 lowercase hex characters), never by a
device UUID, tenant UUID, serial or MAC. Access is decided before any
installation, profile or visibility detail is rendered: a revoked, expired or
missing membership, missing ``tenant:read`` scope, a device outside the active
tenant, or a selection mismatch yields a denial with a safe assertive alert
and no stale installation data.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
import hashlib
import re
from urllib.parse import parse_qsl, quote, urlencode

from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y
from apps.dashboard.architecture.shell import dashboard_security as shell_security

ROUTE_PREFIX = "/devices/"
ROUTE_SUFFIX = "/installations"
SELECTION_KEY_PATTERN = re.compile(r"^dev_[0-9a-f]{32}$")
MEMBERSHIP_STATUSES = frozenset({"active", "revoked", "expired", "missing"})
REQUIRED_SCOPE = "tenant:read"

ALLOWED_QUERY_KEYS = frozenset(
    {"profile_kind", "state", "sort", "order", "q", "page_size"}
)
PROFILE_FILTER_VALUES = frozenset({"user", "work", "system"})
STATE_FILTER_VALUES = frozenset({"observed", "removed", "unknown"})
SORT_KEYS = frozenset({"name", "state", "last_observed"})
ORDER_VALUES = frozenset({"asc", "desc"})
MIN_PAGE_SIZE = 1
MAX_PAGE_SIZE = 200
MAX_QUERY_VALUE_LENGTH = 200

_PRIVATE_QUERY_TOKENS = (
    "tenant",
    "device",
    "installation",
    "serial",
    "udid",
    "hostname",
    "enrollment",
    "email",
    "token",
    "secret",
    "credential",
    "cursor",
)

DENIAL_REVOKED = "membership_revoked"
DENIAL_EXPIRED = "membership_expired"
DENIAL_MISSING = "membership_missing"
DENIAL_TENANT = "tenant_mismatch"
DENIAL_SCOPE = "missing_scope"
DENIAL_SELECTION = "selection_mismatch"

_SAFE_MESSAGES = {
    DENIAL_REVOKED: "Access to this device was revoked.",
    DENIAL_EXPIRED: "Access to this device has expired.",
    DENIAL_MISSING: "Observed installations are unavailable for this session.",
    DENIAL_TENANT: "Observed installations are unavailable for this session.",
    DENIAL_SCOPE: "You do not have permission to view observed installations.",
    DENIAL_SELECTION: "The selected device could not be matched safely.",
}


class InstallationsListContractError(ValueError):
    """Raised when a route, query or payload violates the E15-09 contract."""


class InstallationsListSecurityError(InstallationsListContractError):
    """Raised when a URL, query or payload would cross a privacy boundary."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


@dataclass(frozen=True)
class AccessState:
    """Fail-closed access decision for one device installations view."""

    allowed: bool
    code: str | None
    message: str
    aria: dict


@dataclass(frozen=True)
class InstallationsQuery:
    """Non-private URL query state plus in-memory pagination cursor."""

    profile_kind: str | None = None
    state: str | None = None
    sort: str | None = None
    order: str | None = None
    q: str | None = None
    page_size: int | None = None
    cursor: str | None = None

    def to_query(self) -> str:
        """Return canonical URL query string; cursor is deliberately omitted."""
        pairs = []
        for key in sorted(ALLOWED_QUERY_KEYS):
            value = getattr(self, key)
            if value is not None:
                pairs.append((key, str(value)))
        return urlencode(pairs, quote_via=quote)

    def with_changes(self, **changes: object) -> "InstallationsQuery":
        """Apply filter/sort/page changes and reset cursor when filters change."""
        unknown = set(changes) - ALLOWED_QUERY_KEYS - {"cursor"}
        if unknown:
            raise InstallationsListContractError(
                f"unknown query fields: {sorted(unknown)}"
            )
        updated = replace(self, **changes)
        if any(
            key != "cursor" and getattr(updated, key) != getattr(self, key)
            for key in changes
        ):
            updated = replace(updated, cursor=None)
        return updated


def opaque_handle(prefix: str, raw_id: str) -> str:
    """Derive a deterministic opaque handle so raw UUIDs never appear in view state."""
    if not isinstance(raw_id, str) or not raw_id:
        raise InstallationsListContractError("handle input must be a non-empty string")
    digest = hashlib.sha256(raw_id.encode("utf-8")).hexdigest()[:16]
    return f"{prefix}_{digest}"


def _assert_safe_message(message: str) -> None:
    if shell_security.private_value_kind(message) is not None:
        raise InstallationsListSecurityError(
            "private_value_in_message",
            "the access message would expose an identifier",
        )


def _aria(allowed: bool, message: str) -> dict:
    _assert_safe_message(message)
    base = shell_a11y.announce("ready" if allowed else "denied")
    return {
        "role": base["role"],
        "aria_live": base["aria_live"],
        "aria_atomic": True,
        "message": message,
        "focus": base["focus"],
    }


def _check_query_value(key: str, value: str) -> str:
    if not value or len(value) > MAX_QUERY_VALUE_LENGTH:
        raise InstallationsListContractError(
            f"{key} must be 1..{MAX_QUERY_VALUE_LENGTH} characters"
        )
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
        raise InstallationsListContractError(f"{key} contains a control character")
    if shell_security.private_value_kind(value) is not None:
        raise InstallationsListSecurityError(
            "private_value_in_url", f"{key} looks like a private identifier"
        )
    lowered = value.lower()
    if any(
        f"{tok}:" in lowered or f"{tok}=" in lowered
        for tok in ("tenant", "device", "serial", "udid", "token", "secret")
    ):
        raise InstallationsListSecurityError(
            "private_value_in_url", f"{key} names a private identifier"
        )
    return value


def parse_installations_query(query: str | None) -> InstallationsQuery:
    """Parse and validate URL-safe query state; private keys and cursors fail closed."""
    if query is None or query == "":
        return InstallationsQuery()
    if not isinstance(query, str):
        raise InstallationsListContractError("query must be a string")
    text = query[1:] if query.startswith("?") else query
    values: dict[str, str] = {}
    for key, value in parse_qsl(text, keep_blank_values=True, strict_parsing=False):
        if key in values:
            raise InstallationsListContractError(f"duplicate query parameter {key!r}")
        normalized = shell_security.normalize_key(key)
        if normalized in shell_security.FORBIDDEN_PRIVATE_KEYS or any(
            token in normalized for token in _PRIVATE_QUERY_TOKENS
        ):
            raise InstallationsListSecurityError(
                "private_value_in_url",
                f"query key {key!r} is not allowed in URL state",
            )
        if key not in ALLOWED_QUERY_KEYS:
            raise InstallationsListContractError(
                f"query parameter {key!r} is not allowed on this route"
            )
        values[key] = _check_query_value(key, value)

    if (
        "profile_kind" in values
        and values["profile_kind"] not in PROFILE_FILTER_VALUES
    ):
        raise InstallationsListContractError("profile_kind filter is unsupported")
    if "state" in values and values["state"] not in STATE_FILTER_VALUES:
        raise InstallationsListContractError("state filter is unsupported")
    if "sort" in values and values["sort"] not in SORT_KEYS:
        raise InstallationsListContractError("sort key is not allowlisted")
    if "order" in values and values["order"] not in ORDER_VALUES:
        raise InstallationsListContractError("order must be asc or desc")

    page_size: int | None = None
    if "page_size" in values:
        if not values["page_size"].isdigit():
            raise InstallationsListContractError("page_size must be an integer")
        page_size = int(values["page_size"])
        if not MIN_PAGE_SIZE <= page_size <= MAX_PAGE_SIZE:
            raise InstallationsListContractError(
                f"page_size must be {MIN_PAGE_SIZE}..{MAX_PAGE_SIZE}"
            )

    return InstallationsQuery(
        profile_kind=values.get("profile_kind"),
        state=values.get("state"),
        sort=values.get("sort"),
        order=values.get("order"),
        q=values.get("q"),
        page_size=page_size,
    )


def parse_installations_path(path: str) -> tuple[str, InstallationsQuery]:
    """Return ``(selection_key, query)`` from ``/devices/<key>/installations``."""
    if (
        not isinstance(path, str)
        or not path.startswith("/")
        or "://" in path
        or "#" in path
        or any(char.isspace() for char in path)
    ):
        raise InstallationsListContractError(
            "route must be an absolute path without whitespace"
        )
    base, _, raw_query = path.partition("?")
    if any(segment in {".", ".."} for segment in base.split("/")):
        raise InstallationsListContractError("path traversal is not allowed")
    segments = [segment for segment in base.split("/") if segment]
    if (
        len(segments) != 3
        or segments[0] != "devices"
        or segments[2] != "installations"
    ):
        raise InstallationsListContractError(
            f"expected route {ROUTE_PREFIX}<selection_key>{ROUTE_SUFFIX}"
        )
    key = segments[1]
    if shell_security.private_value_kind(key) is not None:
        raise InstallationsListSecurityError(
            "private_value_in_url", "the selection key looks like a private identifier"
        )
    if not SELECTION_KEY_PATTERN.fullmatch(key):
        raise InstallationsListContractError(
            "selection key must be an opaque dev_ handle"
        )
    query = parse_installations_query(raw_query if raw_query else None)
    return key, query


def evaluate_access(
    *,
    current_tenant_id: str,
    membership: Mapping | None,
    device_tenant_id: str | None,
    scopes: frozenset[str] | set[str] | None = None,
) -> AccessState:
    """Decide tenant/membership/scope access before rendering any installation data."""
    if not isinstance(current_tenant_id, str) or not current_tenant_id:
        raise InstallationsListContractError(
            "current_tenant_id must be a non-empty string"
        )

    def deny(code: str) -> AccessState:
        message = _SAFE_MESSAGES[code]
        return AccessState(False, code, message, _aria(False, message))

    if not isinstance(membership, Mapping):
        return deny(DENIAL_MISSING)
    status = membership.get("status", "missing")
    if status not in MEMBERSHIP_STATUSES:
        raise InstallationsListContractError(f"unsupported membership status {status!r}")
    if status == "revoked":
        return deny(DENIAL_REVOKED)
    if status == "expired":
        return deny(DENIAL_EXPIRED)
    if status == "missing":
        return deny(DENIAL_MISSING)
    if membership.get("tenant_id") != current_tenant_id:
        return deny(DENIAL_TENANT)
    if scopes is not None and REQUIRED_SCOPE not in scopes:
        return deny(DENIAL_SCOPE)
    if device_tenant_id != current_tenant_id:
        return deny(DENIAL_TENANT)
    message = "Observed installations are available."
    return AccessState(True, None, message, _aria(True, message))


def deny_selection() -> AccessState:
    """Deny a payload whose selection handle does not match the route."""
    message = _SAFE_MESSAGES[DENIAL_SELECTION]
    return AccessState(False, DENIAL_SELECTION, message, _aria(False, message))
