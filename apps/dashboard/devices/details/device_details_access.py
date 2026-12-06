"""Tenant-scoped access and URL-safe selection for the device details view.

Stdlib only (Python 3.12+). The selected device is addressed by an opaque,
server-issued handle (``dev_`` + 32 hex characters), never by a device UUID,
tenant UUID, serial or MAC. Access is decided before any detail is rendered:
a revoked, expired or missing membership, or a device outside the active
tenant, yields a denial with a safe alert and no stale device data.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import re

from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y
from apps.dashboard.architecture.shell import dashboard_security as shell_security

ROUTE_PREFIX = "/devices/"
SELECTION_KEY_PATTERN = re.compile(r"^dev_[0-9a-f]{32}$")
MEMBERSHIP_STATUSES = frozenset({"active", "revoked", "expired", "missing"})

ACCESS_AUTHORIZED = "authorized"
ACCESS_DENIED = "denied"

DENIAL_REVOKED = "membership_revoked"
DENIAL_EXPIRED = "membership_expired"
DENIAL_MISSING = "membership_missing"
DENIAL_TENANT = "tenant_mismatch"
DENIAL_SELECTION = "selection_mismatch"

_SAFE_MESSAGES = {
    DENIAL_REVOKED: "Access to this device was revoked.",
    DENIAL_EXPIRED: "Access to this device has expired.",
    DENIAL_MISSING: "Device details are unavailable for this session.",
    DENIAL_TENANT: "Device details are unavailable for this session.",
    DENIAL_SELECTION: "The selected device could not be matched safely.",
}


class DeviceDetailsContractError(ValueError):
    """Raised when a route or payload violates the device details contract."""


class DeviceDetailsSecurityError(DeviceDetailsContractError):
    """Raised when a URL or value would cross a privacy boundary."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


@dataclass(frozen=True)
class AccessState:
    """The fail-closed access decision for one device selection."""

    allowed: bool
    code: str | None
    message: str
    aria: dict


def _assert_safe_message(message: str) -> None:
    if shell_security.private_value_kind(message) is not None:
        raise DeviceDetailsSecurityError(
            "private_value_in_message", "the access message would expose an identifier"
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


def parse_selection_path(path: str) -> str:
    """Return the opaque selection key from ``/devices/<key>``; reject private URL state."""
    if (
        not isinstance(path, str)
        or not path.startswith("/")
        or "://" in path
        or "#" in path
        or any(char.isspace() for char in path)
    ):
        raise DeviceDetailsContractError(
            "route must be an absolute path without whitespace"
        )
    base, _, query = path.partition("?")
    if query:
        for pair in query.split("&"):
            key = pair.split("=", 1)[0]
            if (
                shell_security.normalize_key(key)
                in shell_security.FORBIDDEN_PRIVATE_KEYS
            ):
                raise DeviceDetailsSecurityError(
                    "private_value_in_url",
                    "tenant, device and serial state are not allowed in the URL",
                )
        raise DeviceDetailsContractError(
            "query state is not supported on the device details route"
        )
    if any(segment in {".", ".."} for segment in base.split("/")):
        raise DeviceDetailsContractError("path traversal is not allowed")
    segments = [segment for segment in base.split("/") if segment]
    if len(segments) != 2 or segments[0] != "devices":
        raise DeviceDetailsContractError(
            f"expected route {ROUTE_PREFIX}<selection_key>"
        )
    key = segments[1]
    if shell_security.private_value_kind(key) is not None:
        raise DeviceDetailsSecurityError(
            "private_value_in_url", "the selection key looks like a private identifier"
        )
    if not SELECTION_KEY_PATTERN.fullmatch(key):
        raise DeviceDetailsContractError("selection key must be an opaque dev_ handle")
    return key


def evaluate_access(
    *,
    current_tenant_id: str,
    membership: Mapping | None,
    device_tenant_id: str | None,
) -> AccessState:
    """Decide access before rendering: nothing is returned on denial."""
    if not isinstance(current_tenant_id, str) or not current_tenant_id:
        raise DeviceDetailsContractError("current_tenant_id must be a non-empty string")

    def deny(code: str) -> AccessState:
        message = _SAFE_MESSAGES[code]
        return AccessState(False, code, message, _aria(False, message))

    if not isinstance(membership, Mapping):
        return deny(DENIAL_MISSING)
    status = membership.get("status", "missing")
    if status not in MEMBERSHIP_STATUSES:
        raise DeviceDetailsContractError(f"unsupported membership status {status!r}")
    if status == "revoked":
        return deny(DENIAL_REVOKED)
    if status == "expired":
        return deny(DENIAL_EXPIRED)
    if status == "missing":
        return deny(DENIAL_MISSING)
    if membership.get("tenant_id") != current_tenant_id:
        return deny(DENIAL_TENANT)
    if device_tenant_id != current_tenant_id:
        return deny(DENIAL_TENANT)
    message = "Device details are available."
    return AccessState(True, None, message, _aria(True, message))


def deny_selection() -> AccessState:
    """Deny a payload whose selection handle does not match the route."""
    message = _SAFE_MESSAGES[DENIAL_SELECTION]
    return AccessState(False, DENIAL_SELECTION, message, _aria(False, message))
