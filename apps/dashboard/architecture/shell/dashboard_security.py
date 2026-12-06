"""Shared privacy guards for the tenant-aware dashboard shell.

Stdlib only (Python 3.12+). Nothing here stores or renders data: it detects
private-looking keys and values so the URL and cache boundaries can fail closed
before anything is navigated to or retained.

The key set follows the E13-01 privacy boundary and the three-collections rule:
tenant, device and unit identifiers plus credential names are private by
default.
"""

from __future__ import annotations

import re

FORBIDDEN_PRIVATE_KEYS = frozenset(
    {
        "accesstoken",
        "apikey",
        "authorization",
        "credential",
        "deviceid",
        "email",
        "enrollmentid",
        "hardwareserial",
        "idtoken",
        "macaddress",
        "password",
        "privatekey",
        "rawpayload",
        "rawvalue",
        "refreshtoken",
        "secret",
        "serial",
        "serialnumber",
        "sessionid",
        "tenantid",
        "token",
        "udid",
    }
)

_PRIVATE_VALUE_PATTERNS = (
    ("uuid", re.compile(r"\b[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\b")),
    ("email", re.compile(r"\b[^@\s]+@[^@\s]+\.[^@\s]+\b")),
    ("mac_address", re.compile(r"\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b")),
    ("long_hex", re.compile(r"\b[0-9a-fA-F]{16,}\b")),
)


class ShellSecurityError(ValueError):
    """Raised when shell state would cross a privacy or boundary rule."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


def normalize_key(key: object) -> str:
    """Normalize a JSON key so tenant_id, tenantId and Tenant-ID compare equal."""
    return re.sub(r"[^a-z0-9]", "", str(key).lower())


def find_private_keys(value: object) -> list[str]:
    """Return the private-looking keys found anywhere inside a JSON value."""
    found: list[str] = []
    if isinstance(value, dict):
        for key, item in value.items():
            if normalize_key(key) in FORBIDDEN_PRIVATE_KEYS:
                found.append(str(key))
            found.extend(find_private_keys(item))
    elif isinstance(value, (list, tuple)):
        for item in value:
            found.extend(find_private_keys(item))
    return sorted(set(found))


def assert_no_private_keys(value: object, where: str = "value") -> None:
    """Raise if a JSON value contains a private key at any depth."""
    found = find_private_keys(value)
    if found:
        raise ShellSecurityError(
            "private_key_forbidden", f"{where} contains private keys {found}"
        )


def private_value_kind(value: str) -> str | None:
    """Classify a string that looks like a private identifier, if any."""
    if not isinstance(value, str):
        return None
    for name, pattern in _PRIVATE_VALUE_PATTERNS:
        if pattern.search(value):
            return name
    return None
