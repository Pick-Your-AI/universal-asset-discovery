"""Opaque cursor pagination contract.

List responses use ``{cursor, next_cursor, items[]}``. Cursors are opaque,
server-issued, HMAC-SHA256 signed tokens over a keyset position - never an
offset or page number that a client could increment. A cursor is bound to one
resource and one tenant scope (``None`` on the shared catalog plane), expires
after a bounded TTL and is rejected on tamper, scope change or replay outside
its window.

The payload is signed, not encrypted: opacity is a client contract, and the
payload must never contain data the caller was not already allowed to see.

References: RFC 9110 (https://www.rfc-editor.org/rfc/rfc9110).
"""

from __future__ import annotations

import base64
import binascii
from collections.abc import Mapping
from dataclasses import dataclass
import hashlib
import hmac
import json
import re
from typing import Any

from .api_errors import ContractValidationError

CURSOR_VERSION = 1
MIN_CURSOR_SECRET_BYTES = 32
DEFAULT_CURSOR_TTL_SECONDS = 300
MAX_CLOCK_SKEW_SECONDS = 60
MAX_LAST_KEY_LENGTH = 256
CURSOR_FIELDS = frozenset(
    {"version", "resource", "tenant_id", "last_key", "direction", "issued_at"}
)
CURSOR_DIRECTIONS = frozenset({"next", "prev"})
PAGE_FIELDS = frozenset({"cursor", "next_cursor", "items"})

_B64URL = re.compile(r"^[A-Za-z0-9_-]+$")


def _invalid(reason: str) -> ContractValidationError:
    return ContractValidationError(
        "UAD_REQ_INVALID_CURSOR", f"Invalid cursor: {reason}."
    )


def _check_secret(secret: bytes) -> bytes:
    if not isinstance(secret, bytes) or len(secret) < MIN_CURSOR_SECRET_BYTES:
        raise ValueError(
            f"cursor secret must be bytes of at least {MIN_CURSOR_SECRET_BYTES} bytes"
        )
    return secret


def _b64encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _b64decode(value: str, where: str) -> bytes:
    if not isinstance(value, str) or not value or not _B64URL.fullmatch(value):
        raise _invalid(f"{where} is not base64url")
    padded = value + "=" * (-len(value) % 4)
    try:
        return base64.b64decode(padded, altchars=b"-_", validate=True)
    except (ValueError, binascii.Error) as exc:
        raise _invalid(f"{where} is not base64url") from exc


def _signature(payload: bytes, secret: bytes) -> bytes:
    return hmac.new(secret, payload, hashlib.sha256).digest()


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


@dataclass(frozen=True)
class CursorPosition:
    """Server-side keyset position carried inside a cursor."""

    resource: str
    tenant_id: str | None
    last_key: str
    direction: str
    issued_at: int

    def __post_init__(self) -> None:
        if not isinstance(self.resource, str) or not self.resource:
            raise _invalid("resource")
        if self.tenant_id is not None and not isinstance(self.tenant_id, str):
            raise _invalid("tenant")
        if (
            not isinstance(self.last_key, str)
            or not 0 < len(self.last_key) <= MAX_LAST_KEY_LENGTH
        ):
            raise _invalid("last_key")
        if self.direction not in CURSOR_DIRECTIONS:
            raise _invalid("direction")
        if not _is_int(self.issued_at) or self.issued_at < 0:
            raise _invalid("issued_at")

    def to_payload(self) -> dict[str, Any]:
        return {
            "version": CURSOR_VERSION,
            "resource": self.resource,
            "tenant_id": self.tenant_id,
            "last_key": self.last_key,
            "direction": self.direction,
            "issued_at": self.issued_at,
        }


def encode_cursor(position: CursorPosition, secret: bytes) -> str:
    """Encode a keyset position as a signed opaque cursor."""
    _check_secret(secret)
    payload = json.dumps(
        position.to_payload(), sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")
    return f"{_b64encode(payload)}.{_b64encode(_signature(payload, secret))}"


def decode_cursor(
    token: str,
    secret: bytes,
    *,
    resource: str,
    tenant_id: str | None,
    now: int,
    ttl_seconds: int = DEFAULT_CURSOR_TTL_SECONDS,
) -> CursorPosition:
    """Verify and decode a cursor for one resource and tenant scope."""
    _check_secret(secret)
    if not _is_int(now) or not _is_int(ttl_seconds) or ttl_seconds <= 0:
        raise ValueError("now and ttl_seconds must be integers with ttl_seconds > 0")
    if not isinstance(token, str) or token.count(".") != 1:
        raise _invalid("format")
    payload_part, signature_part = token.split(".")
    payload = _b64decode(payload_part, "payload")
    signature = _b64decode(signature_part, "signature")
    if not hmac.compare_digest(signature, _signature(payload, secret)):
        raise _invalid("signature")
    try:
        data = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise _invalid("payload") from exc
    if not isinstance(data, dict) or set(data) != CURSOR_FIELDS:
        raise _invalid("payload")
    if not _is_int(data["version"]) or data["version"] != CURSOR_VERSION:
        raise _invalid("version")
    if data["resource"] != resource:
        raise _invalid("resource")
    if data["tenant_id"] != tenant_id:
        raise _invalid("tenant")
    last_key = data["last_key"]
    if not isinstance(last_key, str) or not 0 < len(last_key) <= MAX_LAST_KEY_LENGTH:
        raise _invalid("last_key")
    if data["direction"] not in CURSOR_DIRECTIONS:
        raise _invalid("direction")
    issued_at = data["issued_at"]
    if not _is_int(issued_at) or issued_at < 0:
        raise _invalid("issued_at")
    if issued_at > now + MAX_CLOCK_SKEW_SECONDS:
        raise _invalid("issued_at")
    if now - issued_at > ttl_seconds:
        raise _invalid("expired")
    return CursorPosition(
        resource=resource,
        tenant_id=tenant_id,
        last_key=last_key,
        direction=data["direction"],
        issued_at=issued_at,
    )


@dataclass(frozen=True)
class Page:
    """One list response envelope."""

    cursor: str | None
    next_cursor: str | None
    items: tuple[dict[str, Any], ...]

    @classmethod
    def from_dict(cls, document: Mapping[str, Any]) -> "Page":
        if not isinstance(document, Mapping):
            raise _invalid("page is not an object")
        if set(document) != PAGE_FIELDS:
            raise _invalid("page fields")
        cursor = document["cursor"]
        next_cursor = document["next_cursor"]
        for name, value in (("cursor", cursor), ("next_cursor", next_cursor)):
            if value is not None and (not isinstance(value, str) or not value):
                raise _invalid(name)
        if cursor is not None and next_cursor is not None and cursor == next_cursor:
            raise _invalid("next_cursor did not advance")
        items = document["items"]
        if not isinstance(items, list) or not all(
            isinstance(item, dict) for item in items
        ):
            raise _invalid("items")
        return cls(cursor=cursor, next_cursor=next_cursor, items=tuple(items))

    def to_dict(self) -> dict[str, Any]:
        return {
            "cursor": self.cursor,
            "next_cursor": self.next_cursor,
            "items": [dict(item) for item in self.items],
        }
