"""Opaque query pagination bound to sort, filters and tenant (#973).

Standard library only (Python 3.12+). Flat module (no ``__init__.py``) so a
full-repo pytest run never collides on a bare ``pagination`` module name.

- The cursor is an opaque, HMAC-signed keyset position over ``(sort_key, id)``,
  so ties break deterministically on id and a concurrent append after the last
  emitted row appears on the next page (no skip, no duplicate).
- The cursor resource encodes the sort field and the canonical filters; a
  cursor is rejected on tamper, expiry, tenant switch or resource change via
  the E13 ``pagination`` contract — with no row leak (no items returned).
"""

from __future__ import annotations

import json
from typing import Any

from services.api.architecture.contracts import pagination

CONTRACT_VERSION = "1.0.0"
MAX_PAGE_LIMIT = 200


def _canonical(sort_field: str, filters: dict) -> str:
    return "query:" + sort_field + ":" + json.dumps(filters, sort_keys=True, separators=(",", ":"))


def _sort_key(row: dict, sort_field: str) -> Any:
    return row.get(sort_field)


def paginate(
    rows: list[dict],
    *,
    tenant_id: str,
    sort_field: str,
    filters: dict,
    cursor: str | None = None,
    limit: int = 50,
    now: int = 0,
    secret: bytes,
) -> dict:
    """Return ``{items, next_cursor}`` for one keyset-paginated query page."""
    if not 1 <= limit <= MAX_PAGE_LIMIT:
        raise ValueError(f"limit must be between 1 and {MAX_PAGE_LIMIT}")

    resource = _canonical(sort_field, filters)
    ordered = sorted(rows, key=lambda r: (_sort_key(r, sort_field), r["id"]))

    position = None
    if cursor is not None:
        position = pagination.decode_cursor(
            cursor, secret, resource=resource, tenant_id=tenant_id, now=now
        )

    if position is not None:
        last_sort, last_id = json.loads(position.last_key)
        ordered = [
            r for r in ordered if (_sort_key(r, sort_field), r["id"]) > (last_sort, last_id)
        ]

    page = ordered[:limit]
    next_cursor = None
    if len(ordered) > limit:
        last = page[-1]
        last_key = json.dumps([_sort_key(last, sort_field), last["id"]])
        next_cursor = pagination.encode_cursor(
            pagination.CursorPosition(
                resource=resource,
                tenant_id=tenant_id,
                last_key=last_key,
                direction="next",
                issued_at=now,
            ),
            secret,
        )

    return {"items": page, "next_cursor": next_cursor}
