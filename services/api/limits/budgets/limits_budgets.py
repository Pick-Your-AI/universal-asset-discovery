"""Bounded request budgets by principal, tenant and operation class (#978).

Standard library only (Python 3.12+). Flat module (no ``__init__.py``) so a
full-repo pytest run never collides on a bare ``budgets`` module name.

- A token bucket per ``(principal, tenant, operation_class)`` bounds the burst
  and the sustained rate; one tenant exhausting its budget never throttles
  another tenant.
- Catalog and ingestion operation classes carry deliberately distinct caps.
- Denials carry retry guidance (``retry_after_seconds``); a virtual clock is
  injectable so rollover is deterministic; client-supplied rate-limit headers
  are ignored (untrusted).
"""

from __future__ import annotations

import time
from typing import Any

CONTRACT_VERSION = "1.0.0"

OPERATION_CLASS_LIMITS = {
    "catalog_read": {"rate": 100.0, "burst": 20},
    "ingestion": {"rate": 10.0, "burst": 5},
}

#: Client-supplied headers the limiter never trusts (bypassed).
UNTRUSTED_HEADERS = frozenset(
    {
        "x-rate-limit-limit",
        "x-rate-limit-remaining",
        "x-rate-limit-reset",
        "x-forwarded-for",
    }
)


class BudgetLimiter:
    """Token-bucket budget limiter with an injectable virtual clock."""

    def __init__(self, *, clock=None, limits: dict | None = None) -> None:
        self._clock = clock if clock is not None else time.monotonic
        self._limits = limits if limits is not None else OPERATION_CLASS_LIMITS
        self._buckets: dict[tuple, list] = {}

    def _key(self, principal: str, tenant: str, operation_class: str) -> tuple:
        return (principal, tenant, operation_class)

    def check(
        self,
        *,
        principal: str,
        tenant: str,
        operation_class: str,
        now: float | None = None,
        headers: dict | None = None,
    ) -> dict[str, Any]:
        """Return an allow/deny decision with retry guidance."""
        limit = self._limits.get(operation_class)
        if limit is None:
            raise ValueError(f"unknown operation class {operation_class!r}")
        now = self._clock() if now is None else now

        # Untrusted client headers are ignored, never consulted.
        ignored_headers = sorted(
            name for name in (headers or {}) if str(name).lower() in UNTRUSTED_HEADERS
        )

        key = self._key(principal, tenant, operation_class)
        tokens, last = self._buckets.get(key, (float(limit["burst"]), now))
        elapsed = max(0.0, now - last)
        tokens = min(float(limit["burst"]), tokens + elapsed * limit["rate"])

        if tokens >= 1.0:
            tokens -= 1.0
            self._buckets[key] = (tokens, now)
            return {
                "allowed": True,
                "retry_after_seconds": None,
                "remaining": int(tokens),
                "limit": limit["burst"],
                "ignored_headers": ignored_headers,
            }

        retry_after = (1.0 - tokens) / limit["rate"]
        self._buckets[key] = (tokens, now)
        return {
            "allowed": False,
            "retry_after_seconds": retry_after,
            "remaining": 0,
            "limit": limit["burst"],
            "ignored_headers": ignored_headers,
        }
