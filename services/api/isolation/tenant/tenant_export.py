"""Bounded, tenant-scoped exports (E13-20 isolation contract).

Exports are page-bounded (no unbounded full scans), carry an opaque
cursor, and always run under the verified tenant scope. Missing scope,
client tenant overrides, and over-bound page sizes fail closed.

Standard library only (Python 3.12+).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from .tenant_scope import ScopeError, TenantScope, assert_client_tenant_matches

DEFAULT_MAX_ROWS = 1000
HARD_ROW_CAP = 10000


@dataclass(frozen=True)
class ExportSpec:
    """Request-side export parameters (client supplied, untrusted)."""

    page_size: int | None = None
    cursor: str | None = None
    tenant_id: str | None = None


def build_bounded_export(
    *,
    scope: TenantScope | None,
    spec: ExportSpec,
    request_id: str,
) -> Mapping[str, Any]:
    """Build a bounded, tenant-scoped export plan.

    - No bound scope -> fail closed (tenant_scope_missing).
    - Client tenant value disagreeing with the scope -> rejected.
    - Missing page size or a page over the hard cap -> rejected.
    - Cursor, when present, must be an opaque non-empty token.
    """
    del request_id  # reserved for the caller's envelope tracing
    if scope is None:
        raise ScopeError("tenant_scope_missing", "export_without_tenant_scope")
    if spec.tenant_id is not None:
        assert_client_tenant_matches(scope, spec.tenant_id)
    page_size = spec.page_size
    if not isinstance(page_size, int) or page_size <= 0:
        raise ScopeError("export_bound_exceeded", "export_page_size_missing_or_invalid")
    if page_size > HARD_ROW_CAP:
        raise ScopeError("export_bound_exceeded", "export_page_over_hard_cap")
    cursor = spec.cursor
    if cursor is not None and (not isinstance(cursor, str) or not cursor):
        raise ScopeError("export_bound_exceeded", "export_cursor_invalid")
    return {
        "tenant_id": scope.tenant_id,
        "page_size": page_size,
        "cursor": cursor,
        "bounded": True,
    }


class StubExportStore:
    """Deterministic offline export store keyed by (tenant_id, object_id)."""

    def __init__(self, rows: list[Mapping[str, Any]] | None = None) -> None:
        self._rows: dict[tuple[str, str], dict[str, Any]] = {}
        for row in rows or []:
            self._rows[(str(row["tenant_id"]), str(row["object_id"]))] = dict(row)

    def export(self, plan: Mapping[str, Any]) -> Mapping[str, Any]:
        tenant_id = plan["tenant_id"]
        page_size = plan["page_size"]
        cursor = plan["cursor"]
        start = int(cursor) if isinstance(cursor, str) and cursor.isdigit() else 0
        rows = [
            row
            for (t, _), row in sorted(self._rows.items())
            if t == tenant_id and row["_ordinal"] >= start
        ]
        page = rows[:page_size]
        next_cursor = str(page[-1]["_ordinal"] + 1) if len(rows) > page_size else None
        return {
            "rows": [{k: v for k, v in row.items() if k != "_ordinal"} for row in page],
            "next_cursor": next_cursor,
        }
