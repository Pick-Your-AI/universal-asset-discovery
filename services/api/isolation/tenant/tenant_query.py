"""Tenant-scoped query contexts, transactions and pooled-connection reset (E13-20).

Every database interaction is bound to a TenantScope at runtime. Without a
bound scope, queries and statements fail closed. Client-supplied tenant
filters are rejected when they disagree with the scope (the enforced
tenant always comes from the scope), and pooled connection contexts must
be reset between leases or the next lease fails closed.

Standard library only (Python 3.12+).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping, Protocol

from .tenant_scope import ScopeError, TenantScope, assert_client_tenant_matches


class QueryExecutor(Protocol):
    """Executes a scoped query plan; backend failures raise."""

    def execute(self, plan: Mapping[str, Any]) -> list[Mapping[str, Any]]: ...


class StubQueryExecutor:
    """Deterministic offline executor simulating user_data rows keyed by
    (tenant_id, object_id) - the two-tenant same-UUID fixture."""

    def __init__(self, rows: list[Mapping[str, Any]] | None = None, *, fail: bool = False) -> None:
        self._rows: dict[tuple[str, str], dict[str, Any]] = {}
        for row in rows or []:
            self._rows[(str(row["tenant_id"]), str(row["object_id"]))] = dict(row)
        self.fail = fail

    def execute(self, plan: Mapping[str, Any]) -> list[Mapping[str, Any]]:
        if self.fail:
            raise RuntimeError("Simulated query backend failure")
        tenant_id = plan.get("tenant_id")
        object_id = plan.get("object_id")
        if not isinstance(tenant_id, str) or not isinstance(object_id, str):
            return []
        row = self._rows.get((tenant_id, object_id))
        return [row] if row is not None else []


@dataclass
class TenantBoundQuery:
    """Query executor wrapper that enforces a bound tenant scope."""

    executor: QueryExecutor
    scope: TenantScope | None = None

    def bind(self, scope: TenantScope) -> None:
        self.scope = scope

    def execute(self, plan: Mapping[str, Any]) -> list[Mapping[str, Any]]:
        if self.scope is None:
            raise ScopeError("tenant_scope_missing", "query_without_tenant_scope")
        plan = dict(plan)
        if "tenant_id" in plan:
            # Client-supplied tenant filter: tolerated only when equal; the
            # enforced value always comes from the scope.
            assert_client_tenant_matches(self.scope, plan["tenant_id"])
        plan["tenant_id"] = self.scope.tenant_id
        return self.executor.execute(plan)


@dataclass
class TenantTransaction:
    """Transaction whose statements all carry one mandatory tenant scope."""

    scope: TenantScope | None = None
    _active: bool = False

    def begin(self, scope: TenantScope) -> None:
        if self._active:
            raise ScopeError("pooled_context_leak", "transaction_already_active")
        self.scope = scope
        self._active = True

    def statement(self, sql_hint: str) -> str:
        """Fail closed when no active tenant-scoped transaction exists."""
        if not self._active or self.scope is None:
            raise ScopeError("tenant_scope_missing", "statement_without_tenant_transaction")
        return f"{sql_hint} /* tenant={self.scope.tenant_id} */"

    def commit(self) -> None:
        self._require_active()
        self._reset()

    def rollback(self) -> None:
        self._require_active()
        self._reset()

    def _require_active(self) -> None:
        if not self._active:
            raise ScopeError("tenant_scope_missing", "transaction_not_active")

    def _reset(self) -> None:
        self._active = False
        self.scope = None


@dataclass
class PooledConnectionContext:
    """Simulates one pooled connection whose tenant context must reset.

    A lease on a context that still carries a previous tenant is a
    pooled-context leak and fails closed; the release() path proves the
    reset invariant before the next tenant can lease it.
    """

    _scope: TenantScope | None = field(default=None, init=False)

    @property
    def scope(self) -> TenantScope | None:
        return self._scope

    def lease(self, scope: TenantScope) -> None:
        if self._scope is not None:
            raise ScopeError("pooled_context_leak", "connection_leased_without_reset")
        self._scope = scope

    def release(self) -> None:
        self._scope = None

    def execute(self, plan: Mapping[str, Any], executor: QueryExecutor) -> list[Mapping[str, Any]]:
        """Run a query through the pooled context under its leased scope."""
        if self._scope is None:
            raise ScopeError("tenant_scope_missing", "pooled_connection_without_scope")
        return TenantBoundQuery(executor=executor, scope=self._scope).execute(plan)
