"""PostgreSQL (psycopg v3) role-scoped transaction management and tenant executor."""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
from enum import Enum
import re
from typing import Any, Callable, Iterator, Mapping
import uuid

from services.api.isolation.tenant.tenant_query import QueryExecutor
from services.api.isolation.tenant.tenant_scope import (
    ScopeError,
    TenantScope,
    assert_client_tenant_matches,
)

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


class PgRole(str, Enum):
    """Allowlisted runtime PostgreSQL NOLOGIN roles (NOBYPASSRLS)."""

    UAD_INGEST_WRITER = "uad_ingest_writer"
    UAD_TENANT_READER = "uad_tenant_reader"
    UAD_CATALOG_READER = "uad_catalog_reader"
    UAD_RAW_WRITER = "uad_raw_writer"
    UAD_RAW_READER = "uad_raw_reader"
    UAD_RAW_REDACTOR = "uad_raw_redactor"
    UAD_RETENTION_WORKER = "uad_retention_worker"

    # Lowercase aliases matching exact PostgreSQL role identifiers.
    uad_ingest_writer = "uad_ingest_writer"
    uad_tenant_reader = "uad_tenant_reader"
    uad_catalog_reader = "uad_catalog_reader"
    uad_raw_writer = "uad_raw_writer"
    uad_raw_reader = "uad_raw_reader"
    uad_raw_redactor = "uad_raw_redactor"
    uad_retention_worker = "uad_retention_worker"


TENANT_SCOPED_ROLES: frozenset[PgRole] = frozenset(
    {
        PgRole.UAD_INGEST_WRITER,
        PgRole.UAD_TENANT_READER,
        PgRole.UAD_RAW_WRITER,
        PgRole.UAD_RAW_READER,
        PgRole.UAD_RAW_REDACTOR,
        PgRole.UAD_RETENTION_WORKER,
    }
)

CATALOG_ROLES: frozenset[PgRole] = frozenset({PgRole.UAD_CATALOG_READER})


class PgConfigError(RuntimeError):
    """Raised when PgTxManager has no valid connection source configured."""


def coerce_role(role: PgRole | str) -> PgRole:
    """Validate and normalize a runtime PostgreSQL role against PgRole."""
    if isinstance(role, PgRole):
        return role
    if isinstance(role, str):
        try:
            return PgRole(role)
        except ValueError as exc:
            raise ValueError(f"Unsupported PostgreSQL runtime role: {role!r}") from exc
    raise ValueError(f"Unsupported PostgreSQL runtime role type: {type(role).__name__}")


def validate_uuid(value: Any, *, field_name: str = "uuid") -> str:
    """Validate that value is a strict lowercase hyphenated UUID string."""
    if isinstance(value, uuid.UUID):
        normalized = str(value)
    elif isinstance(value, str):
        normalized = value
    else:
        raise ValueError(f"{field_name} must be a lowercase UUID string")
    if not UUID_RE.fullmatch(normalized):
        raise ValueError(f"{field_name} must be a lowercase UUID string")
    return normalized


def validate_tenant_id(tenant_id: Any) -> str:
    """Validate strict tenant UUID or fail closed with ScopeError."""
    if tenant_id is None or tenant_id == "":
        raise ScopeError("tenant_scope_missing", "tenant_id_required_for_pg_role")
    if not isinstance(tenant_id, str) or not UUID_RE.fullmatch(tenant_id):
        raise ScopeError("invalid_tenant_scope", "tenant_id_must_be_lowercase_uuid")
    return tenant_id


def ensure_utc_datetime(value: datetime | float | int) -> datetime:
    """Normalize a datetime or epoch seconds into timezone-aware UTC datetime."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return datetime.fromtimestamp(float(value), tz=timezone.utc)
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    raise TypeError(f"Expected datetime or numeric timestamp, got {type(value).__name__}")


def _connect_psycopg(dsn: str) -> Any:
    """Lazily import psycopg (v3) only when opening a live connection."""
    import psycopg  # noqa: PLC0415

    return psycopg.connect(dsn)


def rows_as_dicts(cur: Any) -> list[dict[str, Any]]:
    """Convert DB-API / psycopg cursor rows into column-keyed dicts."""
    if getattr(cur, "description", None) is None:
        return []
    cols = [getattr(desc, "name", None) or desc[0] for desc in cur.description]
    return [dict(zip(cols, row)) for row in cur.fetchall()]


class PgTxManager:
    """Transaction manager enforcing SET LOCAL ROLE and transaction-local uad.tenant_id."""

    def __init__(
        self,
        dsn: str | None = None,
        *,
        conn: Any | None = None,
        conn_factory: Callable[[], Any] | None = None,
        autoclose: bool = False,
    ) -> None:
        if dsn is not None and not isinstance(dsn, str):
            raise PgConfigError("dsn must be a string when provided")
        self._dsn = dsn
        self._conn = conn
        self._conn_factory = conn_factory
        self._autoclose = autoclose

    @contextmanager
    def _acquire_connection(self) -> Iterator[Any]:
        if self._conn is not None:
            yield self._conn
            return
        if self._conn_factory is not None:
            conn = self._conn_factory()
            try:
                yield conn
            finally:
                if self._autoclose:
                    conn.close()
            return
        if self._dsn is not None:
            conn = _connect_psycopg(self._dsn)
            try:
                yield conn
            finally:
                conn.close()
            return
        raise PgConfigError("PgTxManager requires dsn, conn, or conn_factory")

    @contextmanager
    def transaction(
        self,
        role: PgRole | str,
        tenant_id: str | None = None,
    ) -> Iterator[Any]:
        """Run one transaction with SET LOCAL ROLE and transaction-local uad.tenant_id."""
        resolved_role = coerce_role(role)
        if resolved_role in CATALOG_ROLES:
            if tenant_id is not None:
                raise ScopeError(
                    "tenant_override_rejected",
                    "catalog_role_refuses_tenant_id",
                )
            guc_tenant = ""
        else:
            guc_tenant = validate_tenant_id(tenant_id)

        with self._acquire_connection() as conn:
            with conn.transaction():
                with conn.cursor() as cur:
                    # Role identifier comes strictly from the allowlisted PgRole enum.
                    cur.execute(f"SET LOCAL ROLE {resolved_role.value}")
                    cur.execute("SELECT set_config('uad.tenant_id', %s, true)", (guc_tenant,))
                yield conn


class PsycopgTenantExecutor:
    """QueryExecutor implementation backed by PgTxManager and PostgreSQL RLS."""

    def __init__(
        self,
        tx_manager: PgTxManager,
        *,
        role: PgRole | str = PgRole.UAD_TENANT_READER,
        scope: TenantScope | None = None,
    ) -> None:
        self.tx_manager = tx_manager
        self.role = coerce_role(role)
        if self.role in CATALOG_ROLES and scope is not None:
            raise ScopeError("tenant_override_rejected", "catalog_executor_refuses_scope")
        self.scope = scope

    def execute(self, plan: Mapping[str, Any]) -> list[Mapping[str, Any]]:
        """Execute a parameterized SQL query plan inside a role- and tenant-scoped transaction."""
        if not isinstance(plan, Mapping):
            raise ValueError("plan must be a mapping")

        if self.role in CATALOG_ROLES:
            if "tenant_id" in plan and plan["tenant_id"] is not None:
                raise ScopeError(
                    "tenant_override_rejected",
                    "catalog_executor_refuses_tenant_id",
                )
            tenant_id: str | None = None
        elif self.scope is not None:
            if "tenant_id" in plan:
                assert_client_tenant_matches(self.scope, plan["tenant_id"])
            tenant_id = self.scope.tenant_id
        else:
            tenant_id = validate_tenant_id(plan.get("tenant_id"))

        sql = plan.get("sql")
        if not isinstance(sql, str) or not sql.strip():
            raise ValueError("plan must provide a non-empty 'sql' string")
        params = plan.get("params")
        if params is not None and not isinstance(params, (tuple, list, Mapping)):
            raise ValueError("plan 'params' must be a sequence, mapping, or None")

        with self.tx_manager.transaction(self.role, tenant_id=tenant_id) as conn:
            with conn.cursor() as cur:
                if params is None:
                    cur.execute(sql)
                else:
                    cur.execute(sql, params)
                return rows_as_dicts(cur)


assert isinstance(PsycopgTenantExecutor, type)
_PROTOCOL_CHECK: type[QueryExecutor] = PsycopgTenantExecutor
