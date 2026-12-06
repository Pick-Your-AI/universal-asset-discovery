"""Trusted tenant scope propagation package (E13-20 isolation contract)."""

from .tenant_scope import (
    ERROR_CODE_MAP,
    SCOPE_SOURCE,
    TENANT_UUID_RE,
    ScopeError,
    TenantScope,
    assert_client_tenant_matches,
)
from .tenant_query import (
    PooledConnectionContext,
    QueryExecutor,
    StubQueryExecutor,
    TenantBoundQuery,
    TenantTransaction,
)
from .tenant_job import (
    DEFAULT_MAX_JOB_PAYLOAD_BYTES,
    TenantBoundJob,
    enqueue_bound_job,
    run_job,
)
from .tenant_export import (
    DEFAULT_MAX_ROWS,
    HARD_ROW_CAP,
    ExportSpec,
    StubExportStore,
    build_bounded_export,
)

__all__ = [
    "DEFAULT_MAX_JOB_PAYLOAD_BYTES",
    "DEFAULT_MAX_ROWS",
    "ERROR_CODE_MAP",
    "HARD_ROW_CAP",
    "SCOPE_SOURCE",
    "TENANT_UUID_RE",
    "ExportSpec",
    "PooledConnectionContext",
    "QueryExecutor",
    "ScopeError",
    "StubExportStore",
    "StubQueryExecutor",
    "TenantBoundJob",
    "TenantBoundQuery",
    "TenantScope",
    "TenantTransaction",
    "assert_client_tenant_matches",
    "build_bounded_export",
    "enqueue_bound_job",
    "run_job",
]
