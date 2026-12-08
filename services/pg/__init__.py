"""PostgreSQL (psycopg v3) runtime repositories and role-scoped transaction helpers."""
from __future__ import annotations

from .api_repos import PgCatalogReadRepo, PgRetentionRepo, PgTenantReadRepo
from .connection import (
    CATALOG_ROLES,
    TENANT_SCOPED_ROLES,
    PgConfigError,
    PgRole,
    PgTxManager,
    PsycopgTenantExecutor,
)
from .ingest_repos import (
    PgCollectorCredentialStore,
    PgDurableQueue,
    PgObservationSink,
    PgProjectionWriter,
    stable_observation_id,
)

__all__ = [
    "CATALOG_ROLES",
    "PgCatalogReadRepo",
    "PgCollectorCredentialStore",
    "PgConfigError",
    "PgDurableQueue",
    "PgObservationSink",
    "PgProjectionWriter",
    "PgRetentionRepo",
    "PgRole",
    "PgTenantReadRepo",
    "PgTxManager",
    "PsycopgTenantExecutor",
    "TENANT_SCOPED_ROLES",
    "stable_observation_id",
]
