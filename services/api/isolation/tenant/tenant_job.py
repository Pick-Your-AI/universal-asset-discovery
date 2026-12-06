"""Tenant-scoped background jobs (E13-20 isolation contract).

Jobs capture their tenant scope at enqueue time from the verified
principal; job specs may not carry a client tenant override, and a worker
that receives a job without a bound scope fails closed. Job queries
inherit the captured scope, so background work can never read another
tenant's rows.

Standard library only (Python 3.12+).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from .tenant_query import QueryExecutor, TenantBoundQuery
from .tenant_scope import ScopeError, TenantScope

DEFAULT_MAX_JOB_PAYLOAD_BYTES = 262144


@dataclass(frozen=True)
class TenantBoundJob:
    """A queued job with an immutable tenant scope captured at enqueue."""

    job_id: str
    scope: TenantScope
    query_plan: Mapping[str, Any]
    payload: Any = None


def enqueue_bound_job(
    *,
    principal: Any,
    job_id: str,
    job_spec: Mapping[str, Any],
    max_payload_bytes: int = DEFAULT_MAX_JOB_PAYLOAD_BYTES,
) -> TenantBoundJob:
    """Capture the verified principal's tenant scope into a job.

    A client-supplied tenant_id anywhere in the job spec is rejected:
    background work never inherits tenant hints from the request body.
    """
    scope = TenantScope.from_principal(principal)
    spec = dict(job_spec)
    if "tenant_id" in spec:
        raise ScopeError("tenant_override_rejected", "job_spec_carries_client_tenant")
    payload = spec.get("payload")
    if payload is not None:
        import json  # noqa: PLC0415

        if len(json.dumps(payload, separators=(",", ":")).encode("utf-8")) > max_payload_bytes:
            raise ScopeError("export_bound_exceeded", "job_payload_over_bound")
    query_plan = dict(spec.get("query_plan") or {})
    if "tenant_id" in query_plan:
        raise ScopeError("tenant_override_rejected", "job_query_plan_carries_client_tenant")
    return TenantBoundJob(job_id=job_id, scope=scope, query_plan=query_plan, payload=payload)


def run_job(job: Any, executor: QueryExecutor) -> list[Mapping[str, Any]]:
    """Execute a job; any job without a bound tenant scope fails closed."""
    if not isinstance(job, TenantBoundJob) or not isinstance(job.scope, TenantScope):
        raise ScopeError("tenant_scope_missing", "job_without_tenant_scope")
    query = TenantBoundQuery(executor=executor, scope=job.scope)
    return query.execute(dict(job.query_plan))
