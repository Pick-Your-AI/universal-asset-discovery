# E13-20 Synthetic Tenant Isolation Fixtures (`UAD-E13-WP20-T01-ST01`)

Synthetic-only offline test fixtures, expected outputs, and negative controls for [UAD-E13-WP20-T01-ST01](../../../../../../prompts/work-items/UAD-E13-WP20-T01-ST01.md) (#1037), verifying the contract in `docs/architecture/contracts/e13-20-isolation-tenant.md` against the parent `UAD-E13-WP20-T01` package `services/api/isolation/tenant/`.

## Files

- `cases.json`: Canonical synthetic tenant isolation cases (`synthetic: true`) covering:
  - **Two-tenant same UUID fixture**: The identical `object_id` UUID (`cafebabe-0000-4000-8000-000000009979`) exists simultaneously under `tenant_alpha` and `tenant_beta` in `user_data` alongside tenant-unique objects and an empty `tenant_gamma`. Queries under `TenantBoundQuery` return only the scoped tenant's row.
  - **Scope provenance**: `TenantScope.from_principal` builds an immutable scope from verified `InteractiveUserPrincipal` and `CollectorServicePrincipal` objects; `assert_client_tenant_matches` tolerates absent (`None`) or matching client tenant values.
  - **Transactions**: `TenantTransaction` binds a `TenantScope` for statements and clears the binding on both `commit()` and `rollback()`.
  - **Pooled connection context reset**: `PooledConnectionContext` binds a leased `TenantScope`, isolates same-UUID queries for `tenant_alpha`, proves reset via `release()`, and isolates subsequent reuse by `tenant_beta` with zero residual state.
  - **Background jobs**: `enqueue_bound_job` captures `TenantScope` at enqueue time from the verified principal (within `DEFAULT_MAX_JOB_PAYLOAD_BYTES = 262144`) and `run_job` executes `query_plan` under the captured scope.
  - **Bounded exports**: `build_bounded_export` enforces paging up to `HARD_ROW_CAP = 10000`, and `StubExportStore` paginates with opaque `next_cursor` tokens strictly within the scoped tenant's rows.
- `negative-controls.json`: Synthetic negative controls covering:
  - **Invalid principal provenance (`invalid_tenant_scope`, 500 `UAD_INTERNAL`)**: `None`, spoofed `dict`, malformed UUID, uppercase UUID, and empty tenant values rejected by `TenantScope.from_principal`.
  - **Client tenant override rejection (`tenant_override_rejected`, 403 `UAD_AUTH_TENANT_MISMATCH`)**: Cross-tenant or malformed client values rejected in `assert_client_tenant_matches`, `TenantBoundQuery`, `PooledConnectionContext.execute`, `enqueue_bound_job` (`job_spec` top-level and nested `query_plan`), and `build_bounded_export`.
  - **Missing scope fail-closed (`tenant_scope_missing`, 500 `UAD_INTERNAL`)**: Unbound `TenantBoundQuery`, unstarted or post-commit/post-rollback `TenantTransaction`, unleased or post-release `PooledConnectionContext`, scope-less worker jobs, and scope-less `build_bounded_export`.
  - **Pooled context leaks (`pooled_context_leak`, 500 `UAD_INTERNAL`)**: Re-leasing a `PooledConnectionContext` without `release()` (same or different tenant) and re-entrant `TenantTransaction.begin()`.
  - **Export & job bounds (`export_bound_exceeded`, 400 `UAD_REQ_INVALID_FORMAT`)**: Missing/zero/negative/`> 10000` export `page_size`, empty cursor, and job payload exceeding `262144` bytes.
  - **Non-leaking RFC 9457 problem documents**: Every `ScopeError` renders with empty `details: {}` and never exposes `audit_reason`, foreign `tenant_id`, or `object_id`.
  - **Invariant-removal mutation controls**: Removing any isolation check in a sandboxed in-memory copy of `services/api/isolation/tenant/` modules causes the targeted fixture case or negative control to fail.

All tenant IDs, object IDs, source IDs, principal IDs, and labels are strictly synthetic (`"synthetic": true`, `"synthetic_only": true`, `"contains_real_pii_or_serials": false`).
