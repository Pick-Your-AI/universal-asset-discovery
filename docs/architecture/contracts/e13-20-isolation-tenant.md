# E13-20 — Trusted Tenant Scope Propagation Contract

Status: Accepted initial contract for `UAD-E13-WP20-T01` ([#979](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/979))

## 1. Purpose and Scope

This contract defines how `services/api/isolation/tenant/` propagates the tenant boundary proven by E13-02 ([e13-02-auth-identity.md](e13-02-auth-identity.md)) and E13-03 ([e13-03-auth-policy.md](e13-03-auth-policy.md)) into resource queries, transactions, background jobs, and bounded exports. The shared catalog plane stays out of scope (it is tenant-agnostic by [e13-01-architecture-contracts.md](e13-01-architecture-contracts.md)).

## 2. Scope Provenance

`TenantScope` is immutable and can **only** be created with `TenantScope.from_principal(principal)`, which reads the tenant verified by the identity/policy layers. Client-supplied tenant values (headers, path parameters, query parameters, request bodies) are never a scope source; `assert_client_tenant_matches(scope, client_value)` tolerates an absent or equal client value and rejects any disagreement. Every consumer below fails closed when no scope is bound.

## 3. Queries and Transactions

- `TenantBoundQuery` refuses any query without a bound scope (`tenant_scope_missing`). A query plan carrying a client `tenant_id` is rejected on mismatch (`tenant_override_rejected`); the enforced tenant always comes from the scope.
- `TenantTransaction` statements, commits, and rollbacks all require an active tenant-scoped transaction. Commit and rollback reset the binding, so the next transaction must bind a scope again.
- The two-tenant same-UUID fixture proves isolation: one object UUID exists in two tenants, and the same query returns only the scoped tenant's row.

## 4. Pooled Connection Context Reset

A pooled connection context carries a leased `TenantScope`. Leasing a context that still holds a previous tenant's scope is a pooled-context leak and fails closed (`pooled_context_leak`); the `release()` path proves the reset, and only then may the next tenant lease the context. A context without a leased scope refuses to execute queries (`tenant_scope_missing`).

## 5. Background Jobs

`enqueue_bound_job` captures the verified principal's tenant scope at enqueue time. Job specs and job query plans may not carry a client `tenant_id` (`tenant_override_rejected`), and payloads are bounded (`DEFAULT_MAX_JOB_PAYLOAD_BYTES`). `run_job` executes the job's queries through a `TenantBoundQuery` bound to the captured scope; a job arriving at the worker without a bound scope fails closed. Background work can therefore never read another tenant's rows.

## 6. Bounded Exports

`build_bounded_export` requires a scope (`tenant_scope_missing`), rejects a client tenant that disagrees with the scope (`tenant_override_rejected`), and enforces paging: a page size is mandatory, the hard cap is `HARD_ROW_CAP = 10000` (`export_bound_exceeded` above it), and cursors are opaque tokens. Exports iterate pages via `next_cursor`; every page is filtered by the scoped tenant, so a bounded export can never stream cross-tenant rows.

## 7. Non-Leaking Error Contract

Every failure raises `ScopeError(reason, audit_reason)` and renders as a canonical E13-01 RFC 9457 problem document with empty `details`; the audit reason is never serialized.

| Failure Condition | `reason` | External Code | HTTP |
| --- | --- | --- | --- |
| Query/statement/export/job without a bound scope | `tenant_scope_missing` | `UAD_INTERNAL` | 500 |
| Malformed principal tenant while building a scope | `invalid_tenant_scope` | `UAD_INTERNAL` | 500 |
| Client tenant value disagrees with the bound scope | `tenant_override_rejected` | `UAD_AUTH_TENANT_MISMATCH` | 403 |
| Pooled connection leased without reset, or re-entrant transaction | `pooled_context_leak` | `UAD_INTERNAL` | 500 |
| Export page missing/over cap, invalid cursor, over-bound job payload | `export_bound_exceeded` | `UAD_REQ_INVALID_FORMAT` | 400 |

## 8. Executable Implementation and Tests

- Implementation: `services/api/isolation/tenant/tenant_scope.py`, `tenant_query.py`, `tenant_job.py`, `tenant_export.py`. Module names are unique within `services/api/` and do not collide with the identity, policy, or contracts packages.
- Synthetic fixture: `services/api/isolation/tenant/fixtures.json` (two-tenant same-UUID rows, export bounds, job spec, pooled-reset cases).
- Tests: `services/api/isolation/tenant/test_api_tenant_isolation.py` — 15 tests covering scope provenance, fail-closed queries/transactions, client override rejection, two-tenant same-UUID isolation, pooled connection reset, job scope capture, bounded exports, and non-leaking problem documents.
- Run: `PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages pytest -p no:cacheprovider -q services/api/isolation/tenant/`
