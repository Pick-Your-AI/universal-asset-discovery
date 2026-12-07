# Storage and Processing Tenant Boundaries (`UAD-E16-WP05-T01`)

- **Issue:** [#1159](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1159)
- **Fixture:** `tests/fixtures/security/tenant-isolation.json` (synthetic only, zero secrets or keys)
- **Test suite:** `docs/security/test_security_tenant_isolation.py`
- **Reuses:** [E13-20 tenant isolation package](../../services/api/isolation/tenant/) (queries, transactions, jobs, exports, scope) and [E13-03 policy](../architecture/contracts/e13-03-auth-policy.md) principals
- **Grounding:** [three collections](../architecture/three-collections.md), [authorization](authorization.md) (#1158), research brief W14 (`/tmp/uad-research-w14-e16-rbac-isolation.md`)

## 1. Principles

1. **Tenant scope flows from the verified principal.** The trusted `TenantScope` comes only from identity resolution; client-supplied tenant values are compared against it and rejected on mismatch (`UAD_AUTH_TENANT_MISMATCH`).
2. **User data is tenant-scoped everywhere.** Rows, statements, jobs, exports, search keys, and caches under `user_data` all carry and enforce the tenant. Missing scope fails closed (zero rows / rejected writes).
3. **Catalog product data stays tenant-free.** `hardware_catalog` and `software_catalog` rows carry no `tenant_id`; catalog reads are unscoped, and catalog writers have zero `user_data` access.
4. **Background work inherits captured scope.** Jobs capture the tenant at enqueue time; a job without a bound scope fails closed and a job spec carrying a client tenant is rejected.
5. **Caches are tenant-partitioned.** `tenant_isolated` cache keys are prefixed by `tenant_id` and purged on tenant swap or logout; no global unpartitioned cache of user data exists.

## 2. Boundary table

<!-- BEGIN boundary-table -->
| Boundary | Scoped object | Invariant |
| --- | --- | --- |
| storage | `user_data` rows | RLS-style `tenant_id = current_setting('uad.tenant_id')`; non-owner application role sees only its tenant; missing/mismatched context yields zero rows |
| ingest | `user_data` writes | INSERT under the bound scope; cross-tenant or missing scope is rejected |
| api | request path tenant | path/claim tenant must equal the verified scope; mismatch is `UAD_AUTH_TENANT_MISMATCH` |
| jobs | asynchronous job context | scope captured at enqueue from the verified principal; client tenant hints in job specs are rejected |
| exports | bounded export plans | dual-authorized on `(tenant_id, subject_id)`, tenant-scoped rows only, page-bounded with opaque cursors |
| cache | search/cache keys | `tenant_isolated` keys prefixed by `tenant_id`; purged on tenant swap/logout |
| dashboard | dashboard search | catalog product search is tenant-free; user-data search is tenant-scoped through the partitioned cache |
<!-- END boundary-table -->

## 3. Acceptance scenario

Two synthetic tenants share the same `node_name` (`synthetic-node-01`) and `source_record_id` (`src-0001`). The fixture registers the same `object_id` under both tenants with those shared keys. Every boundary (storage read, ingest write, API scope, job execution, export, cache) must then return or admit only the acting tenant's rows — the shared keys can never bridge tenants, and a non-owner application role can never read or write across the boundary.

## 4. Non-owner application role

All storage and ingest checks run under a non-owner application role (no superuser, no bypass): reads return zero rows without a bound scope, writes fail with `tenant_scope_missing`, and cross-tenant attempts are rejected before any statement executes.

## 5. Doc-sync guarantee

The boundary table in §2 is normative. `test_security_tenant_isolation.py` parses it and asserts its boundary names equal the fixture's `boundaries` list, so the doc and the fixture cannot drift.

## 6. Verification

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages pytest -p no:cacheprovider -q docs/security/test_security_tenant_isolation.py
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages pytest -p no:cacheprovider -q tests/contracts/test_e16_wp05_st01_describe_tenant_bound_database_access.py
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 /tmp/uad-preflight-audit.py <worktree> main
```

## 7. Tenant-bound database access (`UAD-E16-WP05-T01-ST01`)

- **Sub-issue:** [#1191](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1191)
- **SQL and role definitions:** [storage DDL](../../database/architecture/storage/storage.sql), [access matrix](../../database/architecture/storage/access_matrix.json), [E14-01 storage contract](../architecture/contracts/e14-01-architecture-storage.md)
- **ST01 fixture block:** `database_access` in `tests/fixtures/security/tenant-isolation.json`
- **ST01 contract test suite:** `tests/contracts/test_e16_wp05_st01_describe_tenant_bound_database_access.py`

### 7.1 Trusted tenant context

- Every database-facing `TenantScope` is constructed exclusively via `TenantScope.from_principal(principal)` from the verified identity principal (`SCOPE_SOURCE = "verified_principal"`). Client headers, path parameters, query parameters, request bodies, and `job_spec` tenant fields are never trusted sources of scope; any mismatched client value is rejected via `assert_client_tenant_matches` with `UAD_AUTH_TENANT_MISMATCH` (`tenant_override_rejected`).
- Inside a database transaction (`TenantTransaction`), the application binds the trusted tenant UUID strictly for the current transaction via `SELECT set_config('uad.tenant_id', '<tenant_uuid>', true)` (`SET LOCAL`). The context clears automatically on `commit()` and `rollback()`, so any statement issued outside an active tenant-bound transaction fails closed with `tenant_scope_missing`.
- Connection pools (`PooledConnectionContext`) must reset session state (`release()` / `DISCARD ALL`) before returning a connection to the pool; leasing a connection that still holds a prior tenant scope fails closed with `pooled_context_leak`.

### 7.2 SQL policy expectations

- Every `user_data` relation (`user_data.tenants`, `user_data.devices`, `user_data.raw_envelopes`, `user_data.observations`, and partitioned/child `user_data` tables) enforces both `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY`.
- Every `user_data` row-level security policy uses the identical predicate for reads and writes:
  ```sql
  USING      (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid)
  ```
- Runtime traffic uses non-owner, least-privilege application roles (`uad_tenant_reader`, `uad_ingest_writer`, `uad_raw_envelope_reader`) with neither `SUPERUSER` nor `BYPASSRLS`. The schema owner `uad_migrator` (`BYPASSRLS`) runs migrations/backfills only and never serves tenant traffic.
- `hardware_catalog` and `software_catalog` carry no `tenant_id` column or unit identifiers and remain readable without tenant scoping.

### 7.3 Missing-context and cross-tenant behavior

- When `uad.tenant_id` is unset (`NULL`) or reset to empty string (`''`), `NULLIF(current_setting('uad.tenant_id', true), '')::uuid` evaluates to `NULL`. Because `tenant_id = NULL` is never true in SQL, `SELECT` against `user_data` produces **0 rows**, and `INSERT`, `UPDATE`, and `DELETE` fail closed with **0 mutated rows** (`WITH CHECK` / `tenant_scope_missing`).
- Malformed (non-UUID) tenant context values fail closed (`invalid_tenant_scope`) and never cast into a valid tenant filter.
- Cross-tenant writes (`INSERT` with another `tenant_id`, or `UPDATE`/`DELETE` targeting another tenant's rows) fail `WITH CHECK` / `assert_client_tenant_matches` (`UAD_AUTH_TENANT_MISMATCH`, **0 mutated rows**).

### 7.4 App-role read row-count contract

The table below mirrors `database_access.app_role_read_cases` in `tests/fixtures/security/tenant-isolation.json`:

<!-- BEGIN app-role-read-counts -->
| Case ID | App Role | Context | Same-Tenant Rows | Other-Tenant Rows | Total Visible Rows | Decision |
| --- | --- | --- | --- | --- | --- | --- |
| app_role_read_tenant_a_all_rows | uad_tenant_reader | tenant_a | 2 | 0 | 2 | allowed |
| app_role_read_tenant_b_all_rows | uad_tenant_reader | tenant_b | 2 | 0 | 2 | allowed |
| app_role_read_shared_keys_tenant_a | uad_tenant_reader | tenant_a | 1 | 0 | 1 | allowed |
| app_role_read_shared_keys_tenant_b | uad_tenant_reader | tenant_b | 1 | 0 | 1 | allowed |
| app_role_read_missing_context_null | uad_tenant_reader | no_scope (NULL) | 0 | 0 | 0 | denied |
| app_role_read_missing_context_empty_string | uad_tenant_reader | no_scope (empty) | 0 | 0 | 0 | denied |
| app_role_read_malformed_context_rejected | uad_tenant_reader | malformed | 0 | 0 | 0 | denied |
| app_role_read_client_override_rejected | uad_tenant_reader | tenant_a + override | 0 | 0 | 0 | denied |
| app_role_read_catalog_tenant_free_without_scope | uad_tenant_reader | no_scope (catalog) | 0 | 0 | 2 | allowed |
<!-- END app-role-read-counts -->
