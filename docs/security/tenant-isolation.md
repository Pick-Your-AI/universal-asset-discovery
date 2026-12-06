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
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 /tmp/uad-preflight-audit.py <worktree> main
```
