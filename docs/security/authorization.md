# Action-by-role Authorization Policy (`UAD-E16-WP04-T01`)

- **Issue:** [#1158](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1158) · Subtask [#1189](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1189) (`UAD-E16-WP04-T01-ST01`)
- **Fixture:** `tests/fixtures/security/authorization.json` (synthetic only, zero secrets or keys)
- **Test suite:** `docs/security/test_security_authorization.py` · ST01 contract suite: `tests/contracts/test_e16_wp04_st01_create_permission_matrix.py`
- **Aligned with:** [E13-03 centralized policy](../architecture/contracts/e13-03-auth-policy.md), [E13-02 identity](../architecture/contracts/e13-02-auth-identity.md), [E13-01 contracts](../architecture/contracts/e13-01-architecture-contracts.md), [security architecture](architecture.md), research brief W14 (`/tmp/uad-research-w14-e16-rbac-isolation.md`)

## 1. Principles

1. **Default deny.** Every role/action pair not declared in the permission matrix is denied (`default_deny`), including unknown roles and unknown actions.
2. **Tenant from trusted context only.** The tenant is derived from the verified principal and the request path context, never from client-supplied overrides. A context tenant that is missing or does not match the object tenant denies (`tenant_mismatch`).
3. **Least scope.** The collector credential is bound to exactly one enrolled `(tenant_id, device_id)` pair; ingest outside that pair denies (`device_mismatch` / `tenant_mismatch`).
4. **Capability opt-in.** Default-off capabilities (operator maintenance) require a signed policy opt-in; without it they deny (`capability_unavailable`).
5. **Non-leaking denials.** Denials render the canonical generic problem document; internal reasons stay server-side.

## 2. Permission matrix

<!-- BEGIN permission-matrix -->
| Role | Declared actions | Scope |
| --- | --- | --- |
| user | enrollment:create, inventory:read, consent:admin | own tenant |
| tenant_admin | enrollment:create, inventory:read, consent:admin, tenant:admin | own tenant |
| collector_service | ingest:write | own tenant and own device |
| catalog_reader | catalog:read | unscoped public catalogs |
| operator | operator:maintenance | org scope, signed opt-in required |
| catalog_maintainer (service role) | catalog:curate | admission gate rejects unit, tenant, and raw observation fields |
<!-- END permission-matrix -->

Catalog curation is service-role-only: no API principal (user, tenant_admin, collector_service, catalog_reader, operator) may curate catalogs; every such attempt is `default_deny`. The `catalog_maintainer` service role writes `hardware_catalog`/`software_catalog` only, with zero `user_data` access.

Each role in the permission matrix carries a distinct set of allowed actions. Global catalog read (`catalog:read`, unscoped public catalogs) and tenant inventory read (`inventory:read`, `tenant_scoped` `user_data`) are not interchangeable: roles authorized for `inventory:read` (`user`, `tenant_admin`) are denied `catalog:read` (`default_deny`), and `catalog_reader` is denied `inventory:read` (`default_deny`) with or without a tenant context. Admin rights (`tenant:admin`) are bound to an explicit tenant and fail closed (`tenant_mismatch`) if either the verified context tenant or the target object tenant is missing or mismatched.

## 3. Scope rules

- `tenant_scoped`: `enrollment:create`, `ingest:write`, `inventory:read`, `consent:admin`, `tenant:admin` — context tenant must equal the object tenant; a missing context tenant fails closed.
- `device_scoped`: `ingest:write` — the collector context device must equal the enrolled device.
- `opt_in_required`: `operator:maintenance` — signed policy opt-in required.
- `unscoped`: `catalog:read`, `catalog:curate` — no tenant context involved.

## 4. Case inventory

Every declared permission has a same-tenant positive case and a synthetic mismatched-scope negative case; every unlisted pair of interest has a default-deny negative; unknown role, unknown action, and opt-in-off are uncertainty cases. The full table lives in `tests/fixtures/security/authorization.json` (`cases`), and `docs/security/test_security_authorization.py` table-tests each case.

## 5. Doc-sync guarantee

The permission matrix table in §2 is the normative contract. `test_security_authorization.py` parses the marker-delimited table and asserts it is identical to the fixture's `matrix` — the doc and the fixture can never drift.

## 6. Verification

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages pytest -p no:cacheprovider -q docs/security/test_security_authorization.py tests/contracts/test_e16_wp04_st01_create_permission_matrix.py
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 /tmp/uad-preflight-audit.py <worktree> main
```
