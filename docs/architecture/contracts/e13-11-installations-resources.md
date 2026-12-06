# E13-11 - Installation Sightings API Contract

Status: Accepted initial contract for `UAD-E13-WP11-T01` ([#970](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/970))

Parent: `UAD-E13-WP11` ([#954](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/954)) - native children: fixtures #993, contract verification #994. Depends on E13-03 ([#914](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/914)); follows the E13-08 observation read contract (#967).

## 1. Purpose and scope

This contract defines the tenant/device-scoped read API for installation sightings: which software was observed on which device profile, when, and how certain that is. State is derived from recorded snapshots and uninstall events, never stored as a guess.

Implementation: `services/api/installations/resources/installation_resource_models.py` and `installation_resource_service.py`. Fixture: `services/api/installations/resources/installations-resources-fixtures.json`. Tests: `services/api/installations/resources/test_api_installations_resources.py`.

No collector runs synchronously: the API only reads stored sightings.

## 2. Tenant and device scope

- Tenant scope comes from the verified principal (`TenantScope`, #979). The path tenant and request-context tenant must equal it, or the answer is `403 UAD_AUTH_TENANT_MISMATCH`.
- Reads are authorized by the E13-03 route matrix on `GET /api/v1/tenants/{tenant_id}/installations` (`tenant:read`, interactive principals). Collector credentials are denied (`403`).
- `device_id`, `profile_kind`, `state` and `software` are optional filters; they narrow a tenant read and never widen it.
- A record outside the caller's tenant is treated exactly like a missing one: the same `404 UAD_RESOURCE_NOT_FOUND` document.
- No response contains a tenant ID.

## 3. Resources

<!-- BEGIN RESOURCE TABLE -->
| resource | path | scope |
|---|---|---|
| installations | `GET /api/v1/tenants/{tenant_id}/installations` | tenant, optional device/profile/state/software filters |
| installation | `GET /api/v1/tenants/{tenant_id}/installations/{installation_id}` | tenant; cross-tenant is 404 |
<!-- END RESOURCE TABLE -->

## 4. Derived state: observed / removed / unknown

The state is computed from the recorded sightings on every read:

| Latest evidence | State | Removal implied |
| --- | --- | --- |
| Present snapshot | `observed` | no |
| Uninstall event at or after the last present snapshot | `removed` | yes |
| Complete snapshot absent after a present snapshot | `removed` | yes |
| **Partial snapshot absent** after a present snapshot | `unknown` | **no** |
| Partial snapshot absent with no present snapshot | `unknown` | no |
| Two snapshots at the same time disagreeing | `unknown` | no |

- **Absence from a partial snapshot is not removal.** A partial snapshot (for example `permission_denied`) can miss software that is installed, so the state stays `unknown`, `removed_at` is `null` and the reason is recorded.
- **An upgrade is not a removal.** A later present snapshot with a new version yields `observed`, `version.current` = newest, `version.previous` = earlier distinct versions and `version.upgraded: true`.
- **An uninstall event wins** over an older present snapshot; a later present snapshot wins over an older uninstall (reinstall).
- A conflicting pair of snapshots is never resolved by picking one: the state is `unknown` with `conflicting_evidence`.

## 5. Dates and uncertainty

`dates` always carries `first_observed_at`, `last_observed_at`, `removed_at` and `last_snapshot_at` (nullable, never invented).

`uncertainty` carries:

- `level` (`low`, `medium`, `high`);
- `reasons` (stable codes: `partial_snapshot_absence`, `permission_denied`, `stale_observation`, `conflicting_evidence`, `never_observed`, `stale_removal`);
- `removal_implied` (true only for a justified removal);
- `coverage` of the latest snapshot (`complete`, `partial`, `none`).

A positive observation older than seven days is still `observed` but `high` uncertainty with `stale_observation`. A stale removal is `medium` with `stale_removal`.

## 6. Profile separation

A user profile and the system profile are different installation identities even for the same software on the same device: the identity is `(tenant, device, profile_kind, profile_id, software)`. They are stored and served separately, and a read for one profile never contains the other profile's facts.

## 7. Pagination and error envelopes

Collections return `{cursor, next_cursor, items[]}` with E13-01 opaque signed keyset cursors bound to the tenant, viewer and filters. `limit` defaults to 50 and is bounded at 200; no offset is accepted.

Errors are canonical RFC 9457 problem documents: `401` unauthenticated, `403` forbidden or tenant mismatch, `404` unknown/cross-tenant, `400` malformed request or cursor.

## 8. Fixture cases

<!-- BEGIN CASE TABLE -->
| case | expected |
|---|---|
| `list-tenant` | 200 items=10 |
| `list-device` | 200 items=9 |
| `list-state-unknown` | 200 items=3 |
| `list-state-removed` | 200 items=2 |
| `list-profile-user` | 200 items=1 |
| `detail-observed` | 200 state=observed removal_implied=False current_version=1.0.0 |
| `detail-upgraded` | 200 state=observed current_version=2.0.0 upgraded=True |
| `detail-removed` | 200 state=removed removal_implied=True |
| `detail-partial-absence` | 200 state=unknown removal_implied=False current_version=None |
| `detail-conflicting` | 200 state=unknown removal_implied=False |
| `detail-stale` | 200 state=observed |
| `detail-uninstall` | 200 state=removed removal_implied=True |
| `detail-cross-tenant` | 404 code=UAD_RESOURCE_NOT_FOUND |
| `detail-missing` | 404 code=UAD_RESOURCE_NOT_FOUND |
| `collector-denied` | 403 code=UAD_AUTH_FORBIDDEN |
| `tenant-mismatch` | 403 code=UAD_AUTH_TENANT_MISMATCH |
| `missing-scope` | 403 code=UAD_AUTH_FORBIDDEN |
| `invalid-cursor` | 400 code=UAD_REQ_INVALID_CURSOR |
| `pagination` | 200 items=1 |
| `unauthenticated` | 401 code=UAD_AUTH_UNAUTHENTICATED |
| `write-method` | 403 code=UAD_AUTH_FORBIDDEN |
<!-- END CASE TABLE -->

## 9. Executable contract and tests

```text
PYTHONPATH=packages pytest -p no:cacheprovider -q services/api/installations/resources/
```

The suite covers every fixture case, identical cross-tenant and missing documents, partial-absence non-removal, upgrade non-removal, complete-absence removal, profile separation, stale uncertainty, tenant-ID absence, cursor binding to tenant and filters, store validation, fixture validation and document/fixture sync.

## 10. Deferred

- No PostgreSQL or live HTTP server: the contract runs against an in-memory store.
- Software catalog matching of installation identities is a separate matcher concern.
- Rate limiting, audit events and retention are E13/E14 concerns.
- Native children #993/#994 own the planned `tests/fixtures/uad/e13/installations/...` and `tests/contracts/uad/e13/installations/...` paths.
- `project/platform-matrix.yaml` remains `not-yet-verified`.

## 11. References

- E13-01 API conventions: `docs/architecture/contracts/e13-01-architecture-contracts.md`
- E13-02 principals: `docs/architecture/contracts/e13-02-auth-identity.md`
- E13-03 authorization: `docs/architecture/contracts/e13-03-auth-policy.md`
- E13-08 observation reads: `docs/architecture/contracts/e13-08-observations-resources.md`
- Three collections: `docs/architecture/three-collections.md`
- Tenant isolation: `services/api/isolation/tenant/`
- RFC 9457: https://www.rfc-editor.org/rfc/rfc9457
