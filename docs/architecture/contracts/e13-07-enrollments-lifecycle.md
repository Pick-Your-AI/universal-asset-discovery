# E13-07 - Enrollment Lifecycle API Contract

Status: Accepted initial contract for `UAD-E13-WP07-T01` ([#966](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/966))

Parent: `UAD-E13-WP07` ([#950](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/950)) - native children: fixtures #985, contract verification #986. Depends on E13-03 ([#914](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/914)); builds on the E07 device-enrollment exchange (#498/#499) and the E13-05 membership roles.

## 1. Purpose and scope

This contract defines the API lifecycle for single-use enrollment evidence: issue a token for an intended tenant/device with an expiry, redeem it exactly once into an enrollment, and revoke it so later authentication fails. It stores only the token digest and never re-serves the token.

Implementation: `services/api/enrollments/lifecycle/enrollment_lifecycle_models.py` and `enrollment_lifecycle_service.py`. Fixture: `services/api/enrollments/lifecycle/enrollment-lifecycle-fixtures.json`. Tests: `services/api/enrollments/lifecycle/test_api_enrollments_lifecycle.py`.

## 2. Resources

<!-- BEGIN RESOURCE TABLE -->
| resource | method | path | principal |
|---|---|---|---|
| issue | `POST` | `/api/v1/tenants/{tenant_id}/enrollments` | active owner/admin |
| list | `GET` | `/api/v1/tenants/{tenant_id}/enrollments` | active owner/admin |
| detail | `GET` | `/api/v1/tenants/{tenant_id}/enrollments/{enrollment_id}` | active owner/admin |
| redeem | `POST` | `/api/v1/tenants/{tenant_id}/enrollments/redeem` | single-use token (body) |
| revoke | `POST` | `/api/v1/tenants/{tenant_id}/enrollments/{enrollment_id}/revoke` | active owner/admin |
<!-- END RESOURCE TABLE -->

Admin operations require an active tenant membership with role `owner` or `admin` (E13-03/E13-05). The redeem operation is authorized by possession of the token, not by a principal.

## 3. Token storage

- Tokens have the form `uen_` + 16..128 URL-safe characters. The server stores only `sha256:<hex>` (the digest function of the #498 exchange).
- The token value is returned once, in the `201` issue response with `token_shown_once: true`. It is never logged, stored in the record or audit, or re-served; list/detail views carry `token_storage: "digest_only"`.
- The fixture seeds tokens for tests; the store receives only their digests.

## 4. Binding and expiry

- A grant is bound to exactly one tenant and one intended device; redemption must present that tenant in the path and that device in the body.
- Expiry is required and bounded: `ttl_seconds` is 60..900 (the #498 maximum). An expired grant is denied and its status is `expired`.
- At most one active (`issued`) enrollment per tenant/device; a second issue is `409 UAD_CONFLICT`.

## 5. Redemption: atomic, single use, uniform denial

Redemption runs under one lock, so concurrent redemptions of the same token have exactly one winner. It is denied for an unknown token, wrong tenant, revoked grant, expiry, replay (double use) or device mismatch.

Every denial is externally identical: `401 UAD_AUTH_UNAUTHENTICATED` with the canonical generic problem document. The internal reason (`unknown_token`, `wrong_tenant`, `revoked`, `expired`, `replayed`, `device_mismatch`) is written only to the append-only internal audit log and is never returned.

## 6. Revocation

- An owner/admin may revoke any enrollment in their tenant with a 3..200 character reason.
- Revocation is terminal: the record becomes `revoked` (a version bump and an audit event), and any later redemption or authentication with that evidence is denied.
- Revoking an already-revoked enrollment is idempotent (`200`, `audit_event: null`).
- A foreign-tenant or unknown enrollment ID is `404`, identical for both.

## 7. Pagination and error envelopes

Lists use the E13-01 `{cursor, next_cursor, items[]}` envelope with opaque signed keyset cursors bound to the tenant, viewer and filters; no offset is accepted. `limit` defaults to 50 and is bounded at 200.

Errors are canonical RFC 9457 problem documents: `401` unauthenticated/denial, `403` forbidden or tenant mismatch, `404` unknown/cross-tenant, `400` malformed request, `409` conflict.

## 8. Fixture cases

<!-- BEGIN CASE TABLE -->
| case | op | expected |
|---|---|---|
| `issue-by-admin` | issue | 201 token_shown=True |
| `issue-by-member` | issue | 403 code=UAD_AUTH_FORBIDDEN |
| `issue-cross-tenant` | issue | 403 code=UAD_AUTH_TENANT_MISMATCH |
| `issue-invalid-ttl` | issue | 400 code=UAD_REQ_INVALID_FORMAT |
| `issue-duplicate-active` | issue | 409 code=UAD_CONFLICT |
| `issue-unauthenticated` | issue | 401 code=UAD_AUTH_UNAUTHENTICATED |
| `redeem-valid` | redeem | 200 status=redeemed |
| `redeem-double-use` | redeem | 401 code=UAD_AUTH_UNAUTHENTICATED |
| `redeem-expired` | redeem | 401 code=UAD_AUTH_UNAUTHENTICATED |
| `redeem-revoked` | redeem | 401 code=UAD_AUTH_UNAUTHENTICATED |
| `redeem-wrong-tenant` | redeem | 401 code=UAD_AUTH_UNAUTHENTICATED |
| `redeem-unknown-token` | redeem | 401 code=UAD_AUTH_UNAUTHENTICATED |
| `redeem-device-mismatch` | redeem | 401 code=UAD_AUTH_UNAUTHENTICATED |
| `redeem-racing` | race | - winners=1 denials=7 |
| `revoke-by-admin` | revoke | 200 status=revoked |
| `revoke-idempotent` | revoke | 200 status=revoked |
| `revoke-cross-tenant` | revoke | 404 code=UAD_RESOURCE_NOT_FOUND |
| `revoke-by-member` | revoke | 403 code=UAD_AUTH_FORBIDDEN |
| `list-admin` | list | 200 items=4 |
| `list-device-filter` | list | 200 items=1 |
| `list-pagination` | list | 200 items=1 |
| `list-member-denied` | list | 403 code=UAD_AUTH_FORBIDDEN |
| `detail-admin` | get | 200 |
| `detail-cross-tenant` | get | 404 code=UAD_RESOURCE_NOT_FOUND |
<!-- END CASE TABLE -->

## 9. Executable contract and tests

```text
PYTHONPATH=packages pytest -p no:cacheprovider -q services/api/enrollments/lifecycle/
```

The suite covers every fixture case, digest-only storage of seed and issued tokens, identical redemption denials, revocation preventing redemption, the single-winner race, cross-tenant 404s and tenant-ID absence, view redaction, duplicate-digest rejection, fixture validation and document/fixture sync.

## 10. Deferred

- No PostgreSQL or live HTTP transport: the contract runs against an in-memory store with a real lock for the race test.
- Approval/consent preview flow, re-enrollment lineage, credential rotation and revocation after enrollment (#1157) are adjacent E07 work.
- Rate limiting, audit persistence and retention are E13/E14 concerns.
- Native children #985/#986 own the planned `tests/fixtures/uad/e13/enrollments/...` and `tests/contracts/uad/e13/enrollments/...` paths.
- `project/platform-matrix.yaml` remains `not-yet-verified`.

## 11. References

- Device enrollment exchange: `schemas/user-data/device-enrollment/` (#498/#499)
- E13-01 API conventions: `docs/architecture/contracts/e13-01-architecture-contracts.md`
- E13-02 principals: `docs/architecture/contracts/e13-02-auth-identity.md`
- E13-03 authorization: `docs/architecture/contracts/e13-03-auth-policy.md`
- E13-05 membership roles: `docs/architecture/contracts/e13-05-organizations-membership.md`
- Tenant isolation: `services/api/isolation/tenant/`
- RFC 9457: https://www.rfc-editor.org/rfc/rfc9457
