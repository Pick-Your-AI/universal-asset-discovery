# E13-05 - Organization Membership and Roles API Contract

Status: Accepted initial contract for `UAD-E13-WP05-T01` ([#916](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/916))

Parent: `UAD-E13-WP05` ([#900](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/900)) - native children: fixtures #981, contract verification #982. Depends on E13-03 ([#914](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/914)) and E07-WP02 ([#496](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/496)).

## 1. Purpose and scope

This contract defines the authorized organization-membership API: scoped visibility over one tenant's roster, and owner-only role changes with last-owner protection and immutable audit context. It builds on the E13-01 request/error conventions, E13-02 typed principals, E13-03 deny-by-default policy and the E07 organization/tenant model (`tenant_membership` is the relationship, roles `owner`/`admin`/`member`).

Implementation: `services/api/organizations/membership/membership_models.py` and `membership_service.py`. Fixture: `services/api/organizations/membership/fixtures.json`. Tests: `services/api/organizations/membership/test_api_organizations_membership.py`.

## 2. Roles and scoped visibility

<!-- BEGIN ROLE TABLE -->
| role | rank | tenant visibility | role changes |
|---|---|---|---|
| `owner` | 3 | full roster | any role, subject to last-owner protection |
| `admin` | 2 | full roster | none (read-only roster) |
| `member` | 1 | self only | none |
<!-- END ROLE TABLE -->

- An **owner** sees the whole tenant roster and may change any role, subject to last-owner protection.
- An **admin** sees the whole tenant roster but cannot change roles.
- A **member** sees only their own membership. A list filter naming a peer, or a detail read of a peer, returns the **same** `404 UAD_RESOURCE_NOT_FOUND` document as an unknown member, so peers cannot be enumerated. Role/status/organization filters from a member are `403`.
- Collectors are not organization members and are denied (`403`).
- A caller without an active membership in the tenant is denied (`403`); a revoked membership loses access immediately, with no cached roster returned.

## 3. Routes

| Method | Path | Visibility |
| --- | --- | --- |
| `GET` | `/api/v1/tenants/{tenant_id}/memberships` | self for members; full roster for owners/admins |
| `GET` | `/api/v1/tenants/{tenant_id}/memberships/{member_id}` | self for members; any member for owners/admins |
| `PATCH` | `/api/v1/tenants/{tenant_id}/memberships/{member_id}` | owners only |

Collections are `{cursor, next_cursor, items[]}` with E13-01 opaque signed cursors bound to the tenant, filters, viewer and viewer role. No offset is accepted.

## 4. Role changes and immutable audit context

A `PATCH` body is exactly `{expected_version, role, reason}`.

- `role` must be a membership role; `reason` is 3..200 characters; `expected_version` is a positive integer.
- A stale version is `409 UAD_CONFLICT` with `details.current_version` (the target's own version, no other data).
- The change creates a new membership version and appends an `AuditEvent` (`event_id`, `request_id`, actor member/role, target member, before/after role, reason, occurred at). Audit events are frozen and append-only: an existing event is never modified or removed. The API response exposes the event without the tenant ID.
- A no-op role change returns the membership unchanged with `audit_event: null`.

## 5. Last-owner protection

A tenant must always keep at least one active owner. Demoting the last active owner - including an owner's voluntary self-demotion - is refused with `409 UAD_CONFLICT` and `details.reason = "last_owner"`. Self-demotion is allowed only for owners and only while another active owner remains; self-promotion is always refused.

## 6. Tenant isolation and fail-closed envelopes

- Tenant scope comes from the verified principal (`TenantScope`); the path tenant and request-context tenant must equal it, otherwise `403 UAD_AUTH_TENANT_MISMATCH`.
- Records are keyed by `(tenant_id, member_id)`. A membership from another tenant is indistinguishable from a missing one (`404`).
- No response contains a tenant ID.
- Failures are canonical E13-01 RFC 9457 problem documents: `401` unauthenticated, `403` forbidden, `404` unknown/cross-tenant, `400` invalid request, `409` conflict. No raw store detail is exposed.

## 7. Fixture cases

<!-- BEGIN CASE TABLE -->
| case | expected |
|---|---|
| `owner-lists-roster` | 200 items=4 |
| `admin-lists-roster` | 200 items=4 |
| `member-lists-self` | 200 items=1 |
| `member-filters-role` | 403 code=UAD_AUTH_FORBIDDEN |
| `member-filters-peer` | 404 code=UAD_RESOURCE_NOT_FOUND |
| `member-fetches-peer` | 404 code=UAD_RESOURCE_NOT_FOUND |
| `member-fetches-unknown` | 404 code=UAD_RESOURCE_NOT_FOUND |
| `member-fetches-self` | 200 role=member |
| `cross-tenant-fetch` | 404 code=UAD_RESOURCE_NOT_FOUND |
| `owner-promotes-member` | 200 role=admin version=2 audit=True |
| `admin-role-change` | 403 code=UAD_AUTH_FORBIDDEN |
| `admin-edits-owner` | 403 code=UAD_AUTH_FORBIDDEN |
| `admin-self-escalation` | 403 code=UAD_AUTH_FORBIDDEN |
| `last-owner-self-demotion` | 409 code=UAD_CONFLICT reason=last_owner |
| `stale-version` | 409 code=UAD_CONFLICT current_version=1 |
| `invalid-role` | 400 code=UAD_REQ_INVALID_FORMAT |
| `unknown-field` | 400 code=UAD_REQ_INVALID_FORMAT |
| `missing-reason` | 400 code=UAD_REQ_INVALID_FORMAT |
| `revoked-caller` | 403 code=UAD_AUTH_FORBIDDEN |
| `collector-caller` | 403 code=UAD_AUTH_FORBIDDEN |
| `unauthenticated` | 401 code=UAD_AUTH_UNAUTHENTICATED |
| `context-tenant-mismatch` | 403 code=UAD_AUTH_TENANT_MISMATCH |
| `path-tenant-mismatch` | 403 code=UAD_AUTH_TENANT_MISMATCH |
| `no-membership-caller` | 403 code=UAD_AUTH_FORBIDDEN |
| `pagination` | 200 items=1 |
<!-- END CASE TABLE -->

## 8. Executable contract and tests

```text
PYTHONPATH=packages pytest -p no:cacheprovider -q services/api/organizations/membership/
```

The suite covers every fixture case, indistinguishable peer/unknown reads, owner/admin/member visibility, cross-tenant isolation, immutable audit events, last-owner protection with a co-owner, membership removal without cached data, role vocabulary, store validation, fixture validation and document/fixture sync.

## 9. Deferred

- No PostgreSQL or live HTTP server: the contract runs against an in-memory store over the `tenant_membership` shape.
- Invitations, membership creation/deletion, organization CRUD and SCIM are adjacent E07/E13 work.
- Rate limiting, audit persistence and retention are E13/E14 concerns.
- Native children #981/#982 own the planned `tests/fixtures/uad/e13/organizations/...` and `tests/contracts/uad/e13/organizations/...` paths.
- `project/platform-matrix.yaml` remains `not-yet-verified`.

## 10. References

- E13-01 API conventions: `docs/architecture/contracts/e13-01-architecture-contracts.md`
- E13-02 principals: `docs/architecture/contracts/e13-02-auth-identity.md`
- E13-03 authorization: `docs/architecture/contracts/e13-03-auth-policy.md`
- Organization and tenant model: `schemas/user-data/organization-and-tenant-model/`
- Tenant isolation: `services/api/isolation/tenant/`
- Three collections: `docs/architecture/three-collections.md`
- RFC 9457: https://www.rfc-editor.org/rfc/rfc9457
