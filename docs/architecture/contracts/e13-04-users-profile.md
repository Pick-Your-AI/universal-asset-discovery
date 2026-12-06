# E13-04 - Users Self-Profile API Contract

Status: Accepted initial contract for `UAD-E13-WP04-T01` ([#915](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/915))

Parent: `UAD-E13-WP04` ([#899](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/899)) - native children: fixtures #947, contract verification #948. Depends on E13-03 ([#914](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/914)).

## 1. Purpose and scope

This contract defines the authenticated user's minimal self-profile and the documented preference update surface. It builds on the E13-01 request/error conventions, the E13-02 typed principals and the E13-03 membership rules, and on the E07 user identity model (#495): the platform principal ID is an opaque tenant-scoped UUID; email and display name are mutable profile claims, never keys.

Implementation: `services/api/users/profile/user_profile_models.py` and `user_profile_service.py`. Fixture: `services/api/users/profile/fixtures.json`. Tests: `services/api/users/profile/test_api_users_profile.py`.

## 2. Routes and self-only rule

| Method | Path | Meaning |
| --- | --- | --- |
| `GET` | `/api/v1/users/{principal_id}/profile` | Read the caller's own minimal profile |
| `PATCH` | `/api/v1/users/{principal_id}/profile/preferences` | Update allowlisted preferences |

`{principal_id}` must equal the verified principal's opaque ID. Any other value - an existing other user or an unknown UUID - returns the **same** `404 UAD_RESOURCE_NOT_FOUND` problem document, so cross-user existence cannot be probed. A malformed ID is `400 UAD_REQ_INVALID_FORMAT`; a valid ID with the wrong method is `403 UAD_AUTH_FORBIDDEN`.

Collector service principals are denied (`403`), as are interactive requests without an active membership matching the principal's tenant. Unauthenticated requests are `401`.

## 3. Minimal projection

```json
{
  "principal_id": "<opaque uuid>",
  "display_name": "Example User A",
  "email": "user-a@example.invalid",
  "preferences": {"theme": "dark", "density": "comfortable", "items_per_page": 25, "notifications_email": false, "timezone": "UTC", "locale": "en"},
  "explicit_preferences": ["items_per_page", "theme"],
  "version": 3,
  "updated_at": "2026-01-01T00:00:00Z"
}
```

Excluded: tenant ID and tenant memberships, roles, scopes, session and credential IDs, other principals' data, device data and catalog data. `preferences` always carries every documented preference (defaults included); `explicit_preferences` says which were set by the user.

## 4. Documented preferences

Only these names are writable. Unknown names are `400`; identity, role, tenant and credential names are `403`.

<!-- BEGIN PREFERENCE TABLE -->
| preference | kind | default | allowed |
|---|---|---|---|
| `theme` | enum | `system` | `system`, `light`, `dark` |
| `density` | enum | `comfortable` | `comfortable`, `compact` |
| `items_per_page` | int | `50` | integer 10..200 |
| `notifications_email` | bool | `False` | boolean |
| `timezone` | string | `UTC` | string matching `^[A-Za-z0-9_+\-/]{1,64}$` |
| `locale` | string | `en` | string matching `^[a-z]{2,3}(?:-[A-Za-z0-9]{2,8}){0,2}$` |
<!-- END PREFERENCE TABLE -->

## 5. Optimistic version and idempotency

- Every profile has a monotonic `version` starting at 1. An update must send `expected_version`; a stale value is `409 UAD_CONFLICT` with `details.current_version` (the caller's own version only) so the client can retry.
- A successful material change increments the version by exactly one and sets `updated_at`. A no-op change (same effective value) returns the profile unchanged.
- An optional `idempotency_key` (8..128 of `[A-Za-z0-9._:-]`) is recorded per principal with a digest of `(expected_version, changes)` and bounded to 32 entries. Replaying the same key and digest returns the current profile with `idempotent_replay: true` and no version bump, even after the version advanced. Reusing a key with a different digest is `409 UAD_CONFLICT` with `details.reason = "idempotency_key_reused"`.
- The version never decreases.

## 6. Privilege-escalation refusal

Any attempt to write a role, tenant, scope, permission, credential, password/token, email, principal ID or membership field - at the top level or inside `changes` - is `403 UAD_AUTH_FORBIDDEN`. Unlisted but non-privileged preference names are `400 UAD_REQ_INVALID_FORMAT`. Invalid values are `400`.

## 7. Fail-closed error envelopes

All failures are canonical E13-01 RFC 9457 problem documents with `request_id`, an empty `details` object except the two documented conflict details, and no raw server message, tenant ID, principal ID or credential detail. `Content-Type` is `application/problem+json`; every response echoes `X-Request-Id`.

## 8. Cross-user and tenant isolation

The store is keyed by opaque principal ID and each record carries its tenant. A record outside the caller's tenant is treated exactly like a missing record (`404`). No response ever contains a tenant UUID, another user's name, email or principal ID.

## 9. Fixture cases

<!-- BEGIN CASE TABLE -->
| case | op | expected |
|---|---|---|
| `self-profile` | get | 200 version=3 |
| `default-preferences` | get | 200 version=1 |
| `cross-user-fetch` | get | 404 UAD_RESOURCE_NOT_FOUND |
| `unknown-principal-fetch` | get | 404 UAD_RESOURCE_NOT_FOUND |
| `collector-denied` | get | 403 UAD_AUTH_FORBIDDEN |
| `unauthenticated` | get | 401 UAD_AUTH_UNAUTHENTICATED |
| `revoked-membership` | get | 403 UAD_AUTH_FORBIDDEN |
| `expired-membership` | get | 403 UAD_AUTH_FORBIDDEN |
| `tenant-mismatch-membership` | get | 403 UAD_AUTH_FORBIDDEN |
| `preference-update` | patch | 200 version=4 |
| `stale-version` | patch | 409 UAD_CONFLICT |
| `hidden-tenant-field` | patch | 403 UAD_AUTH_FORBIDDEN |
| `role-escalation` | patch | 403 UAD_AUTH_FORBIDDEN |
| `credential-write` | patch | 403 UAD_AUTH_FORBIDDEN |
| `email-write` | patch | 403 UAD_AUTH_FORBIDDEN |
| `top-level-principal-write` | patch | 403 UAD_AUTH_FORBIDDEN |
| `unallowlisted-field` | patch | 400 UAD_REQ_INVALID_FORMAT |
| `invalid-preference-value` | patch | 400 UAD_REQ_INVALID_FORMAT |
| `invalid-page-size` | patch | 400 UAD_REQ_INVALID_FORMAT |
| `no-op-update` | patch | 200 version=3 |
| `idempotent-replay` | patch | 200 version=4 |
| `idempotency-conflict` | patch | 409 UAD_CONFLICT |
| `malformed-path-principal` | get | 400 UAD_REQ_INVALID_FORMAT |
| `query-tenant-id` | get | 403 UAD_AUTH_TENANT_MISMATCH |
| `query-device-id` | get | 403 UAD_AUTH_FORBIDDEN |
| `write-method-on-profile` | get | 403 UAD_AUTH_FORBIDDEN |
<!-- END CASE TABLE -->

## 10. Executable contract and tests

```text
PYTHONPATH=packages pytest -p no:cacheprovider -q services/api/users/profile/
```

The suite covers every fixture case, the minimal projection, indistinguishable cross-user and unknown fetches, the preference allowlist, optimistic and monotonic versions, idempotent replay and conflict, cross-user/tenant leakage, canonical problem documents, store validation, fixture validation and document/fixture sync.

## 11. Deferred

- No PostgreSQL persistence or live HTTP server: the contract runs against an in-memory store.
- Profile claim history (email/display-name changes) is owned by the identity model; this API serves the current claims read-only.
- Rate limiting, audit-event emission and retention are separate E13/E14 concerns.
- Native children #947/#948 own the planned `tests/fixtures/uad/e13/users/...` and `tests/contracts/uad/e13/users/...` paths.

## 12. References

- E13-01 API conventions: `docs/architecture/contracts/e13-01-architecture-contracts.md`
- E13-02 principals: `docs/architecture/contracts/e13-02-auth-identity.md`
- E13-03 authorization: `docs/architecture/contracts/e13-03-auth-policy.md`
- User identity model: `schemas/user-data/user-identity-model/`, `docs/planning/tenant-device/user-identity-model.md`
- Three collections: `docs/architecture/three-collections.md`
- RFC 9457: https://www.rfc-editor.org/rfc/rfc9457
