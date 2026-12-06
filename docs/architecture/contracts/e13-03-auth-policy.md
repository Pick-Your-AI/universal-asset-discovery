# E13-03 — Centralized Deny-by-Default Authorization Policy Contract

Status: Accepted initial contract for `UAD-E13-WP03-T01` ([#914](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/914))

## 1. Purpose and Scope

This contract defines how `services/api/auth/policy/` centralizes endpoint and object authorization behind a single deny-by-default policy engine, aligned with the E13-01 REST API conventions ([e13-01-architecture-contracts.md](e13-01-architecture-contracts.md)) and the E13-02 typed principals ([e13-02-auth-identity.md](e13-02-auth-identity.md)). It builds on [security.md](../security.md) and [three-collections.md](../three-collections.md): the private user/device plane is tenant-scoped and the shared catalog plane is tenant-agnostic.

The policy layer adds what the principal layer deliberately does not: role/action rules per request, authoritative membership and enrollment freshness, and object-level ownership without existence leakage.

## 2. Roles and Role Derivation

A role is derived from a verified E13-02 principal **plus** authoritative store state at decision time:

| Role | Principal | Derivation rule |
| --- | --- | --- |
| `member` | `interactive_user` | Membership record exists, is active (not revoked, not expired), matches the principal tenant, and `role = "member"` (or the token lacks `tenant:admin`). |
| `admin` | `interactive_user` | Membership record is active and `role = "admin"` **and** the token carries `tenant:admin`. |
| `enrolled_collector` | `collector_service` | Enrollment record exists, is active (`enrolled = true`, not expired), and matches the principal's `(tenant_id, device_id)`. |

Invariants:

- **Store state is authoritative.** A token that still carries `tenant:admin` derives `member` when the membership record says `member` (demotion takes effect immediately). A token is never enough by itself.
- **Stale membership/enrollment fails closed.** A revoked or expired membership or enrollment denies every action with `403 UAD_AUTH_FORBIDDEN` even when the session or collector credential is otherwise valid. A missing record denies the same way.
- **Ownership is never inferred from untrusted tenant hints.** The tenant used for every decision is the tenant verified by E13-02 (token signature, issuer/audience, identity store binding). Request-supplied hints (claimed tenant IDs, owner fields, headers, query parameters) are ignored by the engine.

## 3. Endpoint Authorization (Deny-by-Default)

`authorize_endpoint(principal, method, path, context_tenant_id, device_id, target_device_id)` runs, in order:

1. Role derivation (freshness checks above).
2. The E13-01 route matrix (`boundaries.authorize`): route existence, method allowlist, principal kind, required scope, path/context/principal tenant equality, and device binding.

Nothing is allowed without an explicit matrix entry:

| Condition | Code | HTTP |
| --- | --- | --- |
| Unknown route | `UAD_RESOURCE_NOT_FOUND` | 404 |
| Known route, method not in the matrix | `UAD_AUTH_FORBIDDEN` | 403 |
| Wrong principal kind | `UAD_AUTH_FORBIDDEN` | 403 |
| Missing required scope | `UAD_AUTH_FORBIDDEN` | 403 |
| Path tenant ≠ principal tenant or request-context tenant | `UAD_AUTH_TENANT_MISMATCH` | 403 |
| Tenant context present on the shared catalog plane | `UAD_AUTH_TENANT_MISMATCH` | 403 |
| Device-bound route with mismatched device | `UAD_AUTH_FORBIDDEN` | 403 |

Collectors reach only collector routes; interactive users reach only interactive routes (E13-02 §2.3), and the shared catalog plane must never receive tenant context (E13-01 §headers).

## 4. Object Authorization (Zero Cross-Tenant Access, Zero Leakage)

`authorize_object(principal, object_id, action, request_hints)` runs, in order:

1. Role derivation (freshness checks above).
2. Object fetch from the object store. Store failure fails closed with `503 UAD_DEPENDENCY_UNAVAILABLE` (never a fallback to guessed state).
3. Tenant check: `object.tenant_id != principal.tenant_id` → **the same** `404 UAD_RESOURCE_NOT_FOUND` problem document as a missing object. Cross-tenant existence is un-probeable.
4. Role/action matrix inside the tenant:

| Action | member | admin | enrolled_collector |
| --- | --- | --- | --- |
| `read` | Own objects only (`owner_subject_id == subject_id`) | Any object in tenant | Objects bound to own `device_id` only |
| `write` | Own objects only | Any object in tenant | Objects bound to own `device_id` only |
| `delete` | Never | Any object in tenant | Never |

`request_hints` is accepted only so callers can pass it; the engine ignores it. Ownership always resolves from the verified principal and the server-side object record.

## 5. Non-Leaking Error Contract

Every denial raises `PolicyDenied(code, audit_reason)` and renders as a canonical E13-01 RFC 9457 problem document via `build_problem_document`, with **empty `details`**. The `audit_reason` is logged internally and never serialized.

| Failure Condition | External Code | HTTP | External Message | Internal `audit_reason` (Log Only) |
| --- | --- | --- | --- | --- |
| Missing / revoked / expired membership or enrollment, demotion, binding mismatch | `UAD_AUTH_FORBIDDEN` | 403 | `"Principal lacks permission for this operation."` | `membership_not_found`, `stale_membership`, `enrollment_stale`, `enrollment_binding_mismatch`, ... |
| Path tenant ≠ verified tenant, or tenant context on shared plane | `UAD_AUTH_TENANT_MISMATCH` | 403 | `"Access denied for the requested tenant boundary."` | `tenant_mismatch`, `tenant_context_on_shared_plane` |
| Unknown route | `UAD_RESOURCE_NOT_FOUND` | 404 | `"The requested resource was not found."` | `unknown_route` |
| Missing object **or** cross-tenant object (identical document) | `UAD_RESOURCE_NOT_FOUND` | 404 | `"The requested resource was not found."` | `object_not_found` / `cross_tenant_object` |
| Object / membership / enrollment store failure | `UAD_DEPENDENCY_UNAVAILABLE` | 503 | `"A required dependency is unavailable; try again later."` | `object_lookup_failed`, `membership_lookup_failed`, `enrollment_lookup_failed` |

Zero-leakage invariant: external messages and `details` never expose object IDs, tenant IDs, subject IDs, store state, or whether an object exists in another tenant.

## 6. Executable Implementation and Tests

- Implementation: `services/api/auth/policy/policy_models.py` (roles, records, stores, `PolicyDenied`), `services/api/auth/policy/policy_engine.py` (`AuthorizationPolicyEngine`). Module names are unique within `services/api/auth/` and do not collide with the E13-02 identity or E13-01 contracts packages.
- Synthetic fixtures: `services/api/auth/policy/fixtures.json` (tenants, devices, subjects, objects, memberships, enrollments, role matrix).
- Tests: `services/api/auth/policy/test_auth_policy.py` — table-driven role/action tests covering member, admin and enrolled collector; cross-tenant object UUID; stale membership and enrollment; missing records; store fail-closed behavior; non-leaking problem documents; untrusted-hint immunity.
- Run: `PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages pytest -p no:cacheprovider -q services/api/auth/policy/`
