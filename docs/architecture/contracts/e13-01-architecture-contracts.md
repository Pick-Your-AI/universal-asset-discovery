# E13-01 - REST API Baseline Contracts

Status: Accepted initial contract for `UAD-E13-WP01-T01` ([#912](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/912))

## 1. Purpose and scope

This contract fixes the resource, error and request-context conventions shared
by every REST operation in `services/api`. It defines:

- the private user/device plane and the shared catalog plane, with their
  tenant-context rules;
- request IDs, correlation IDs and W3C trace context;
- the RFC 9457 error envelope and the canonical error catalog;
- opaque cursor pagination;
- the strict read/write and principal boundaries of the route table.

Executable implementation: `services/api/architecture/contracts/`
(`api_errors.py`, `request_context.py`, `pagination.py`, `boundaries.py`).
Synthetic fixtures: `services/api/architecture/contracts/fixtures.json`.
Tests: `services/api/architecture/contracts/test_contracts.py`.

The package is stdlib-only and performs no network, database or filesystem I/O;
the only file read is the test fixture.

## 2. Planes and tenant context

The three PostgreSQL schemas map onto two independently authorized API planes:

| Plane | Schemas | Tenant context |
| --- | --- | --- |
| private user/device | `user_data` | required in the path and the request context, and it must equal the principal's tenant |
| shared catalog | `hardware_catalog`, `software_catalog` | must be absent (`None`); any tenant context is a leak |

On the private plane a missing tenant context is `UAD_REQ_INVALID_FORMAT`; on
the shared plane a present tenant context is `UAD_AUTH_TENANT_MISMATCH`. Catalog
routes are tenant-agnostic: a caller's home tenant is never used as a filter or
echoed in the response.

## 3. Request context

| Header | Required | Rule |
| --- | --- | --- |
| `X-Request-Id` | yes | `[A-Za-z0-9._:-]{8,128}`; a UUIDv4 is one valid form. Echoed in the response and in every error envelope. |
| `X-Correlation-Id` | no | same character set; propagated for tracing. |
| `traceparent` | no | W3C Trace Context: `version-trace_id-parent_id-flags`, version not `ff`, non-zero trace and parent ids. |

Header lookup is case-insensitive. The tenant id, when present, is a canonical
lowercase UUID. A missing request id is `UAD_REQ_REQUEST_ID_REQUIRED`; any
malformed context value is `UAD_REQ_INVALID_FORMAT`.

## 4. Error contract (RFC 9457)

Errors are served as `application/problem+json`. The canonical document has the
RFC 9457 core members plus repository extensions:

| Member | Required | Rule |
| --- | --- | --- |
| `type` | yes | `urn:uad:problem:<code>` |
| `title` | yes | exact catalog title for the code |
| `status` | yes | exact catalog HTTP status for the code |
| `detail` | yes | safe, non-empty message |
| `instance` | no | absolute path without a query string |
| `code` | yes | canonical catalog code |
| `message` | yes | must equal `detail` |
| `category` | yes | exact catalog category |
| `retryable` | yes | exact catalog flag |
| `request_id` | yes | validated request id |
| `details` | yes | object; must not contain sensitive keys |

The catalog is the single source of status, category and retryable:

<!-- BEGIN ERROR CATALOG -->
| code | status | category | retryable |
|---|---|---|---|
| `UAD_AUTH_UNAUTHENTICATED` | 401 | authentication | false |
| `UAD_AUTH_FORBIDDEN` | 403 | authorization | false |
| `UAD_AUTH_TENANT_MISMATCH` | 403 | authorization | false |
| `UAD_REQ_INVALID_FORMAT` | 400 | validation | false |
| `UAD_REQ_REQUEST_ID_REQUIRED` | 400 | validation | false |
| `UAD_REQ_INVALID_CURSOR` | 400 | validation | false |
| `UAD_RESOURCE_NOT_FOUND` | 404 | not_found | false |
| `UAD_CONFLICT` | 409 | conflict | false |
| `UAD_PASSIVE_POLICY_VIOLATION` | 422 | validation | false |
| `UAD_RATE_LIMITED` | 429 | rate_limit | true |
| `UAD_DEPENDENCY_UNAVAILABLE` | 503 | dependency | true |
| `UAD_INTERNAL` | 500 | internal | false |
<!-- END ERROR CATALOG -->

A mapping is ambiguous - and rejected - when the code is unknown, or when
`type`, `title`, `status`, `category` or `retryable` disagrees with the catalog,
when `detail` and `message` disagree, or when `details` carries a forbidden key
(`stack_trace`, `traceback`, `secret`, `token`, `authorization`, `password`,
`private_key`, `serial_number`, `raw_payload`, `sql`, nested included).

Example canonical document:

```json
{
  "type": "urn:uad:problem:UAD_AUTH_UNAUTHENTICATED",
  "title": "Authentication required",
  "status": 401,
  "detail": "Authentication credentials are missing or invalid.",
  "instance": "/api/v1/tenants/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa/devices",
  "code": "UAD_AUTH_UNAUTHENTICATED",
  "message": "Authentication credentials are missing or invalid.",
  "category": "authentication",
  "retryable": false,
  "request_id": "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
  "details": {}
}
```

### 4.1 Legacy auth-identity subset

The merged `services/api/auth/identity/errors.py` carries an auth-scoped subset
with the shape `{schema_version, request_id, error: {code, category,
http_status, message, retryable, details}}`. `normalize_error_envelope` validates
that shape with the same catalog and returns the canonical document without
changing the code, status, category, retryable flag or request id; the
compatibility test imports the identity package and proves the round trip. Once
the identity package imports this shared contract, its local subset is deleted
(as its own docstring states).

## 5. Read/write boundaries

Methods are allowlisted per route. `GET` is a read; `POST` is a write. There is
no implicit method: anything not listed is denied.

<!-- BEGIN ROUTE TABLE -->
| route | plane | method | action | principal types | scope | device bound |
|---|---|---|---|---|---|---|
| `/api/v1/tenants/{tenant_id}/devices` | private_user_device | GET | read | collector_service, interactive_user | `tenant:read` | false |
| `/api/v1/tenants/{tenant_id}/devices` | private_user_device | POST | write | interactive_user | `tenant:write` | false |
| `/api/v1/tenants/{tenant_id}/observations` | private_user_device | GET | read | interactive_user | `tenant:read` | false |
| `/api/v1/tenants/{tenant_id}/observations` | private_user_device | POST | write | collector_service | `ingest:write` | true |
| `/api/v1/tenants/{tenant_id}/installations` | private_user_device | GET | read | interactive_user | `tenant:read` | false |
| `/api/v1/tenants/{tenant_id}/installations` | private_user_device | POST | write | collector_service | `ingest:write` | true |
| `/api/v1/tenants/{tenant_id}/consents` | private_user_device | GET | read | interactive_user | `consent:read` | false |
| `/api/v1/tenants/{tenant_id}/consents` | private_user_device | POST | write | interactive_user | `consent:write` | false |
| `/api/v1/tenants/{tenant_id}/exports` | private_user_device | GET | read | interactive_user | `privacy:export` | false |
| `/api/v1/tenants/{tenant_id}/exports` | private_user_device | POST | write | interactive_user | `privacy:export` | false |
| `/api/v1/tenants/{tenant_id}/deletions` | private_user_device | GET | read | interactive_user | `privacy:export` | false |
| `/api/v1/tenants/{tenant_id}/deletions` | private_user_device | POST | write | interactive_user | `privacy:delete` | false |
| `/api/v1/hardware/catalog` | shared_catalog | GET | read | collector_service, interactive_user | `catalog:read` | false |
| `/api/v1/software/catalog` | shared_catalog | GET | read | collector_service, interactive_user | `catalog:read` | false |
<!-- END ROUTE TABLE -->

Rules:

- The shared catalog plane is **read-only through this API**. Catalog admission
  writes are an internal maintenance path, not a REST operation.
- Collector service principals cannot reach consent, export or deletion
  routes; interactive principals cannot post collector observations or
  installations.
- Collector ingestion is device-bound: the credential's `device_id` must equal
  the target device of the payload.
- A known route with a disallowed method is denied as `UAD_AUTH_FORBIDDEN`
  (403), not 405: the response must not distinguish route existence from
  authorization. Unknown routes return `UAD_RESOURCE_NOT_FOUND` (404).
- Denials always carry one canonical code: `UAD_AUTH_FORBIDDEN` for
  method/principal/scope/device failures and `UAD_AUTH_TENANT_MISMATCH` for
  tenant-boundary failures.

## 6. Opaque cursor pagination

List responses are exactly `{cursor, next_cursor, items[]}`:

- `items` is an array of objects;
- `cursor` echoes the request cursor (or `null`);
- `next_cursor` is `null` on the last page and must differ from `cursor`.

Cursors are base64url `payload.signature` tokens signed with HMAC-SHA256. The
payload is a keyset position, never an offset or page number:
`{version, resource, tenant_id, last_key, direction, issued_at}`. A cursor is
bound to one resource and one tenant scope (`null` on the shared catalog plane),
expires after a bounded TTL (300 s default), and tolerates at most 60 s of clock
skew. The secret is at least 32 bytes.

Decoding fails closed with `UAD_REQ_INVALID_CURSOR` on: malformed encoding, bad
signature, unknown or missing payload fields, unsupported version, wrong
resource, wrong tenant, invalid `last_key` or direction, a future `issued_at`,
or expiry. The payload is signed, not encrypted: opacity is a client contract,
and callers must not parse or increment cursors.

## 7. Executable contract and tests

Run:

```text
PYTHONPATH=packages pytest -p no:cacheprovider -q services/api/architecture/contracts/
```

Coverage:

- every catalog entry has one status, category and retryable flag, and no two
  codes share a `type` URI;
- every fixture envelope is accepted or rejected as annotated, including
  ambiguous status, type, category and message mappings and sensitive details;
- the legacy identity subset normalizes losslessly;
- request contexts enforce the request-id, correlation, trace and tenant rules;
- the route matrix enforces plane, principal, scope, tenant and device bounds;
- cursor round trips are bound to resource and tenant, and tampered, expired,
  cross-scope, offset-shaped and bare-integer cursors are rejected;
- the catalog and route tables in this document are generated from the code and
  compared by the test suite.

Result at this commit: `17 passed, 58 subtests passed` under the repository's
pytest runner, and `Ran 17 tests ... OK` under Python 3.12 `unittest`.

## 8. Deferred and open questions

- OpenAPI 3.1 emission for these routes and envelopes.
- `HEAD`/`OPTIONS` support and explicit 405 semantics.
- Rate-limit headers and the concrete `UAD_RATE_LIMITED` policy.
- Catalog admission write path (internal, outside this REST surface).
- Cursor signing-key rotation and cursor revocation.
- Switching `services/api/auth/identity/` to this shared package.
- Native children #941/#942 own the planned `tests/fixtures/uad/e13/...` and
  `tests/contracts/uad/e13/...` artifact paths; this change ships the executable
  contract inside the service package.

## 9. References

- RFC 9457 Problem Details for HTTP APIs: https://www.rfc-editor.org/rfc/rfc9457
- RFC 9110 HTTP Semantics: https://www.rfc-editor.org/rfc/rfc9110
- W3C Trace Context: https://www.w3.org/TR/trace-context/
- OpenAPI 3.1: https://spec.openapis.org/oas/v3.1.0
- Auth identity contract: `docs/architecture/contracts/e13-02-auth-identity.md`
- Three collections: `docs/architecture/three-collections.md`
- Security architecture: `docs/architecture/security.md`
