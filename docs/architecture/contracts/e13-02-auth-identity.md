# E13-02 — Authentication & Typed API Principal Contract

Status: Accepted initial contract for `UAD-E13-WP02-T01` ([#913](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/913))

## 1. Purpose and Scope

This contract defines how `services/api/auth/identity/` verifies supported session and collector service credentials and translates them into strictly typed API principals (`InteractiveUserPrincipal` and `CollectorServicePrincipal`) without leaking sensitive internal failure details. It builds on E13-01 (`e13-01-architecture-contracts.md`, delivered under a separate work item) and [security.md](../security.md).

---

## 2. Typed Principal Model

Supported credentials resolve into a discriminated union of immutable principals:

### 2.1 `InteractiveUserPrincipal` (`principal_type = "interactive_user"`)

Represents an authenticated human or UI session acting within a tenant boundary.

| Field | Type | Constraints |
| --- | --- | --- |
| `principal_id` | `str` | Non-empty opaque principal ID |
| `subject_id` | `str` | Authenticated user subject identifier |
| `tenant_id` | `str` (UUID) | Active tenant scope |
| `session_id` | `str` | Active revocable session identifier |
| `auth_method` | `str` | e.g., `oidc`, `sso`, `mfa_session` |
| `scopes` | `frozenset[str]` | Granted permission scopes (e.g., `tenant:read`, `catalog:read`, `consent:write`) |
| `issuer` | `str` | Exact verified token issuer |
| `audience` | `str` | Exact verified API audience |
| `issued_at` | `datetime` (UTC) | Token `iat` |
| `expires_at` | `datetime` (UTC) | Token `exp` |

### 2.2 `CollectorServicePrincipal` (`principal_type = "collector_service"`)

Represents a revocable, device-scoped passive discovery collector credential.

| Field | Type | Constraints |
| --- | --- | --- |
| `principal_id` | `str` | Non-empty opaque principal ID |
| `collector_id` | `str` | Collector adapter/agent identifier |
| `device_id` | `str` (UUID) | Enrolled platform-generated device UUID |
| `tenant_id` | `str` (UUID) | Owning tenant UUID |
| `credential_id` | `str` | Revocable collector credential ID |
| `collector_type` | `str` | Passive adapter kind (e.g., `boinc`, `fah`, `osquery`, `fleet`) |
| `scopes` | `frozenset[str]` | Least-privilege ingestion scopes (e.g., `ingest:write`, `devices:write`) |
| `issuer` | `str` | Exact verified token issuer |
| `audience` | `str` | Exact verified API audience |
| `issued_at` | `datetime` (UTC) | Token `iat` |
| `expires_at` | `datetime` (UTC) | Token `exp` |

### 2.3 Strict Separation Between Interactive and Collector Identities

- Tokens claiming `interactive_user` **must not** carry collector-only claims (`device_id`, `collector_id`, `credential_id`).
- Tokens claiming `collector_service` **must not** carry interactive session claims (`session_id`, `auth_method`).
- Cross-kind claim mixing is rejected at verification time (`401`).
- Route authorization explicitly checks `allowed_principal_types`, rejecting interactive credentials on collector-only ingestion endpoints and rejecting collector credentials on interactive user/consent/catalog endpoints (`403`).

---

## 3. Verification, Bounded Key Rollover & Fail-Closed Lookup

Every presented credential passes all checks before a principal is returned:

1. **Signature & Bounded Key Rollover**:
   - Token header `kid` must resolve to an active or rollover key in the bounded keyring.
   - Each `SigningKeyRecord` defines `not_before`, `expires_at`, and `rollover_grace_seconds` (capped at `max_rollover_grace_seconds`, default `3600s`).
   - Keys past `expires_at + min(rollover_grace_seconds, max_rollover_grace_seconds)` are rejected.
   - Signatures are verified with constant-time `hmac.compare_digest` (HMAC-SHA256 in the stdlib verifier).
2. **Issuer & Audience Validation**:
   - `iss` must exactly match `expected_issuer`.
   - `aud` must match `expected_audience` (exact string or membership in claim list). Wrong-audience tokens are denied.
3. **Temporal Validity**:
   - `exp` must be present and strictly in the future (`now <= exp + max_clock_skew_seconds`, default `30s`).
   - `nbf` (if present) must not be in the future beyond clock skew.
4. **Revocation & Store Lookup (Fail Closed)**:
   - Interactive `session_id` and collector `credential_id` are verified against the identity/revocation store.
   - Revoked records, missing records, or bound `tenant_id` / `device_id` / `principal_type` mismatches are denied.
   - Any store lookup error or timeout **fails closed** (`401` or `503` via safe envelope), never falling back to unverified token claims.

---

## 4. Non-Leaking Error & Audit Contract

External API callers receive only generic, safe error envelopes conforming to [E13-01](e13-01-architecture-contracts.md):

| Failure Condition | External Code | HTTP Status | External Message | Internal `audit_reason` (Log Only) |
| --- | --- | --- | --- | --- |
| Expired, bad signature, unknown/retired `kid`, wrong `iss`/`aud`, revoked, mixed claims, lookup failure | `UAD_AUTH_UNAUTHENTICATED` | `401` | `"Authentication credentials are missing or invalid."` | Specific internal code (`token_expired`, `audience_mismatch`, `key_rollover_expired`, `credential_revoked`, `identity_lookup_failed`, etc.) |
| Tenant mismatch | `UAD_AUTH_TENANT_MISMATCH` | `403` | `"Access denied for the requested tenant boundary."` | `tenant_mismatch` |
| Missing scope, wrong principal type, or unbound device | `UAD_AUTH_FORBIDDEN` | `403` | `"Principal lacks permission for this operation."` | `missing_scope`, `principal_type_mismatch`, `device_mismatch` |

**Zero Leakage Invariant**: External error messages and `details` never expose whether a credential ID exists, why signature/audience verification failed, key IDs, token strings, expiry timestamps, or internal store exceptions. Error envelopes follow the E13-01 shape (`schema_version`, `request_id`, `error.code/category/http_status/message/retryable/details`); until the E13-01 contracts package lands, the identity package carries the auth-scoped envelope subset in `services/api/auth/identity/errors.py` and must be switched back to the shared package afterwards.

---

## 5. Executable Implementation and Tests

- Implementation: `services/api/auth/identity/models.py`, `services/api/auth/identity/resolver.py`, envelope subset in `services/api/auth/identity/errors.py`
- Synthetic fixtures & negative controls: `services/api/auth/identity/fixtures.json`
- Tests: `services/api/auth/identity/test_auth_identity.py`
- Run: `pytest -q services/api/auth/identity/`
