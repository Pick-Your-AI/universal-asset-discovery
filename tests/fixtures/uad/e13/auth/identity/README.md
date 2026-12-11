# E13-02 Synthetic Authentication & Identity Fixtures (`UAD-E13-WP02-T01-ST01`)

Synthetic-only offline test fixtures, expected outcomes, and negative controls for
[UAD-E13-WP02-T01-ST01](../../../../../../prompts/work-items/UAD-E13-WP02-T01-ST01.md) (#943),
exercising the contract in `docs/architecture/contracts/e13-02-auth-identity.md` against
`services/api/auth/identity/` (#913).

## Files

- `cases.json`: Synthetic resolution and authorization test cases covering:
  - Interactive user principals (`oidc`, `sso`, `mfa_session`) and collector service principals (`boinc`, `osquery`)
  - Expiry and temporal validity (expired beyond clock skew, accepted within clock skew, `nbf` not-yet-valid, missing temporal claims)
  - Identity, issuer, audience, signature, claim-shape, and cross-kind claim-mixing mismatches
  - Bounded key rollover (active key, rollover key inside grace, exact grace boundary, expired past grace, `rollover_grace_seconds` clamped by `max_rollover_grace_seconds`, key before `not_before`, negative grace)
  - Fail-closed identity store lookups (simulated backend lookup failure, missing credential, revoked session/credential, stored tenant/subject/device/type mismatch)
  - Route authorization (`authorize_principal`) distinguishing interactive users from collector credentials, enforcing tenant boundaries, device bindings, and scopes without leaking internal details
- `negative-controls.json`: Synthetic negative controls covering:
  - In-memory check-removal mutations against `services/api/auth/identity/resolver.py` and `models.py`
  - Error-envelope contract violations (forbidden leak keys, status mismatches, missing `request_id`, `data` present)
  - Boundary negative controls (bounded rollover grace cap, clock-skew boundary, non-leaking 401 envelope equivalence)

All identifiers, tenants, devices, sessions, credentials, and key descriptors are strictly
synthetic (`"synthetic": true`), with zero real credentials, signing material, or telemetry.
Signing key bytes are generated ephemerally at test runtime.
