# Enrollment and Identity Lifecycle (`UAD-E16-WP03-T01`)

- **Issue:** [#1157](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1157)
- **Fixture:** `tests/fixtures/security/authentication.json` (synthetic only)
- **Test suite:** `docs/security/test_security_authentication.py`
- **Implementation under test:** `services/api/auth/identity/` (E13-02 typed principal resolution)
- **Boundary:** offline, deterministic, non-adversarial. No private keys, PEMs, or `.gitleaksignore` entries are committed; signing secrets exist only as in-memory synthetic bytes during the test run.

## 1. Purpose

This contract defines how the repository proves, offline, that enrollment binds a collector identity to `(tenant_id, device_id)` through explicit records, that key and token rotation is bounded, that revocation persists, and that expiry fails closed. Lifecycle metadata distinguishes the denial reason internally while the external error envelope stays generic and secret-free.

## 2. Lifecycle states

| State | Meaning | Proof cases |
| --- | --- | --- |
| `enrolled` | Bootstrap or recurring identity whose credential record binds the claimed `(tenant_id, device_id)` and principal type | positive bootstrap/recurring resolution; negative tenant, device, and principal-type mismatches |
| `rotating` | Bounded key rollover: a retiring key keeps a grace window (`rollover_grace_seconds`, capped at `max_rollover_grace_seconds`); outside the window it fails closed | positive overlap-grace resolution; negative past-grace and unknown-`kid` denials |
| `revoked` | A revoked record denies every attempt, including fresh valid tokens on retry | negative revoked denial and post-revocation retry denial |
| `expired` | Expired tokens and not-yet-valid tokens deny; temporal validity is never waived | negative `token_expired` and `token_not_yet_valid` |

Fail-closed uncertainty cases cover store lookup failure, missing records, and malformed tokens — every one denies with `UAD_AUTH_UNAUTHENTICATED`.

## 3. Rotation and revocation invariants

- Signing keys carry `not_before`, `expires_at`, and a bounded `rollover_grace_seconds`. A key is valid through `expires_at + min(rollover_grace_seconds, max_rollover_grace_seconds)` only.
- Signature verification is constant-time (`hmac.compare_digest`) and keys are looked up strictly by the token header `kid`.
- Revocation is store-authoritative: the identity/revocation store is consulted for every resolution, and revoked records deny even brand-new tokens (post-revocation retry fails the same way).
- Store lookup errors fail closed (`identity_lookup_failed`) — resolution never falls back to unverified token claims.

## 4. Non-leaking lifecycle metadata

Every denial carries an internal `audit_reason` that distinguishes the lifecycle failure (`stored_tenant_mismatch`, `stored_device_mismatch`, `stored_principal_type_mismatch`, `key_rollover_expired`, `unknown_kid`, `credential_revoked`, `token_expired`, `token_not_yet_valid`, `identity_lookup_failed`, `credential_not_found`, `malformed_token`, ...). The external E13-01 envelope renders the same generic shape for all of them:

- code: `UAD_AUTH_UNAUTHENTICATED` (401)
- message: `"Authentication credentials are missing or invalid."`
- details: `{}`

No `audit_reason`, `kid`, token material, secret, or bound identity field (`tenant_id`, `device_id`, `credential_id`) ever appears in the external envelope.

## 5. Verification

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages pytest -p no:cacheprovider -q docs/security/test_security_authentication.py
# -> 9 passed
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
# -> Verified 1508 planned issues, 417 work packages and 2 independent synthetic observations
git diff --check main...HEAD
python3 /tmp/uad-preflight-audit.py <worktree> main
```
