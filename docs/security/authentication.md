# Enrollment and Identity Lifecycle (`UAD-E16-WP03-T01`)

- **Issue:** [#1157](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1157)
- **Subtasks:** [#1187](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1187) (`UAD-E16-WP03-T01-ST01` — identity state transitions and collector reinstall reclaim rules)
- **Fixture:** `tests/fixtures/security/authentication.json` (synthetic only)
- **Test suite:** `docs/security/test_security_authentication.py` and `tests/contracts/test_e16_wp03_st01_model_identity_state_transitions.py`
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
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages pytest -p no:cacheprovider -q tests/contracts/test_e16_wp03_st01_model_identity_state_transitions.py
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
# -> Verified 1508 planned issues, 417 work packages and 2 independent synthetic observations
git diff --check main...HEAD
python3 /tmp/uad-preflight-audit.py <worktree> main
```

## 6. Identity State Transitions (`UAD-E16-WP03-T01-ST01`)

Identity records and signing keys progress through five explicit states stored in `user_data`. Transitions are unidirectional toward expiry or terminal revocation; no expired or revoked identity may silently revert to `active`.

<!-- BEGIN identity-states -->
| State | Terminal | Allowed Next States | Meaning & Resolver Behavior |
| --- | --- | --- | --- |
| `issued` | `false` | `active, expired, revoked` | Single-use enrollment or pre-activation credential issued for a specific `(tenant_id, device_id)` in `user_data`; unactivated or pre-`nbf` credentials fail closed (`credential_not_found`, `token_not_yet_valid`). |
| `active` | `false` | `rotating, expired, revoked` | Bound credential/key in normal recurring use (`enrolled`); resolves to a typed `CollectorServicePrincipal` when `(tenant_id, device_id, principal_type)` match store authority. |
| `rotating` | `false` | `active, expired, revoked` | Bounded rollover window where retiring key/credential stays accepted only through `expires_at + min(rollover_grace_seconds, max_rollover_grace_seconds)` while successor becomes `active`. |
| `expired` | `false` | `revoked` | Validity or rollover grace elapsed (`token_expired`, `key_rollover_expired`); fails closed and cannot return to `active` or `rotating` without a new enrollment/credential. |
| `revoked` | `true` | `none` | Terminal revocation (`credential_revoked`); every token and post-revocation retry fails closed regardless of signature or expiry. |
<!-- END identity-states -->

<!-- BEGIN state-transitions -->
| From State | To State | Trigger | Allowed |
| --- | --- | --- | --- |
| `issued` | `active` | `explicit_enrollment_redemption` | `true` |
| `issued` | `expired` | `bootstrap_ttl_elapsed` | `true` |
| `issued` | `revoked` | `admin_revoked_before_activation` | `true` |
| `active` | `rotating` | `key_or_credential_rollover_started` | `true` |
| `active` | `expired` | `validity_window_elapsed` | `true` |
| `active` | `revoked` | `admin_revoke_or_lost_state` | `true` |
| `rotating` | `active` | `rollover_completed_on_successor` | `true` |
| `rotating` | `expired` | `rollover_grace_elapsed` | `true` |
| `rotating` | `revoked` | `admin_revoke_during_rollover` | `true` |
| `expired` | `revoked` | `admin_revoke_before_reenrollment` | `true` |
| `revoked` | `active` | `silent_reactivation_attempt` | `false` |
| `revoked` | `rotating` | `revoked_rollover_attempt` | `false` |
| `revoked` | `issued` | `revoked_reissue_in_place_attempt` | `false` |
| `expired` | `active` | `silent_renewal_past_expiry` | `false` |
| `expired` | `rotating` | `expired_rollover_bypass_attempt` | `false` |
| `issued` | `rotating` | `rotate_before_activation_attempt` | `false` |
<!-- END state-transitions -->

## 7. Collector Reinstall and Reclaim Rules (`UAD-E16-WP03-T01-ST01`)

A reinstalled collector that has lost its local credential or state cannot silently take ownership of an existing `device_id`:

1. **No silent takeover by device claim, hostname, or hardware attributes.** Presenting an unregistered reinstall credential (`credential_not_found`) or a new credential bound to a different `device_id` while claiming the prior `device_id` (`stored_device_mismatch`) fails closed with `UAD_AUTH_UNAUTHENTICATED`. Cross-tenant reclaim attempts fail closed (`stored_tenant_mismatch`), and interactive user principals cannot claim collector device identities (`mixed_principal_claims` / `stored_principal_type_mismatch` / `device_binding_requires_collector`).
2. **Mandatory revocation of lost identity before re-enrollment.** When local state is lost, an authorized tenant admin must first revoke the prior credential (`active -> revoked`) so stale or replayed tokens are permanently denied (`credential_revoked`).
3. **Explicit re-enrollment issues a new device identity and preserves lineage.** Re-enrollment uses a fresh admin approval and single-use bootstrap marker (`issued -> active`), issuing a new `device_id` and `credential_id` inside `user_data` with immutable lineage (`re_enrollment_of` / `prior_device_id`) pointing to the revoked record. Any optional merge linking the new `device_id` to a prior device record requires an explicit admin merge correction with actor and evidence — never an automated collector self-claim.
4. **Collection isolation and passive/compute separation.** Identity, enrollment, and reclaim lineage remain isolated inside `user_data` (never `hardware_catalog` or `software_catalog`), and passive discovery credentials never acquire compute execution scopes without separate explicit opt-in.
5. **Non-leaking external responses.** Every denied state transition, lost-state probe, and silent-takeover attempt renders the identical generic `UAD_AUTH_UNAUTHENTICATED` (401) envelope with empty `details` (`{}`), while recording the distinguishing `audit_reason` only in restricted internal audit metadata.
