# E12-03 collector ingestion authentication

- Work item: `UAD-E12-WP03-T01` ([#855](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/855)); fixtures `UAD-E12-WP03-T01-ST01` (#875)
- Builds on, all on `main` and unchanged by this work:
  - #498 device enrollment (`schemas/user-data/device-enrollment/`)
  - #913 typed API principals ([e13-02-auth-identity.md](e13-02-auth-identity.md), `services/api/auth/identity/`)
  - #854 observations endpoint ([e12-02-http-observations.md](e12-02-http-observations.md))
  - #1157 identity lifecycle ([docs/security/authentication.md](../../security/authentication.md))
- Contract version: `1.0.0`
- Implementation: [`services/ingest/auth/collector/`](../../../services/ingest/auth/collector/)
- Fixtures: [`tests/fixtures/uad/e12/auth/collector/`](../../../tests/fixtures/uad/e12/auth/collector/) (synthetic)

## Path mapping

ST01 names `tests/contracts/uad/e12/auth/collector/` for the checks. That directory does not exist in this repository; as in the other E12 work items, the checks live next to the code, in `services/ingest/auth/collector/test_ingest_auth_collector.py`, and the fixtures are at `tests/fixtures/uad/e12/auth/collector/`.

## 1. Scope

Ingestion accepts a batch only from a collector whose credential belongs to an active #498 enrollment. The enrollment record is the only source of tenant and device authority.

| File | Purpose |
|---|---|
| `collector_ingest_auth.py` | `CollectorCredentialStore` (issue, rotate, revoke; the #913 identity store interface) and `CollectorIngestAuthenticator` (the resolver the #854 endpoint takes) |
| `test_ingest_auth_collector.py` | the fixture harness, envelope and audit checks, the #854 integration and the negative controls |
| `collector-auth-cases.json` | 33 synthetic cases, each the baseline with one change and an explicit expected outcome; 5 administrative refusals |

## 2. Binding: (tenant_id, device_id, collector credential)

- **One credential, one enrollment.** A credential records its `enrollment_id` and the enrollment's tenant (used only to find the enrollment). It does not store a device.
- **Read at every request.** For each request, the store reads the #498 enrollment and gives the #913 resolver an identity record whose `tenant_id` and `device_id` are the enrollment's. #913 then compares them with the token's claims (`stored_tenant_mismatch`, `stored_device_mismatch`). The returned `CollectorServicePrincipal` therefore carries the enrollment's tenant and device, which the #854 endpoint uses for every record.
- **Never from the token.** A token's tenant or device claim is only compared, never trusted.
- **Another tenant's enrollment is unknown.** #498 reports it as unknown; a credential cannot be issued for it, and a lookup through it fails closed.
- **Re-enrollment** (#498) creates a new enrollment with a new device ID. The old enrollment is revoked, so its credentials deny (`enrollment_revoked`), and a new credential that claims the old device denies too (`stored_device_mismatch`).

## 3. Order of checks

| Step | Check | Failure |
|---|---|---|
| 1 | #913: signature and `kid` (with bounded key rollover), `iss`, `aud`, `exp` and `nbf` with 30 s skew, claim kinds, stored binding from the enrollment | 401 |
| 2 | collector principal only (defence in depth: with this store an interactive session token already fails in step 1 as 401 `credential_not_found`, because the store holds collector credentials only) | 403 `UAD_AUTH_FORBIDDEN` |
| 3 | assertion lifetime: `exp - iat` at most 300 s; `iat` not more than the skew in the future | 401 |
| 4 | credential: revoked, not yet valid (also an assertion older than the credential), expired, retired after rotation | 401 |
| 5 | enrollment: found in the credential's tenant, status `enrolled` (not `suspended`, not `revoked`), collector type equal to the enrolled collector | 401 |
| 6 | token scopes are a subset of the scopes granted to the credential | 401 |
| 7 | route scope `ingest:write` (#854) | 403 `UAD_AUTH_FORBIDDEN` |

Steps 3 to 6 are what #855 adds to #913. #913 trusts the scopes in the token and has no assertion lifetime cap, credential lifetime, rotation overlap or enrollment status.

**Bounds** (provisional, not measured):

| Bound | Value |
|---|---|
| assertion lifetime | 300 s |
| credential lifetime | 7 days |
| rotation overlap | 3,600 s (the #913 maximum key grace) |

## 4. Rotation overlap

Rotation is per credential, separate from #913 key rollover (which #1157 covers).

- `rotate(old, new, now, overlap)` issues the new credential for the same enrollment and scopes.
- The old credential is accepted until `retire_at = min(now + overlap, old expiry)`, and denied from that instant on (`credential_retired_after_rotation`).
- The overlap is capped. A retired, revoked or expired credential cannot be rotated.
- Revoking the new credential during or after the overlap does not make the old one valid again.

## 5. Errors and audit

- **401 `UAD_AUTH_UNAUTHENTICATED`.** Every authentication failure, including a revoked, expired, wrong-tenant or wrong-device credential, gets the #913 envelope with the message "Authentication credentials are missing or invalid." and empty `details`. A test checks that all 401 envelopes are identical apart from `request_id`, and that none contains the audit reason, a tenant, device, credential or `kid` name, or the assertion.
- **403 `UAD_AUTH_FORBIDDEN`.** A missing route scope, as in #913 and #854; also a non-collector principal at step 2, which this store never lets through step 1 (an interactive session token gets 401, see `interactive-session-on-ingest`).
- **Internal audit log.** The specific reason (for example `enrollment_suspended`, `scope_exceeds_grant`, `credential_retired_after_rotation`) goes only to `CollectorIngestAuthenticator.audit`. That log never holds the assertion, its signature, or key bytes (tested).
- **Lookup failures fail closed.** A failing store, or a credential whose enrollment is missing or belongs to another tenant, fails inside the step 1 lookup as `identity_lookup_failed`. `enrollment_lookup_failed` covers only an enrollment that disappears between the step 1 and step 5 reads; no case exercises it.

## 6. Cases (ST01)

All values are synthetic. Signing keys appear by `kid` only; their bytes are made at run time with `secrets.token_bytes` and never written. Times are offsets from `base_time`.

| Case | Change from the baseline | Expected |
|---|---|---|
| `baseline-accepted` | none | accepted |
| `expired-assertion` | assertion expired 60 s ago (beyond the 30 s skew) | 401 `UAD_AUTH_UNAUTHENTICATED`, audit `token_expired` |
| `expired-assertion-within-skew` | assertion expired 20 s ago (inside the 30 s skew) | accepted |
| `assertion-lifetime-too-long` | assertion valid for 630 s (cap 300 s) | 401 `UAD_AUTH_UNAUTHENTICATED`, audit `assertion_lifetime_too_long` |
| `assertion-at-lifetime-cap` | assertion valid for exactly 300 s | accepted |
| `assertion-issued-in-future` | iat 120 s ahead of the server clock | 401 `UAD_AUTH_UNAUTHENTICATED`, audit `assertion_issued_in_future` |
| `missing-assertion` | no bearer token | 401 `UAD_AUTH_UNAUTHENTICATED`, audit `missing_token` |
| `bad-signature` | signed with another key under the same kid | 401 `UAD_AUTH_UNAUTHENTICATED`, audit `invalid_signature` |
| `unknown-kid` | kid not in the keyring | 401 `UAD_AUTH_UNAUTHENTICATED`, audit `unknown_kid` |
| `unknown-credential` | credential id never issued | 401 `UAD_AUTH_UNAUTHENTICATED`, audit `credential_not_found` |
| `store-lookup-failure` | credential store raises | 401 `UAD_AUTH_UNAUTHENTICATED`, audit `identity_lookup_failed` |
| `wrong-tenant-claim` | token claims tenant B for tenant A's credential and device | 401 `UAD_AUTH_UNAUTHENTICATED`, audit `stored_tenant_mismatch` |
| `wrong-device-claim` | token claims device B for tenant A's credential | 401 `UAD_AUTH_UNAUTHENTICATED`, audit `stored_device_mismatch` |
| `cross-tenant-device-own-tenant` | tenant B's credential claims tenant B with tenant A's device | 401 `UAD_AUTH_UNAUTHENTICATED`, audit `stored_device_mismatch` |
| `cross-tenant-device-foreign-tenant` | tenant B's credential claims tenant A and tenant A's device | 401 `UAD_AUTH_UNAUTHENTICATED`, audit `stored_tenant_mismatch` |
| `collector-type-mismatch` | token names collector type fah; the enrollment is boinc | 401 `UAD_AUTH_UNAUTHENTICATED`, audit `collector_type_mismatch` |
| `revoked-credential` | cred-a revoked 60 s ago | 401 `UAD_AUTH_UNAUTHENTICATED`, audit `credential_revoked` |
| `revoked-enrollment` | enr-a revoked 60 s ago; the credential itself is not revoked | 401 `UAD_AUTH_UNAUTHENTICATED`, audit `enrollment_revoked` |
| `suspended-enrollment` | enr-a suspended 60 s ago | 401 `UAD_AUTH_UNAUTHENTICATED`, audit `enrollment_suspended` |
| `expired-credential` | credential with a 600 s lifetime issued 900 s ago | 401 `UAD_AUTH_UNAUTHENTICATED`, audit `credential_expired` |
| `assertion-older-than-credential` | assertion iat 60 s ago for a credential issued 10 s ago | 401 `UAD_AUTH_UNAUTHENTICATED`, audit `credential_not_yet_valid` |
| `rotation-overlap-old-accepted` | rotated 600 s ago with 900 s overlap; old credential | accepted |
| `rotation-overlap-new-accepted` | rotated 600 s ago with 900 s overlap; new credential | accepted |
| `rotation-old-last-second` | rotated 899 s ago with 900 s overlap: old retires in 1 s | accepted |
| `rotation-old-retire-instant` | rotated 900 s ago with 900 s overlap: old retires now | 401 `UAD_AUTH_UNAUTHENTICATED`, audit `credential_retired_after_rotation` |
| `rotation-revoking-new-does-not-revive-old` | rotated 1800 s ago with 900 s overlap, new revoked 60 s ago; old credential | 401 `UAD_AUTH_UNAUTHENTICATED`, audit `credential_retired_after_rotation` |
| `rotation-new-revoked` | same rotation, new credential revoked 60 s ago; new credential | 401 `UAD_AUTH_UNAUTHENTICATED`, audit `credential_revoked` |
| `scope-exceeds-grant` | token claims devices:write that the credential was not granted | 401 `UAD_AUTH_UNAUTHENTICATED`, audit `scope_exceeds_grant` |
| `missing-ingest-scope` | credential granted devices:write only; token claims devices:write | 403 `UAD_AUTH_FORBIDDEN`, audit `missing_required_scopes` |
| `interactive-session-on-ingest` | interactive session claims instead of collector claims | 401 `UAD_AUTH_UNAUTHENTICATED`, audit `credential_not_found` |
| `re-enrollment-old-credential` | enr-a revoked and the device re-enrolled as enr-a2 (new device id); old credential | 401 `UAD_AUTH_UNAUTHENTICATED`, audit `enrollment_revoked` |
| `re-enrollment-new-credential-old-device` | same re-enrollment; new credential claims the old device id | 401 `UAD_AUTH_UNAUTHENTICATED`, audit `stored_device_mismatch` |
| `re-enrollment-new-credential-new-device` | same re-enrollment; new credential claims the new device id | accepted |

**Administrative refusals** (`CredentialError`): a credential for a suspended enrollment, a credential lifetime over the cap, a rotation overlap over the cap, rotating a retired credential, a scope that cannot be granted, and a credential for another tenant's enrollment.

## 7. Negative controls

Each mutation removes one check from a copy of the module, and the test shows that the named cases then stop giving their expected result.

| Removed check | Cases that change |
|---|---|
| enrollment status | `revoked-enrollment`, `suspended-enrollment`, `re-enrollment-old-credential` |
| assertion lifetime cap | `assertion-lifetime-too-long` |
| scope subset | `scope-exceeds-grant` |
| rotation retire time | `rotation-old-retire-instant`, `rotation-revoking-new-does-not-revive-old` |
| credential expiry | `expired-credential` |
| credential revocation | `revoked-credential`, `rotation-new-revoked` |
| collector type | `collector-type-mismatch` |
| future `iat` | `assertion-issued-in-future` |
| credential not-before | `assertion-older-than-credential` |

## 8. #854 integration

`CollectorIngestAuthenticator` is passed to the unchanged #854 `ObservationsEndpoint` in a test:

- a revoked enrollment, a cross-tenant device, an expired assertion and a wrong-device claim each get 401;
- a credential without `ingest:write` gets 403;
- nothing is written to the sink in any of these cases.

The #854 endpoint renders its own error shape (`error.code`, `error.detail`) with the same generic message. Switching it to the full E13-01 envelope belongs to #854 and E13-01.

## 9. Acceptance traceability

| Requirement | Evidence |
|---|---|
| Derive tenant and device authority from enrollment | section 2; `test_principal_tenant_and_device_are_the_enrollments`; the re-enrollment cases |
| A cross-tenant device fails closed | `wrong-tenant-claim`, `cross-tenant-device-own-tenant`, `cross-tenant-device-foreign-tenant`; the #854 test |
| An expired assertion fails closed | `expired-assertion` (and `expired-assertion-within-skew` accepted); `assertion-lifetime-too-long` |
| A revoked enrollment fails closed | `revoked-enrollment`, `suspended-enrollment`, `re-enrollment-old-credential`; the #854 test |
| Synthetic short-lived credentials, rotation overlap and wrong-device claim (testing requirement, ST01) | the assertion lifetime cases, `expired-credential`, the five rotation cases, `wrong-device-claim` |
| Every fixture has an explicit expected outcome (ST01) | `test_fixture_is_synthetic_and_every_case_has_an_explicit_expected_outcome` |

## 10. Open items

- **Durable store.** The credential store is in memory. A durable `user_data` table for collector credentials, with RLS like the other tenant tables, is a follow-up.
- **Credential delivery.** How a collector receives and stores its credential and signs assertions belongs to the collector work items. Here, assertions are #913 HMAC tokens signed by the issuer keyring.
- **Measured bounds.** The bounds are provisional and should be set from measured collector behaviour.
