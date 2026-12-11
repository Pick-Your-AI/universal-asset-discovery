# E13-04 Synthetic User Self-Profile Fixtures (`UAD-E13-WP04-T01-ST01`)

Synthetic-only offline test fixtures, expected outputs, and negative controls for [UAD-E13-WP04-T01-ST01](../../../../../../prompts/work-items/UAD-E13-WP04-T01-ST01.md) (#947), enforcing the contract in `docs/architecture/contracts/e13-04-users-profile.md` against `services/api/users/profile/user_profile_service.py` and `services/api/users/profile/user_profile_models.py`.

## Files

- `cases.json`: Canonical synthetic cases covering synthetic user self-profile projections (populated and default preferences), allowlisted preference updates, no-op updates, idempotent replay and conflict, stale edit version rejections (behind and ahead), hidden/privileged field write refusals (top-level and nested `changes`), unallowlisted/out-of-range preference rejections, forbidden cross-user fetches (same-tenant and cross-tenant, indistinguishable from unknown UUID), unauthenticated and collector denials, inactive/mismatched memberships, and invalid path/query/method requests.
- `negative-controls.json`: Synthetic negative controls verifying cross-user 404 indistinguishability, zero state mutation on stale edit versions, fail-closed 403 refusal for hidden/privileged field writes, zero tenant/membership/credential/cross-user leakage in projections and problem documents, preference type/range boundary enforcement (including boolean-vs-int), and `ProfileStore`/`load_fixture` validation errors.

All users, tenants, UUIDs, timestamps, emails, and placeholder credential values are strictly synthetic (`"synthetic": true`, `"synthetic_only": true`, `"contains_real_pii_or_serials": false`).
