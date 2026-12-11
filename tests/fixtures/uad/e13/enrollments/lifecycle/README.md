# E13-07 Synthetic Enrollment Lifecycle Fixtures (`UAD-E13-WP07-T01-ST01`)

Synthetic-only offline test fixtures, expected outcomes, and negative controls for [UAD-E13-WP07-T01-ST01](../../../../../../prompts/work-items/UAD-E13-WP07-T01-ST01.md) (#985), exercising the contract in `docs/architecture/contracts/e13-07-enrollments-lifecycle.md` against `services/api/enrollments/lifecycle/enrollment_lifecycle_service.py` and `enrollment_lifecycle_models.py`.

## Files

- `cases.json`: Canonical synthetic cases (validated by `enrollment_lifecycle_service.load_fixture`) covering expired redemptions (pre-expired, exact `now == expires_at` boundary, and clock-advanced expiry), multi-threaded racing redemptions (`threading.Barrier` over both `store.redeem` and `serve` `POST /redeem` with `winners == 1`), double-use / replay denials, explicit revocation (active & redeemed, idempotent re-revoke, and post-revoke redemption denial), token issuance/redemption lifecycle, and filtered keyset pagination.
- `negative-controls.json`: Synthetic negative controls verifying expired redemption & clock-boundary denial, double-use / replay rejection, single-winner race atomicity, explicit revocation blocking subsequent redemption and indistinguishable cross-tenant `404` revokes, byte-identical `401 UAD_AUTH_UNAUTHENTICATED` external denials across all six internal audit reasons, RBAC and revoked/expired membership boundaries, tenant isolation and query override rejection, conflict/TTL/validation errors, opaque cursor scope/tamper binding, and digest-only store/fixture validation.

All tenants, principals, device IDs, enrollment IDs, tokens (`uen_example_synthetic_*`), timestamps, and payloads are strictly synthetic (`"synthetic": true`, `"contains_real_pii_or_serials": false`).
