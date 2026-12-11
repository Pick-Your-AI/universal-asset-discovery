# E13-05 Synthetic Organization Membership Fixtures (`UAD-E13-WP05-T01-ST01`)

Synthetic-only offline test fixtures, expected outputs, and negative controls for [UAD-E13-WP05-T01-ST01](../../../../../../prompts/work-items/UAD-E13-WP05-T01-ST01.md) (#981), enforcing the contract in `docs/architecture/contracts/e13-05-organizations-membership.md` against `services/api/organizations/membership/membership_service.py` and `membership_models.py`.

## Files

- `cases.json`: Canonical synthetic cases (validated by `membership_service.load_fixture`) covering leader (`owner`, `admin`) versus `member` visibility and filtering, role mutation and immutable audit context, co-owner vs last-owner protection, cursor pagination, cross-tenant isolation, and mocked membership removal (`revoked`, `expired`, removed-from-store) failing closed with zero cached roster data.
- `negative-controls.json`: Synthetic negative controls verifying fail-closed membership removal without cached data, indistinguishable `404 UAD_RESOURCE_NOT_FOUND` peer/unknown anti-enumeration for members, leader/member role-mutation denial, last-owner protection with revoked co-owners, cross-tenant isolation and tenant-override rejection, opaque cursor scope/tamper rejection, forbidden query/body validation, and invalid store/fixture rejection.

All tenants, organizations, principals, member IDs, timestamps, and payloads are strictly synthetic (`"synthetic": true`, `"contains_real_pii_or_serials": false`).
