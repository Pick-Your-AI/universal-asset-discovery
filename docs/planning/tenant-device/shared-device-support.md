# Shared Device Support Specification (`UAD-E07-WP08-T01`)

- **Issue**: `#513` (`UAD-E07-WP08-T01`), Parent `#481` (`UAD-E07-WP08`), Subtask `#545` (`UAD-E07-WP08-T01-ST01`)
- **Role**: `USER_DATA_API_ENGINEER`
- **Contract Directory**: [`schemas/user-data/shared-device-support/`](../../../schemas/user-data/shared-device-support/README.md)
- **Contract Module**: [`schemas/user-data/shared-device-support/shared_device_support.py`](../../../schemas/user-data/shared-device-support/shared_device_support.py)
- **Synthetic Fixture**: [`tests/fixtures/uad/tenant-device/shared-device-support.json`](../../../tests/fixtures/uad/tenant-device/shared-device-support.json)
- **Dependencies**: user-device association (#512, association ledger reused directly), user-device relationships (#518, data-access rights).

## Core Invariants

1. **Asset Facts Vs Per-User Sessions**: asset-level facts (inventory, shared catalog references) are visible to every account with an active association on the device; per-user sightings are private to the recording account.
2. **Independent Associations**: several accounts share one device under independent grants from the #512 ledger; removing one association leaves the other associations and every account's sightings unchanged.
3. **Sighting Isolation**: sighting reads and historical reads return only the calling account's own sightings — before and after reassignment. Inventory views never contain sighting data.
4. **Guest Entries Fail Closed**: recording a sighting requires an active association (`unauthorized_actor`); unassociated, unknown and cross-tenant reads give one identical refusal (`cross_user_or_unknown`).
5. **Shared Catalog References Immutable**: the first link of `hardware_catalog_id` or `software_catalog_id` is permanent; changing it refuses with `catalog_ref_immutable`; re-linking the same value is idempotent. Catalog refs are shared asset facts, visible to every associated user.
6. **Authorization Delegated To #512**: grants and revokes use the association ledger's rules (tenant admin or device administrator); catalog-reference links require the same administrative authorization.

## Input Contract

`SharedDeviceStore.apply(operation)` accepts:

- `seed_device`: `{device_uuid, tenant_id, inventory}`
- `grant` / `revoke`: forwarded to the #512 ledger.
- `record_sighting`: `{claim: {tenant_id, account_id}, device_uuid, sighting_id?, data, recorded_at}`
- `view_inventory` / `view_sightings`: `{claim: {tenant_id, account_id}, device_uuid}`
- `link_catalog_ref`: `{claim, device_uuid, ref_kind, ref_value}`

Refusals: `cross_user_or_unknown`, `unauthorized_actor`, `unauthorized_role`, `catalog_ref_immutable`, `invalid_shape`, `unknown_operation`.

## Expected Output Shape

- **Accepted**: `{disposition: "accepted", reason: "ok", [inventory|asset_facts|sightings|catalog_refs|association_id|sighting]}`.
- **Refused**: `{disposition: "refused", reason: <refusal_code>}`.

## Fixture Case Evidence and Dispositions

| Case ID | Input Summary | Key Expected Result |
| --- | --- | --- |
| `SD-001` | two users on one device | identical asset facts for both |
| `SD-002` | two users record sightings | each sees only their own |
| `SD-003` | sighting then inventory view | inventory carries no sighting keys |
| `SD-004` | guest entry | sighting `unauthorized_actor`; inventory `cross_user_or_unknown` |
| `SD-005` | reassignment after revoke | new user sees no old sightings; old user refused |
| `SD-006` | removal of one association | removed user refused; remaining user still sees inventory |
| `SD-007` | catalog ref change | `catalog_ref_immutable`; same value idempotent |
| `SD-008` | catalog ref shared | both users see the same ref |
| `SD-009` | cross-tenant access | `cross_user_or_unknown` for view and sighting |
| `SD-010` | unknown device | `cross_user_or_unknown` |
| `SD-011` | non-admin revoke | `unauthorized_role` |
| `SD-012` | sighting on unknown device | `cross_user_or_unknown` |
| `SD-013` | sighting without data | `invalid_shape` |

## Traceability to Acceptance Criteria

| Criterion | Artifact Evidence | Verification |
| --- | --- | --- |
| Two authorized users share device inventory under policy; per-user data and consent do not leak to the other | `SD-001`..`SD-003`, `SD-005`; `test_sightings_never_cross_users_or_tenants` | `pytest -q schemas/user-data/shared-device-support/` |
| The spec names the exact input contract, expected output shape and evidence/disposition per case | Input contract and output shape sections above; 13-row evidence table | Reviewer diff against the fixture |
| The implementation passes the named fixture cases | `tests/fixtures/uad/tenant-device/shared-device-support.json` (13 cases) | `test_fixture_cases_replay` |
| Testing requirement: lab device with two users, guest entry and reassignment; historical reads remain scoped | `SD-001`, `SD-004`, `SD-005`; `test_removal_fails_closed_and_keeps_other_associations` | `test_fixture_cases_replay` |
