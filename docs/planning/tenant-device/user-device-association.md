# Planning: user-device association (#512, UAD-E07-WP07-T01)

Dependencies: [#497](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/497) (user accounts) and [#499](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/499) (device registration), both merged on `main`. Related: #245 (data-access relationships), #237/#1015 (`device_associations`). Deliverable: [`schemas/user-data/user-device-association/`](../../../schemas/user-data/user-device-association/README.md).

## Scope

Time-bounded tenant-local associations between accounts and registered devices, with role and grant lineage, instead of one mutable owner column. Out of scope: DDL (reconcile with `user_data.device_associations`), data-access rights (#245), API endpoints.

## Input contract, output shape and disposition

The fixture `tests/fixtures/uad/tenant-device/user-device-association.json` defines:
- **Input** (`input_contract`): `grant`, `revoke`, `active` and `history` with the fields listed there; accounts, devices (with their history) and tenant roles are given up front.
- **Output** (`output_shape`): an association id or a refusal; active associations as `[account, role]`; history with revoked flags; lineage chains.
- **Disposition:** each of the 6 cases states `input`, `expected_output` and `disposition`.

## Acceptance criteria and evidence

| Criterion | Evidence |
|---|---|
| Concurrent associations preserve separate roles | cases `concurrent-associations-keep-separate-roles`, `revoke-one-grant-keeps-the-others` |
| Cross-tenant grants disallowed | case `other-tenant-cannot-associate-the-uuid` |
| Removing one grant doesn't discard device history | case `revoke-one-grant-keeps-the-others`; every case compares device history before and after |
| The spec names the input contract, output shape and disposition | section above; `test_each_case_names_input_output_and_disposition` |
| The contract passes the named fixture cases | `test_all_cases_behave_as_declared` |
| Testing requirement: grant/revoke/re-grant and another tenant associating a UUID | `test_grant_revoke_regrant_and_other_tenant_uuid` |

## Decisions for review

1. One active `primary_user` per device; several shared users and administrators allowed.
2. Device administrators may grant and revoke on that device, besides tenant admins.
3. Re-grants are new records linked to the revoked grant.
4. Retired or revoked devices accept no new grants; their association history stays.

## Follow-up

- Reconcile with the `user_data.device_associations` table (#1015): add grant lineage columns or a companion table, with the PostgreSQL owners.
- API endpoints for grants and revocations.
