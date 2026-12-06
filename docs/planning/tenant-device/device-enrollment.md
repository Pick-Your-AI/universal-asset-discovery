# Planning: device enrollment (#498, UAD-E07-WP04-T01)

Dependencies: [#496](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/496) (organization and tenant model) and [#495](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/495) (user identity model). Related: #243 (device identity), #1157 (credential lifecycle after enrollment). Deliverable: [`schemas/user-data/device-enrollment/`](../../../schemas/user-data/device-enrollment/README.md).

## Scope

An explicitly authorized, bounded enrollment exchange: short-lived single-use marker, allowed collector and version, capability consent preview, no secret bytes in logs. Out of scope: DDL, transport and API endpoints, credential issuance and rotation (#1157), consent storage (#518).

## Input contract, output shape and disposition

The fixture `tests/fixtures/uad/tenant-device/device-enrollment.json` defines:
- **Input** (`input_contract`): `approve`, `issue`, `redeem` and `status` with the fields listed there.
- **Output** (`output_shape`): `redeem` returns the enrollment record or the generic `enrollment_denied` (reason internal only).
- **Disposition:** each of the 8 cases states `input`, `expected_output` and `disposition`.

## Acceptance criteria and evidence

| Criterion | Evidence |
|---|---|
| Expired, replayed or wrong-tenant markers reject | cases `expired-marker-rejected`, `replayed-marker-rejected`, `wrong-tenant-marker-rejected`; `test_expiry_boundary`, `test_replay_and_revoked_approval` |
| Authorized enrollment records actor, time and collection categories | case `authorized-enrollment-records-actor-time-categories` |
| The spec names the input contract, output shape and disposition | section above; `test_each_case_names_input_output_and_disposition` |
| The contract passes the named fixture cases | `test_all_cases_behave_as_declared` |
| Testing requirement: fake clock and fake issuer for expiry, replay and revoked approval | `test_expiry_boundary` (denied at the expiry second, enrolled one second before), `test_replay_and_revoked_approval`; case `revoked-approval-rejected` |

## Decisions for review

1. Marker lifetime at most 900 seconds; markers are single use.
2. Only the marker's SHA-256 hash is stored.
3. External denials are generic; reasons go to the internal audit log only (same approach as #1157).
4. The device must accept exactly the previewed categories; it cannot add or drop any.
5. Re-enrollment requires revoking the earlier enrollment and gets a new device id.

## Follow-up

- DDL for approvals, marker hashes and enrollment records in `user_data` (with the PostgreSQL owners).
- Enrollment API endpoint and transport.
- Linking accepted categories to consent records (#518).
