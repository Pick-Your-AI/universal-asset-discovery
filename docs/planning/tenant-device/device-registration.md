# Planning: device registration (#499, UAD-E07-WP05-T01)

Dependencies: [#498](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/498) (device enrollment) and [#500](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/500) (device UUID generation), both merged on `main`. Unlocks #965. Deliverable: [`schemas/user-data/device-registration/`](../../../schemas/user-data/device-registration/README.md).

## Scope

An idempotent tenant/device registration bound to an approved enrollment and collector claims; revocation; re-enrollment distinguished from a new physical device. Out of scope: DDL, collector credentials and tokens (#1157), the device API (#965).

## Input contract, output shape and disposition

The fixture `tests/fixtures/uad/tenant-device/device-registration.json` defines:
- **Input** (`input_contract`): `register`, `decide`, `status` and `authenticate` with the fields listed there; enrollments mirror the #498 record shape.
- **Output** (`output_shape`): the registration record, or the generic `registration_denied` (reason internal only); `authenticate` returns true or false.
- **Disposition:** each of the 9 cases states `input`, `expected_output` and `disposition`.

## Acceptance criteria and evidence

| Criterion | Evidence |
|---|---|
| Repeated registration uses the original UUID | case `replay-same-enrollment-keeps-original-uuid`; end-to-end test |
| Revoked credentials fail | case `revoked-registration-and-enrollment-fail`; end-to-end test |
| A collector reinstall cannot claim another device based on host name | case `reinstall-with-same-hostname-cannot-claim-device`; host names are dropped (`ignored_claims`) |
| The spec names the input contract, output shape and disposition | section above; `test_each_case_names_input_output_and_disposition` |
| The contract passes the named fixture cases | `test_all_cases_behave_as_declared` |
| Testing requirement: replay same enrollment, forged UUID, revoked registration, replacement enrollment requiring explicit decision | `test_replay_forged_revoked_and_replacement_decision` |

## Decisions for review

1. Registration verifies the issuer's provenance and never issues a UUID itself; new UUIDs come only from a replacement decision.
2. Only collector type, version and install id are kept; every other claim is dropped.
3. Replacements wait for an explicit admin decision; reinstalls get a new UUID that replaces the old one, consistent with #243 and #500.
4. Authentication needs tenant, UUID and install id to match a `registered` registration.

## Follow-up

- Make the #498 enrollment step take its device id from the #500 issuer in production code (the end-to-end test shows the wiring).
- DDL for registrations in `user_data`.
- Device API endpoints (#965).
