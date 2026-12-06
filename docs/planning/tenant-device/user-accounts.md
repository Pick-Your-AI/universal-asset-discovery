# Planning: user accounts (#497, UAD-E07-WP03-T01)

Dependencies: [#495](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/495) (user identity model) and [#496](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/496) (organization and tenant model), both merged on `main`. Related: #916 (membership roster and roles API). Deliverable: [`schemas/user-data/user-accounts/`](../../../schemas/user-data/user-accounts/README.md).

## Scope

Invitation, activation and suspension states and federated account linkage, with no password or token collection; actor and reason recorded under tenant policy. Out of scope: DDL, invitation delivery, the roster and role API (#916), authentication itself.

## Input contract, output shape and disposition

The fixture `tests/fixtures/uad/tenant-device/user-accounts.json` defines:
- **Input** (`input_contract`): `invite`, `activate`, `sign_in`, `link` and `state` with the fields listed there.
- **Output** (`output_shape`): account and principal ids with state, or a refusal; `authorize` returns `{query, enroll}` booleans.
- **Disposition:** each of the 8 cases states `input`, `expected_output` and `disposition`.

## Acceptance criteria and evidence

| Criterion | Evidence |
|---|---|
| Suspended accounts cannot query or enroll | case `suspended-account-cannot-query-or-enroll` |
| Unrelated verified identities never merge by display name or email | cases `unrelated-identities-never-merge`, `issuer-change-needs-explicit-link` |
| The spec names the input contract, output shape and disposition | section above; `test_each_case_names_input_output_and_disposition` |
| The contract passes the named fixture cases | `test_all_cases_behave_as_declared` |
| Testing requirement: duplicate invitation, issuer change, suspended account, external identity with missing verification | `test_duplicate_invitation_issuer_change_suspension_missing_verification` |

## Decisions for review

1. Invitee addresses are kept only as hashes.
2. Activation needs `email_verified: true` from the provider.
3. Issuer changes need an explicit admin link; there is no automatic linking by email.
4. Every state change needs actor and reason.

## Follow-up

- DDL for accounts, invitations and federated links in `user_data` (with the PostgreSQL owners).
- Invitation delivery and expiry policy in the API.
