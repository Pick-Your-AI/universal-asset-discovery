# Planning: user identity model (#495, UAD-E07-WP01-T01)

Dependencies: none required. Related: [#496](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/496) (organization and tenant model), #913 (API principals). Deliverable: [`schemas/user-data/user-identity-model/`](../../../schemas/user-data/user-identity-model/README.md).

## Scope

Tenant-scoped principal IDs separate from mutable profile claims and external provider subjects; service principals without assumed shared human identity. Out of scope: DDL, API changes, authentication itself, retention of profile claims.

## Input contract, output shape and disposition

The fixture `tests/fixtures/uad/tenant-device/user-identity-model.json` defines:
- **Input** (`input_contract`): `resolve` takes a tenant and claims `{iss, sub, optional email, display_name}`; `service`, `bind` and `status` take the fields listed there.
- **Output** (`output_shape`): `resolve` returns `{principal_id, kind, status, access}` or a named refusal (`MissingClaims`, `DeactivatedPrincipal`, `BindingConflict`).
- **Disposition:** each of the 7 cases states `input`, `expected_output` and `disposition`.

## Acceptance criteria and evidence

| Criterion | Evidence |
|---|---|
| Immutable principal key | case `immutable-principal-key`; `test_same_email_across_tenants_and_same_subject_across_issuers` (re-resolve gives the same UUID) |
| Issuer/subject collisions isolated | cases `same-subject-across-issuers`, `same-email-across-tenants` |
| Missing claims do not invent identities | case `missing-claims-create-nothing` (count stays 0) |
| The spec names the input contract, output shape and disposition | section above; `test_each_case_names_input_output_and_disposition` |
| The contract passes the named fixture cases | `test_all_cases_and_catalog_checks_pass` |
| Testing requirement: same email across tenants and same subject across issuers give independent immutable identities | `test_same_email_across_tenants_and_same_subject_across_issuers` |

## Decisions for review

1. Only (tenant, `iss`, `sub`) finds a principal; email never does.
2. A deactivated principal's subject cannot sign in again without an administrator decision.
3. Service principals use the `uad-service` issuer and never share bindings with humans.
4. The API's `user:{sub}` principal id should move to the opaque tenant-scoped id (follow-up for the API owners).

## Follow-up

- DDL for principals, bindings and profile versions in `user_data` (with the PostgreSQL owners).
- API resolver change from `user:{sub}` to the opaque principal id.
- Retention of profile claims.
