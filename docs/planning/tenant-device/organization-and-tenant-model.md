# Planning: organization and tenant model (#496, UAD-E07-WP02-T01)

Dependencies: none required. Related: user data model (#237), observation envelope (#251). Deliverable: [`schemas/user-data/organization-and-tenant-model/`](../../../schemas/user-data/organization-and-tenant-model/README.md).

## Scope

Organization as a relationship, tenant as the data boundary, `tenant_id` on all `user_data` ownership and tenant-scoped foreign keys, explicit service ownership, and the row policy with pooled-session behavior.

Out of scope: roles, grants and authorization (PostgreSQL and API owners), retention, full device and observation definitions (#237, #251).

## Input contract, output shape and disposition

The fixture `tests/fixtures/uad/tenant-device/organization-and-tenant-model.json` defines:
- **Input:** `seed` (relation to rows; every row has `tenant_id`) and, per case, `steps` with the ops `checkout`, `checkin`, `begin`, `commit`, `set_local`, `set_session`, `select`, `insert`, `update`, `delete`.
- **Output:** `select` returns the rows visible to the connection's tenant context; writes return the affected row count or `RowPolicyViolation`; `expect_final` lists all rows after the case.
- **Disposition:** each case has `input`, `expected_output` and `disposition`.

## Acceptance criteria and evidence

| Criterion | Evidence |
|---|---|
| No cross-tenant reads or writes even for identical entity IDs; membership changes do not move observations | cases `same-logical-and-entity-ids-two-tenants`, `cross-tenant-write-rejected`, `membership-change-keeps-observations`; `test_two_tenants_share_logical_and_entity_ids`, `test_pooled_session_reset_and_membership_change` |
| The spec names the input contract, output shape and disposition for the fixture cases | this section; fixture keys `input_contract`, `output_shape` and per-case `input`, `expected_output`, `disposition`; `test_each_case_names_input_output_and_disposition` |
| The contract passes the named fixture cases | `test_all_cases_behave_as_declared` |
| Testing requirement: two synthetic tenants with the same logical device IDs; row-policy and pooled-session resets | seed holds the same `device_id` and `logical_device_id` in two tenants; cases `pooled-session-reset`, `transaction-local-context-ends-at-commit`, `no-tenant-context-fails-closed` |

## Decisions for review

1. Organizations exist only inside a tenant; there is no global organization table.
2. Tenant context only through transaction-local `set_config(..., true)`, plus `DISCARD ALL` on pool check-in.
3. `NULLIF(current_setting('uad.tenant_id', true), '')` so a reset connection fails closed instead of raising a cast error.
4. Isolation does not rely on globally unique IDs. (#237 also makes `device_id` unique across tenants; this model works without that.)

## Follow-up

- Run the DDL and policies on PostgreSQL 16 in CI, with a pooler.
- Roles and grants for the owner services.
- Reconcile `tenant`, `device` and `observation` columns with #237 and #251 when they merge.
