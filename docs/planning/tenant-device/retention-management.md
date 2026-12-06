# Planning: retention management (#523, UAD-E07-WP18-T01)

Dependency: [#514](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/514) (device observations), merged on `main`. Uses #1081 (retention engine) and follows #522 (verified deletion). Deliverable: [`services/api/user-data/retention-management/`](../../../services/api/user-data/retention-management/README.md).

## Scope

Per-category retention rules and dry-run expiry against explicit lifecycle timestamps, excluding active holds and reporting backup retention separately; execution as a separately authorized step. Out of scope: DDL, API endpoints, production TTL values (ADR 0003: no numeric targets yet), physical backup deletion.

## Input contract, output shape and disposition

The fixture `tests/fixtures/uad/tenant-device/retention-management.json` defines:
- **Input** (`input_contract`): `dry_run`, `execute`, `add_policy` and `scheduled`; platform bounds, members, policy versions, records, holds and backups are given up front.
- **Output** (`output_contract`): the plan, the execution result, or a refusal code.
- **Disposition:** each of the 8 cases states `input`, `expected_output` and `disposition`.

## Acceptance criteria and evidence

| Criterion | Evidence |
|---|---|
| Synthetic clock identifies the exact expiry boundary | case `exact-expiry-boundary-across-timezones` (retained at 23:59:59Z, expired at 00:00:00Z and at 05:30+05:30) |
| Dry run lists only scoped records | case `mixed-tenants-scoped-dry-run`; `test_dry_runs_never_change_the_store` |
| Execution path is separately authorized | case `execution-is-separately-authorized` (non-owner, planner and stale plans refused) |
| The spec names the input contract, output shape and disposition | section above; `test_each_case_names_input_output_and_disposition` |
| The contract passes the named fixture cases | `test_all_cases_behave_as_declared` |
| Testing requirement: policy-version changes, timezone boundary, holds and mixed tenants with no actual deletion | `test_policy_versions_timezone_boundary_holds_and_mixed_tenants_without_deletion` |

## Decisions for review

1. Execution needs an owner who did not plan, and a plan that is not stale.
2. Platform bounds are configuration; no retention numbers are built into the code.
3. The scheduler only plans; it never deletes.
4. Backup retention is reported separately; backups are never edited here.

## Follow-up

- Tables for policy versions and plans; API endpoints (with the PostgreSQL and API owners).
- Production TTLs and bounds once ADR 0003 sets them.
