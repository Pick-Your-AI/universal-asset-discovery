# Planning: scoped user_data export (#520, UAD-E07-WP15-T01)

Dependency: [#519](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/519) (scoped user_data access), merged on `main`. Deliverable: [`services/api/user-data/user-data-export/`](../../../services/api/user-data/user-data-export/README.md).

## Scope

A versioned, tenant- and principal-scoped inventory export with source timestamps and lineage, explicit omissions, audit correlation and one manifest. Out of scope: DDL, the API endpoint, file packaging and delivery, export retention.

## Input contract, output shape and disposition

The fixture `tests/fixtures/uad/tenant-device/user-data-export.json` defines:
- **Input** (`input_contract`): `request` with a #519 claim, purpose and job id; `generate` with tenant and job id; membership and association changes between the two.
- **Output** (`output_contract`): the manifest and body, or a refusal code; `verify` returns hash and count problems.
- **Disposition:** each of the 7 cases states `input`, `expected_output` and `disposition`.

## Acceptance criteria and evidence

| Criterion | Evidence |
|---|---|
| No unrelated user, device or tenant data, and no credentials | cases `member-export-on-shared-device`, `second-user-sees-only-own-records`, `owner-asset-audit-export` (each with a `never_exported` list checked against the full export) |
| Export record and manifest hash match the authorized selection | `verify` steps; `test_tampering_is_detected` |
| The spec names the input contract, output shape and disposition | section above; `test_each_case_names_input_output_and_disposition` |
| The contract passes the named fixture cases | `test_all_cases_behave_as_declared` |
| Testing requirement: two-user shared-device data versus the field allowlist; access re-checked on a delayed export | `test_two_user_shared_device_export_matches_the_field_allowlist`, `test_delayed_export_rechecks_access` |

## Decisions for review

1. Access is evaluated at generation time, never at request time.
2. Raw payloads are never exported; the digest is.
3. Members never receive another principal's records on a shared device.
4. Truncation at the bound is explicit (warning and omission count), not silent.

## Follow-up

- Export job table, API endpoint and file delivery (with the PostgreSQL and API owners).
- Retention for generated exports; invalidation on deletion (#522).
