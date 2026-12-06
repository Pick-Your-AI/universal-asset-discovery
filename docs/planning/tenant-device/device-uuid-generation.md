# Planning: device UUID generation (#500, UAD-E07-WP06-T01)

Dependency: [#496](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/496) (organization and tenant model), merged on `main`. Related: #243 (canonical device identity, `packages/uad_identity/`), #498 (device enrollment). Deliverable: [`schemas/user-data/device-uuid-generation/`](../../../schemas/user-data/device-uuid-generation/README.md).

## Scope

A platform-generated opaque UUID from OS cryptographic randomness, with identity state and collision handling; never derived from serial, host name, MAC or owner. Out of scope: DDL, enrollment flow (#498), device lifecycle (#243).

## Input contract, output shape and disposition

The fixture `tests/fixtures/uad/tenant-device/device-uuid-generation.json` defines:
- **Input** (`input_contract`): `issue` takes a request `{tenant_id, request_id, optional replaces}`; any other field is ignored.
- **Output** (`output_shape`): the provenance record, or `CollisionLimit` / `UuidIssueError`; `lineage` gives the UUID chain.
- **Disposition:** each of the 8 cases states `input`, `expected_output` and `disposition`. Random bytes are injected (`injected_random_uuid_bytes`) so collisions are exact.

## Acceptance criteria and evidence

| Criterion | Evidence |
|---|---|
| UUID contains no source-derived identifying material | case `hardware-facts-never-used`; `test_no_identifying_material_in_the_uuid` |
| Stable across authorized retry | case `enroll-then-authorized-retry` |
| Collision retried or rejected explicitly | cases `repeated-collision-then-success`, `collision-limit-rejects-explicitly` |
| The spec names the input contract, output shape and disposition | section above; `test_each_case_names_input_output_and_disposition` |
| The contract passes the named fixture cases | `test_all_cases_behave_as_declared` |
| Testing requirement: repeated RNG collision, enroll/retry/replacement, identifier provenance | the cases above plus `replacement-keeps-lineage`; provenance fields checked in each |

## Decisions for review

1. Version 4 by default; version 7 only where time ordering is wanted (it exposes creation time).
2. `max_attempts` 4; after that issuance fails rather than looping.
3. UUIDs are unique across all tenants, and retries are matched per tenant.
4. A UUID can be replaced once; replacement chains are walked through `replaces`.

## Follow-up

- Store provenance with the device record in `user_data` (with the PostgreSQL owners).
- Use the issuer from enrollment (#498) and the device registry (#243).
