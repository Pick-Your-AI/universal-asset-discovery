# E13-18 Synthetic OpenAPI Specification Fixtures (`UAD-E13-WP18-T01-ST01`)

Synthetic-only offline test fixtures, expected outputs, and negative controls for
[UAD-E13-WP18-T01-ST01](../../../../../../prompts/work-items/UAD-E13-WP18-T01-ST01.md) (#1033),
verifying the contract in `docs/architecture/contracts/e13-18-openapi-spec.md` against
the parent `UAD-E13-WP18-T01` (#977) modules:
- `services/api/openapi/spec/openapi_spec_builder.py`
- `services/api/openapi/spec/openapi_spec_lint.py`
- `services/api/openapi/spec/openapi-v1.json`

## Files

- `cases.json`: Synthetic positive cases (`"synthetic": true`, `"contains_real_pii_or_serials": false`) covering:
  - **Baseline lint & drift expectation**: deterministic OpenAPI `3.1.0` build (`25` operations across private `tenant` and shared `catalog` planes), clean `lint(spec) == []`, zero drift against `openapi-v1.json`, and passing `check()`.
  - **Operation contract expectations**: authorization (`security`, `x-uad-principals`, `x-uad-action`, `x-uad-device-bound`), plane/visibility boundaries (`private_user_device`/`tenant` vs `shared_catalog`/`shared`), filter parameters, pagination (`limit`/`cursor`), and error response catalogs.
  - **Fixture-only client smoke cases**: synthetic offline requests and responses across private reads/writes, hardware catalog filtered/paginated queries and identifier lookups, software catalog filtered/non-paged queries, `404 UAD_RESOURCE_NOT_FOUND`, `202` accepted writes, and `400 UAD_REQ_INVALID_CURSOR`.
  - **Compatible drift cases**: additive / non-breaking JSON-pointer edits (`operation_added`, `optional_parameter_added`, `principal_added`, `filter_enum_value_added`, `error_code_added_under_400`, `response_409_added`, `example_text_changed`, `document_metadata_changed`) verifying zero breaking changes, unpinned CI gate failure requiring `--write-baseline`, and clean re-pinning.
- `negative-controls.json`: Synthetic negative controls (`"synthetic": true`, `"contains_real_pii_or_serials": false`) covering:
  - **Lint negative controls**: authorization gaps, plane/visibility mismatches, unit/tenant parameters on shared catalog paths, missing `X-Request-Id` or path parameters, broken pagination parameters/examples, missing `400`/`401`/`403` error responses or invalid problem examples, missing query schemas, unresolved `$ref`s, invalid OpenAPI/semver headers, and duplicate `operationId`s.
  - **Incompatible drift negative controls**: removed operations, added required or removed parameters, tightened bounds/lengths, removed enum values, scope/principal/visibility/plane/action/device-binding/operationId changes, fail-closed `requestBody` or unclassified changes even beside compatible edits, removed response statuses/schemas, modified `Problem` properties, and changed security schemes/components. Verifies `check()` fails unless `info.version` has a major bump and `--write-baseline` refuses re-pinning without a major bump.
  - **Fixture-only client refusal controls**: pre-dispatch client refusals (zero sent requests) for unit/tenant parameters on shared catalog operations, cross-resource filters, private-read filters, missing path parameters, and missing required query parameters.
  - **Source-mutation controls**: mutations on an in-memory copy of `openapi_spec_lint.py` verifying that removing core lint, drift, or client-validation guards allows the corresponding negative control to slip past.

All tenant UUIDs, device IDs, product/release IDs, cursors, and request IDs are strictly synthetic (`"synthetic": true`, `"contains_real_pii_or_serials": false`).
