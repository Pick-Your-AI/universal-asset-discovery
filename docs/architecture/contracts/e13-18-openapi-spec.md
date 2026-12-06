# E13-18 OpenAPI specification

Status: accepted initial contract for `UAD-E13-WP18-T01` ([#977](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/977)); subtasks ST01 (#1033, fixtures) and ST02 (#1034, checks).

Depends on: `UAD-E13-WP01-T01` (#912, [E13-01](e13-01-architecture-contracts.md)), on `main`.

Implementation: `services/api/openapi/spec/`:

| File | Purpose |
|---|---|
| `openapi_spec_builder.py` | builds the OpenAPI 3.1 document from contract code |
| `openapi_spec_lint.py` | lint, drift diff, the CI check and the fixture-only client generator; `python3 openapi_spec_lint.py` checks, `--write-baseline` re-pins under the rules of section 5 |
| `openapi-v1.json` | the pinned baseline |
| `openapi-spec-fixtures.json` | the synthetic smoke calls and negative controls |
| `test_api_openapi_spec.py` | the tests |

## Path mapping

ST01 names `tests/fixtures/uad/e13/openapi/spec/` and ST02 names `tests/contracts/uad/e13/openapi/spec/`; neither exists. As assigned, both live next to the code:

| Work item path | Repository path |
|---|---|
| `tests/fixtures/uad/e13/openapi/spec/` | `services/api/openapi/spec/openapi-spec-fixtures.json` |
| `tests/contracts/uad/e13/openapi/spec/` | `services/api/openapi/spec/test_api_openapi_spec.py` |

`services/api/openapi/` has no `__init__.py`. Modules load under unique names, registered in `sys.modules` before `exec_module`, so a full `pytest services/api/` never collides on `spec`.

## 1. Scope: the endpoints with a route table in code

The spec covers the endpoints whose routes, methods and authorization are declared in code:
- the E13-01 route table, `boundaries.ROUTE_RULES`, with eight private and catalog base routes;
- the two catalog APIs' resource tables.

That is 25 operations.

**Not covered: other E13 services.** Users profile, memberships, enrollments, observation and installation items and receipts expose base path templates (`USERS_PATH`, `BASE_TEMPLATE`), but no route table with methods and scopes, so they are not included. Search (#971) and history (#974) authorize on existing E13-01 routes and add no route of their own. Adding these services needs a route table in code first (open item).

## 2. Generated from contract code, not written by hand

| Spec part | Source in code |
|---|---|
| private and catalog base paths, methods, scopes, principal kinds, plane, action, device binding | E13-01 `boundaries.ROUTE_RULES` |
| catalog sub-resources | E13-09 / E13-10 `CATALOG_RESOURCES` |
| catalog query parameters **per resource**, which are required, which return a page, which can return 404 | each catalog module's `_dispatch`, read with `ast`: the keys passed to `_ensure_params`; keys read as `params["x"]` without a `"x" in params` guard (required); a `_collection` return (paged); a `raise KeyError` in the branch or in a helper it calls, which `serve()` maps to 404 |
| catalog limits | `MAX_PAGE_LIMIT`, `MAX_CURSOR_LENGTH`, `MAX_FILTER_LENGTH` |
| error responses and examples | E13-01 `ERROR_CATALOG`; each example is built by `build_problem_document`, so it is a valid problem document |
| `Problem` and `Page` schemas | E13-01 `ProblemDocument` fields (the builder asserts they match) and `pagination.PAGE_FIELDS` |
| `X-Request-Id` | E13-01 `request_context.HEADER_REQUEST_ID` |

**Private-plane reads advertise no filter or pagination parameters.** No private resource service binds the #972 filter grammar or #973 pagination in code yet (open item). A test checks that private operations declare no query parameters.

**Determinism.** The output is deterministic, with sorted keys.

**Conformance.** A test calls the real catalog `serve()` on every listing with an undeclared query key and gets 400. The catalog code agrees that only the declared keys are accepted.

## 3. What each operation carries

| Area | What the spec states |
|---|---|
| **Authorization** | `security: [{uadBearer: [<scope>]}]`; `x-uad-principals`, `x-uad-action` and `x-uad-device-bound` as in E13-01; an HTTP bearer `UAD+JWT` scheme (E13-02) |
| **Visibility** | `x-uad-plane` (`private_user_device` or `shared_catalog`) and `x-uad-visibility` (`tenant` or `shared`); private paths live under `/api/v1/tenants/{tenant_id}/` with a UUID `tenant_id`; shared paths take no tenant or unit parameter |
| **Errors** | 400 (`UAD_REQ_INVALID_FORMAT`, `UAD_REQ_REQUEST_ID_REQUIRED`, and `UAD_REQ_INVALID_CURSOR` where paged), 401 (`UAD_AUTH_UNAUTHENTICATED`), 403 (`UAD_AUTH_FORBIDDEN`, `UAD_AUTH_TENANT_MISMATCH`), and 404 (`UAD_RESOURCE_NOT_FOUND`) where the code can raise it; each is `application/problem+json` with a `$ref` to a validated example |
| **Pagination** | paged catalog listings return `Page` and take `limit` (1 to `MAX_PAGE_LIMIT`, default 50) and `cursor` (up to `MAX_CURSOR_LENGTH`) |
| **Filters** | each catalog listing takes exactly the keys its dispatch accepts, with `MAX_FILTER_LENGTH`; required keys are marked |

**Success responses.** GET responses are `200`. POST responses are `2XX`, because E13-01 does not fix the success status (open item). Resource bodies are a generic `Document`.

## 4. Operations (25)

`*` marks a required query parameter.

| Method | Path | Scope | Principals | Visibility | Query parameters | Responses |
|---|---|---|---|---|---|---|
| GET | `/api/v1/hardware/catalog` | `catalog:read` | collector_service, interactive_user | shared | — | 200, 400, 401, 403 |
| GET | `/api/v1/hardware/catalog/identifiers` | `catalog:read` | collector_service, interactive_user | shared | `namespace`*, `value`* | 200, 400, 401, 403, 404 |
| GET | `/api/v1/hardware/catalog/products` | `catalog:read` | collector_service, interactive_user | shared | `limit`, `cursor`, `category`, `vendor_id` | 200, 400, 401, 403 |
| GET | `/api/v1/hardware/catalog/products/{product_id}` | `catalog:read` | collector_service, interactive_user | shared | — | 200, 400, 401, 403, 404 |
| GET | `/api/v1/hardware/catalog/revisions` | `catalog:read` | collector_service, interactive_user | shared | `limit`, `cursor` | 200, 400, 401, 403 |
| GET | `/api/v1/hardware/catalog/revisions/{revision_id}` | `catalog:read` | collector_service, interactive_user | shared | — | 200, 400, 401, 403, 404 |
| GET | `/api/v1/software/catalog` | `catalog:read` | collector_service, interactive_user | shared | — | 200, 400, 401, 403 |
| GET | `/api/v1/software/catalog/licenses` | `catalog:read` | collector_service, interactive_user | shared | `limit`, `cursor`, `license_status`, `subject_id` | 200, 400, 401, 403 |
| GET | `/api/v1/software/catalog/packages` | `catalog:read` | collector_service, interactive_user | shared | `limit`, `cursor`, `purl` | 200, 400, 401, 403, 404 |
| GET | `/api/v1/software/catalog/products` | `catalog:read` | collector_service, interactive_user | shared | `limit`, `cursor`, `publisher_id` | 200, 400, 401, 403 |
| GET | `/api/v1/software/catalog/products/{product_id}` | `catalog:read` | collector_service, interactive_user | shared | — | 200, 400, 401, 403, 404 |
| GET | `/api/v1/software/catalog/releases` | `catalog:read` | collector_service, interactive_user | shared | `limit`, `cursor` | 200, 400, 401, 403 |
| GET | `/api/v1/software/catalog/releases/{release_id}` | `catalog:read` | collector_service, interactive_user | shared | — | 200, 400, 401, 403, 404 |
| GET | `/api/v1/tenants/{tenant_id}/consents` | `consent:read` | interactive_user | tenant | — | 200, 400, 401, 403 |
| POST | `/api/v1/tenants/{tenant_id}/consents` | `consent:write` | interactive_user | tenant | — | 2XX, 400, 401, 403 |
| GET | `/api/v1/tenants/{tenant_id}/deletions` | `privacy:export` | interactive_user | tenant | — | 200, 400, 401, 403 |
| POST | `/api/v1/tenants/{tenant_id}/deletions` | `privacy:delete` | interactive_user | tenant | — | 2XX, 400, 401, 403 |
| GET | `/api/v1/tenants/{tenant_id}/devices` | `tenant:read` | collector_service, interactive_user | tenant | — | 200, 400, 401, 403 |
| POST | `/api/v1/tenants/{tenant_id}/devices` | `tenant:write` | interactive_user | tenant | — | 2XX, 400, 401, 403 |
| GET | `/api/v1/tenants/{tenant_id}/exports` | `privacy:export` | interactive_user | tenant | — | 200, 400, 401, 403 |
| POST | `/api/v1/tenants/{tenant_id}/exports` | `privacy:export` | interactive_user | tenant | — | 2XX, 400, 401, 403 |
| GET | `/api/v1/tenants/{tenant_id}/installations` | `tenant:read` | interactive_user | tenant | — | 200, 400, 401, 403 |
| POST | `/api/v1/tenants/{tenant_id}/installations` | `ingest:write` | collector_service | tenant | — | 2XX, 400, 401, 403 |
| GET | `/api/v1/tenants/{tenant_id}/observations` | `tenant:read` | interactive_user | tenant | — | 200, 400, 401, 403 |
| POST | `/api/v1/tenants/{tenant_id}/observations` | `ingest:write` | collector_service | tenant | — | 2XX, 400, 401, 403 |

**Two observations on the catalog code, not changed here:**
- `/hardware/catalog/identifiers` checks only `namespace` explicitly; a missing `value` surfaces as 404, not 400.
- `/software/catalog/packages` with `purl` returns one package rather than a page.

## 5. Lint, drift and the CI gate

**Lint.** `lint(spec)` returns findings; the generated spec has none. It checks:
- OpenAPI `3.1.0` and a `MAJOR.MINOR.PATCH` `info.version`;
- a unique `operationId`;
- a declared scheme with a scope, and `x-uad-principals`;
- a valid plane and visibility pair, with private paths under the tenant prefix and no tenant or unit parameter on the shared plane;
- the `X-Request-Id` header, and every path parameter declared;
- a 2xx response;
- on paged responses, `limit` (maximum 1 to 200), `cursor` and an `UAD_REQ_INVALID_CURSOR` example;
- 400, 401 and 403 responses, with every error example a valid problem document under its own status and code;
- a schema on every query parameter, and every `$ref` resolving.

**Drift.** `diff(baseline, current)` classifies every change:

| Breaking | Compatible |
|---|---|
| an operation removed; a scope changed; a principal kind removed | an operation added; a principal kind added |
| a plane, visibility, action, device binding or operationId changed | an optional parameter added |
| a `requestBody` changed | an enum value added |
| a parameter removed, a required parameter added, or a parameter made required | error codes added or no longer returned under a status |
| a parameter's type or format changed; an enum value removed; a bound tightened or added | an example or document metadata changed |
| a response status removed; a success body schema changed | |
| a schema or property removed; a required property removed; security schemes or other components changed | |

**Fail closed.** Any other difference inside an operation or a schema, such as a property type, is classified **breaking** as an unclassified change, even beside other changes.

**The gate: `check()`.** It fails on:
- any lint finding;
- **incompatible drift**, unless `info.version` has a new major version;
- **any** difference from `openapi-v1.json`, until a reviewer re-pins.

**Re-pinning.** `--write-baseline` re-runs the diff against the pinned file and **refuses** incompatible drift unless `info.version` has a new major version. A breaking contract change therefore cannot be made green just by re-pinning. A baseline edited by hand is caught only in review.

**How CI runs it.** CI runs `PYTHONPATH=packages pytest -q` (`.github/workflows/validate.yml`), and `test_ci_gate_no_incompatible_drift_against_pinned_baseline` runs the gate.

## 6. Fixture-only client

`generate_client(spec)` returns Python source for `FixtureClient`, with one method per `operationId`.
- **Each call builds the request:** method, path with parameters substituted, sorted query, and `X-Request-Id`.
- **Refused before sending:** a missing path parameter, a missing required query parameter, or an undeclared query parameter.
- **No network.** The transport is a fixture table. The generated source contains no `import`, socket, `urllib`, `http.client`, `requests` or `open(` (tested).
- **Smoke checks.** Each fixture response must be a declared status, `2XX` included. Errors must be valid problem documents among the operation's examples, and pages must have exactly the `Page` fields.

| Smoke call | Operation | Request built | Fixture response |
|---|---|---|---|
| `read-devices` | `get_tenants_tenant_id_devices` | GET `/api/v1/tenants/a1111111-1111-4111-8111-111111111111/devices` | 200 |
| `list-hardware-products-filtered` | `get_hardware_catalog_products` | GET `/api/v1/hardware/catalog/products` | 200 |
| `list-software-licenses-filtered` | `get_software_catalog_licenses` | GET `/api/v1/software/catalog/licenses` | 200 |
| `hardware-identifier-lookup` | `get_hardware_catalog_identifiers` | GET `/api/v1/hardware/catalog/identifiers` | 404 `UAD_RESOURCE_NOT_FOUND` |
| `software-release-not-found` | `get_software_catalog_releases_release_id` | GET `/api/v1/software/catalog/releases/uad-sw-rel:missing` | 404 `UAD_RESOURCE_NOT_FOUND` |
| `post-observations-accepted` | `post_tenants_tenant_id_observations` | POST `/api/v1/tenants/a1111111-1111-4111-8111-111111111111/observations` | 202 |
| `hardware-products-invalid-cursor` | `get_hardware_catalog_products` | GET `/api/v1/hardware/catalog/products` | 400 `UAD_REQ_INVALID_CURSOR` |

| Client refusal | Operation | Error |
|---|---|---|
| `unit-parameter-on-catalog-refused` | `get_hardware_catalog_products` | unknown query parameters |
| `filter-not-on-this-resource-refused` | `get_hardware_catalog_revisions` | unknown query parameters |
| `private-read-takes-no-filters` | `get_tenants_tenant_id_observations` | unknown query parameters |
| `missing-tenant-path-parameter` | `get_tenants_tenant_id_devices` | missing path parameters |
| `missing-required-query-parameter` | `get_hardware_catalog_identifiers` | missing required query parameters |

## 7. Negative controls (ST01)

Each control is a JSON-pointer edit of the generated spec (lint) or of the baseline (drift), with the finding or classification it must produce.

| Lint control | Edit | Expected finding |
|---|---|---|
| `operation-without-security` | remove `/paths/~1api~1v1~1tenants~1{tenant_id}~1devices/get/security` | security scheme with a scope |
| `private-operation-marked-shared` | replace `/paths/~1api~1v1~1tenants~1{tenant_id}~1devices/get/x-uad-visibility` | plane/visibility |
| `page-without-limit` | remove `/paths/~1api~1v1~1hardware~1catalog~1products/get/parameters/1` | need limit |
| `missing-401` | remove `/paths/~1api~1v1~1tenants~1{tenant_id}~1devices/get/responses/401` | 401 response missing |
| `example-under-wrong-status` | replace `/components/examples/UAD_AUTH_FORBIDDEN/value/status` | UAD_AUTH_FORBIDDEN |
| `unit-parameter-on-shared-plane` | add `/paths/~1api~1v1~1hardware~1catalog~1products/get/parameters/-` | no tenant or unit parameters |
| `unresolved-ref` | replace `/paths/~1api~1v1~1tenants~1{tenant_id}~1devices/get/responses/200/content/application~1json/schema` | unresolved $ref |
| `undeclared-path-parameter` | remove `/paths/~1api~1v1~1software~1catalog~1releases~1{release_id}/get/parameters/1` | path parameter release_id not declared |

| Drift control | Edit | Expected |
|---|---|---|
| `operation-removed` | remove `/paths/~1api~1v1~1tenants~1{tenant_id}~1devices/post` | breaking: operation removed: POST /api/v1/tenants/{tenant_id}/devices |
| `operation-added` | add `/paths/~1api~1v1~1tenants~1{tenant_id}~1consents/put` | compatible: operation added: PUT |
| `required-parameter-added` | add `/paths/~1api~1v1~1tenants~1{tenant_id}~1devices/get/parameters/-` | breaking: required parameter added |
| `optional-parameter-added` | add `/paths/~1api~1v1~1tenants~1{tenant_id}~1devices/get/parameters/-` | compatible: optional parameter added |
| `scope-changed` | replace `/paths/~1api~1v1~1tenants~1{tenant_id}~1devices/get/security` | breaking: required scopes changed |
| `principal-removed` | replace `/paths/~1api~1v1~1tenants~1{tenant_id}~1devices/get/x-uad-principals` | breaking: principal kinds removed |
| `principal-added` | replace `/paths/~1api~1v1~1tenants~1{tenant_id}~1observations/get/x-uad-principals` | compatible: principal kinds added |
| `page-limit-tightened` | replace `/paths/~1api~1v1~1hardware~1catalog~1products/get/parameters/1/schema/maximum` | breaking: maximum tightened 200 -> 100 |
| `filter-enum-value-removed` | (baseline first: enum on `category`) replace `/paths/~1api~1v1~1hardware~1catalog~1products/get/parameters/3/schema/enum` | breaking: enum values removed |
| `filter-enum-value-added` | (baseline first: enum on `category`) replace `/paths/~1api~1v1~1hardware~1catalog~1products/get/parameters/3/schema/enum` | compatible: enum values added |
| `visibility-changed` | replace `/paths/~1api~1v1~1tenants~1{tenant_id}~1devices/get/x-uad-visibility` | breaking: x-uad-visibility changed |
| `action-changed` | replace `/paths/~1api~1v1~1tenants~1{tenant_id}~1devices/get/x-uad-action` | breaking: x-uad-action changed |
| `request-body-added-beside-compatible-change` | add `/paths/~1api~1v1~1tenants~1{tenant_id}~1devices/get/requestBody`; add `/paths/~1api~1v1~1tenants~1{tenant_id}~1devices/get/parameters/-` | breaking: requestBody changed |
| `unclassified-operation-change` | replace `/paths/~1api~1v1~1tenants~1{tenant_id}~1devices/get/summary` | breaking: unclassified operation change |
| `problem-property-removed` | remove `/components/schemas/Problem/properties/request_id` | breaking: properties removed |
| `problem-property-type-changed` | replace `/components/schemas/Problem/properties/status` | breaking: schema Problem: unclassified change |
| `error-response-removed` | remove `/paths/~1api~1v1~1tenants~1{tenant_id}~1devices/get/responses/403` | breaking: response 403 removed |
| `example-text-changed` | replace `/components/examples/UAD_CONFLICT/summary` | compatible: example UAD_CONFLICT changed |

**Also tested:**
- incompatible drift fails the gate, and a new major version clears that failure but still needs a re-pin;
- compatible and unclassified differences also fail until re-pinned;
- re-pinning is refused for breaking drift without a major bump, and allowed with one;
- the CLI exits 0 on the current tree.

## 8. Acceptance traceability

| Requirement | Evidence |
|---|---|
| Authorization | `test_every_e13_01_route_and_method_is_in_the_spec`, `test_every_catalog_resource_is_in_the_spec`; lint `operation-without-security`; drift `scope-changed`, `principal-removed`, `principal-added`, `action-changed` |
| Error examples | `test_error_examples_are_valid_e13_01_problem_documents`; lint `missing-401`, `example-under-wrong-status`; drift `error-response-removed`; smoke `hardware-identifier-lookup`, `software-release-not-found` |
| Filters | `test_catalog_filters_and_pagination_follow_each_resources_dispatch`, `test_conformance_undeclared_query_keys_are_refused_by_the_real_catalog_serve`; drift `filter-enum-value-removed`, `filter-enum-value-added`; smoke `list-hardware-products-filtered`, `list-software-licenses-filtered`; client `filter-not-on-this-resource-refused`, `missing-required-query-parameter` |
| Pagination | the dispatch test above; lint `page-without-limit`; drift `page-limit-tightened`; smoke `hardware-products-invalid-cursor` |
| Visibility | `test_private_reads_claim_no_filters_or_pagination_not_bound_in_code`; lint `private-operation-marked-shared`, `unit-parameter-on-shared-plane`; drift `visibility-changed`; client `unit-parameter-on-catalog-refused`, `private-read-takes-no-filters` |
| Fail CI for incompatible drift | `test_ci_gate_no_incompatible_drift_against_pinned_baseline`, `test_incompatible_drift_fails_the_gate_unless_the_major_version_changes`, `test_repin_refuses_incompatible_drift_without_a_major_bump`, `test_compatible_drift_still_needs_a_repin`, `test_any_unclassified_difference_fails_the_gate`; drift `request-body-added-beside-compatible-change`, `unclassified-operation-change`, `problem-property-type-changed` |
| Lint schema; diff against pinned baseline; generate fixture-only client (testing requirement) | sections 5 to 7 |

## 9. Open items

- **Route tables in code.** Give the other E13 services route tables in code (methods, scopes, principals), then include them.
- **Private-plane filters and pagination.** Bind the #972 filter grammar and #973 pagination to the private resource services in code, then advertise them.
- **Success statuses and bodies.** Fix the success status of each write in E13-01 (now `2XX`), and give each resource a body schema (now a generic `Document`).
- **External validation.** Validate against the official OpenAPI 3.1 JSON Schema. That needs a JSON Schema validator, which the standard library lacks, so the lint is structural.
