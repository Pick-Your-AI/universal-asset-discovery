# E13-21 API integration testing

Status: accepted initial contract for `UAD-E13-WP21-T01` ([#980](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/980)); subtasks ST01 (#1039, fixtures) and ST02 (#1040, checks).

Depends on, on `main`:
- `UAD-E13-WP18-T01` (#977, [OpenAPI specification](e13-18-openapi-spec.md));
- `UAD-E13-WP20-T01` (#979, [tenant isolation](e13-20-isolation-tenant.md)).

Implementation: `services/api/testing/integration/`:

| File | Purpose |
|---|---|
| `testing_integration.py` | the harness and the journey runner |
| `test_api_testing_integration.py` | the tests |
| `testing-integration-fixtures.json` | synthetic journeys, expected results and the pinned gap report |

## Path mapping

ST01 names `tests/fixtures/uad/e13/testing/integration/` and ST02 names `tests/contracts/uad/e13/testing/integration/`; neither exists. As assigned, both live next to the code:

| Work item path | Repository path |
|---|---|
| `tests/fixtures/uad/e13/testing/integration/` | `services/api/testing/integration/testing-integration-fixtures.json` |
| `tests/contracts/uad/e13/testing/integration/` | `services/api/testing/integration/test_api_testing_integration.py` |

`services/api/testing/` has no `__init__.py`. Modules load under unique names, registered in `sys.modules` before `exec_module`, so neither a full `pytest services/api/` nor a whole-repository run collides.

## 1. The harness

**Isolated and offline.**
- **Real modules.** Every service is the real module running in memory, and one fake clock drives every layer.
- **Nothing persisted, nothing secret.** The #854 sink is SQLite in a temporary directory, removed afterwards. Signing keys and cursor secrets come from `secrets.token_bytes` at run time. Enrollment tokens and collector credentials are minted during the run and never written.
- **No network.** A test runs every journey with sockets made to raise.

**Every request goes through one pipeline, and every step is recorded:**

| Step | Layer | What it does |
|---|---|---|
| 1 | identity | the real E13-02 `PrincipalResolver` turns the bearer token into a typed principal; a refusal stops here (`denied:<reason>`) |
| 2 | policy | the real E13-03 `AuthorizationPolicyEngine.authorize_endpoint` (membership and enrollment freshness, then the E13-01 matrix), for routes in the E13-01 matrix; a denial is answered with the policy's problem document and the service is not called (gateway order); a route outside the matrix is recorded as `no_rule`, a gap, never as agreement |
| 3 | spec, request | the pinned #977 `openapi-v1.json`: operation match, declared and required query keys, `X-Request-Id`; a route outside the spec is `no_operation`, a gap |
| 4 | service | the real service: E13-07 enrollments; #854 ingest; E13-08 observation and receipt reads; #965 devices; E13-09 and E13-10 catalogs; E13-05 memberships |
| 5 | spec, response | the status must be declared; an error body must be an E13-01 problem document whose code is among the operation's examples |
| 6 | cross-checks | a policy allow followed by a service 401 or 403 is a divergence; the two membership authorities (E13-03 policy store, E13-05 membership store) must agree; a credential must be active or revoked in both the identity and the policy store |

**Shared state.** The harness keeps one shared state: members, collectors and receipts. A transition (redeem, revoke, leave or demote) is applied to every layer that holds that fact, and the agreement checks confirm it.

**Policy and the spec together.** `policy_spec_drift()` checks every E13-01 route the spec states: its scope, `x-uad-principals` and plane must equal the policy matrix (none differ today).

**Limit: the cross-check works one way only.** A request denied by policy never reaches the service, so the harness cannot show that the service would also have refused it. It shows only that the service never refuses what policy allowed.

## 2. Adapters: where the layers disagree

The harness bridges a disagreement only with a named adapter, records it on the step, and lists it in the gap report:

| Adapter | Why it is needed | Shown by |
|---|---|---|
| `principal_id_to_member_id` | E13-02 builds `principal_id = "user:<subject>"`, but E13-07 and E13-05 look members up by `principal_id` as a bare UUID. Without the adapter, a real token can never act as an enrollment admin (403) | `test_finding_resolver_principal_id_is_not_a_member_id` |
| `receipt_received_at_to_z` | #854 writes `received_at` with `+00:00`; the E13-08 store accepts only `Z`. The receipt is otherwise copied unchanged into the E13-08 store's own validators | `test_finding_854_receipt_timestamp_is_refused_by_the_e13_08_store` |
| `ingest_route_to_854_batch` | E13-01's `POST /api/v1/tenants/{tenant_id}/observations` is served by the #854 batch endpoint (its own path is `/v1/observations:batch`); the harness hands it the principal the pipeline already resolved | the ingest steps |
| `collector_credential_minting` | no route issues a collector credential after redeem; the harness mints one and registers it in the identity and policy stores | the `flows_without_route` gap |
| `anonymous_catalog_answered_by_harness` | the catalog `serve()` needs a principal kind and cannot answer an anonymous caller; the harness answers 401 for it (E13-08 and E13-05 answer anonymous callers themselves) | `anonymous-reads-hardware-catalog` |

## 3. Journeys (ST01)

Two synthetic tenants: A, with an owner and a member, and B, with an owner. Each has one device. The expected results were written by hand from the contracts. One was corrected, as the fixture note records: `/api/v1/software/catalog` is itself an E13-01 route, so policy runs and allows it.

### `two-tenant-journey`

Each tenant enrolls, ingests and reads; nothing crosses the tenant boundary.

| Step | Request | Expected |
|---|---|---|
| `a-issue-enrollment` | owner_a `POST /api/v1/tenants/{A}/enrollments` | 201; identity interactive_user; policy no_rule; spec no_operation |
| `a-redeem` | device_A `POST /api/v1/tenants/{A}/enrollments/redeem` | 200; identity anonymous; policy no_rule; spec no_operation |
| `a-ingest` | collector_A `POST /api/v1/tenants/{A}/observations` | 202; identity collector_service; policy allow; spec checked; accepted 2 |
| `b-issue-enrollment` | owner_b `POST /api/v1/tenants/{B}/enrollments` | 201; identity interactive_user; policy no_rule; spec no_operation |
| `b-redeem` | device_B `POST /api/v1/tenants/{B}/enrollments/redeem` | 200; identity anonymous; policy no_rule; spec no_operation |
| `b-ingest-same-source-records` | collector_B `POST /api/v1/tenants/{B}/observations` | 202; identity collector_service; policy allow; spec checked; accepted 2 |
| `a-reads-own-receipt` | owner_a `GET /api/v1/tenants/{A}/observations/receipts/{rA}` | 200; identity interactive_user; policy no_rule; spec no_operation |
| `b-reads-a-receipt-under-b-path` | owner_b `GET /api/v1/tenants/{B}/observations/receipts/{rA}` | 404 `UAD_RESOURCE_NOT_FOUND`; identity interactive_user; policy no_rule; spec no_operation |
| `b-reads-unknown-receipt` | owner_b `GET /api/v1/tenants/{B}/observations/receipts/f0000000-0000-4000-8000-00000000dead` | 404 `UAD_RESOURCE_NOT_FOUND`; identity interactive_user; policy no_rule; spec no_operation |
| `b-asks-for-a-devices` | owner_b `GET /api/v1/tenants/{A}/devices` | 403 `UAD_AUTH_TENANT_MISMATCH`; identity interactive_user; policy deny:UAD_AUTH_TENANT_MISMATCH; spec checked |
| `a-lists-devices` | owner_a `GET /api/v1/tenants/{A}/devices` | 200; identity interactive_user; policy allow; spec checked; 1 device(s) |
| `b-lists-devices` | owner_b `GET /api/v1/tenants/{B}/devices` | 200; identity interactive_user; policy allow; spec checked; 1 device(s) |
| `member-a-lists-devices` | member_a `GET /api/v1/tenants/{A}/devices` | 200; identity interactive_user; policy allow; spec checked; 1 device(s) |
| `collector-a-posts-under-b-path` | collector_A `POST /api/v1/tenants/{B}/observations` | 403 `UAD_AUTH_TENANT_MISMATCH`; identity collector_service; policy deny:UAD_AUTH_TENANT_MISMATCH; spec checked |
| `collector-a-posts-device-b-records` | collector_A `POST /api/v1/tenants/{A}/observations` | 403 `UAD_AUTH_FORBIDDEN`; identity collector_service; policy deny:UAD_AUTH_FORBIDDEN; spec checked |
| `collector-a-reads-observations` | collector_A `GET /api/v1/tenants/{A}/observations` | 403 `UAD_AUTH_FORBIDDEN`; identity collector_service; policy deny:UAD_AUTH_FORBIDDEN; spec checked |
| `a-reads-observations` | owner_a `GET /api/v1/tenants/{A}/observations` | 200; identity interactive_user; policy allow; spec checked |
| `a-reads-hardware-catalog` | owner_a `GET /api/v1/hardware/catalog/products` | 200; identity interactive_user; policy no_rule; spec checked |
| `collector-b-reads-software-catalog` | collector_B `GET /api/v1/software/catalog` | 200; identity collector_service; policy allow; spec checked |
| `anonymous-reads-hardware-catalog` | anonymous `GET /api/v1/hardware/catalog/products` | 401 `UAD_AUTH_UNAUTHENTICATED`; identity anonymous; policy no_rule; spec checked |
| `anonymous-reads-a-receipt` | anonymous `GET /api/v1/tenants/{A}/observations/receipts/f0000000-0000-4000-8000-00000000dead` | 401 `UAD_AUTH_UNAUTHENTICATED`; identity anonymous; policy no_rule; spec no_operation |
| `anonymous-reads-a-roster` | anonymous `GET /api/v1/tenants/{A}/memberships` | 401 `UAD_AUTH_UNAUTHENTICATED`; identity anonymous; policy no_rule; spec no_operation |
| `anonymous-lists-devices` | anonymous `GET /api/v1/tenants/{A}/devices` | 401 `UAD_AUTH_UNAUTHENTICATED`; identity anonymous; policy deny:UAD_AUTH_UNAUTHENTICATED; spec checked |

### `invalid-receipt-replay`

Replays never create rows twice; changed content is a conflict; foreign or unknown receipts are not found; a revoked collector cannot replay.

| Step | Request | Expected |
|---|---|---|
| `a-issue-enrollment` | owner_a `POST /api/v1/tenants/{A}/enrollments` | 201; identity interactive_user; policy no_rule; spec no_operation |
| `a-redeem` | device_A `POST /api/v1/tenants/{A}/enrollments/redeem` | 200; identity anonymous; policy no_rule; spec no_operation |
| `first-delivery` | collector_A `POST /api/v1/tenants/{A}/observations` | 202; identity collector_service; policy allow; spec checked; accepted 2 |
| `identical-replay` | collector_A `POST /api/v1/tenants/{A}/observations` | 202; identity collector_service; policy allow; spec checked; duplicate 2 |
| `changed-content-same-source-records` | collector_A `POST /api/v1/tenants/{A}/observations` | 202; identity collector_service; policy allow; spec checked; conflict 2 |
| `unsupported-batch-version` | collector_A `POST /api/v1/tenants/{A}/observations` | 400 `unsupported_batch_version`; identity collector_service; policy allow; spec violation: #854 error shape, not an RFC 9457 problem document |
| `unknown-receipt-id` | owner_a `GET /api/v1/tenants/{A}/observations/receipts/f0000000-0000-4000-8000-00000000dead` | 404 `UAD_RESOURCE_NOT_FOUND`; identity interactive_user; policy no_rule; spec no_operation |
| `revoke-enrollment` | owner_a `POST /api/v1/tenants/{A}/enrollments/{eA}/revoke` | 200; identity interactive_user; policy no_rule; spec no_operation |
| `replay-after-revoke` | collector_A `POST /api/v1/tenants/{A}/observations` | 401 `UAD_AUTH_UNAUTHENTICATED`; identity denied:credential_revoked; policy skipped; spec violation: E13-02 legacy error envelope, not an RFC 9457 problem document |

### `revoke`

Revocation is terminal and reaches identity, policy, enrollment and device views.

| Step | Request | Expected |
|---|---|---|
| `a-issue-enrollment` | owner_a `POST /api/v1/tenants/{A}/enrollments` | 201; identity interactive_user; policy no_rule; spec no_operation |
| `a-redeem` | device_A `POST /api/v1/tenants/{A}/enrollments/redeem` | 200; identity anonymous; policy no_rule; spec no_operation |
| `ingest-before-revoke` | collector_A `POST /api/v1/tenants/{A}/observations` | 202; identity collector_service; policy allow; spec checked; accepted 2 |
| `revoke-enrollment` | owner_a `POST /api/v1/tenants/{A}/enrollments/{eA}/revoke` | 200; identity interactive_user; policy no_rule; spec no_operation |
| `ingest-after-revoke` | collector_A `POST /api/v1/tenants/{A}/observations` | 401 `UAD_AUTH_UNAUTHENTICATED`; identity denied:credential_revoked; policy skipped; spec violation: E13-02 legacy error envelope, not an RFC 9457 problem document |
| `redeem-again-after-revoke` | device_A `POST /api/v1/tenants/{A}/enrollments/redeem` | 401 `UAD_AUTH_UNAUTHENTICATED`; identity anonymous; policy no_rule; spec no_operation |
| `devices-after-revoke` | owner_a `GET /api/v1/tenants/{A}/devices` | 200; identity interactive_user; policy allow; spec checked; 0 device(s) |

### `scope-drift`

A token's scopes never outrank current membership or the route's scope.

| Step | Request | Expected |
|---|---|---|
| `owner-demoted-to-member` | transition: demote owner_a -> member | — |
| `stale-admin-token-issues-enrollment` | owner_a `POST /api/v1/tenants/{A}/enrollments` (catalog:read,tenant:admin,tenant:read,tenant:write) | 403 `UAD_AUTH_FORBIDDEN`; identity interactive_user; policy no_rule; spec no_operation |
| `token-without-route-scope` | member_a `GET /api/v1/tenants/{A}/devices` (catalog:read) | 403 `UAD_AUTH_FORBIDDEN`; identity interactive_user; policy deny:UAD_AUTH_FORBIDDEN; spec checked |
| `token-without-catalog-scope` | member_a `GET /api/v1/hardware/catalog/products` (tenant:read) | 403 `UAD_AUTH_FORBIDDEN`; identity interactive_user; policy no_rule; spec checked |
| `member-session-revoked` | transition: revoke_session member_a | — |
| `revoked-session-lists-devices` | member_a `GET /api/v1/tenants/{A}/devices` | 401 `UAD_AUTH_UNAUTHENTICATED`; identity denied:credential_revoked; policy skipped; spec violation: E13-02 legacy error envelope, not an RFC 9457 problem document |

### `leave`

After leaving, a still-valid session token is refused by policy and by the membership service.

| Step | Request | Expected |
|---|---|---|
| `member-reads-before-leaving` | member_a `GET /api/v1/tenants/{A}/devices` | 200; identity interactive_user; policy allow; spec checked; 0 device(s) |
| `member-leaves` | transition: leave member_a | — |
| `member-reads-after-leaving` | member_a `GET /api/v1/tenants/{A}/devices` | 403 `UAD_AUTH_FORBIDDEN`; identity interactive_user; policy deny:UAD_AUTH_FORBIDDEN; spec checked |
| `member-reads-roster-after-leaving` | member_a `GET /api/v1/tenants/{A}/memberships` | 403 `UAD_AUTH_FORBIDDEN`; identity interactive_user; policy no_rule; spec no_operation |

## 4. Coverage gaps (computed, pinned)

`aggregate_gaps()` computes the gap report from the requests of all journeys, the spec's operations and the E13-01 matrix. The fixture pins the reviewed result as `expected_gaps`, and `test_coverage_gaps_are_computed_and_pinned` fails if any gap appears or closes.

| Gap | Current entries |
|---|---|
| `adapters_used` | `anonymous_catalog_answered_by_harness`<br>`ingest_route_to_854_batch`<br>`principal_id_to_member_id`<br>`receipt_received_at_to_z` |
| `divergences` | none |
| `exercised_without_policy_rule` | `GET /api/v1/hardware/catalog/products`<br>`GET /api/v1/tenants/{id}/memberships`<br>`GET /api/v1/tenants/{id}/observations/receipts/{id}`<br>`POST /api/v1/tenants/{id}/enrollments`<br>`POST /api/v1/tenants/{id}/enrollments/redeem`<br>`POST /api/v1/tenants/{id}/enrollments/{id}/revoke` |
| `exercised_without_spec_operation` | `GET /api/v1/tenants/{id}/memberships`<br>`GET /api/v1/tenants/{id}/observations/receipts/{id}`<br>`POST /api/v1/tenants/{id}/enrollments`<br>`POST /api/v1/tenants/{id}/enrollments/redeem`<br>`POST /api/v1/tenants/{id}/enrollments/{id}/revoke` |
| `flows_without_route` | `issue a collector credential after redeem (E13-07 returns no credential)`<br>`leave a tenant (E13-05 has GET and PATCH role only)` |
| `spec_operations_not_exercised` | `GET /api/v1/hardware/catalog`<br>`GET /api/v1/hardware/catalog/identifiers`<br>`GET /api/v1/hardware/catalog/products/{product_id}`<br>`GET /api/v1/hardware/catalog/revisions`<br>`GET /api/v1/hardware/catalog/revisions/{revision_id}`<br>`GET /api/v1/software/catalog/licenses`<br>`GET /api/v1/software/catalog/packages`<br>`GET /api/v1/software/catalog/products`<br>`GET /api/v1/software/catalog/products/{product_id}`<br>`GET /api/v1/software/catalog/releases`<br>`GET /api/v1/software/catalog/releases/{release_id}`<br>`GET /api/v1/tenants/{tenant_id}/consents`<br>`GET /api/v1/tenants/{tenant_id}/deletions`<br>`GET /api/v1/tenants/{tenant_id}/exports`<br>`GET /api/v1/tenants/{tenant_id}/installations`<br>`POST /api/v1/tenants/{tenant_id}/consents`<br>`POST /api/v1/tenants/{tenant_id}/deletions`<br>`POST /api/v1/tenants/{tenant_id}/devices`<br>`POST /api/v1/tenants/{tenant_id}/exports`<br>`POST /api/v1/tenants/{tenant_id}/installations` |
| `spec_response_violations` | `GET /api/v1/tenants/{tenant_id}/devices: E13-02 legacy error envelope, not an RFC 9457 problem document`<br>`POST /api/v1/tenants/{tenant_id}/observations: #854 error shape, not an RFC 9457 problem document`<br>`POST /api/v1/tenants/{tenant_id}/observations: E13-02 legacy error envelope, not an RFC 9457 problem document` |
| `state_not_carried` | `#854 accepted rows are not E13-08 observations (no normalization stage; envelope schema_version 2.0.0 vs E13-08 1.0.0)`<br>`#854 ingest does not update #965 device status (devices stay unobserved)` |

**Reading the report:**
- **No route table in code.** Enrollments, memberships and receipt reads work but have no spec operation and no policy rule, because they have no route table in code; the #977 contract names this open item.
- **Catalog sub-paths.** These authorize inside the catalog service against the base route, so the matrix has no rule for them.
- **Two error shapes that are not RFC 9457.** E13-02 identity denials use the legacy envelope on every route (seen on `POST .../observations` and `GET .../devices`). The #854 ingest endpoint uses `{"error": {"code", "detail"}}`.
- **`state_not_carried`.** No stage in the code carries accepted ingest into the read models. #854 rows never become E13-08 observations (the envelope says `schema_version` 2.0.0, E13-08 requires 1.0.0, and there is no normalization stage here), and #965 device status is never updated. The two-tenant journey therefore shows observation isolation only through receipts and devices; an empty E13-08 observation list proves nothing (`test_observation_isolation_is_shown_only_through_receipts_and_devices`).
- **Spec operations not exercised.** The listed operations are not covered by any journey.

## 5. Negative controls

| Control | Effect |
|---|---|
| policy step removed (copy of the module) | tenant B reads tenant A's devices (`b-asks-for-a-devices` becomes 200) |
| response check removed | the non-RFC-9457 error shape is no longer reported |
| leave reaches the E13-05 store only | the member still reads (200), and the authority check reports the disagreement |
| revoke reaches only the identity store, or only the policy store | the credential check reports the disagreement; with the policy store only, the denial comes from the wrong layer |
| spec scope changed for `GET .../devices` | `policy_spec_drift()` reports it |
| one more spec operation exercised (`GET /api/v1/software/catalog/products`) | that gap closes and the pinned report no longer matches |

## 6. Acceptance traceability

| Requirement | Evidence |
|---|---|
| Verify policy and OpenAPI together against ephemeral services | the pipeline (section 1); `test_policy_and_spec_agree_on_every_e13_01_route`, `test_every_spec_checked_step_ran_both_policy_and_spec_where_both_exist`, `test_no_policy_service_divergence_and_authorities_agree`; every step's `policy` and `spec` outcome; the policy-removed and response-check-removed controls |
| Make coverage gaps explicit | section 4; `test_coverage_gaps_are_computed_and_pinned`; the adapters (section 2) |
| Synthetic two-tenant journey | `two-tenant-journey` |
| Invalid receipt replay | `invalid-receipt-replay`: identical replay, changed content, unsupported batch version, unknown receipt, and replay after revoke; cross-tenant receipt reads in `two-tenant-journey` |
| Revoke | `revoke`; the revoke controls |
| Scope drift | `scope-drift` (a stale admin token after demotion, a token without the route scope, a token without the catalog scope); the spec scope control |
| Leave (scope of the work item) | `leave`; the leave control |
| Expected output and negative controls, labelled synthetic (ST01) | the fixture (`"synthetic": true`), sections 3 to 5 |

## 7. Open items

- **Close the gaps in section 4.** Add route tables in code (enrollments, memberships, receipts, leave, credential issuance) and include them in the spec and the policy matrix.
- **Align the two identity forms.** E13-02's `principal_id` should match the member ID that E13-05 and E13-07 use, so the `principal_id_to_member_id` adapter can go.
- **Align receipt timestamps.** Give #854 and E13-08 one timestamp format.
- **One error shape for ingest.** Render ingest and identity errors as RFC 9457 problem documents.
- **Exercise the rest of the spec.** Cover the operations listed under `spec_operations_not_exercised`.
- **Carry ingest into the read models.** Carry accepted ingest into E13-08 observations and #965 device status (`state_not_carried`).
- **One subject, several tenants.** The E13-03 policy membership store is keyed by subject only, so one subject in two tenants cannot be represented; the journeys use distinct subjects per tenant.
