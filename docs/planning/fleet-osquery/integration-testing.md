# Integration testing

Status: Phase 2 no-egress end-to-end Fleet REST and recorded osquery integration
qualification specification and replay harness for `UAD-E09-WP19-T01`
([#666](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/666)) and
subtask `UAD-E09-WP19-T01-ST01`
([#688](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/688)). Parent
`UAD-E09-WP19`
([#645](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/645));
qualifies the pipeline across `UAD-E09-WP06-T01` ([#653](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/653))
through `UAD-E09-WP14-T01` ([#661](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/661))
and `UAD-E09-WP18-T01` ([#665](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/665)).

No live Fleet endpoint is contacted, no `osqueryd`/`osqueryi` runtime is
executed, no host scan or privilege escalation is performed, no device action is
taken, and no compute workload is started (`ADR 0002`). Planned deployment paths
remain proposals rather than existing live infrastructure, and every record in
this specification and its fixture is synthetic — zero real user, tenant, or
device records are published.

## 1. Scope, upstream pins, license separation, and collections

| Item | Pin / Reference | Evidence |
| --- | --- | --- |
| Fleet | `fleet-v4.62.0` (`0105dc68e6d702a911db54f99206d0dfff8f0d3f`) | [Fleet REST API](https://fleetdm.com/docs/api/rest-api), `docs/planning/fleet-osquery/fleet-api-integration.md` |
| osquery (recorded) | `5.14.1` | [osquery specs](https://github.com/osquery/osquery/tree/5.14.1/specs), `docs/planning/fleet-osquery/osquery-integration.md` |
| License expression | `MIT AND CC-BY-SA-4.0 AND Fleet-EE-Proprietary AND (Apache-2.0 OR GPL-2.0-only)` | `third-party/notices/upstream-review.md`, `collectors/fleet/integration-testing/NOTICE.md` |
| Vendored upstream source | `false` (`selected_route: null`) | `VENDORS_UPSTREAM_SOURCE = False`, `SELECTED_LICENSE_ROUTE = None` |
| Observation envelope | `schemas/observations/observation-envelope/envelope.schema.json` (`2.0.0`) | `docs/planning/e02/envelope.md` |
| Harness implementation | `collectors/fleet/integration-testing` | `e09_wp19_integration_testing_policy.py`, `e09_wp19_integration_testing.py` |
| Replay fixture | `tests/fixtures/uad/fleet-osquery/integration-testing.json` | This deliverable (`UAD-E09-WP19-T01-ST01`) |
| Offline test suite | `collectors/fleet/integration-testing/test_e09_wp19_integration_testing.py` | Stdlib-only Python 3.12+ |

PostgreSQL separates `user_data`, `hardware_catalog`, and `software_catalog`
(`docs/architecture/three-collections.md`):

- Unit-specific host observations, sanitized `raw_ref` payload artifacts,
  identity bindings, and quarantine records stay strictly inside `user_data`
  with `catalog_id: null` and `match_confidence: null`.
- Host-free software version metadata stays isolated in `software_catalog` with
  zero unit/tenant/PII identifiers (`device_id`, `device_uuid`, `host_id`,
  `hardware_serial`, `hostname`, `primary_ip`, `primary_mac`, `raw_value`,
  `raw_ref`).
- `hardware_catalog` receives zero writes (`creates_hardware_catalog_writes: false`).
- Passive discovery (`consent_purpose: "passive_discovery"`) requires a separate
  opt-in before compute participation (`compute_opt_in: false`).

## 2. End-to-end no-egress pipeline and fail-closed guarantees

`e09_wp19_integration_testing.run_integration_case` composes the real offline E09
stages inside a strict no-egress boundary:

1. **Pre-wire gates & zero mutating endpoints touched.**
   - Phase 1 passive inventory gate (`phase1_gate_passed: true`), tenant
     approval (`tenant_approved: true`), and `consent_purpose: "passive_discovery"`
     (`compute_opt_in: false`) are enforced pre-wire (`rejected_gate_not_met`,
     `rejected_not_approved`).
   - Every Fleet REST operation is checked pre-wire by
     `is_mutating_fleet_request(method, path)` and wrapped at transport time by
     `NoEgressTransportProxy`. Non-`GET` methods and mutating/secret paths
     (`/scripts/run`, `/queries/run`, `/lock`, `/unlock`, `/wipe`, `/enroll`,
     `/enroll_secret`, etc.) fail closed pre-wire as `prohibited_write` with
     `mutating_endpoints_touched == 0` and zero transport requests sent.
2. **Identity isolation & E07 enrollment (`identity_stage` -> WP16).**
   - Maps `(fleet_instance_id, team_id, host_id, installation_id)` strictly
     within `tenant_id` via verified active bindings or authorized E07
     enrollments.
   - Refuses `hostname`/`hardware_serial` heuristics (`rejected_unverified_signal`),
     cross-tenant `/me` or binding leaks (`rejected_tenant_mismatch`), and
     recycled `host_id` collisions (`rejected_unresolved_binding`).
3. **Synchronization, partition/retry, crash/resume & revocation (`sync_stage` -> WP18).**
   - Stages bounded pages before advancing checkpoints; protects active reads
     during interrupted runs (`read_protected: true`); resumes cleanly with
     `duplicate_count: 0`.
   - Recovers across transient `429`/`503` partitions within `max_retries` and
     preserves prior committed `user_data` inventory when retries are exhausted
     (`retryable_upstream_error`) or when token/scope is revoked mid-snapshot
     (`401`/`403` -> `rejected_scope_revoked`, `pruned_count: 0`).
   - Enforces `explicit_only` removals, rejects `3xx` redirects
     (`rejected_redirect`), and rejects cyclic pagination cursors
     (`rejected_duplicate_cursor`).
4. **Provenance, malformed/redacted rows & backreferences (`provenance_stage` -> WP17, `normalization_stage` -> WP15).**
   - Strips HTTP credential headers and restricted/PII body fields prior to
     SHA-256 hashing and `SanitizedPayloadStore` persistence (`accepted_partial`),
     verifying RFC 6901 `field_backreferences` via `trace_field`.
   - Quarantines malformed JSON (`invalid_json`) and PII-only rows leaving no
     allowlisted columns (`empty_allowlist_projection`).
   - Preserves missing upstream timestamps explicitly as `observed_at: null`
     with `clock: {"origin": "none", "quality": "missing", "skew_ms": null}`.
5. **E02 v2 envelope contract validation.**
   - Validates every emitted `user_data` envelope against
     `schemas/observations/observation-envelope/envelope.schema.json` (`2.0.0`)
     via `observation_envelope.schema_errors` and `semantic_errors`.

## 3. Actual test tiers vs. OS / edition / managed-fleet acceptance

Offline qualification **never** claims live OS, Fleet edition, or managed-fleet
runtime acceptance. Actual verified test tiers are reported separately from
untested runtime claims, and `untested_claims_counted_as_pass` is permanently
`0` (`runtime_acceptance_claimed: false`).

### Verified offline test tiers

Generated from `e09_wp19_integration_testing_policy.render_test_tiers_table()`:

<!-- BEGIN TEST TIERS TABLE -->
| tier id | evidence grade | no egress | proves runtime acceptance | scope |
|---|---|---|---|---|
| `tier_1_contract_schema` | `offline-synthetic` | true | false | Fixture schema, upstream pins (fleet-v4.62.0, osquery 5.14.1), license separation, and three-collection invariants |
| `tier_2_no_egress_mock_fleet_rest` | `offline-replay` | true | false | Fake Fleet REST handshake, pagination, 429/503 partition retries, 3xx redirect refusal, 401/403 revocation, 402 edition gate, and pre-wire write refusal |
| `tier_3_recorded_osquery_pipeline` | `offline-replay` | true | false | Recorded osquery 5.14.1 tables, query shape/column guards, malformed/redacted rows, 64-bit precision, and explicit unknown timestamps |
| `tier_4_e2e_sync_identity_provenance` | `offline-replay` | true | false | Composed WP16 identity isolation -> WP18 staged sync/resume/revocation -> WP17 sanitized raw_ref & field backreferences -> E02 v2 envelope validation |
<!-- END TEST TIERS TABLE -->

### Explicit untested runtime claims

Generated from `e09_wp19_integration_testing_policy.render_untested_claims_table()`:

<!-- BEGIN UNTESTED CLAIMS TABLE -->
| claim id | category | status | counts as pass | owner | required gate | reason |
|---|---|---|---|---|---|---|
| `live_fleet_server_runtime` | `managed-fleet` | `not-yet-verified` | false | `FLEET_RUNTIME_OPERATOR` | `managed-fleet-sandbox-qualification` | Offline replay uses MockRestTransport only; live Fleet v4.62.0 server HTTP/TLS, MySQL/Redis, and real Observer token revocation are unexecuted. |
| `live_osquery_agent_execution` | `os-runtime` | `not-yet-verified` | false | `OSQUERY_ENDPOINT_OPERATOR` | `host-agent-sandbox-qualification` | No osqueryd or osqueryi binary is executed; recorded table rows do not qualify live osquery 5.14.1 daemon behavior or scheduling jitter on real endpoints. |
| `native_os_and_permission_runtime` | `os-permission` | `not-yet-verified` | false | `PLATFORM_COMPATIBILITY_OWNER` | `native-os-matrix-qualification` | Linux (dpkg/rpm/systemd), macOS (TCC/launchd/macadmins extension), and Windows (WMI/services/programs) host privileges are simulated, not run on native OSes. |
| `fleet_premium_edition_runtime` | `edition` | `not-yet-verified` | false | `FLEET_RUNTIME_OPERATOR` | `licensed-fleet-premium-qualification` | Fleet Premium team_id filtering and /api/v1/fleet/teams authorization are asserted against synthetic 200/402 fixtures rather than a licensed Premium server. |
| `managed_fleet_mdm_and_enrollment` | `managed-fleet` | `not-yet-verified` | false | `RELEASE_MANAGER` | `mdm-enrollment-qualification` | Live orbit/fleetd enrollment, MDM profile verification, and mobile platforms (ios, ipados, android remain unsupported_for_os) are not verified. |
| `postgresql_three_collection_persistence` | `database` | `not-yet-verified` | false | `DATABASE_ENGINEER` | `database-postgres-lane` | In-memory stores verify collection isolation; physical PostgreSQL user_data, hardware_catalog, and software_catalog migrations and RLS are verified separately in database/. |
| `phase2_compute_opt_in_execution` | `compute-consent` | `not-yet-verified` | false | `CONSENT_GOVERNANCE_OWNER` | `separate-compute-opt-in-gate` | Passive discovery consent never authorizes BOINC or Folding@home compute execution; separate opt-in workflows are out of scope for E09 integration qualification. |
<!-- END UNTESTED CLAIMS TABLE -->

## 4. Exact input contract (`integration-testing.json`)

`e09_wp19_integration_testing.validate_fixture` validates
`tests/fixtures/uad/fleet-osquery/integration-testing.json` fail-closed with
`IntegrationTestingFixtureError`:

| Field | Type | Rule |
| --- | --- | --- |
| `schema_version` | string | exactly `1.0.0` |
| `synthetic` | boolean | must be `true` |
| `description` | string | non-empty synthetic fixture description |
| `pins` | object | exactly `{"fleet": "fleet-v4.62.0", "osquery": "5.14.1"}` |
| `license` | object | `expression`, `selected_route: null`, `vendored_upstream_source: false` |
| `capabilities` | object | must equal `e09_wp19_integration_testing_policy.capabilities()` |
| `test_tiers` | array | must equal `e09_wp19_integration_testing_policy.TEST_TIER_DEFINITIONS` |
| `untested_runtime_claims` | array | must equal `e09_wp19_integration_testing_policy.UNTESTED_RUNTIME_CLAIMS` |
| `cases` | array | non-empty list of unique kebab-case `id` cases covering all `REQUIRED_TAGS` |
| `cases[].kind` | string | `e2e-fleet-and-osquery`, `mock-fleet-rest`, or `recorded-osquery` |
| `cases[].coverage_area` | string | non-empty area identifier (`sync`, `provenance`, `revocation`, etc.) |
| `cases[].test_tier` | string | one of `ALLOWED_TEST_TIERS` |
| `cases[].config` | object | `tenant_id`, `org_id`, `source_id`, `consent_event_id`, `consent_purpose`, `phase1_gate_passed`, `tenant_approved`, `ingested_at`, plus stage-specific pins/transport fields |
| `cases[].credentials` | object | `{"token": <synthetic placeholder or null>}` |
| `cases[].identity_stage` | object (optional) | `{servers, existing_bindings, enrollments, allow_hostname_alone?, allow_serial_alone?, used_markers?, issued_uuids?}` |
| `cases[].sync_stage` | object (optional) | `{initial_state?, runs: [...]}` |
| `cases[].provenance_stage` | object (optional) | `{kind, device_binding, request, recorded, trace_fields?}` |
| `cases[].normalization_stage` | object (optional) | `{kind, device_binding, request, recorded}` |
| `cases[].expected` | object | exact `{disposition, stage_dispositions, mutating_endpoints_touched: 0, egress_attempts: 0, device_actions: 0, envelope_count, quarantine_count, quarantine_reasons, redacted_fields, backreference_verified, existing_inventory_preserved, creates_hardware_catalog_writes: false, software_catalog_isolated, runtime_acceptance_claimed: false}` |
| `cases[].tags` | array | controlled tags covering all 20 `REQUIRED_TAGS` |

## 5. Expected output shape, synthetic example, and error/status semantics

- `run_integration_case(case)` returns `IntegrationCaseResult` containing:
  `case_id`, `kind`, `coverage_area`, `test_tier`, `disposition`,
  `stage_dispositions` (`{gate, identity, sync, provenance, normalization}`),
  `mutating_endpoints_touched` (`0`), `egress_attempts` (`0`),
  `device_actions` (`0`), `envelope_count`, `quarantine_count`,
  `quarantine_reasons`, `redacted_fields`, `backreference_verified`,
  `existing_inventory_preserved`, `creates_hardware_catalog_writes` (`False`),
  `software_catalog_isolated` (`True`), `runtime_acceptance_claimed` (`False`),
  `envelopes` (each validated against `envelope.schema.json` `2.0.0`),
  `quarantine_records`, `software_catalog_writes`, `hardware_catalog_writes`,
  `requests_made`, and `detail`.
- `run_integration_suite(fixture_path)` returns `IntegrationSuiteReport` with
  `fixture_sha256`, `case_count`, `passed_count`, `failed_count`, `all_passed`,
  `mutating_endpoints_touched: 0`, `egress_attempts: 0`, `device_actions: 0`,
  `creates_hardware_catalog_writes: False`, `runtime_acceptance_claimed: False`,
  `untested_claims_counted_as_pass: 0`, `actual_test_tiers`,
  `untested_runtime_claims`, and `case_outcomes`.

### Synthetic example (`e2e-fleet-sync-identity-provenance-accepted`)

Input summary (full payload in `integration-testing.json`):

```json
{
  "id": "e2e-fleet-sync-identity-provenance-accepted",
  "kind": "e2e-fleet-and-osquery",
  "test_tier": "tier_4_e2e_sync_identity_provenance",
  "config": {
    "tenant_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
    "org_id": "org-example-alpha",
    "source_id": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
    "consent_event_id": "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
    "consent_purpose": "passive_discovery",
    "compute_opt_in": false,
    "phase1_gate_passed": true,
    "tenant_approved": true,
    "host_os": "linux",
    "osquery_version": "5.14.1",
    "expected_edition": "free"
  },
  "stages": ["gate", "identity_stage", "sync_stage", "provenance_stage"]
}
```

Expected output shape:

```json
{
  "case_id": "e2e-fleet-sync-identity-provenance-accepted",
  "disposition": "accepted",
  "stage_dispositions": {
    "gate": "accepted",
    "identity": "accepted",
    "sync": "accepted",
    "provenance": "accepted",
    "normalization": "skipped"
  },
  "mutating_endpoints_touched": 0,
  "egress_attempts": 0,
  "device_actions": 0,
  "envelope_count": 2,
  "quarantine_count": 0,
  "quarantine_reasons": [],
  "redacted_fields": [],
  "backreference_verified": true,
  "existing_inventory_preserved": true,
  "creates_hardware_catalog_writes": false,
  "software_catalog_isolated": true,
  "runtime_acceptance_claimed": false
}
```

### Error and status semantics

| Disposition / Reason | Stage | Trigger & Fail-Closed Behavior |
| --- | --- | --- |
| `accepted` | all | All configured stages pass, envelopes validate against `2.0.0`, and backreferences verify. |
| `accepted_partial` | provenance / sync | Credentials/PII stripped prior to hashing (`redacted_fields` listed) or upstream `observed_at` is `null` (`clock.quality: "missing"`). |
| `quarantined` (`invalid_json`, `empty_allowlist_projection`) | normalization / provenance | Malformed JSON (`NaN`) or PII-only rows leaving zero allowlisted columns route to `user_data` quarantine with `envelope_count: 0`. |
| `prohibited_write` | gate / transport | Non-`GET` method or mutating/secret path blocked pre-wire (`mutating_endpoints_touched: 0`, `requests_made: []`). |
| `rejected_gate_not_met` | gate | `phase1_gate_passed: false` stops pipeline pre-wire before any stage runs. |
| `rejected_not_approved` | gate | `tenant_approved: false`, `compute_opt_in: true`, or `consent_purpose != "passive_discovery"` stops pipeline pre-wire. |
| `rejected_tenant_mismatch` | identity / sync | Cross-tenant `/me` response, binding, or `caller_tenant_id` fails closed without disclosing foreign UUIDs or payloads. |
| `rejected_unverified_signal` | identity | Attempting to resolve `device_uuid` via `hostname` or `hardware_serial` alone fails closed. |
| `rejected_unresolved_binding` | identity | Recycled `host_id` with new `installation_id` and no E07 enrollment fails closed without collapsing retired UUIDs. |
| `rejected_scope_revoked` | sync | Mid-snapshot HTTP `401`/`403` discards uncommitted staging, keeps checkpoint unchanged, and preserves active inventory (`pruned_count: 0`). |
| `retryable_upstream_error` | sync | Repeated `503` exhausting `max_retries` fails closed while preserving prior committed `user_data` inventory. |
| `interrupted_staged` -> `accepted` | sync | Simulated crash `after_staged_page` protects active reads at prior generation and resumes cleanly with `duplicate_count: 0`. |
| `rejected_non_readonly_identity` | sync | Fleet `/me` returning `api_only: false` or non-observer role (e.g., `admin`) fails closed before inventory endpoints. |
| `os_permission_limited` | normalization | Privileged osquery scope/table request fails closed without executing elevated collection. |
| `unsupported_for_os` | provenance / sync | Mobile OS (`android`, `ios`, `ipados`) or OS-incompatible table fails closed. |
| `rejected_edition_gated` | provenance / sync | Fleet Free requesting Premium `/api/v1/fleet/teams` or `?team_id=` fails closed. |
| `not-yet-verified` | sync / provenance | Unpinned Fleet (`!= 4.62.0`) or osquery (`!= 5.14.1`) or unverified host OS fails closed. |
| `rejected_redirect` | sync | HTTP `3xx` redirect fails closed without following redirect target. |
| `rejected_duplicate_cursor` | sync | Cyclic pagination `next_cursor` fails closed without advancing checkpoint. |

## 6. Replay cases and disposition evidence

Generated from `tests/fixtures/uad/fleet-osquery/integration-testing.json`:

<!-- BEGIN CASE TABLE -->
| case | kind | coverage area | test tier | expected disposition | envelopes | quarantined | mutating touched |
|---|---|---|---|---|---|---|---|
| `e2e-fleet-sync-identity-provenance-accepted` | e2e-fleet-and-osquery | `e2e-sync-identity-provenance` | `tier_4_e2e_sync_identity_provenance` | `accepted` | 2 | 0 | 0 |
| `e2e-incremental-software-catalog-separated` | mock-fleet-rest | `three-collection-separation` | `tier_4_e2e_sync_identity_provenance` | `accepted` | 0 | 0 | 0 |
| `sync-partition-retry-429-503-recovers` | mock-fleet-rest | `partition-retry` | `tier_2_no_egress_mock_fleet_rest` | `accepted` | 1 | 0 | 0 |
| `sync-partition-retries-exhausted-preserves-inventory` | mock-fleet-rest | `partition-retry` | `tier_2_no_egress_mock_fleet_rest` | `retryable_upstream_error` | 0 | 0 | 0 |
| `sync-crash-after-staged-page-resumes-safely` | mock-fleet-rest | `crash-resume` | `tier_4_e2e_sync_identity_provenance` | `accepted` | 2 | 0 | 0 |
| `sync-revocation-403-mid-snapshot-preserves-inventory` | mock-fleet-rest | `revocation` | `tier_2_no_egress_mock_fleet_rest` | `rejected_scope_revoked` | 0 | 0 | 0 |
| `sync-explicit-removals-only-snapshot` | mock-fleet-rest | `explicit-removals-only` | `tier_4_e2e_sync_identity_provenance` | `accepted` | 2 | 0 | 0 |
| `provenance-malformed-json-quarantined` | recorded-osquery | `malformed-rows` | `tier_3_recorded_osquery_pipeline` | `quarantined` | 0 | 1 | 0 |
| `provenance-redacted-credentials-and-pii-accepted-partial` | mock-fleet-rest | `redacted-rows` | `tier_4_e2e_sync_identity_provenance` | `accepted_partial` | 1 | 0 | 0 |
| `provenance-empty-allowlist-only-pii-quarantined` | recorded-osquery | `redacted-rows` | `tier_3_recorded_osquery_pipeline` | `quarantined` | 0 | 1 | 0 |
| `provenance-unknown-upstream-timestamp-explicit-null` | recorded-osquery | `provenance-lineage` | `tier_3_recorded_osquery_pipeline` | `accepted_partial` | 1 | 0 | 0 |
| `identity-cross-tenant-isolation-rejected` | mock-fleet-rest | `tenant-isolation` | `tier_4_e2e_sync_identity_provenance` | `rejected_tenant_mismatch` | 0 | 0 | 0 |
| `identity-untrusted-hostname-serial-rejected` | mock-fleet-rest | `identity-isolation` | `tier_4_e2e_sync_identity_provenance` | `rejected_unverified_signal` | 0 | 0 | 0 |
| `identity-recycled-host-id-unresolved-rejected` | mock-fleet-rest | `identity-isolation` | `tier_4_e2e_sync_identity_provenance` | `rejected_unresolved_binding` | 0 | 0 | 0 |
| `permission-non-readonly-admin-identity-rejected` | mock-fleet-rest | `unsupported-permissions` | `tier_2_no_egress_mock_fleet_rest` | `rejected_non_readonly_identity` | 0 | 0 | 0 |
| `permission-os-tcc-denied-limited` | recorded-osquery | `unsupported-permissions` | `tier_3_recorded_osquery_pipeline` | `os_permission_limited` | 0 | 0 | 0 |
| `os-gate-mobile-ios-unsupported` | recorded-osquery | `os-gate` | `tier_3_recorded_osquery_pipeline` | `unsupported_for_os` | 0 | 0 | 0 |
| `edition-gate-free-teams-rejected` | mock-fleet-rest | `edition-gate` | `tier_2_no_egress_mock_fleet_rest` | `rejected_edition_gated` | 0 | 0 | 0 |
| `version-gate-fleet-drift-not-yet-verified` | mock-fleet-rest | `version-gate` | `tier_2_no_egress_mock_fleet_rest` | `not-yet-verified` | 0 | 0 | 0 |
| `mutating-endpoint-post-live-query-blocked-prewire` | mock-fleet-rest | `mutating-endpoint-guard` | `tier_2_no_egress_mock_fleet_rest` | `prohibited_write` | 0 | 0 | 0 |
| `gate-phase1-not-passed-rejected` | recorded-osquery | `phase1-gate` | `tier_1_contract_schema` | `rejected_gate_not_met` | 0 | 0 | 0 |
| `gate-compute-opt-in-separation-rejected` | recorded-osquery | `compute-opt-in-separation` | `tier_1_contract_schema` | `rejected_not_approved` | 0 | 0 | 0 |
| `redirect-302-rejected` | mock-fleet-rest | `transport-redirect-guard` | `tier_2_no_egress_mock_fleet_rest` | `rejected_redirect` | 0 | 0 | 0 |
| `duplicate-cursor-loop-rejected` | mock-fleet-rest | `pagination-cursor-guard` | `tier_2_no_egress_mock_fleet_rest` | `rejected_duplicate_cursor` | 0 | 0 | 0 |
<!-- END CASE TABLE -->

## 7. Fixture digest and local verification

<!-- BEGIN FIXTURE DIGEST -->
sha256: 7b7deaa62f3f79d8e073b446378fd1729ddfa29733ff92274d2ae07b146ed805
<!-- END FIXTURE DIGEST -->

Verify locally (offline, stdlib-only, no egress):

```text
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q collectors/fleet/integration-testing/
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q collectors/fleet/
python3 -B /tmp/uad-preflight-audit.py . 5355e5f887c586be973484cf47d84933de023852
```
