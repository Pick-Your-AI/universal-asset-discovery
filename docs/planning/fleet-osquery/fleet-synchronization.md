# Fleet synchronization

Status: Phase 2 tenant-scoped Fleet synchronization engine and recorded
contract replay harness for `UAD-E09-WP18-T01`
([#665](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/665)) and
subtask `UAD-E09-WP18-T01-ST01`
([#687](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/687)). Parent
`UAD-E09-WP18` ([#644](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/644));
depends on `UAD-E09-WP03-T01` ([#650](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/650)),
`UAD-E09-WP16-T01` ([#663](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/663)), and
`UAD-E09-WP17-T01` ([#664](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/664)).

No live Fleet endpoint is contacted, no host is enrolled or scanned, no
privilege is requested, and no arbitrary command or SQL is executed. Every
interaction uses mock REST responses and recorded osquery evidence only;
passive discovery requires separate opt-in before compute participation
(`ADR 0002`).

## 1. Scope, upstream pins, and license separation

| Item | Pin / Reference | Evidence |
| --- | --- | --- |
| Fleet | `fleet-v4.62.0` (`0105dc68e6d702a911db54f99206d0dfff8f0d3f`) | [Fleet REST API](https://fleetdm.com/docs/api/rest-api), `docs/planning/fleet-osquery/fleet-api-integration.md` |
| osquery (recorded evidence) | `5.14.1` | [osquery specs](https://github.com/osquery/osquery/tree/5.14.1/specs), `docs/planning/fleet-osquery/osquery-integration.md` |
| License expression | `MIT AND CC-BY-SA-4.0 AND Fleet-EE-Proprietary` | `third-party/notices/upstream-review.md`, `collectors/fleet/fleet-synchronization/NOTICE.md` |
| Vendored upstream source | `false` (`selected_route: null`) | `VENDORS_UPSTREAM_SOURCE = False`, `SELECTED_LICENSE_ROUTE = None` |
| Observation envelope | `schemas/observations/observation-envelope/envelope.schema.json` (`2.0.0`) | `docs/planning/e02/envelope.md` |
| Implementation | `collectors/fleet/fleet-synchronization` | `e09_wp18_fleet_synchronization_policy.py`, `e09_wp18_fleet_synchronization.py` |
| Replay fixture | `tests/fixtures/uad/fleet-osquery/fleet-synchronization.json` | This deliverable (`UAD-E09-WP18-T01-ST01`) |
| Offline test suite | `collectors/fleet/fleet-synchronization/test_e09_wp18_fleet_synchronization.py` | Stdlib-only Python 3.12+ |

## 2. Synchronization guarantees and fail-closed controls

`e09_wp18_fleet_synchronization_policy` and `e09_wp18_fleet_synchronization`
enforce the following guarantees:

1. **Phase 1 gate, consent, and tenant isolation.**
   - `passive_inventory_gate_passed` must be `true` (`rejected_gate_not_met`),
     `tenant_approved` must be `true`, and `consent_purpose` must equal
     `"passive_discovery"` (`rejected_not_approved`).
   - All synchronization state (`active_user_records`, `active_software_records`,
     `committed_checkpoint`, `staged_run`, and `SanitizedPayloadStore` artifacts)
     is keyed strictly by `(tenant_id, fleet_instance_id, sync_scope)`.
     Cross-tenant calls or `/me` / response metadata mismatches fail closed with
     `TenantIsolationError` (`rejected_tenant_mismatch`) or `ScopeMismatchError`
     (`rejected_org_scope`).
2. **Stage observed records before advancing checkpoints.**
   - Both `snapshot` and `incremental` modes fetch bounded pages
     (`per_page <= 500`, `max_pages <= 100`, `max_records <= 50000`), sanitize
     and validate records, and write them into an isolated `StagedSyncRun`
     staging buffer **before** advancing `resume_checkpoint`.
   - The durable `committed_checkpoint` and `active_generation` advance **only**
     when all operations in the run complete and promote atomically.
   - Simulated crashes (`after_staged_page` and `before_checkpoint_advance`)
     preserve staged pages and resume safely with zero missing rows and zero
     duplicates (`duplicate_count == 0`).
3. **Protect current reads during partial sync.**
   - `FleetSyncStore.read_active_inventory(...)` reads strictly from committed
     `active_user_records` / `active_software_records` and never reads
     `staged_run`. While a sync is `staging`, `interrupted`, or `aborted`, active
     reads return the exact prior committed generation untouched.
4. **Reordered and replayed pages.**
   - Out-of-order or replayed pages (`page_delivery_order`, `allow_page_replay`)
     deduplicate deterministically by `source_record_id` using
     `(observed_at, source_revision, page_sequence)` freshness so older reordered
     pages never regress newer observations, and `committed_checkpoint` advances
     to the highest verified watermark (`highest_sequence_cursor`).
   - Non-replay duplicate or cyclic pagination cursors fail closed immediately as
     `CursorLoopError` (`rejected_duplicate_cursor`).
5. **Explicit removals only; lost access never prunes existing inventory.**
   - `ALLOW_IMPLICIT_PRUNING` is permanently `false` (`removal_policy:
     "explicit_only"`). Omitting an existing host from a `snapshot` or
     `incremental` response never deletes active inventory; only explicit
     tombstones (`explicit_removal: true, status: "removed"` or
     `explicit_removals[]`) applied during a clean atomic commit prune rows.
   - When access or scope is revoked halfway through a snapshot (`401`, `403`,
     or mid-sync tenant/org/team scope revocation), the engine fails closed as
     `ScopeRevokedError` (`rejected_scope_revoked`), discards the uncommitted
     staging buffer (including any staged removals), keeps `committed_checkpoint`
     unchanged, and preserves 100% of existing active inventory
     (`pruned_count == 0`, `existing_inventory_preserved == true`).
6. **Version, edition, OS, and read-only permission gates.**
   - Fleet versions outside `4.62.0` and osquery versions outside `5.14.1` fail
     closed as `not-yet-verified` (`VersionGateError`).
   - Team-scoped sync (`?team_id=...`) requires `premium` edition
     (`rejected_edition_gated` on `free`).
   - Endpoint `/api/v1/fleet/hosts/{id}/mdm` and OS-specific osquery tables
     (`deb_packages`, `rpm_packages`, `apps`, `programs`) fail closed with
     `UnsupportedOsError` (`unsupported_for_os`) on incompatible host OSes.
   - HTTPS with `tls_verify: true`, operator DNS, `api_only: true` with
     `observer`/`observer_plus`, zero redirects (`rejected_redirect`), and zero
     write/enroll/live-query paths (`prohibited_write`) are strictly enforced.
7. **Redaction, unknown upstream timestamps, and three-collection separation.**
   - Credentials and PII (`token`, `node_key`, `enroll_secret`,
     `hardware_serial`, `board_serial`, `hostname`, `primary_ip`, `primary_mac`,
     `email`, `username`) are stripped before storage and hashing.
   - Missing upstream `observed_at` stays `null` (`observed_at_known: false`,
     `clock: {"origin": "none", "quality": "missing", "skew_ms": null}`,
     `quality.reasons: ["missing_observed_at"]`).
   - Host and recorded osquery observations emit `envelope.schema.json`
     (`2.0.0`) envelopes strictly inside `user_data` (`catalog_id: null`,
     `match_confidence: null`); software versions stay isolated in
     `software_catalog`, and `hardware_catalog` is never written.

## 3. Approved synchronization capability surface

Generated from `e09_wp18_fleet_synchronization_policy.render_capability_table()`:

<!-- BEGIN CAPABILITY TABLE -->
| id | method / mode | path pattern | sync modes | editions | host OS | permission | collection | gates |
|---|---|---|---|---|---|---|---|---|
| `fleet-version` | `GET` | `/api/v1/fleet/version` | snapshot, incremental | free, premium | any | observer | `user_data` | phase1-passive-gate, version:4.62.0 |
| `fleet-me` | `GET` | `/api/v1/fleet/me` | snapshot, incremental | free, premium | any | observer | `user_data` | phase1-passive-gate, api-only-observer |
| `fleet-hosts-snapshot` | `GET` | `/api/v1/fleet/hosts` | snapshot | free, premium | linux, macos, windows | observer | `user_data` | phase1-passive-gate, stage-before-checkpoint, explicit-removals-only |
| `fleet-hosts-incremental` | `GET` | `/api/v1/fleet/hosts` | incremental | free, premium | linux, macos, windows | observer | `user_data` | phase1-passive-gate, checkpointed-cursor, explicit-removals-only |
| `fleet-hosts-team-sync` | `GET` | `/api/v1/fleet/hosts?team_id={team_id}` | snapshot, incremental | premium | linux, macos, windows | observer | `user_data` | edition:premium, team-scope |
| `fleet-software-versions-sync` | `GET` | `/api/v1/fleet/software/versions` | snapshot, incremental | free, premium | any | observer | `software_catalog` | phase1-passive-gate, software-catalog-only |
| `fleet-host-mdm-sync` | `GET` | `/api/v1/fleet/hosts/{id}/mdm` | snapshot | free, premium | macos, windows | observer | `user_data` | os:macos, os:windows, mdm-required |
| `osquery-recorded-snapshot` | `recorded_snapshot` | `osquery://snapshot/{table}` | recorded-osquery | free, premium | linux, macos, windows | unprivileged | `user_data` | osquery:5.14.1, allowlisted-tables-only |
<!-- END CAPABILITY TABLE -->

## 4. Exact input contract (`fleet-synchronization.json`)

`e09_wp18_fleet_synchronization.validate_fixture` validates
`tests/fixtures/uad/fleet-osquery/fleet-synchronization.json` fail-closed with
`SyncFixtureError`:

| Field | Type | Rule |
| --- | --- | --- |
| `schema_version` | string | exactly `1.0.0` |
| `synthetic` | boolean | must be `true` |
| `description` | string | non-empty synthetic fixture description |
| `fleet` | object | exact pins: `pin` (`fleet-v4.62.0`), `commit`, `docs_url`, `osquery_pin` (`5.14.1`) |
| `license` | object | `selected_route: null`, `vendored_upstream_source: false` |
| `sync_boundary` | object | `stage_before_checkpoint_advance: true`, `removal_policy: "explicit_only"`, `allow_implicit_pruning: false`, `protect_current_reads_during_partial_sync: true`, `read_only: true`, `allow_writes: false`, `follow_redirects: false` |
| `capabilities` | object | must equal `e09_wp18_fleet_synchronization_policy.capabilities()` |
| `cases` | array | non-empty list of unique kebab-case `id` cases covering all `REQUIRED_TAGS` |
| `cases[].config` | object | `tenant_id`, `org_id`, `source_id`, `consent_event_id`, `consent_purpose`, `tenant_approved`, `passive_inventory_gate_passed`, `ingested_at`, `host_os`, `osquery_version`, bounded pagination/retry settings |
| `cases[].credentials` | object | `{"token": <synthetic placeholder or null>}` |
| `cases[].initial_state` | object (optional) | `{active_generation, committed_checkpoint, active_records}` |
| `cases[].runs` | array | sequential `{run_id, mode, resume?, allow_page_replay?, crash_point?, crash_after_page_index?, page_delivery_order?, caller_tenant_id?, operations, responses, recorded_osquery?, explicit_removals?, expected_run}` |
| `cases[].expected` | object | `{final_disposition, final_active_generation, final_active_record_ids, final_software_record_ids, final_committed_checkpoint_cursor, total_pruned_count, duplicate_count, existing_inventory_preserved, read_protected_during_partial_sync, envelope_count, creates_catalog_writes}` |
| `cases[].tags` | array | non-empty strings covering all `REQUIRED_TAGS` |

## 5. Expected output shape

- `execute_sync_run(...)` returns a `SyncRunResult`:
  - `run_id`, `mode`, `disposition`, `error_type`, `retryable`,
    `server_version`, `edition`, `active_generation`, `active_record_ids`,
    `active_software_ids`, `staged_record_count`, `committed_checkpoint`,
    `resume_checkpoint`, `pages_consumed`, `requests_made`, `pruned_count`,
    `duplicate_count`, `deduped_replay_count`, `existing_inventory_preserved`,
    `read_protected`, `redacted_fields`, `envelopes`,
    `hardware_catalog_writes`, `software_catalog_writes`,
    `creates_catalog_writes`, `health_event`, and `detail`.
- `run_case(...)` / `replay(...)` returns `SyncCaseResult` summarizing final
  generation, active IDs, committed checkpoint cursor, total pruned count,
  duplicates, read protection, emitted `envelope.schema.json` (`2.0.0`)
  envelopes, and individual `run_results`.

## 6. Replay cases

Generated from `fleet-synchronization.json`:

<!-- BEGIN CASE TABLE -->
| case | runs | mode(s) | expected final disposition | generation | pruned | preserved |
|---|---|---|---|---|---|---|
| `snapshot-paginated-commit` | 1 | snapshot | `accepted` | 1 | 0 | true |
| `incremental-checkpoint-sync` | 1 | incremental | `accepted` | 2 | 0 | true |
| `crash-after-staged-page-resume` | 2 | snapshot | `accepted` | 2 | 0 | true |
| `reordered-pages-replay` | 1 | snapshot | `accepted` | 1 | 0 | true |
| `scope-revoked-mid-snapshot` | 1 | snapshot | `rejected_scope_revoked` | 1 | 0 | true |
| `explicit-removals-only-snapshot` | 2 | incremental, snapshot | `accepted` | 3 | 1 | false |
| `tenant-isolation-cross-tenant-rejected` | 1 | snapshot | `rejected_tenant_mismatch` | 0 | 0 | true |
| `phase1-gate-not-met` | 1 | snapshot | `rejected_gate_not_met` | 0 | 0 | true |
| `version-gate-unverified` | 1 | snapshot | `not-yet-verified` | 0 | 0 | true |
| `edition-gate-team-sync` | 1 | snapshot | `rejected_edition_gated` | 0 | 0 | true |
| `os-gate-mdm-on-linux` | 1 | snapshot | `unsupported_for_os` | 0 | 0 | true |
| `duplicate-cursor-rejected` | 1 | snapshot | `rejected_duplicate_cursor` | 1 | 0 | true |
| `recorded-osquery-snapshot-unknown-time` | 1 | recorded-osquery | `accepted` | 1 | 0 | true |
| `redacted-tokens-and-pii` | 1 | snapshot | `accepted` | 1 | 0 | true |
<!-- END CASE TABLE -->
