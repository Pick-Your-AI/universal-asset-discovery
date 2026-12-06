# Source provenance

Status: Phase 2 versioned Fleet/osquery source provenance contract and
recorded contract replay harness for `UAD-E09-WP17-T01`
([#664](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/664)) and
subtask `UAD-E09-WP17-T01-ST01`
([#686](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/686)). Parent
`UAD-E09-WP17` ([#643](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/643));
depends on `UAD-E09-WP15-T01` ([#662](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/662)).

No live Fleet endpoint is contacted, no osquery runtime is executed, no host
scan or privilege escalation is performed, and no compute workload is started
(`ADR 0002`). All verification uses synthetic mock Fleet REST responses and
recorded osquery evidence only.

## 1. Scope, upstream pins, and license separation

| Item | Pin / Reference | Evidence |
| --- | --- | --- |
| Fleet | `fleet-v4.62.0` (`0105dc68e6d702a911db54f99206d0dfff8f0d3f`) | [Fleet REST API](https://fleetdm.com/docs/api/rest-api), `docs/planning/fleet-osquery/fleet-api-integration.md` |
| osquery | `5.14.1` | [osquery specs](https://github.com/osquery/osquery/tree/5.14.1/specs), `docs/planning/fleet-osquery/osquery-integration.md` |
| License expression | `MIT AND CC-BY-SA-4.0 AND Fleet-EE-Proprietary AND (Apache-2.0 OR GPL-2.0-only)` | `third-party/notices/upstream-review.md`, `collectors/fleet/source-provenance/NOTICE.md` |
| Vendored upstream source | `false` (`selected_route: null`) | `VENDORS_UPSTREAM_SOURCE = False`, `SELECTED_LICENSE_ROUTE = None` |
| Observation envelope | `schemas/observations/observation-envelope/envelope.schema.json` (`2.0.0`) | `docs/planning/e02/envelope.md` |
| Implementation | `collectors/fleet/source-provenance` | `e09_wp17_source_provenance_policy.py`, `e09_wp17_source_provenance.py` |
| Replay fixture | `tests/fixtures/uad/fleet-osquery/source-provenance.json` | This deliverable (`UAD-E09-WP17-T01-ST01`) |
| Offline test suite | `collectors/fleet/source-provenance/test_e09_wp17_source_provenance.py` | Stdlib-only Python 3.12+ |

## 2. Provenance guarantees, credential/PII redaction, and fail-closed boundaries

1. **Phase 2 gate, consent, and capability boundaries.**
   - `phase1_gate_passed` must be `true` (`rejected_gate_not_met` otherwise).
   - `tenant_approved` must be `true` and `consent_purpose` must equal
     `"passive_discovery"` (`rejected_not_approved` otherwise; compute
     participation requires separate opt-in).
   - Capability is gated by Fleet version (`4.62.0`), osquery version
     (`5.14.1`), Fleet edition (`free` vs `premium`), verified host OS (`linux`,
     `macos`, `windows`), and read-only Observer/unprivileged scope
     (`not-yet-verified`, `rejected_edition_gated`, `unsupported_for_os`,
     `os_permission_limited`, `version_gated`, `prohibited_write`,
     `rejected_redirect`, `rejected_non_readonly_identity`).
2. **API endpoint class & server/agent version preservation.**
   - Every admitted envelope and provenance record preserves the resolved
     `endpoint_class` alongside `server_version` (Fleet REST), `fleet_edition`,
     `agent_version` (osquery), and `collector_version`.
   - Any mismatch between declared `request.endpoint_class` and resolved
     endpoint fails closed (`rejected_endpoint_class_mismatch` or
     `rejected_unknown_endpoint_class`).
3. **Pack and query revision verification.**
   - Admitted records preserve `pack_name`, `pack_revision`, `query_name`,
     `query_revision`, and `query_sql_sha256` where applicable.
   - Mismatched `query_revision` or `query_sql_sha256` routes to quarantine with
     `query_revision_mismatch`; mismatched or missing required `pack_revision`
     routes to quarantine with `pack_revision_mismatch`; missing required
     `query_revision` routes to quarantine with `missing_query_revision`.
4. **Carried source times and explicit unknown upstream timestamps.**
   - Carried primary timestamps (`observed_at`, `unixTime`, `calendarTime`,
     batch `observed_at`) normalize to RFC 3339 UTC while retaining
     `source_time_raw` and `source_time_format` (`rfc3339`, `unix_seconds`,
     `osquery_calendar_time`).
   - Missing upstream `observed_at` is **never** invented: `observed_at` stays
     `null`, `observed_at_known` is `false`, `upstream_timestamp_status` is
     `"unknown_missing"`, `clock` is `{"origin": "none", "quality": "missing",
     "skew_ms": null}`, and `quality.reasons` includes `"missing_observed_at"`.
   - Secondary timestamps (`detail_updated_at`, `seen_time`) explicitly record
     `{"status": "present", ...}` or `{"status": "unknown", "value": null}`.
   - Malformed/naive timestamps route to quarantine (`invalid_timestamp`);
     `observed_at > ingested_at` with `clock.quality == "synchronized"` routes to
     `invalid_clock_coherence`.
5. **Sanitized payload reference (`raw_ref`), zero stored credentials/PII, and field backreferences.**
   - HTTP credential headers (`authorization`, `set-cookie`, `cookie`,
     `x-fleet-token`, etc.) and restricted/PII/credential body fields
     (`token`, `api_token`, `node_key`, `enroll_secret`, `password`,
     `hardware_serial`, `board_serial`, `hostname`, `primary_ip`, `primary_mac`,
     `email`, `username`, etc.) are stripped prior to payload hashing and
     storage; only stripped field names appear in `redacted_fields`.
   - Credential material embedded inside an allowlisted column routes to
     quarantine (`response_credential_exposure`) without storing the secret;
     rows left with zero allowlisted columns route to quarantine
     (`empty_allowlist_projection`).
   - The sanitized canonical JSON artifact is stored in the tenant-isolated
     `SanitizedPayloadStore` and referenced via `envelope["raw_ref"]`
     (`digest: "sha256:..."`, `size_bytes`, `media_type: "application/json"`,
     `location: "raw-store://user-data/fleet/<tenant>/<source>/<sha256>.json"`).
   - Every normalized field carries an entry in `field_backreferences` mapping
     `normalized_field -> source_column + sanitized_json_pointer` (RFC 6901)
     plus `payload_digest` and `evidence_id`. `trace_field(...)` enforces tenant
     isolation, recomputes SHA-256 over the stored payload bytes, verifies zero
     forbidden keys, resolves the JSON pointer, and re-verifies deterministic
     normalization.
6. **Three-collection separation.**
   - All envelopes (`catalog_id: null`, `match_confidence: null`), sanitized
     payload references, provenance records, and quarantine records remain
     strictly inside `user_data` (`hardware_catalog_writes: ()`,
     `software_catalog_writes: ()`, `creates_catalog_writes: false`).

## 3. Approved API endpoint classes

Generated from `e09_wp17_source_provenance_policy.render_endpoint_class_table()`:

<!-- BEGIN ENDPOINT CLASS TABLE -->
| endpoint class | source kind | method / mode | path pattern | editions | permission | revision gates |
|---|---|---|---|---|---|---|
| `fleet_host_detail` | mock-fleet-rest | `GET` | `/api/v1/fleet/hosts/{id}` | free, premium | observer | none |
| `fleet_hosts_list` | mock-fleet-rest | `GET` | `/api/v1/fleet/hosts` | free, premium | observer | none |
| `fleet_labels_hosts` | mock-fleet-rest | `GET` | `/api/v1/fleet/labels/{id}/hosts` | free, premium | observer | none |
| `fleet_me` | mock-fleet-rest | `GET` | `/api/v1/fleet/me` | free, premium | observer | none |
| `fleet_query_report` | mock-fleet-rest | `GET` | `/api/v1/fleet/queries/{id}/report` | free, premium | observer | query_revision |
| `fleet_software_titles` | mock-fleet-rest | `GET` | `/api/v1/fleet/software/titles` | free, premium | observer | none |
| `fleet_software_versions` | mock-fleet-rest | `GET` | `/api/v1/fleet/software/versions` | free, premium | observer | none |
| `fleet_teams_list` | mock-fleet-rest | `GET` | `/api/v1/fleet/teams` | premium | observer | none |
| `fleet_version` | mock-fleet-rest | `GET` | `/api/v1/fleet/version` | free, premium | observer | none |
| `osquery_distributed_read_only` | recorded-osquery | `distributed_read_only` | `osquery://distributed/{query_name}` | free, premium | observer | query_revision |
| `osquery_scheduled_pack_query` | recorded-osquery | `scheduled_pack` | `osquery://pack/{pack_name}/{query_name}` | free, premium | unprivileged | pack_revision, query_revision |
| `osquery_snapshot_query` | recorded-osquery | `snapshot` | `osquery://snapshot/{query_name}` | free, premium | unprivileged | query_revision |
<!-- END ENDPOINT CLASS TABLE -->

## 4. Exact input contract (`source-provenance.json`)

`e09_wp17_source_provenance.validate_fixture` validates the fixture fail-closed
with `SourceProvenanceFixtureError`:

| Field | Type | Rule |
| --- | --- | --- |
| `schema_version` | string | exactly `1.0.0` |
| `synthetic` | boolean | must be `true` |
| `description` | string | non-empty synthetic fixture description |
| `pins` | object | exactly `{"fleet": "fleet-v4.62.0", "osquery": "5.14.1"}` |
| `license` | object | `expression`, `selected_route: null`, `vendored_upstream_source: false` |
| `capabilities` | object | must equal `e09_wp17_source_provenance_policy.capabilities()` |
| `cases` | array | non-empty list of unique kebab-case `id` cases covering all `REQUIRED_TAGS` |
| `cases[].kind` | string | `recorded-osquery` or `mock-fleet-rest` |
| `cases[].config` | object | `tenant_id` (UUID), `source_id` (UUID), `consent_event_id` (UUID), `consent_purpose`, `phase1_gate_passed`, `tenant_approved`, `ingested_at` (RFC 3339 UTC), `host_os`, `osquery_version`, `fleet_edition`, optional `fleet_version` / `token` |
| `cases[].device_binding` | object | `{device_id: UUID | null, verified: bool}` |
| `cases[].request` | object | `{mode?, method?, path?, query?, endpoint_class?, table, contract_version, pack_name?, pack_revision?, query_name?, query_revision?, query_sql_sha256?, query?}` |
| `cases[].recorded` | object | `{status, pack_name?, pack_revision?, query_name?, query_revision?, query_sql_sha256?, expected_content_sha256?, rows}` or `{responses}` |
| `cases[].expected` | object | exact `{disposition, endpoint_class, envelope_count, quarantine_count, quarantine_reasons, redacted_fields, observed_at_known, creates_catalog_writes: false}` |
| `cases[].tags` | array | non-empty strings covering all `REQUIRED_TAGS` |

## 5. Expected output shape

`collect_provenance(case, transport=..., payload_store=...)` returns a
`ProvenanceCollectionResult`:

- Top-level fields: `case_id`, `kind`, `disposition`, `endpoint_class`,
  `envelopes`, `provenance_records`, `quarantine_records`, `redacted_fields`,
  `observed_at_known`, `requests_made`, `hardware_catalog_writes: ()`,
  `software_catalog_writes: ()`, `creates_catalog_writes: false`, `detail`.
- Each element of `envelopes` conforms to
  `schemas/observations/observation-envelope/envelope.schema.json` (`2.0.0`) with
  `raw_ref` (and no inline `raw_value`), `catalog_id: null`,
  `match_confidence: null`, and `normalized_value.collection_target: "user_data"`.
- Each element of `provenance_records` carries `evidence_id`, `endpoint_class`,
  `server_version`, `fleet_edition`, `agent_version`, `collector_version`,
  `pack_name`, `pack_revision`, `query_name`, `query_revision`,
  `query_sql_sha256`, `observed_at`, `observed_at_known`,
  `upstream_timestamp_status`, `source_time_raw`, `source_time_format`,
  `source_times`, `ingested_at`, `payload_ref`, `redacted_fields`, and
  `field_backreferences`.
- `trace_field(...)` returns `FieldTraceVerification(verified, reason,
  observation_id, normalized_field, source_column, sanitized_json_pointer,
  recomputed_digest, expected_digest, sanitized_raw_value, normalized_value,
  endpoint_class, server_version, agent_version, pack_revision, query_revision,
  observed_at, observed_at_known, upstream_timestamp_status)`.
- `replay_report(fixture_path)` returns `ReplayReport(fixture_path,
  fixture_sha256, case_count, passed_count, failed_count, case_outcomes,
  all_passed)`.

## 6. Replay cases

Generated from `tests/fixtures/uad/fleet-osquery/source-provenance.json`:

<!-- BEGIN CASE TABLE -->
| case | kind | endpoint class | disposition | envelopes | quarantined | quarantine reasons | redacted fields |
|---|---|---|---|---|---|---|---|
| `osquery-pack-system-info-provenance-accepted` | recorded-osquery | `osquery_scheduled_pack_query` | `accepted` | 1 | 0 | none | none |
| `osquery-snapshot-os-version-calendar-time-accepted` | recorded-osquery | `osquery_snapshot_query` | `accepted` | 1 | 0 | none | none |
| `fleet-rest-host-detail-redacted-credentials-and-pii` | mock-fleet-rest | `fleet_host_detail` | `accepted_partial` | 1 | 0 | none | `board_serial`, `email`, `enroll_secret`, `hardware_serial`, `header:authorization`, `header:set-cookie`, `header:x-fleet-token`, `hostname`, `node_key`, `primary_ip`, `primary_mac` |
| `fleet-rest-query-report-premium-revision-accepted` | mock-fleet-rest | `fleet_query_report` | `accepted` | 1 | 0 | none | none |
| `osquery-unknown-upstream-timestamp-explicitly-marked` | recorded-osquery | `osquery_scheduled_pack_query` | `accepted_partial` | 1 | 0 | none | none |
| `osquery-unsynchronized-clock-ahead-annotated` | recorded-osquery | `osquery_snapshot_query` | `accepted_partial` | 1 | 0 | none | none |
| `osquery-empty-rows-accepted-empty` | recorded-osquery | `osquery_scheduled_pack_query` | `accepted_empty` | 0 | 0 | none | none |
| `osquery-mismatched-query-revision-quarantined` | recorded-osquery | `osquery_scheduled_pack_query` | `quarantined` | 0 | 1 | `query_revision_mismatch` | none |
| `fleet-rest-mismatched-pack-revision-quarantined` | mock-fleet-rest | `fleet_query_report` | `quarantined` | 0 | 1 | `pack_revision_mismatch` | none |
| `osquery-missing-query-revision-quarantined` | recorded-osquery | `osquery_scheduled_pack_query` | `quarantined` | 0 | 1 | `missing_query_revision` | none |
| `osquery-content-hash-mismatch-quarantined` | recorded-osquery | `osquery_snapshot_query` | `quarantined` | 0 | 1 | `content_hash_mismatch` | none |
| `osquery-only-restricted-pii-fields-quarantined` | recorded-osquery | `osquery_snapshot_query` | `quarantined` | 0 | 1 | `empty_allowlist_projection` | `hardware_serial`, `hostname`, `node_key` |
| `osquery-invalid-timestamp-quarantined` | recorded-osquery | `osquery_snapshot_query` | `quarantined` | 0 | 1 | `invalid_timestamp` | none |
| `osquery-unresolved-device-binding-quarantined` | recorded-osquery | `osquery_snapshot_query` | `quarantined` | 0 | 1 | `unresolved_device_binding` | none |
| `phase1-gate-not-passed-rejected` | recorded-osquery | none | `rejected_gate_not_met` | 0 | 0 | none | none |
| `fleet-rest-edition-gated-teams-free-rejected` | mock-fleet-rest | none | `rejected_edition_gated` | 0 | 0 | none | none |
| `fleet-rest-server-version-drift-not-yet-verified` | mock-fleet-rest | `fleet_host_detail` | `not-yet-verified` | 0 | 0 | none | none |
| `osquery-mobile-os-unsupported` | recorded-osquery | `osquery_snapshot_query` | `unsupported_for_os` | 0 | 0 | none | none |
| `fleet-rest-prohibited-write-live-query-rejected` | mock-fleet-rest | none | `prohibited_write` | 0 | 0 | none | none |
| `fleet-rest-endpoint-class-mismatch-rejected` | mock-fleet-rest | none | `rejected_endpoint_class_mismatch` | 0 | 0 | none | none |
<!-- END CASE TABLE -->

## 7. Fixture digest and local verification

<!-- BEGIN FIXTURE DIGEST -->
sha256: 5367214bbea04e99def10598c4c938a0a7bcf341434c4aefabb45c551b28cfa5
<!-- END FIXTURE DIGEST -->

Verify locally (offline, stdlib-only):

```text
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q collectors/fleet/source-provenance/
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q collectors/fleet/
python3 -B /tmp/uad-preflight-audit.py . 8443e67e375dee81a87983988b9f44c2b9a4bc8d
```
