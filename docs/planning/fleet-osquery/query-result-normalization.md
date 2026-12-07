# Query result normalization

Status: Phase 2 versioned Fleet/osquery query result normalization contract and
recorded contract replay harness for `UAD-E09-WP15-T01`
([#662](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/662)) and
subtask `UAD-E09-WP15-T01-ST01`
([#684](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/684)). Parent
`UAD-E09-WP15` ([#641](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/641));
depends on `UAD-E02-WP10-T01` ([#251](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/251)),
`UAD-E09-WP04-T01` ([#651](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/651)),
`UAD-E09-WP05-T01` ([#652](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/652)),
and `UAD-E09-WP16-T01` ([#663](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/663)).

No live Fleet endpoint is contacted, no osquery runtime is executed, no host
scan or privilege escalation is performed, and no compute workload is started
(`ADR 0002`). All verification uses synthetic mock Fleet REST responses and
recorded osquery evidence only.

## 1. Scope, upstream pins, and license separation

| Item | Pin / Reference | Evidence |
| --- | --- | --- |
| Fleet | `fleet-v4.62.0` (`0105dc68e6d702a911db54f99206d0dfff8f0d3f`) | [Fleet REST API](https://fleetdm.com/docs/api/rest-api), `docs/planning/fleet-osquery/fleet-api-integration.md` |
| osquery | `5.14.1` | [osquery specs](https://github.com/osquery/osquery/tree/5.14.1/specs), `docs/planning/fleet-osquery/osquery-integration.md` |
| License expression | `MIT AND CC-BY-SA-4.0 AND Fleet-EE-Proprietary AND (Apache-2.0 OR GPL-2.0-only)` | `third-party/notices/upstream-review.md`, `collectors/fleet/query-result-normalization/NOTICE.md` |
| Vendored upstream source | `false` (`selected_route: null`) | `VENDORS_UPSTREAM_SOURCE = False`, `SELECTED_LICENSE_ROUTE = None` |
| Observation envelope | `schemas/observations/observation-envelope/envelope.schema.json` (`2.0.0`) | `docs/planning/e02/envelope.md` |
| Implementation | `collectors/fleet/query-result-normalization` | `e09_wp15_query_result_normalization_policy.py`, `e09_wp15_query_result_normalization.py` |
| Replay fixture | `tests/fixtures/uad/fleet-osquery/query-result-normalization.json` | This deliverable (`UAD-E09-WP15-T01-ST01`) |
| Offline test suite | `collectors/fleet/query-result-normalization/test_e09_wp15_query_result_normalization.py` | Stdlib-only Python 3.12+ |

## 2. Normalization guarantees and fail-closed boundaries

1. **Phase 2 gate, tenant consent, and read-only boundary.**
   - `phase1_gate_passed` must be `true` (`rejected_gate_not_met` otherwise).
   - `tenant_approved` must be `true` and `consent_purpose` must equal
     `"passive_discovery"` (`rejected_not_approved` otherwise; compute
     participation requires separate opt-in).
   - `fleet_version` (`fleet-v4.62.0`), `osquery_version` (`5.14.1`), Fleet
     edition (`team_id` / `/teams` requires `premium`), host OS (`linux`,
     `macos`, `windows`), and read-only Observer/unprivileged scopes fail closed
     on mismatch (`not-yet-verified`, `rejected_edition_gated`,
     `unsupported_for_os`, `os_permission_limited`, `version_gated`,
     `prohibited_write`, `rejected_restricted_column`, `rejected_query_shape`).
2. **Preserved lineage and allowlisted raw values.**
   - Every normalized envelope preserves `source_id`, stable
     `source_record_id` (`<= 256` chars), tenant-qualified `idempotency_key`,
     `observed_at`, `ingested_at`, and `raw_value` containing **only**
     allowlisted columns from the versioned result contract.
   - Restricted or non-allowlisted columns (`hardware_serial`, `board_serial`,
     `hostname`, `primary_ip`, `primary_mac`, `node_key`, `enroll_secret`,
     `token`, `environment`, `identifying_number`, `uninstall_string`, `path`,
     etc.) are stripped prior to envelope assembly; only their column names
     appear in `dropped_fields`.
3. **Platform, version, unit, and 64-bit integer precision.**
   - Platform tokens (`ubuntu` -> `os: "linux"`, `darwin` -> `os: "macos"`,
     `windows` -> `os: "windows"`) preserve `raw_platform` alongside
     canonical `os` without collapsing distributions or architectures.
   - Version fields (`major`, `minor`, `patch`, `build`, `epoch`, `release`,
     `revision`) retain explicit semantics without inventing omitted values.
   - Numeric metrics retain explicit contract units (`bytes`, `cores`,
     `sockets`, `bits`, `MHz`, `seconds`, `nanoseconds`, `unix_seconds`,
     `epoch`, `count`). Explicit unit wrappers with incompatible units route to
     quarantine (`invalid_unit`).
   - 64-bit integers (`int64` `[-2^63, 2^63 - 1]`, `uint64` `[0, 2^64 - 1]`)
     accept exact JSON integers and canonical integer strings, storing both
     exact Python `int` `value` and `exact_str` so values above IEEE-754
     float64 safe integers (`2^53 - 1`) never lose precision. Floats in
     integer columns route to quarantine (`precision_loss_64bit` or
     `invalid_type`); out-of-range integers route to `out_of_range_64bit`.
4. **JSON, duplicate fields, timestamps, stale/out-of-order, and quarantine.**
   - Malformed JSON or non-RFC8259 constants (`NaN`, `Infinity`) route to
     quarantine with `invalid_json`.
   - Duplicate keys in raw JSON or ordered `column_pairs` with **identical**
     values deduplicate deterministically (`duplicate_field_deduplicated`,
     `accepted_partial`); **conflicting** duplicate values route to quarantine
     with `duplicate_field_conflict`.
   - Missing `observed_at` stays `null` with
     `clock: {"origin": "none", "quality": "missing", "skew_ms": null}` and
     `quality.reasons: ["missing_observed_at"]` — never invented.
   - Malformed/naive timestamps route to `invalid_timestamp`; `observed_at >
     ingested_at` with `clock.quality == "synchronized"` routes to
     `invalid_clock_coherence`.
   - Out-of-order arrivals within `max_staleness_seconds` are accepted,
     annotated `out_of_order: true`, and ordered chronologically by
     `(observed_at, ingested_at)` via `order_for_history`. Results older than
     `max_staleness_seconds` route to quarantine (`stale_result`) when
     `reject_stale_beyond_window` is enabled.
   - Unverified or missing `device_id` bindings route to quarantine
     (`unresolved_device_binding`) — never fabricated from hostname or serial.
5. **Three-collection separation.**
   - Normalized envelopes (`catalog_id: null`, `match_confidence: null`) and
     quarantine records stay strictly inside `user_data` (`hardware_catalog_writes: []`,
     `software_catalog_writes: []`, `creates_catalog_writes: false`).

## 3. Versioned result column contracts

Generated from `e09_wp15_query_result_normalization_policy.render_contract_table()`:

<!-- BEGIN CONTRACT TABLE -->
| table | contract version | payload schema | OSes | permission | typed unit columns |
|---|---|---|---|---|---|
| `apps` | `1.0.0` | `uad.payload.fleet_macos_apps` | macos | unprivileged | none |
| `cpu_info` | `1.0.0` | `uad.payload.fleet_cpu_info` | linux, macos, windows | unprivileged | `number_of_cores` (cores), `logical_processors` (cores), `address_width` (bits), `max_clock_speed` (MHz) |
| `deb_packages` | `1.0.0` | `uad.payload.fleet_deb_packages` | linux | unprivileged | `size` (bytes) |
| `fleet_host_summary` | `1.0.0` | `uad.payload.fleet_host_summary` | linux, macos, windows | observer | `memory` (bytes), `uptime` (nanoseconds) |
| `memory_info` | `1.0.0` | `uad.payload.fleet_memory_info` | linux, macos, windows | unprivileged | `memory_total` (bytes), `memory_free` (bytes), `buffers` (bytes), `cached` (bytes), `swap_total` (bytes), `swap_free` (bytes), `uptime_seconds` (seconds), `counter_64` (count) |
| `os_version` | `1.0.0` | `uad.payload.fleet_os_version` | linux, macos, windows | unprivileged | none |
| `programs` | `1.0.0` | `uad.payload.fleet_windows_programs` | windows | unprivileged | none |
| `rpm_packages` | `1.0.0` | `uad.payload.fleet_rpm_packages` | linux | unprivileged | `epoch` (epoch), `size` (bytes), `install_time` (unix_seconds) |
| `system_info` | `1.0.0` | `uad.payload.fleet_system_info` | linux, macos, windows | unprivileged | `cpu_physical_cores` (cores), `cpu_logical_cores` (cores), `cpu_sockets` (sockets), `physical_memory` (bytes) |
<!-- END CONTRACT TABLE -->

## 4. Exact input contract (`query-result-normalization.json`)

`e09_wp15_query_result_normalization.validate_fixture` enforces this input
contract fail-closed with `QueryNormalizationFixtureError`:

| Field | Type | Rule |
| --- | --- | --- |
| `schema_version` | string | exactly `1.0.0` |
| `synthetic` | boolean | must be `true` |
| `description` | string | non-empty synthetic fixture description |
| `pins` | object | exactly `{"fleet": "fleet-v4.62.0", "osquery": "5.14.1"}` |
| `license` | object | `expression`, `selected_route: null`, `vendored_upstream_source: false` |
| `capabilities` | object | must equal `e09_wp15_query_result_normalization_policy.capabilities()` |
| `cases` | array | non-empty list of unique kebab-case `id` cases covering all `REQUIRED_TAGS` |
| `cases[].kind` | string | `recorded-osquery` or `mock-fleet-rest` |
| `cases[].config` | object | `tenant_id` (UUID), `source_id` (UUID), `consent_event_id` (UUID), `consent_purpose`, `phase1_gate_passed`, `tenant_approved`, `ingested_at` (RFC 3339 UTC), `host_os`, version/edition/permission pins, optional `prior_watermarks` / `max_staleness_seconds` |
| `cases[].device_binding` | object | `{device_id: UUID | null, verified: bool}` |
| `cases[].request` | object | `{table, contract_version, query?}` or `{method, path, query?, table, contract_version}` |
| `cases[].recorded` | object | `{status, rows | raw_json | column_pairs}` for osquery, or `{responses}` for mock Fleet REST |
| `cases[].expected` | object | exact `{disposition, envelope_count, quarantine_count, quarantine_reasons, dropped_fields, duplicate_fields, history_order, unordered_records, creates_catalog_writes: false}` |
| `cases[].tags` | array | controlled tags covering all `REQUIRED_TAGS` |

## 5. Expected output shape

`normalize(case, transport=...)` returns a `NormalizationResult`:

- Top-level fields: `case_id`, `kind`, `disposition`, `envelopes`,
  `quarantine_records`, `dropped_fields`, `duplicate_fields`, `history_order`,
  `unordered_records`, `requests_made`, `hardware_catalog_writes: ()`,
  `software_catalog_writes: ()`, `creates_catalog_writes: false`, `detail`.
- Each element of `envelopes` conforms to
  `schemas/observations/observation-envelope/envelope.schema.json` (`schema_version: "2.0.0"`,
  `catalog_id: null`, `match_confidence: null`, `consent.purpose: "passive_discovery"`),
  with `normalized_value` holding `collection_target: "user_data"`,
  `source_table`, `contract_version`, `host_os`, `fleet_version`,
  `osquery_version`, `fields`, `missing_fields`, `out_of_order`, and `stale`.
- Each element of `quarantine_records` carries `quarantine_id`,
  `collection_target: "user_data"`, `tenant_id`, `source_id`, `source_record_id`,
  `device_id`, `observed_at`, `ingested_at`, `reason`, `field`, `detail`, and
  `raw_digest`.
- `replay_report(fixture_path)` returns `ReplayReport(fixture_path,
  fixture_sha256, case_count, passed_count, failed_count, case_outcomes,
  all_passed)`.

## 6. Replay cases

Generated from `tests/fixtures/uad/fleet-osquery/query-result-normalization.json`:

<!-- BEGIN CASE TABLE -->
| case | kind | OS | disposition | envelopes | quarantined | quarantine reasons | dropped fields |
|---|---|---|---|---|---|---|---|
| `osquery-system-info-platform-version-unit-accepted` | recorded-osquery | linux | `accepted` | 1 | 0 | none | none |
| `osquery-os-version-platform-retained` | recorded-osquery | linux | `accepted` | 1 | 0 | none | none |
| `fleet-host-summary-allowlisted-raw-drops-restricted` | mock-fleet-rest | macos | `accepted_partial` | 1 | 0 | none | `hardware_serial`, `hostname`, `node_key`, `primary_ip`, `primary_mac` |
| `int64-precision-preserved-above-float64-safe-limit` | recorded-osquery | linux | `accepted` | 1 | 0 | none | none |
| `int64-float-precision-loss-quarantined` | recorded-osquery | linux | `quarantined` | 0 | 1 | `precision_loss_64bit` | none |
| `stale-and-out-of-order-replay-ordered-by-observed-at` | recorded-osquery | linux | `accepted_partial` | 3 | 0 | none | none |
| `stale-beyond-max-window-quarantined` | recorded-osquery | linux | `quarantined` | 0 | 1 | `stale_result` | none |
| `missing-time-never-invented` | recorded-osquery | windows | `accepted_partial` | 1 | 0 | none | none |
| `invalid-timestamp-routed-to-quarantine` | recorded-osquery | linux | `quarantined` | 0 | 1 | `invalid_timestamp` | none |
| `duplicate-fields-identical-deduplicated` | recorded-osquery | linux | `accepted_partial` | 1 | 0 | none | none |
| `duplicate-fields-conflicting-quarantined` | recorded-osquery | linux | `quarantined` | 0 | 1 | `duplicate_field_conflict` | none |
| `invalid-json-syntax-quarantined` | recorded-osquery | linux | `quarantined` | 0 | 1 | `invalid_json` | none |
| `invalid-type-boolean-for-integer-quarantined` | recorded-osquery | linux | `quarantined` | 0 | 1 | `invalid_type` | none |
| `invalid-unit-mismatch-quarantined` | recorded-osquery | linux | `quarantined` | 0 | 1 | `invalid_unit` | none |
| `unresolved-device-binding-quarantined` | recorded-osquery | macos | `quarantined` | 0 | 1 | `unresolved_device_binding` | none |
| `partial-batch-mixed-valid-and-quarantined` | mock-fleet-rest | linux | `accepted_partial` | 1 | 1 | `out_of_range_64bit` | none |
| `phase1-gate-not-passed-rejected` | recorded-osquery | linux | `rejected_gate_not_met` | 0 | 0 | none | none |
| `os-gate-deb-packages-on-macos-unsupported` | recorded-osquery | macos | `unsupported_for_os` | 0 | 0 | none | none |
| `edition-gate-free-team-query-rejected` | mock-fleet-rest | linux | `rejected_edition_gated` | 0 | 0 | none | none |
| `version-gate-unverified-fleet-version` | mock-fleet-rest | linux | `not-yet-verified` | 0 | 0 | none | none |
| `prohibited-write-live-query-run-rejected` | mock-fleet-rest | linux | `prohibited_write` | 0 | 0 | none | none |
| `restricted-serial-column-sql-rejected` | recorded-osquery | linux | `rejected_restricted_column` | 0 | 0 | none | none |
<!-- END CASE TABLE -->

## 7. Fixture digest and local verification

<!-- BEGIN FIXTURE DIGEST -->
sha256: 25b3c5bac621a24865ba3a3b8c3c62a8f68c799c7e46810f026e5adaa356902e
<!-- END FIXTURE DIGEST -->

Verify locally (offline, stdlib-only):

```text
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q collectors/fleet/query-result-normalization/
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q collectors/fleet/
python3 -B /tmp/uad-preflight-audit.py . 1c6eba208ef7a62c03b391759d035cb3876d229a
```
