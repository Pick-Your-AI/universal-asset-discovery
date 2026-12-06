# Service discovery

Status: versioned adapter contract for `UAD-E09-WP09-T01` ([#656](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/656)) and `UAD-E09-WP09-T01-ST01` ([#678](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/678)). Parent `UAD-E09-WP09` ([#635](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/635)); depends on `UAD-E09-WP04-T01` ([#651](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/651)) and `UAD-E09-WP05-T01` ([#652](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/652)).

Collects only approved local service metadata (`canonical_name`, `declared_state`, and `category` where available) during Phase 2 after the Phase 1 passive inventory gate. No osquery runtime is executed, no remote host is probed, no service-control operation is performed, no privilege is requested, and no production endpoint is contacted.

## 1. Scope and pins

| Item | Pin | Evidence |
| --- | --- | --- |
| osquery | `5.14.1` | [specs tree](https://github.com/osquery/osquery/tree/5.14.1/specs), [schema](https://osquery.io/schema/) |
| Fleet | `fleet-v4.62.0` | [fleet-v4.62.0 tree](https://github.com/fleetdm/fleet/tree/fleet-v4.62.0), `docs/REST API/rest-api.md` |
| osquery license expression | `Apache-2.0 OR GPL-2.0-only` | `third-party/notices/upstream-review.md` |
| Implementation | `collectors/osquery/service-discovery/e09_service_discovery.py` | This deliverable |
| Fixture | `tests/fixtures/uad/fleet-osquery/service-discovery.json` | This deliverable (`#678`) |

No upstream osquery or Fleet source is copied into this deliverable (`SELECTED_LICENSE_ROUTE = None`, `vendored_upstream_source = false`).

## 2. Phase 2 gate and read-only boundary

- **Phase 1 passive inventory gate.** Every case requires `phase1_passive_gate: true` (default). When `phase1_passive_gate` is `false`, collection fails closed with `rejected_phase_gate` before any query or REST evaluation.
- **No service control.** Service activation or control verbs (`start`, `stop`, `restart`, `reload`, `enable`, `disable`, `mask`, `unmask`, `bootstrap`, `bootout`, `kickstart`, `kill`, `activate`, `control`, `systemctl`, `launchctl`, `sc.exe`, `net start`, `net stop`) fail closed with `prohibited_service_control`.
- **No remote probes.** Remote probes (`kind: "remote-probe"`) and non-`/api/v1/fleet/*` endpoints fail closed with `prohibited_remote_probe`.
- **Read-only trace invariant.** Every `CollectionResult` carries a `ReadOnlyTrace` whose `control_operations` and `remote_probes` are always empty (`()` / `[]`), proving zero service-control or remote-probe actions executed. Any blocked attempt is recorded only in `blocked_operations`.
- **No runtime I/O during replay.** `collect` and `replay` never open files, sockets, or subprocesses (verified by patching `builtins.open`, `socket.socket`, `socket.create_connection`, and `subprocess.run`).

## 3. Capability surface

Generated from `e09_service_discovery.render_capability_table()`:

<!-- BEGIN CAPABILITY TABLE -->
| table | spec path (5.14.1) | platforms | permission | allowed columns | restricted columns |
|---|---|---|---|---|---|
| `systemd_units` | `specs/linux/systemd_units.table` | linux | unprivileged | `active_state`, `description`, `id`, `load_state`, `sub_state`, `unit_file_state` | `following`, `fragment_path`, `job_path`, `object_path`, `user` |
| `launchd` | `specs/darwin/launchd.table` | macos | unprivileged | `disabled`, `keep_alive`, `label`, `name`, `on_demand`, `process_type`, `run_at_load` | `groupname`, `path`, `program`, `program_arguments`, `queue_directories`, `root_directory`, `stderr_path`, `stdout_path`, `username`, `watch_paths`, `working_directory` |
| `services` | `specs/windows/services.table` | windows | unprivileged | `description`, `display_name`, `name`, `service_type`, `start_type`, `status` | `module_path`, `path`, `pid`, `user_account` |
<!-- END CAPABILITY TABLE -->

- **Deferred privileged table:** `launchd_overrides` (`specs/darwin/launchd_overrides.table`) is deferred and reported as `not_collected`.
- **Platform gating:** `systemd_units` is Linux-only, `launchd` is macOS-only, and `services` is Windows-only. Requesting a table on an incompatible known OS returns `unsupported_for_os`. Unverified OSes (e.g., `freebsd`) return `not-yet-verified` (`project/platform-matrix.yaml` remains unchanged).
- **Mock Fleet REST surfaces (`fleet-v4.62.0`):** Observer `GET /api/v1/fleet/hosts/{id}` and `GET /api/v1/fleet/queries/{id}` are permitted on Free and Premium; `GET /api/v1/fleet/teams` is Premium-only (`402` -> `rejected_edition_gated` on Free); non-`GET` methods return `prohibited_write`; unassessed paths such as `/api/v1/fleet/hosts/{id}/services` return `unknown_target`.

## 4. Distinct state semantics and edge cases

Normalized `declared_state` values are strictly partitioned so `disabled`, `not_installed`, and `unknown` never collapse into one another:

| `declared_state` | `accessibility` | Source conditions |
| --- | --- | --- |
| `enabled` | `accessible` | `systemd_units` (`enabled`, `enabled-runtime`, `alias`), `launchd` (`disabled=false` and `run_at_load=true` or `keep_alive=true`), Windows `services` (`AUTO_START`, `BOOT_START`, `SYSTEM_START`) |
| `manual` | `accessible` | `systemd_units` (`static`, `indirect`, `generated`, `transient`), `launchd` (`disabled=false` and `on_demand=true` or `run_at_load=false`), Windows `services` (`DEMAND_START`) |
| `disabled` | `accessible` | `systemd_units` (`disabled`, `masked`, `masked-runtime`), `launchd` (`disabled=true`), Windows `services` (`DISABLED`) |
| `not_installed` | `absent` | `systemd_units` (`load_state=not-found`), Windows `services` (`start_type=NOT_INSTALLED`), or explicit `mock-rest` `not_installed` |
| `unknown` | `accessible` or `inaccessible` | Missing, empty, or unrecognized state fields; inaccessible row (`_inaccessible=true` or `load_state=error`); or conflicting duplicate labels |

Edge-case rules:
- **Empty result sets (`accepted_empty`):** Zero rows from a table query never infer `not_installed`.
- **Duplicate labels:** Rows sharing a `canonical_name` preserve all raw allowlisted rows in `raw_rows` and set `duplicate_count > 1`. Identical duplicates yield `quality.state = "partial"`; disagreeing duplicates yield `declared_state = "unknown"` and `quality.state = "conflicting"`.
- **Inaccessible rows:** Row-level permission failures set `declared_state = "unknown"`, `accessibility = "inaccessible"`, `quality.state = "unknown"`, and case disposition `accepted_partial`. Table-level denials return `os_permission_limited`.
- **Changing state:** `state-sequence` cases replay sequential snapshots passively via `track_state_transitions`, emitting deterministic `StateTransition` records without any control operations.

## 5. Input contract

`e09_service_discovery.validate_fixture` enforces this exact contract and fails closed with `ServiceDiscoveryError`:

| Field | Type | Rule |
| --- | --- | --- |
| `schema_version` | string | exactly `1.0.0` |
| `synthetic` | boolean | must be `true` |
| `description` | string | non-empty synthetic fixture description |
| `pins` | object | exact `osquery` (`5.14.1`), `osquery_schema_url`, `fleet` (`fleet-v4.62.0`), `fleet_rest_doc` |
| `license` | object | `osquery_expression`, `fleet_note`, `selected_route: null`, `vendored_upstream_source: false` |
| `capabilities` | object | must match `e09_service_discovery.capabilities()` |
| `cases` | array | non-empty list with unique kebab-case `id` |
| `cases[].kind` | string | `recorded-osquery`, `sandbox-json`, `mock-rest`, `state-sequence`, or `remote-probe` |
| `cases[].os` | string or null | host OS for gating (`null` skips OS gate) |
| `cases[].phase1_passive_gate` | boolean | optional (defaults to `true`); `false` triggers `rejected_phase_gate` |
| `cases[].operation` | string | optional; service-control verbs fail closed with `prohibited_service_control` |
| `cases[].query` / `request` / `snapshots` | object/string | SQL statement for osquery/state-sequence, HTTP request for mock-rest, snapshot array for state-sequence |
| `cases[].recorded` | any | recorded osquery or mock REST payload; never executed |
| `cases[].tags` | array | controlled vocabulary covering all required categories |
| `cases[].expected` | object | exact keys: `disposition`, `table`, `columns`, `dropped_columns`, `services`, `control_operations` (`[]`), `state_transitions` |

## 6. Expected output shape and observation envelope

`collect` returns a `CollectionResult` containing `case_id`, `disposition`, `table`, `columns`, `services` (`ServiceRecord` tuples with `canonical_name`, `declared_state`, `category`, `accessibility`, `quality_state`, `quality_reasons`, `duplicate_count`, `raw_rows`), `dropped_columns`, `trace` (`ReadOnlyTrace`), `state_transitions` (`StateTransition` tuples), and `detail`.

`build_observation` wraps one `ServiceRecord` in `schemas/observations/v1.json` inside `user_data`:
- `source_record_id`: `osquery-service:<table>:<16-hex-digest>`
- `catalog_id`: `null`, `match_confidence`: `null` (catalog matching remains separate)
- `raw_value`: `{"table": ..., "rows": [...], "duplicate_count": ...}` containing only allowlisted projected fields (restricted columns never appear)
- `normalized_value`: `{"canonical_name": ..., "declared_state": ..., "category": ..., "accessibility": ..., "os": ...}`
- `quality`: `{"state": <observed|partial|unknown|conflicting>, "reasons": [...]}`

## 7. Replay cases

Generated from `e09_service_discovery.render_case_table(fixture)`:

<!-- BEGIN CASE TABLE -->
| case | kind | OS | expected disposition | services |
|---|---|---|---|---|
| `linux-systemd-enabled-manual-disabled` | recorded-osquery | linux | accepted | `example-sshd.service`=enabled, `example-cleanup.timer`=manual, `example-legacy.service`=disabled |
| `linux-systemd-not-installed` | recorded-osquery | linux | accepted | `example-absent.service`=not_installed |
| `linux-systemd-unknown-state` | recorded-osquery | linux | accepted | `example-unverified.service`=unknown |
| `macos-launchd-sandbox-json` | sandbox-json | macos | accepted | `com.example.daemon`=enabled, `com.example.disabled-agent`=disabled, `com.example.ondemand`=manual |
| `macos-launchd-duplicate-labels` | recorded-osquery | macos | accepted_partial | `com.example.sync-agent`=unknown, `com.example.helper`=enabled |
| `windows-services-inaccessible-row` | recorded-osquery | windows | accepted_partial | `example-svc-auto`=enabled, `example-svc-disabled`=disabled, `example-protected-svc`=unknown |
| `empty-service-table` | recorded-osquery | linux | accepted_empty | none |
| `os-permission-denied-table` | recorded-osquery | macos | os_permission_limited | none |
| `restricted-column-dropped` | recorded-osquery | macos | accepted_partial | `com.example.telemetry`=enabled |
| `restricted-column-rejected-query` | recorded-osquery | macos | rejected_restricted_column | none |
| `privileged-deferred-launchd-overrides` | recorded-osquery | macos | not_collected | none |
| `unsupported-os-table` | recorded-osquery | macos | unsupported_for_os | none |
| `unknown-os-not-yet-verified` | recorded-osquery | freebsd | not-yet-verified | none |
| `disallowed-query-shape-star` | recorded-osquery | linux | rejected_query_shape | none |
| `disallowed-service-control-operation` | recorded-osquery | linux | prohibited_service_control | none |
| `disallowed-remote-probe` | remote-probe | linux | prohibited_remote_probe | none |
| `phase1-gate-not-passed` | recorded-osquery | linux | rejected_phase_gate | none |
| `mock-rest-fleet-host-ok` | mock-rest | linux | accepted | `example-web.service`=enabled, `example-backup.timer`=disabled, `example-missing.service`=not_installed |
| `mock-rest-fleet-teams-edition-gated` | mock-rest | linux | rejected_edition_gated | none |
| `mock-rest-fleet-write-prohibited` | mock-rest | linux | prohibited_write | none |
| `mock-rest-fleet-unknown-endpoint` | mock-rest | linux | unknown_target | none |
| `changing-state-sequence-linux` | state-sequence | linux | accepted_partial | `example-worker.service`=not_installed, `example-agent.service`=unknown |
| `malformed-recorded-payload` | recorded-osquery | linux | rejected_unexpected_result | none |
| `retryable-timeout-error` | recorded-osquery | windows | retryable_runtime_error | none |
<!-- END CASE TABLE -->

## 8. Fixture digest and verification

<!-- BEGIN FIXTURE DIGEST -->
sha256: 9f7a236afd24383f5c7acea0ea8e64ae30fbb4f6610f5bc08bfe9fc07de4d2f9
<!-- END FIXTURE DIGEST -->

Reproduce locally:

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q collectors/osquery/service-discovery/
python3 -B /tmp/uad-preflight-audit.py /Users/adalsteinnhelgason/Projects/uad-pr-wt/b100-656 090eaeb8053ed84dba156209c487e72aaae4d5c3
```
