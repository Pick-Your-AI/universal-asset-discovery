# System configuration discovery

Status: versioned contract for `UAD-E09-WP10-T01` ([#657](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/657)) and fixture subtask `UAD-E09-WP10-T01-ST01` ([#679](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/679)). Parent `UAD-E09-WP10` ([#636](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/636)); builds on `UAD-E09-WP04-T01` ([#651](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/651)) and `UAD-E09-WP05-T01` ([#652](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/652)).

This deliverable is **Phase 2**, gated behind the **Phase 1 passive inventory gate** and an explicit posture discovery opt-in (`ADR 0002`). It uses only synthetic **mock Fleet REST** responses (`fleet-v4.62.0`) and **recorded osquery** evidence (`5.14.1`). No live Fleet endpoint is contacted, no osquery runtime is executed, no host filesystem or registry is scanned, and no configuration files, registry dumps, or secret strings are ever exported.

## 1. Scope and upstream pins

| Item | Pin | Primary evidence | License / Notice |
| --- | --- | --- | --- |
| Fleet | `fleet-v4.62.0` | [rest-api.md](https://github.com/fleetdm/fleet/tree/fleet-v4.62.0) | `MIT AND CC-BY-SA-4.0 (docs) AND Fleet-EE` (`selected_route: null`) |
| osquery | `5.14.1` | [specs tree](https://github.com/osquery/osquery/tree/5.14.1/specs), [schema](https://osquery.io/schema/) | `Apache-2.0 OR GPL-2.0-only` (`selected_route: null`) |
| Implementation | `collectors/osquery/system-configuration-discovery/e09_wp10_system_configuration_discovery.py` | This deliverable | `MIT` (original UAD code) |
| Fixture | `tests/fixtures/uad/fleet-osquery/system-configuration-discovery.json` | This deliverable (`#679`) | Synthetic only |
| Tests | `collectors/osquery/system-configuration-discovery/test_e09_wp10_system_configuration_discovery.py` | This deliverable | Offline stdlib pytest suite |

No upstream source from `osquery` or `fleet` is vendored (`vendored_upstream_source: false`), and license notice separation is recorded in `collectors/osquery/system-configuration-discovery/NOTICE.md`.

## 2. Phase 2 gate and passive boundary

1. **Phase 1 passive inventory gate.** Every collection request must supply `phase1_gate: {"passed": true, "opt_in_posture_discovery": true}`. Any missing, malformed, or `false` gate fails closed with `rejected_phase1_gate` before inspecting endpoints, queries, or payloads.
2. **Read-only mock surfaces only.**
   - **`fleet-mock-rest`**: only `GET` against allowlisted Observer endpoints (`/api/v1/fleet/hosts`, `/api/v1/fleet/hosts/{id}`, `/api/v1/fleet/hosts/{id}/mdm`, `/api/v1/fleet/teams`). Write methods (`POST`, `PUT`, `PATCH`, `DELETE`) fail closed with `prohibited_write`; unlisted endpoints fail with `rejected_endpoint`; secret/profile endpoints (`/api/v1/fleet/spec/enroll_secret`, `/api/v1/fleet/configuration_profiles`, `/api/v1/fleet/mdm/*/profiles`) fail closed with `rejected_forbidden_blob`.
   - **`osquery-recorded`**: only single-statement `SELECT <bare_columns> FROM <table> [LIMIT n]` (`1 <= n <= 100`) over allowlisted configuration tables (`os_version`, `uptime`, `kernel_info`, `system_info`, `pending_reboot_posture`). Comments, multi-statements, `SELECT *`, `UNION`, `JOIN`, DML/DDL, and unlisted tables fail closed with `rejected_query_shape`.
3. **No configuration files, registry dumps, or secret strings.**
   - Tables that expose raw configuration files, registry hives, plist blobs, or process environments (`file`, `registry`, `plist`, `etc_hosts`, `etc_services`, `etc_protocols`, `process_envs`, `ssh_configs`, `authorized_keys`, `shadow`, `certificates`, `curlrc`, `system_controls`) are rejected pre-replay as `rejected_forbidden_blob`.
   - Restricted columns (`hardware_serial`, `board_serial`, `identifying_number`, `uninstall_string`, `kernel_info.arguments`) are rejected pre-replay as `rejected_restricted_field`.
   - Recorded payloads are recursively scanned before extraction for forbidden keys (`config_file`, `config_blob`, `configuration_blob`, `raw_config`, `registry_dump`, `plist_dump`, `sysctl_dump`, `file_content`, `environment`, `enroll_secret`, `private_key`, `password`, `api_key`, `access_token`, etc.) and raw blob content patterns (Windows registry hive paths, XML plist headers, PEM headers, multi-line INI config dumps). Any match fails closed with `rejected_forbidden_blob` and emits zero posture fields.

## 3. Bounded safe posture fields (Capability surface)

Capability is version-, edition-, OS-, and permission-specific. Generated from `e09_wp10_system_configuration_discovery.render_capability_table()`:

<!-- BEGIN CAPABILITY TABLE -->
| field | type | surfaces | OSes | editions | permission | min version | verified at pin | catalog target |
|---|---|---|---|---|---|---|---|---|
| `os_release` | object | fleet, osquery | linux, macos, windows | free, n/a, premium | unprivileged | osquery>=5.14.1; fleet>=4.62.0 | yes | software_catalog |
| `uptime_seconds` | integer | fleet, osquery | linux, macos, windows | free, n/a, premium | unprivileged | osquery>=5.14.1; fleet>=4.62.0 | yes | none (user_data) |
| `kernel_version` | string | osquery | linux | n/a | unprivileged | osquery>=5.14.1 | yes | none (user_data) |
| `osquery_agent_version` | string | fleet | linux, macos, windows | free, premium | observer | fleet>=4.62.0 | yes | none (user_data) |
| `reboot_needed` | boolean | fleet, osquery | linux, macos, windows | free, n/a, premium | unprivileged | osquery>=5.14.1; fleet>=4.62.0 | yes | none (user_data) |
| `disk_encryption_enabled` | boolean | fleet | linux, macos, windows | free, premium | observer | fleet>=4.62.0 | yes | none (user_data) |
| `mdm_enrollment_status` | string | fleet | macos, windows | free, premium | observer | fleet>=4.62.0 | yes | none (user_data) |
| `team_posture_scope` | string | fleet | linux, macos, windows | premium | observer | fleet>=4.62.0 | yes | none (user_data) |
| `os_eol_status` | string | fleet | linux, macos, windows | free, premium | observer | fleet>=4.65.0 | no (version-gated) | none (user_data) |
| `kernel_lockdown_mode` | string | osquery | linux | n/a | unprivileged | osquery>=5.16.0 | no (version-gated) | none (user_data) |
<!-- END CAPABILITY TABLE -->

Notes on upstream scope at the pins:
- `os_version` (`specs/os_version.table`), `uptime` (`specs/uptime.table`), `kernel_info` (`specs/kernel_info.table`), and `system_info` (`specs/system_info.table`) are pinned osquery `5.14.1` tables. `reboot_needed` is mapped either from Fleet's `pending-reboot` policy (`response: "fail"` -> `true`, `"pass"` -> `false`, empty/absent -> `null`) or from an approved bounded `pending_reboot_posture` query pack projection returning only the boolean `reboot_needed` flag.
- `os_eol_status` (`min_fleet_version: 4.65.0`) and `kernel_lockdown_mode` (`min_osquery_version: 5.16.0`) are approved posture fields whose availability is **unknown/unverified** at `fleet-v4.62.0` / `osquery 5.14.1`; they stay explicitly `version_gated` until a pinned upgrade is verified.
- `project/platform-matrix.yaml` remains authoritative (`not-yet-verified` with `evidence: null`); this contract does not upgrade it.

## 4. Field-state semantics: null and denied vs disabled, and version gating

Each requested approved field resolves to an explicit `FieldPostureClaim` (`field`, `state`, `value`, `permission_declared`, `permission_granted`, `source`, `source_version`, `reason`):

| Field state | `value` | `permission_granted` | Meaning |
| --- | --- | --- | --- |
| `enabled` | `true` | `true` | Acquired with permission; posture flag is active / reboot is needed. |
| `disabled` | `false` | `true` | Acquired with permission; posture flag is explicitly off / reboot is not needed. |
| `observed` | typed value | `true` | Acquired with permission for non-boolean posture values (`os_release`, `uptime_seconds`, etc.). |
| `null` | `null` | `true` | Endpoint/query succeeded with permission, but source reported `null` or omitted the field. Never coerced to `disabled` (`false`). |
| `denied` | `null` | `false` | Acquisition denied by HTTP `403`, OS TCC / Full Disk Access / privilege failure, or insufficient declared permission. Never coerced to `disabled` or `null`. |
| `version_gated` | `null` | `false` | Approved posture field is unknown at the pinned version (`verified_at_pin: false`) or host runtime version is below `min_version`. |
| `unsupported_for_os` | `null` | `false` | Field/endpoint/table is not supported on the host OS (e.g., Fleet `/mdm` on `linux`). |
| `not_yet_verified` | `null` | `false` | Host OS has no pinned upstream verification (e.g., `freebsd`). |
| `edition_gated` | `null` | `false` | Feature requires Fleet Premium when running on `free` edition (`402 Payment Required` or edition check). |

Unapproved fields not present in `POSTURE_FIELDS` are never admitted; they are recorded by name in `dropped_fields` and cause `accepted_partial` when combined with valid fields.

## 5. Exact input contract (`system-configuration-discovery.json`)

`validate_fixture` enforces this contract fail-closed (`DiscoveryContractError` on unknown fields, wrong pins, non-synthetic data, duplicate case IDs, invalid vocabularies, or missing required replay categories):

| Field | Type | Rule |
| --- | --- | --- |
| `schema_version` | string | exactly `1.0.0` |
| `synthetic` | boolean | must be `true` |
| `pins` | object | exactly `{"fleet": "fleet-v4.62.0", "osquery": "5.14.1"}` |
| `licenses` | object | `osquery` and `fleet` entries with `selected_route: null` and `vendored_upstream_source: false` |
| `capabilities` | object | must equal `e09_wp10_system_configuration_discovery.capabilities()` verbatim |
| `cases` | array | non-empty list of unique kebab-case `id` cases covering all `REQUIRED_TAGS` |
| `cases[].kind` | string | `osquery-recorded` or `fleet-mock-rest` |
| `cases[].phase1_gate` | object | `{"passed": bool, "opt_in_posture_discovery": bool}` |
| `cases[].os` | string or null | `linux`, `macos`, `windows`, `freebsd`, or `null` |
| `cases[].edition` | string | `free`, `premium`, or `n/a` |
| `cases[].runtime_versions` | object | `{"osquery": str\|null, "fleet": str\|null}` |
| `cases[].declared_permission` | string | `unprivileged`, `observer`, `root`, `system`, or `mdm` |
| `cases[].requested_fields` | array | non-empty unique list of posture field identifiers |
| `cases[].request` | object | `{"format", "query"}` for osquery or `{"method", "path"}` for Fleet mock REST |
| `cases[].recorded` | any | synthetic recorded osquery payload or mock REST `{http_status, body}` |
| `cases[].expected` | object | exactly `{"disposition", "field_states", "dropped_fields"}` |
| `cases[].tags` | array | controlled vocabulary covering `os-release`, `reboot-needed`, `null-vs-disabled`, `permission-denied`, `version-gated`, `forbidden-blob`, `phase1-gate`, `edition-gated`, `os-gate`, `disallowed-shape` |

## 6. Expected output shape and `user_data` observation envelope

`collect(case)` returns `SystemConfigCollectionResult(case_id, source, disposition, field_states, dropped_fields, raw_projected, detail)`.

`build_observation(result, ...)` wraps observable results (`accepted`, `accepted_partial`, `accepted_empty`, `version_gated`, `os_permission_limited`) into `schemas/observations/v1.json`:
- `source_record_id`: `<source>:sysconfig:<case_id>:<16-hex digest>`
- `raw_value`: `{"source": ..., "projected": ...}` (contains only projected safe values, never forbidden blobs or restricted serials)
- `normalized_value`: `{"disposition": ..., "posture_fields": ...}` (retains explicit `enabled` / `disabled` / `null` / `denied` / `version_gated` states)
- `catalog_id` and `match_confidence`: `null` (unit posture records remain in PostgreSQL `user_data`; only normalized OS product identity in `os_release` may later link to `software_catalog`)
- `quality.state`: `observed` (`accepted`), `partial` (`accepted_partial`), or `unknown` (`accepted_empty`, `version_gated`, `os_permission_limited`)
- Refused cases (`rejected_forbidden_blob`, `rejected_phase1_gate`, `rejected_query_shape`, `rejected_restricted_field`, `prohibited_write`, `rejected_unexpected_result`) raise `DiscoveryContractError` if passed to `build_observation`.

## 7. Replay cases

Generated from `tests/fixtures/uad/fleet-osquery/system-configuration-discovery.json` via `render_case_table`:

<!-- BEGIN CASE TABLE -->
| case | kind | OS | edition | permission | expected disposition | field states |
|---|---|---|---|---|---|---|
| `osquery-os-release-linux` | osquery-recorded | linux | n/a | unprivileged | `accepted` | `os_release`=observed |
| `osquery-os-release-macos-sandbox` | osquery-recorded | macos | n/a | unprivileged | `accepted` | `os_release`=observed |
| `fleet-os-release-and-posture-disabled` | fleet-mock-rest | linux | free | observer | `accepted` | `disk_encryption_enabled`=disabled, `os_release`=observed, `osquery_agent_version`=observed, `reboot_needed`=disabled, `uptime_seconds`=observed |
| `fleet-reboot-needed-enabled` | fleet-mock-rest | linux | free | observer | `accepted` | `disk_encryption_enabled`=enabled, `reboot_needed`=enabled |
| `osquery-reboot-needed-enabled` | osquery-recorded | linux | n/a | unprivileged | `accepted` | `reboot_needed`=enabled |
| `osquery-reboot-needed-disabled` | osquery-recorded | linux | n/a | unprivileged | `accepted` | `reboot_needed`=disabled |
| `null-distinguished-from-disabled` | fleet-mock-rest | linux | free | observer | `accepted_partial` | `disk_encryption_enabled`=null, `os_release`=observed, `reboot_needed`=null |
| `null-denied-disabled-contrast` | fleet-mock-rest | macos | free | observer | `accepted_partial` | `disk_encryption_enabled`=disabled, `mdm_enrollment_status`=denied, `os_eol_status`=version_gated, `os_release`=observed, `reboot_needed`=null |
| `fleet-permission-denied-403` | fleet-mock-rest | macos | free | observer | `rejected_permission` | `mdm_enrollment_status`=denied |
| `osquery-permission-denied-tcc` | osquery-recorded | macos | n/a | unprivileged | `os_permission_limited` | `os_release`=denied |
| `version-gated-unknown-approved-field-fleet` | fleet-mock-rest | linux | free | observer | `accepted_partial` | `os_eol_status`=version_gated, `os_release`=observed |
| `version-gated-unknown-approved-field-osquery` | osquery-recorded | linux | n/a | unprivileged | `version_gated` | `kernel_lockdown_mode`=version_gated |
| `version-gated-host-runtime-below-min` | osquery-recorded | linux | n/a | unprivileged | `version_gated` | `os_release`=version_gated |
| `forbidden-raw-config-file-table` | osquery-recorded | linux | n/a | unprivileged | `rejected_forbidden_blob` | none |
| `forbidden-registry-dump-in-payload` | osquery-recorded | windows | n/a | unprivileged | `rejected_forbidden_blob` | none |
| `forbidden-config-blob-in-rest-body` | fleet-mock-rest | linux | free | observer | `rejected_forbidden_blob` | none |
| `forbidden-enroll-secret-endpoint` | fleet-mock-rest | linux | free | observer | `rejected_forbidden_blob` | none |
| `phase1-gate-failed` | fleet-mock-rest | linux | free | observer | `rejected_phase1_gate` | none |
| `phase1-opt-in-missing` | osquery-recorded | linux | n/a | unprivileged | `rejected_phase1_gate` | none |
| `edition-gated-free-teams` | fleet-mock-rest | linux | free | observer | `rejected_edition_gated` | `team_posture_scope`=edition_gated |
| `os-gate-unsupported-mdm-linux` | fleet-mock-rest | linux | free | observer | `unsupported_for_os` | `mdm_enrollment_status`=unsupported_for_os |
| `os-gate-unverified-freebsd` | osquery-recorded | freebsd | n/a | unprivileged | `not_yet_verified` | none |
| `disallowed-write-fleet-post` | fleet-mock-rest | linux | free | observer | `prohibited_write` | none |
| `disallowed-sql-wildcard` | osquery-recorded | linux | n/a | unprivileged | `rejected_query_shape` | none |
| `restricted-serial-rejected` | osquery-recorded | linux | n/a | unprivileged | `rejected_restricted_field` | none |
| `empty-osquery-result` | osquery-recorded | linux | n/a | unprivileged | `accepted_empty` | none |
| `malformed-recorded-payload` | osquery-recorded | linux | n/a | unprivileged | `rejected_unexpected_result` | none |
| `unapproved-requested-field-dropped` | fleet-mock-rest | linux | free | observer | `accepted_partial` | `os_release`=observed |
<!-- END CASE TABLE -->

## 8. Fixture digest and verification

<!-- BEGIN FIXTURE DIGEST -->
sha256: 234561c6f33ce26a5284263c04c63e3b8f7459bfdebd865574026b63068a1386
<!-- END FIXTURE DIGEST -->

Verify locally (offline, stdlib-only):

```text
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q collectors/osquery/system-configuration-discovery/
python3 -B /tmp/uad-preflight-audit.py . main
```

## 9. Deferred and unverified items

- Live osquery execution and live Fleet REST endpoints (all verification uses recorded synthetic fixtures only).
- `os_eol_status` (`fleet >= 4.65.0`) and `kernel_lockdown_mode` (`osquery >= 5.16.0`), which stay `version_gated` at the current pins.
- FreeBSD and mobile platforms (`project/platform-matrix.yaml` remains `not-yet-verified`).
- Security configuration posture (firewall/AV rules) and network configuration posture, which belong to sibling work packages (`UAD-E09-WP13`, `UAD-E09-WP12`).
