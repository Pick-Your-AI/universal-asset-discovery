# Security configuration discovery

Status: versioned contract for `UAD-E09-WP13-T01` ([#660](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/660)) and fixture subtask `UAD-E09-WP13-T01-ST01` ([#682](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/682)). Parent `UAD-E09-WP13` ([#639](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/639)); builds on `UAD-E09-WP04-T01` ([#651](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/651)) and `UAD-E09-WP05-T01` ([#652](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/652)).

This deliverable is **Phase 2**, gated behind the **Phase 1 passive inventory gate** and an explicit security discovery opt-in (`ADR 0002`). It reads only explicitly approved defensive posture signals (firewall, disk encryption, Gatekeeper, SIP, antivirus posture) from synthetic **mock Fleet REST** responses (`fleet-v4.62.0`) and **recorded osquery** evidence (`5.14.1`). No live Fleet endpoint is contacted, no osquery runtime is executed, no host is scanned, no credentials or secrets are collected, and no exploit checks or vulnerability verification are performed.

## 1. Scope and upstream pins

| Item | Pin | Primary evidence | License / Notice |
| --- | --- | --- | --- |
| Fleet | `fleet-v4.62.0` | [rest-api.md](https://github.com/fleetdm/fleet/tree/fleet-v4.62.0) | `MIT AND CC-BY-SA-4.0 (docs) AND Fleet-EE` (`selected_route: null`) |
| osquery | `5.14.1` | [specs tree](https://github.com/osquery/osquery/tree/5.14.1/specs), [schema](https://osquery.io/schema/) | `Apache-2.0 OR GPL-2.0-only` (`selected_route: null`) |
| Implementation | `collectors/osquery/security-configuration-discovery/e09_wp13_security_configuration_discovery.py` | This deliverable | `MIT` (original UAD code) |
| Fixture | `tests/fixtures/uad/fleet-osquery/security-configuration-discovery.json` | This deliverable (`#682`) | Synthetic only |
| Tests | `collectors/osquery/security-configuration-discovery/test_e09_wp13_security_configuration_discovery.py` | This deliverable | Offline stdlib pytest suite |

No upstream source from `osquery` or `fleet` is vendored (`vendored_upstream_source: false`), and license notice separation is recorded in `collectors/osquery/security-configuration-discovery/NOTICE.md`.

## 2. Phase 2 gate, passive boundary, and signal-only scope

1. **Phase 1 passive inventory gate.** Every request must supply `phase1_gate: {"passed": true, "opt_in_security_discovery": true}`. Any missing, malformed, or `false` gate fails closed with `rejected_phase1_gate` before inspecting endpoints, queries, or payloads.
2. **Read-only mock surfaces only.**
   - **`fleet-mock-rest`**: only `GET` against allowlisted Observer endpoints (`/api/v1/fleet/hosts`, `/api/v1/fleet/hosts/{id}`, `/api/v1/fleet/teams`). Write methods (`POST`, `PUT`, `PATCH`, `DELETE`) fail closed with `prohibited_write`; unlisted endpoints fail with `rejected_endpoint`; secret/profile endpoints (`/api/v1/fleet/spec/enroll_secret`, `/api/v1/fleet/configuration_profiles`, `/api/v1/fleet/mdm/*/profiles`) fail closed with `rejected_forbidden_blob`.
   - **`osquery-recorded`**: only single-statement `SELECT <bare_columns> FROM <table> [LIMIT n]` (`1 <= n <= 100`) over allowlisted security posture tables (`alf`, `gatekeeper`, `sip_config`, `disk_encryption`, `iptables`, `windows_security_center`, `bitlocker_info`). Comments, multi-statements, `SELECT *`, `UNION`, `JOIN`, DML/DDL, and unlisted tables fail closed with `rejected_query_shape`.
3. **No credentials, secrets, exploit checks, or vulnerability verification.**
   - Tables that expose credentials, certificates, keys, or raw config files (`certificates`, `shadow`, `keychain_items`, `authorized_keys`, `ssh_configs`, `process_envs`, `file`, `registry`, `plist`, `etc_hosts`, `curlrc`, `system_controls`) fail closed pre-replay as `rejected_forbidden_blob`.
   - Restricted columns (`recovery_key`, `persistent_volume_id`, `device_id`, `remediation_path`, `uid`, `user_uuid`, `uuid`, `src_ip`, `dst_ip`, `src_mask`, `dst_mask`, `hardware_serial`, `board_serial`) fail closed pre-replay as `rejected_restricted_field`.
   - Compliance roll-ups and active security checks (`device_compliance`, `compliance_status`, `compliance_verdict`, `overall_compliance`, `exploit_check`, `exploit_probe`, `vulnerability_verification`, `cve_check`, `cve_verification`, `pentest_probe`) are rejected pre-replay and in payload scans as `rejected_forbidden_scope`.
   - Recorded payloads are recursively scanned before extraction for forbidden secret/blob keys (`recovery_key`, `encryption_key`, `filevault_key`, `bitlocker_recovery_key`, `password`, `private_key`, `enroll_secret`, `api_key`, `access_token`, etc.) and raw blob content patterns. Any match fails closed and emits zero posture signals.
4. **Never equate one signal to device compliance.**
   - Output is strictly **signal-only**: `signal_only: true` and `compliance_verdict: null` on every result and observation envelope. A positive `firewall_enabled` or `disk_encryption_enabled` signal never implies overall device compliance, and a `false` signal reports only that single signal's observed posture value.

## 3. Bounded defensive posture signals (Capability surface)

Capability is version-, edition-, OS-, and permission-specific. Generated from `e09_wp13_security_configuration_discovery.render_capability_table()`:

<!-- BEGIN CAPABILITY TABLE -->
| signal | type | surfaces | OSes | editions | permission | min version | verified at pin |
|---|---|---|---|---|---|---|---|
| `firewall_enabled` | boolean | fleet, osquery | linux, macos, windows | free, n/a, premium | fleet(default=observer); osquery(linux=root, macos=unprivileged, windows=unprivileged) | osquery>=5.14.1; fleet>=4.62.0 | yes |
| `disk_encryption_enabled` | boolean | fleet, osquery | linux, macos, windows | free, n/a, premium | fleet(default=observer); osquery(linux=root, macos=unprivileged, windows=system) | osquery>=5.14.1; fleet>=4.62.0 | yes |
| `gatekeeper_enabled` | boolean | fleet, osquery | macos | free, n/a, premium | fleet(macos=observer); osquery(macos=unprivileged) | osquery>=5.14.1; fleet>=4.62.0 | yes |
| `sip_enabled` | boolean | fleet, osquery | macos | free, n/a, premium | fleet(macos=observer); osquery(macos=unprivileged) | osquery>=5.14.1; fleet>=4.62.0 | yes |
| `antivirus_enabled` | boolean | fleet, osquery | windows | free, n/a, premium | fleet(windows=observer); osquery(windows=unprivileged) | osquery>=5.14.1; fleet>=4.62.0 | yes |
| `team_security_policy_scope` | string | fleet | linux, macos, windows | premium | fleet(default=observer) | fleet>=4.62.0 | yes |
| `secure_boot_verified` | boolean | fleet, osquery | linux, macos, windows | free, n/a, premium | fleet(default=observer); osquery(default=unprivileged) | osquery>=5.16.0; fleet>=4.65.0 | no (version-gated) |
<!-- END CAPABILITY TABLE -->

Notes on upstream scope at the pins:
- `alf` (`specs/darwin/alf.table`), `gatekeeper` (`specs/darwin/gatekeeper.table`), `sip_config` (`specs/darwin/sip_config.table`), `disk_encryption` (`specs/posix/disk_encryption.table`), `iptables` (`specs/linux/iptables.table`), `windows_security_center` (`specs/windows/windows_security_center.table`), and `bitlocker_info` (`specs/windows/bitlocker_info.table`) are pinned osquery `5.14.1` specs.
- `iptables` on Linux and `disk_encryption` on Linux require `root`; `bitlocker_info` on Windows requires `system`. Declaring `unprivileged` for those surfaces yields `state: "denied"` (`os_permission_limited`) rather than fabricating `false`.
- `windows_security_center` is unavailable on Windows Server editions (`no such table: windows_security_center` -> `missing_table`, `state: "unknown"`).
- `secure_boot_verified` (`min_osquery_version: 5.16.0`, `min_fleet_version: 4.65.0`) is unverified at the current pins (`verified_at_pin: false`) and resolves to `state: "unknown"` (`version_gated`).
- `project/platform-matrix.yaml` remains authoritative (`not-yet-verified` with `evidence: null`); this contract does not upgrade it.

## 4. Three-state signal semantics and observed time

Every evaluated signal resolves to a `SecuritySignalClaim` (`signal`, `state`, `value`, `observed_at`, `permission_declared`, `permission_granted`, `source`, `source_version`, `reason`):

| `state` | `value` | `observed_at` | Meaning |
| --- | --- | --- | --- |
| `supported` | `true`, `false`, or typed string | required ISO-8601 UTC | Acquired with permission from a validated surface. Both positive (`true`) and disabled (`false`) defensive posture flags have `state: "supported"`. |
| `unknown` | `null` | required ISO-8601 UTC | Missing table (`no such table`), unavailable/null/empty source result, OS-unsupported table, unverified OS (`freebsd`), edition-gated (`402`), or version-gated signal. Never coerced to `false`. |
| `denied` | `null` | required ISO-8601 UTC | Acquisition blocked by insufficient declared permission, TCC / `Operation not permitted` / `Access is denied`, or Fleet HTTP `403`. Never coerced to `false` or `unknown`. |

Unapproved signal names not in `SECURITY_SIGNALS` are dropped into `dropped_signals` and produce `accepted_partial` when paired with valid signals.

## 5. Exact input contract (`security-configuration-discovery.json`)

`validate_fixture` enforces this contract fail-closed (`SecurityDiscoveryContractError` on unknown fields, wrong pins, non-synthetic data, duplicate case IDs, missing/naive `observed_at`, invalid state vocabularies, or missing required replay categories):

| Field | Type | Rule |
| --- | --- | --- |
| `schema_version` | string | exactly `1.0.0` |
| `synthetic` | boolean | must be `true` |
| `pins` | object | exactly `{"fleet": "fleet-v4.62.0", "osquery": "5.14.1"}` |
| `licenses` | object | `osquery` and `fleet` entries with `selected_route: null` and `vendored_upstream_source: false` |
| `capabilities` | object | must equal `e09_wp13_security_configuration_discovery.capabilities()` verbatim |
| `cases` | array | non-empty list of unique kebab-case `id` cases covering all `REQUIRED_TAGS` |
| `cases[].kind` | string | `osquery-recorded` or `fleet-mock-rest` |
| `cases[].phase1_gate` | object | `{"passed": bool, "opt_in_security_discovery": bool}` |
| `cases[].os` | string or null | `linux`, `macos`, `windows`, `freebsd`, or `null` |
| `cases[].edition` | string | `free`, `premium`, or `n/a` |
| `cases[].runtime_versions` | object | `{"osquery": str\|null, "fleet": str\|null}` |
| `cases[].declared_permission` | string | `unprivileged`, `observer`, `root`, `system`, or `mdm` |
| `cases[].observed_at` | string | timezone-aware ISO-8601 timestamp matching every expected signal claim |
| `cases[].requested_signals` | array | non-empty unique list of requested signal identifiers |
| `cases[].request` | object | `{"format", "query"}` for osquery or `{"method", "path"}` for Fleet mock REST |
| `cases[].recorded` | any | synthetic recorded osquery payload or mock REST `{http_status, body}` |
| `cases[].expected` | object | exactly `{"disposition", "signal_states", "dropped_signals"}` |
| `cases[].tags` | array | controlled vocabulary covering `linux-positive`, `macos-positive`, `windows-positive`, `missing-table`, `signal-false`, `unavailable`, `permission-denied`, `phase1-gate`, `forbidden-secret`, `forbidden-scope`, `version-gated`, `edition-gated`, `os-gate`, `disallowed-shape` |

## 6. Expected output shape and `user_data` observation envelope

`collect(case)` returns `SecurityConfigCollectionResult(case_id, source, disposition, observed_at, signal_only=True, compliance_verdict=None, signal_states, dropped_signals, raw_projected, detail)`.

`build_observation(result, ...)` wraps observable results (`accepted`, `accepted_partial`, `accepted_empty`, `unavailable`, `missing_table`, `version_gated`, `unsupported_for_os`, `not_yet_verified`, `os_permission_limited`, `rejected_permission`, `rejected_edition_gated`) into `schemas/observations/v1.json`:
- `source_record_id`: `<source>:secconfig:<case_id>:<16-hex digest>`
- `observed_at`: preserved verbatim from `result.observed_at`
- `raw_value`: `{"source": ..., "observed_at": ..., "projected": ...}` (contains only projected safe signal fields, never forbidden secrets, keys, or restricted identifiers)
- `normalized_value`: `{"disposition": ..., "signal_only": true, "compliance_verdict": null, "security_signals": ...}`
- `catalog_id` and `match_confidence`: `null` (unit posture signals stay strictly in PostgreSQL `user_data`, never `hardware_catalog` or `software_catalog`)
- `quality.state`: `observed` (all signals `supported` and none dropped), `partial` (mix of `supported` with `unknown`/`denied` or dropped signals), or `unknown` (no `supported` signals)
- Refused cases (`rejected_phase1_gate`, `rejected_forbidden_blob`, `rejected_forbidden_scope`, `rejected_query_shape`, `rejected_restricted_field`, `prohibited_write`, `rejected_endpoint`, `rejected_auth`, `rejected_unexpected_result`, `retryable_*`) raise `SecurityDiscoveryContractError` if passed to `build_observation`.

## 7. Replay cases

Generated from `tests/fixtures/uad/fleet-osquery/security-configuration-discovery.json` via `render_case_table`:

<!-- BEGIN CASE TABLE -->
| case | kind | OS | permission | observed_at | expected disposition | signal states |
|---|---|---|---|---|---|---|
| `linux-firewall-positive` | osquery-recorded | linux | root | `2026-12-06T12:00:00Z` | `accepted` | `firewall_enabled`=supported(True) |
| `linux-disk-encryption-positive` | osquery-recorded | linux | root | `2026-12-06T12:00:00Z` | `accepted` | `disk_encryption_enabled`=supported(True) |
| `macos-alf-firewall-positive` | osquery-recorded | macos | unprivileged | `2026-12-06T12:00:00Z` | `accepted` | `firewall_enabled`=supported(True) |
| `macos-gatekeeper-positive` | osquery-recorded | macos | unprivileged | `2026-12-06T12:00:00Z` | `accepted` | `gatekeeper_enabled`=supported(True) |
| `macos-sip-positive` | osquery-recorded | macos | unprivileged | `2026-12-06T12:00:00Z` | `accepted` | `sip_enabled`=supported(True) |
| `macos-filevault-positive` | osquery-recorded | macos | unprivileged | `2026-12-06T12:00:00Z` | `accepted` | `disk_encryption_enabled`=supported(True) |
| `windows-wsc-firewall-antivirus-positive` | osquery-recorded | windows | unprivileged | `2026-12-06T12:00:00Z` | `accepted` | `antivirus_enabled`=supported(True), `firewall_enabled`=supported(True) |
| `windows-bitlocker-positive` | osquery-recorded | windows | system | `2026-12-06T12:00:00Z` | `accepted` | `disk_encryption_enabled`=supported(True) |
| `fleet-host-signals-positive` | fleet-mock-rest | linux | observer | `2026-12-06T12:00:00Z` | `accepted` | `disk_encryption_enabled`=supported(True), `firewall_enabled`=supported(True) |
| `linux-disk-encryption-false` | osquery-recorded | linux | root | `2026-12-06T12:00:00Z` | `accepted` | `disk_encryption_enabled`=supported(False) |
| `macos-alf-firewall-false` | osquery-recorded | macos | unprivileged | `2026-12-06T12:00:00Z` | `accepted` | `firewall_enabled`=supported(False) |
| `windows-wsc-firewall-false` | osquery-recorded | windows | unprivileged | `2026-12-06T12:00:00Z` | `accepted` | `firewall_enabled`=supported(False) |
| `fleet-disk-encryption-false` | fleet-mock-rest | macos | observer | `2026-12-06T12:00:00Z` | `accepted` | `disk_encryption_enabled`=supported(False) |
| `windows-missing-table-wsc` | osquery-recorded | windows | unprivileged | `2026-12-06T12:00:00Z` | `missing_table` | `antivirus_enabled`=unknown(None), `firewall_enabled`=unknown(None) |
| `linux-missing-table-disk-encryption` | osquery-recorded | linux | root | `2026-12-06T12:00:00Z` | `missing_table` | `disk_encryption_enabled`=unknown(None) |
| `windows-unsupported-table-alf` | osquery-recorded | windows | unprivileged | `2026-12-06T12:00:00Z` | `unsupported_for_os` | `firewall_enabled`=unknown(None) |
| `fleet-signal-unavailable-null` | fleet-mock-rest | linux | observer | `2026-12-06T12:00:00Z` | `unavailable` | `disk_encryption_enabled`=unknown(None), `firewall_enabled`=unknown(None) |
| `windows-wsc-unavailable-na` | osquery-recorded | windows | unprivileged | `2026-12-06T12:00:00Z` | `unavailable` | `firewall_enabled`=unknown(None) |
| `osquery-empty-rows-unavailable` | osquery-recorded | macos | unprivileged | `2026-12-06T12:00:00Z` | `accepted_empty` | `gatekeeper_enabled`=unknown(None) |
| `linux-iptables-permission-denied` | osquery-recorded | linux | unprivileged | `2026-12-06T12:00:00Z` | `os_permission_limited` | `firewall_enabled`=denied(None) |
| `macos-tcc-permission-denied` | osquery-recorded | macos | unprivileged | `2026-12-06T12:00:00Z` | `os_permission_limited` | `disk_encryption_enabled`=denied(None) |
| `fleet-permission-denied-403` | fleet-mock-rest | macos | observer | `2026-12-06T12:00:00Z` | `rejected_permission` | `disk_encryption_enabled`=denied(None) |
| `mixed-supported-unknown-partial` | fleet-mock-rest | macos | observer | `2026-12-06T12:00:00Z` | `accepted_partial` | `disk_encryption_enabled`=supported(False), `firewall_enabled`=unknown(None), `secure_boot_verified`=unknown(None), `team_security_policy_scope`=unknown(None) |
| `version-gated-above-pin` | osquery-recorded | macos | unprivileged | `2026-12-06T12:00:00Z` | `version_gated` | `secure_boot_verified`=unknown(None) |
| `edition-gated-free-teams` | fleet-mock-rest | linux | observer | `2026-12-06T12:00:00Z` | `rejected_edition_gated` | `team_security_policy_scope`=unknown(None) |
| `os-gate-unverified-freebsd` | osquery-recorded | freebsd | unprivileged | `2026-12-06T12:00:00Z` | `not_yet_verified` | `firewall_enabled`=unknown(None) |
| `phase1-gate-not-passed` | fleet-mock-rest | linux | observer | `2026-12-06T12:00:00Z` | `rejected_phase1_gate` | none |
| `phase1-security-opt-in-false` | osquery-recorded | macos | unprivileged | `2026-12-06T12:00:00Z` | `rejected_phase1_gate` | none |
| `forbidden-secret-certificates-table` | osquery-recorded | linux | unprivileged | `2026-12-06T12:00:00Z` | `rejected_forbidden_blob` | none |
| `forbidden-recovery-key-in-payload` | fleet-mock-rest | macos | observer | `2026-12-06T12:00:00Z` | `rejected_forbidden_blob` | none |
| `forbidden-compliance-verdict-scope` | fleet-mock-rest | linux | observer | `2026-12-06T12:00:00Z` | `rejected_forbidden_scope` | none |
| `forbidden-exploit-check-scope` | osquery-recorded | linux | root | `2026-12-06T12:00:00Z` | `rejected_forbidden_scope` | none |
| `disallowed-sql-wildcard` | osquery-recorded | macos | unprivileged | `2026-12-06T12:00:00Z` | `rejected_query_shape` | none |
| `prohibited-write-fleet-post` | fleet-mock-rest | linux | observer | `2026-12-06T12:00:00Z` | `prohibited_write` | none |
| `restricted-bitlocker-recovery-key-column` | osquery-recorded | windows | system | `2026-12-06T12:00:00Z` | `rejected_restricted_field` | none |
| `malformed-recorded-payload` | osquery-recorded | linux | root | `2026-12-06T12:00:00Z` | `rejected_unexpected_result` | none |
| `unapproved-signal-dropped` | fleet-mock-rest | linux | observer | `2026-12-06T12:00:00Z` | `accepted_partial` | `disk_encryption_enabled`=supported(True) |
| `fleet-policy-firewall-false` | fleet-mock-rest | linux | observer | `2026-12-06T12:00:00Z` | `accepted` | `firewall_enabled`=supported(False) |
| `version-gated-host-runtime-below-min` | osquery-recorded | macos | unprivileged | `2026-12-06T12:00:00Z` | `version_gated` | `firewall_enabled`=unknown(None) |
<!-- END CASE TABLE -->

## 8. Fixture digest and verification

<!-- BEGIN FIXTURE DIGEST -->
sha256: 7f738efb1d0e4f2fb2ea2ffd914c5aa8750a9b123d695c79beee7616e664ccc6
<!-- END FIXTURE DIGEST -->

Offline verification:

```text
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q collectors/osquery/security-configuration-discovery/
```

## 9. Deferred scope

- Credentials, encryption recovery keys, certificates, and secrets (permanently prohibited).
- Exploit checks, CVE verification, and device compliance roll-up verdicts (permanently prohibited; signal-only output only).
- System configuration posture (`UAD-E09-WP10`), user account classification (`UAD-E09-WP11`), and network configuration discovery (`UAD-E09-WP12`), which belong to sibling work packages.
