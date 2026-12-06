# User account discovery

Status: versioned contract for `UAD-E09-WP11-T01` ([#658](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/658)), parent `UAD-E09-WP11` ([#637](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/637)), task `UAD-E09-WP11-T01-ST01` ([#680](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/680)). Depends on `UAD-E09-WP04-T01` ([#651](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/651)) and `UAD-E09-WP05-T01` ([#652](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/652)).

Local-user discovery is **optional (disabled by default)** and **privacy minimized**: in default mode it classifies accounts into `system`, `service`, `regular`, and `unknown` counts without emitting names, home paths, emails, UIDs/SIDs, or account secrets unless separately scoped and approved. It runs in **Phase 2**, only after the Phase 1 passive inventory gate passes. No live osquery runtime, host scan, elevated privilege, or production Fleet endpoint is used.

Implementation: `collectors/osquery/user-account-discovery/e09_wp11_user_account_discovery.py`.
Fixture: `tests/fixtures/uad/fleet-osquery/user-account-discovery.json`.
Tests: `collectors/osquery/user-account-discovery/test_e09_wp11_user_account_discovery.py`.

## 1. Scope, pins, and license separation

| Item | Pin | Evidence |
| --- | --- | --- |
| osquery | `5.14.1` | `specs/users.table`, `osquery/tables/system/windows/users.cpp` |
| Fleet | `fleet-v4.62.0` | `docs/REST API/rest-api.md` (`GET /api/v1/fleet/hosts/{id}`), `server/authz/policy.rego` |
| Upstream license expression | `Apache-2.0 OR GPL-2.0-only` | `third-party/notices/upstream-review.md`, `collectors/osquery/osquery-integration/NOTICE.md` |
| Selected license route | `null` | `vendored_upstream_source: false` (no upstream source copied) |

## 2. Opt-in, phase, and privacy gates

1. **Opt-in gate (`opt_in`).** Default is `false`. When `opt_in` is not `true`, `collect` fails closed with `not_collected`, zero counts, and zero identifiers.
2. **Phase 1 gate (`phase1_gate_passed`).** Local-user discovery is Phase 2; when `phase1_gate_passed` is not `true`, `collect` fails closed with `not_collected`.
3. **Default privacy-minimized mode (`include_identifiers: false`).**
   - SQL queries against osquery `users` may project only classification-safe columns (`uid`, `gid`, `uid_signed`, `gid_signed`, `shell`, `type`, `is_hidden`). Requesting personal identifier columns (`username`, `description`, `directory`, `email`, `uuid`, etc.) in default mode returns `rejected_restricted_column`.
   - When recorded payloads (osquery logs, Windows hive profiles, or mock Fleet REST host objects) include personal identifier or secret fields, they are inspected in memory only when needed for category classification and **stripped before emission**. Their field names are recorded in `redacted_fields`; their values never leave the collector.
4. **Separate scoped approval (`include_identifiers: true`).**
   - Requires an explicit `scoped_approval` object with `approved: true`, `consent_owner` in `{"tenant", "device-owner"}`, non-empty `approval_id`, single-line `purpose` (>= 10 chars), and `allowed_fields` drawn strictly from `SCOPED_IDENTIFIER_COLUMNS` (`username`, `uid`, `gid`, `directory`, `uuid`).
   - Missing or invalid `scoped_approval` fails closed with `rejected_unapproved_scope`.
   - Account secret fields (`password`, `password_hash`, `passwd`, `nt_hash`, `lm_hash`, `shadow`, `secret`, `token`, `access_token`, `api_key`, `private_key`, `ssh_key`, `authorized_keys`, `credential`, `keychain_secret`) are **permanently banned** (`rejected_restricted_column`) in all modes, even with scoped approval.

## 3. Capability surface

Generated from `e09_wp11_user_account_discovery.capabilities()`:

<!-- BEGIN CAPABILITY TABLE -->
| source | surface | spec path | platforms | permission | default columns |
|---|---|---|---|---|---|
| `osquery-table` | `users` | `specs/users.table` | linux, macos, windows | unprivileged | `gid`, `gid_signed`, `is_hidden`, `shell`, `type`, `uid`, `uid_signed` |
| `windows-hive` | `ProfileList` | `osquery/tables/system/windows/users.cpp` | windows | system_or_unprivileged_read | `rid`, `type` |
| `fleet-rest` | `GET /api/v1/fleet/hosts/{id}` | `docs/REST API/rest-api.md` | linux, macos, windows | observer | `shell`, `type`, `uid` |
<!-- END CAPABILITY TABLE -->

- Deferred privileged tables (`shadow`, `processes`, `listening_ports`, `suid_bin`, `alf`) return `not_collected`.
- Mobile platforms (`ios`, `ipados`, `android`) return `unsupported_for_os`.
- Unverified OS platforms (such as `freebsd`) or missing `os` return `not-yet-verified`.

## 4. Account classification rules

Accounts are classified into `system`, `service`, `regular`, or `unknown`. Any record lacking verifiable attributes stays `unknown` (never guessed).

- **Linux (`linux`):**
  - `uid == 0` or `uid == 65534` (`nobody`) -> `system`.
  - `1 <= uid <= 99` with non-interactive shell (`/sbin/nologin`, `/usr/sbin/nologin`, `/bin/false`, `/usr/bin/false`, `/dev/null`, `/bin/sync`, `/sbin/halt`, `/sbin/shutdown`) -> `system`.
  - `100 <= uid <= 999` with non-interactive shell -> `service`.
  - `uid >= 1000` (excluding `65534`) with interactive shell (`/bin/bash`, `/bin/sh`, `/bin/zsh`, `/usr/bin/zsh`, `/bin/dash`, `/usr/bin/fish`, etc.) -> `regular`.
  - Missing `uid`, negative `uid`, missing/empty `shell`, or mismatched UID/shell pairs -> `unknown`.
- **macOS (`macos`):**
  - Effective UID in `{0, 1, -2}` or unsigned `uid == 4294967294` -> `system`.
  - `2 <= uid <= 499` with non-interactive shell -> `service`.
  - `uid >= 500` (not `4294967294`), not hidden (`is_hidden != 1`), with interactive shell -> `regular`.
  - Hidden users with missing shell or ambiguous attributes -> `unknown`.
- **Windows (`windows`):**
  - `S-1-5-18` (LocalSystem), built-in RIDs `{18, 500, 501, 503}` -> `system`.
  - `S-1-5-19` (LocalService), `S-1-5-20` (NetworkService), virtual service SID prefixes (`S-1-5-80-*`, `S-1-5-82-*`, `S-1-5-90-*`, `S-1-5-96-*`), or RIDs `{19, 20}` -> `service`.
  - Standard SID `S-1-5-21-...-<RID>` with `RID >= 1000` and non-temporary type (`local`, `roaming`, `domain`, or omitted in hive) -> `regular`.
  - `type == "temp"`, malformed SIDs, or missing/ambiguous RID & type -> `unknown`.

## 5. Input contract

`validate_fixture` enforces this exact structure fail-closed (`UserDiscoveryError` on unknown fields, unpinned versions, duplicate case IDs, invalid counts, or missing required tags):

| Field | Type | Rule |
| --- | --- | --- |
| `synthetic` | boolean | must be `true` |
| `schema_version` | string | exactly `1.0.0` |
| `pins` | object | exactly `{"osquery": "5.14.1", "fleet": "fleet-v4.62.0"}` |
| `license` | object | `expression: "Apache-2.0 OR GPL-2.0-only"`, `selected_route: null`, `vendored_upstream_source: false` |
| `capabilities` | object | must equal `capabilities()` |
| `cases` | array | non-empty; unique kebab-case `id`; must cover `system-users`, `service-users`, `regular-users`, `unknown-classification`, `redaction`, `opt-out`, `malformed-hive`, `permission-denied` |
| `cases[].source` | string | `osquery-table`, `windows-hive`, or `fleet-rest` |
| `cases[].os` | string or null | target OS (`linux`, `macos`, `windows`, `freebsd`, `ios`, etc.) |
| `cases[].opt_in` | boolean | explicit Phase 2 opt-in toggle |
| `cases[].phase1_gate_passed` | boolean | whether Phase 1 passive inventory gate passed |
| `cases[].include_identifiers` | boolean | `false` for privacy-minimized default |
| `cases[].scoped_approval` | object (optional) | required and validated when `include_identifiers: true` |
| `cases[].edition` | string | `free`, `premium`, or `n/a` |
| `cases[].request` | object | query/hive-path/REST method+path |
| `cases[].recorded` | any | recorded osquery/hive/REST payload; never executed |
| `cases[].expected` | object | exact `disposition`, `counts`, `total_accounts`, `redacted_fields`, `identifiers_emitted` |

## 6. Expected output and `user_data` observation envelope

`collect(case)` returns a `DiscoveryResult` (`case_id`, `disposition`, `source`, `os`, `surface`, `counts`, `total_accounts`, `redacted_fields`, `identifiers_emitted`, `scoped_records`, `detail`).

`build_observation(result, ...)` wraps accepted/partial/empty results into `schemas/observations/v1.json`:
- Stored strictly in `user_data` (`normalized_value.collection == "user_data"`, `record_type == "local_account_summary"`).
- `catalog_id` and `match_confidence` are always `null` (no user/device data leaks to `hardware_catalog` or `software_catalog`).
- `raw_value` retains only source/OS/surface/row_count/`redacted_fields` lineage; zero personal identifier or secret values are included anywhere in the observation.
- `quality.state` is `"observed"` when all rows classify cleanly or empty, `"partial"` when some rows are `unknown` (or truncated), and `"unknown"` when all rows are `unknown`.

## 7. Failure semantics

| Disposition | Meaning |
| --- | --- |
| `accepted` | Opted-in, policy-valid, all rows classified cleanly (`identifiers_emitted: false` in default mode) |
| `accepted_empty` | Opted-in, valid query/endpoint with zero user rows |
| `accepted_partial` | Rows classified with one or more `unknown` accounts or row-limit cap (`MAX_ROWS = 1000`) |
| `not_collected` | Opt-in disabled (`opt_in: false`), Phase 1 gate not passed, or deferred privileged table (`shadow`, `processes`, etc.) |
| `rejected_unapproved_scope` | `include_identifiers: true` without valid separate `scoped_approval` |
| `rejected_restricted_column` | Account secret column requested in any mode, or PII column requested in default mode |
| `rejected_query_shape` | SQL outside allowlist (`*`, comments, DML, `WHERE`, unlisted table, out-of-range `LIMIT`) |
| `rejected_malformed_hive` | Windows registry hive fixture missing valid header, truncated, corrupt, or non-list profiles |
| `os_permission_limited` | TCC / Full Disk Access / Windows hive `Access is denied` (checked before hive parsing) |
| `unsupported_for_os` | Surface unsupported on target OS (e.g., `windows-hive` on Linux, or mobile OS) |
| `not-yet-verified` | Unverified OS (e.g., `freebsd`) or missing OS |
| `rejected_edition_gated` | Fleet Free queried with Premium `team_id` / `/teams` surface (`402`) |
| `prohibited_write` | Fleet REST non-`GET` method or non-`/api/v1/fleet/` path |
| `rejected_auth` / `rejected_permission` / `retryable_runtime_error` / `rejected_unexpected_result` | Mock HTTP `401`, `403`, `429`/`5xx`/timeout, or unexpected payload shape |

## 8. Replay cases

Generated from `tests/fixtures/uad/fleet-osquery/user-account-discovery.json`:

<!-- BEGIN CASE TABLE -->
| case | source | OS | opt-in | expected disposition | counts (sys/svc/reg/unk) | redacted fields |
|---|---|---|---|---|---|---|
| `osquery-linux-mixed-classified` | osquery-table | linux | true | accepted | 1/1/1/0 | `description`, `directory`, `email`, `gid`, `password_hash`, `uid`, `username` |
| `osquery-macos-mixed-and-unknown` | osquery-table | macos | true | accepted_partial | 2/1/1/1 | `directory`, `uid`, `uid_signed`, `username` |
| `osquery-windows-users-classified` | osquery-table | windows | true | accepted_partial | 2/1/1/1 | `directory`, `uid`, `username` |
| `windows-hive-valid-profiles` | windows-hive | windows | true | accepted | 1/2/1/0 | `nt_hash`, `profile_image_path`, `sid`, `username` |
| `windows-hive-malformed` | windows-hive | windows | true | rejected_malformed_hive | 0/0/0/0 | none |
| `windows-hive-malformed-permission-denied` | windows-hive | windows | true | os_permission_limited | 0/0/0/0 | none |
| `osquery-permission-denied-tcc` | osquery-table | macos | true | os_permission_limited | 0/0/0/0 | none |
| `default-opt-out-disabled` | osquery-table | linux | false | not_collected | 0/0/0/0 | none |
| `phase1-gate-not-passed` | osquery-table | linux | true | not_collected | 0/0/0/0 | none |
| `unapproved-identifier-scope` | osquery-table | linux | true | rejected_unapproved_scope | 0/0/0/0 | none |
| `scoped-approval-emits-approved-only` | osquery-table | linux | true | accepted | 0/0/1/0 | `directory`, `password_hash`, `username` |
| `restricted-secret-column` | osquery-table | linux | true | rejected_restricted_column | 0/0/0/0 | none |
| `restricted-username-without-scope` | osquery-table | linux | true | rejected_restricted_column | 0/0/0/0 | none |
| `disallowed-wildcard-query` | osquery-table | linux | true | rejected_query_shape | 0/0/0/0 | none |
| `deferred-shadow-table` | osquery-table | linux | true | not_collected | 0/0/0/0 | none |
| `empty-users-result` | osquery-table | linux | true | accepted_empty | 0/0/0/0 | none |
| `unsupported-mobile-os` | osquery-table | ios | true | unsupported_for_os | 0/0/0/0 | none |
| `unverified-freebsd-os` | osquery-table | freebsd | true | not-yet-verified | 0/0/0/0 | none |
| `fleet-rest-observer-allowed` | fleet-rest | linux | true | accepted | 1/1/1/0 | `directory`, `email`, `uid`, `username` |
| `fleet-rest-edition-gated` | fleet-rest | linux | true | rejected_edition_gated | 0/0/0/0 | none |
| `fleet-rest-prohibited-write` | fleet-rest | linux | true | prohibited_write | 0/0/0/0 | none |
<!-- END CASE TABLE -->

## 9. Fixture digest and verification

<!-- BEGIN FIXTURE DIGEST -->
sha256: 68891bb97df3e18888fcd2f4136a772b6f50d386714a243ae0e56d94fb5d2b3a
<!-- END FIXTURE DIGEST -->

Reproduce offline checks with:

```text
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q collectors/osquery/user-account-discovery/
python3 -B scripts/validation/validate_artifacts.py
```
