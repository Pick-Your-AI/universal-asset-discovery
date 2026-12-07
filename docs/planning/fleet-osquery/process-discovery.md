# Process discovery

Status: versioned contract for `UAD-E09-WP08-T01` ([#655](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/655)) and `UAD-E09-WP08-T01-ST01` ([#677](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/677)). Parent `UAD-E09-WP08` ([#634](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/634)); depends on `UAD-E09-WP04-T01` ([#651](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/651)) and `UAD-E09-WP05-T01` ([#652](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/652)).

This contract limits process discovery to **separately opted-in, minimized local process counts and known product identifiers**. Credentials, command lines (`cmdline`), environment variables (`environment` / `process_envs`), owner names (`owner`, `username`, `uid`, `euid`, `gid`, `egid`), and filesystem paths (`path`, `cwd`, `root`) are never collected. All execution is Phase 2 (after the Phase 1 passive inventory gate) and replays only synthetic mock REST and recorded osquery evidence — no production endpoints, host scans, elevated privileges, or arbitrary execution.

- Implementation: `collectors/osquery/process-discovery/e09_wp08_process_discovery.py`
- Fixture: `tests/fixtures/uad/fleet-osquery/process-discovery.json`
- Tests: `collectors/osquery/process-discovery/test_e09_wp08_process_discovery.py`

## 1. Pins and license separation

| Item | Pin | Evidence |
| --- | --- | --- |
| osquery | `5.14.1` | [specs/processes.table](https://github.com/osquery/osquery/blob/5.14.1/specs/processes.table), [schema](https://osquery.io/schema/) |
| Fleet | `fleet-v4.62.0` | [REST API docs](https://github.com/fleetdm/fleet/tree/fleet-v4.62.0/docs/REST%20API/rest-api.md) |
| License expression | `Apache-2.0 OR GPL-2.0-only` | `third-party/notices/upstream-review.md` |
| Vendored upstream source | `false` (`selected_route: null`) | `collectors/osquery/process-discovery/NOTICE.md` |

No upstream osquery or Fleet source code is copied or vendored. `SELECT` and REST path rules remain independently authored in this repository.

## 2. Three-gate admission order

Every candidate replay request in `e09_wp08_process_discovery.collect` passes through three fail-closed gates before any payload is inspected:

1. **Phase 1 gate (`phase1_gate_required`)**: `request.phase1_passed` must be `true`. Phase 2 process discovery cannot run before Phase 1 passive inventory passes.
2. **Tenant & separate opt-in gate (`rejected_unapproved_tenant`, `rejected_unapproved_category`, `rejected_opt_in_required`)**:
   - `request.tenant_id` must appear in `approved_tenants`.
   - `request.collection_category` must equal `"process_discovery"`.
   - `opt_in_grants` is filtered strictly to `grant.tenant_id == request.tenant_id` (cross-tenant grants are never candidates).
   - An active, separate grant with `purpose == "process_discovery"` and `category == "process_discovery"` covering `request.device_id` (or tenant-wide `device_id: null`) is required, satisfying half-open temporal bounds `effective_at <= evaluated_at < withdrawn_at` and `evaluated_at < expires_at`. Passive inventory (`passive_discovery`) or compute grants never authorize process discovery.
3. **Version / edition / OS / permission / transport gate**:
   - `osquery_version` must equal `"5.14.1"` and (for `mock-fleet-rest`) `fleet_version` must equal `"fleet-v4.62.0"` (otherwise `not-yet-verified`).
   - `mock-fleet-rest` allows only `GET /api/v1/fleet/*`; mutating or live-query methods (`POST`, `PUT`, `PATCH`, `DELETE`) return `prohibited_write`. Team-scoped paths (`/teams` or `team_id=`) on `fleet_edition == "free"` return `rejected_edition_gated`.
   - Verified OSes are `linux`, `macos`, and `windows`. Mobile OSes (`android`, `ios`, `ipados`) return `unsupported_for_os`; unverified OSes (e.g. `freebsd`) return `not-yet-verified`.
   - `permission_scope` must be `"unprivileged"`; requests requiring `"all_users"` or `"privileged"` scope return `os_permission_limited`.
   - `recorded-osquery` SQL must be a single `SELECT name FROM processes [LIMIT n]` (`1 <= n <= 1000`). Selecting forbidden columns (`cmdline`, `path`, `cwd`, `root`, `uid`, `euid`, `gid`, `owner`, `username`, `environment`, credentials, `pid`, etc.) returns `rejected_restricted_column`. Wildcards, joins, subqueries, comments, multi-statements, or non-`processes` tables (such as `process_envs`) return `rejected_query_shape`.

## 3. Capability surface

Generated from `e09_wp08_process_discovery.capabilities()`:

<!-- BEGIN CAPABILITY TABLE -->
| capability | value |
|---|---|
| `phase` | phase_2_opt_in |
| `requires_phase1_gate` | true |
| `requires_separate_opt_in` | true |
| `collection_category` | `process_discovery` |
| `collection_target` | `user_data` |
| `osquery_pin` | `5.14.1` |
| `fleet_pin` | `fleet-v4.62.0` |
| `allowed_osquery_tables` | `processes` |
| `allowed_sql_columns` | `name` |
| `allowed_output_columns` | `process_name`, `known_product_id`, `identity_status`, `process_count` |
| `forbidden_categories` | `credentials`, `command_lines`, `environment`, `owner_names`, `paths` |
| `verified_oses` | linux, macos, windows |
| `unsupported_oses` | android, ios, ipados |
| `permission_requirement` | `unprivileged_only` |
| `fleet_rest_methods` | `GET` |
| `max_rows` | 1000 |
<!-- END CAPABILITY TABLE -->

## 4. Input contract (`process-discovery.json`)

`e09_wp08_process_discovery.validate_fixture` enforces this exact input contract and fails closed with `ProcessDiscoveryError` on unknown keys, duplicate IDs, unpinned versions, capability drift, or missing replay categories:

| Field | Type | Rule |
| --- | --- | --- |
| `schema_version` | string | exactly `1.0.0` |
| `synthetic` | boolean | must be `true` |
| `description` | string | non-empty synthetic fixture description |
| `pins` | object | exactly `{"osquery": "5.14.1", "fleet": "fleet-v4.62.0"}` |
| `license` | object | `{"expression": "Apache-2.0 OR GPL-2.0-only", "selected_route": null, "vendored_upstream_source": false}` |
| `capabilities` | object | must match `e09_wp08_process_discovery.capabilities()` |
| `approved_tenants` | array | non-empty list of unique synthetic tenant IDs |
| `opt_in_grants` | array | non-empty list of `{grant_id, tenant_id, purpose, category, status, effective_at, withdrawn_at, expires_at, device_id}` |
| `known_products` | object | must match `KNOWN_PROCESS_PRODUCTS` |
| `cases` | array | non-empty list of unique kebab-case `id` cases covering all required tags |
| `cases[].kind` | string | `recorded-osquery` or `mock-fleet-rest` |
| `cases[].request` | object | `{tenant_id, device_id, collection_category, phase1_passed, evaluated_at, os, permission_scope, query}` + optional `{osquery_version, fleet_version, fleet_edition}` |
| `cases[].recorded` | any | synthetic recorded osquery or mock REST payload; never executed |
| `cases[].expected` | object | `{disposition, observation_count, columns, dropped_columns, rows}` with `observation_count == len(rows)` |
| `cases[].tags` | array | controlled tags covering `allowed`, `secret-arguments`, `unknown-identity`, `unapproved-tenant`, `unapproved-category`, `phase1-gate`, `opt-in-gate`, `disallowed-query`, `prohibited-write`, `edition-gate`, `os-gate`, `permission-denied`, `empty`, `malformed` |

## 5. Expected output shape and `user_data` boundary

`collect` returns a `ProcessCollectionResult` with:

- `case_id`: kebab-case case identifier
- `disposition`: one of `DISPOSITIONS` (Section 6)
- `columns`: `("process_name", "known_product_id", "identity_status", "process_count")` when rows or an empty set are accepted, else `()`
- `rows`: tuple of minimized aggregate objects containing **only** those four keys, sorted by `process_name` and capped at `MAX_ROWS` (1000)
- `dropped_columns`: sorted tuple of stripped column **names** (never values) removed from the raw/mock payload
- `observation_count`: `len(rows)` (`0` for any refusal or empty result)
- `detail`: sanitized human-readable disposition reason

Minimization and identity rules:

1. **Secret/forbidden field stripping**: If an approved query or mock REST endpoint returns extra fields (`cmdline`, `environment`, `owner`, `path`, `uid`, `pid`, etc.), every field outside `{name, process_name, count, process_count}` is dropped before aggregation; only its field name is recorded in `dropped_columns`, emitting `accepted_partial`.
2. **Process name validation**: `process_name` must match `^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$` (no `/`, `\`, whitespace, or embedded arguments); path-like names fail closed as `rejected_unexpected_result`.
3. **No guessing on unknown identity**: `known_product_id` is resolved strictly by exact lookup in `KNOWN_PROCESS_PRODUCTS`. Unrecognized processes keep `known_product_id: null` and `identity_status: "unknown"` and are never heuristically guessed.
4. **Observation envelope (`user_data`)**: `build_observation` wraps each minimized aggregate row in `schemas/observations/v1.json` with `collection_target: "user_data"`, `catalog_id: null`, `match_confidence: null`, and `quality.state` set to `"observed"` or `"partial"`. Refused or empty results raise `ProcessDiscoveryError` if passed to `build_observation`.

## 6. Failure and gate dispositions

| Disposition | Meaning | Observations emitted |
| --- | --- | --- |
| `accepted` | All gates passed; only allowed columns/counts present | `>= 1` |
| `accepted_partial` | All gates passed; restricted/extra columns stripped or rows capped | `>= 1` |
| `accepted_empty` | All gates passed; runtime returned zero rows | `0` |
| `phase1_gate_required` | Phase 1 passive inventory gate has not passed | `0` |
| `rejected_unapproved_tenant` | Tenant not in `approved_tenants` | `0` |
| `rejected_unapproved_category` | `collection_category` is not `process_discovery` | `0` |
| `rejected_opt_in_required` | Missing, withdrawn, expired, or non-matching-purpose opt-in grant | `0` |
| `prohibited_write` | Non-GET method on Fleet Observer REST boundary | `0` |
| `rejected_edition_gated` | Fleet Premium surface requested on Fleet Free | `0` |
| `unsupported_for_os` | Mobile OS or absent osquery table | `0` |
| `not-yet-verified` | Unverified OS or unpinned osquery/Fleet version | `0` |
| `os_permission_limited` | Elevated permission scope or OS/TCC permission denial | `0` |
| `rejected_restricted_column` | SQL selects restricted column (`cmdline`, `path`, `uid`, `environment`, etc.) | `0` |
| `rejected_query_shape` | SQL/REST shape outside allowlist (wildcard, `process_envs`, write SQL, etc.) | `0` |
| `rejected_unexpected_result` | Malformed payload, invalid count, or path-like `process_name` | `0` |
| `retryable_runtime_error` | Timeout or deadline exceeded | `0` |

## 7. Replay cases

Generated from `tests/fixtures/uad/fleet-osquery/process-discovery.json`:

<!-- BEGIN CASE TABLE -->
| case | kind | OS | tenant | category | expected disposition | observations | dropped columns |
|---|---|---|---|---|---|---|---|
| `approved-recorded-osquery-aggregates` | recorded-osquery | linux | `tenant-approved-example` | `process_discovery` | `accepted` | 2 | none |
| `approved-mock-rest-aggregates` | mock-fleet-rest | macos | `tenant-approved-example` | `process_discovery` | `accepted` | 2 | none |
| `unknown-process-not-guessed` | recorded-osquery | windows | `tenant-approved-example` | `process_discovery` | `accepted` | 3 | none |
| `secret-arguments-stripped-rest` | mock-fleet-rest | linux | `tenant-approved-example` | `process_discovery` | `accepted_partial` | 2 | `cmdline`, `environment`, `owner`, `path`, `uid` |
| `secret-arguments-stripped-osquery` | recorded-osquery | linux | `tenant-approved-example` | `process_discovery` | `accepted_partial` | 1 | `cmdline`, `environment`, `owner`, `path`, `pid` |
| `empty-process-result` | recorded-osquery | linux | `tenant-approved-example` | `process_discovery` | `accepted_empty` | 0 | none |
| `phase1-gate-not-satisfied` | recorded-osquery | linux | `tenant-approved-example` | `process_discovery` | `phase1_gate_required` | 0 | none |
| `unapproved-tenant` | recorded-osquery | linux | `tenant-unapproved-example` | `process_discovery` | `rejected_unapproved_tenant` | 0 | none |
| `cross-tenant-grant-isolated` | recorded-osquery | linux | `tenant-second-example` | `process_discovery` | `rejected_opt_in_required` | 0 | none |
| `unapproved-collection-category` | recorded-osquery | linux | `tenant-approved-example` | `process_environment` | `rejected_unapproved_category` | 0 | none |
| `inventory-grant-insufficient` | recorded-osquery | linux | `tenant-inventory-only-example` | `process_discovery` | `rejected_opt_in_required` | 0 | none |
| `withdrawn-opt-in-boundary` | recorded-osquery | linux | `tenant-approved-example` | `process_discovery` | `rejected_opt_in_required` | 0 | none |
| `disallowed-cmdline-query` | recorded-osquery | linux | `tenant-approved-example` | `process_discovery` | `rejected_restricted_column` | 0 | none |
| `disallowed-owner-path-query` | recorded-osquery | linux | `tenant-approved-example` | `process_discovery` | `rejected_restricted_column` | 0 | none |
| `disallowed-env-table` | recorded-osquery | linux | `tenant-approved-example` | `process_discovery` | `rejected_query_shape` | 0 | none |
| `disallowed-wildcard-query` | recorded-osquery | linux | `tenant-approved-example` | `process_discovery` | `rejected_query_shape` | 0 | none |
| `prohibited-fleet-write-endpoint` | mock-fleet-rest | linux | `tenant-approved-example` | `process_discovery` | `prohibited_write` | 0 | none |
| `fleet-edition-gated-free` | mock-fleet-rest | linux | `tenant-approved-example` | `process_discovery` | `rejected_edition_gated` | 0 | none |
| `unsupported-mobile-os` | recorded-osquery | ios | `tenant-approved-example` | `process_discovery` | `unsupported_for_os` | 0 | none |
| `unverified-os-freebsd` | recorded-osquery | freebsd | `tenant-approved-example` | `process_discovery` | `not-yet-verified` | 0 | none |
| `unprivileged-scope-exceeded` | recorded-osquery | macos | `tenant-approved-example` | `process_discovery` | `os_permission_limited` | 0 | none |
| `runtime-permission-denied` | recorded-osquery | macos | `tenant-approved-example` | `process_discovery` | `os_permission_limited` | 0 | none |
| `malformed-path-in-name` | recorded-osquery | linux | `tenant-approved-example` | `process_discovery` | `rejected_unexpected_result` | 0 | none |
<!-- END CASE TABLE -->

## 8. Fixture digest and verification

<!-- BEGIN FIXTURE DIGEST -->
sha256: 904338748353d5f4f73bba09a7d830429629924e192906bfa040ec4bc4e3bce7
<!-- END FIXTURE DIGEST -->

Reproduce locally:

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q collectors/osquery/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
python3 -B /tmp/uad-preflight-audit.py <worktree> <base_sha>
```

## 9. References

- osquery 5.14.1: https://github.com/osquery/osquery/tree/5.14.1
- Fleet `fleet-v4.62.0`: https://github.com/fleetdm/fleet/tree/fleet-v4.62.0
- Repository contracts: `docs/architecture/three-collections.md`, `docs/adrs/0002-passive-source-contract.md`, `schemas/observations/v1.json`, `docs/planning/fleet-osquery/osquery-integration.md`, `docs/planning/fleet-osquery/query-pack-architecture.md`.
