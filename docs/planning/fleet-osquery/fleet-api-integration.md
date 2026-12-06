# Fleet API integration

Status: Phase 2 bounded read-only Fleet API client and recorded contract
replay, gated behind the Phase 1 passive inventory assessment (`#606`) and the
server connector boundary (`#607`). No live Fleet endpoint is contacted, no host
is enrolled or scanned, no privilege is requested, and no arbitrary command or
SQL is executed. Every interaction uses mock REST responses and recorded
osquery evidence only.

## 1. Scope and pins

| Item | Pin | Evidence |
| --- | --- | --- |
| Fleet | `fleet-v4.62.0` (`0105dc68e6d702a911db54f99206d0dfff8f0d3f`) | [Fleet REST API](https://fleetdm.com/docs/api/rest-api), `docs/planning/fleet-osquery/fleet-architecture-assessment.md` |
| osquery (recorded evidence) | `5.14.1` | [osquery specs](https://github.com/osquery/osquery/tree/5.14.1/specs), `docs/planning/fleet-osquery/osquery-integration.md` |
| License terms | `MIT AND CC-BY-SA-4.0 AND Fleet-EE-Proprietary` | `third-party/notices/upstream-review.md`, `collectors/fleet/fleet-api-integration/NOTICE.md` |
| Client implementation | `collectors/fleet/fleet-api-integration` | This deliverable (`UAD-E09-WP03-T01`) |
| Replay fixture | `tests/fixtures/uad/fleet-osquery/fleet-api-integration.json` | This deliverable (`UAD-E09-WP03-T01-ST01`) |

No upstream Fleet or osquery source is copied or vendored into this client
(`SELECTED_LICENSE_ROUTE = None`, `VENDORS_UPSTREAM_SOURCE = False`). Server
versions outside pinned `4.62.0` fail closed as `not-yet-verified`.

## 2. Client boundary, pagination, and typed error/retry controls

`e09_wp03_fleet_api_integration_policy` and `e09_wp03_fleet_api_integration`
enforce the following controls:

- **Phase 1 gate & tenant/org/team scope.** `passive_inventory_gate_passed` and
  `tenant_approved` must be `true`. `tenant_id` and `org_id` are required on
  `OperatorConfig` and verified against `/api/v1/fleet/me` and response metadata;
  team-scoped tokens and `allowed_team_ids` restrict `team_id` query parameters
  and returned host/team records. Any mismatch fails closed with
  `ScopeMismatchError` (`rejected_org_scope`).
- **HTTPS, TLS, and read-only Observer identity.** `base_url` must be an
  operator-supplied DNS `https://` origin with `tls_verify: true`. Credentials
  must be non-empty (`rejected_credentials_missing`), and `/me` must confirm
  `api_only: true` with `observer` or `observer_plus`.
- **Bounded pagination & single page consumption.** Supports `page`/`per_page`
  (`per_page <= 500`) and cursor (`after`/`meta.next_cursor`) pagination up to
  `max_pages <= 100` and `max_records <= 50000`. Each recorded page key is
  consumed at most once (`pages_consumed`). Duplicate or non-advancing cursors
  fail closed immediately as `CursorLoopError` (`rejected_duplicate_cursor`)
  without issuing a duplicate request. Empty first pages return `accepted_empty`
  without inferring deletion; empty trailing pages terminate pagination cleanly.
- **Redirected and write endpoints never used.** HTTP `301`/`302`/`303`/`307`/`308`
  and `redirect` faults fail closed immediately as `RedirectProhibitedError`
  (`rejected_redirect`) without following `Location`. Non-`GET` methods and
  write/enroll/install/live-query/script/secret paths fail closed pre-wire as
  `PrewireBoundaryError` (`prohibited_write`) with zero transport requests.
- **Typed error and retry semantics.** Only `429` (`RateLimitError`, honoring
  integer `retry-after <= 300s`), `5xx`, and `timeout` (`UpstreamTransientError`)
  are retried up to `max_retries <= 3`. `401` (`AuthError`), `402`
  (`EditionGatedError`), `403` (`ForbiddenError`), `3xx` (`RedirectProhibitedError`),
  scope mismatches (`ScopeMismatchError`), duplicate cursors (`CursorLoopError`),
  TLS faults (`TlsVerificationError`), and pre-wire denials are never retried.
- **Partial failures & upstream field compatibility.** Secondary-operation or
  mid-pagination non-security failures after prior records were collected
  preserve collected records and record typed error entries in
  `partial_failures` (`accepted_partial` / `degraded`). Incompatible optional
  field types are never coerced: they are quarantined with
  `field_status[field] = "incompatible"` and reported in `incompatible_fields`
  and `partial_failures` (`UpstreamCompatibilityError`), while incompatible
  required identity/structural fields fail closed as
  `rejected_incompatible_field`.
- **No tokens in results.** Bearer tokens, secret assignments, serials, and raw
  network addresses are scrubbed from `records`, `partial_failures`,
  `health_event`, `detail`, and observation envelopes.

## 3. Approved capability surface

Generated from `e09_wp03_fleet_api_integration.render_boundary_table()`:

<!-- BEGIN BOUNDARY TABLE -->
| id | method | path | editions | host OS | permission | pagination | phase | gates |
|---|---|---|---|---|---|---|---|---|
| `fleet-version` | `GET` | `/api/v1/fleet/version` | free, premium | any | observer | none | handshake | none |
| `fleet-me` | `GET` | `/api/v1/fleet/me` | free, premium | any | observer | none | handshake | none |
| `fleet-hosts-list` | `GET` | `/api/v1/fleet/hosts` | free, premium | any | observer | cursor_or_page | inventory | none |
| `fleet-hosts-count` | `GET` | `/api/v1/fleet/hosts/count` | free, premium | any | observer | none | inventory | none |
| `fleet-host-detail` | `GET` | `/api/v1/fleet/hosts/{id}` | free, premium | any | observer | none | inventory | none |
| `fleet-host-mdm` | `GET` | `/api/v1/fleet/hosts/{id}/mdm` | free, premium | macos, windows | observer | none | inventory | os:macos, os:windows, mdm-required |
| `fleet-software-titles` | `GET` | `/api/v1/fleet/software/titles` | free, premium | any | observer | cursor_or_page | inventory | experimental |
| `fleet-software-versions` | `GET` | `/api/v1/fleet/software/versions` | free, premium | any | observer | cursor_or_page | inventory | none |
| `fleet-labels-list` | `GET` | `/api/v1/fleet/labels` | free, premium | any | observer | page | inventory | none |
| `fleet-labels-hosts` | `GET` | `/api/v1/fleet/labels/{id}/hosts` | free, premium | any | observer | cursor_or_page | inventory | none |
| `fleet-teams-list` | `GET` | `/api/v1/fleet/teams` | premium | any | observer | page | inventory | edition:premium |
<!-- END BOUNDARY TABLE -->

## 4. Input contract

`e09_wp03_fleet_api_integration.validate_fixture` validates
`tests/fixtures/uad/fleet-osquery/fleet-api-integration.json` and fails closed
with `IntegrationError` on unknown fields, version drift, invalid boundaries,
or missing replay coverage tags:

| Field | Type | Rule |
| --- | --- | --- |
| `schema_version` | string | exactly `1.0.0` |
| `fleet` | object | exact pins: `pin` (`fleet-v4.62.0`), `commit`, `docs_url`, `osquery_pin` (`5.14.1`) |
| `license` | object | `selected_route: null`, `vendored_upstream_source: false` |
| `client_boundary` | object | `https_only: true`, `tls_verify_required: true`, `read_only: true`, `allow_writes: false`, `follow_redirects: false`, `consume_pages_once: true` |
| `cases` | array | non-empty; unique kebab-case `id` |
| `cases[].config` | object | tenant/org/team scope, operator HTTPS origin, DNS/TLS flags, Phase 1 gate flag, bounded retry & pagination ceilings |
| `cases[].credentials` | object | `{"token": <synthetic placeholder or null>}` |
| `cases[].operations` | array | non-empty list of `{method, path, query?, paginate?, host_os?}` requests |
| `cases[].responses` | object | scripted mock REST responses/faults keyed by `METHOD path?sorted-query` |
| `cases[].recorded_osquery` | object (optional) | recorded allowlisted osquery table rows (`system_info`, `cpu_info`, `deb_packages`, `rpm_packages`, `apps`, `programs`) |
| `cases[].expected` | object | `disposition`, `handshake_disposition`, `error_type`, `retryable`, `server_version`, `edition`, `requests_made`, `pages_consumed`, `attempts`, `health_status`, `record_count`, `partial_failure_count`, `incompatible_field_count`, `dropped_fields` |
| `cases[].tags` | array | must cover `paginated-read`, `empty-pages`, `duplicate-cursor`, `scope-mismatch`, `auth-401`, `permission-403`, `rate-limit-429`, `incompatible-field`, `redirect-rejected`, `prohibited-write`, `partial-failure`, and `redacted-tokens` |

## 5. Expected output shape and three-collection separation

`FleetApiClient.execute` returns a `ConnectorResult` containing:

- `case_id`, `disposition`, `handshake_disposition`, `error_type`, `retryable`,
  `server_version`, `edition`, `capabilities`, `requests_made`,
  `pages_consumed`, `attempts`, `retry_waits_seconds`, `records`,
  `partial_failures`, `incompatible_fields`, `dropped_fields`, `health_event`,
  and `detail`.
- Unit-specific host, team, label, MDM, and recorded osquery records carry
  `collection_target: "user_data"` and wrap via `build_observations` into
  `schemas/observations/v1.json` envelopes (`catalog_id: null`,
  `match_confidence: null`, `source_record_id: "fleet:<kind>:<id>"`).
- Software title and version records carry `collection_target: "software_catalog"`
  and remain separated from `user_data` and `hardware_catalog`.
- Omitted, null, empty, and incompatible fields retain explicit `field_status`
  entries (`present`, `empty`, `null`, `omitted`, `incompatible`).

## 6. Replay cases

Generated from `fleet-api-integration.json`:

<!-- BEGIN CASE TABLE -->
| case | operations | expected disposition | error type | pages consumed | health status |
|---|---|---|---|---|---|
| `paginated-hosts-read` | `GET /api/v1/fleet/hosts/count`, `GET /api/v1/fleet/hosts` | `accepted` | `none` | 3 | `healthy` |
| `paginated-software-cursor` | `GET /api/v1/fleet/software/versions` | `accepted` | `none` | 2 | `healthy` |
| `empty-first-page` | `GET /api/v1/fleet/hosts` | `accepted_empty` | `none` | 1 | `healthy` |
| `empty-trailing-page` | `GET /api/v1/fleet/hosts` | `accepted` | `none` | 2 | `healthy` |
| `duplicate-cursor-rejected` | `GET /api/v1/fleet/software/versions` | `rejected_duplicate_cursor` | `CursorLoopError` | 2 | `error` |
| `scope-mismatch-org` | `GET /api/v1/fleet/hosts` | `rejected_org_scope` | `ScopeMismatchError` | 0 | `denied` |
| `scope-mismatch-team` | `GET /api/v1/fleet/hosts` | `rejected_org_scope` | `ScopeMismatchError` | 0 | `denied` |
| `scope-mismatch-tenant` | `GET /api/v1/fleet/hosts` | `rejected_org_scope` | `ScopeMismatchError` | 0 | `denied` |
| `auth-401-rejected` | `GET /api/v1/fleet/hosts` | `rejected_auth` | `AuthError` | 0 | `denied` |
| `permission-403-rejected` | `GET /api/v1/fleet/hosts/999` | `rejected_permission` | `ForbiddenError` | 1 | `denied` |
| `rate-limit-429-recovered` | `GET /api/v1/fleet/hosts` | `accepted` | `none` | 1 | `healthy` |
| `rate-limit-429-exhausted` | `GET /api/v1/fleet/hosts` | `retryable_rate_limited` | `RateLimitError` | 1 | `error` |
| `upstream-incompatible-field-partial` | `GET /api/v1/fleet/hosts` | `accepted_partial` | `UpstreamCompatibilityError` | 1 | `degraded` |
| `upstream-incompatible-field-rejected` | `GET /api/v1/fleet/hosts` | `rejected_incompatible_field` | `UpstreamCompatibilityError` | 1 | `error` |
| `partial-failure-multi-op` | `GET /api/v1/fleet/hosts`, `GET /api/v1/fleet/software/versions` | `accepted_partial` | `ForbiddenError` | 2 | `degraded` |
| `partial-failure-mid-pagination` | `GET /api/v1/fleet/hosts` | `accepted_partial` | `UpstreamTransientError` | 2 | `degraded` |
| `redirect-302-rejected` | `GET /api/v1/fleet/hosts` | `rejected_redirect` | `RedirectProhibitedError` | 1 | `error` |
| `prohibited-write-post` | `POST /api/v1/fleet/queries/1/run` | `prohibited_write` | `PrewireBoundaryError` | 0 | `denied` |
| `prohibited-enroll-secret` | `GET /api/v1/fleet/spec/enroll_secret` | `prohibited_write` | `PrewireBoundaryError` | 0 | `denied` |
| `redacted-tokens-and-osquery` | `GET /api/v1/fleet/hosts`, `GET /api/v1/fleet/hosts/10/mdm` | `accepted_partial` | `ForbiddenError` | 2 | `degraded` |
| `phase1-gate-not-passed` | `GET /api/v1/fleet/hosts` | `rejected_gate_not_met` | `PrewireBoundaryError` | 0 | `denied` |
| `edition-gated-teams-free` | `GET /api/v1/fleet/teams` | `rejected_edition_gated` | `EditionGatedError` | 1 | `denied` |
| `os-gated-mdm-linux` | `GET /api/v1/fleet/hosts/1/mdm` | `rejected_not_approved` | `PrewireBoundaryError` | 0 | `denied` |
| `unverified-server-version` | `GET /api/v1/fleet/hosts` | `not-yet-verified` | `PrewireBoundaryError` | 0 | `error` |
| `credentials-missing` | `GET /api/v1/fleet/hosts` | `rejected_credentials_missing` | `PrewireBoundaryError` | 0 | `denied` |
<!-- END CASE TABLE -->

## 7. Failure semantics

| Disposition | Error type | Retryable | Behavior |
| --- | --- | --- | --- |
| `accepted` | `none` | no | All pages consumed once; emit projected records and healthy event |
| `accepted_empty` | `none` | no | Read returned `[]`; valid empty state without inferring deletion |
| `accepted_partial` | `ForbiddenError` / `UpstreamTransientError` / `UpstreamCompatibilityError` | no | Preserve valid records; report dropped keys, incompatible fields, and partial failures |
| `rejected_duplicate_cursor` | `CursorLoopError` | no | Stop immediately on repeated cursor; never re-request cursor |
| `rejected_org_scope` | `ScopeMismatchError` | no | Tenant, org, or team scope mismatch; zero unauthorized reads |
| `rejected_auth` | `AuthError` | no | HTTP `401`; stop immediately, no retry |
| `rejected_permission` | `ForbiddenError` | no | HTTP `403`; stop that operation, no retry |
| `rejected_edition_gated` | `EditionGatedError` | no | HTTP `402` or Premium parameter on Free; no retry |
| `rejected_redirect` | `RedirectProhibitedError` | no | HTTP `3xx` or redirect fault; refuse without following `Location` |
| `rejected_incompatible_field` | `UpstreamCompatibilityError` | no | Required structural or identity field incompatible with pinned contract |
| `prohibited_write` | `PrewireBoundaryError` | no | Non-`GET` or write/enroll/install/secret path refused pre-wire |
| `rejected_gate_not_met` | `PrewireBoundaryError` | no | Phase 1 passive inventory gate not passed; zero requests |
| `rejected_not_approved` | `PrewireBoundaryError` | no | Tenant unapproved or OS/path outside approved surface; zero requests |
| `rejected_credentials_missing` | `PrewireBoundaryError` | no | Missing or blank bearer token; zero requests |
| `not-yet-verified` | `PrewireBoundaryError` | no | Server version outside pinned `4.62.0` or unverified host OS |
| `retryable_rate_limited` | `RateLimitError` | yes | HTTP `429` exceeding `max_retries` or `retry-after` cap |
| `retryable_upstream_error` | `UpstreamTransientError` | yes | HTTP `5xx` or timeout exceeding `max_retries` |

## 8. Fixture digest and verification

<!-- BEGIN FIXTURE DIGEST -->
sha256: 5714871d0f4f36fbbeb32fd550ea7d5db25f99180adb28409077280836e49cd3
<!-- END FIXTURE DIGEST -->

Verify locally (offline):

```text
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q collectors/fleet/fleet-api-integration/
python3 -B scripts/validation/validate_artifacts.py
python3 -B /tmp/uad-preflight-audit.py <worktree> <base_sha>
```
