# Fleet server integration

Status: versioned Phase 2 connector boundary and synthetic contract replay,
gated behind the Phase 1 passive inventory assessment (#606). No live Fleet
endpoint is contacted, no host is enrolled or scanned, no privilege is
requested, and no arbitrary command or SQL is executed. Every interaction uses
mock REST responses and recorded osquery evidence only.

## 1. Scope and pins

| Item | Pin | Evidence |
| --- | --- | --- |
| Fleet | `fleet-v4.62.0` (`0105dc68e6d702a911db54f99206d0dfff8f0d3f`) | [Fleet REST API](https://fleetdm.com/docs/api/rest-api), `docs/planning/fleet-osquery/fleet-architecture-assessment.md` |
| osquery (recorded evidence) | `5.14.1` | [osquery specs](https://github.com/osquery/osquery/tree/5.14.1/specs), `docs/planning/fleet-osquery/osquery-integration.md` |
| License terms | `MIT AND CC-BY-SA-4.0 AND Fleet-EE-Proprietary` | `third-party/notices/upstream-review.md`, `collectors/fleet/fleet-server-integration/NOTICE.md` |
| Connector implementation | `collectors/fleet/fleet-server-integration` | This deliverable (`UAD-E09-WP02-T01`) |
| Replay fixture | `tests/fixtures/uad/fleet-osquery/fleet-server-integration.json` | This deliverable (`UAD-E09-WP02-T01-ST01`) |

No upstream Fleet or osquery source is copied or vendored into this
connector (`SELECTED_LICENSE_ROUTE = None`, `VENDORS_UPSTREAM_SOURCE = False`).
A server version outside `4.62.0` fails closed as `not-yet-verified`.

## 2. Connector boundary and fail-closed controls

`e09_wp02_fleet_server_policy` enforces every boundary check before any mock or
HTTP transport call is attempted:

- **Phase 1 gate & tenant approval.** `passive_inventory_gate_passed` and
  `tenant_approved` must both be `true`. Compute participation remains
  strictly separate (ADR 0002).
- **HTTPS and TLS verification.** `base_url` must use `https://` with no
  userinfo, query, path, or fragment; `tls_verify` must be `true`. Self-signed
  or untrusted certificates fail closed with `rejected_tls_error` on the first
  attempt (no TLS bypass, no retry).
- **Operator-supplied DNS/config.** `base_url` host must be an
  operator-supplied DNS hostname (`operator_dns_resolved: true`). Raw IP
  literals and `localhost` are rejected pre-wire as
  `rejected_insecure_transport`.
- **Read-only credentials & identity.** Credentials are supplied at runtime by
  a provider and fail closed pre-wire as `rejected_credentials_missing` when
  empty or absent. During the synthetic handshake (`GET /api/v1/fleet/version`
  and `GET /api/v1/fleet/me`), the identity must carry `api_only: true` and a
  read-only role (`observer` or `observer_plus`). Any write role (`admin`,
  `maintainer`, `gitops`) fails closed as `rejected_non_readonly_identity`.
- **Organization and team scope.** The server-reported `org_id` must match
  the operator-configured `org_id`, and team-filtered reads must stay within
  the token's `allowed_team_ids`. Mismatches fail closed as
  `rejected_org_scope`.
- **Zero enqueue, install, or enrollment writes.** Non-`GET` methods,
  enrollment secret reads (`GET /api/v1/fleet/spec/enroll_secret`), live-query
  runs, script runs, host lock/wipe, and software installs fail closed pre-wire
  as `prohibited_write` with zero transport requests.
- **Bounded retries.** Only `429` (honoring integer `retry-after <= 300s`),
  `500..599`, and transient timeouts are retried, bounded by
  `max_retries <= 3`. Auth (`401`), edition (`402`), permission (`403`), TLS,
  and pre-wire denials are never retried.
- **Redacted health events.** Every execution emits a JSON-serializable
  `HealthEvent` with `redacted: true`. Bearer tokens, secret key/value
  assignments, long hex serials, `hardware_serial`, `board_serial`,
  `primary_ip`, and `primary_mac` are scrubbed to `[REDACTED]`.

## 3. Approved capability surface

Generated from `e09_wp02_fleet_server_integration.render_boundary_table()`:

<!-- BEGIN BOUNDARY TABLE -->
| id | method | path | editions | host OS | permission | phase | gates |
|---|---|---|---|---|---|---|---|
| `fleet-version` | `GET` | `/api/v1/fleet/version` | free, premium | any | observer | handshake | none |
| `fleet-me` | `GET` | `/api/v1/fleet/me` | free, premium | any | observer | handshake | none |
| `fleet-hosts-list` | `GET` | `/api/v1/fleet/hosts` | free, premium | any | observer | inventory | none |
| `fleet-hosts-count` | `GET` | `/api/v1/fleet/hosts/count` | free, premium | any | observer | inventory | none |
| `fleet-host-detail` | `GET` | `/api/v1/fleet/hosts/{id}` | free, premium | any | observer | inventory | none |
| `fleet-host-mdm` | `GET` | `/api/v1/fleet/hosts/{id}/mdm` | free, premium | macos, windows | observer | inventory | os:macos, os:windows, mdm-required |
| `fleet-software-titles` | `GET` | `/api/v1/fleet/software/titles` | free, premium | any | observer | inventory | experimental |
| `fleet-software-versions` | `GET` | `/api/v1/fleet/software/versions` | free, premium | any | observer | inventory | none |
| `fleet-labels-list` | `GET` | `/api/v1/fleet/labels` | free, premium | any | observer | inventory | none |
| `fleet-labels-hosts` | `GET` | `/api/v1/fleet/labels/{id}/hosts` | free, premium | any | observer | inventory | none |
| `fleet-teams-list` | `GET` | `/api/v1/fleet/teams` | premium | any | observer | inventory | edition:premium |
<!-- END BOUNDARY TABLE -->

## 4. Input contract

`e09_wp02_fleet_server_integration.validate_fixture` validates
`tests/fixtures/uad/fleet-osquery/fleet-server-integration.json` and fails
closed with `IntegrationError` on unknown fields, version drift, or missing
coverage categories:

| Field | Type | Rule |
| --- | --- | --- |
| `schema_version` | string | exactly `1.0.0` |
| `fleet` | object | exact pins: `pin` (`fleet-v4.62.0`), `commit`, `docs_url`, `osquery_pin` (`5.14.1`) |
| `license` | object | `selected_route: null`, `vendored_upstream_source: false` |
| `connector_boundary` | object | `https_only: true`, `tls_verify_required: true`, `read_only: true`, `allow_enrollment_or_writes: false` |
| `cases` | array | non-empty; unique kebab-case `id` |
| `cases[].config` | object | tenant/org ID, operator HTTPS origin, DNS/TLS flags, Phase 1 gate flag, bounded retry settings |
| `cases[].credentials` | object | `{"token": <synthetic placeholder or null>}` |
| `cases[].operations` | array | non-empty list of `{method, path, query?}` requests |
| `cases[].responses` | object | scripted mock REST responses/faults keyed by `METHOD path?sorted-query` |
| `cases[].recorded_osquery` | object (optional) | recorded allowlisted osquery table rows (`system_info` or `cpu_info`) |
| `cases[].expected` | object | `disposition`, `handshake_disposition`, `server_version`, `edition`, `requests_made`, `attempts`, `health_status`, `record_count`, `dropped_fields` |
| `cases[].tags` | array | must cover `healthy-read`, `tls-failure`, `wrong-org-scope`, `credentials-missing`, `prohibited-write`, `bounded-retry`, and `redacted-health` |

## 5. Expected output shape and three-collection separation

`FleetServerConnector.execute` returns a `ConnectorResult` containing:

- `case_id`, `disposition`, `handshake_disposition`, `server_version`,
  `edition`, `capabilities` (per-operation support map), `requests_made`,
  `attempts`, `retry_waits_seconds`, `records`, `dropped_fields`,
  `health_event`, and `detail`.
- Unit-specific host and recorded osquery observations are tagged
  `collection_target: "user_data"` and wrapped by `build_observations` into
  `schemas/observations/v1.json` envelopes (`catalog_id: null`,
  `match_confidence: null`, `source_record_id: "fleet:<kind>:<id>"`).
  Software version metadata is separated under `software_catalog`, while
  `hardware_catalog` remains distinct.
- Omitted, null, and empty fields retain explicit `field_status` entries
  (`present`, `empty`, `null`, `omitted`) rather than being fabricated.

## 6. Replay cases

Generated from `fleet-server-integration.json`:

<!-- BEGIN CASE TABLE -->
| case | operations | expected disposition | handshake | attempts | health status |
|---|---|---|---|---|---|
| `healthy-read` | `GET /api/v1/fleet/hosts/count`, `GET /api/v1/fleet/hosts` | `accepted` | `accepted` | 4 | `healthy` |
| `healthy-read-recorded-osquery-redacted` | `GET /api/v1/fleet/hosts` | `accepted_partial` | `accepted` | 3 | `degraded` |
| `healthy-read-empty-hosts` | `GET /api/v1/fleet/hosts` | `accepted_empty` | `accepted` | 3 | `healthy` |
| `tls-failure` | `GET /api/v1/fleet/hosts` | `rejected_tls_error` | `rejected_tls_error` | 1 | `error` |
| `insecure-http-rejected` | `GET /api/v1/fleet/hosts` | `rejected_insecure_transport` | `none` | 0 | `denied` |
| `tls-verify-disabled-rejected` | `GET /api/v1/fleet/hosts` | `rejected_insecure_transport` | `none` | 0 | `denied` |
| `raw-ip-endpoint-rejected` | `GET /api/v1/fleet/hosts` | `rejected_insecure_transport` | `none` | 0 | `denied` |
| `credentials-missing` | `GET /api/v1/fleet/hosts` | `rejected_credentials_missing` | `none` | 0 | `denied` |
| `wrong-org-scope` | `GET /api/v1/fleet/hosts` | `rejected_org_scope` | `rejected_org_scope` | 2 | `denied` |
| `wrong-team-scope` | `GET /api/v1/fleet/hosts` | `rejected_org_scope` | `accepted` | 2 | `denied` |
| `non-readonly-identity-rejected` | `GET /api/v1/fleet/hosts` | `rejected_non_readonly_identity` | `rejected_non_readonly_identity` | 2 | `denied` |
| `auth-rejected-401` | `GET /api/v1/fleet/hosts` | `rejected_auth` | `rejected_auth` | 2 | `denied` |
| `prohibited-enroll-host` | `POST /api/v1/fleet/enrollment_profiles/automatic` | `prohibited_write` | `none` | 0 | `denied` |
| `prohibited-install-and-enqueue` | `POST /api/v1/fleet/queries/1/run` | `prohibited_write` | `none` | 0 | `denied` |
| `prohibited-enroll-secret-get` | `GET /api/v1/fleet/spec/enroll_secret` | `prohibited_write` | `none` | 0 | `denied` |
| `edition-gated-teams-free` | `GET /api/v1/fleet/teams` | `rejected_edition_gated` | `accepted` | 3 | `denied` |
| `permission-denied-403` | `GET /api/v1/fleet/hosts/999` | `rejected_permission` | `accepted` | 3 | `denied` |
| `unverified-server-version` | `GET /api/v1/fleet/hosts` | `not-yet-verified` | `not-yet-verified` | 2 | `error` |
| `bounded-retry-recovered` | `GET /api/v1/fleet/hosts` | `accepted` | `accepted` | 5 | `healthy` |
| `bounded-retry-exhausted` | `GET /api/v1/fleet/hosts` | `retryable_upstream_error` | `accepted` | 5 | `error` |
| `phase1-gate-not-passed` | `GET /api/v1/fleet/hosts` | `rejected_gate_not_met` | `none` | 0 | `denied` |
<!-- END CASE TABLE -->

## 7. Failure semantics

| Disposition | Trigger | Behavior |
| --- | --- | --- |
| `accepted` | Handshake + read succeeded with bounded records | Emit projected records and healthy event |
| `accepted_empty` | Read returned `[]` | Valid empty state; never infer host deletion |
| `accepted_partial` | Sensitive/restricted fields scrubbed or dropped | Emit allowed fields only; record dropped keys |
| `rejected_tls_error` | TLS verification / certificate fault | Fail closed immediately; no retry |
| `rejected_insecure_transport` | Non-HTTPS, `tls_verify=false`, or raw IP/missing DNS | Refuse pre-wire; zero requests |
| `rejected_credentials_missing` | Missing or blank bearer token | Refuse pre-wire; zero requests |
| `rejected_non_readonly_identity` | `api_only != true` or role outside `observer`/`observer_plus` | Abort handshake; zero inventory reads |
| `rejected_org_scope` | Organization or team ID outside operator/token scope | Fail closed; zero unauthorized reads |
| `prohibited_write` | Non-`GET` or enroll/install/enqueue/secret path | Refuse pre-wire; zero requests |
| `rejected_auth` | HTTP `401` | Stop immediately; no retry |
| `rejected_edition_gated` | HTTP `402` or Premium-only parameter on Free | Stop that read; no retry |
| `rejected_permission` | HTTP `403` | Stop that read; no retry |
| `not-yet-verified` | Server version outside pinned `4.62.0` | Do not claim support; halt before reads |
| `retryable_rate_limited` | HTTP `429` exceeding retry budget or `retry-after` cap | Stop at bound; preserve redacted detail |
| `retryable_upstream_error` | HTTP `5xx` or timeout exceeding `max_retries` | Stop at bound; preserve redacted detail |
| `rejected_gate_not_met` | Phase 1 passive inventory gate not passed | Refuse pre-wire; zero requests |

## 8. Fixture digest and verification

<!-- BEGIN FIXTURE DIGEST -->
sha256: 4e67b26503686be20649ffb9a4892ee252a16f2f4d822f8351563d09fee81a1a
<!-- END FIXTURE DIGEST -->

Verify locally (offline):

```text
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q collectors/fleet/fleet-server-integration/
python3 -B scripts/validation/validate_artifacts.py
python3 -B /tmp/uad-preflight-audit.py <worktree> <base_sha>
```
