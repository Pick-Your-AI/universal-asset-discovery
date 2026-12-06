# Fleet device identity mapping

Status: Phase 2 Fleet instance/team/host installation identity mapping and
recorded contract replay (`UAD-E09-WP16-T01` / `#663`, subtask
`UAD-E09-WP16-T01-ST01` / `#685`), gated behind the Phase 1 passive inventory
assessment (`#606`), the Fleet API client (`#650`), and the E07 authorized
enrollment and device UUID contracts (`UAD-E07-WP04-T01` / `#498`,
`UAD-E07-WP06-T01` / `#500`, `UAD-E02-WP06-T01` / `#243`).

No live Fleet endpoint is contacted, no host is enrolled or scanned, no
privilege is requested, and no arbitrary command or SQL is executed. Every
interaction uses mock REST responses and recorded osquery evidence only.

## 1. Scope and pins

| Item | Pin / Reference | Evidence |
| --- | --- | --- |
| Fleet | `fleet-v4.62.0` (`0105dc68e6d702a911db54f99206d0dfff8f0d3f`) | [Fleet REST API](https://fleetdm.com/docs/api/rest-api), `docs/planning/fleet-osquery/fleet-architecture-assessment.md` |
| osquery (recorded evidence) | `5.14.1` | [osquery specs](https://github.com/osquery/osquery/tree/5.14.1/specs), `docs/planning/fleet-osquery/osquery-integration.md` |
| License terms | `MIT AND CC-BY-SA-4.0 AND Fleet-EE-Proprietary` | `third-party/notices/upstream-review.md`, `collectors/fleet/fleet-device-identity-mapping/NOTICE.md` |
| E07 Enrollment Gate | `UAD-E07-WP04-T01` (`#498`) | `docs/planning/tenant-device/device-enrollment.md`, `schemas/user-data/device-enrollment/` |
| E07 Device UUID Gate | `UAD-E07-WP06-T01` (`#500`) | `docs/planning/tenant-device/device-uuid-generation.md`, `schemas/user-data/device-uuid-generation/` |
| E02 Identity Registry | `UAD-E02-WP06-T01` (`#243`) | `packages/uad_identity/README.md` |
| Implementation | `collectors/fleet/fleet-device-identity-mapping` | `e09_wp16_fleet_device_identity_mapping_policy.py`, `e09_wp16_fleet_device_identity_mapping.py` |
| Replay fixture | `tests/fixtures/uad/fleet-osquery/fleet-device-identity-mapping.json` | This deliverable (`UAD-E09-WP16-T01-ST01`) |

No upstream Fleet or osquery source code is copied or vendored
(`SELECTED_LICENSE_ROUTE = None`, `VENDORS_UPSTREAM_SOURCE = False`). Server
versions outside pinned `4.62.0` fail closed as `not-yet-verified`.

## 2. Identity mapping boundary and fail-closed controls

`e09_wp16_fleet_device_identity_mapping_policy` and
`e09_wp16_fleet_device_identity_mapping` enforce the following guarantees:

- **Phase 1 gate & tenant approval.** `passive_inventory_gate_passed` and
  `tenant_approved` must both be `true`, and `tenant_id` must be a valid
  lowercase UUID. Compute participation remains strictly separate (`ADR 0002`).
- **Never trust hostname or hardware serial alone.** `allow_hostname_alone` and
  `allow_serial_alone` are permanently `false`. Any payload or request trying to
  match by `hostname`, `computer_name`, `hardware_serial`, `board_serial`,
  `primary_mac`, or `primary_ip` without a verified binding or authorized E07
  enrollment fails closed as `rejected_unverified_signal`
  (`UntrustedIdentitySignalError`).
- **Scoped Fleet installation tokens.** Each Fleet installation coordinate
  `(fleet_instance_id, team_id, host_id, installation_id)` is bound per
  `tenant_id` using an opaque HMAC-SHA256 token (`scoped_installation_token`).
  Identical numeric `team_id` and `host_id` values across multiple Fleet
  servers or multiple teams never collide.
- **Preexisting approved links survive refresh.** Active approved bindings
  matching `(tenant_id, fleet_instance_id, team_id, host_id, installation_id)`
  preserve their existing `device_uuid` (`preserved_approved_link`), even when
  `hostname`, `os_version`, or unverified hardware fields change during refresh.
- **Deleted/re-enrolled hosts & recycled host IDs do not collapse.** Retired or
  deleted bindings stop resolving. If Fleet recycles a numeric `host_id` for a
  new `installation_id` without authorized E07 enrollment, mapping fails closed
  as `rejected_unresolved_binding` (`UnresolvedBindingError`). With a valid E07
  re-enrollment, a brand-new server-issued opaque UUID v4 is allocated
  (`re_enrolled_new_uuid`) with optional `re_enrollment_of` audit lineage; it
  never collapses onto the retired UUID.
- **E07 authorized enrollment gate.** New enrollments validate:
  1. `enrollment.tenant_id == mapping_config.tenant_id` (`TenantMismatchError` on drift).
  2. `approver_role` in `{"owner", "admin"}` and `approval_revoked` is `false`.
  3. `collector_type == "fleet"` and `collector_version == "fleet-v4.62.0"`.
  4. `preview_categories` non-empty and equal to `accepted_categories`.
  5. Marker lifetime `1..900` seconds (`issued_at <= now < expires_at`).
  6. Single-use marker validated via `sha256:` digest against `used_markers`.
  7. Collision-checked opaque UUID issuance (`MAX_UUID_ATTEMPTS = 8`).
- **Strict tenant isolation.** Cross-tenant `/me` responses, bindings owned by
  another tenant, and cross-tenant enrollments fail closed as
  `rejected_tenant_mismatch` (`TenantMismatchError`) without disclosing the
  foreign `device_uuid`.
- **HTTPS, TLS, read-only Observer, and capability gates.** Enforces clean
  `https://` operator DNS origins with `tls_verify: true`, non-empty runtime
  tokens, `api_only: true` with `observer` / `observer_plus`, zero writes or
  `enroll_secret` reads (`prohibited_write`), Fleet Premium gating for
  `team_id` / `/teams` (`rejected_edition_gated`), and osquery `5.14.1`
  OS-specific table gating (`not-yet-verified` on unsupported OS tables).
- **Redaction and three-collection separation.** Tokens, enrollment markers,
  `node_key`, `enroll_secret`, `hardware_serial`, `board_serial`, `primary_ip`,
  and `primary_mac` are scrubbed from health events, details, and emitted
  observation payloads. Verified mappings belong strictly to `user_data` and
  never write into `hardware_catalog` or `software_catalog`.

## 3. Approved capability surface

Generated from `e09_wp16_fleet_device_identity_mapping.render_boundary_table()`:

<!-- BEGIN BOUNDARY TABLE -->
| id | method | path | editions | host OS | permission | phase | gates |
|---|---|---|---|---|---|---|---|
| `fleet-version` | `GET` | `/api/v1/fleet/version` | free, premium | any | observer | handshake | none |
| `fleet-me` | `GET` | `/api/v1/fleet/me` | free, premium | any | observer | handshake | none |
| `fleet-hosts-list` | `GET` | `/api/v1/fleet/hosts` | free, premium | any | observer | inventory | phase1-passive-gate, e07-enrollment-or-binding |
| `fleet-hosts-team-filter` | `GET` | `/api/v1/fleet/hosts?team_id={team_id}` | premium | any | observer | inventory | edition:premium, team-scope |
| `fleet-host-detail` | `GET` | `/api/v1/fleet/hosts/{id}` | free, premium | any | observer | inventory | phase1-passive-gate, e07-enrollment-or-binding |
| `fleet-teams-list` | `GET` | `/api/v1/fleet/teams` | premium | any | observer | inventory | edition:premium |
| `fleet-host-mdm` | `GET` | `/api/v1/fleet/hosts/{id}/mdm` | free, premium | macos, windows | observer | inventory | os:macos, os:windows, mdm-required |
<!-- END BOUNDARY TABLE -->

## 4. Input contract

`e09_wp16_fleet_device_identity_mapping.validate_fixture` validates
`tests/fixtures/uad/fleet-osquery/fleet-device-identity-mapping.json` and fails
closed with `IdentityFixtureError` on unknown fields, version drift, unsafe
identity boundary overrides, or missing replay coverage tags:

| Field | Type | Rule |
| --- | --- | --- |
| `schema_version` | string | exactly `1.0.0` |
| `fleet` | object | exact pins: `pin` (`fleet-v4.62.0`), `commit`, `docs_url`, `osquery_pin` (`5.14.1`) |
| `license` | object | `expression` (`MIT AND CC-BY-SA-4.0 AND Fleet-EE-Proprietary`), `selected_route: null`, `vendored_upstream_source: false` |
| `identity_boundary` | object | `trust_hostname_alone: false`, `trust_hardware_serial_alone: false`, `e07_enrollment_gate_required: true`, `collection_target: "user_data"` |
| `cases` | array | non-empty; unique kebab-case `id` |
| `cases[].mapping_config` | object | `tenant_id` (UUID), `passive_inventory_gate_passed`, `tenant_approved`, `now` (UTC ISO-8601), optional `allow_hostname_alone`/`allow_serial_alone` (must be `false`) |
| `cases[].servers` | array | non-empty list of `{config, operations, responses, osquery_evidence?}` server entries |
| `cases[].existing_bindings` | array | synthetic preexisting binding records `{binding_id, tenant_id, fleet_instance_id, team_id, host_id, installation_id, device_uuid, approval_id, approved_by, status}` |
| `cases[].enrollments` | array | synthetic E07 enrollment records `{enrollment_id, tenant_id, fleet_instance_id, team_id, host_id, installation_id, approval_id, approved_by, approver_role, collector_type, collector_version, marker, issued_at, expires_at, preview_categories, accepted_categories, re_enrollment_of?, injected_device_uuid?}` |
| `cases[].used_markers` | array (optional) | previously redeemed synthetic markers or `sha256:` digests for replay checks |
| `cases[].issued_uuids` | array (optional) | globally reserved UUIDs for collision checks |
| `cases[].expected` | object | `disposition`, `error_type`, `mapped_count`, `preserved_count`, `new_enrollment_count`, `unresolved_count`, `refused_count`, `device_uuids`, `mapping_statuses`, `requests_made`, `health_status`, `dropped_fields` |
| `cases[].tags` | array | must cover `approved-binding`, `refresh-preserved`, `authorized-enrollment`, `e07-gate`, `shared-name`, `untrusted-heuristic`, `recycled-host-id`, `deleted-reenrolled`, `multi-server-teams`, `tenant-mismatch`, `unresolved-binding`, `enrollment-denied`, `partial-failure`, `edition-gate`, `phase1-gate`, `prohibited-write`, `version-gate`, `os-gate`, and `redacted-tokens` |

## 5. Expected output shape and three-collection separation

`FleetIdentityMapper.execute` returns a `MappingResult`:

- Top-level fields: `case_id`, `tenant_id`, `disposition`, `error_type`,
  `mapped_count`, `preserved_count`, `new_enrollment_count`, `unresolved_count`,
  `refused_count`, `device_uuids`, `mapping_statuses`, `outcomes`,
  `requests_made`, `dropped_fields`, `health_event`, and `detail`.
- Each `HostMappingOutcome` in `outcomes` carries `fleet_instance_id`,
  `org_id`, `team_id`, `host_id`, `scoped_token`, `mapping_status`,
  `disposition`, `device_uuid` (`str` when mapped, `None` when refused),
  `binding_id`, `enrollment_id`, `re_enrollment_of`,
  `collection_target: "user_data"`, `untrusted_signals_ignored`,
  `osquery_evidence`, and `detail`.
- `build_observations(result, ...)` wraps only successfully mapped
  `user_data` outcomes into `schemas/observations/v1.json` envelopes
  (`catalog_id: null`, `match_confidence: null`,
  `source_record_id: "fleet:identity:<instance>:<team>:<host>:<token16>"`),
  retaining explicit `untrusted_signals_ignored` provenance while never
  writing to `hardware_catalog` or `software_catalog`.

## 6. Replay cases

Generated from `fleet-device-identity-mapping.json`:

<!-- BEGIN CASE TABLE -->
| case | disposition | error type | mapped | preserved | new | unresolved | refused | health |
|---|---|---|---|---|---|---|---|---|
| `preserved-approved-link-survives-refresh` | `accepted` | `none` | 1 | 1 | 0 | 0 | 0 | `healthy` |
| `authorized-e07-enrollment-new-device` | `accepted` | `none` | 1 | 0 | 1 | 0 | 0 | `healthy` |
| `shared-hostname-and-serial-do-not-collapse` | `accepted` | `none` | 2 | 1 | 1 | 0 | 0 | `healthy` |
| `hostname-and-serial-alone-refused` | `rejected_unverified_signal` | `UntrustedIdentitySignalError` | 0 | 0 | 0 | 0 | 1 | `error` |
| `deleted-and-reenrolled-host-recycled-id-new-uuid` | `accepted` | `none` | 1 | 0 | 1 | 0 | 0 | `healthy` |
| `recycled-host-id-without-enrollment-refused` | `rejected_unresolved_binding` | `UnresolvedBindingError` | 0 | 0 | 0 | 1 | 1 | `error` |
| `multi-server-teams-isolated-mappings` | `accepted` | `none` | 3 | 2 | 1 | 0 | 0 | `healthy` |
| `tenant-mismatch-handshake-rejected` | `rejected_tenant_mismatch` | `TenantMismatchError` | 0 | 0 | 0 | 0 | 0 | `denied` |
| `tenant-mismatch-binding-isolated` | `rejected_tenant_mismatch` | `TenantMismatchError` | 0 | 0 | 0 | 0 | 1 | `denied` |
| `unresolved-binding-no-enrollment` | `rejected_unresolved_binding` | `UnresolvedBindingError` | 0 | 0 | 0 | 1 | 1 | `error` |
| `partial-batch-approved-and-unresolved` | `accepted_partial` | `UnresolvedBindingError` | 1 | 1 | 0 | 1 | 1 | `degraded` |
| `e07-enrollment-expired-marker-denied` | `rejected_enrollment_denied` | `EnrollmentGateError` | 0 | 0 | 0 | 0 | 1 | `denied` |
| `e07-enrollment-replayed-marker-denied` | `rejected_enrollment_denied` | `EnrollmentGateError` | 0 | 0 | 0 | 0 | 1 | `denied` |
| `free-edition-team-filter-gated` | `rejected_edition_gated` | `EditionGatedError` | 0 | 0 | 0 | 0 | 0 | `denied` |
| `phase1-gate-not-passed-rejected` | `rejected_gate_not_met` | `PrewireBoundaryError` | 0 | 0 | 0 | 0 | 0 | `denied` |
| `prohibited-enroll-secret-read-rejected` | `prohibited_write` | `PrewireBoundaryError` | 0 | 0 | 0 | 0 | 0 | `denied` |
| `unverified-fleet-version-rejected` | `not-yet-verified` | `PrewireBoundaryError` | 0 | 0 | 0 | 0 | 0 | `error` |
| `unsupported-osquery-table-for-os` | `not-yet-verified` | `PrewireBoundaryError` | 0 | 0 | 0 | 0 | 0 | `error` |
| `redacted-tokens-and-osquery-evidence` | `accepted` | `none` | 1 | 1 | 0 | 0 | 0 | `healthy` |
<!-- END CASE TABLE -->

## 7. Failure semantics and acceptance evidence

| Disposition | Error type | Behavior & Acceptance Trace |
| --- | --- | --- |
| `accepted` | `none` | Preexisting approved links preserved across refresh (`preserved-approved-link-survives-refresh`), E07 enrollments issued distinct UUIDs (`authorized-e07-enrollment-new-device`, `shared-hostname-and-serial-do-not-collapse`, `deleted-and-reenrolled-host-recycled-id-new-uuid`), and multi-server teams isolated (`multi-server-teams-isolated-mappings`). |
| `accepted_partial` | `UnresolvedBindingError` / refusal type | Approved hosts in a batch preserve their `device_uuid` while unlinked hosts are explicitly refused (`partial-batch-approved-and-unresolved`). |
| `rejected_unverified_signal` | `UntrustedIdentitySignalError` | Refuses mapping driven by `hostname` or `hardware_serial` alone (`hostname-and-serial-alone-refused`). |
| `rejected_unresolved_binding` | `UnresolvedBindingError` | Refuses missing bindings or recycled `host_id`s lacking E07 enrollment (`recycled-host-id-without-enrollment-refused`, `unresolved-binding-no-enrollment`). |
| `rejected_tenant_mismatch` | `TenantMismatchError` | Refuses cross-tenant `/me` or foreign-tenant bindings without leaking foreign UUIDs (`tenant-mismatch-handshake-rejected`, `tenant-mismatch-binding-isolated`). |
| `rejected_enrollment_denied` | `EnrollmentGateError` | Refuses expired, replayed, revoked, non-admin, or consent-mismatched E07 enrollments (`e07-enrollment-expired-marker-denied`, `e07-enrollment-replayed-marker-denied`). |
| `rejected_edition_gated` | `EditionGatedError` | Refuses Premium-only `team_id` / `/teams` operations on Fleet Free (`free-edition-team-filter-gated`). |
| `rejected_gate_not_met` | `PrewireBoundaryError` | Refuses execution with zero transport calls when Phase 1 passive gate has not passed (`phase1-gate-not-passed-rejected`). |
| `prohibited_write` | `PrewireBoundaryError` | Refuses non-`GET` or `enroll_secret`/write endpoints pre-wire (`prohibited-enroll-secret-read-rejected`). |
| `not-yet-verified` | `PrewireBoundaryError` | Refuses unpinned Fleet versions or OS-incompatible osquery tables (`unverified-fleet-version-rejected`, `unsupported-osquery-table-for-os`). |

## 8. Fixture digest and verification

<!-- BEGIN FIXTURE DIGEST -->
sha256: 41804b9851a06ebad83433c606f5d933b0bca5b549b97ef7d6badf801e5267b9
<!-- END FIXTURE DIGEST -->

Verify locally (offline):

```text
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q collectors/fleet/fleet-device-identity-mapping/
python3 -B scripts/validation/validate_artifacts.py
python3 -B /tmp/uad-preflight-audit.py <worktree> <base_sha>
```
