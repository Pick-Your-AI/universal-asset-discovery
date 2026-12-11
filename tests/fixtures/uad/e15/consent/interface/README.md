# E15-18 Synthetic Consent Interface Fixtures (`UAD-E15-WP18-T01-ST01`)

Synthetic-only offline test fixtures, expected outcomes, and negative controls for
[UAD-E15-WP18-T01-ST01](../../../../../../prompts/work-items/UAD-E15-WP18-T01-ST01.md) (#1175),
supporting [UAD-E15-WP18-T01](../../../../../../prompts/work-items/UAD-E15-WP18-T01.md) (#1151)
and enforcing `docs/architecture/contracts/e15-18-consent-interface.md` against:

- `apps/dashboard/consent/interface/e15_wp18_show_grant_scope_source_and_revoke_consequences.py`
- `apps/dashboard/consent/interface/fixtures.json`
- `services/api/user-data/consent-management/consent_management.py`
- `apps/dashboard/architecture/shell/dashboard_a11y.py`
- `apps/dashboard/architecture/shell/dashboard_security.py`

## Files

- `cases.json`: Synthetic-only golden consent scenarios, expected outcomes, URL-safe
  route/query round-trips, WCAG 2.2 AA boundary states, and tenant-swap checks
  covering:
  - **No-dispatch view & separation**: `/privacy/consents` renders `passive_discovery`
    and `compute_participation` in independent sections (`opt_in_default_checked: false`),
    enforces `private_user_device` / `user_data` with `catalog_writes_allowed: false`,
    supports read-only (`consent:read`) and URL-filtered/sorted views, and emits zero
    BOINC or Folding@home workload requests (`workload_dispatch.emitted_count == 0`).
  - **Synthetic grant**: separate `passive_discovery` grants (never authorizing
    BOINC/Folding@home work execution) and explicit `compute_participation` opt-ins
    (`explicit_compute_opt_in: true`, `confirmed: true`) with plain-language scope,
    source lineage, and zero automatic workload dispatch.
  - **Synthetic deny / refusal**: explicit refusal of `compute_participation` and
    `passive_discovery` recording `status: "denied"`, `[x]` badge, `can_revoke: false`,
    fail-closed workload dispatch gate, and zero emitted workload requests.
  - **Synthetic revoke & consequences**: plain-language `revoke_consequences`
    (immediate cessation, tenant grace-period expiry note, `legal_hold_active`
    preservation note, `history_retained: true`, `triggers_workload_dispatch: false`),
    exact `now == withdrawn_at` revocation boundary winning over active/stale/expired
    states, idempotent re-revocation, and zero emitted workload requests.
  - **Stale, expired, and source-sanitized consent**: revised policy notice
    (`notice-2025-12` vs `notice-2026-01`), future `effective_at`, and expired
    `expires_at` all failing closed with `reconsent_required: true`, explicit `+02:00`
    UTC `Z` normalization, and stripping of restricted source fields (`raw_payload`,
    `raw_value`, `raw_excerpt`, `serial_number`, `email`, `api_key`, `password`,
    `token`) while preserving `unverified_source_lineage` and `unknown_confidence`.
  - **URL round-trips, WCAG 2.2 AA boundaries, and tenant swap**: canonical
    `/privacy/consents` query round-trips, `loading` / `slow` / `ready` / `empty` /
    `denied` / `error` boundaries, and `swap_tenant` record purging.
- `negative-controls.json`: Synthetic negative controls verifying fail-closed
  behavior:
  - **Bundled / implicit / unconfirmed mutations**: rejection of bundled
    `passive_discovery` + `compute_participation` grants (`bundled_consent_forbidden`),
    implicit compute opt-in (`explicit_workload_opt_in_required`), unconfirmed grant
    or revoke (`confirmation_required`, `revocation_confirmation_required`), revoking
    refused or missing records, duplicate `grant_id`, unknown purpose, and read-only
    (`consent:read` without `consent:write`) mutation attempts (`missing_write_scope`).
  - **Access denials, cross-tenant isolation, and dispatch gate blocks**:
    `membership_revoked`, `membership_expired`, `membership_missing`, null
    membership, `tenant_mismatch`, `missing_scope`, and invalid session tenant all
    failing closed with zero leaked items and `emitted_count == 0`; `cross_tenant_record`
    injection rejection on view/revoke; and dispatch gate refusals for passive-only,
    foreign-tenant, denied, revoked, stale, and expired records.
  - **Record, source, timestamp, and boundary validation**: unauthorized categories
    for purpose (`category_not_authorized_for_purpose`), invalid/unexpected
    `selection_key`, invalid `scope_type`/`recorded_decision`, naive timestamps
    (`invalid_timestamp`), missing `source`, negative `grace_period_hours`, private
    text in `device_label` or `source.actor_label`, and ambiguous/unknown boundary
    error mappings.
  - **URL security & validation**: rejection of private keys (`tenant_id`,
    `device_id`, `grant_id`, `serial`, `email`, `token`, `cursor`), private values in
    allowed query keys, unknown/duplicate/empty query parameters, invalid filter
    values, path traversal, unknown routes, and URL fragments.
  - **Fixture loader & dispatch sink controls**: `load_fixture` rejection of
    non-synthetic fixtures (`invalid_fixture`) and `WorkloadDispatchSink` failure on
    unexpected dispatch (`unexpected_workload_dispatch`).

All tenants, device handles, grant IDs, source metadata, restricted placeholder
fields, and timestamps are strictly synthetic (`"synthetic": true`,
`"synthetic_only": true`, `"contains_real_pii_or_serials": false`).
