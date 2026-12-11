# E15-17 Synthetic Administrative Interface Fixtures (`UAD-E15-WP17-T01-ST01`)

Synthetic-only offline test fixtures, expected outcomes, and negative controls for
[UAD-E15-WP17-T01-ST01](../../../../../../prompts/work-items/UAD-E15-WP17-T01-ST01.md) (#1173),
supporting [UAD-E15-WP17-T01](../../../../../../prompts/work-items/UAD-E15-WP17-T01.md) (#1150)
and enforcing `docs/architecture/contracts/e15-17-admin-interface.md` against:

- `apps/dashboard/admin/interface/e15_wp17_surface_authorized_management_status_and_read_on_model.py`
- `apps/dashboard/admin/interface/fixtures.json`

## Files

- `cases.json`: Synthetic-only golden scenarios, org/role permutations, session expiry
  cases, redacted read-only queue diagnostics, management status freshness/coverage,
  reviewed non-destructive workflows, URL-safe route/query round-trips, and WCAG 2.2 AA
  boundary states covering:
  - **Org/role permutations**: `owner` and `admin` authorized access across `/admin`,
    `/admin/status`, `/admin/diagnostics`, and `/admin/workflows`; bounded active
    membership (`effective_to > now`); non-admin denials (`member`, `viewer`, `operator`,
    `auditor`, `billing`, `guest`), demoted member with stale `tenant:admin` scope,
    admin missing `tenant:admin` scope, `collector_service` principal denial, inactive
    organizations (`suspended`, `archived`), cross-organization membership mismatch,
    revoked/expired/missing memberships, and cross-tenant binding mismatches across
    principal, session, organization, and membership.
  - **Expired, revoked, and unauthenticated sessions**: `expires_at > now` boundary
    pass vs `expires_at == now`, `expires_at < now`, `status: "expired"`,
    `status: "revoked"`, `status: "unauthenticated"`, and missing principal or session
    (`401 UAD_AUTH_UNAUTHENTICATED`, `fetch_executed: false`).
  - **Redacted queue diagnostics & management status**: private/raw key stripping into
    `withheld_fields` (`raw_payload`, `raw_excerpt`, `serial_number`, `udid`,
    `mac_address`, `lease_token`, `payload_digest`, `device_id`, `tenant_id`,
    `source_record_id`), inline scrubbing (`[REDACTED_IP]`, `[REDACTED_EMAIL]`,
    `[REDACTED_MAC]`, `[REDACTED_UUID]`, `[REDACTED_HANDLE]`, `[REDACTED_HEX]`,
    `[REDACTED_CREDENTIAL]`), cross-tenant item filtering (`cross_tenant_items_dropped`),
    non-observation queue item quarantine (`quarantined_non_observation: true`), UTC `Z`
    normalization, explicit `observed_at_status: "unknown"` and `unverified_fields`,
    source lineage preservation, passive-only `user_data` management status (`stale`,
    `partial`, `unknown`), and `loading` / `slow` / `empty` / `error` WCAG 2.2 AA
    boundaries.
  - **Reviewed workflows & route/query round-trips**: approved, confirmed
    non-destructive workflows (`reviewed_dead_letter_requeue`,
    `reviewed_diagnostics_export_request`) emitting redacted audit events, plus
    URL-safe query filtering, sorting, and bounded pagination.
- `negative-controls.json`: Synthetic negative controls verifying fail-closed behavior:
  - **Destructive operations out of scope**: every `DESTRUCTIVE_OPERATIONS` action and
    any workflow marked `destructive: true` unconditionally denied (`403
    UAD_AUTH_FORBIDDEN`, `destructive_operation_out_of_scope`) even for `owner` with
    approval and confirmation.
  - **Workflow approval & confirmation gates**: unlisted workflow IDs, missing or
    non-approved reviews, blank reviewer/ticket fields, invalid `reviewed_at`, and
    unconfirmed requests (`400 UAD_REQ_INVALID_FORMAT`, `confirmation_required`).
  - **URL/query privacy & traversal controls**: private keys (`tenant_id`, `device_id`,
    `serial`, `session_id`, `token`, `email`), private values inside safe query parameters,
    path traversal, UUID path segments, duplicate keys, unknown routes/keys, out-of-range
    `page_size`, control characters, fragments, and external URLs.
  - **Payload, schema, timestamp, scrubber, and fixture-loader controls**: payload
    `tenant_id` mismatch, `hardware_catalog` / `software_catalog` collection boundary
    violations, future `refreshed_at`, malformed statuses/counts/timestamps, text scrubber
    redaction invariants, and `load_fixture` rejection of non-synthetic fixtures.

All tenants, organizations, principals, sessions, devices, queue items, credentials,
UUIDs, IP/MAC addresses, emails, and timestamps are strictly synthetic (`"synthetic": true`,
`"synthetic_only": true`, `"contains_real_pii_or_serials": false`).
