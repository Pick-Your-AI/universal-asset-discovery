# E15-16 Synthetic Export Download Fixtures (`UAD-E15-WP16-T01-ST01`)

Synthetic-only offline test fixtures, expected outcomes, and negative controls for
[UAD-E15-WP16-T01-ST01](../../../../../../prompts/work-items/UAD-E15-WP16-T01-ST01.md) (#1171),
supporting [UAD-E15-WP16-T01](../../../../../../prompts/work-items/UAD-E15-WP16-T01.md) (#1149)
and enforcing `docs/architecture/contracts/e15-16-export-download.md` against:

- `apps/dashboard/export/download/e15_wp16_provide_tenant_scoped_bounded_export_with_warnin.py`
- `apps/dashboard/export/download/fixtures.json`

## Files

- `cases.json`: Synthetic-only golden export scenarios, lifecycle/revocation flows,
  tenant-swap epoch fencing cases, URL-safe route/query cases, WCAG 2.2 AA boundary
  states, and expected outcomes covering:
  - **Synthetic formula-like values (CWE-1236)**: leading `=`, `+`, `-`, `@`, `\t`,
    `\r`, `\n`, leading whitespace before formula triggers, and multiline formula
    triggers across CSV and JSON outputs and across `devices`, `observations`, and
    `installations` datasets — verifying `'` prefix neutralization,
    `formula_cells_neutralized` counts, `formula_values_neutralized` warning, and
    preservation of benign non-formula values.
  - **Actor scope & visibility**: `owner`, `admin`, `operator`, and `member` role
    and purpose authorizations (`inventory_view`, `troubleshooting`, `asset_audit`,
    `account_support`), `member` isolation restricting exports to associated devices
    (`associated_account_ids`) and own/device-level records (`principal_id` /
    `owner_subject_id`), omission of non-associated devices and other principals'
    records (`other_principal_records_omitted`), restricted-field masking (`[MASKED]`),
    raw/credential stripping (`raw_returned: false`, `withheld_fields`), retention
    tombstone omission (`retention_tombstones_omitted`), and `swap_tenant` epoch
    fencing.
  - **Revoked, invalidated, expired, and post-request access-revoked exports**:
    controller lifecycle flows (`revoke_export`, `invalidate_exports_for_record`,
    expired `expires_at <= now`, and membership/scope revocation between
    `request_export` and `download_export`) plus `build_export_view` revoked and
    invalidated boundaries asserting zero exported rows/bytes and assertive ARIA
    alerts.
  - **Size caps (row cap & byte cap)**: deterministic tail truncation under
    `max_rows`, `max_bytes`, and combined `max_rows` + `max_bytes` across CSV and
    JSON formats, verifying `truncated_at_row_cap`, `truncated_at_byte_cap`,
    bounded byte/row counts, and intact `verify_export_receipt()` digests.
  - **Receipt provenance, URL-safe state, and WCAG 2.2 AA boundaries**: UTC `Z`
    normalization from explicit offsets (`+02:00`), `null` `observed_at` preserved as
    `observed_time_status: "unknown"`, unverified confidence tiers never upgraded,
    SHA-256 body/payload/manifest integrity, `/privacy/exports` URL round-trips,
    and `loading` / `slow` / `ready` / `empty` / `denied` / `error` boundaries.
- `negative-controls.json`: Synthetic negative controls verifying fail-closed
  behavior:
  - **Actor scope & tenant isolation**: collector principal denial, missing
    `privacy:export` scope, revoked/expired/missing membership, tenant mismatch,
    client tenant override rejection, disallowed `(role, purpose)` pair, malformed
    actor scope/role/principal/tenant UUID, cross-tenant record injection
    (`cross_tenant_record`), and cross-tenant job lookup returning `404`
    `export_not_found` identically to missing jobs.
  - **Revoked, invalidated, expired, and access-revoked export downloads**:
    fail-closed `403` denials returning zero exported payload bytes.
  - **Field selection & size-cap bound rejections**: forbidden raw/credential/tenant
    fields (`forbidden_field_selection`), empty/duplicate/over-cap/unknown/wrong-dataset
    field selections, invalid `dataset`/`format`, out-of-range `max_rows` /
    `max_bytes`, and header exceeding tiny `max_bytes` (`export_bound_exceeded`).
  - **Timestamp, URL security, receipt tampering, and non-synthetic fixture controls**:
    naive/out-of-bounds timestamps (`invalid_timestamp`), `expires_at <= now`,
    private URL keys and values (`private_key_forbidden`, `private_value_in_url`),
    path traversal (`path_traversal_rejected`), malformed URLs, tampered export
    rows/payload/manifest/counts (`verify_export_receipt`), and `load_fixture`
    rejection of non-synthetic fixtures (`non_synthetic_fixture`).

All tenants, accounts, devices, observations, installations, credentials, UUIDs,
hostnames, IP/MAC addresses, and timestamps are strictly synthetic (`"synthetic": true`,
`"synthetic_only": true`, `"contains_real_pii_or_serials": false`).
