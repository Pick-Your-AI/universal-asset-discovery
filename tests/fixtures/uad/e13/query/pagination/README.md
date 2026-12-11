# E13-14 Synthetic Query Pagination Fixtures (`UAD-E13-WP14-T01-ST01`)

Synthetic-only offline test fixtures, expected outputs, and negative controls for
[UAD-E13-WP14-T01-ST01](../../../../../../prompts/work-items/UAD-E13-WP14-T01-ST01.md)
(#999), enforcing the contract in
`docs/architecture/contracts/e13-14-query-pagination.md` against
`services/api/query/pagination/query_pagination.py` and
`services/api/architecture/contracts/pagination.py`.

## Files

- `cases.json`: Canonical synthetic query pagination scenarios covering:
  - `duplicate_sort_key`: Unsorted input rows with duplicate sort keys,
    deterministic tie-breaking on `id`, multi-page walks splitting tie groups,
    string sort keys with ties, and canonical filter key-order equivalence.
  - `concurrent_append`: Appending rows after the emitted cursor boundary,
    appending a tied sort key with a higher `id`, inserting rows strictly before
    the cursor boundary without shifting or duplicating subsequent pages, and
    empty/single-page termination (`next_cursor: null`).
  - `invalid_cursor`: Positive TTL (`300s`) and clock-skew (`60s`) boundary
    checks paired with rejection controls.
  - `tenant_switch`: Tenant-scoped cursor generation and independent tenant-A
    vs tenant-B pagination walks.
- `negative-controls.json`: Synthetic negative controls verifying fail-closed
  rejection with zero row leaks (`UAD_REQ_INVALID_CURSOR` / `ValueError`) for:
  - Malformed, empty, non-base64url, wrong-secret, tampered-signature, and
    tampered-payload cursors.
  - Stale cursors past the `300s` TTL and future `issued_at` cursors beyond the
    `60s` clock-skew allowance.
  - Offset/page-number-shaped signed payloads, unsupported cursor versions,
    and invalid directions.
  - Sort field changes and filter changes across pages.
  - Cross-tenant cursor replay (`tenant_alpha` -> `tenant_beta`,
    `tenant_alpha` -> `null`, `null` -> `tenant_alpha`).
  - Invalid page limit bounds (`0`, `-1`, `201`).

All tenant identifiers, row IDs, timestamps, and signing key labels are
strictly synthetic (`"synthetic": true`, `"synthetic_only": true`,
`"contains_real_pii_or_serials": false`).
