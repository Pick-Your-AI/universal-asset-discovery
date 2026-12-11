# E15-14 Synthetic Resource Query Filter Fixtures (`UAD-E15-WP14-T01-ST01`)

Synthetic-only offline test fixtures, expected outputs, and negative controls for
[UAD-E15-WP14-T01-ST01](../../../../../../prompts/work-items/UAD-E15-WP14-T01-ST01.md)
(#1167), enforcing the contract in
`docs/architecture/contracts/e15-14-query-filters.md` against
`apps/dashboard/query/filters/e15_wp14_expose_validated_resource_filters_with_url_safe.py`
and aligned with `services/api/query/filters/query_filters.py` (E13-13).

## Files

- `cases.json`: Canonical synthetic fixtures (`"synthetic": true`,
  `"synthetic_only": true`, `"contains_real_pii_or_serials": false`) covering:
  - **Empty filter states** (`None`, `""`, `"?"`, `{}`) across all 5 resources
    (`inventory_devices`, `inventory_observations`, `inventory_installations`,
    `catalog_hardware`, `catalog_software`), confirming `active_count == 0`,
    `filters_active is False`, empty chips, zero cursor leakage, and full
    authorized dataset return.
  - **Mock URL roundtrips** across both planes (`user_data` private plane and
    `hardware_catalog` / `software_catalog` shared catalog plane), verifying
    canonical parameter ordering, slug normalization, explicit UTC offset
    normalization (`+02:00` -> `Z`), inclusive `after`/`before` instant bounds,
    max-filter cap (`8` active filters), human-readable non-color-only chip
    labels (`display_text`, `remove_aria_label`), unverified/conflicting/unknown
    provenance preservation, `compute_opt_in: "not_opted_in"`, and E13-13 API
    filter alignment.
  - **Reset & navigation meaning preservation** via `FilterSessionController`:
    `reset_pagination` (clears in-memory cursor and view state while keeping
    selected filters and chips intact), `remove_chip`, `reset_filters` (default
    and empty), `navigate_back` / `navigate_forward` history restoration,
    same-plane compatible navigation (`carry_compatible_filters=True`),
    cross-plane navigation (`private_user_device` -> `shared_catalog`) dropping
    private/incompatible filters explicitly, and `swap_tenant` cache/cursor
    purge.
  - **Boundary states & WCAG 2.2 AA**: `ready`, `empty` (active filters with 0
    matching items), `loading`, `slow`, `error` (`503`, `400`), polite/assertive
    ARIA live regions, and passive-only capabilities.
- `negative-controls.json`: Synthetic negative controls verifying fail-closed
  rejection for unsupported filter names, cross-resource filters, unsupported
  operators, invalid enum/slug values, empty/whitespace filter values (`?status=`,
  `?source=%20%20%20`, `{"vendor": ""}`), duplicate parameters, over-cap
  filters (> 8), overlong values/queries/URLs, malformed/non-UTC/inverted
  ranges, forbidden private keys (`tenant_id`, `device_id`, `serial`, `cursor`,
  `token`, `secret`), private values in URLs/chips (UUID, email, MAC, opaque
  handles, `key:value` prefixes), path traversal/external/fragment URLs,
  control characters, invalid view state (`parse_view_state`), cross-tenant
  records (`cross_tenant_record`), tenant context or unit fields on shared
  catalogs (`tenant_context_on_shared_catalog`,
  `unit_record_in_shared_catalog`), revoked/expired/missing/mismatched
  membership and missing scopes, unknown chip removal, history bounds, and
  error-catalog mismatches.

All tenant IDs, device keys, vendor/model slugs, timestamps, and placeholder
tokens in this directory are strictly synthetic (`"synthetic": true`,
`"contains_real_pii_or_serials": false`).
