# E15-15 Synthetic Query Sorting Fixtures (`UAD-E15-WP15-T01-ST01`)

Synthetic-only offline test fixtures, expected outcomes, and negative controls for
[UAD-E15-WP15-T01-ST01](../../../../../../prompts/work-items/UAD-E15-WP15-T01-ST01.md) (#1169),
supporting [UAD-E15-WP15-T01](../../../../../../prompts/work-items/UAD-E15-WP15-T01.md) (#1148)
and enforcing `docs/architecture/contracts/e15-15-query-sorting.md` against:

- `apps/dashboard/query/sorting/e15_wp15_present_deterministic_sort_controls_with_stable.py`
- `apps/dashboard/query/sorting/fixtures.json`
- `services/api/query/pagination/query_pagination.py`

## Files

- `cases.json`: Synthetic-only golden sorting scenarios, keyset pagination cases,
  cursor-reset journeys, slow consecutive sort request fencing cases, URL/route
  round-trips, and boundary/WCAG 2.2 AA assertions covering:
  - **Equal sort keys with API-aligned ID tie-breaks**: equal `display_name`,
    `vendor`, `observed_at`, and `released_at` values across all five resources
    (`inventory_devices`, `inventory_observations`, `inventory_installations`,
    `catalog_hardware`, `catalog_software`) broken deterministically on `id`
    ascending, matching `query_pagination.py`.
  - **Null and blank values sorted last (`NULLS LAST`)**: single and multiple
    `null` / blank values sorted last in both `asc` and `desc` directions with
    multi-null ties also broken deterministically on `id` ascending.
  - **Explicit UTC timestamp normalization**: offset ISO-8601 timestamps
    (e.g., `+02:00` vs `Z` representing the same or distinct instants) sorted
    by exact UTC microsecond instant and projected as canonical `Z` strings.
  - **Multi-page keyset pagination & stable cursor resets**: HMAC-SHA256
    in-memory cursors (`cursor_in_url: false`) iterating equal keys and nulls
    with zero skips or duplicates, preserving cursors on idempotent no-op sort
    re-application, and resetting to page 1 on direction toggle, column switch,
    sort reset, or history Back navigation while keeping compatible `filter`/`q`.
  - **Slow consecutive sort requests & monotonic fences**: `SLOW_THRESHOLD_MS`
    (`1500 ms`) transition (`1499 ms` `loading` -> `1500 ms` `slow`), monotonic
    `request_seq` cancellation of superseded slow sorts, out-of-order `[2, 1, 3]`
    response discard, and `swap_tenant` `tenant_epoch` isolation.
  - **Three-collections plane isolation & WCAG 2.2 AA**: `user_data` vs
    `hardware_catalog`/`software_catalog` separation, `unverified_fields`,
    `provenance_status`, `compute_opt_in: "not_opted_in"`, `read_only`/`passive_only`
    capabilities, `aria_sort` (`ascending`/`descending`/`none`), non-color-only
    direction indicators, `target_size_px >= 44`, and polite/assertive live-region
    announcements.
- `negative-controls.json`: Synthetic negative controls verifying fail-closed
  behavior:
  - **URL & query rejections**: unallowlisted sort columns (`serial_number`),
    invalid directions, `cursor`/`tenant_id`/`device_id` keys in URLs, private
    UUID/opaque-handle/`serial:` values, empty values, duplicate keys, unknown
    parameters, out-of-bounds `page_size`, over-length values, control
    characters, path traversal, external URLs, and URL fragments.
  - **Fail-closed cursor rejections**: expired (`stale_cursor`), direction/column
    mismatched (`sort_mismatch_cursor`), tampered (`invalid_cursor`), and
    foreign-tenant (`cross_tenant_cursor`) cursors returning `items: []` and
    assertive announcements.
  - **Three-collections isolation**: `cross_tenant_record`, invalid tenant
    context, `tenant_context_on_shared_catalog`, and `unit_record_in_shared_catalog`.
  - **Stale/out-of-order/malformed responses**: discarded stale `request_seq`,
    cancelled requests, mismatched `sort`/`order`/`resource`, stale
    `tenant_epoch`/foreign `tenant_id`, and malformed non-list `items`.
  - **Record & fixture validation**: non-synthetic fixtures, missing/duplicate
    record IDs, non-UTC timestamps without explicit offset, and unknown or
    ambiguous error mappings.

All tenants, devices, observations, installations, catalog entries, cursors,
and identifiers are strictly synthetic (`"synthetic": true`,
`"synthetic_only": true`, `"contains_real_pii_or_serials": false`).
