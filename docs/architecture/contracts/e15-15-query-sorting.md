# E15-15 - Dashboard Deterministic Query Sorting Contract

Status: Accepted initial contract for `UAD-E15-WP15-T01` ([#1148](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1148))

Parent: `UAD-E15-WP15` ([#1132](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1132)) - native children: fixtures [#1169](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1169), contract verification [#1170](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1170). Builds on E15-01 (shell), E15-03 (device inventory), E15-13 (scoped search), E15-14 (query filters), and E13-14 (API query pagination, [#973](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/973)).

## 1. Purpose and scope

This contract defines deterministic dashboard sort controls with stable keyset cursor resets, API-aligned tie-breaking and missing-value placement, monotonic concurrency fences for slow consecutive sort requests, and WCAG 2.2 AA accessible column-header and live-region announcements across both the private user/device plane (`user_data`) and the shared catalog plane (`hardware_catalog`, `software_catalog`).

Implementation: `apps/dashboard/query/sorting/e15_wp15_present_deterministic_sort_controls_with_stable.py`. Fixture: `apps/dashboard/query/sorting/fixtures.json`. Tests: `apps/dashboard/query/sorting/test_e15_wp15_present_deterministic_sort_controls_with_stable.py`.

Sorting is strictly passive and read-only (`capabilities: {"read_only": true, "passive_only": true, "compute_opt_in_required": true, "actions": []}`): activating or toggling sort headers never triggers collector execution, active device scans, or compute workloads (ADR 0002, three-collections invariant).

## 2. Planes, three collections, and fail-closed authorization

<!-- BEGIN RESOURCE TABLE -->
| resource | route | plane | collection | required scope | default sort |
|---|---|---|---|---|---|
| `inventory_devices` | `/inventory/devices` | private_user_device | `user_data` | `tenant:read` | `display_name:asc` |
| `inventory_observations` | `/inventory/observations` | private_user_device | `user_data` | `tenant:read` | `observed_at:desc` |
| `inventory_installations` | `/inventory/software` | private_user_device | `user_data` | `tenant:read` | `display_name:asc` |
| `catalog_hardware` | `/catalog/hardware` | shared_catalog | `hardware_catalog` | `catalog:read` | `display_name:asc` |
| `catalog_software` | `/catalog/software` | shared_catalog | `software_catalog` | `catalog:read` | `display_name:asc` |
<!-- END RESOURCE TABLE -->

- **Private user/device plane (`user_data`)**: Active tenant context comes exclusively from the authenticated session, never from the URL. Active membership, tenant match, and `tenant:read` scope are verified fail-closed before sort headers or records render. Cross-tenant records raise `cross_tenant_record`.
- **Shared catalog plane (`hardware_catalog`, `software_catalog`)**: Tenant context (`current_tenant_id` or `membership`) and unit-specific record fields (`tenant_id`, `device_id`, `serial_number`, `unit_serial`) are rejected fail-closed (`tenant_context_on_shared_catalog`, `unit_record_in_shared_catalog`).
- **Tenant switching (`swap_tenant`)**: Increments `tenant_epoch`, purges private cache and in-memory pagination cursors, clears active items, cancels in-flight private requests, and re-authorizes the new tenant fail-closed.

## 3. Allowlisted sort columns, API tie-breaking, and missing values

<!-- BEGIN SORT TABLE -->
| resource | column | type | default order | nulls | tie breaker |
|---|---|---|---|---|---|
| `inventory_devices` | `display_name` | `text` | `asc` | `always_last` | `id` |
| `inventory_devices` | `platform` | `enum` | `asc` | `always_last` | `id` |
| `inventory_devices` | `vendor` | `text` | `asc` | `always_last` | `id` |
| `inventory_devices` | `model` | `text` | `asc` | `always_last` | `id` |
| `inventory_devices` | `management_status` | `enum` | `asc` | `always_last` | `id` |
| `inventory_devices` | `observation_status` | `enum` | `asc` | `always_last` | `id` |
| `inventory_devices` | `provenance_status` | `enum` | `asc` | `always_last` | `id` |
| `inventory_devices` | `observed_at` | `utc` | `desc` | `always_last` | `id` |
| `inventory_devices` | `ingested_at` | `utc` | `desc` | `always_last` | `id` |
| `inventory_devices` | `last_seen_at` | `utc` | `desc` | `always_last` | `id` |
| `inventory_observations` | `observed_at` | `utc` | `desc` | `always_last` | `id` |
| `inventory_observations` | `ingested_at` | `utc` | `desc` | `always_last` | `id` |
| `inventory_observations` | `display_name` | `text` | `asc` | `always_last` | `id` |
| `inventory_observations` | `category` | `enum` | `asc` | `always_last` | `id` |
| `inventory_observations` | `status` | `enum` | `asc` | `always_last` | `id` |
| `inventory_observations` | `source` | `text` | `asc` | `always_last` | `id` |
| `inventory_observations` | `provenance_status` | `enum` | `asc` | `always_last` | `id` |
| `inventory_installations` | `display_name` | `text` | `asc` | `always_last` | `id` |
| `inventory_installations` | `profile_kind` | `enum` | `asc` | `always_last` | `id` |
| `inventory_installations` | `state` | `enum` | `asc` | `always_last` | `id` |
| `inventory_installations` | `platform` | `enum` | `asc` | `always_last` | `id` |
| `inventory_installations` | `source` | `text` | `asc` | `always_last` | `id` |
| `inventory_installations` | `observed_at` | `utc` | `desc` | `always_last` | `id` |
| `catalog_hardware` | `display_name` | `text` | `asc` | `always_last` | `id` |
| `catalog_hardware` | `category` | `enum` | `asc` | `always_last` | `id` |
| `catalog_hardware` | `vendor` | `text` | `asc` | `always_last` | `id` |
| `catalog_hardware` | `revision_status` | `enum` | `asc` | `always_last` | `id` |
| `catalog_hardware` | `confidence` | `enum` | `asc` | `always_last` | `id` |
| `catalog_hardware` | `released_at` | `utc` | `desc` | `always_last` | `id` |
| `catalog_software` | `display_name` | `text` | `asc` | `always_last` | `id` |
| `catalog_software` | `platform` | `enum` | `asc` | `always_last` | `id` |
| `catalog_software` | `package_type` | `enum` | `asc` | `always_last` | `id` |
| `catalog_software` | `license_status` | `enum` | `asc` | `always_last` | `id` |
| `catalog_software` | `confidence` | `enum` | `asc` | `always_last` | `id` |
| `catalog_software` | `released_at` | `utc` | `desc` | `always_last` | `id` |
<!-- END SORT TABLE -->

- **API tie-break parity**: Non-null values sort in `asc` or `desc` order, with equal keys broken deterministically by `id` ascending — matching E13-14 `services/api/query/pagination/query_pagination.py` `(sort_key, id)`.
- **Missing / null values**: `None` or blank/absent values always sort last (`always_last` / `NULLS LAST`) in **both** `asc` and `desc` directions, never guessed or coerced; multiple null rows also break ties deterministically by `id` ascending.
- **UTC timestamp comparison**: Explicit-offset ISO-8601 timestamps (such as `+02:00`) are compared by exact UTC instant and projected as canonical UTC `Z` strings.
- **Unverified fields preserved**: `unverified_fields`, `provenance_status`, `source`, and `compute_opt_in` are preserved explicitly in projected records without coercion.

## 4. Stable cursor resets and URL-safe state

- **In-memory HMAC keyset cursors**: Pagination uses `services.api.architecture.contracts.pagination` signed keyset cursors over `(is_missing, normalized_sort_key, id)` bound to `dashboard_sort:<resource>:sort=<sort>:order=<order>:filter=<filter>:q=<q>:page_size=<page_size>` and `tenant_id` (`None` on shared catalog).
- **Never in URL**: `cursor` and `tenant_id` are forbidden from URLs (`cursor_in_url: false`). URLs carry only allowlisted non-private keys (`sort`, `order`, plus optional `filter`, `q`, `page_size`).
- **Reset on sort change**: Any change to `sort` column or `order` direction via `SortGridController.apply_sort`, `toggle_column`, or `reset_sort` immediately resets `cursor` and `next_cursor` to `None` (`cursor_reset: true`, page 1) while preserving compatible view filters. Idempotent re-application (`preserve_on_noop=True`) preserves an active cursor.
- **Fail-closed cursor rejection**: Expired (`stale_cursor`), sort/query-mismatched (`sort_mismatch_cursor`), tampered (`invalid_cursor`), or foreign-tenant (`cross_tenant_cursor`) cursors fail closed with `state: "error"`, `items: []`, zero leaked rows, and assertive `alert-region` announcement.

## 5. Slow consecutive sort requests and monotonic fences

- **Monotonic `request_seq` and `tenant_epoch`**: Every sort activation or page request increments `request_seq` and cancels any earlier in-flight request (`superseded_by_newer_sort`).
- **Slow threshold (`SLOW_THRESHOLD_MS = 1500`)**: `SortGridController.tick(now_ms)` transitions an active `loading` sort request to `slow` at `1500 ms`, keeping `aria_busy: true` and emitting a polite `status-region` progress announcement.
- **Out-of-order response discard**: `SortGridController.receive_response` verifies `tenant_epoch`, `tenant_id` (private plane), `request_seq == self.request_seq`, `not req.cancelled`, and matching `(resource, sort, order)`. Delayed responses from superseded sorts or prior tenants are recorded in `discarded_responses` and never overwrite grid rows, headers, or active loading state.

## 6. Boundary states and WCAG 2.2 AA accessible header semantics

<!-- BEGIN BOUNDARY TABLE -->
| state | input | boundary | politeness | aria_busy |
|---|---|---|---|---|
| `loading` | loading=True, elapsed_ms=400 | loading | polite | True |
| `slow` | loading=True, elapsed_ms=1500 | slow | polite | True |
| `ready` | http_status=200, item_count=1 | ready | polite | False |
| `empty` | http_status=200, item_count=0 | empty | polite | False |
| `denied-403` | membership=revoked / missing scope | denied | assertive | False |
| `error-cursor` | http_status=400, code=UAD_REQ_INVALID_CURSOR | error | assertive | False |
| `error-503` | http_status=503, code=UAD_DEPENDENCY_UNAVAILABLE | error | assertive | False |
<!-- END BOUNDARY TABLE -->

- **Accessible column headers**: Every sortable column emits `role: "columnheader"`, `aria_sort` (`"ascending"` or `"descending"` on the active column, `"none"` on inactive sortable columns), `direction_label` (`"ascending"`, `"descending"`, `"unsorted"`), non-color-only `indicator` (`asc_arrow`, `desc_arrow`, `neutral`), `button_aria_label` describing current state and activation outcome, and `target_size_px: 44`.
- **Live-region announcements**: Changing or settling a sort emits an atomic polite `status-region` announcement explicitly naming the sorted column label and direction (e.g., `"Sorted Devices by Observed at, descending. 5 records."`). Denials and errors emit an atomic assertive `alert-region` announcement using safe catalog text only.
- **Shell & keyboard invariants**: Landmarks (`banner`, `navigation`, `main#main-content`, `contentinfo`), skip link (`#main-content`), keyboard set (`Tab`, `Shift+Tab`, `ArrowLeft`, `ArrowRight`, `Home`, `End`, `Enter`, `Space`, `Escape`), 44 px minimum target size, and 640/1024 px breakpoints align with E15-01.

## 7. Synthetic fixture coverage

`apps/dashboard/query/sorting/fixtures.json` is labeled `synthetic: true` and covers:
- `sort_order_cases`: equal keys across text/timestamp/enum fields with `id` ascending tie-breaks, nulls sorted last in both `asc` and `desc`, UTC offset comparison (`+02:00` vs `Z`), and shared-catalog vs private-plane datasets.
- `rejection_cases`: unknown sort fields, invalid directions, `cursor` and `tenant_id` in URLs, UUID values, private prefixes, empty values, and duplicate query keys.
- `slow_consecutive_sort_cases`: slow `>= 1500 ms` sort superseded by a newer sort request, rapid triple sort with completely out-of-order responses, and tenant swap cancellation.
- `boundary_cases`: `ready`, `empty`, `loading`, `slow`, `revoked-membership-denied`, `expired-membership-denied`, `missing-scope-denied`, and `error-503-boundary`.

## 8. Executable contract and tests

```text
PYTHONPATH=packages pytest -p no:cacheprovider -q apps/dashboard/query/sorting/
```

## 9. Deferred

- No browser, DOM, or CSS rendering; visual contrast is measured on real components later.
- No live API integration; the controller consumes recorded synthetic payloads matching E13-14.
- Native children [#1169](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1169) and [#1170](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1170) own the planned `tests/fixtures/uad/e15/query/sorting/` and `tests/contracts/uad/e15/query/sorting/` artifact paths.
- `project/platform-matrix.yaml` remains `not-yet-verified`.

## 10. References

- E15-01 shell: `docs/architecture/contracts/e15-01-architecture-shell.md`
- E15-03 device inventory: `docs/architecture/contracts/e15-03-devices-inventory.md`
- E15-13 scoped search: `docs/architecture/contracts/e15-13-search-interface.md`
- E15-14 query filters: `docs/architecture/contracts/e15-14-query-filters.md`
- E13-14 API query pagination: `docs/architecture/contracts/e13-14-query-pagination.md`
- Three collections: `docs/architecture/three-collections.md`
- Passive source contract: `docs/adrs/0002-passive-source-contract.md`
- WCAG 2.2: https://www.w3.org/TR/WCAG22/
- WAI-ARIA 1.2: https://www.w3.org/TR/wai-aria-1.2/
