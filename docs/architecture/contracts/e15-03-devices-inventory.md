# E15-03 - Dashboard Device Inventory Contract

Status: Accepted initial contract for `UAD-E15-WP03-T01` ([#1088](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1088))

Parent: `UAD-E15-WP03` ([#1072](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1072)) - native children: fixtures #1113, contract verification #1114. Depends on `UAD-E13-WP06-T01` ([#965](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/965)); builds on E15-01 (shell) and aligns with E15-04 (device details).

## 1. Purpose and scope

This contract defines the tenant-scoped, sortable device inventory view: URL-safe query state (`sort`, `order`, `filter`, `q`, `page_size`), explicit scope hints (`user_data` private plane, `managed`/`unmanaged`/`unknown` management scope, `online`/`offline`/`unobserved`/`unknown` observation status, passive-only discovery with separate compute opt-in), two-source provenance hints with non-coercion of conflicting or unverified facts, tenant- and query-bound keyset cursor pagination, stale-cursor fail-closed handling, selection preservation across search/filter/paging, zero cross-tenant bleed on tenant switches, and WCAG 2.2 AA table/live-region semantics.

Implementation: `apps/dashboard/devices/inventory/e15_wp03_render_a_sortable_device_inventory_with_scope_an_routes.py` and `apps/dashboard/devices/inventory/e15_wp03_render_a_sortable_device_inventory_with_scope_an_model.py`. Fixture: `apps/dashboard/devices/inventory/fixtures.json`. Tests: `apps/dashboard/devices/inventory/test_e15_wp03_render_a_sortable_device_inventory_with_scope_an.py`.

Discovery is passive: the view reads permissioned inventory records and exposes no device-control or compute-dispatch actions (ADR 0002).

## 2. Tenant scope and URL-safe routing

The inventory lives on the `private_user_device` plane (`user_data` PostgreSQL schema). The active tenant comes exclusively from the authenticated shell session and is verified against both the membership record (`status == "active"`, `tenant:read` scope) and the payload (`tenant_id` on payload and every device record).

- Tenant UUIDs, device UUIDs, serial numbers, MAC addresses, emails and credentials are forbidden in the URL path, query string and rendered output.
- Each row is addressed by an opaque, server-issued selection handle (`dev_` + 32 lowercase hex characters) linking to `/devices/{selection_key}`.
- Foreign device records (`device.tenant_id != active_tenant_id`) fail closed (`DeviceInventorySecurityError("cross_tenant_record", ...)`) before any row is rendered.

<!-- BEGIN ROUTE TABLE -->
| route | plane | required scope | tenant context | URL query keys |
|---|---|---|---|---|
| `/inventory/devices` | private_user_device | `tenant:read` | required (session-bound, never in URL) | `sort`, `order`, `filter`, `q`, `page_size` |
| `/devices/{selection_key}` | private_user_device | `tenant:read` | required (session-bound, never in URL) | none (`dev_` opaque handle) |
<!-- END ROUTE TABLE -->

## 3. Sortable columns, search and filters

URL query state is restricted to allowlisted non-private keys: `sort`, `order` (`asc`/`desc`), `filter` (`field:value` predicates, comma-separated, up to 8 unique fields), `q` (search string up to 200 characters) and `page_size` (`1..200`). `cursor` and `selected_key` are omitted from the URL (`URL_OMITTED_FIELDS`).

<!-- BEGIN SORT FILTER TABLE -->
| sort field | label | null / unknown rule | filterable |
|---|---|---|---|
| `display_name` | Display name | always sorts last; never guessed | via `q` search |
| `platform` | Platform | always sorts last; never guessed | `platform:<value>` |
| `os_version` | OS version | always sorts last; never guessed | via `q` search |
| `model` | Model | always sorts last; never guessed | `model:<value>` |
| `vendor` | Vendor | always sorts last; never guessed | `vendor:<value>` |
| `management_status` | Management scope | always sorts last; never guessed | `management:managed\|unmanaged\|unknown` |
| `observation_status` | Device status | always sorts last; never guessed | `status:online\|offline\|unobserved\|unknown` |
| `provenance_status` | Provenance | always sorts last; never guessed | `provenance:verified\|unverified\|conflicting\|partial\|unknown` |
| `last_seen_at` | Last seen | always sorts last; never guessed | via freshness / sort |
<!-- END SORT FILTER TABLE -->

- Additional filter field: `source:<name>` filters rows observed by a declared source (e.g. `source:fleet`, `source:osquery`).
- Null and unknown sort values always sort last (in both `asc` and `desc`), with deterministic tie-breaking on `selection_key`.
- Empty filter results (`filters_active: true`, zero matching rows) are explicitly distinguished (`empty_reason: "no_matching_devices"`, `can_clear_filters: true`) from a true empty tenant (`empty_reason: "empty_tenant"`) and from unknown coverage when a declared source is missing or denied (`state: "unknown"`, `empty_reason: "coverage_unknown"`). `implied_full_inventory` is always `false`.

## 4. Scope and provenance hints

Every row exposes explicit `scope_hint` and `provenance_hint` structures:

- **Scope hint**: `plane: "private_user_device"`, `collection: "user_data"`, `tenant_scoped: true`, explicit `management_status` (`managed`, `unmanaged`, `unknown`) with non-color-only badge, explicit `observation_status` (`online`, `offline`, `unobserved`, `unknown`) with non-color-only badge, `passive_only: true`, and explicit `compute_opt_in` (`not_opted_in`, `opted_in`, `unknown`, `compute_opt_in_required: true`).
- **Two-source provenance**: Each fact keeps all reporting source records (`source`, `value`, `observed_at`, `status`, `reason`, `match_confidence`). Disagreeing non-null values become `conflicting` with `display_value: null` (never coerced to first or newest); any `unverified` source keeps `status: "unverified"` with an explicit caveat; missing or unsupported fields stay `unknown`/`unsupported`.
- **Source freshness**: Each source reports `status`, `expected`, `refreshed_at`, `freshness` (`fresh`, `stale`, `unknown`) and `age_seconds`.

## 5. Cursor behavior, stale cursor and selection preservation

- **Keyset cursor binding**: Pagination uses HMAC-SHA256 signed opaque cursors (`services.api.architecture.contracts.pagination`) bound to `(resource="inventory_devices:sort=...:order=...:filter=...:q=...:page_size=...", tenant_id, issued_at)`.
- **Query change resets cursor**: Any change to `sort`, `order`, `filter`, `q` or `page_size` via `InventoryQueryState.with_changes` resets `cursor` to `None` (first page); idempotent updates that leave query parameters unchanged preserve the active cursor.
- **Stale / mismatched / cross-tenant cursor**: An expired cursor (`stale_cursor`), query-mismatched cursor (`query_mismatch_cursor`), tampered cursor (`invalid_cursor`) or foreign-tenant cursor (`cross_tenant_cursor`) fails closed with `state: "error"`, `items: []` (zero leaked rows), assertive `alert-region` announcement and `recoverable: true` (reset to page 1 while preserving valid query state) for same-tenant staleness, or selection purge on invalid/cross-tenant cursors.
- **Selection preservation**: An active opaque `selected_key` (`dev_...`) is preserved across paging, search and filter updates while the device remains in the matching result set (`status: "preserved"` on the visible page, `status: "preserved_off_page"` when matching on another page); if excluded by a filter/search, selection reports `status: "filtered_out"` with `previous_selection_key` and never silently selects another device.
- **Cross-tenant navigation**: `InventorySession.switch_tenant` immediately purges the private cache, clears active items, resets `cursor` to `None`, purges `selected_key` (`status: "cleared_tenant_switch"`) and re-evaluates membership and `tenant:read` scope for the new tenant.

## 6. WCAG 2.2 AA semantics and passive-only boundary

- One `h1` ("Device inventory", `id="device-inventory-heading"`) and `h2` headings (`scope-provenance-heading`, `controls-heading`, `inventory-table-heading`, `caveats-heading`) inside `main#main-content`.
- Landmarks, skip link, polite `status-region` (`role=status`) and assertive `alert-region` (`role=alert`), keyboard operation, 44x44 px targets, 640/1024 px breakpoints and non-color-only status badges follow E15-01.
- Sortable columns expose `aria_sort` (`ascending`, `descending`, `none`) and `role="table"`.
- `capabilities` is strictly `{"read_only": true, "passive_discovery": true, "compute_opt_in_required": true, "actions": []}`.

## 7. Input contract and replay cases

`apps/dashboard/devices/inventory/fixtures.json` is labeled `"synthetic": true` and includes `tenant_a` (5 devices across `fleet` and `osquery` sources: multi-source verified, multi-source conflicting `os_version`, unmanaged with unverified model, unknown management + unobserved + unknown revision, and offline with unsupported `os_version`), `tenant_b` (2 devices, including a shared display name for cross-tenant isolation testing), `route_cases`, and `cases`.

<!-- BEGIN CASE TABLE -->
| case | focus | expected |
|---|---|---|
| `two-sources-default` | two sources, explicit unmanaged/unknown, conflicting non-coercion | access=authorized, state=ready, count=5, multi_source_count=2 |
| `sort-last-seen-desc` | sortable inventory with null last_seen sorted last | access=authorized, state=ready, first=Example Alpha Laptop, last=Example Delta Node |
| `filter-unmanaged` | explicit unmanaged status filtering | access=authorized, state=ready, count=1, first=Example Gamma Linux |
| `filter-unknown-management` | explicit unknown management and unobserved status | access=authorized, state=ready, count=1, first=Example Delta Node |
| `empty-filter-results` | search/filter with zero matches stays distinct from empty tenant | access=authorized, state=empty, empty_reason=no_matching_devices, count=0 |
| `empty-tenant-true` | true empty tenant with healthy sources | access=authorized, state=empty, empty_reason=empty_tenant, count=0 |
| `unknown-coverage-zero` | zero rows with denied source reports unknown coverage | access=authorized, state=unknown, empty_reason=coverage_unknown, count=0 |
| `revoked-membership-denied` | revoked membership denies access with zero items | access=denied, state=denied, count=0 |
| `cross-tenant-record-rejected` | foreign tenant device inside payload fails closed | security_error=cross_tenant_record |
<!-- END CASE TABLE -->

## 8. Executable contract and tests

```text
PYTHONPATH=packages pytest -p no:cacheprovider -q apps/dashboard/devices/inventory/
```

The test suite verifies every fixture route and replay case plus direct invariants for: two-source provenance and non-coercion, explicit unmanaged/unknown/unobserved statuses, sorting on every column with nulls last, search/filter cursor reset and idempotent preservation, keyset pagination without skips/duplicates, stale/tampered/query-mismatched/cross-tenant cursor rejection with zero row leaks, selection preservation (`preserved`, `preserved_off_page`, `filtered_out`, `cleared_tenant_switch`), empty filters vs empty tenant vs unknown coverage, cross-tenant navigation cache/selection purge, URL safety, private-key and passive-only guards, WCAG 2.2 AA table/live-region semantics, fixture validation, and doc-table synchronization.

## 9. Deferred

- No browser, DOM or CSS rendering; visual contrast is verified when real UI components render.
- No live API integration; the model consumes recorded payload shapes matching E13-06/E13-13/E13-14.
- Native children #1113/#1114 own the planned `tests/fixtures/uad/e15/devices/inventory/` and `tests/contracts/uad/e15/devices/inventory/` artifact paths.
- `project/platform-matrix.yaml` remains `not-yet-verified`.

## 10. References

- E15-01 shell: `docs/architecture/contracts/e15-01-architecture-shell.md`
- E15-02 home overview: `docs/architecture/contracts/e15-02-home-overview.md`
- E15-04 device details: `docs/architecture/contracts/e15-04-devices-details.md`
- E13-06 device resources: `docs/architecture/contracts/e13-06-devices-resources.md`
- E13-13 query filters: `docs/architecture/contracts/e13-13-query-filters.md`
- E13-14 query pagination: `docs/architecture/contracts/e13-14-query-pagination.md`
- Three collections: `docs/architecture/three-collections.md`
- Security architecture: `docs/architecture/security.md`
- Passive source contract: `docs/adrs/0002-passive-source-contract.md`
- WCAG 2.2: https://www.w3.org/TR/WCAG22/
- WAI-ARIA 1.2: https://www.w3.org/TR/wai-aria-1.2/
