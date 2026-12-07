# E15-14 - Dashboard Resource Query Filters Contract

Status: Accepted initial contract for `UAD-E15-WP14-T01` ([#1147](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1147))

Parent: `UAD-E15-WP14` ([#1131](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1131)) - native children: fixtures [#1167](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1167), contract verification [#1168](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1168). Builds on E15-01 (shell), E15-03 (device inventory), E15-05 (hardware browse), E15-07 (software browse), E15-09 (installations list), and E13-13 (API query filters, [#972](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/972)).

## 1. Purpose and scope

This contract defines validated, allowlisted resource filters with URL-safe non-private state across the dashboard's private user/device plane (`user_data`) and shared catalog plane (`hardware_catalog`, `software_catalog`). Selected filter meaning (`name`, `operator`, normalized `value`, human-readable labels, and non-color-only chip semantics) is preserved across URL roundtrips, pagination/sort resets, and compatible navigation, while filter chips and URLs **never** leak tenant, device, unit, or raw identifiers.

Implementation: `apps/dashboard/query/filters/e15_wp14_expose_validated_resource_filters_with_url_safe.py`. Fixture: `apps/dashboard/query/filters/fixtures.json`. Tests: `apps/dashboard/query/filters/test_e15_wp14_expose_validated_resource_filters_with_url_safe.py`.

Filtering is strictly passive and read-only (`capabilities: {"read_only": true, "passive_only": true, "compute_opt_in_required": true, "actions": []}`): applying or clearing filters never triggers collector execution, active device scans, or compute workloads (ADR 0002, three-collections invariant).

## 2. Planes, three collections, and fail-closed authorization

<!-- BEGIN RESOURCE TABLE -->
| resource | route | plane | collection | required scope |
|---|---|---|---|---|
| `inventory_devices` | `/inventory/devices` | private_user_device | `user_data` | `tenant:read` |
| `inventory_observations` | `/inventory/observations` | private_user_device | `user_data` | `tenant:read` |
| `inventory_installations` | `/inventory/software` | private_user_device | `user_data` | `tenant:read` |
| `catalog_hardware` | `/catalog/hardware` | shared_catalog | `hardware_catalog` | `catalog:read` |
| `catalog_software` | `/catalog/software` | shared_catalog | `software_catalog` | `catalog:read` |
<!-- END RESOURCE TABLE -->

- **Private user/device plane (`user_data`)**: Active tenant context comes exclusively from the authenticated session, never from the URL. Active membership, tenant match, and `tenant:read` scope are verified fail-closed before available filters, chips, or records render. Cross-tenant records raise `cross_tenant_record`.
- **Shared catalog plane (`hardware_catalog`, `software_catalog`)**: Tenant context (`current_tenant_id` or `membership`) and unit-specific record fields (`tenant_id`, `device_id`, `serial_number`, `unit_serial`) are rejected fail-closed (`tenant_context_on_shared_catalog`, `unit_record_in_shared_catalog`).
- **Tenant switching (`swap_tenant`)**: Purges private cache and in-memory pagination cursor, re-authorizes the new tenant, and never carries stale private records across tenants.

## 3. Resource-scoped allowlisted filter grammar

<!-- BEGIN GRAMMAR TABLE -->
| resource | filter | type | operators | allowed values |
|---|---|---|---|---|
| `inventory_devices` | `platform` | `enum` | `eq` | `linux`, `macos`, `windows`, `ios`, `android`, `other`, `unknown` |
| `inventory_devices` | `vendor` | `string` | `eq` | non-private slug (`a-z0-9._/-`) |
| `inventory_devices` | `model` | `string` | `eq` | non-private slug (`a-z0-9._/-`) |
| `inventory_devices` | `status` | `enum` | `eq` | `online`, `offline`, `unobserved`, `unknown` |
| `inventory_devices` | `management` | `enum` | `eq` | `managed`, `unmanaged`, `unknown` |
| `inventory_devices` | `provenance` | `enum` | `eq` | `verified`, `unverified`, `conflicting`, `partial`, `unknown` |
| `inventory_devices` | `source` | `string` | `eq` | non-private slug (`a-z0-9._/-`) |
| `inventory_devices` | `observed_at` | `utc` | `after`, `before` | UTC ISO-8601 (`Z` / offset) |
| `inventory_devices` | `ingested_at` | `utc` | `after`, `before` | UTC ISO-8601 (`Z` / offset) |
| `inventory_observations` | `observed_at` | `utc` | `after`, `before` | UTC ISO-8601 (`Z` / offset) |
| `inventory_observations` | `ingested_at` | `utc` | `after`, `before` | UTC ISO-8601 (`Z` / offset) |
| `inventory_observations` | `category` | `enum` | `eq` | `hardware`, `software`, `capability` |
| `inventory_observations` | `status` | `enum` | `eq` | `active`, `stale`, `deleted` |
| `inventory_observations` | `source` | `string` | `eq` | non-private slug (`a-z0-9._/-`) |
| `inventory_observations` | `provenance` | `enum` | `eq` | `verified`, `unverified`, `conflicting`, `partial`, `unknown` |
| `inventory_installations` | `profile_kind` | `enum` | `eq` | `user`, `work`, `system` |
| `inventory_installations` | `state` | `enum` | `eq` | `observed`, `removed`, `unknown` |
| `inventory_installations` | `platform` | `enum` | `eq` | `linux`, `macos`, `windows`, `ios`, `android`, `other`, `unknown` |
| `inventory_installations` | `source` | `string` | `eq` | non-private slug (`a-z0-9._/-`) |
| `inventory_installations` | `observed_at` | `utc` | `after`, `before` | UTC ISO-8601 (`Z` / offset) |
| `catalog_hardware` | `category` | `enum` | `eq` | `cpu`, `gpu`, `memory`, `storage`, `motherboard`, `network`, `other` |
| `catalog_hardware` | `vendor` | `string` | `eq` | non-private slug (`a-z0-9._/-`) |
| `catalog_hardware` | `revision_status` | `enum` | `eq` | `evidenced`, `unresolved`, `unknown` |
| `catalog_hardware` | `confidence` | `enum` | `eq` | `verified`, `public_spec`, `evidence_backed`, `unknown` |
| `catalog_software` | `platform` | `enum` | `eq` | `any`, `linux`, `macos`, `windows` |
| `catalog_software` | `package_type` | `enum` | `eq` | `deb`, `rpm`, `pypi`, `npm`, `nuget`, `generic` |
| `catalog_software` | `license_status` | `enum` | `eq` | `spdx_verified`, `unverified`, `unknown` |
| `catalog_software` | `confidence` | `enum` | `eq` | `verified`, `public_spec`, `evidence_backed`, `unknown` |
<!-- END GRAMMAR TABLE -->

- Query keys use `<name>` (default operator `eq`) or `<name>_<operator>` (`observed_at_after`, `observed_at_before`), matching E13-13 `services/api/query/filters/query_filters.py`.
- `inventory_observations` stays 1:1 aligned with E13-13 (`observed_at`, `ingested_at`, `category`, `status`, `source`) plus `provenance` so unverified and conflicting records remain explicitly filterable.
- Explicit-offset ISO-8601 timestamps (such as `+02:00`) are normalized to UTC `Z` while preserving the exact instant; naive timestamps or `after > before` ranges fail closed (`malformed_range`).

## 4. URL-safe non-private state and chip privacy invariant

- **Empty filter set vs empty filter value**: `None`, `""`, `"?"`, and `{}` represent a valid empty active filter state (`active_count: 0`, `filters_active: false`, `chips: []`, `query: ""`). Empty parameter values (`?status=`, `?source=%20%20`) fail closed (`empty_filter_value`).
- **Unsupported filters and bounds**: unknown filter names (`unknown_filter`), unsupported operators (`unsupported_operator`), non-allowlisted enum values (`invalid_value`), duplicate keys (`duplicate_filter`), and > 8 active filters (`too_many_filters`) fail closed without echoing raw private inputs.
- **Forbidden keys and private values**: `tenant_id`, `device_id`, `serial`, `udid`, `enrollment_id`, `email`, `token`, `secret`, `cursor`, and any key matching `dashboard_security.FORBIDDEN_PRIVATE_KEYS` or private tokens are rejected (`private_key_forbidden`). Values matching UUIDs, emails, MAC addresses, 16+ hex strings, opaque unit/tenant handles (`dev_*`, `tnt_*`, `unit_*`), or `key:value` private tokens are rejected (`private_value_in_url`).
- **Chip non-privacy guarantee (`assert_chips_nonprivate`)**: Every `FilterChip` includes `chip_id`, `name`, `operator`, `value`, `field_label`, `operator_label`, `value_label`, `display_text`, `remove_aria_label`, `plane`, `removable`, and `nonprivate: true`, and is checked against both private key rules and private value patterns so chips never leak tenant or raw identifiers.

## 5. Preserving selected filter meaning across reset and navigation

- **Canonical URL roundtrip**: `parse_resource_url(state.to_url()) == state`. Parameter ordering, UTC offset normalization, human-readable `value_label`s, and non-color-only chip `display_text` are invariant across roundtrips.
- **Pagination reset (`reset_pagination`)**: Resets the in-memory `cursor` (never stored in the URL) and view controls while preserving all selected filters, meanings, and chips.
- **Chip removal & filter reset (`remove_chip`, `reset_filters`)**: Removing a chip resets `cursor` while keeping the remaining filters and their semantic meaning intact. Resetting filters restores the resource baseline, clears `cursor`, preserves route/view state, and pushes a history entry so browser Back (`navigate_back`) restores the exact prior filter meaning (re-authorized against the active tenant).
- **Compatible navigation (`navigate(..., carry_compatible_filters=True)`)**: Carries compatible allowlisted filters across resources with identical semantic meaning while explicitly listing incompatible filters in `dropped_filters` instead of silently reinterpreting them. Crossing from `private_user_device` to `shared_catalog` drops private-plane values and allows only allowlisted shared-catalog enum taxonomy.

## 6. Boundary states and WCAG 2.2 AA semantics

<!-- BEGIN BOUNDARY TABLE -->
| state | input | boundary | politeness | aria_busy |
|---|---|---|---|---|
| `loading` | loading=True, elapsed_ms=400 | loading | polite | True |
| `slow` | loading=True, elapsed_ms=1500 | slow | polite | True |
| `ready` | http_status=200, item_count=1 | ready | polite | False |
| `empty` | http_status=200, item_count=0 | empty | polite | False |
| `denied-403` | membership=revoked / missing scope | denied | assertive | False |
| `error-503` | http_status=503, code=UAD_DEPENDENCY_UNAVAILABLE | error | assertive | False |
| `error-400` | http_status=400, code=UAD_REQ_INVALID_FORMAT | error | assertive | False |
<!-- END BOUNDARY TABLE -->

- Landmarks (`banner`, `navigation`, `main#main-content`, `contentinfo`), skip link (`#main-content`), live regions (`status-region` polite, `alert-region` assertive), filter toolbar (`role="search"`, `id="resource-filter-bar"`), keyboard set (`Tab`, `Shift+Tab`, `Enter`, `Space`, `Escape`), 44 px targets, 640/1024 px breakpoints, and non-color-only chip labels follow E15-01.

## 7. Synthetic fixture coverage

Roundtrip cases in `apps/dashboard/query/filters/fixtures.json`:
- `empty-query-string`
- `question-mark-only-empty-filters`
- `devices-multi-filter-canonical-sort`
- `observations-utc-offset-normalized-roundtrip`
- `installations-profile-and-state`
- `catalog-hardware-unknown-revision-preserved`
- `catalog-software-package-type`

Access and boundary cases in `apps/dashboard/query/filters/fixtures.json`:
- `ready-filtered`, `empty-results`, `loading-state`, `slow-state`, `revoked-membership-denied`, `expired-membership-denied`, `missing-scope-denied`, `tenant-mismatch-denied`, `error-503-boundary`.

## 8. Executable contract and tests

```text
PYTHONPATH=packages pytest -p no:cacheprovider -q apps/dashboard/query/filters/
```

## 9. Deferred

- No browser, DOM, or CSS rendering; contrast is measured on real components later.
- No live API calls: the controller consumes recorded synthetic payloads.
- Native children [#1167](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1167) and [#1168](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1168) own the planned `tests/fixtures/uad/e15/query/filters/` and `tests/contracts/uad/e15/query/filters/` artifact paths.
- `project/platform-matrix.yaml` remains `not-yet-verified`.

## 10. References

- E15-01 shell: `docs/architecture/contracts/e15-01-architecture-shell.md`
- E15-03 device inventory: `docs/architecture/contracts/e15-03-devices-inventory.md`
- E15-05 hardware browse: `docs/architecture/contracts/e15-05-hardware-browse.md`
- E15-07 software browse: `docs/architecture/contracts/e15-07-software-browse.md`
- E15-09 installations list: `docs/architecture/contracts/e15-09-installations-list.md`
- E13-13 API query filters: `docs/architecture/contracts/e13-13-query-filters.md`
- Three collections: `docs/architecture/three-collections.md`
- Passive source contract: `docs/adrs/0002-passive-source-contract.md`
- WCAG 2.2: https://www.w3.org/TR/WCAG22/
- WAI-ARIA 1.2: https://www.w3.org/TR/wai-aria-1.2/
