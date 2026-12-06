# E15-01 - Dashboard Shell Architecture Contract

Status: Accepted initial contract for `UAD-E15-WP01-T01` ([#1086](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1086))

Parent: `UAD-E15-WP01` ([#1070](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1070)) - native children: fixtures #1109, contract verification #1110.

## 1. Purpose and scope

This contract defines the tenant-aware dashboard shell: route classification into the private user/device plane and the shared catalog plane, URL-safe query state, fail-closed loading and error boundaries, tenant switching with zero cross-tenant state retention, and WCAG 2.2 AA landmark/live-region semantics.

The shell is passive: no route triggers compute, mutates a collector or performs device control (ADR 0002). It renders only data returned by the permissioned E13 API contracts.

Implementation: `apps/dashboard/architecture/shell/` (`dashboard_routes.py`, `dashboard_shell_state.py`, `dashboard_a11y.py`, `dashboard_security.py`). Fixture: `apps/dashboard/architecture/shell/fixtures.json`. Tests: `apps/dashboard/architecture/shell/test_dashboard_shell.py`.

## 2. Planes and tenant binding

The shell distinguishes the private inventory plane (`user_data`) from the shared catalog plane (`hardware_catalog`, `software_catalog`) with different badges and different tenant rules:

- **Private inventory and privacy routes** require tenant context. The tenant is bound to the authenticated session (from the verified principal), not read from the URL, and every route is authorized against that tenant before loading.
- **Shared catalog routes** are tenant-agnostic: passing tenant context to them is rejected (`tenant_context_on_shared_catalog`).

The M5 research brief proposed `/tenants/{tenant_id}/inventory/*`. This contract deliberately keeps tenant and device UUIDs out of the URL (path, query and fragment), because browser history, bookmarks and referrers retain URLs: the active tenant is shell state, changed only by an explicit authorized switch, while the underlying API keeps the E13 tenant-scoped routes.

<!-- BEGIN ROUTE TABLE -->
| route | plane | required scope | tenant context |
|---|---|---|---|
| `/inventory` | private_user_device | `tenant:read` | required (session-bound, never in URL) |
| `/inventory/devices` | private_user_device | `tenant:read` | required (session-bound, never in URL) |
| `/inventory/software` | private_user_device | `tenant:read` | required (session-bound, never in URL) |
| `/inventory/observations` | private_user_device | `tenant:read` | required (session-bound, never in URL) |
| `/privacy/consents` | private_user_device | `consent:read` | required (session-bound, never in URL) |
| `/privacy/exports` | private_user_device | `privacy:export` | required (session-bound, never in URL) |
| `/privacy/deletions` | private_user_device | `privacy:export` | required (session-bound, never in URL) |
| `/catalog/hardware` | shared_catalog | `catalog:read` | forbidden |
| `/catalog/software` | shared_catalog | `catalog:read` | forbidden |
<!-- END ROUTE TABLE -->

## 3. URL-safe query state

Only non-private view state may enter the URL: `sort`, `order`, `filter`, `q` and `page_size`.

- Any other key is rejected (`forbidden_query_key`), including `tenant_id`, `device_id`, `serial`, `udid`, `enrollment_id`, `token`, `email` and the other credential or identifier names in `dashboard_security.FORBIDDEN_PRIVATE_KEYS`.
- A value that looks like a UUID, email address, MAC address or long hex string is rejected (`private_query_value`), as is a value naming a private identifier (`serial:...`, `device=...`).
- `sort` is allowlisted, `order` is `asc`/`desc`, `filter` is an allowlisted `field:value`, `page_size` is 1..200.
- The tenant-bound pagination cursor is **never** serialized into the URL; it stays in tenant-scoped memory. Any change to sort/filter/text/page size resets it to the first page (`QueryState.with_changes`).

## 4. Loading and error boundaries

The shell boundary is a deterministic state machine: `loading` -> `slow` (after 1500 ms) -> `ready` | `empty` | `denied` | `error`. Every state sets `aria-busy` (true only while loading/slow), a live-region announcement and a focus target.

Errors are canonical and safe: the HTTP status is mapped through the E13 error catalog, the shell displays only the catalog's default message (never a raw server message), and a code/status pair that disagrees with the catalog raises `ambiguous_error_mapping`. `401`/`402`/`403` are `denied`; `404`, `429` and `5xx` are `error` (with `retryable` where the catalog says so).

<!-- BEGIN BOUNDARY TABLE -->
| HTTP | canonical code | shell status | retryable |
|---|---|---|---|
| 400 | UAD_REQ_INVALID_FORMAT | error | false |
| 401 | UAD_AUTH_UNAUTHENTICATED | denied | false |
| 402 | none | denied | false |
| 403 | UAD_AUTH_FORBIDDEN | denied | false |
| 404 | UAD_RESOURCE_NOT_FOUND | error | false |
| 422 | none | error | false |
| 429 | UAD_RATE_LIMITED | error | true |
| 500 | UAD_INTERNAL | error | false |
| 503 | UAD_DEPENDENCY_UNAVAILABLE | error | true |
<!-- END BOUNDARY TABLE -->

## 5. Tenant switching and cache isolation

There is exactly one active tenant at a time.

- Private cache buckets are keyed by tenant, and reads/writes for any tenant other than the active one are rejected (`cross_tenant_cache_read`, `cross_tenant_cache_write`).
- On `swap_tenant`, **every** private cache bucket is purged, the active view items are cleared (except on a tenant-agnostic shared catalog route) and the cursor is reset. The shared catalog cache survives because it is tenant-agnostic.
- The new tenant is re-authorized: an unauthorized tenant yields `denied` with no data.
- Both private and shared caches reject private keys at any depth (`private_key_forbidden`): tenant/device IDs, serials, UDIDs, enrollment IDs, MACs, raw payloads and credential names can never be cached.

## 6. Accessibility (WCAG 2.2 AA)

- Landmarks in DOM order: `banner`, `navigation`, `main#main-content`, `contentinfo`; the skip link to `#main-content` is the first focusable element.
- Live regions: `status-region` (`role=status`, `aria-live=polite`) for loading/slow/ready/empty; `alert-region` (`role=alert`, `aria-live=assertive`) for denied/error.
- Focus targets: loading/slow -> `status-region`; ready/empty -> `main-content`; denied/error -> `alert-region`.
- Full keyboard operation (`Tab`, `Shift+Tab`, `Enter`, `Space`, `Escape`), visible focus, non-color-only status (text plus icon), 44x44 px targets, responsive breakpoints at 640 px and 1024 px, and preserved landmark order down to 320 px.
- Target criteria: 1.3.1, 1.4.3, 2.1.1, 2.1.2, 2.4.1, 2.4.3, 2.4.7, 2.4.11, 2.5.8, 3.3.7, 4.1.3. Contrast is a design requirement measured when real components render; this stdlib contract cannot measure pixels.

## 7. Input contract and fixture

`apps/dashboard/architecture/shell/fixtures.json` is labeled synthetic and has exactly these groups: `tenants`, `routes`, `query_states`, `tenant_switches`, `boundaries`, `a11y_mutations` (plus `synthetic` and `description`).

| Group | Cases | Expected outcome |
| --- | --- | --- |
| `routes` | private/shared matches, tenant-in-path, device-in-path, traversal, tenant-context violations | matched route or explicit error code |
| `query_states` | valid canonical state, forbidden keys, private values, invalid bounds, duplicate key | canonical query or explicit error code |
| `tenant_switches` | tenant swap, unauthorized swap, shared-route swap, cross-tenant read/write, private cache values | boundary status plus cache/view assertions or error code |
| `boundaries` | 200 ready/empty, 401/402/403, 404, 429, 500, 503, ambiguous mapping, slow threshold | shell status, canonical code, politeness, retryable, focus |
| `a11y_mutations` | broken landmark, skip link, live region, target size, color-only, criterion, politeness | the accessibility issue code |

## 8. Executable contract and tests

```text
PYTHONPATH=packages pytest -p no:cacheprovider -q apps/dashboard/architecture/shell/
```

The suite replays every fixture group and adds direct invariants: no route template carries tenant/device tokens, the cursor is omitted from URLs and reset on filter changes, loading/slow transitions respect the threshold and `aria-busy`, the default accessibility contract validates, announcements never contain private values, and the document's route and boundary tables are generated from code.

## 9. Deferred

- No browser, DOM or CSS rendering: landmarks and live regions are modeled structurally, and contrast is measured later on real components.
- No live API integration; the shell consumes the E13 contracts conceptually and will wire to real endpoints in later E15 issues.
- Responsive layout, component library and visual design are separate E15 work.
- Native children #1109/#1110 own the planned `tests/fixtures/uad/e15/...` and `tests/contracts/uad/e15/...` artifact paths.
- `project/platform-matrix.yaml` remains `not-yet-verified`; this contract does not upgrade it.

## 10. References

- WCAG 2.2: https://www.w3.org/TR/WCAG22/ (new in 2.2: https://www.w3.org/WAI/standards-guidelines/wcag/new-in-22/)
- WAI-ARIA 1.2: https://www.w3.org/TR/wai-aria-1.2/ (practices: https://www.w3.org/TR/wai-aria-practices-1.2/)
- RFC 3986 URI: https://www.rfc-editor.org/rfc/rfc3986
- RFC 9110 HTTP semantics: https://www.rfc-editor.org/rfc/rfc9110
- WHATWG URL and HTML History: https://url.spec.whatwg.org/ and https://html.spec.whatwg.org/multipage/history.html
- Repository: `docs/architecture/three-collections.md`, `docs/architecture/security.md`, `docs/architecture/contracts/e13-01-architecture-contracts.md`, `docs/adrs/0002-passive-source-contract.md`.
