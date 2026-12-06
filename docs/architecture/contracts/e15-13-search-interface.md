# E15-13 - Accessible Scoped Search Interface Contract

Status: Accepted initial contract for `UAD-E15-WP13-T01` ([#1146](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1146))

Parent: `UAD-E15-WP13` ([#1130](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1130)) - native children: fixtures [#1165](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1165), contract verification [#1166](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1166). Builds on E15-01 (dashboard shell), E13-01 (planes & boundaries), E13-12 (search query), E13-20 (tenant isolation), and E14-11 (search index normalization).

## 1. Purpose and scope

This contract defines the accessible, tenant-fenced dashboard search interface across UAD's three independent collections (`user_data`, `hardware_catalog`, `software_catalog`):

- **Query type selects authorized dataset:** each search scope maps explicitly to a plane (`private_user_device` or `shared_catalog`), its permitted collections, and its authorized result types. Unauthorized scopes or principal-restricted types fail closed before dispatch.
- **Delayed results from a prior tenant cannot render:** monotonic `tenant_epoch` and `request_seq` fencing, combined with tenant-ID verification and private cache purging on tenant switch, guarantees stale or prior-tenant async responses are discarded silently without mutating UI state.
- **Accessible interaction & pending/error states:** deterministic debounce (`250 ms`), slow-loading threshold (`1500 ms`), URL-safe browser back-button history, WAI-ARIA 1.2 combobox/listbox keyboard selection, WCAG 2.2 AA landmarks and live regions, and passive-only boundaries.

Implementation: `apps/dashboard/search/interface/e15_wp13_provide_accessible_scoped_search_typed_results_a_model.py`. Fixture: `apps/dashboard/search/interface/fixtures.json`. Tests: `apps/dashboard/search/interface/test_e15_wp13_provide_accessible_scoped_search_typed_results_a.py`.

## 2. Query types, planes, and authorized datasets

Every search scope binds to exactly one API plane (`private_user_device` or `shared_catalog`) and a fixed set of collections and result types:

- `private_user_device` scopes (`inventory`, `devices`, `installations`) require an active tenant membership matching the session tenant, `tenant:read` scope, and per-type E13-01 route authorization. A `collector_service` principal with `tenant:read` can search `device` records under `inventory` or `devices` (`excluded_types: ["installation"]`) and is denied (`403 UAD_AUTH_FORBIDDEN`) on `installations`.
- `shared_catalog` scopes (`catalog`, `hardware_catalog`, `software_catalog`) require `catalog:read` and always construct `RequestContext` with `tenant_id=None`, never querying `user_data`.
- A `type:` qualifier in the query outside the selected scope's `allowed_types` fails closed (`400 UAD_REQ_INVALID_FORMAT`, `reason: "type_not_in_scope"`).

<!-- BEGIN SCOPE TABLE -->
| scope | plane | collections | allowed types | required scope |
|---|---|---|---|---|
| `inventory` | private_user_device | `user_data` | `device`, `installation` | `tenant:read` |
| `devices` | private_user_device | `user_data` | `device` | `tenant:read` |
| `installations` | private_user_device | `user_data` | `installation` | `tenant:read` |
| `catalog` | shared_catalog | `hardware_catalog`, `software_catalog` | `hardware_product`, `hardware_vendor`, `software_product`, `software_package` | `catalog:read` |
| `hardware_catalog` | shared_catalog | `hardware_catalog` | `hardware_product`, `hardware_vendor` | `catalog:read` |
| `software_catalog` | shared_catalog | `software_catalog` | `software_product`, `software_package` | `catalog:read` |
<!-- END SCOPE TABLE -->

## 3. Typed results, opaque handles, and three-collections separation

Every rendered result carries non-color-only type and plane metadata (`result_type`, `type_label`, `type_icon`, `plane`, `plane_badge`, `collection`), explicit `confidence_tier` / `verification_state` / `unverified` indicators, and `raw_returned: false`.

Private records are referenced strictly by opaque handles (`dev_...`, `inst_...`) and catalog records by opaque catalog handles (`prd_...`, `ven_...`, `swp_...`, `pkg_...`). Raw `tenant_id`, unit UUIDs, serial numbers, MAC addresses, and raw payloads never appear in URLs or rendered search content. Ambiguous ties (`ambiguous: true`) preserve all `top_candidates` without guessing.

<!-- BEGIN RESULT TYPE TABLE -->
| result type | label | plane | collection | target route |
|---|---|---|---|---|
| `device` | Device | private_user_device | `user_data` | `/devices/{handle}` |
| `installation` | Installation | private_user_device | `user_data` | `/devices/{handle}/installations` |
| `hardware_product` | Hardware product | shared_catalog | `hardware_catalog` | `/catalog/hardware/products/{handle}` |
| `hardware_vendor` | Hardware vendor | shared_catalog | `hardware_catalog` | `/catalog/hardware?filter=vendor:{handle}` |
| `software_product` | Software product | shared_catalog | `software_catalog` | `/catalog/software/products/{handle}` |
| `software_package` | Software package | shared_catalog | `software_catalog` | `/catalog/software/packages/{handle}` |
<!-- END RESULT TYPE TABLE -->

## 4. Tenant-epoch fencing, debounce, and back-button safety

- **Delayed prior-tenant fence:** Every `swap_tenant` call increments `tenant_epoch` and `request_seq`, cancels all in-flight requests, purges `_private_cache`, and clears visible results. `receive_response` rejects any response where `tenant_epoch != self.tenant_epoch`, or (for private scopes) `request_tenant_id != self.tenant_id`, or `request_seq != self.request_seq` / `cancelled` / `scope != self.scope`, recording `discarded_prior_tenant` or `discarded_stale_request` without touching visible state.
- **Search debounce (`250 ms`):** Rapid `on_input` updates coalesce to a single dispatched request once `tick(now_ms)` reaches `due_at_ms`. `submit` dispatches immediately and cancels any pending timer; `Escape` or clearing input cancels pending timers without dispatching.
- **Back button (`go_back`):** History entries store only URL-safe `(url, scope, q, limit)` plus an in-memory `tenant_epoch` (never `tenant_id` or cursors in URLs). Going back cancels any in-flight forward request, restores the URL-safe query/scope, and if the entry originated under a prior `tenant_epoch` on a private scope, never restores prior-tenant results — it re-authorizes and re-queries under the active tenant only.

## 5. Pending/error states, WCAG 2.2 AA, and passive-only boundary

<!-- BEGIN BOUNDARY TABLE -->
| state | trigger | boundary | politeness | aria_busy |
|---|---|---|---|---|
| `idle` | blank input / initial load | idle | polite | False |
| `debouncing` | typing within 250 ms window | debouncing | polite | False |
| `loading` | dispatched, elapsed_ms=300 | loading | polite | True |
| `slow` | dispatched, elapsed_ms=1500 | slow | polite | True |
| `ready` | http_status=200, result_count=2 | ready | polite | False |
| `empty` | http_status=200, result_count=0 | empty | polite | False |
| `denied-403` | http_status=403, code=UAD_AUTH_FORBIDDEN | denied | assertive | False |
| `error-400` | http_status=400, code=UAD_REQ_INVALID_FORMAT | error | assertive | False |
| `error-503` | http_status=503, code=UAD_DEPENDENCY_UNAVAILABLE | error | assertive | False |
<!-- END BOUNDARY TABLE -->

- **WAI-ARIA 1.2 Combobox / Listbox:** Input uses `role="combobox"`, `aria_controls="search-results-listbox"`, `aria_autocomplete="list"`, `aria_expanded`, `aria_activedescendant`, and `aria_busy`. Results use `role="listbox"` and `role="option"` with `aria_selected`, `aria_posinset`, and `aria_setsize`.
- **Keyboard navigation:** `ArrowDown`, `ArrowUp`, `Home`, `End` move `aria_activedescendant`; `Enter` activates the highlighted option (or submits if none highlighted); `Space` activates a highlighted option; `Escape` closes the listbox/cancels debounce; `Tab` / `Shift+Tab` exit with `focus_trapped: false`.
- **Landmarks, targets, breakpoints:** `banner`, `navigation`, `main#main-content`, `contentinfo`, skip link (`#main-content`), `status-region` (`polite`), `alert-region` (`assertive`), `44 px` minimum targets, `640 px` / `1024 px` breakpoints, non-color-only labels, and `capabilities = {"read_only": true, "passive_only": true, "compute_opt_in_required": true, "raw_export_allowed": false, "actions": []}`.

## 6. Input contract and fixture cases

<!-- BEGIN CASE TABLE -->
| group | case | expected outcome |
|---|---|---|
| `scope_cases` | `catalog-scope-searches-both-catalogs` | catalog scope queries hardware_catalog + software_catalog with tenant_id=null |
| `scope_cases` | `hardware-catalog-scope-excludes-software` | hardware_catalog scope returns only hardware_catalog records |
| `scope_cases` | `software-catalog-scope-excludes-hardware` | software_catalog scope returns only software_catalog records |
| `scope_cases` | `inventory-scope-interactive-gets-devices-and-installations` | interactive inventory search returns Tenant A device + installation only |
| `scope_cases` | `inventory-scope-collector-gets-devices-only` | collector_service inventory search excludes installation dataset |
| `scope_cases` | `installations-scope-collector-denied` | collector_service requesting installations dataset is denied fail-closed |
| `scope_cases` | `inventory-scope-revoked-membership-denied` | revoked membership denies private search before query dispatch |
| `scope_cases` | `inventory-scope-missing-scope-denied` | catalog-only session denied on devices scope |
| `scope_cases` | `catalog-scope-missing-scope-denied` | inventory-only session denied on shared catalog scope |
| `scope_cases` | `cross-scope-type-qualifier-refused` | type qualifier outside selected scope fails closed with 400 |
| `delayed_tenant_cases` | `delayed-prior-tenant-response-discarded-while-idle` | delayed Tenant A results discarded after switching to Tenant B |
| `delayed_tenant_cases` | `delayed-prior-tenant-response-discarded-after-new-tenant-ready` | Tenant B ready results stay intact when Tenant A delayed response arrives later |
| `delayed_tenant_cases` | `delayed-prior-tenant-tampered-epoch-tenant-id-mismatch-discarded` | tampered epoch with prior request_tenant_id still rejected by tenant_id fence |
| `delayed_tenant_cases` | `delayed-prior-scope-response-discarded` | delayed response from prior scope discarded after switching to catalog scope |
| `debounce_cases` | `rapid-typing-coalesces-to-single-dispatch` | rapid keystrokes within 250ms coalesce into exactly one API dispatch |
| `debounce_cases` | `submit-cancels-pending-debounce` | explicit submit dispatches once and cancels timer so tick does not double-send |
| `debounce_cases` | `escape-cancels-pending-debounce` | Escape cancels pending debounce without firing search |
| `back_button_cases` | `back-button-restores-prior-url-safe-query` | back button restores prior URL-safe query and cached results |
| `back_button_cases` | `back-button-discards-delayed-forward-response` | delayed response from forward query cannot overwrite back-button state |
| `back_button_cases` | `back-button-after-tenant-change-never-renders-prior-tenant` | back button after tenant swap re-queries active tenant B and never restores Tenant A |
| `back_button_cases` | `back-button-at-root-is-safe-noop` | back button at initial entry is a safe no-op |
| `keyboard_cases` | `arrow-down-up-home-end-updates-activedescendant` | ArrowDown/ArrowUp/Home/End update aria_activedescendant deterministically |
| `keyboard_cases` | `enter-on-highlighted-option-selects-opaque-handle` | Enter selects active typed option using opaque handle and target route |
| `keyboard_cases` | `enter-without-active-option-submits-search` | Enter with no highlighted option submits query immediately |
| `keyboard_cases` | `escape-closes-listbox-without-trapping-focus` | Escape collapses listbox and clears active descendant without focus trap |
| `boundary_cases` | `loading-then-slow-threshold` | loading transitions to slow at 1500ms with aria_busy=true and polite live region |
| `boundary_cases` | `empty-results-boundary` | zero matches produces empty state with polite announcement |
| `boundary_cases` | `invalid-boolean-syntax-boundary` | disallowed boolean operator surfaces safe 400 error boundary |
| `boundary_cases` | `service-unavailable-503-retryable` | 503 dependency error renders retryable assertive alert with safe catalog message |
| `url_cases` | `valid-search-url` | accepts canonical URL-safe scope, q, and limit |
| `url_cases` | `forbidden-tenant-id-key` | rejects tenant_id in search URL |
| `url_cases` | `forbidden-device-id-key` | rejects device_id in search URL |
| `url_cases` | `forbidden-cursor-key` | rejects cursor in search URL |
| `url_cases` | `private-uuid-in-q` | rejects UUID embedded in q parameter |
| `url_cases` | `private-serial-assignment-in-q` | rejects serial: private token in q parameter |
| `url_cases` | `path-traversal-rejected` | rejects path traversal |
| `url_cases` | `unknown-scope-rejected` | rejects unknown scope |
<!-- END CASE TABLE -->

## 7. Executable contract and tests

```text
PYTHONPATH=packages pytest -p no:cacheprovider -q apps/dashboard/search/interface/
```

## 8. Deferred

- No live browser DOM/CSS rendering; combobox/listbox roles, `aria_activedescendant`, target sizes, and breakpoints are modeled structurally.
- No live API network calls; the mock transport executes against the synthetic `SearchIndex` from E13-12 (`services/api/search/query/search_query.py`).
- Native children [#1165](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1165) and [#1166](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1166) own the planned `tests/fixtures/uad/e15/search/interface/` and `tests/contracts/uad/e15/search/interface/` artifact paths.
- `project/platform-matrix.yaml` remains `not-yet-verified`.

## 9. References

- E15-01 shell: `docs/architecture/contracts/e15-01-architecture-shell.md`
- E13-01 contracts: `docs/architecture/contracts/e13-01-architecture-contracts.md`
- E13-12 search query: `docs/architecture/contracts/e13-12-search-query.md`
- E13-20 tenant isolation: `docs/architecture/contracts/e13-20-isolation-tenant.md`
- E14-11 search index: `docs/architecture/contracts/e14-11-search-index.md`
- Three collections: `docs/architecture/three-collections.md`
- Passive source contract: `docs/adrs/0002-passive-source-contract.md`
- WCAG 2.2: https://www.w3.org/TR/WCAG22/
- WAI-ARIA 1.2: https://www.w3.org/TR/wai-aria-1.2/
