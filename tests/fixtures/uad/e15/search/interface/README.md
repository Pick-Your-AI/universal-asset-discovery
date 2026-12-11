# E15-13 Synthetic Accessible Scoped Search Interface Fixtures (`UAD-E15-WP13-T01-ST01`)

Synthetic-only offline test fixtures, expected outcomes, and negative controls for
[UAD-E15-WP13-T01-ST01](../../../../../../prompts/work-items/UAD-E15-WP13-T01-ST01.md)
(#1165), verifying the E15-13 search interface contract in
`docs/architecture/contracts/e15-13-search-interface.md` against the parent
`UAD-E15-WP13-T01` (#1146) implementation in
`apps/dashboard/search/interface/e15_wp13_provide_accessible_scoped_search_typed_results_a_model.py`.

## Files

- `cases.json`: Canonical synthetic fixture dataset (`"synthetic": true`,
  `"synthetic_only": true`, `"contains_real_pii_or_serials": false`) loadable via
  `model.load_fixture()` and covering:
  - **Search debounce mock (`debounce_cases`)**: 250 ms rapid-typing coalescing into a
    single API dispatch, explicit `submit` cancelling pending debounce without
    duplicate requests, `Escape` cancelling pending debounce without dispatching,
    blank/whitespace clear cancelling pending debounce and in-flight requests, and
    scope/tenant changes cancelling pending timers.
  - **Back button (`back_button_cases`)**: URL-safe history restoration (`/search?scope=...&q=...`)
    from shared catalog cache, discarding delayed responses from abandoned forward queries,
    re-binding private-scope history entries after a tenant change without ever restoring
    prior-tenant cached data, preserving shared-catalog cache across tenant swaps,
    restoring `selected_handle` focus on back navigation, and root no-op safety.
  - **Keyboard selection (`keyboard_cases`)**: WAI-ARIA 1.2 combobox/listbox navigation
    (`ArrowDown`, `ArrowUp`, `Home`, `End`) updating `aria_activedescendant` and option
    selection attributes, `Enter` and `Space` activating highlighted options with opaque
    handles (`dev_...`, `prd_...`, etc.), `Enter` without an active option submitting
    immediately, and `Escape` / `Tab` / `Shift+Tab` exiting without trapping focus.
  - **Tenant change (`delayed_tenant_cases`)**: monotonic `tenant_epoch` and `request_seq`
    fencing across `swap_tenant` (while idle, while new tenant is ready, with `requery=True`,
    or switching to revoked/expired tenants), plus prior-scope response discard.
  - **Three-collections dataset scopes, boundaries, & URLs (`scope_cases`, `boundary_cases`,
    `url_cases`)**: separation of `user_data`, `hardware_catalog`, and `software_catalog`,
    `collector_service` exclusion of `installation` records, explicit `unverified` /
    `confidence_tier` preservation, ambiguous `top_candidates`, `loading` -> `slow`
    (`1500 ms`), `empty`, `denied` (`401`/`402`/`403`), `error` (`400`/`422`/`429`/`503`),
    passive-only capabilities, and URL-safe query state.
- `negative-controls.json`: Synthetic negative controls (`"synthetic": true`,
  `"synthetic_only": true`, `"contains_real_pii_or_serials": false`) verifying fail-closed
  behavior for early debounce ticks, cancelled debounce after Escape/clear/tenant-swap,
  tampered-epoch responses with prior `tenant_id`, cross-tenant item poisoning,
  wrong-collection / wrong-plane injection, back-button prior-tenant cache isolation and
  revoked-tenant denial, stale forward response discard, invalid keys / closed-listbox
  activation, unauthorized scopes & collector restrictions, unsafe URLs / private query
  values, malformed fixtures, private-key leaks, and passive-only capability boundaries.

All tenant IDs, device IDs, selection handles, catalog identifiers, queries, and tokens
are strictly synthetic placeholders (`"synthetic": true`,
`"contains_real_pii_or_serials": false`).
