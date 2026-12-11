# E15-20 Synthetic Responsive Design Fixtures (`UAD-E15-WP20-T01-ST01`)

Synthetic-only offline test fixtures, expected outcomes, and negative controls for
[UAD-E15-WP20-T01-ST01](../../../../../../prompts/work-items/UAD-E15-WP20-T01-ST01.md) (#1179),
supporting [UAD-E15-WP20-T01](../../../../../../prompts/work-items/UAD-E15-WP20-T01.md) (#1153)
and verifying `docs/architecture/contracts/e15-20-responsive-layout.md` against:

- `apps/dashboard/responsive/layout/e15_wp20_preserve_information_and_actions_at_agreed_mobil_model.py`
- `apps/dashboard/responsive/layout/fixtures.json`

## Files

- `cases.json`: Synthetic-only golden responsive design scenarios and expected outcomes covering:
  - **Agreed viewport widths & text zoom reflow**: all agreed presets (`mobile-min` `320x568`,
    `mobile-standard` `375x667`, `tablet-min` `640x900`, `tablet-standard` `768x1024`,
    `desktop-min` `1024x768`, `desktop-standard` `1280x800`, `desktop-wide` `1440x900`)
    across `100%`, `150%`, `200%`, and `400%` text zoom, verifying base/effective breakpoint
    classification, effective CSS width, and WCAG 2.2 AA 1.4.10 reflow triggers.
  - **Critical action & information preservation across all 7 views**: `device-inventory`,
    `device-details-evidence`, `installations-list`, `consent-interface`, `export-download`,
    `hardware-compare`, and `software-compare` across `user_data`, `hardware_catalog`, and
    `software_catalog`, verifying overflow menu triggers, `>= 44x44 px` targets, `>= 8 px`
    spacing, non-color-only `unverified`/`conflicting`/`unknown` provenance markers, passive-only
    capabilities, and unchecked-by-default compute opt-in.
  - **Long labels**: clean wrapping and keyboard/touch-accessible `ellipsis_with_full_disclosure`
    for long hardware names, Debian epoch/tilde versions, RPM/SemVer strings, and canonical
    PURLs without clipping, horizontal overflow, or truncation of provenance badges.
  - **Wide comparisons**: accessible narrow/zoomed alternatives (`stacked_cards`,
    `column_switcher`, and desktop/tablet `scoped_scroll_region` or `table`) preserving all
    columns, display units, side headings, and `verified`/`unverified`/`unknown`/`disputed`
    comparison statuses without inferred differences.
  - **Touch, keyboard, tenant-switch purge, and boundary states**: `Tab`, `Shift+Tab`, `Enter`,
    `Space`, `Escape` focus restoration, `ArrowLeft`/`ArrowRight`/`ArrowUp`/`ArrowDown`,
    `Home`/`End`, `tap`, `scroll_into_view`, `swipe_region` with single-pointer fallback,
    tenant-switch cache purge, and `loading`/`slow`/`ready`/`empty`/`denied`/`error` boundaries.
- `negative-controls.json`: Synthetic fail-closed negative controls covering:
  - **Viewport & zoom rejections**: `< 320 px` width, `< 256 px` height, `< 100%` or `> 400%`
    text zoom, and non-integer/boolean dimensions.
  - **Layout, action & provenance violations**: hidden/display-none/aria-hidden/unscrollable/
    obscured/undersized/tight-spacing/hover-only/non-keyboard/non-touch actions, missing or
    inaccessible overflow triggers, broken shell skip links, pre-checked compute opt-in,
    dropped/hidden/clipped info fields, color-only or hidden unverified provenance, and
    horizontal overflow/text clipping/overlap.
  - **Long label & wide comparison failures**: `clip` and `overflow_hidden` policies, hover-only
    or inaccessible disclosures, truncated provenance badges, raw unadapted `table` on narrow
    viewports, `scoped_scroll_region` on zoomed mobile (`200%`), missing scroll buttons or
    sticky headers, dropped columns/statuses, inferred differences, and invalid modes.
  - **Touch/keyboard & three-collections isolation errors**: undersized/hover-only/hidden touch
    targets, swipe without button/keyboard fallback, unsupported keys/gestures, missing skip
    link first focus, unauthenticated/revoked/expired/mismatched/missing-scope private access,
    cross-tenant rows, tenant context on `shared_catalog`, unit records in `shared_catalog`,
    private UUID/handle/token leakage, ambiguous boundary error mapping, and non-synthetic
    fixture rejection (`synthetic: false`).

All tenants, devices, installations, labels, and identifiers are strictly synthetic
(`"synthetic": true`, `"synthetic_only": true`, `"contains_real_pii_or_serials": false`).
