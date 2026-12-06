# E15-20 - Dashboard Responsive Layout Contract

Status: Accepted initial contract for `UAD-E15-WP20-T01` ([#1153](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1153))

Parent: `UAD-E15-WP20` ([#1137](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1137)) - native children: fixtures [#1179](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1179), contract verification [#1180](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1180). Builds on E15-01 (`e15-01-architecture-shell.md`), E15-03 (`e15-03-devices-inventory.md`), E15-04 (`e15-04-devices-details.md`), E15-06 (`e15-06-hardware-compare.md`), E15-08 (`e15-08-software-compare.md`), E15-09 (`e15-09-installations-list.md`), E15-16 (`e15-16-export-download.md`), E15-18 (`e15-18-consent-interface.md`), and E15-19 (`e15-19-a11y-verification.md`).

## 1. Purpose and scope

This contract defines how the UAD dashboard preserves information and critical actions across agreed mobile, tablet, and desktop viewport widths and text zoom levels across the three independent collections (`user_data`, `hardware_catalog`, `software_catalog`):

- **No critical action hidden or unscrollable:** every view keeps all declared critical actions visible or reachable via an explicitly labeled, keyboard- and touch-accessible disclosure trigger (`>= 44x44 px`, `>= 8 px` spacing, unobscured, scrollable into view, never hover-only).
- **Information & provenance preservation:** status badges, source lineage, passive-only markers, compute opt-in separation, and `unverified` / `conflicting` / `unknown` caveats remain visible and non-color-only at every breakpoint down to `320 px` and up to `400%` zoom.
- **Long labels without loss:** long hardware names, Debian/RPM/SemVer strings, and PURLs wrap cleanly or expose full text via keyboard- and touch-accessible disclosures (never `clip`, `overflow: hidden`, or hover-only tooltips).
- **Wide comparisons offer accessible alternatives:** wide multi-column comparisons (`hardware-compare`, `software-compare`) provide `stacked_cards`, `column_switcher`, or a keyboard-focusable `scoped_scroll_region` with sticky row headers and single-pointer scroll controls on narrow/zoomed viewports, while zoomed narrow viewports (`mobile` at `>= 200%`) require `stacked_cards` or `column_switcher`.

Implementation: `apps/dashboard/responsive/layout/e15_wp20_preserve_information_and_actions_at_agreed_mobil_model.py`. Fixture: `apps/dashboard/responsive/layout/fixtures.json`. Tests: `apps/dashboard/responsive/layout/test_e15_wp20_preserve_information_and_actions_at_agreed_mobil.py`.

Responsive inspection is strictly passive and read-only (`capabilities: {"read_only": true, "passive_only": true, "compute_opt_in_required": true, "raw_export_allowed": false, "actions": []}`), never triggering collectors or BOINC/Folding@home workloads (ADR 0002).

## 2. Agreed viewport widths and zoom reflow

Breakpoints inherit `dashboard_a11y.BREAKPOINTS_PX` (`mobile: 640`, `tablet: 1024`) with a `320 x 256 px` minimum reflow baseline (WCAG 2.2 AA 1.4.10) and `100%..400%` text zoom validation (`classify_breakpoint`).

<!-- BEGIN BREAKPOINT TABLE -->
| preset | width_px | height_px | band |
|---|---|---|---|
| `mobile-min` | 320 | 568 | `mobile` |
| `mobile-standard` | 375 | 667 | `mobile` |
| `tablet-min` | 640 | 900 | `tablet` |
| `tablet-standard` | 768 | 1024 | `tablet` |
| `desktop-min` | 1024 | 768 | `desktop` |
| `desktop-standard` | 1280 | 800 | `desktop` |
| `desktop-wide` | 1440 | 900 | `desktop` |
<!-- END BREAKPOINT TABLE -->

- Viewports below `320 px` wide or `256 px` tall fail closed (`unsupported_viewport_width` / `unsupported_viewport_height`).
- Text zoom outside `100..400%` fails closed (`unsupported_text_zoom`).
- At `mobile` widths (`< 640 px`) or `text_zoom_pct >= 200%` (or effective CSS width `(width_px * 100) // text_zoom_pct < 640`), `reflow_required` becomes `true`, collapsing multi-column layouts cleanly into stacked cards/sections with `page_horizontal_overflow: false`, `text_clipped: false`, and `overlap_detected: false`.
- Shell DOM landmark order (`banner`, `navigation`, `main#main-content`, `contentinfo`) and first-focusable skip link (`#main-content`) remain preserved at every width.

## 3. Views, critical actions, and three-collections boundaries

<!-- BEGIN VIEW TABLE -->
| view_id | route | plane | collection | wide_comparison | critical_actions |
|---|---|---|---|---|---|
| `device-inventory` | `/inventory/devices` | `private_user_device` | `user_data` | `False` | `inspect_device`, `sort_inventory`, `filter_inventory`, `clear_filters`, `switch_tenant` |
| `device-details-evidence` | `/devices/selection/evidence/source` | `private_user_device` | `user_data` | `False` | `toggle_source_evidence`, `inspect_lineage`, `back_to_inventory` |
| `installations-list` | `/inventory/software` | `private_user_device` | `user_data` | `False` | `inspect_installation`, `filter_installations`, `sort_installations` |
| `consent-interface` | `/privacy/consents` | `private_user_device` | `user_data` | `False` | `grant_passive_discovery`, `opt_in_compute`, `revoke_grant`, `review_consequences` |
| `export-download` | `/privacy/exports` | `private_user_device` | `user_data` | `False` | `select_fields`, `request_export`, `download_export` |
| `hardware-compare` | `/catalog/hardware/compare` | `shared_catalog` | `hardware_catalog` | `True` | `swap_revisions`, `filter_differences`, `inspect_revision_evidence`, `switch_compare_presentation` |
| `software-compare` | `/catalog/software/compare` | `shared_catalog` | `software_catalog` | `True` | `swap_releases`, `filter_platform`, `inspect_evidence_rights`, `switch_compare_presentation` |
<!-- END VIEW TABLE -->

- **Private user/device plane (`user_data`):** requires session-bound `current_tenant_id`, active membership matching `current_tenant_id`, and view `required_scope` fail-closed before layout evaluation. Cross-tenant rows raise `cross_tenant_record`, and `switch_tenant` purges cached state immediately.
- **Shared catalog plane (`hardware_catalog`, `software_catalog`):** rejects any tenant context (`tenant_context_on_shared_catalog`) and any unit-specific fields (`unit_record_in_shared_catalog`: `tenant_id`, `device_id`, `serial`, `serial_number`, `udid`, `enrollment_id`, `mac_address`, `raw_payload`).
- **No private data leakage (`assert_non_private_text`):** action labels, visible field summaries, and responsive announcements reject UUIDs, emails, MAC addresses, 16+ hex strings, opaque handles (`dev_*`, `tnt_*`, `unit_*`), and raw/unit prefixes.

## 4. Long labels and provenance preservation

- `evaluate_long_label` accepts `wrap` (with `clipped: false`, `horizontal_overflow: false`, `overlaps_adjacent: false`, `line_height_ratio >= 1.2`) or `ellipsis_with_full_disclosure` (only when `full_text_accessible: true`, `disclosure_keyboard_and_touch: true`, and `hover_only_disclosure: false`).
- `clip` or `overflow_hidden` policies fail (`label_clipped_or_hidden`).
- Unverified, conflicting, or unknown provenance badges (`Unverified [!]`, `Conflicting`, `Unknown`) must remain non-color-only (`non_color_only: true`) and never be truncated away (`provenance_badge_truncated`).

## 5. Wide comparisons and accessible alternatives

Wide multi-column comparisons (`hardware-compare`, `software-compare`) must satisfy `evaluate_wide_comparison`:

- **Desktop (`>= 1024 px` effective width without overflow):** `table` mode is allowed with `role="table"`, `caption`, `scope="col"`, `scope="row"`, `page_horizontal_overflow: false`, and declared narrow alternatives.
- **Narrow or zoomed viewports (`mobile`, `tablet`, `text_zoom_pct >= 200`, or `table_overflows_viewport: true`):** unadapted `table` mode fails (`wide_comparison_lacks_accessible_alternative`). Views must present one of:
  - `stacked_cards`: vertical cards with explicit side headings (`Left` / `Right`), preserved display units, and preserved `verified` / `unverified` / `unknown` / `disputed` statuses;
  - `column_switcher`: keyboard- and touch-accessible (`>= 44x44 px`) switcher exposing every comparison column without omission;
  - `scoped_scroll_region`: `role="region"` with non-empty `aria-label`, `tabindex="0"` (`region_focusable: true`), `sticky_row_header: true`, `keyboard_scrollable: true`, `scroll_buttons_available: true` (WCAG 2.2 2.5.1), and `page_horizontal_overflow: false`. On zoomed mobile (`effective_breakpoint == "mobile"` and `text_zoom_pct >= 200`), `scoped_scroll_region` alone is rejected (`zoomed_mobile_requires_stacked_or_switcher`); `stacked_cards` or `column_switcher` is required.
- Comparison rows never drop columns (`dropped_columns: []`), drop statuses (`dropped_statuses: []`), or infer differences for missing/unknown cells (`inferred_differences: 0`).

## 6. Touch, keyboard, and boundary interactions

- `ResponsiveInteractionSession` verifies both keyboard (`Tab`, `Shift+Tab`, `Enter`, `Space`, `Escape`, `ArrowDown`, `ArrowUp`, `ArrowLeft`, `ArrowRight`, `Home`, `End`) and touch (`tap`, `scroll_into_view`, `swipe_region`) parity:
  - `Escape` closes mobile navigation drawers or overflow action menus and returns focus to the trigger control without focus traps (`focus_trapped: false`).
  - Every interactive touch target is `>= 44x44 px` with `>= 8 px` spacing and `hover_only: false`.
  - Horizontal `swipe_region` requires an explicit button or keyboard fallback (`has_button_or_keyboard_fallback: true`, WCAG 2.2 2.5.1).
- `evaluate_boundary_state` preserves `loading` (`< 1500 ms`), `slow` (`>= 1500 ms`), `ready`, `empty`, `denied` (`401`/`402`/`403`, assertive), and `error` (`400`/`404`/`429`/`5xx`, assertive) semantics with accessible recovery actions at `320 px` and `200%`–`400%` zoom.

## 7. Executable contract and tests

```text
PYTHONPATH=packages pytest -p no:cacheprovider -q apps/dashboard/responsive/layout/
```

## 8. Deferred

- Live browser CSS rendering, visual pixel diffing, and hardware touch-screen gesture capture are outside this offline stdlib Python contract; layout invariants are evaluated deterministically against structural snapshots and fixtures.
- Native children [#1179](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1179) and [#1180](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1180) own the planned `tests/fixtures/uad/e15/responsive/layout/` and `tests/contracts/uad/e15/responsive/layout/` artifact paths.
- `project/platform-matrix.yaml` remains `not-yet-verified`.

## 9. References

- E15-01 shell: `docs/architecture/contracts/e15-01-architecture-shell.md`
- E15-03 device inventory: `docs/architecture/contracts/e15-03-devices-inventory.md`
- E15-06 hardware compare: `docs/architecture/contracts/e15-06-hardware-compare.md`
- E15-08 software compare: `docs/architecture/contracts/e15-08-software-compare.md`
- E15-18 consent interface: `docs/architecture/contracts/e15-18-consent-interface.md`
- E15-19 a11y verification: `docs/architecture/contracts/e15-19-a11y-verification.md`
- Three collections: `docs/architecture/three-collections.md`
- Passive source contract: `docs/adrs/0002-passive-source-contract.md`
- WCAG 2.2 (Reflow 1.4.10, Pointer Gestures 2.5.1, Target Size 2.5.8): https://www.w3.org/TR/WCAG22/
