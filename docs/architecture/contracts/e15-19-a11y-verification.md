# E15-19 - Dashboard Accessibility Verification Contract

Status: Accepted initial contract for `UAD-E15-WP19-T01` ([#1152](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1152))

Parent: `UAD-E15-WP19` ([#1136](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1136)) - native children: fixtures [#1177](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1177), contract verification [#1178](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1178). Builds on E15-01 (dashboard shell), E15-03 (device inventory), E15-06 (hardware compare), E15-08 (software compare), E15-09 (installations list), E15-12 (source evidence), E15-13 (scoped search), and E15-14 (query filters).

## 1. Purpose and scope

This contract defines keyboard navigation, semantic structure, screen-reader announcements, automated Axe verification fixtures, and manual assistive-device acceptance for the dashboard across UAD's three independent collections (`user_data`, `hardware_catalog`, `software_catalog`):

- **Key task paths navigable with visible focus and clear status:** every primary private-plane and shared-catalog workflow supports deterministic keyboard traversal (`Tab`, `Shift+Tab`, `ArrowDown`, `ArrowUp`, `Home`, `End`, `PageDown`, `PageUp`, `Enter`, `Space`, `Escape`), visible and unobscured focus indicators (WCAG 2.2 AA 2.4.7 & 2.4.11), 44x44 px target sizing, and non-color-only status/provenance semantics.
- **Focused row changes & screen-reader announcements:** moving row focus, sorting/filtering, or removing a focused row updates `aria-activedescendant` / roving `tabindex="0"` and emits polite, non-private live-region announcements (`status-region`) without leaking tenant IDs, device UUIDs, serial numbers, or raw payloads.
- **Automated results do not substitute for device evidence:** passing offline Axe checks is necessary but never sufficient for acceptance (`acceptance_ready: false` whenever manual assistive-device evidence is absent, incomplete, or failed; attempting to substitute automated results raises `automated_cannot_substitute_for_device_evidence`).

Implementation: `apps/dashboard/a11y/verification/e15_wp19_keyboard_semantics_and_manual_assistive_device_a_model.py`. Fixture: `apps/dashboard/a11y/verification/fixtures.json`. Tests: `apps/dashboard/a11y/verification/test_e15_wp19_keyboard_semantics_and_manual_assistive_device_a.py`.

Verification is strictly passive and read-only (`capabilities: {"read_only": true, "passive_only": true, "compute_opt_in_required": true, "raw_export_allowed": false, "actions": []}`): inspecting accessibility state or navigating rows never triggers collectors, device scans, or BOINC/Folding@home compute workloads (ADR 0002).

## 2. Key task paths and three-collections boundaries

<!-- BEGIN TASK_PATH TABLE -->
| task_id | route | plane | collection | primary_role | row_nav |
|---|---|---|---|---|---|
| `inventory-devices-table` | `/inventory/devices` | private_user_device | `user_data` | `table` | `True` |
| `device-details-evidence` | `/devices/selection/evidence/source` | private_user_device | `user_data` | `region` | `False` |
| `installations-list` | `/inventory/software` | private_user_device | `user_data` | `table` | `True` |
| `scoped-search` | `/search` | private_user_device | `user_data` | `combobox` | `True` |
| `query-filters` | `/inventory/devices` | private_user_device | `user_data` | `search` | `False` |
| `hardware-catalog-compare` | `/catalog/hardware` | shared_catalog | `hardware_catalog` | `table` | `True` |
| `software-catalog-compare` | `/catalog/software` | shared_catalog | `software_catalog` | `table` | `True` |
<!-- END TASK_PATH TABLE -->

- **Private user/device plane (`user_data`):** requires session-bound `current_tenant_id`, active membership matching `current_tenant_id`, and `tenant:read` scope before any rows, announcements, or verification reports render. Foreign tenant rows raise `cross_tenant_record`.
- **Shared catalog plane (`hardware_catalog`, `software_catalog`):** rejects any tenant context (`tenant_context_on_shared_catalog`) and rejects any unit-specific fields (`unit_record_in_shared_catalog`).
- **Tenant switch (`swap_tenant`):** purges prior-tenant rows, `active_index`, and `selected_row_key` immediately, re-authorizes the new tenant fail-closed, and resets focus cleanly without retaining prior-tenant announcements.

## 3. Keyboard navigation, visible focus, and focused row changes

- **Landmarks & skip link:** DOM landmark order (`banner`, `navigation`, `main#main-content`, `contentinfo`) and first-focusable skip link (`#main-content`) inherit E15-01 (`dashboard_a11y.validate_a11y_contract`).
- **Visible & unobscured focus (`FocusIndicator`):** minimum `2 px` focus outline, `>= 3.0:1` focus indicator contrast (WCAG 2.2 2.4.7), `obscured: false` against sticky headers/bars (WCAG 2.2 2.4.11), `>= 44 px` target size, `focus_trapped: false`, and `>= 4.5:1` text contrast.
- **Focused row navigation (`FocusedRowNavigator`):**
  - `ArrowDown` / `ArrowUp` / `Home` / `End` / `PageDown` / `PageUp` move `active_index`, update roving `tabindex` (`0` on focused row, `-1` on others) and `aria_activedescendant`, and emit a polite `row_focus_change` announcement.
  - `Enter` / `Space` select the focused row (`selected_row_key`); `Escape` clears selection and returns focus to the container without trapping focus; `Tab` / `Shift+Tab` exit the widget cleanly.
  - **Row set mutations (`apply_row_mutation`):** when sorting, filtering, or deleting rows changes the active slice, focus stays on the matching `row_key` if still present, moves deterministically to the nearest surviving row if removed, or moves to `main-content` when zero rows remain.

## 4. Screen-reader announcements and non-private status clarity

- **Live regions:** `status-region` (`role="status"`, `aria-live="polite"`, `aria-atomic="true"`) handles `loading`, `slow`, `ready`, `empty`, `row_focus_change`, `row_mutation`, and `disclosure_toggle`. `alert-region` (`role="alert"`, `aria-live="assertive"`, `aria-atomic="true"`) handles `denied` and `error` with canonical E13 error catalog text only.
- **Provenance & passive-only clarity:** announcements always state explicit human-readable status (`Online`, `Offline (stale)`, `Unobserved`, `Evidenced`, `Unresolved`), explicit provenance (`Verified`, `Unverified`, `Conflicting sources`, `Partial provenance`, `Unknown provenance`), and `Passive only` / `Compute opted in` without relying on color alone (`non_color_only: true`).
- **Zero private leakage (`assert_non_private_text`):** announcements, accessible names, and checklist notes fail closed if they contain UUIDs, email addresses, MAC addresses, 16+ hex strings, opaque handles (`dev_*`, `tnt_*`, `unit_*`), or raw/unit key prefixes (`serial:`, `tenant_id=`, etc.).

## 5. Automated Axe verification vs. manual assistive-device acceptance

- **Offline Axe fixture evaluator (`evaluate_axe_fixture`):** checks shell landmarks/skip-link/live-regions, table `role`/`caption`/`scope` headers or combobox `aria-controls`/`aria-expanded`, non-empty accessible names, visible/unobscured focus, `>= 44 px` target size, contrast ratios, non-color-only semantics, and live-region announcement validity.
- **Manual assistive-device checklist (`evaluate_manual_checklist`):** requires at least one real screen-reader profile (`nvda_firefox_windows`, `jaws_edge_windows`, `voiceover_safari_macos`, `voiceover_ios`, `talkback_chrome_android`, or `orca_firefox_linux`) and `passed` status with non-empty sanitized notes on every mandatory check below:

<!-- BEGIN CHECKLIST TABLE -->
| check_id | category | wcag | required | summary |
|---|---|---|---|---|
| `CHK-KB-01` | `keyboard_navigation` | 2.4.1, 2.4.3 | `True` | Skip link to #main-content is first Tab stop and moves focus visibly. |
| `CHK-KB-02` | `keyboard_navigation` | 2.1.1, 2.1.2 | `True` | All key task-path controls operate via keyboard with zero focus traps. |
| `CHK-KB-03` | `visible_focus` | 2.4.7, 2.4.11, 2.5.8 | `True` | Focus ring (>= 2px, >= 3:1) stays visible and unobscured; >= 44px targets. |
| `CHK-ROW-01` | `focused_row_changes` | 1.3.1, 2.1.1, 2.4.3, 4.1.2 | `True` | Focused row changes (ArrowDown/Up/Home/End) update active row and tabindex cleanly. |
| `CHK-ROW-02` | `focused_row_changes` | 2.4.3, 2.4.7, 4.1.3 | `True` | Sort, filter, pagination, or row removal preserves or recovers row focus predictably. |
| `CHK-SR-01` | `screen_reader_announcements` | 1.3.1, 1.4.1, 4.1.3 | `True` | Screen reader announces row position, status, and unverified/conflicting provenance without raw IDs. |
| `CHK-SR-02` | `screen_reader_announcements` | 4.1.3 | `True` | Polite status-region announces loading/slow/ready/empty; assertive alert-region announces denied/error. |
| `CHK-SR-03` | `screen_reader_announcements` | 1.3.1, 4.1.2, 4.1.3 | `True` | Disclosure aria-expanded, chip removal labels, and table caption/scope announce accurately. |
<!-- END CHECKLIST TABLE -->

- **Non-substitution rule (`verify_accessibility_acceptance`):** passing Axe returns `can_substitute_for_device_evidence: false`. If manual evidence is `None`, `incomplete`, or `failed`, `acceptance_ready` stays `false` (`incomplete_device_evidence` or `failed_manual_device_evidence`). Setting `substitute_automated_for_manual=True` raises `A11yVerificationError("automated_cannot_substitute_for_device_evidence")`.

## 6. Boundary states

<!-- BEGIN BOUNDARY TABLE -->
| state | input | boundary | politeness | aria_busy |
|---|---|---|---|---|
| `loading` | loading=True, elapsed_ms=400 | loading | polite | True |
| `slow` | loading=True, elapsed_ms=1500 | slow | polite | True |
| `ready` | http_status=200, item_count=2 | ready | polite | False |
| `empty` | http_status=200, item_count=0 | empty | polite | False |
| `denied-403` | http_status=403, code=UAD_AUTH_FORBIDDEN | denied | assertive | False |
| `denied-401` | http_status=401, code=UAD_AUTH_UNAUTHENTICATED | denied | assertive | False |
| `error-503` | http_status=503, code=UAD_DEPENDENCY_UNAVAILABLE | error | assertive | False |
| `error-400` | http_status=400, code=UAD_REQ_INVALID_FORMAT | error | assertive | False |
| `error-429` | http_status=429, code=UAD_RATE_LIMITED | error | assertive | False |
<!-- END BOUNDARY TABLE -->

## 7. Synthetic fixture cases

`apps/dashboard/a11y/verification/fixtures.json` is labeled `synthetic: true` and covers:

- `task_path_cases`: `private-inventory-authorized`, `shared-hardware-compare-authorized`, `shared-software-compare-authorized`, `private-inventory-revoked-denied`, `private-inventory-missing-scope-denied`, `private-inventory-tenant-mismatch-denied`, `shared-catalog-rejects-tenant-context`.
- `focused_row_cases`: `arrow-navigation-and-enter-selection`, `escape-clears-selection-and-tab-exits-cleanly`, `unverified-and-conflicting-provenance-spoken`, `shared-catalog-unknown-revision-spoken`.
- `axe_cases`: `axe-inventory-table-pass`, `axe-scoped-search-combobox-pass`, `axe-missing-landmark-and-skip-link-fail`, `axe-obscured-focus-small-target-color-only-fail`, `axe-combobox-missing-attrs-fail`.
- `manual_checklist_cases`: `manual-nvda-and-voiceover-complete-pass`, `manual-focused-row-announcement-failed`, `manual-checklist-incomplete-not-run`.
- `boundary_cases`: `loading-state`, `slow-state`, `ready-state`, `empty-incomplete-manual-evidence`, `denied-403-boundary`, `error-503-boundary`.

## 8. Executable contract and tests

```text
PYTHONPATH=packages pytest -p no:cacheprovider -q apps/dashboard/a11y/verification/
```

## 9. Deferred

- No live browser DOM, CSS pixel rendering, or live hardware screen-reader execution is run in this offline Python stdlib contract; the Axe evaluator models deterministic structural checks and manual assistive-device verification defines the required evidence gate before sign-off.
- Native children [#1177](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1177) and [#1178](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1178) own the planned `tests/fixtures/uad/e15/a11y/verification/` and `tests/contracts/uad/e15/a11y/verification/` artifact paths.
- `project/platform-matrix.yaml` remains `not-yet-verified`.

## 10. References

- E15-01 shell: `docs/architecture/contracts/e15-01-architecture-shell.md`
- E15-03 device inventory: `docs/architecture/contracts/e15-03-devices-inventory.md`
- E15-06 hardware compare: `docs/architecture/contracts/e15-06-hardware-compare.md`
- E15-08 software compare: `docs/architecture/contracts/e15-08-software-compare.md`
- E15-09 installations list: `docs/architecture/contracts/e15-09-installations-list.md`
- E15-12 source evidence: `docs/architecture/contracts/e15-12-evidence-source.md`
- E15-13 scoped search: `docs/architecture/contracts/e15-13-search-interface.md`
- E15-14 query filters: `docs/architecture/contracts/e15-14-query-filters.md`
- Three collections: `docs/architecture/three-collections.md`
- Passive source contract: `docs/adrs/0002-passive-source-contract.md`
- WCAG 2.2: https://www.w3.org/TR/WCAG22/
- WAI-ARIA 1.2: https://www.w3.org/TR/wai-aria-1.2/
