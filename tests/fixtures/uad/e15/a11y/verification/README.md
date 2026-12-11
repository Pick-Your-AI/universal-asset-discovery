# E15-19 Synthetic Accessibility Verification Fixtures (`UAD-E15-WP19-T01-ST01`)

Synthetic-only offline test fixtures, expected outcomes, and negative controls for
[UAD-E15-WP19-T01-ST01](../../../../../../prompts/work-items/UAD-E15-WP19-T01-ST01.md) (#1177),
supporting [UAD-E15-WP19-T01](../../../../../../prompts/work-items/UAD-E15-WP19-T01.md) (#1152)
and enforcing `docs/architecture/contracts/e15-19-a11y-verification.md` against:

- `apps/dashboard/a11y/verification/e15_wp19_keyboard_semantics_and_manual_assistive_device_a_model.py`
- `apps/dashboard/a11y/verification/fixtures.json`
- `apps/dashboard/architecture/shell/dashboard_a11y.py`
- `apps/dashboard/architecture/shell/dashboard_security.py`

## Files

- `cases.json`: Synthetic-only accessibility verification fixtures and explicit expected outcomes covering:
  - **Key task paths & three-collections isolation**: all seven E15-19 task paths across `user_data` (`private_user_device`), `hardware_catalog` (`shared_catalog`), and `software_catalog` (`shared_catalog`), enforcing read-only passive-only capabilities (`actions: []`, `raw_export_allowed: false`).
  - **Focused row changes & keyboard navigation**: deterministic `ArrowDown`, `ArrowUp`, `Home`, `End`, `PageDown`, `PageUp`, `Enter`, `Space`, `Escape`, `Tab`, and `Shift+Tab` state transitions, `roving_tabindex`, `aria_activedescendant`, sort/filter/removal focus recovery, empty-state focus recovery to `main-content`, and `swap_tenant` focus/selection purge.
  - **Screen-reader announcements**: polite `status-region` (`loading`, `slow`, `ready`, `empty`, `row_focus_change`, `row_mutation`, `disclosure_toggle`) and assertive `alert-region` (`denied`, `error`) live-region payloads with explicit non-color-only status, provenance (`Verified`, `Unverified`, `Conflicting sources`, `Partial provenance`, `Unknown provenance`), and `Passive only` / `Compute opted in` labels.
  - **Automated Axe verification fixtures**: passing WCAG 2.2 AA structural fixtures across `table`, `combobox`, `region`, and `search` primary roles with `can_substitute_for_device_evidence: false`.
  - **Manual assistive-device checklist**: complete passing manual evidence across all eight mandatory checks (`CHK-KB-01..03`, `CHK-ROW-01..02`, `CHK-SR-01..03`) and supported screen-reader profiles (`nvda_firefox_windows`, `voiceover_safari_macos`, `jaws_edge_windows`, `orca_firefox_linux`, `voiceover_ios`, `talkback_chrome_android`).
  - **Boundary states**: `loading`, `slow` (`>= 1500 ms`), `ready`, `empty`, `denied` (`401`/`403`), and `error` (`400`/`429`/`503`, plus `402`/`422`/generic fallback).
- `negative-controls.json`: Synthetic negative controls verifying fail-closed behavior:
  - **Task path access & three-collections rejections**: unknown task path, missing/invalid tenant context, missing/invalid/revoked/expired/mismatched membership, missing scope, `tenant_context_on_shared_catalog`, `unit_record_in_shared_catalog`, `cross_tenant_record`, `invalid_row_key`, and `unsupported_key`.
  - **Axe structural & WCAG 2.2 focus violations**: missing/invalid shell landmarks, skip-link or live-region defects, missing `table` or `combobox` ARIA semantics, empty node list, missing accessible names, invisible/low-contrast/obscured/trapped focus, sub-44 px targets, color-only cues, low text contrast, and non-synthetic Axe fixtures.
  - **Screen-reader announcement & privacy guards**: wrong politeness/role (`polite` vs `assertive`), missing `aria_atomic`, `aria_busy` mismatch, color-only announcement, empty labels, private UUID/email/MAC/hex/opaque-handle/`serial:` leakage in labels/notes/announcements, and forbidden private keys inside payloads.
  - **Manual checklist & non-substitution rule**: automated Axe pass without manual evidence (`incomplete_device_evidence`), explicit `substitute_automated_for_manual=true` rejection (`automated_cannot_substitute_for_device_evidence`), failed manual checks (`failed_manual_device_evidence`), incomplete (`not_run`/`blocked`/omitted) manual checks, failed Axe blocking acceptance even when manual evidence passes, keyboard-only profile without screen reader (`missing_screen_reader_profile`), empty notes on passed checks (`missing_check_evidence_notes`), and `task_id_mismatch`.
  - **Boundary & fixture validation**: `ambiguous_error_mapping` and `non_synthetic_fixture` rejection.

All tenants, rows, tester handles, and verification records are strictly synthetic
(`"synthetic": true`, `"synthetic_only": true`, `"contains_real_pii_or_serials": false`).
