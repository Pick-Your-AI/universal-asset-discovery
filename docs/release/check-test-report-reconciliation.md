# Check Test-Report Reconciliation

- **Issue:** [UAD-E17-WP04-T01-ST01 (#1304)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1304)
- **Parent:** [UAD-E17-WP04-T01 (#1281)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1281) · [UAD-E17-WP04 (#1260)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1260)
- **Role:** `DEVOPS_ENGINEER`
- **Deliverable:** [test-all](../../scripts/test-all)
- **Synthetic Fixtures:** [reconciliation-cases.json](../../tests/fixtures/release/e17-wp04-st01/reconciliation-cases.json)
- **Contract Tests:** [test_e17_wp04_st01_check_test_report_reconciliation.py](../../tests/contracts/test_e17_wp04_st01_check_test_report_reconciliation.py)

## 1. Reconciliation Contract

`scripts/test-all` runs pytest suites by explicit selector (`--suite`) and aggregates/reconciles JUnit XML reports from separate selectors and variants (`--report <suite>[:<variant>]=<path>`) fail-closed:

1. **Namespaced duplicate IDs across selectors and variants:** Every testcase is assigned a deterministic `namespaced_id` (`<suite>/<variant>::<raw_id>`) while preserving `raw_id`, `suite`, `variant`, and `source_report`. Identical test IDs from separate selectors (e.g., `unit` vs `contracts`) or variants (e.g., `linux` vs `macos`) stay distinct and never collapse totals; duplicate IDs within the exact same `(suite, variant)` or duplicate `(suite, variant)` report inputs are rejected (`duplicate_testcase_id`, `duplicate_selector_variant`).
2. **Exact test revision recording:** `resolve_test_revision` records the explicit `--test-revision`, git `HEAD` commit SHA in `--work-dir`, or explicit `"unverified"` (`test_revision_verified: false`). Conflicting revisions across selector reports or malformed revision identifiers fail closed (`revision_mismatch`, `invalid_test_revision`).
3. **Strict JUnit XML parsing & fail-closed rejection:** `parse_junit_report` rejects missing files (`missing_report_file`), malformed/empty XML (`malformed_xml`), invalid root tags (`invalid_junit_root`), empty `<testsuites>` (`empty_junit_report`), non-integer/negative counts (`invalid_junit_counts`), and internal `<testsuite>` vs `<testcase>` mismatches (`junit_internal_count_mismatch`).
4. **Pass/fail/error/skip reconciliation by suite and variant:** `reconcile_junit_against_summary` verifies that the merged JUnit XML reconciles exactly with the per-`(suite, variant)` and overall `tests`, `passed`, `failures`, `errors`, and `skipped` totals (`reconciliation_mismatch` on any discrepancy).

## 2. Scenario Matrix (`UAD-E17-WP04-T01-ST01`)

<!-- BEGIN e17-wp04-st01-reconciliation-matrix -->
| Case ID | Kind | Expected Reconciled | Expected Reason |
| --- | --- | --- | --- |
| `st01_pos_two_selectors_reconciled` | `positive` | `true` | `reconciled` |
| `st01_pos_selectors_with_failure_and_skip_reconciled` | `positive` | `true` | `reconciled` |
| `st01_neg_two_tiny_reports_plus_malformed_xml` | `negative_control` | `false` | `malformed_xml` |
| `st01_neg_empty_xml_report` | `negative_control` | `false` | `malformed_xml` |
| `st01_neg_invalid_root_tag` | `negative_control` | `false` | `invalid_junit_root` |
| `st01_neg_empty_testsuites` | `negative_control` | `false` | `empty_junit_report` |
| `st01_neg_non_integer_count` | `negative_control` | `false` | `invalid_junit_counts` |
| `st01_neg_internal_count_mismatch` | `negative_control` | `false` | `junit_internal_count_mismatch` |
| `st01_neg_summary_reconciliation_mismatch` | `negative_control` | `false` | `reconciliation_mismatch` |
| `st01_neg_revision_drift_across_selectors` | `negative_control` | `false` | `revision_mismatch` |
| `st01_neg_invalid_test_revision` | `negative_control` | `false` | `invalid_test_revision` |
| `st01_neg_duplicate_selector_variant` | `negative_control` | `false` | `duplicate_selector_variant` |
| `st01_neg_intra_selector_duplicate_testcase_id` | `negative_control` | `false` | `duplicate_testcase_id` |
| `st01_neg_missing_report_file` | `negative_control` | `false` | `missing_report_file` |
<!-- END e17-wp04-st01-reconciliation-matrix -->

## 3. Architectural Constraints & Offline Verification

- PostgreSQL separates `user_data`, `hardware_catalog`, and `software_catalog`; unit-specific records stay inside `user_data` and never enter CI test reports.
- Source report lineage (`source_report`, `raw_id`, `suite`, `variant`) and unverified revision states (`test_revision: "unverified"`, `test_revision_verified: false`) remain explicit.
- All verification runs 100% offline using Python 3.12+ standard library + pytest and synthetic fixtures (`synthetic_only: true`, `contains_real_pii_or_serials: false`, `operational_approval_granted: false`).
