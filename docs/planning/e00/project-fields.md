# E00 Project Fields and Views: Inputs, Expected Outputs and Owner Gates

- **Issue:** [#158](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/158) (`UAD-E00-WP05-T01`)
- **Opens:** E00 foundation (parent `UAD-E00-WP05` #48)
- **Contract:** typed Status, Epic, Phase, Owner and dependency metadata with stable option keys; board, roadmap and blocked views specified without assuming API support
- **Test suite:** `docs/planning/e00/test_e00_project_fields.py`
- **Boundary:** synthetic inputs only. No live network or GitHub API calls, no tokens or secrets committed. Field and view definitions are read-only; unknown view mutation stays manual.

## 1. Purpose

Define the project field set (typed Status, Epic, Phase, Owner and dependency metadata) backed by stable option keys, and the three views (board, roadmap, blocked) as filters without assuming API support. Every field and view maps to GraphQL (ProjectV2) or a documented human setup step. Duplicate field names and option collisions are refused.

## 2. Typed fields

<!-- BEGIN fields -->
| Field | Type | Stable option keys | GraphQL / human setup |
| --- | --- | --- | --- |
| Status | single_select | `status::todo`, `status::ready`, `status::in_progress`, `status::blocked`, `status::done` | `ProjectV2SingleSelectField`; option keys are the documented option names |
| Epic | single_select | `epic::none`, `epic::e00-foundation`, `epic::e03-runtime`, `epic::e04-boinc`, `epic::e05-fah`, `epic::e06-integration`, `epic::e12-ingest`, `epic::e16-security`, `epic::e19-docs` | `ProjectV2SingleSelectField`; created once by a human with the documented option list |
| Phase | single_select | `phase::planning`, `phase::execution`, `phase::review`, `phase::delivered` | `ProjectV2SingleSelectField` |
| Owner | text | (none) | `ProjectV2Field` of type TEXT; value is one human owner handle |
| Dependency metadata | text | (none) | `ProjectV2Field` of type TEXT; value is the `Refs #n` block text, never interpreted programmatically |
<!-- END fields -->

Field types are fixed. A value that does not fit the declared type (for example a multi-value for `Owner`) is refused by the registrar.

## 3. Views

<!-- BEGIN views -->
| View | Filter (specified, not assumed) | GraphQL / human setup |
| --- | --- | --- |
| board | `Status != done` grouped by `Status` | `ProjectV2View` with `group_by` on the Status field; filter is a documented manual setup when the API lacks filter support |
| roadmap | `Phase != delivered` sorted by `Phase` | `ProjectV2View` sorted by the Phase field; sort is a documented manual setup when the API lacks sort support |
| blocked | `Status == blocked` | `ProjectV2View` with a Status filter; documented manual setup when the API lacks filter support |
<!-- END views -->

No view assumes filter, sort, or group-by API support. Where the API cannot express a filter, the doc records the human setup step and the view is maintained manually.

## 4. Registrars and gates

<!-- BEGIN gates -->
- Duplicate field name -> refused (`duplicate_field_name`).
- Option collision (the same option key under two different fields) -> refused (`option_collision`).
- Unknown view mutation -> `manual` disposition; never silently created or dropped.
- Registrar operations are read-shaped; no create/update call is issued by this contract.
<!-- END gates -->

## 5. Verification

```text
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q docs/planning/e00/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 /tmp/uad-preflight-audit.py . main
```
