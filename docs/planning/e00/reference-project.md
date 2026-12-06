# E00 Reference Project Configuration Capture

- **Issue:** [#156](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/156) (`UAD-E00-WP04-T01`)
- **Opens:** E00 foundation (parent `UAD-E00-WP04` #47)
- **Contract:** read-only reference project configuration capture, offline-replayable
- **Test suite:** `docs/planning/e00/test_e00_reference_project.py`
- **Boundary:** synthetic inputs only. No live network or GitHub API calls, no tokens or secrets committed. The capture is read-only and never clones members or issue bodies.

## 1. Purpose

Capture a redacted, versioned snapshot of a reference GitHub Project's
**configuration** (not its data). Only allowlisted metadata is recorded; the
snapshot is paired with a feature gap list of unsupported API view/automation
properties.

## 2. Allowlisted metadata

| Category | Captured |
| --- | --- |
| Fields | `field_id`, `name`, `type`, `options`, `visibility` |
| Views | `view_id`, `name`, `group_by`, `visible_fields` |
| Automation | `automation_id`, `name`, `enabled`, `trigger` |

## 3. Redaction

A field whose `type` is a user/assignee type, or whose `visibility` is `hidden`,
is redacted: its `name` and `options` are withheld (`redacted: true`) and only
`field_id`, `type` and `visibility` are recorded. No user identity or hidden
field content is cloned.

## 4. Never clone members or issue bodies

The capture reads only `read_fields`, `read_views`, and `read_automation`.
Members and issue bodies are never among the operations.

## 5. Feature gap list

The snapshot records unsupported API view/automation properties explicitly:

- `view.board_column_limit_override`
- `view.custom_field_sorting`
- `automation.sla_tracking`
- `automation.cross_project_rules`

An inaccessible setting is recorded as `state: "unknown"` — never guessed.

## 6. Snapshot shape

```text
reference_snapshot
  version: <contract version>
  captured_at: <UTC timestamp>
  fields: [{field_id, name?, type, options?, visibility, redacted?}]
  views: [{view_id, name, group_by, visible_fields}]
  automation: [{automation_id, name, enabled, trigger?} | {automation_id, state: "unknown"}]
  feature_gaps: [unsupported view/automation properties]
```

## 7. Relation to the three collections

This capture governs project configuration metadata only. It does not touch
the data plane: PostgreSQL separation of `user_data`, `hardware_catalog`, and
`software_catalog` and all passive-discovery boundaries follow the
[three collections](../../architecture/three-collections.md) contract
unchanged.

## 8. Verification

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages pytest -p no:cacheprovider -q docs/planning/e00/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 /tmp/uad-preflight-audit.py <worktree> main
```
