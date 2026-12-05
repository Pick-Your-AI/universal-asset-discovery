# UAD-E18-WP12-T01-ST01 — Record Windows permission baseline

## Description
Capture OS build, architecture, standard-user mode and enabled read surface from an isolated account without credentials in output.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1376)

## Parent
[UAD-E18-WP12-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1354)

## Objective and scope
Capture OS build, architecture, standard-user mode and enabled read surface from an isolated account without credentials in output.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Capture OS build, architecture, standard-user mode and enabled read surface from an isolated account without credentials in output.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] Compare fixture results to native receipts only when an approved test VM exists.

## Testing requirements
- Compare fixture results to native receipts only when an approved test VM exists.

## Deliverables
- `tests/platform/windows/test_inventory_surface.py`

## Agent role and prompt
[WINDOWS_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/WINDOWS_ENGINEER.md) · Prompt ID `UAD-E18-WP12-T01-ST01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E18-WP12-T01-ST01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1376 as WINDOWS_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
