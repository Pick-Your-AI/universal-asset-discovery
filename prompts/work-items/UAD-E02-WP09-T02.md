# UAD-E02-WP09-T02 — Prepare synthetic acceptance evidence for install-links

## Description
Author tests/fixtures/planning/e02/install-links.json with inputs or preconditions, expected output and failure state. No device/user telemetry, credentials or live operations. Test two versions on one device, stale report, explicit uninstall and inaccessible source.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/250)

## Parent
[UAD-E02-WP09](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/84)

## Objective and scope
Author tests/fixtures/planning/e02/install-links.json with inputs or preconditions, expected output and failure state. No device/user telemetry, credentials or live operations. Test two versions on one device, stale report, explicit uninstall and inaccessible source.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Author tests/fixtures/planning/e02/install-links.json with inputs or preconditions, expected output and failure state. No device/user telemetry, credentials or live operations. Test two versions on one device, stale report, explicit uninstall and inaccessible source.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E02-WP09-T02-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/275)

## Acceptance criteria
- [ ] The fixture exercises this behavior with explicit expected outcomes: Test two versions on one device, stale report, explicit uninstall and inaccessible source.

## Testing requirements
- Test two versions on one device, stale report, explicit uninstall and inaccessible source.

## Deliverables
- `tests/fixtures/planning/e02/install-links.json`

## Agent role and prompt
[DATA_ARCHITECT](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DATA_ARCHITECT.md) · Prompt ID `UAD-E02-WP09-T02` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E02-WP09-T02.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/250 as DATA_ARCHITECT. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
