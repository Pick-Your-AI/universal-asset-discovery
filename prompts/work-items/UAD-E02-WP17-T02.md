# UAD-E02-WP17-T02 — Prepare synthetic acceptance evidence for history

## Description
Author tests/fixtures/planning/e02/history.json with inputs or preconditions, expected output and failure state. No device/user telemetry, credentials or live operations. Late offline report does not rewrite data what-saw-when; archived correction still traceable under authorization.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/287)

## Parent
[UAD-E02-WP17](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/92)

## Objective and scope
Author tests/fixtures/planning/e02/history.json with inputs or preconditions, expected output and failure state. No device/user telemetry, credentials or live operations. Late offline report does not rewrite data what-saw-when; archived correction still traceable under authorization.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Author tests/fixtures/planning/e02/history.json with inputs or preconditions, expected output and failure state. No device/user telemetry, credentials or live operations. Late offline report does not rewrite data what-saw-when; archived correction still traceable under authorization.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E02-WP17-T02-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/325)

## Acceptance criteria
- [ ] The fixture exercises this behavior with explicit expected outcomes: Late offline report does not rewrite data what-saw-when; archived correction still traceable under authorization.

## Testing requirements
- Late offline report does not rewrite data what-saw-when; archived correction still traceable under authorization.

## Deliverables
- `tests/fixtures/planning/e02/history.json`

## Agent role and prompt
[DATA_ARCHITECT](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DATA_ARCHITECT.md) · Prompt ID `UAD-E02-WP17-T02` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E02-WP17-T02.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/287 as DATA_ARCHITECT. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
