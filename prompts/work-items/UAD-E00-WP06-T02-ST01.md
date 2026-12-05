# UAD-E00-WP06-T02-ST01 — Verify the workflows failure or boundary case

## Description
Check the fixture’s negative or boundary case against the expected observation; identify any unsupported platforms or permissions, not a live pass. Test duplicate event, invalid transition and already-closed issue against replay fixture.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/198)

## Parent
[UAD-E00-WP06-T02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/161)

## Objective and scope
Check the fixture’s negative or boundary case against the expected observation; identify any unsupported platforms or permissions, not a live pass. Test duplicate event, invalid transition and already-closed issue against replay fixture.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Check the fixture’s negative or boundary case against the expected observation; identify any unsupported platforms or permissions, not a live pass. Test duplicate event, invalid transition and already-closed issue against replay fixture.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] Record fixture input, expected and observed outcomes separately for workflows.

## Testing requirements
- Test duplicate event, invalid transition and already-closed issue against replay fixture.

## Deliverables
- `tests/fixtures/planning/e00/workflows.json`

## Agent role and prompt
[TECHNICAL_PROGRAM_MANAGER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/TECHNICAL_PROGRAM_MANAGER.md) · Prompt ID `UAD-E00-WP06-T02-ST01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E00-WP06-T02-ST01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/198 as TECHNICAL_PROGRAM_MANAGER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
