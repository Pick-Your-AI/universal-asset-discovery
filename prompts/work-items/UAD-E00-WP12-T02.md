# UAD-E00-WP12-T02 — Prepare synthetic acceptance evidence for ownership

## Description
Author tests/fixtures/planning/e00/ownership.json with inputs or preconditions, expected output and failure state. No device/user telemetry, credentials or live operations. Tabletop a competing writer and failed review; neither takes or clears ownership silently.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/173)

## Parent
[UAD-E00-WP12](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/55)

## Objective and scope
Author tests/fixtures/planning/e00/ownership.json with inputs or preconditions, expected output and failure state. No device/user telemetry, credentials or live operations. Tabletop a competing writer and failed review; neither takes or clears ownership silently.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Author tests/fixtures/planning/e00/ownership.json with inputs or preconditions, expected output and failure state. No device/user telemetry, credentials or live operations. Tabletop a competing writer and failed review; neither takes or clears ownership silently.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E00-WP12-T02-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/204)

## Acceptance criteria
- [ ] The fixture exercises this behavior with explicit expected outcomes: Tabletop a competing writer and failed review; neither takes or clears ownership silently.

## Testing requirements
- Tabletop a competing writer and failed review; neither takes or clears ownership silently.

## Deliverables
- `tests/fixtures/planning/e00/ownership.json`

## Agent role and prompt
[TECHNICAL_PROGRAM_MANAGER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/TECHNICAL_PROGRAM_MANAGER.md) · Prompt ID `UAD-E00-WP12-T02` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E00-WP12-T02.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/173 as TECHNICAL_PROGRAM_MANAGER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
