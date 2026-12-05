# UAD-E04-WP10-T02 — Prepare synthetic acceptance evidence for availability

## Description
Author tests/fixtures/planning/e04/availability.json with inputs or preconditions, expected output and failure state. No device/user telemetry, credentials or live operations. Simulate paused/battery/suspended/ambiguous state and no transition requests.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/367)

## Parent
[UAD-E04-WP10](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/122)

## Objective and scope
Author tests/fixtures/planning/e04/availability.json with inputs or preconditions, expected output and failure state. No device/user telemetry, credentials or live operations. Simulate paused/battery/suspended/ambiguous state and no transition requests.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Author tests/fixtures/planning/e04/availability.json with inputs or preconditions, expected output and failure state. No device/user telemetry, credentials or live operations. Simulate paused/battery/suspended/ambiguous state and no transition requests.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [boinc](https://github.com/BOINC/boinc)

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E04-WP10-T02-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/397)

## Acceptance criteria
- [ ] The fixture exercises this behavior with explicit expected outcomes: Simulate paused/battery/suspended/ambiguous state and no transition requests.

## Testing requirements
- Simulate paused/battery/suspended/ambiguous state and no transition requests.

## Deliverables
- `tests/fixtures/planning/e04/availability.json`

## Agent role and prompt
[LICENSE_COMPLIANCE_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/LICENSE_COMPLIANCE_ENGINEER.md) · Prompt ID `UAD-E04-WP10-T02` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E04-WP10-T02.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/367 as LICENSE_COMPLIANCE_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
