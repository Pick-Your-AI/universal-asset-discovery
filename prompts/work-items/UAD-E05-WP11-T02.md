# UAD-E05-WP11-T02 — Prepare synthetic acceptance evidence for passive

## Description
Author tests/fixtures/planning/e05/passive.json with inputs or preconditions, expected output and failure state. No device/user telemetry, credentials or live operations. Mock transport captures only approved reads; any unverified read route produces unsupported.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/427)

## Parent
[UAD-E05-WP11](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/139)

## Objective and scope
Author tests/fixtures/planning/e05/passive.json with inputs or preconditions, expected output and failure state. No device/user telemetry, credentials or live operations. Mock transport captures only approved reads; any unverified read route produces unsupported.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Author tests/fixtures/planning/e05/passive.json with inputs or preconditions, expected output and failure state. No device/user telemetry, credentials or live operations. Mock transport captures only approved reads; any unverified read route produces unsupported.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [foldingathome](https://github.com/FoldingAtHome/fah-client-bastet)
- [cbang](https://github.com/CauldronDevelopmentLLC/cbang)

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E05-WP11-T02-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/456)

## Acceptance criteria
- [ ] The fixture exercises this behavior with explicit expected outcomes: Mock transport captures only approved reads; any unverified read route produces unsupported.

## Testing requirements
- Mock transport captures only approved reads; any unverified read route produces unsupported.

## Deliverables
- `tests/fixtures/planning/e05/passive.json`

## Agent role and prompt
[LICENSE_COMPLIANCE_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/LICENSE_COMPLIANCE_ENGINEER.md) · Prompt ID `UAD-E05-WP11-T02` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E05-WP11-T02.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/427 as LICENSE_COMPLIANCE_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
