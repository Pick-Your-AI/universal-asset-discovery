# UAD-E05-WP03-T02 — Prepare synthetic acceptance evidence for client

## Description
Author tests/fixtures/planning/e05/client.json with inputs or preconditions, expected output and failure state. No device/user telemetry, credentials or live operations. Missing, stopped, unsupported and permission-denied fixtures show zero client side effects.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/411)

## Parent
[UAD-E05-WP03](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/131)

## Objective and scope
Author tests/fixtures/planning/e05/client.json with inputs or preconditions, expected output and failure state. No device/user telemetry, credentials or live operations. Missing, stopped, unsupported and permission-denied fixtures show zero client side effects.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Author tests/fixtures/planning/e05/client.json with inputs or preconditions, expected output and failure state. No device/user telemetry, credentials or live operations. Missing, stopped, unsupported and permission-denied fixtures show zero client side effects.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [foldingathome](https://github.com/FoldingAtHome/fah-client-bastet)
- [cbang](https://github.com/CauldronDevelopmentLLC/cbang)

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E05-WP03-T02-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/448)

## Acceptance criteria
- [ ] The fixture exercises this behavior with explicit expected outcomes: Missing, stopped, unsupported and permission-denied fixtures show zero client side effects.

## Testing requirements
- Missing, stopped, unsupported and permission-denied fixtures show zero client side effects.

## Deliverables
- `tests/fixtures/planning/e05/client.json`

## Agent role and prompt
[LICENSE_COMPLIANCE_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/LICENSE_COMPLIANCE_ENGINEER.md) · Prompt ID `UAD-E05-WP03-T02` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E05-WP03-T02.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/411 as LICENSE_COMPLIANCE_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
