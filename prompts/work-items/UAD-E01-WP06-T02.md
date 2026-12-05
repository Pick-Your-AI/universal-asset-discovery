# UAD-E01-WP06-T02 — Prepare synthetic acceptance evidence for compute-requirements

## Description
Author tests/fixtures/planning/e01/compute-requirements.json with inputs or preconditions, expected output and failure state. No device/user telemetry, credentials or live operations. Recognize stale driver state, CPU flags absent from source and unsupported backend separately.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/187)

## Parent
[UAD-E01-WP06](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/62)

## Objective and scope
Author tests/fixtures/planning/e01/compute-requirements.json with inputs or preconditions, expected output and failure state. No device/user telemetry, credentials or live operations. Recognize stale driver state, CPU flags absent from source and unsupported backend separately.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Author tests/fixtures/planning/e01/compute-requirements.json with inputs or preconditions, expected output and failure state. No device/user telemetry, credentials or live operations. Recognize stale driver state, CPU flags absent from source and unsupported backend separately.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E01-WP06-T02-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/211)

## Acceptance criteria
- [ ] The fixture exercises this behavior with explicit expected outcomes: Recognize stale driver state, CPU flags absent from source and unsupported backend separately.

## Testing requirements
- Recognize stale driver state, CPU flags absent from source and unsupported backend separately.

## Deliverables
- `tests/fixtures/planning/e01/compute-requirements.json`

## Agent role and prompt
[PRODUCT_MANAGER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/PRODUCT_MANAGER.md) · Prompt ID `UAD-E01-WP06-T02` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E01-WP06-T02.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/187 as PRODUCT_MANAGER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
