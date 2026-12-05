# UAD-E01-WP10-T01 — Specify Fleet research: inputs, expected outputs and owner gates

## Description
Map REST inventory to deployment/version/role and team scope. Source: https://fleetdm.com/docs/api/rest-api. Draft status, pagination and auth contract for approved inventory reads; no live queries or enrollment in this package.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/215)

## Parent
[UAD-E01-WP10](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/67)

## Objective and scope
Map REST inventory to deployment/version/role and team scope. Source: https://fleetdm.com/docs/api/rest-api. Draft status, pagination and auth contract for approved inventory reads; no live queries or enrollment in this package.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Map REST inventory to deployment/version/role and team scope. Source: https://fleetdm.com/docs/api/rest-api. Draft status, pagination and auth contract for approved inventory reads; no live queries or enrollment in this package.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] Draft status, pagination and auth contract for approved inventory reads; no live queries or enrollment in this package.

## Testing requirements
- Review the contract against this case: Fixture covers omitted fields, restricted teams, 429 and cursor termination.

## Deliverables
- `docs/planning/e01/fleet-research.md`

## Agent role and prompt
[PRODUCT_MANAGER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/PRODUCT_MANAGER.md) · Prompt ID `UAD-E01-WP10-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E01-WP10-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/215 as PRODUCT_MANAGER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
