# UAD-E15-WP04-T01 — Show selected device facts, source by field and inventory caveats

## Description
Show selected device facts, source by field and inventory caveats. Deliver the checked contract at docs/architecture/contracts/e15-04-devices-details.md and scope implementation or research evidence to apps/dashboard/devices/details/.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1089)

## Parent
[UAD-E15-WP04](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1073)

## Objective and scope
Show selected device facts, source by field and inventory caveats. Deliver the checked contract at docs/architecture/contracts/e15-04-devices-details.md and scope implementation or research evidence to apps/dashboard/devices/details/.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Show selected device facts, source by field and inventory caveats. Deliver the checked contract at docs/architecture/contracts/e15-04-devices-details.md and scope implementation or research evidence to apps/dashboard/devices/details/.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E15-WP04-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1115)
- [UAD-E15-WP04-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1116)

## Acceptance criteria
- [ ] Denied device does not render stale details; unsupported fields explained without exposing tenant IDs

## Testing requirements
- Mock device with missing revision, conflicting sources and revoked membership

## Deliverables
- `apps/dashboard/devices/details/`
- `docs/architecture/contracts/e15-04-devices-details.md`

## Agent role and prompt
[FRONTEND_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/FRONTEND_ENGINEER.md) · Prompt ID `UAD-E15-WP04-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E15-WP04-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1089 as FRONTEND_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
