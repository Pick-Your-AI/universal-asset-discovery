# UAD-E15-WP11-T01 — Present software install sighting/change history rather than assuming continuous state

## Description
Present software install sighting/change history rather than assuming continuous state. Deliver the checked contract at docs/architecture/contracts/e15-11-history-software.md and scope implementation or research evidence to apps/dashboard/history/software/.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1096)

## Parent
[UAD-E15-WP11](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1080)

## Objective and scope
Present software install sighting/change history rather than assuming continuous state. Deliver the checked contract at docs/architecture/contracts/e15-11-history-software.md and scope implementation or research evidence to apps/dashboard/history/software/.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Present software install sighting/change history rather than assuming continuous state. Deliver the checked contract at docs/architecture/contracts/e15-11-history-software.md and scope implementation or research evidence to apps/dashboard/history/software/.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E15-WP11-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1161)
- [UAD-E15-WP11-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1162)

## Acceptance criteria
- [ ] Order observed changes and expose whether a removal is confirmed or coverage unknown

## Testing requirements
- Synthetic reinstall, duplicate source and partial snapshot gap

## Deliverables
- `apps/dashboard/history/software/`
- `docs/architecture/contracts/e15-11-history-software.md`

## Agent role and prompt
[FRONTEND_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/FRONTEND_ENGINEER.md) · Prompt ID `UAD-E15-WP11-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E15-WP11-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1096 as FRONTEND_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
