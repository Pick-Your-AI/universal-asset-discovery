# UAD-E15-WP21-T01 — Build reusable offline dashboard journeys with controlled fixture backend

## Description
Build reusable offline dashboard journeys with controlled fixture backend. Deliver the checked contract at docs/architecture/contracts/e15-21-testing-journeys.md and scope implementation or research evidence to apps/dashboard/testing/journeys/.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1154)

## Parent
[UAD-E15-WP21](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1138)

## Objective and scope
Build reusable offline dashboard journeys with controlled fixture backend. Deliver the checked contract at docs/architecture/contracts/e15-21-testing-journeys.md and scope implementation or research evidence to apps/dashboard/testing/journeys/.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Build reusable offline dashboard journeys with controlled fixture backend. Deliver the checked contract at docs/architecture/contracts/e15-21-testing-journeys.md and scope implementation or research evidence to apps/dashboard/testing/journeys/.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E15-WP21-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1181)
- [UAD-E15-WP21-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1182)

## Acceptance criteria
- [ ] Verify inventory, catalog, history, consent, access denial and export; preserve actual browser coverage limits

## Testing requirements
- Browser tests with masked local fixture snapshots, pending/error states and tenant switch

## Deliverables
- `apps/dashboard/testing/journeys/`
- `docs/architecture/contracts/e15-21-testing-journeys.md`

## Agent role and prompt
[FRONTEND_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/FRONTEND_ENGINEER.md) · Prompt ID `UAD-E15-WP21-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E15-WP21-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1154 as FRONTEND_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
