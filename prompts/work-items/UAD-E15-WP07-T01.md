# UAD-E15-WP07-T01 — Browse products by edition, package and supported platform

## Description
Browse products by edition, package and supported platform. Deliver the checked contract at docs/architecture/contracts/e15-07-software-browse.md and scope implementation or research evidence to apps/dashboard/software/browse/.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1092)

## Parent
[UAD-E15-WP07](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1076)

## Objective and scope
Browse products by edition, package and supported platform. Deliver the checked contract at docs/architecture/contracts/e15-07-software-browse.md and scope implementation or research evidence to apps/dashboard/software/browse/.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Browse products by edition, package and supported platform. Deliver the checked contract at docs/architecture/contracts/e15-07-software-browse.md and scope implementation or research evidence to apps/dashboard/software/browse/.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
- [UAD-E13-WP10-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/969)

## Task breakdown
- [UAD-E15-WP07-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1121)
- [UAD-E15-WP07-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1122)

## Acceptance criteria
- [ ] Distinguish release/channel/package ecosystem and unverified licenses; no installation counts by default

## Testing requirements
- Mock duplicate publisher names, missing license and platform mismatch

## Deliverables
- `apps/dashboard/software/browse/`
- `docs/architecture/contracts/e15-07-software-browse.md`

## Agent role and prompt
[FRONTEND_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/FRONTEND_ENGINEER.md) · Prompt ID `UAD-E15-WP07-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E15-WP07-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1092 as FRONTEND_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
