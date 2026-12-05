# UAD-E15-WP01-T01 — Define tenant-aware dashboard route, error and loading boundaries

## Description
Define tenant-aware dashboard route, error and loading boundaries. Deliver the checked contract at docs/architecture/contracts/e15-01-architecture-shell.md and scope implementation or research evidence to apps/dashboard/architecture/shell/.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1086)

## Parent
[UAD-E15-WP01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1070)

## Objective and scope
Define tenant-aware dashboard route, error and loading boundaries. Deliver the checked contract at docs/architecture/contracts/e15-01-architecture-shell.md and scope implementation or research evidence to apps/dashboard/architecture/shell/.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Define tenant-aware dashboard route, error and loading boundaries. Deliver the checked contract at docs/architecture/contracts/e15-01-architecture-shell.md and scope implementation or research evidence to apps/dashboard/architecture/shell/.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E15-WP01-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1109)
- [UAD-E15-WP01-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1110)

## Acceptance criteria
- [ ] Shared shell distinguishes inventory vs public/product catalogs; no sensitive data in URL or global cached state

## Testing requirements
- Synthetic tenant swap, denied route, empty and slow state component tests

## Deliverables
- `apps/dashboard/architecture/shell/`
- `docs/architecture/contracts/e15-01-architecture-shell.md`

## Agent role and prompt
[FRONTEND_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/FRONTEND_ENGINEER.md) · Prompt ID `UAD-E15-WP01-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E15-WP01-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1086 as FRONTEND_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
