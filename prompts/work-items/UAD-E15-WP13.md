# UAD-E15-WP13 — Search interface

## Description
Provide accessible scoped search, typed results and pending/error states.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1130)

## Parent
[UAD-E15](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/17)

## Objective and scope
Provide accessible scoped search, typed results and pending/error states.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Provide accessible scoped search, typed results and pending/error states.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E15-WP13-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1146)

## Acceptance criteria
- [ ] Query type selects authorized dataset; delayed results from a prior tenant cannot render

## Testing requirements
- Search debounce mock, back button, keyboard selection and tenant change

## Deliverables
- `apps/dashboard/search/interface/`
- `docs/architecture/contracts/e15-13-search-interface.md`
- `tests/fixtures/uad/e15/search/interface/`
- `tests/contracts/uad/e15/search/interface/`

## Agent role and prompt
[FRONTEND_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/FRONTEND_ENGINEER.md) · Prompt ID `UAD-E15-WP13` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E15-WP13.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1130 as FRONTEND_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
