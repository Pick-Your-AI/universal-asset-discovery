# UAD-E15-WP01-T01-ST02 — Verify the Dashboard architecture contract

## Description
Run the tests/contracts/uad/e15/architecture/shell/ checks against the fixtures. Observe the package-specific invariant: Shared shell distinguishes inventory vs public/product catalogs; no sensitive data in URL or global cached state. Record command, exit, assertions and any unexercised capability.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1110)

## Parent
[UAD-E15-WP01-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1086)

## Objective and scope
Run the tests/contracts/uad/e15/architecture/shell/ checks against the fixtures. Observe the package-specific invariant: Shared shell distinguishes inventory vs public/product catalogs; no sensitive data in URL or global cached state. Record command, exit, assertions and any unexercised capability.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Run the tests/contracts/uad/e15/architecture/shell/ checks against the fixtures. Observe the package-specific invariant: Shared shell distinguishes inventory vs public/product catalogs; no sensitive data in URL or global cached state. Record command, exit, assertions and any unexercised capability.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] The scoped report demonstrates: Shared shell distinguishes inventory vs public/product catalogs; no sensitive data in URL or global cached state.

## Testing requirements
- Synthetic tenant swap, denied route, empty and slow state component tests

## Deliverables
- `tests/contracts/uad/e15/architecture/shell/`
- `tests/fixtures/uad/e15/architecture/shell/`

## Agent role and prompt
[FRONTEND_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/FRONTEND_ENGINEER.md) · Prompt ID `UAD-E15-WP01-T01-ST02` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E15-WP01-T01-ST02.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1110 as FRONTEND_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
