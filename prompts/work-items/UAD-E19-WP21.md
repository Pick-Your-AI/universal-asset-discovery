# UAD-E19-WP21 — Agent handoff procedures

## Description
Include item, writer, branch/ref/tree, paths, exact tests/skips, unresolved gates and explicit next owner acknowledgment.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1450)

## Parent
[UAD-E19](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/40)

## Objective and scope
Include item, writer, branch/ref/tree, paths, exact tests/skips, unresolved gates and explicit next owner acknowledgment.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Include item, writer, branch/ref/tree, paths, exact tests/skips, unresolved gates and explicit next owner acknowledgment.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E19-WP21-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1467)

## Acceptance criteria
- [ ] Synthetic sender and receiver reconcile exact revision and hash; no double writer and no unsupported status promotion.

## Testing requirements
- Tabletop with completed, blocked, and mismatched digest handoffs.

## Deliverables
- `docs/agents/handoff.md`

## Agent role and prompt
[DOCUMENTATION_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DOCUMENTATION_ENGINEER.md) · Prompt ID `UAD-E19-WP21` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E19-WP21.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1450 as DOCUMENTATION_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
