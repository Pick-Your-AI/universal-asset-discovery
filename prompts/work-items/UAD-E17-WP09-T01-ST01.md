# UAD-E17-WP09-T01-ST01 — Verify old/new reader compatibility

## Description
Stage expand/contract changes in a fixture and check old and new readers before destructive changes.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1309)

## Parent
[UAD-E17-WP09-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1286)

## Objective and scope
Stage expand/contract changes in a fixture and check old and new readers before destructive changes.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Stage expand/contract changes in a fixture and check old and new readers before destructive changes.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] Both versions read the shared schema in the overlap window; blocked DDL times out without a partial version mark.

## Testing requirements
- Exercise two fixture API versions during the expand step and simulate a held lock.

## Deliverables
- `migrations/checks/`

## Agent role and prompt
[DEVOPS_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DEVOPS_ENGINEER.md) · Prompt ID `UAD-E17-WP09-T01-ST01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E17-WP09-T01-ST01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1309 as DEVOPS_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
