# UAD-E19-WP14-T01 — Define a single-writer review workflow

## Description
Explain typed work records, non-overlapping writers, independent verification, explicit permission ceilings and safe stop handling. Keep examples synthetic and source-pinned.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1423)

## Parent
[UAD-E19-WP14](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1401)

## Objective and scope
Explain typed work records, non-overlapping writers, independent verification, explicit permission ceilings and safe stop handling. Keep examples synthetic and source-pinned.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Explain typed work records, non-overlapping writers, independent verification, explicit permission ceilings and safe stop handling. Keep examples synthetic and source-pinned.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E19-WP14-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1444)

## Acceptance criteria
- [ ] Three synthetic workers coordinate on disjoint artifacts, keep one writer, and report an actual blocked gate.

## Testing requirements
- Run tabletop with conflicting writer request and read-only specialist roles.

## Deliverables
- `docs/agents/orchestration.md`

## Agent role and prompt
[DOCUMENTATION_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DOCUMENTATION_ENGINEER.md) · Prompt ID `UAD-E19-WP14-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E19-WP14-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1423 as DOCUMENTATION_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
