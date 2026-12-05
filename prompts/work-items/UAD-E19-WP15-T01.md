# UAD-E19-WP15-T01 — Define bounded author reviewer and verifier roles

## Description
Describe purpose, read/write allowance, evidence profile and stop conditions for each role; no live targets or unsafe security work. Keep examples synthetic and source-pinned.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1424)

## Parent
[UAD-E19-WP15](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1402)

## Objective and scope
Describe purpose, read/write allowance, evidence profile and stop conditions for each role; no live targets or unsafe security work. Keep examples synthetic and source-pinned.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Describe purpose, read/write allowance, evidence profile and stop conditions for each role; no live targets or unsafe security work. Keep examples synthetic and source-pinned.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E19-WP15-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1445)

## Acceptance criteria
- [ ] Each role has distinct permitted outputs and declares unsupported surfaces and authority limits.

## Testing requirements
- Use fictional assignment cases to review role boundaries including path overlap.

## Deliverables
- `docs/agents/roles.md`

## Agent role and prompt
[DOCUMENTATION_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DOCUMENTATION_ENGINEER.md) · Prompt ID `UAD-E19-WP15-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E19-WP15-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1424 as DOCUMENTATION_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
